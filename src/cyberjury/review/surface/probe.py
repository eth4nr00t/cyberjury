"""Read-only HTTP probes of in-scope assets, each connected to an address the scope already allowed."""

from __future__ import annotations

import hashlib
import html
import http.client
import re
import ssl
import time
from collections import Counter, deque
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, replace

from cyberjury.record import error_message
from cyberjury.review.surface.discover import DEFAULT_PORTS, discovered_paths, same_origin_path
from cyberjury.review.surface.resolve import ResolvedAsset
from cyberjury.review.surface.scope import ProbePolicy, parse_address

OBSERVATIONS_SCHEMA = "cyberjury.observations/v1"
PROBE_PATHS = ("/", "/.git/HEAD", "/.env", "/robots.txt", "/sitemap.xml")
MAX_DEPTH = 2
MAX_DISCOVERED = 50
BODY_LIMIT = 65_536
TIMEOUT_SECONDS = 10.0
MAX_REDIRECTS = 3
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_KEPT_HEADERS = ("server", "content-type", "location", "x-powered-by")
_TITLE = re.compile(rb"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_TITLE_CHARS = 200


@dataclass(frozen=True, kw_only=True)
class Request:
    """One GET a probe sends: the endpoint, the address it connects to, the path, and what named the path."""

    scheme: str
    host: str
    port: int
    address: str
    path: str
    source: str = "probe"
    depth: int = 0

    @property
    def authority(self) -> str:
        """Return the Host header value: the host, bracketed when it is IPv6, with a nondefault port."""
        address = parse_address(self.host)
        host = f"[{self.host}]" if address is not None and address.version == 6 else self.host
        return host if self.port == DEFAULT_PORTS[self.scheme] else f"{host}:{self.port}"

    @property
    def url(self) -> str:
        """Return the URL this request names."""
        return f"{self.scheme}://{self.authority}{self.path}"


@dataclass(frozen=True, kw_only=True)
class Response:
    """What one probe request finally received after its same-origin redirects, or why it failed, headers lowercased."""

    request: Request
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    error: str | None = None
    redirects: tuple[str, ...] = ()

    @property
    def title(self) -> str | None:
        """Return the HTML title of the body, unescaped and collapsed to one line."""
        match = _TITLE.search(self.body)
        if match is None:
            return None
        text = " ".join(html.unescape(match.group(1).decode("utf-8", errors="replace")).split())
        return text[:_TITLE_CHARS]

    def to_dict(self) -> dict[str, object]:
        """Return the observation wire form, which holds no body."""
        return {
            "url": self.request.url,
            "source": self.request.source,
            "address": self.request.address,
            "redirects": list(self.redirects),
            "status": self.status,
            "headers": {name: self.headers[name] for name in _KEPT_HEADERS if name in self.headers},
            "title": self.title,
            "body_bytes": len(self.body),
            "body_sha256": hashlib.sha256(self.body).hexdigest() if self.status is not None else None,
            "error": self.error,
        }


type Fetch = Callable[[Request, str], Response]


class _TlsConnection(http.client.HTTPConnection):
    default_port = 443

    def __init__(self, request: Request, timeout: float) -> None:
        super().__init__(request.address, request.port, timeout=timeout)
        self._server_name = request.host

    def connect(self) -> None:
        super().connect()
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        self.sock = context.wrap_socket(self.sock, server_hostname=self._server_name)


def http_fetch(request: Request, user_agent: str) -> Response:
    """Send one GET without credentials or redirects to the request's address and read at most BODY_LIMIT bytes."""
    connection = (
        _TlsConnection(request, TIMEOUT_SECONDS)
        if request.scheme == "https"
        else http.client.HTTPConnection(request.address, request.port, timeout=TIMEOUT_SECONDS)
    )
    headers = {
        "Host": request.authority,
        "User-Agent": user_agent,
        "Accept": "*/*",
        "Accept-Encoding": "identity",
        "Connection": "close",
    }
    try:
        connection.request("GET", request.path, headers=headers)
        reply = connection.getresponse()
        body = reply.read(BODY_LIMIT)
        return Response(
            request=request,
            status=reply.status,
            headers={key.lower(): value for key, value in reply.getheaders()},
            body=body,
        )
    except (OSError, http.client.HTTPException, ValueError) as exc:
        return Response(request=request, error=error_message(f"{type(exc).__name__}: {exc}"))
    finally:
        connection.close()


def probe_requests(asset: ResolvedAsset) -> list[Request]:
    """Return the first GETs to one in-scope asset, fixed then input paths, all to its first allowed address."""
    if asset.status != "in_scope" or not asset.addresses:
        return []
    host, address = asset.asset.host, asset.addresses[0]
    fixed = [
        Request(scheme=scheme, host=host, port=port, address=address, path=path)
        for scheme, port in asset.asset.endpoints
        for path in PROBE_PATHS
    ]
    given = [
        Request(scheme=scheme, host=host, port=port, address=address, path=path, source="input")
        for scheme, port, path in asset.asset.paths
        if path not in PROBE_PATHS
    ]
    return fixed + given


def _crawl(requests: list[Request], send: Callable[[Request], Response]) -> list[Response]:
    queue = deque(requests)
    seen = {(item.scheme, item.port, item.path) for item in requests}
    discovered: Counter[tuple[str, int]] = Counter()
    responses = []
    while queue:
        request = queue.popleft()
        response = _follow(request, send)
        responses.append(response)
        if request.depth >= MAX_DEPTH:
            continue
        endpoint = (request.scheme, request.port)
        for path, kind in discovered_paths(response):
            if (*endpoint, path) in seen or discovered[endpoint] >= MAX_DISCOVERED:
                continue
            seen.add((*endpoint, path))
            discovered[endpoint] += 1
            source = f"{kind} {request.url}"
            queue.append(replace(request, path=path, source=source, depth=request.depth + 1))
    return responses


def probe_assets(
    assets: Sequence[ResolvedAsset],
    policy: ProbePolicy,
    *,
    fetch: Fetch = http_fetch,
    progress: Callable[[int, int], None] | None = None,
) -> list[Response]:
    """Probe every in-scope asset, one request at a time per host at the policy rate, hosts in parallel."""
    batches = [requests for requests in (probe_requests(asset) for asset in assets) if requests]
    interval = 1.0 / policy.rate_per_host
    responses: list[Response] = []

    def run(requests: list[Request]) -> list[Response]:
        sent = 0

        def send(request: Request) -> Response:
            nonlocal sent
            if sent:
                time.sleep(interval)
            sent += 1
            return fetch(request, policy.user_agent)

        return _crawl(requests, send)

    with ThreadPoolExecutor(max_workers=policy.max_concurrency) as pool:
        futures = [pool.submit(run, requests) for requests in batches]
        try:
            for finished, future in enumerate(as_completed(futures), start=1):
                responses.extend(future.result())
                if progress is not None:
                    progress(finished, len(batches))
        except BaseException:
            for future in futures:
                future.cancel()
            raise
    return sorted(
        responses, key=lambda item: (item.request.host, item.request.scheme, item.request.port, item.request.path)
    )


def _follow(request: Request, send: Callable[[Request], Response]) -> Response:
    response = send(request)
    hops: list[str] = []
    while len(hops) < MAX_REDIRECTS:
        path = same_origin_redirect(response)
        if path is None:
            break
        hops.append(path)
        response = send(replace(response.request, path=path))
    return replace(response, request=request, redirects=tuple(hops))


def same_origin_redirect(response: Response) -> str | None:
    """Return the path a redirect leads to when it stays on the request's scheme, host, and port, else None."""
    location = response.headers.get("location")
    if response.status not in _REDIRECT_STATUSES or location is None:
        return None
    return same_origin_path(response.request, location, query=True)


def observations_document(responses: Sequence[Response]) -> dict[str, object]:
    """Return the observations artifact of one attempt."""
    return {"schema": OBSERVATIONS_SCHEMA, "observations": [item.to_dict() for item in responses]}
