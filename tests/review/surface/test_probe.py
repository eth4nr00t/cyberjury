"""Probes send read-only GETs to an allowed address of each in-scope asset and keep only what detection needs."""

import socket

import pytest

from cyberjury.review.surface.probe import (
    BODY_LIMIT,
    MAX_DEPTH,
    MAX_DISCOVERED,
    MAX_REDIRECTS,
    PROBE_PATHS,
    Request,
    Response,
    http_fetch,
    probe_assets,
    probe_requests,
)
from cyberjury.review.surface.resolve import ResolvedAsset
from cyberjury.review.surface.scope import ProbePolicy
from cyberjury.review.surface.target import Asset
from tests.review.surface.support import serve


def _resolved(host: str, status: str, *addresses: str, endpoints=(("http", 80),), paths=()) -> ResolvedAsset:
    return ResolvedAsset(
        asset=Asset(host=host, endpoints=endpoints, sources=("scope",), paths=paths),
        status=status,
        addresses=addresses,
    )


def _request(port: int, path: str = "/", host: str = "app.example.com") -> Request:
    return Request(scheme="http", host=host, port=port, address="127.0.0.1", path=path)


def test_only_an_in_scope_asset_is_probed_at_its_first_address_on_every_endpoint_and_path():
    """Refused and out-of-scope assets yield no request, and an in-scope one gets every fixed path per endpoint."""
    endpoints = (("http", 80), ("https", 8443))

    assert probe_requests(_resolved("a.example.com", "refused", "10.0.0.1")) == []
    assert probe_requests(_resolved("a.example.com", "out_of_scope")) == []
    requests = probe_requests(
        _resolved("a.example.com", "in_scope", "93.184.215.14", "2606:2800::1", endpoints=endpoints)
    )

    assert [(item.scheme, item.port, item.path) for item in requests] == [
        (scheme, port, path) for scheme, port in endpoints for path in PROBE_PATHS
    ]
    assert {item.address for item in requests} == {"93.184.215.14"}


def test_the_host_header_omits_a_default_port_and_brackets_ipv6():
    """A request names its host as a browser would."""
    assert (
        Request(scheme="https", host="a.example.com", port=443, address="x", path="/").url == "https://a.example.com/"
    )
    assert (
        Request(scheme="http", host="2001:db8::1", port=8080, address="x", path="/a").url
        == "http://[2001:db8::1]:8080/a"
    )


def test_a_fetch_connects_to_the_checked_address_and_names_the_host_in_its_header():
    """The connection goes to the allowed address while the Host header carries the asset name."""
    with serve({"/": (200, b"<title>Home</title>", {"Server": "test"})}) as site:
        response = http_fetch(_request(site.port), "scanner")

    assert site.received == [(f"app.example.com:{site.port}", "/")]
    assert (response.status, response.title, response.headers["server"]) == (200, "Home", "test")


def test_an_https_fetch_connects_to_the_checked_address_and_sends_the_host_as_sni():
    """Over TLS the connection still goes to the allowed address, and the handshake and Host header name the asset."""
    with serve({"/": (200, b"<title>Secure</title>", {})}, tls=True) as site:
        request = Request(scheme="https", host="app.example.test", port=site.port, address="127.0.0.1", path="/")
        response = http_fetch(request, "scanner")

    assert (response.status, response.title, response.error) == (200, "Secure", None)
    assert site.server_names == ["app.example.test"]
    assert site.received == [(f"app.example.test:{site.port}", "/")]


def test_a_fetch_does_not_follow_a_redirect():
    """A redirect is recorded with its location and never followed, so it cannot lead out of scope."""
    with serve({"/": (302, b"", {"Location": "http://169.254.169.254/latest"})}) as site:
        response = http_fetch(_request(site.port), "scanner")

    assert (response.status, response.headers["location"]) == (302, "http://169.254.169.254/latest")
    assert site.received == [(f"app.example.com:{site.port}", "/")]


def _probe_root(site) -> Response:
    asset = _resolved("app.example.com", "in_scope", "127.0.0.1", endpoints=(("http", site.port),))
    responses = probe_assets([asset], ProbePolicy(rate_per_host=1000.0))
    return next(item for item in responses if item.request.path == "/")


def test_a_probe_follows_a_same_origin_redirect_and_keeps_the_probed_path():
    """A login redirect on the same origin is followed, and the response stays filed under the path that was probed."""
    pages = {
        "/": (302, b"", {"Location": "/login?next=%2F"}),
        "/login?next=%2F": (200, b"<title>Grafana</title>", {}),
    }
    with serve(pages) as site:
        response = _probe_root(site)

    assert (response.request.path, response.redirects) == ("/", ("/login?next=%2F",))
    assert (response.status, response.title) == (200, "Grafana")
    assert response.to_dict()["redirects"] == ["/login?next=%2F"]


@pytest.mark.parametrize(
    "location",
    [
        "http://169.254.169.254/latest",
        "//other.example.com/login",
        "https://app.example.com/login",
        "http://app.example.com:1/login",
        "http://user@app.example.com:{port}/login",
        "http://app.example.com:{port}/a b",
    ],
)
def test_a_probe_does_not_follow_a_redirect_that_leaves_the_origin(location):
    """Another host, scheme, port, user info, or a malformed path ends the redirect chain without a request."""
    with serve({}) as site:
        site.pages["/"] = (302, b"", {"Location": location.format(port=site.port)})
        response = _probe_root(site)

    assert (response.status, response.redirects) == (302, ())
    assert [path for _host, path in site.received if path not in PROBE_PATHS] == []


def test_a_probe_follows_at_most_the_redirect_limit():
    """A redirect loop stops after MAX_REDIRECTS hops and reports the last redirect."""
    pages = {f"/{index}": (302, b"", {"Location": f"/{index + 1}"}) for index in range(10)}
    pages["/"] = (302, b"", {"Location": "/0"})
    with serve(pages) as site:
        response = _probe_root(site)

    assert response.redirects == tuple(f"/{index}" for index in range(MAX_REDIRECTS))
    assert response.status == 302


def test_redirect_hops_are_paced_like_any_other_request(monkeypatch):
    """Each followed redirect waits the per-host interval before it is sent."""
    sleeps = []
    monkeypatch.setattr("cyberjury.review.surface.probe.time.sleep", sleeps.append)

    def fetch(request: Request, _user_agent: str) -> Response:
        if request.path == "/":
            return Response(request=request, status=302, headers={"location": "/login"})
        return Response(request=request, status=200)

    probe_assets([_resolved("a.example.com", "in_scope", "93.184.215.14")], ProbePolicy(rate_per_host=4.0), fetch=fetch)

    assert sleeps == [0.25] * len(PROBE_PATHS)


def test_a_fetch_reads_at_most_the_body_limit():
    """A large body is cut at BODY_LIMIT bytes."""
    with serve({"/": (200, b"a" * (BODY_LIMIT + 10), {})}) as site:
        response = http_fetch(_request(site.port), "scanner")

    assert len(response.body) == BODY_LIMIT


def test_a_refused_connection_is_a_response_with_an_error():
    """A closed port yields an error response instead of an exception."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    response = http_fetch(_request(port), "scanner")

    assert response.status is None
    assert response.error is not None


def test_probing_sends_every_request_and_returns_responses_in_a_stable_order():
    """Hosts are probed in parallel, and the responses come back sorted by host, endpoint, and path."""
    sent = []

    def fetch(request: Request, user_agent: str) -> Response:
        sent.append((request.host, request.path, user_agent))
        return Response(request=request, status=404)

    assets = [_resolved(host, "in_scope", "93.184.215.14") for host in ("b.example.com", "a.example.com")]

    responses = probe_assets(assets, ProbePolicy(rate_per_host=1000.0, user_agent="ua"), fetch=fetch)

    assert sorted(sent) == sorted(
        (host, path, "ua") for host in ("a.example.com", "b.example.com") for path in PROBE_PATHS
    )
    assert [(item.request.host, item.request.path) for item in responses] == [
        (host, path) for host in ("a.example.com", "b.example.com") for path in sorted(PROBE_PATHS)
    ]


def test_an_observation_keeps_the_body_hash_but_not_the_body():
    """The persisted observation carries the title and body hash, never the body bytes."""
    response = Response(request=_request(80, "/.env"), status=200, body=b"<title>A &amp; B</title>SECRET=1")

    observation = response.to_dict()

    assert observation["title"] == "A & B"
    assert observation["body_bytes"] == len(response.body)
    assert "SECRET" not in str(observation)


def _crawl(pages: dict[str, bytes]) -> dict[str, str]:
    def fetch(request: Request, _user_agent: str) -> Response:
        if request.path not in pages:
            return Response(request=request, status=404)
        headers = {"content-type": "text/plain" if request.path == "/robots.txt" else "text/html"}
        return Response(request=request, status=200, body=pages[request.path], headers=headers)

    asset = _resolved("a.example.com", "in_scope", "93.184.215.14", paths=(("http", 80, "/given"),))
    responses = probe_assets([asset], ProbePolicy(rate_per_host=1000.0), fetch=fetch)
    return {item.request.path: item.request.source for item in responses}


def test_a_probe_requests_input_paths_and_the_paths_its_responses_name():
    """Input paths are probed, and robots rules and page links are followed with the URL that named them."""
    sources = _crawl(
        {
            "/": b'<a href="/docs/">Docs</a><a href="http://b.example.com/">B</a>',
            "/robots.txt": b"Disallow: /backup/\n",
            "/docs/": b'<a href="/docs/openapi.json">Spec</a>',
            "/given": b'<a href="/from-input">x</a>',
        }
    )

    assert sources == {
        **dict.fromkeys(PROBE_PATHS, "probe"),
        "/given": "input",
        "/docs/": "link http://a.example.com/",
        "/backup/": "robots http://a.example.com/robots.txt",
        "/docs/openapi.json": "link http://a.example.com/docs/",
        "/from-input": "link http://a.example.com/given",
    }


def test_discovery_stops_at_the_depth_limit():
    """A chain of links is followed MAX_DEPTH steps from a fixed path and no further."""
    pages = {"/": b'<a href="/1">1</a>'} | {f"/{index}": f'<a href="/{index + 1}">n</a>'.encode() for index in range(9)}

    paths = set(_crawl(pages)) - set(PROBE_PATHS) - {"/given"}

    assert paths == {f"/{index}" for index in range(1, MAX_DEPTH + 1)}


def test_discovery_requests_at_most_the_path_limit_per_endpoint():
    """A page with many links adds at most MAX_DISCOVERED requests to its endpoint."""
    links = "".join(f'<a href="/p{index}">p</a>' for index in range(MAX_DISCOVERED + 20))

    paths = set(_crawl({"/": links.encode()})) - set(PROBE_PATHS) - {"/given"}

    assert len(paths) == MAX_DISCOVERED
