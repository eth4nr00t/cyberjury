"""Deterministic exposure rules over probe responses, each citing the response that proves it."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass

from cyberjury.canonical import canonical_sha256
from cyberjury.review.surface.probe import Response
from cyberjury.review.surface.resolve import ResolvedAsset
from cyberjury.review.surface.scope import Scope
from cyberjury.severity import SEVERITIES, severity_rank

EXPOSURES_SCHEMA = "cyberjury.exposures/v1"
_GIT_HEAD = re.compile(rb"\s*(?:ref: refs/\S+|[0-9a-f]{40}|[0-9a-f]{64})\s*")
_ENV_LINE = re.compile(r"(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)")
_API_DOC = re.compile(rb'\A\s*\{.*?"(openapi|swagger)"\s*:\s*"([^"]{1,20})"', re.DOTALL)
_ACTUATOR = re.compile(rb'\A\s*\{\s*"_links"\s*:')
_ACTUATOR_LINK = re.compile(rb'"([A-Za-z0-9_-]{1,64})"\s*:\s*\{\s*"href"')
_ACTUATOR_SENSITIVE = {"env", "heapdump", "threaddump", "configprops", "logfile", "jolokia"}
_DEBUG_MARKERS = (
    (b"Werkzeug Debugger", "Werkzeug interactive debugger"),
    (b"You're seeing this error because you have <code>DEBUG = True</code>", "Django debug page"),
)
_PANELS = (
    ("Jenkins", re.compile(r"\bJenkins\b"), "x-jenkins", "HIGH"),
    ("Kubernetes Dashboard", re.compile(r"\bKubernetes Dashboard\b"), None, "HIGH"),
    ("phpMyAdmin", re.compile(r"\bphpMyAdmin\b"), None, "HIGH"),
    ("Argo CD", re.compile(r"\bArgo CD\b"), None, "HIGH"),
    ("Portainer", re.compile(r"\bPortainer\b"), None, "HIGH"),
    ("Grafana", re.compile(r"\bGrafana\b"), None, "MEDIUM"),
    ("Kibana", re.compile(r"\bKibana\b"), None, "MEDIUM"),
    ("RabbitMQ Management", re.compile(r"\bRabbitMQ Management\b"), None, "MEDIUM"),
    ("Nacos", re.compile(r"\bNacos\b"), None, "MEDIUM"),
    ("Prometheus", re.compile(r"\bPrometheus Time Series\b"), None, "MEDIUM"),
)
_MAX_EVIDENCE = 20


@dataclass(frozen=True, kw_only=True)
class Exposure:
    """One exposure a rule found on a host, with the response URL that proves it, if any, and redacted evidence."""

    kind: str
    severity: str
    title: str
    host: str
    url: str | None
    evidence: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        """Return the exposure wire form."""
        return {
            "kind": self.kind,
            "severity": self.severity,
            "title": self.title,
            "host": self.host,
            "url": self.url,
            "evidence": list(self.evidence),
        }


def detect_exposures(assets: Sequence[ResolvedAsset], responses: Sequence[Response], scope: Scope) -> list[Exposure]:
    """Apply the name rules to every asset and the response rules to every response, most severe first."""
    found = [exposure for asset in assets for exposure in _name_exposures(asset, scope)]
    debug_origins: set[tuple[str, str, int]] = set()
    for response in responses:
        if response.status is None:
            continue
        for rule in (_git_head, _env_file, _api_document, _actuator, _admin_panel, _directory_listing):
            exposure = rule(response)
            if exposure is not None:
                found.append(exposure)
        request = response.request
        origin = (request.scheme, request.host, request.port)
        debug = _debug_page(response)
        if debug is not None and origin not in debug_origins:
            debug_origins.add(origin)
            found.append(debug)
    return sorted(found, key=lambda item: (severity_rank(item.severity), item.host, item.url or "", item.kind))


def exposures_document(exposures: Sequence[Exposure]) -> dict[str, object]:
    """Return the exposures artifact of one attempt with the count per severity."""
    semantic = {
        "exposures": [item.to_dict() for item in exposures],
        "summary": severity_summary(exposures),
    }
    return {"schema": EXPOSURES_SCHEMA, **semantic, "content_sha256": canonical_sha256(semantic)}


def severity_summary(exposures: Sequence[Exposure]) -> dict[str, int]:
    """Count the exposures of each severity."""
    return {severity.lower(): sum(item.severity == severity for item in exposures) for severity in SEVERITIES}


def _name_exposures(asset: ResolvedAsset, scope: Scope) -> list[Exposure]:
    found = []
    private = [
        item
        for item in map(ipaddress.ip_address, asset.addresses)
        if not item.is_global and not scope.address_allowed(item)
    ]
    if asset.status == "refused" and private:
        found.append(
            Exposure(
                kind="internal_address",
                severity="LOW",
                title="DNS publishes a non-public address",
                host=asset.asset.host,
                url=None,
                evidence=tuple(str(item) for item in private),
            )
        )
    if asset.dangling:
        found.append(_cname(asset, "dangling_cname", "MEDIUM", "CNAME points to a name that does not exist"))
    elif asset.status == "unresolved" and asset.aliases:
        found.append(_cname(asset, "stale_cname", "LOW", "CNAME points to a name without an address"))
    return found


def _cname(asset: ResolvedAsset, kind: str, severity: str, title: str) -> Exposure:
    return Exposure(
        kind=kind,
        severity=severity,
        title=title,
        host=asset.asset.host,
        url=None,
        evidence=(" -> ".join((asset.asset.host, *asset.aliases)),),
    )


def _ok(response: Response, *paths: str) -> bool:
    return response.status == 200 and response.request.path in paths


def _is_html(body: bytes) -> bool:
    return body.lstrip()[:1] == b"<"


def _git_head(response: Response) -> Exposure | None:
    if not _ok(response, "/.git/HEAD") or _GIT_HEAD.fullmatch(response.body) is None:
        return None
    return Exposure(
        kind="git_repository",
        severity="HIGH",
        title="Git repository metadata is downloadable",
        host=response.request.host,
        url=response.request.url,
        evidence=(response.body.decode("ascii", errors="replace").strip(),),
    )


def _env_file(response: Response) -> Exposure | None:
    if not _ok(response, "/.env") or _is_html(response.body):
        return None
    text = response.body.decode("utf-8", errors="replace")
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
    keys = [match.group(1) for match in (_ENV_LINE.fullmatch(line) for line in lines) if match is not None]
    if len(keys) < 2 or len(keys) < len(lines) / 2:
        return None
    return Exposure(
        kind="environment_file",
        severity="CRITICAL",
        title="Environment file is downloadable",
        host=response.request.host,
        url=response.request.url,
        evidence=tuple(f"{key}=<redacted>" for key in keys[:_MAX_EVIDENCE]),
    )


def _api_document(response: Response) -> Exposure | None:
    if response.status != 200:
        return None
    match = _API_DOC.search(response.body)
    if match is None:
        return None
    return Exposure(
        kind="api_document",
        severity="MEDIUM",
        title="API description is public",
        host=response.request.host,
        url=response.request.url,
        evidence=(f"{match.group(1).decode()} {match.group(2).decode('utf-8', errors='replace')}",),
    )


def _actuator(response: Response) -> Exposure | None:
    if response.status != 200 or _ACTUATOR.match(response.body) is None:
        return None
    links = sorted({match.group(1).decode() for match in _ACTUATOR_LINK.finditer(response.body)} - {"self"})
    sensitive = _ACTUATOR_SENSITIVE.intersection(links)
    return Exposure(
        kind="spring_actuator",
        severity="HIGH" if sensitive else "MEDIUM",
        title="Spring Boot Actuator is public",
        host=response.request.host,
        url=response.request.url,
        evidence=tuple(links[:_MAX_EVIDENCE]),
    )


def _admin_panel(response: Response) -> Exposure | None:
    title = response.title
    if response.status not in {200, 401, 403} or response.request.path != "/":
        return None
    for product, pattern, header, severity in _PANELS:
        if title is not None and pattern.search(title):
            evidence = f"title: {title}"
        elif header is not None and header in response.headers:
            evidence = f"header: {header}: {response.headers[header]}"
        else:
            continue
        return Exposure(
            kind="admin_panel",
            severity=severity,
            title=f"{product} is reachable from the internet",
            host=response.request.host,
            url=response.request.url,
            evidence=(evidence,),
        )
    return None


def _directory_listing(response: Response) -> Exposure | None:
    title = response.title
    if not _ok(response, "/") or title is None or not title.startswith("Index of /"):
        return None
    return Exposure(
        kind="directory_listing",
        severity="LOW",
        title="Directory listing is enabled",
        host=response.request.host,
        url=response.request.url,
        evidence=(f"title: {title}",),
    )


def _debug_page(response: Response) -> Exposure | None:
    for marker, name in _DEBUG_MARKERS:
        if marker in response.body:
            return Exposure(
                kind="debug_page",
                severity="HIGH",
                title=f"{name} is exposed",
                host=response.request.host,
                url=response.request.url,
                evidence=(name,),
            )
    return None
