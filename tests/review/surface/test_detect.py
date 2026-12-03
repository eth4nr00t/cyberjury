"""Exposure rules match the content shape of a response, not just its status."""

from dataclasses import replace

import pytest

from cyberjury.review.surface.detect import detect_exposures, exposures_document
from cyberjury.review.surface.probe import Request, Response
from cyberjury.review.surface.resolve import ResolvedAsset
from cyberjury.review.surface.scope import parse_scope
from cyberjury.review.surface.target import DEFAULT_ENDPOINTS, Asset

SCOPE = parse_scope({"roots": ["example.com"], "cidrs": ["10.1.0.0/16"]})


def _response(
    path: str, body: bytes, *, status: int = 200, port: int = 443, headers: dict[str, str] | None = None
) -> Response:
    request = Request(scheme="https", host="app.example.com", port=port, address="93.184.215.14", path=path)
    return Response(request=request, status=status, body=body, headers=headers or {})


def _detect(*responses: Response):
    return detect_exposures([], responses, SCOPE)


def _kinds(*responses: Response) -> list[tuple[str, str]]:
    return [(item.kind, item.severity) for item in _detect(*responses)]


def _asset(status: str, addresses: tuple[str, ...] = (), **names) -> ResolvedAsset:
    asset = Asset(host="app.example.com", endpoints=DEFAULT_ENDPOINTS, sources=("scope",))
    return ResolvedAsset(asset=asset, status=status, addresses=addresses, **names)


@pytest.mark.parametrize(
    ("path", "body", "expected"),
    [
        ("/.git/HEAD", b"ref: refs/heads/main\n", [("git_repository", "HIGH")]),
        ("/.git/HEAD", b"<html>ref: refs/heads/main</html>", []),
        ("/.env", b"DB_HOST=db\nDB_PASSWORD=hunter2\n", [("environment_file", "CRITICAL")]),
        ("/.env", b"<!doctype html><p>DB_HOST=db</p><p>A=b</p>", []),
        ("/", b'{"swagger": "2.0", "info": {}}', [("api_document", "MEDIUM")]),
        ("/", b'  {"openapi":"3.0.1","paths":{}}', [("api_document", "MEDIUM")]),
        ("/", b"<html>swagger ui</html>", []),
        ("/", b'{"_links":{"self":{"href":"/a"},"health":{"href":"/h"}}}', [("spring_actuator", "MEDIUM")]),
        ("/", b'{"_links":{"env":{"href":"/e"}}}', [("spring_actuator", "HIGH")]),
        ("/", b"<title>Dashboard [Jenkins]</title>", [("admin_panel", "HIGH")]),
        ("/", b"<title>Grafana</title>", [("admin_panel", "MEDIUM")]),
        ("/", b"<title>Index of /backup</title>", [("directory_listing", "LOW")]),
        ("/backup/", b"<title>Index of /backup/</title>", [("directory_listing", "LOW")]),
        ("/", b"<title>Welcome</title>", []),
    ],
)
def test_each_rule_needs_the_content_shape_of_its_exposure(path, body, expected):
    """A rule fires only when the body has its format, so an HTML catch-all page is no exposure."""
    assert _kinds(_response(path, body)) == expected


@pytest.mark.parametrize("status", [401, 403])
def test_an_admin_login_page_behind_an_auth_status_is_still_exposed(status):
    """A panel that answers 401 or 403 with its login page is reachable from the internet."""
    assert _kinds(_response("/", b"<title>Sign in [Jenkins]</title>", status=status)) == [("admin_panel", "HIGH")]


def test_a_panel_without_a_title_is_known_by_its_own_header():
    """Jenkins answers an anonymous root with an untitled 403 that still names itself in its X-Jenkins header."""
    [exposure] = _detect(
        _response("/", b"<html>Authentication required</html>", status=403, headers={"x-jenkins": "2"})
    )

    assert (exposure.kind, exposure.severity, exposure.evidence) == ("admin_panel", "HIGH", ("header: x-jenkins: 2",))


def test_a_redirected_login_page_counts_for_the_probed_root():
    """A root that redirected to its login page is judged by the page it led to."""
    response = replace(_response("/", b"<title>Grafana</title>"), redirects=("/login",))

    assert _kinds(response) == [("admin_panel", "MEDIUM")]


def test_a_sensitive_path_redirected_to_a_login_page_is_no_exposure():
    """An environment file path that redirects to an HTML login page does not report a downloadable file."""
    response = replace(_response("/.env", b"<html><title>Login</title>KEY=value\nA=b</html>"), redirects=("/login",))

    assert _kinds(response) == []


def test_a_rule_needs_a_success_status():
    """A 403 on a sensitive path is not reported as downloadable."""
    assert _kinds(_response("/.git/HEAD", b"ref: refs/heads/main\n", status=403)) == []


def test_environment_values_never_reach_the_evidence():
    """The evidence names each variable and redacts its value."""
    [exposure] = _detect(_response("/.env", b"API_KEY=sk-live-123\nexport DEBUG=1\n"))

    assert exposure.evidence == ("API_KEY=<redacted>", "DEBUG=<redacted>")
    assert "sk-live" not in str(exposures_document([exposure]))


def test_a_debug_page_is_reported_once_per_origin():
    """A debugger that answers every path of an origin is one exposure, and another origin is another."""
    page = b"<title>Werkzeug Debugger</title>"
    responses = [_response(path, page, status=500) for path in ("/", "/.env")] + [_response("/", page, port=8443)]

    assert [(item.kind, item.url) for item in _detect(*responses)] == [
        ("debug_page", "https://app.example.com/"),
        ("debug_page", "https://app.example.com:8443/"),
    ]


def test_exposures_are_ordered_most_severe_first_and_summarized_per_severity():
    """The artifact lists critical before low and counts each severity."""
    exposures = _detect(_response("/", b"<title>Index of /</title>"), _response("/.env", b"A=1\nB=2\n"))

    document = exposures_document(exposures)

    assert [item["severity"] for item in document["exposures"]] == ["CRITICAL", "LOW"]
    assert document["summary"] == {"critical": 1, "high": 0, "medium": 0, "low": 1}
    assert document["schema"] == "cyberjury.exposures/v1"


def test_a_name_publishing_a_private_address_outside_the_scope_networks_is_exposed():
    """A refused name reports its non-public addresses that no scope network covers, and not its public ones."""
    assets = [_asset("refused", ("10.1.0.5", "10.9.9.9", "93.184.215.14"))]

    [exposure] = detect_exposures(assets, [], SCOPE)

    assert (exposure.kind, exposure.host, exposure.url, exposure.evidence) == (
        "internal_address",
        "app.example.com",
        None,
        ("10.9.9.9",),
    )


def test_a_name_refused_only_for_a_public_address_is_no_internal_address():
    """A name refused because of an excluded public address publishes nothing private."""
    scope = parse_scope({"roots": ["example.com"], "exclude": ["93.184.215.14"]})

    assert detect_exposures([_asset("refused", ("93.184.215.14",))], [], scope) == []


def test_a_dangling_cname_is_exposed_with_its_chain():
    """A name whose CNAME target does not exist reports the chain that leads nowhere."""
    assets = [_asset("unresolved", aliases=("edge.example.net", "gone.example.net"), dangling=True)]

    [exposure] = detect_exposures(assets, [], SCOPE)

    assert (exposure.kind, exposure.severity, exposure.evidence) == (
        "dangling_cname",
        "MEDIUM",
        ("app.example.com -> edge.example.net -> gone.example.net",),
    )


def test_a_cname_to_a_name_without_an_address_is_stale():
    """A name whose CNAME target exists but answers no address reports the chain as stale."""
    assets = [_asset("unresolved", aliases=("app.example.com.cdn.example.net",))]

    [exposure] = detect_exposures(assets, [], SCOPE)

    assert (exposure.kind, exposure.severity, exposure.evidence) == (
        "stale_cname",
        "LOW",
        ("app.example.com -> app.example.com.cdn.example.net",),
    )
