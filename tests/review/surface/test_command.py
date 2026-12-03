"""A surface review runs without a model seat, contacts only in-scope hosts, and writes its exposures."""

import io
import json

import pytest

from cyberjury.review.command import ReviewCommand, run_review_command
from cyberjury.review.request import SurfaceInput
from cyberjury.review.surface.resolve import NameAnswer
from tests.review.surface.support import AAAA, A, dns_server, question, reply, serve

SURFACE_STAGES = ["config", "target", "session", "resolve", "probe", "detect", "result"]


@pytest.fixture(autouse=True)
def _no_env_file(monkeypatch):
    monkeypatch.setattr("cyberjury.review.command.load_env_file", lambda: None)


@pytest.fixture
def local_dns(monkeypatch):
    """Resolve every name to the loopback address the test server listens on."""
    monkeypatch.setattr("cyberjury.review.surface.run.system_lookup", lambda name: NameAnswer(addresses=("127.0.0.1",)))


def _run(tmp_path, scope: str, *inputs: str):
    scope_file = tmp_path / "scope.yaml"
    scope_file.write_text(scope, encoding="utf-8")
    paths = []
    for index, text in enumerate(inputs):
        path = tmp_path / f"input-{index}.txt"
        path.write_text(text, encoding="utf-8")
        paths.append(str(path))
    surface = SurfaceInput(scope=str(scope_file), inputs=tuple(paths))
    stdout = io.StringIO()
    command = ReviewCommand(target=surface, fresh=None, state_dir=str(tmp_path / "state"))
    record = run_review_command(command, stdout=stdout, stderr=io.StringIO())
    decoder, position, records = json.JSONDecoder(), 0, []
    output = stdout.getvalue()
    while position < len(output):
        item, position = decoder.raw_decode(output, position)
        records.append(item)
        while position < len(output) and output[position].isspace():
            position += 1
    return record, records


def _attempt(tmp_path):
    [review] = (tmp_path / "state" / "reviews").iterdir()
    [attempt] = (review / "attempts").iterdir()
    return attempt


def _site():
    return serve(
        {
            "/": (200, b"<title>Dashboard [Jenkins]</title>", {}),
            "/.env": (200, b"DB_HOST=db\nDB_PASSWORD=hunter2\n", {"Content-Type": "text/plain"}),
        }
    )


def test_a_surface_review_reports_the_exposures_of_in_scope_hosts_only(tmp_path, local_dns):
    """The in-scope host is probed and its exposures written, while an out-of-scope name is never contacted."""
    with _site() as site:
        record, records = _run(
            tmp_path,
            "roots: [example.test]\ncidrs: [127.0.0.1/32]\nprobe: {rate_per_host: 1000}\n",
            f"http://app.example.test:{site.port}\nhttp://decoy.other.test:{site.port}\n",
        )

    assert record.status == "ok"
    assert [item["id"] for item in records] == [*SURFACE_STAGES, record.id]
    assert {host for host, _path in site.received} == {f"app.example.test:{site.port}"}
    exposures = json.loads((_attempt(tmp_path) / "exposures.json").read_text(encoding="utf-8"))
    assert [(item["kind"], item["severity"]) for item in exposures["exposures"]] == [
        ("environment_file", "CRITICAL"),
        ("admin_panel", "HIGH"),
    ]


def test_a_surface_review_probes_an_https_endpoint(tmp_path, local_dns):
    """An https URL input is probed over TLS and its exposures are found like those of plain HTTP."""
    with serve({"/.git/HEAD": (200, b"ref: refs/heads/main\n", {})}, tls=True) as site:
        record, _records = _run(
            tmp_path,
            "roots: [example.test]\ncidrs: [127.0.0.1/32]\nprobe: {rate_per_host: 1000}\n",
            f"https://app.example.test:{site.port}\n",
        )

    assert record.status == "ok"
    assert set(site.server_names) == {"app.example.test"}
    exposures = json.loads((_attempt(tmp_path) / "exposures.json").read_text(encoding="utf-8"))
    assert [(item["kind"], item["url"]) for item in exposures["exposures"]] == [
        ("git_repository", f"https://app.example.test:{site.port}/.git/HEAD")
    ]


def test_no_review_file_holds_a_secret_the_target_served(tmp_path, local_dns):
    """Observations and exposures keep hashes and redacted evidence, never a served secret value."""
    with _site() as site:
        _run(
            tmp_path,
            "roots: [example.test]\ncidrs: [127.0.0.1/32]\nprobe: {rate_per_host: 1000}\n",
            f"http://app.example.test:{site.port}\n",
        )

    state = tmp_path / "state"
    assert all("hunter2" not in path.read_text(encoding="utf-8") for path in state.rglob("*.json"))


def test_a_review_with_probing_disabled_sends_no_request(tmp_path, local_dns):
    """With probe enabled false the review only classifies assets and contacts nothing."""
    with _site() as site:
        record, _records = _run(
            tmp_path,
            "roots: [example.test]\ncidrs: [127.0.0.1/32]\nprobe: {enabled: false}\n",
            f"http://app.example.test:{site.port}\n",
        )

    assert record.status == "ok"
    assert site.received == []
    assets = json.loads((_attempt(tmp_path) / "assets.json").read_text(encoding="utf-8"))["assets"]
    assert {item["host"]: item["status"] for item in assets} == {
        "app.example.test": "in_scope",
        "example.test": "in_scope",
    }


def test_a_loopback_answer_outside_the_scope_networks_is_refused(tmp_path, local_dns):
    """An in-scope name that resolves to loopback without a scope network for it is refused and not probed."""
    with _site() as site:
        record, _records = _run(tmp_path, "roots: [example.test]\n", f"http://app.example.test:{site.port}\n")

    assert record.status == "ok"
    assert site.received == []
    assets = json.loads((_attempt(tmp_path) / "assets.json").read_text(encoding="utf-8"))["assets"]
    assert {item["status"] for item in assets} == {"refused"}


def test_scope_resolvers_answer_instead_of_the_system_resolver(tmp_path, monkeypatch):
    """With resolvers in the scope the review asks them, not the resolver of the machine it runs on."""
    monkeypatch.setattr("cyberjury.review.surface.run.system_lookup", lambda name: NameAnswer())

    def answer(query: bytes, _transport: str) -> list[bytes]:
        name, kind = question(query)
        return [reply(query, [(name, A, "127.0.0.1")] if kind == A else [])] if kind in {A, AAAA} else []

    with dns_server(answer) as (address, port), _site() as site:
        record, _records = _run(
            tmp_path,
            f"roots: [example.test]\ncidrs: [127.0.0.1/32]\nresolvers: ['{address}:{port}']\n"
            "probe: {rate_per_host: 1000}\n",
            f"http://app.example.test:{site.port}\n",
        )

    assert record.status == "ok"
    assets = json.loads((_attempt(tmp_path) / "assets.json").read_text(encoding="utf-8"))["assets"]
    assert {item["host"]: item["addresses"] for item in assets} == {
        "app.example.test": ["127.0.0.1"],
        "example.test": ["127.0.0.1"],
    }
    assert {host for host, _path in site.received} == {f"app.example.test:{site.port}"}


def test_an_invalid_scope_fails_the_target_stage_with_an_input_error(tmp_path):
    """A scope without roots or networks stops the review before any session or contact."""
    record, records = _run(tmp_path, "exclude: [a.example.test]\n")

    assert record.status == "failed"
    assert record.error.code == "input"
    assert [item["id"] for item in records] == ["config", "target", record.id]
    assert not (tmp_path / "state").exists()
