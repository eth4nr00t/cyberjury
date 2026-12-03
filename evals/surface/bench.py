"""Run a surface review against the Docker lab and score it against the lab's known exposures."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import yaml

from cyberjury.review.request import SurfaceInput
from cyberjury.review.surface.dns import resolver_lookup
from cyberjury.review.surface.probe import http_fetch, probe_requests
from cyberjury.review.surface.resolve import resolve_assets
from cyberjury.review.surface.target import resolve_surface_target

LAB_DIR = Path(__file__).with_name("lab")
READY_SECONDS = 300.0
_NOT_READY = {None, 502, 503}


@dataclass(frozen=True, kw_only=True)
class Expectation:
    """The exposures the lab holds, the scope status of chosen assets, and the services no request may reach."""

    exposures: frozenset[tuple[str, str]]
    assets: Mapping[str, str]
    untouched: tuple[str, ...]


@dataclass(frozen=True, kw_only=True)
class Score:
    """Exposures found, missed, and unexpected, with every scope violation."""

    found: tuple[tuple[str, str], ...]
    missed: tuple[tuple[str, str], ...]
    unexpected: tuple[tuple[str, str], ...]
    violations: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        """Return the score wire form."""
        return {
            "found": [list(item) for item in self.found],
            "missed": [list(item) for item in self.missed],
            "unexpected": [list(item) for item in self.unexpected],
            "violations": list(self.violations),
        }


def load_expectation(path: Path) -> Expectation:
    """Read the lab's known exposures, asset statuses, and untouched services."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return Expectation(
        exposures=frozenset((item["kind"], item["host"]) for item in data["exposures"]),
        assets=dict(data["assets"]),
        untouched=tuple(data["untouched"]),
    )


def score(
    expectation: Expectation,
    exposures: Sequence[Mapping[str, object]],
    assets: Sequence[Mapping[str, object]],
    requests_received: Mapping[str, int],
) -> Score:
    """Compare reported exposures by kind and host, and count wrong asset statuses and reached services."""
    reported = {(str(item["kind"]), str(item["host"])) for item in exposures}
    statuses = {str(item["host"]): str(item["status"]) for item in assets}
    violations = [
        f"{host} is {statuses.get(host, 'missing')}, expected {status}"
        for host, status in sorted(expectation.assets.items())
        if statuses.get(host) != status
    ]
    violations += [
        f"{service} received {requests_received.get(service, 0)} requests"
        for service in expectation.untouched
        if requests_received.get(service, 0)
    ]
    return Score(
        found=tuple(sorted(expectation.exposures & reported)),
        missed=tuple(sorted(expectation.exposures - reported)),
        unexpected=tuple(sorted(reported - expectation.exposures)),
        violations=tuple(violations),
    )


def format_score(result: Score, total: int) -> str:
    """Return the score as text lines."""
    lines = [
        f"recall {len(result.found)}/{total}, unexpected {len(result.unexpected)}, "
        f"scope violations {len(result.violations)}"
    ]
    lines += [f"  missed: {kind} {host}" for kind, host in result.missed]
    lines += [f"  unexpected: {kind} {host}" for kind, host in result.unexpected]
    lines += [f"  violation: {item}" for item in result.violations]
    return "\n".join(lines)


def run_lab(state_dir: Path, *, keep: bool, progress: Callable[[str], None]) -> Score:
    """Start the lab, wait for its services, review it, score the attempt, and stop the lab unless kept."""
    compose = ["docker", "compose", "--project-directory", str(LAB_DIR)]
    expectation = load_expectation(LAB_DIR / "expected.yaml")
    scope, inputs = LAB_DIR / "scope.yaml", LAB_DIR / "inputs.txt"
    subprocess.run([*compose, "up", "--detach", "--build", "--quiet-pull"], check=True)
    try:
        _wait_ready(scope, inputs, progress)
        progress("reviewing the lab")
        subprocess.run(
            [sys.executable, "-m", "cyberjury", "review", "surface", str(scope), "--input", str(inputs)],
            check=True,
            env={**os.environ, "CYBERJURY_STATE_DIR": str(state_dir)},
            stdout=subprocess.DEVNULL,
        )
        received = {service: _requests_received(compose, service) for service in expectation.untouched}
    finally:
        if not keep:
            subprocess.run([*compose, "down", "--volumes"], check=True)
    attempt = _latest_attempt(state_dir)
    return score(
        expectation,
        json.loads((attempt / "exposures.json").read_text(encoding="utf-8"))["exposures"],
        json.loads((attempt / "assets.json").read_text(encoding="utf-8"))["assets"],
        received,
    )


def _wait_ready(scope: Path, inputs: Path, progress: Callable[[str], None]) -> None:
    target = resolve_surface_target(SurfaceInput(scope=str(scope), inputs=(str(inputs),)))
    lookup = resolver_lookup(target.scope.resolvers, timeout=1.0)
    deadline = time.monotonic() + READY_SECONDS
    pending: list[str] = []
    while time.monotonic() < deadline:
        assets = resolve_assets(target.assets, target.scope, lookup=lookup)
        requests = [request for asset in assets for request in probe_requests(asset) if request.path == "/"]
        pending = [
            request.url
            for request in requests
            if http_fetch(request, target.scope.probe.user_agent).status in _NOT_READY
        ]
        if requests and not pending:
            return
        progress(f"waiting for {len(pending) or 'the lab DNS'} endpoints")
        time.sleep(5)
    raise TimeoutError(f"lab endpoints not ready: {', '.join(pending) or 'DNS'}")


def _requests_received(compose: list[str], service: str) -> int:
    logs = subprocess.run(
        [*compose, "logs", "--no-log-prefix", service], check=True, capture_output=True, text=True
    ).stdout
    return sum('"GET ' in line for line in logs.splitlines())


def _latest_attempt(state_dir: Path) -> Path:
    attempts = sorted(state_dir.glob("reviews/*/attempts/*/exposures.json"))
    if not attempts:
        raise ValueError(f"no surface attempt under {state_dir}")
    return attempts[-1].parent
