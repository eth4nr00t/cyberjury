"""The resolved surface target: its scope, its input files, and the assets they name."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from cyberjury.canonical import canonical_sha256
from cyberjury.review.request import SurfaceInput
from cyberjury.review.session import TargetDocument
from cyberjury.review.surface.discover import DEFAULT_PORTS, is_page_path, request_path
from cyberjury.review.surface.scope import Scope, canonical_host, load_scope, parse_address

TARGET_SCHEMA = "cyberjury.target/v1"
DEFAULT_ENDPOINTS = (("http", 80), ("https", 443))
type Endpoint = tuple[str, int]
type Entry = tuple[str, tuple[Endpoint, ...], tuple[tuple[str, int, str], ...]]


class SurfaceInputError(ValueError):
    """A discovery input file cannot be read."""


@dataclass(frozen=True, kw_only=True)
class Asset:
    """One host to review, the HTTP endpoints to probe on it, the URL paths its inputs name, and where it came from."""

    host: str
    endpoints: tuple[Endpoint, ...]
    sources: tuple[str, ...]
    paths: tuple[tuple[str, int, str], ...] = ()


@dataclass(frozen=True, kw_only=True)
class InputFile:
    """One discovery input file as read: its format, content hash, and entry counts."""

    path: str
    format: str
    sha256: str
    size_bytes: int
    entries: int
    invalid: int

    def to_dict(self) -> dict[str, object]:
        """Return the input file wire form."""
        return {
            "path": self.path,
            "format": self.format,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "entries": self.entries,
            "invalid": self.invalid,
        }


@dataclass(frozen=True, kw_only=True)
class SurfaceTarget:
    """The scope a surface review runs under and the assets its inputs name."""

    scope_path: str
    scope: Scope
    inputs: tuple[InputFile, ...]
    assets: tuple[Asset, ...]

    @property
    def invalid(self) -> int:
        """Count the input entries that named no valid host or URL."""
        return sum(item.invalid for item in self.inputs)

    def document(self) -> TargetDocument:
        """Return the target artifact this review writes into its session."""
        semantic = {
            "kind": "surface",
            "scope_path": self.scope_path,
            "scope": self.scope.to_dict(),
            "inputs": [item.to_dict() for item in self.inputs],
        }
        value = {"schema": TARGET_SCHEMA, **semantic, "target_sha256": canonical_sha256(semantic)}
        return TargetDocument(name="target/target.json", value=value, per_attempt=False)


def resolve_surface_target(surface: SurfaceInput) -> SurfaceTarget:
    """Read the scope file and every input file into the assets a surface review covers."""
    scope = load_scope(surface.scope)
    endpoints: dict[str, set[Endpoint]] = {}
    paths: dict[str, set[tuple[str, int, str]]] = {}
    sources: dict[str, set[str]] = {}

    def add(entry: Entry, source: str) -> None:
        host, found, named = entry
        endpoints.setdefault(host, set()).update(found)
        paths.setdefault(host, set()).update(named)
        sources.setdefault(host, set()).add(source)

    for root in scope.roots:
        add((root, DEFAULT_ENDPOINTS, ()), "scope")
    inputs = []
    for path in surface.inputs:
        item, entries = _read_input(path)
        inputs.append(item)
        for entry in entries:
            add(entry, path)
    assets = tuple(
        Asset(
            host=host,
            endpoints=tuple(sorted(endpoints[host])),
            sources=tuple(sorted(sources[host])),
            paths=tuple(sorted(paths[host])),
        )
        for host in sorted(endpoints)
    )
    return SurfaceTarget(scope_path=surface.scope, scope=scope, inputs=tuple(inputs), assets=assets)


def _read_input(path: str) -> tuple[InputFile, list[Entry]]:
    try:
        data = Path(path).read_bytes()
        text = data.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise SurfaceInputError(f"cannot read the input file {path}: {exc}") from exc
    lines = [line.strip() for line in text.splitlines()]
    lines = [line for line in lines if line and not line.startswith("#")]
    is_jsonl = bool(lines) and lines[0].startswith("{")
    parsed = [_json_entry(line) if is_jsonl else _text_entry(line) for line in lines]
    entries = [entry for entry in parsed if entry is not None]
    item = InputFile(
        path=path,
        format="jsonl" if is_jsonl else "text",
        sha256=hashlib.sha256(data).hexdigest(),
        size_bytes=len(data),
        entries=len(lines),
        invalid=len(lines) - len(entries),
    )
    return item, entries


def _json_entry(line: str) -> Entry | None:
    try:
        value = json.loads(line)
    except ValueError:
        return None
    if not isinstance(value, dict):
        return None
    url = value.get("url")
    if isinstance(url, str):
        return _url_entry(url)
    host = value.get("host")
    return _text_entry(host) if isinstance(host, str) else None


def _text_entry(text: str) -> Entry | None:
    if "://" in text:
        return _url_entry(text)
    if parse_address(text) is not None:
        host = canonical_host(text)
        return (host, DEFAULT_ENDPOINTS, ()) if host is not None else None
    try:
        parts = urlsplit(f"//{text}")
        port = parts.port
    except ValueError:
        return None
    host = canonical_host(parts.hostname or "")
    if host is None or port == 0 or parts.username is not None or parts.path or parts.query or parts.fragment:
        return None
    if port is None:
        return host, DEFAULT_ENDPOINTS, ()
    return host, (("http", port), ("https", port)), ()


def _url_entry(text: str) -> Entry | None:
    try:
        parts = urlsplit(text.strip())
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        return None
    host = canonical_host(parts.hostname or "")
    if host is None or port == 0:
        return None
    endpoint = (scheme, port or DEFAULT_PORTS[scheme])
    path = request_path(parts.path)
    if path is not None and path != "/" and is_page_path(path):
        return host, (endpoint,), ((*endpoint, path),)
    return host, (endpoint,), ()
