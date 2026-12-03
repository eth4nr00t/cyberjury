"""Scope decisions for every asset, made against its own DNS answers and never against an input file's verdict."""

from __future__ import annotations

import socket
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from cyberjury.review.surface.scope import Scope, parse_address
from cyberjury.review.surface.target import Asset

ASSETS_SCHEMA = "cyberjury.assets/v1"
_LOOKUP_WORKERS = 16

type Lookup = Callable[[str], tuple[str, ...]]


@dataclass(frozen=True, kw_only=True)
class ResolvedAsset:
    """One asset, its scope status, and the addresses a probe may connect to."""

    asset: Asset
    status: str
    addresses: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """Return the asset wire form."""
        return {
            "host": self.asset.host,
            "status": self.status,
            "addresses": list(self.addresses),
            "endpoints": [f"{scheme}:{port}" for scheme, port in self.asset.endpoints],
            "sources": list(self.asset.sources),
        }


def system_lookup(name: str) -> tuple[str, ...]:
    """Return every address the system resolver answers for a name, or none when the lookup fails."""
    try:
        answers = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return ()
    return tuple(str(answer[4][0]) for answer in answers)


def resolve_assets(assets: Sequence[Asset], scope: Scope, *, lookup: Lookup = system_lookup) -> list[ResolvedAsset]:
    """Decide the scope status of every asset; only an in-scope asset carries addresses to probe."""
    with ThreadPoolExecutor(max_workers=_LOOKUP_WORKERS) as pool:
        return list(pool.map(lambda asset: _resolve(asset, scope, lookup), assets))


def _resolve(asset: Asset, scope: Scope, lookup: Lookup) -> ResolvedAsset:
    address = parse_address(asset.host)
    if address is not None:
        status = scope.address_status(address)
        return ResolvedAsset(asset=asset, status=status, addresses=(asset.host,) if status == "in_scope" else ())
    status = scope.name_status(asset.host)
    if status != "in_scope":
        return ResolvedAsset(asset=asset, status=status)
    parsed = {parse_address(answer) for answer in lookup(asset.host)}
    if not parsed or None in parsed:
        return ResolvedAsset(asset=asset, status="unresolved")
    answers = sorted((item for item in parsed if item is not None), key=lambda item: (item.version, int(item)))
    addresses = tuple(str(item) for item in answers)
    if not all(scope.address_allowed(item) for item in answers):
        return ResolvedAsset(asset=asset, status="refused", addresses=addresses)
    return ResolvedAsset(asset=asset, status="in_scope", addresses=addresses)


def assets_document(assets: Sequence[ResolvedAsset]) -> dict[str, object]:
    """Return the assets artifact of one attempt."""
    return {"schema": ASSETS_SCHEMA, "assets": [item.to_dict() for item in assets]}
