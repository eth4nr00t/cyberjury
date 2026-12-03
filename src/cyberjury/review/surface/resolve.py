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


@dataclass(frozen=True, kw_only=True)
class NameAnswer:
    """The addresses a name resolves to, the CNAME targets it passes through, and whether the last target is missing."""

    addresses: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()
    dangling: bool = False


type Lookup = Callable[[str], NameAnswer]


@dataclass(frozen=True, kw_only=True)
class ResolvedAsset:
    """One asset, its scope status, the addresses a probe may connect to, and the CNAME targets of its name."""

    asset: Asset
    status: str
    addresses: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()
    dangling: bool = False

    def to_dict(self) -> dict[str, object]:
        """Return the asset wire form."""
        return {
            "host": self.asset.host,
            "status": self.status,
            "addresses": list(self.addresses),
            "aliases": list(self.aliases),
            "dangling": self.dangling,
            "endpoints": [f"{scheme}:{port}" for scheme, port in self.asset.endpoints],
            "sources": list(self.asset.sources),
        }


def system_lookup(name: str) -> NameAnswer:
    """Return every address the system resolver answers for a name, or none when the lookup fails."""
    try:
        answers = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return NameAnswer()
    return NameAnswer(addresses=tuple(str(answer[4][0]) for answer in answers))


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
    answer = lookup(asset.host)
    parsed = {parse_address(item) for item in answer.addresses}
    answers = sorted((item for item in parsed if item is not None), key=lambda item: (item.version, int(item)))
    if not parsed or None in parsed:
        status, answers = "unresolved", []
    elif all(scope.address_allowed(item) for item in answers):
        status = "in_scope"
    else:
        status = "refused"
    return ResolvedAsset(
        asset=asset,
        status=status,
        addresses=tuple(str(item) for item in answers),
        aliases=answer.aliases,
        dangling=answer.dangling,
    )


def assets_document(assets: Sequence[ResolvedAsset]) -> dict[str, object]:
    """Return the assets artifact of one attempt."""
    return {"schema": ASSETS_SCHEMA, "assets": [item.to_dict() for item in assets]}
