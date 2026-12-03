"""The operator scope file: which names and addresses a surface review may contact, and how gently."""

from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from cyberjury import __version__

type Address = ipaddress.IPv4Address | ipaddress.IPv6Address
type Network = ipaddress.IPv4Network | ipaddress.IPv6Network

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_MAX_NAME_LENGTH = 253
_SCOPE_KEYS = {"roots", "cidrs", "exclude", "resolvers", "probe"}
_DNS_PORT = 53
_PROBE_KEYS = {"enabled", "rate_per_host", "max_concurrency", "user_agent"}


class ScopeError(ValueError):
    """The scope file is missing, unreadable, or not a valid scope."""


def canonical_host(text: str) -> str | None:
    """Return the lowercase ASCII host name or compressed address the text names, or None when it names neither."""
    value = text.strip().rstrip(".")
    if not value:
        return None
    address = parse_address(value)
    if address is not None:
        return str(address)
    try:
        name = value.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    labels = name.split(".")
    if len(name) > _MAX_NAME_LENGTH or len(labels) < 2 or not all(_LABEL.fullmatch(label) for label in labels):
        return None
    if labels[-1].isdigit():
        return None
    return name


def parse_address(text: str) -> Address | None:
    """Return the IP address the text spells, with an IPv4-mapped IPv6 address reduced to its IPv4 address."""
    try:
        address = ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _under(name: str, root: str) -> bool:
    return name == root or name.endswith(f".{root}")


@dataclass(frozen=True, kw_only=True)
class ProbePolicy:
    """How a surface review may contact in-scope assets."""

    enabled: bool = True
    rate_per_host: float = 2.0
    max_concurrency: int = 4
    user_agent: str = f"cyberjury/{__version__}"

    def to_dict(self) -> dict[str, object]:
        """Return the probe policy wire form."""
        return {
            "enabled": self.enabled,
            "rate_per_host": self.rate_per_host,
            "max_concurrency": self.max_concurrency,
            "user_agent": self.user_agent,
        }


@dataclass(frozen=True, kw_only=True)
class Scope:
    """The root names, networks, and exclusions that bound every contact a surface review makes."""

    roots: tuple[str, ...]
    cidrs: tuple[Network, ...] = ()
    excluded_names: tuple[str, ...] = ()
    excluded_networks: tuple[Network, ...] = ()
    resolvers: tuple[tuple[str, int], ...] = ()
    probe: ProbePolicy = field(default_factory=ProbePolicy)

    def name_status(self, name: str) -> str:
        """Classify a host name as excluded, out of scope, or in scope before any lookup."""
        if any(_under(name, excluded) for excluded in self.excluded_names):
            return "excluded"
        if not any(_under(name, root) for root in self.roots):
            return "out_of_scope"
        return "in_scope"

    def address_status(self, address: Address) -> str:
        """Classify an address asset as excluded, out of scope, or in scope."""
        if self._excluded_address(address):
            return "excluded"
        return "in_scope" if self._in_cidrs(address) else "out_of_scope"

    def address_allowed(self, address: Address) -> bool:
        """Report whether an in-scope name may be contacted at this address: a scope network or a global address."""
        return not self._excluded_address(address) and (self._in_cidrs(address) or address.is_global)

    def _in_cidrs(self, address: Address) -> bool:
        return any(address.version == network.version and address in network for network in self.cidrs)

    def _excluded_address(self, address: Address) -> bool:
        return any(address.version == network.version and address in network for network in self.excluded_networks)

    def to_dict(self) -> dict[str, object]:
        """Return the canonical scope wire form."""
        return {
            "roots": list(self.roots),
            "cidrs": [str(network) for network in self.cidrs],
            "exclude": [*self.excluded_names, *(str(network) for network in self.excluded_networks)],
            "resolvers": [_endpoint(address, port) for address, port in self.resolvers],
            "probe": self.probe.to_dict(),
        }


def load_scope(path: str | Path) -> Scope:
    """Read and validate one YAML scope file."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ScopeError(f"cannot read the scope file {path}: {exc}") from exc
    try:
        value = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ScopeError(f"the scope file is not valid YAML: {exc}") from exc
    return parse_scope(value)


def parse_scope(value: object) -> Scope:
    """Validate one decoded scope document."""
    if not isinstance(value, dict):
        raise ScopeError("the scope file must hold a mapping")
    unknown = set(value) - _SCOPE_KEYS
    if unknown:
        raise ScopeError(f"the scope file has unknown keys: {sorted(map(str, unknown))}")
    roots = tuple(dict.fromkeys(_root(item) for item in _strings(value, "roots")))
    cidrs = tuple(dict.fromkeys(_network(item, "cidrs") for item in _strings(value, "cidrs")))
    if not roots and not cidrs:
        raise ScopeError("the scope needs at least one root or one cidr")
    names: list[str] = []
    networks: list[Network] = []
    for item in _strings(value, "exclude"):
        if parse_address(item.split("/", 1)[0]) is not None:
            networks.append(_network(item, "exclude"))
        else:
            names.append(_root(item, key="exclude"))
    return Scope(
        roots=roots,
        cidrs=cidrs,
        excluded_names=tuple(dict.fromkeys(names)),
        excluded_networks=tuple(dict.fromkeys(networks)),
        resolvers=tuple(dict.fromkeys(_resolver(item) for item in _strings(value, "resolvers"))),
        probe=_probe(value.get("probe")),
    )


def _strings(value: dict[object, object], key: str) -> list[str]:
    items = value.get(key)
    if items is None:
        return []
    if not isinstance(items, list) or not all(isinstance(item, str) for item in items):
        raise ScopeError(f"scope {key} must be a list of strings")
    return items


def _root(text: str, *, key: str = "roots") -> str:
    name = canonical_host(text)
    if name is None or parse_address(name) is not None:
        raise ScopeError(f"scope {key} entry is not a domain name: {text!r}")
    return name


def _network(text: str, key: str) -> Network:
    try:
        network = ipaddress.ip_network(text.strip(), strict=True)
    except ValueError as exc:
        raise ScopeError(f"scope {key} entry is not a network: {text!r}") from exc
    if isinstance(network, ipaddress.IPv6Network) and network.network_address.ipv4_mapped is not None:
        raise ScopeError(f"scope {key} entry is an IPv4-mapped network, write it as IPv4: {text!r}")
    return network


def _resolver(text: str) -> tuple[str, int]:
    address = parse_address(text.strip())
    if address is not None and not text.strip().startswith("["):
        return str(address), _DNS_PORT
    host, separator, port = text.strip().rpartition(":")
    address = parse_address(host) if separator else None
    if address is None or not port.isascii() or not port.isdigit() or not 0 < int(port) < 65_536:
        raise ScopeError(f"scope resolvers entry is not an address or address:port: {text!r}")
    return str(address), int(port)


def _endpoint(address: str, port: int) -> str:
    host = f"[{address}]" if ":" in address else address
    return f"{host}:{port}"


def _probe(value: object) -> ProbePolicy:
    if value is None:
        return ProbePolicy()
    if not isinstance(value, dict):
        raise ScopeError("scope probe must be a mapping")
    unknown = set(value) - _PROBE_KEYS
    if unknown:
        raise ScopeError(f"scope probe has unknown keys: {sorted(map(str, unknown))}")
    default = ProbePolicy()
    enabled = value.get("enabled", default.enabled)
    rate = value.get("rate_per_host", default.rate_per_host)
    concurrency = value.get("max_concurrency", default.max_concurrency)
    user_agent = value.get("user_agent", default.user_agent)
    if not isinstance(enabled, bool):
        raise ScopeError("scope probe enabled must be true or false")
    if isinstance(rate, bool) or not isinstance(rate, (int, float)) or not math.isfinite(rate) or rate <= 0:
        raise ScopeError("scope probe rate_per_host must be a positive number")
    if isinstance(concurrency, bool) or not isinstance(concurrency, int) or concurrency < 1:
        raise ScopeError("scope probe max_concurrency must be a positive integer")
    if not isinstance(user_agent, str) or not user_agent.strip() or not user_agent.isprintable():
        raise ScopeError("scope probe user_agent must be a nonempty printable string")
    return ProbePolicy(
        enabled=enabled, rate_per_host=float(rate), max_concurrency=concurrency, user_agent=user_agent.strip()
    )
