"""A minimal DNS stub client that asks chosen recursive resolvers for the A and AAAA records of a name."""

from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import time
from collections.abc import Callable, Sequence

from cyberjury.review.surface.resolve import NameAnswer

type Resolver = tuple[str, int]
type Record = tuple[str, int, str]

QUERY_TIMEOUT_SECONDS = 3.0
_A, _CNAME, _AAAA, _IN = 1, 5, 28, 1
_ADDRESS_LENGTHS = {_A: 4, _AAAA: 16}
_RESPONSE, _TRUNCATED, _RECURSION_DESIRED = 0x8000, 0x0200, 0x0100
_NOERROR, _NXDOMAIN = 0, 3
_MAX_POINTERS = 32
_MAX_CHAIN = 16
_HEADER = struct.Struct("!HHHHHH")
_RECORD = struct.Struct("!HHIH")


class _Malformed(ValueError):
    pass


def resolver_lookup(
    resolvers: Sequence[Resolver], *, timeout: float = QUERY_TIMEOUT_SECONDS
) -> Callable[[str], NameAnswer]:
    """Return a lookup that asks the resolvers in order and fails closed unless A and AAAA were both answered."""

    def lookup(name: str) -> NameAnswer:
        found: list[str] = []
        aliases: tuple[str, ...] = ()
        dangling = False
        for record_type in (_A, _AAAA):
            answer = _ask(name, record_type, resolvers, timeout)
            if answer is None:
                return NameAnswer()
            code, records = answer
            chain = _chain(records, name)
            owners = set(chain)
            found.extend(value for owner, kind, value in records if kind == record_type and owner in owners)
            if record_type == _A:
                aliases, dangling = tuple(chain[1:]), code == _NXDOMAIN and len(chain) > 1
        return NameAnswer(addresses=tuple(found), aliases=aliases, dangling=dangling)

    return lookup


def _ask(name: str, record_type: int, resolvers: Sequence[Resolver], timeout: float) -> tuple[int, list[Record]] | None:
    for resolver in resolvers:
        try:
            code, records = _exchange(name, record_type, resolver, timeout)
        except (OSError, _Malformed):
            continue
        if code in {_NOERROR, _NXDOMAIN}:
            return code, records
    return None


def _exchange(name: str, record_type: int, resolver: Resolver, timeout: float) -> tuple[int, list[Record]]:
    ident = secrets.randbits(16)
    query = _query(ident, name, record_type)
    family = socket.AF_INET6 if ipaddress.ip_address(resolver[0]).version == 6 else socket.AF_INET
    deadline = time.monotonic() + timeout
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        udp.connect(resolver)
        udp.send(query)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("the resolver did not answer")
            udp.settimeout(remaining)
            message = udp.recv(65_535)
            try:
                flags, records = _parse(message, ident, name, record_type)
            except _Malformed:
                continue
            break
    if flags & _TRUNCATED:
        flags, records = _parse(_tcp_exchange(query, resolver, timeout), ident, name, record_type)
    return flags & 0x000F, records


def _tcp_exchange(query: bytes, resolver: Resolver, timeout: float) -> bytes:
    with socket.create_connection(resolver, timeout=timeout) as tcp:
        tcp.sendall(struct.pack("!H", len(query)) + query)
        length = struct.unpack("!H", _receive(tcp, 2))[0]
        return _receive(tcp, length)


def _receive(stream: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            raise _Malformed("the resolver closed the connection early")
        data += chunk
    return data


def _query(ident: int, name: str, record_type: int) -> bytes:
    return (
        _HEADER.pack(ident, _RECURSION_DESIRED, 1, 0, 0, 0) + _encode_name(name) + struct.pack("!HH", record_type, _IN)
    )


def _encode_name(name: str) -> bytes:
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\x00"


def _parse(message: bytes, ident: int, name: str, record_type: int) -> tuple[int, list[Record]]:
    if len(message) < _HEADER.size:
        raise _Malformed("the answer is shorter than a header")
    answer_ident, flags, questions, answers, _authority, _additional = _HEADER.unpack_from(message)
    if answer_ident != ident or not flags & _RESPONSE or (flags >> 11) & 0xF or questions != 1:
        raise _Malformed("the answer does not respond to this query")
    asked, offset = _read_name(message, _HEADER.size)
    if asked != name or message[offset : offset + 4] != struct.pack("!HH", record_type, _IN):
        raise _Malformed("the answer echoes another question")
    offset += 4
    records = []
    for _ in range(answers):
        owner, offset = _read_name(message, offset)
        if offset + _RECORD.size > len(message):
            raise _Malformed("an answer record is cut short")
        kind, record_class, _ttl, length = _RECORD.unpack_from(message, offset)
        start = offset + _RECORD.size
        offset = start + length
        if offset > len(message):
            raise _Malformed("an answer record overruns the message")
        if record_class != _IN:
            continue
        if kind == _CNAME:
            records.append((owner, kind, _read_name(message, start)[0]))
        elif _ADDRESS_LENGTHS.get(kind) == length:
            records.append((owner, kind, str(ipaddress.ip_address(message[start:offset]))))
    return flags, records


def _read_name(message: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    end: int | None = None
    pointers = 0
    while True:
        if offset >= len(message):
            raise _Malformed("a name runs past the message")
        length = message[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(message) or pointers >= _MAX_POINTERS:
                raise _Malformed("a name pointer is cut short or loops")
            end = offset + 2 if end is None else end
            pointers += 1
            offset = ((length & 0x3F) << 8) | message[offset + 1]
            continue
        if length & 0xC0:
            raise _Malformed("a name uses a reserved label type")
        offset += 1
        if length == 0:
            break
        label = message[offset : offset + length]
        if len(label) != length:
            raise _Malformed("a name label is cut short")
        labels.append(label.decode("latin-1").lower())
        offset += length
    return ".".join(labels), offset if end is None else end


def _chain(records: list[Record], name: str) -> list[str]:
    targets: dict[str, str] = {}
    for owner, kind, value in records:
        if kind == _CNAME:
            targets.setdefault(owner, value)
    chain = [name]
    while chain[-1] in targets and len(chain) < _MAX_CHAIN and targets[chain[-1]] not in chain:
        chain.append(targets[chain[-1]])
    return chain
