"""Local HTTP and DNS servers that answer surface review tests with fixed responses."""

import ipaddress
import select
import socket
import ssl
import struct
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TLS_FIXTURE = Path(__file__).with_name("tls-test.pem")


@dataclass
class Site:
    """Fixed responses by path, and the Host header and path of every request received."""

    pages: dict[str, tuple[int, bytes, dict[str, str]]]
    port: int = 0
    received: list[tuple[str, str]] = field(default_factory=list)
    server_names: list[str | None] = field(default_factory=list)


@contextmanager
def serve(pages: dict[str, tuple[int, bytes, dict[str, str]]], *, tls: bool = False) -> Iterator[Site]:
    """Serve the pages on 127.0.0.1, over TLS with a self-signed certificate when asked, and 404 any other path."""
    site = Site(pages=pages)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            site.received.append((self.headers.get("Host", ""), self.path))
            status, body, headers = site.pages.get(self.path, (404, b"not found", {}))
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    site.port = server.server_address[1]
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(TLS_FIXTURE)
        context.sni_callback = lambda _socket, name, _context: site.server_names.append(name)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield site
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


type Answer = Callable[[bytes, str], list[bytes]]

A, CNAME, AAAA = 1, 5, 28


def question(query: bytes) -> tuple[str, int]:
    """Return the name and record type a DNS query asks for."""
    labels, offset = [], 12
    while query[offset]:
        labels.append(query[offset + 1 : offset + 1 + query[offset]].decode())
        offset += 1 + query[offset]
    return ".".join(labels), struct.unpack_from("!H", query, offset + 1)[0]


def reply(
    query: bytes,
    records: list[tuple[str, int, str]] = (),
    *,
    rcode: int = 0,
    truncated: bool = False,
    ident: int | None = None,
) -> bytes:
    """Build a response to the query whose owner names equal to the question point back at it."""
    name, _kind = question(query)
    end = query.index(b"\x00", 12) + 5
    flags = 0x8180 | rcode | (0x0200 if truncated else 0)
    header = struct.pack(
        "!HHHHHH", ident if ident is not None else struct.unpack_from("!H", query)[0], flags, 1, len(records), 0, 0
    )
    body = b""
    for owner, kind, value in records:
        data = _name(value) if kind == CNAME else ipaddress.ip_address(value).packed
        body += (b"\xc0\x0c" if owner == name else _name(owner)) + struct.pack("!HHIH", kind, 1, 60, len(data)) + data
    return header + query[12:end] + body


def _name(name: str) -> bytes:
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"


@contextmanager
def dns_server(answer: Answer) -> Iterator[tuple[str, int]]:
    """Answer DNS queries over UDP and TCP on one loopback port with the messages the answer function returns."""
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    port = udp.getsockname()[1]
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.bind(("127.0.0.1", port))
    tcp.listen()
    stop = threading.Event()

    def serve_tcp(connection: socket.socket) -> None:
        with connection:
            length = struct.unpack("!H", connection.recv(2))[0]
            query = connection.recv(length)
            for message in answer(query, "tcp"):
                connection.sendall(struct.pack("!H", len(message)) + message)

    def run() -> None:
        while not stop.is_set():
            ready, _, _ = select.select([udp, tcp], [], [], 0.05)
            for sock in ready:
                if sock is udp:
                    query, source = udp.recvfrom(65_535)
                    for message in answer(query, "udp"):
                        udp.sendto(message, source)
                else:
                    serve_tcp(tcp.accept()[0])

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        yield ("127.0.0.1", port)
    finally:
        stop.set()
        thread.join()
        udp.close()
        tcp.close()
