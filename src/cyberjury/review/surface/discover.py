"""Paths a site itself names: robots.txt rules, sitemap entries, and links in its pages, kept on the same origin."""

from __future__ import annotations

import html
import re
from dataclasses import replace
from html.parser import HTMLParser
from typing import TYPE_CHECKING
from urllib.parse import quote, urljoin, urlsplit

from cyberjury.review.surface.scope import canonical_host

if TYPE_CHECKING:
    from cyberjury.review.surface.probe import Request, Response

DEFAULT_PORTS = {"http": 80, "https": 443}
_ROBOTS_RULE = re.compile(r"\s*(allow|disallow|sitemap)\s*:\s*(\S+)", re.IGNORECASE)
_SITEMAP = re.compile(rb"<(?:urlset|sitemapindex)\b")
_SITEMAP_LOC = re.compile(rb"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
_PATH_CHARACTERS = "/%:@!$&'()*+,;=-._~?"
_LINK_ATTRIBUTES = {"a": "href", "area": "href", "iframe": "src", "frame": "src"}
_STATIC_SUFFIXES = (
    ".css",
    ".js",
    ".mjs",
    ".map",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".avif",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".mp3",
    ".mp4",
    ".webm",
    ".pdf",
)


def same_origin_path(request: Request, reference: str, *, query: bool) -> str | None:
    """Return the path a reference names when it stays on the request's scheme, host, and port, else None."""
    try:
        target = urlsplit(urljoin(request.url, reference.strip()))
        port = target.port or DEFAULT_PORTS.get(target.scheme)
    except ValueError:
        return None
    if target.scheme != request.scheme or port != request.port or target.username is not None:
        return None
    if target.hostname is None or canonical_host(target.hostname) != request.host:
        return None
    path = (target.path or "/") + (f"?{target.query}" if query and target.query else "")
    return request_path(path)


def request_path(path: str) -> str | None:
    """Return an absolute, printable path without whitespace as sent on the wire, other characters percent-encoded."""
    if not path.startswith("/") or not path.isprintable() or any(character.isspace() for character in path):
        return None
    return quote(path, safe=_PATH_CHARACTERS)


def is_page_path(path: str) -> bool:
    """Tell whether a path may hold a page a rule can read, rather than a static asset."""
    return not path.lower().endswith(_STATIC_SUFFIXES)


def discovered_paths(response: Response) -> list[tuple[str, str]]:
    """Return each same-origin page path a response names, in order and once; a directory listing names none."""
    if response.status != 200:
        return []
    base = response.request
    if response.redirects:
        base = replace(base, path=response.redirects[-1])
    found: dict[str, str] = {}
    for reference, kind in _references(response):
        path = same_origin_path(base, reference, query=False)
        if path is not None and is_page_path(path):
            found.setdefault(path, kind)
    return list(found.items())


def _references(response: Response) -> list[tuple[str, str]]:
    body = response.body
    if response.request.path == "/robots.txt" and not response.redirects:
        text = body.decode("utf-8", errors="replace")
        return [
            (_rule_prefix(match.group(2)), "robots")
            for match in map(_ROBOTS_RULE.match, text.splitlines())
            if match is not None
        ]
    if _SITEMAP.search(body[:1024]):
        locations = (match.group(1).decode("utf-8", errors="replace") for match in _SITEMAP_LOC.finditer(body))
        return [(html.unescape(location), "sitemap") for location in locations]
    if "html" in response.headers.get("content-type", "").lower():
        if (response.title or "").startswith("Index of /"):
            return []
        parser = _LinkParser()
        parser.feed(body.decode("utf-8", errors="replace"))
        return [(reference, "link") for reference in parser.references]
    return []


def _rule_prefix(value: str) -> str:
    return re.split(r"[*$]", value, maxsplit=1)[0]


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.references: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        name = _LINK_ATTRIBUTES.get(tag)
        value = dict(attrs).get(name) if name is not None else None
        if value:
            self.references.append(value)
