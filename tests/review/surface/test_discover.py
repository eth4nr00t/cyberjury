"""A response names further paths only through robots.txt rules, sitemap entries, and page links on its own origin."""

from cyberjury.review.surface.discover import discovered_paths
from cyberjury.review.surface.probe import Request, Response

HTML = {"content-type": "text/html; charset=utf-8"}


def _response(path: str, body: bytes, *, headers=None, status: int = 200, redirects=()) -> Response:
    request = Request(scheme="https", host="app.example.com", port=443, address="93.184.215.14", path=path)
    return Response(request=request, status=status, body=body, headers=headers or {}, redirects=redirects)


def test_robots_rules_and_sitemaps_name_paths_up_to_their_first_wildcard():
    """Allow, Disallow, and Sitemap lines name paths, a wildcard rule names its prefix, and other hosts are dropped."""
    body = (
        b"User-agent: *\nDisallow: /backup/\nDisallow: /admin*\nallow: /api/v1/$\n"
        b"Sitemap: https://app.example.com/sitemap-pages.xml\nSitemap: https://cdn.example.net/s.xml\n"
    )

    assert discovered_paths(_response("/robots.txt", body)) == [
        ("/backup/", "robots"),
        ("/admin", "robots"),
        ("/api/v1/", "robots"),
        ("/sitemap-pages.xml", "robots"),
    ]


def test_a_sitemap_names_its_same_origin_locations():
    """Each loc of a sitemap or sitemap index on the same scheme, host, and port names a path."""
    body = (
        b'<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        b"<url><loc>https://app.example.com/pricing</loc></url>"
        b"<url><loc> https://app.example.com/docs/a?b=1&amp;c=2 </loc></url>"
        b"<url><loc>http://app.example.com/plain</loc></url></urlset>"
    )

    assert discovered_paths(_response("/sitemap.xml", body)) == [("/pricing", "sitemap"), ("/docs/a", "sitemap")]


def test_page_links_name_same_origin_pages_but_not_static_files_or_other_origins():
    """Anchor and frame links resolve against the page, drop their query, and skip other origins and static files."""
    body = (
        b'<a href="docs/">Docs</a><a href="/docs/?page=2#top">Next</a><iframe src="/embed"></iframe>'
        b'<a href="https://other.example.com/">x</a><a href="mailto:a@example.com">m</a>'
        b'<a href="/logo.PNG">logo</a><script src="/app.js"></script><a>none</a>'
    )

    assert discovered_paths(_response("/home/", body, headers=HTML)) == [
        ("/home/docs/", "link"),
        ("/docs/", "link"),
        ("/embed", "link"),
    ]


def test_a_path_is_sent_percent_encoded_and_keeps_its_existing_escapes():
    """Non-ASCII characters are encoded so the request can be sent, and an escape already in the path is kept."""
    body = '<a href="/zh-CN/articles/1-简介">a</a><a href="/a%20b/c(d)">b</a>'.encode()

    assert discovered_paths(_response("/", body, headers=HTML)) == [
        ("/zh-CN/articles/1-%E7%AE%80%E4%BB%8B", "link"),
        ("/a%20b/c(d)", "link"),
    ]


def test_links_resolve_against_the_page_a_redirect_reached():
    """A page reached through a redirect resolves its relative links from where it was served."""
    response = _response("/", b'<a href="guide">Guide</a>', headers=HTML, redirects=("/help/",))

    assert discovered_paths(response) == [("/help/guide", "link")]


def test_a_directory_listing_names_no_paths():
    """The files of a listing are not fetched, since the listing itself is the exposure."""
    body = b'<html><head><title>Index of /backup/</title></head><body><a href="db.sql">db.sql</a></body></html>'

    assert discovered_paths(_response("/backup/", body, headers=HTML)) == []


def test_only_a_successful_page_or_document_names_paths():
    """An error page or a body that is neither robots.txt, a sitemap, nor HTML names nothing."""
    link = b'<a href="/admin">admin</a>'

    assert discovered_paths(_response("/", link, headers=HTML, status=404)) == []
    assert discovered_paths(_response("/", link, headers={"content-type": "text/plain"})) == []
    assert discovered_paths(_response("/", b"Disallow: /admin\n")) == []
