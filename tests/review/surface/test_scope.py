"""The scope file decides which names and addresses a surface review may contact."""

import ipaddress

import pytest

from cyberjury.review.surface.scope import ProbePolicy, ScopeError, canonical_host, load_scope, parse_scope


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("API.Example.COM.", "api.example.com"),
        ("bücher.example", "xn--bcher-kva.example"),
        ("::ffff:203.0.113.7", "203.0.113.7"),
        ("[2001:db8::1]", "2001:db8::1"),
        ("*.example.com", None),
        ("localhost", None),
        ("_dmarc.example.com", None),
        ("a..example.com", None),
        ("127.1", None),
        ("", None),
    ],
)
def test_host_names_are_canonical_or_rejected(text, expected):
    """A host is lowercase ASCII or a compressed address, and wildcards, single labels, and numeric TLDs are no host."""
    assert canonical_host(text) == expected


@pytest.mark.parametrize(
    ("name", "status"),
    [
        ("example.com", "in_scope"),
        ("api.example.com", "in_scope"),
        ("badexample.com", "out_of_scope"),
        ("example.com.evil.net", "out_of_scope"),
        ("status.example.com", "excluded"),
        ("eu.status.example.com", "excluded"),
    ],
)
def test_names_match_roots_and_exclusions_on_label_boundaries(name, status):
    """A root covers itself and its subdomains only, and an exclusion removes a name and its subdomains."""
    scope = parse_scope({"roots": ["example.com"], "exclude": ["status.example.com"]})

    assert scope.name_status(name) == status


@pytest.mark.parametrize(
    ("address", "allowed"),
    [
        ("93.184.215.14", True),
        ("2606:2800:21f:cb07:6820:80da:af6b:8b2c", True),
        ("10.0.0.5", True),
        ("10.0.0.6", False),
        ("192.168.1.1", False),
        ("127.0.0.1", False),
        ("169.254.169.254", False),
        ("fd00::1", False),
        ("203.0.113.9", False),
    ],
)
def test_an_in_scope_name_may_reach_only_global_or_scope_network_addresses(address, allowed):
    """Private, loopback, link-local, and documentation addresses need a scope network, and exclusions always win."""
    scope = parse_scope({"roots": ["example.com"], "cidrs": ["10.0.0.0/29"], "exclude": ["10.0.0.6/32"]})

    assert scope.address_allowed(ipaddress.ip_address(address)) is allowed


@pytest.mark.parametrize(
    ("address", "status"),
    [("203.0.113.5", "in_scope"), ("203.0.113.6", "excluded"), ("198.51.100.1", "out_of_scope")],
)
def test_an_address_asset_is_in_scope_only_inside_a_scope_network(address, status):
    """An address named directly must sit in a scope network, and a global address outside every network does not."""
    scope = parse_scope({"cidrs": ["203.0.113.0/24"], "exclude": ["203.0.113.6"]})

    assert scope.address_status(ipaddress.ip_address(address)) == status


@pytest.mark.parametrize(
    "value",
    [
        ["example.com"],
        {"domains": ["example.com"]},
        {"roots": []},
        {"roots": "example.com"},
        {"roots": ["203.0.113.5"]},
        {"roots": ["*.example.com"]},
        {"cidrs": ["203.0.113.5/24"]},
        {"cidrs": ["::ffff:203.0.113.0/120"]},
        {"roots": ["example.com"], "probe": {"rate": 1}},
        {"roots": ["example.com"], "probe": {"rate_per_host": 0}},
        {"roots": ["example.com"], "probe": {"rate_per_host": float("inf")}},
        {"roots": ["example.com"], "probe": {"max_concurrency": True}},
        {"roots": ["example.com"], "probe": {"enabled": "yes"}},
        {"roots": ["example.com"], "probe": {"user_agent": "a\nb"}},
    ],
)
def test_an_invalid_scope_is_refused(value):
    """Unknown keys, an empty scope, malformed roots or networks, and invalid probe values are scope errors."""
    with pytest.raises(ScopeError):
        parse_scope(value)


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ("1.1.1.1", "1.1.1.1:53"),
        ("127.0.0.1:5353", "127.0.0.1:5353"),
        ("2606:4700:4700::1111", "[2606:4700:4700::1111]:53"),
        ("[2606:4700:4700::1111]:853", "[2606:4700:4700::1111]:853"),
    ],
)
def test_resolvers_are_addresses_with_an_optional_port(entry, expected):
    """A resolver is an address on port 53 unless it names another port, and IPv6 with a port is bracketed."""
    assert parse_scope({"roots": ["example.com"], "resolvers": [entry]}).to_dict()["resolvers"] == [expected]


@pytest.mark.parametrize("entry", ["dns.google", "1.1.1.1:0", "1.1.1.1:70000", "[::1]", "2606:4700::1111:53x"])
def test_a_resolver_that_is_not_an_address_is_refused(entry):
    """Resolvers are given by address, so the review never needs another resolver to find its resolver."""
    with pytest.raises(ScopeError):
        parse_scope({"roots": ["example.com"], "resolvers": [entry]})


def test_the_probe_policy_defaults_to_gentle_enabled_probing():
    """Without a probe section the review probes two requests per second per host and four hosts at a time."""
    scope = parse_scope({"roots": ["example.com"]})

    assert scope.probe == ProbePolicy()
    assert (scope.probe.enabled, scope.probe.rate_per_host, scope.probe.max_concurrency) == (True, 2.0, 4)


def test_the_scope_file_is_read_as_yaml(tmp_path):
    """A YAML scope file yields its roots, networks, exclusions, and probe policy in canonical form."""
    path = tmp_path / "scope.yaml"
    path.write_text(
        "roots: [Example.com]\ncidrs: [203.0.113.0/24]\nexclude: [status.example.com, 203.0.113.6]\n"
        "resolvers: [1.1.1.1]\n"
        "probe: {enabled: false, rate_per_host: 1, max_concurrency: 2, user_agent: scanner}\n",
        encoding="utf-8",
    )

    assert load_scope(path).to_dict() == {
        "roots": ["example.com"],
        "cidrs": ["203.0.113.0/24"],
        "exclude": ["status.example.com", "203.0.113.6/32"],
        "resolvers": ["1.1.1.1:53"],
        "probe": {"enabled": False, "rate_per_host": 1.0, "max_concurrency": 2, "user_agent": "scanner"},
    }


@pytest.mark.parametrize("text", [None, "roots: [example.com\n"])
def test_a_missing_or_malformed_scope_file_is_a_scope_error(tmp_path, text):
    """A scope file that cannot be read or parsed fails before anything is contacted."""
    path = tmp_path / "scope.yaml"
    if text is not None:
        path.write_text(text, encoding="utf-8")

    with pytest.raises(ScopeError):
        load_scope(path)
