"""Every asset's scope status comes from the scope and its own DNS answers."""

from cyberjury.review.surface.resolve import NameAnswer, resolve_assets
from cyberjury.review.surface.scope import parse_scope
from cyberjury.review.surface.target import DEFAULT_ENDPOINTS, Asset

SCOPE = parse_scope({"roots": ["example.com"], "cidrs": ["203.0.113.0/24"], "exclude": ["status.example.com"]})


def _asset(host: str) -> Asset:
    return Asset(host=host, endpoints=DEFAULT_ENDPOINTS, sources=("scope",))


def _statuses(answers: dict[str, tuple[str, ...]], *hosts: str) -> dict[str, tuple[str, tuple[str, ...]]]:
    resolved = resolve_assets(
        [_asset(host) for host in hosts], SCOPE, lookup=lambda name: NameAnswer(addresses=answers.get(name, ()))
    )
    return {item.asset.host: (item.status, item.addresses) for item in resolved}


def test_names_outside_the_scope_are_never_looked_up():
    """Out-of-scope and excluded names get their status without a DNS query."""
    queried = []

    def lookup(name: str) -> NameAnswer:
        queried.append(name)
        return NameAnswer(addresses=("93.184.215.14",))

    resolved = resolve_assets([_asset("example.net"), _asset("status.example.com")], SCOPE, lookup=lookup)

    assert [item.status for item in resolved] == ["out_of_scope", "excluded"]
    assert queried == []


def test_a_name_without_usable_answers_is_unresolved():
    """A failed lookup or an answer that is not an address fails closed."""
    assert _statuses({"b.example.com": ("not-an-address",)}, "a.example.com", "b.example.com") == {
        "a.example.com": ("unresolved", ()),
        "b.example.com": ("unresolved", ()),
    }


def test_one_disallowed_answer_refuses_the_whole_name():
    """A name answering a public and a private address is refused, and keeps its answers for the operator."""
    assert _statuses({"a.example.com": ("93.184.215.14", "10.0.0.1")}, "a.example.com") == {
        "a.example.com": ("refused", ("10.0.0.1", "93.184.215.14")),
    }


def test_a_name_whose_answers_are_all_allowed_is_in_scope_with_sorted_addresses():
    """Every answer is checked, and the probe addresses list IPv4 before IPv6 in numeric order."""
    answers = {"a.example.com": ("2606:2800:21f:cb07:6820:80da:af6b:8b2c", "203.0.113.9", "93.184.215.14")}

    assert _statuses(answers, "a.example.com") == {
        "a.example.com": ("in_scope", ("93.184.215.14", "203.0.113.9", "2606:2800:21f:cb07:6820:80da:af6b:8b2c")),
    }


def test_an_address_asset_is_judged_by_the_scope_networks_without_a_lookup():
    """An address inside a scope network is in scope, and a global address outside every network is not."""
    assert _statuses({}, "203.0.113.5", "93.184.215.14") == {
        "203.0.113.5": ("in_scope", ("203.0.113.5",)),
        "93.184.215.14": ("out_of_scope", ()),
    }


def test_the_cname_targets_of_a_name_are_kept_whether_it_resolves_or_not():
    """A dangling name stays unresolved and still records the CNAME targets that led nowhere."""
    answer = NameAnswer(aliases=("gone.example.net",), dangling=True)

    [resolved] = resolve_assets([_asset("a.example.com")], SCOPE, lookup=lambda name: answer)

    assert (resolved.status, resolved.aliases, resolved.dangling) == ("unresolved", ("gone.example.net",), True)
