"""The DNS stub client trusts only well-formed answers to its own question and fails closed otherwise."""

from cyberjury.review.surface.dns import resolver_lookup
from tests.review.surface.support import AAAA, CNAME, A, dns_server, question, reply


def _records(query: bytes) -> list[tuple[str, int, str]]:
    name, kind = question(query)
    chain = [(name, CNAME, "edge.cdn.example.net")]
    if kind == A:
        return [*chain, ("edge.cdn.example.net", A, "104.18.18.86"), ("unrelated.example.org", A, "10.0.0.9")]
    return [*chain, ("edge.cdn.example.net", AAAA, "2606:4700::6812:1256")]


def test_addresses_are_read_along_the_cname_chain_only():
    """A and AAAA records of the CNAME target count, and an address of an unrelated owner does not."""
    with dns_server(lambda query, _transport: [reply(query, _records(query))]) as server:
        addresses = resolver_lookup([server])("www.example.com").addresses

    assert addresses == ("104.18.18.86", "2606:4700::6812:1256")


def test_nxdomain_is_a_definitive_empty_answer():
    """A name that does not exist yields no address and the next resolver is not asked."""
    asked = []

    def second(query: bytes, _transport: str) -> list[bytes]:
        asked.append(question(query))
        return [reply(query, _records(query))]

    with (
        dns_server(lambda query, _transport: [reply(query, rcode=3)]) as first,
        dns_server(second) as backup,
    ):
        addresses = resolver_lookup([first, backup])("missing.example.com").addresses

    assert addresses == ()
    assert asked == []


def test_a_failing_resolver_passes_the_question_to_the_next_one():
    """A SERVFAIL answer is not definitive, so the next resolver answers."""
    with (
        dns_server(lambda query, _transport: [reply(query, rcode=2)]) as failing,
        dns_server(lambda query, _transport: [reply(query, _records(query))]) as working,
    ):
        addresses = resolver_lookup([failing, working])("www.example.com").addresses

    assert addresses == ("104.18.18.86", "2606:4700::6812:1256")


def test_a_truncated_answer_is_asked_again_over_tcp():
    """When the UDP answer is truncated the client takes the full answer from TCP."""

    def answer(query: bytes, transport: str) -> list[bytes]:
        if transport == "udp":
            return [reply(query, truncated=True)]
        return [reply(query, _records(query))]

    with dns_server(answer) as server:
        addresses = resolver_lookup([server])("www.example.com").addresses

    assert addresses == ("104.18.18.86", "2606:4700::6812:1256")


def test_an_answer_with_another_transaction_id_is_ignored():
    """A forged answer that does not carry the query's id is dropped and the real answer is used."""

    def answer(query: bytes, _transport: str) -> list[bytes]:
        forged = reply(query, [(question(query)[0], A, "10.6.6.6")], ident=(int.from_bytes(query[:2]) + 1) % 65_536)
        return [forged, reply(query, _records(query))]

    with dns_server(answer) as server:
        addresses = resolver_lookup([server])("www.example.com").addresses

    assert "10.6.6.6" not in addresses
    assert addresses == ("104.18.18.86", "2606:4700::6812:1256")


def test_a_name_pointer_loop_fails_closed():
    """An answer whose owner name points at itself is malformed and yields no address."""

    def answer(query: bytes, _transport: str) -> list[bytes]:
        message = reply(query, [(question(query)[0], A, "104.18.18.86")])
        start = query.index(b"\x00", 12) + 5
        return [message[:start] + b"\xc0" + bytes([start]) + message[start + 2 :]]

    with dns_server(answer) as server:
        assert resolver_lookup([server], timeout=0.3)("www.example.com").addresses == ()


def test_an_unanswered_record_type_fails_the_whole_lookup():
    """Without an AAAA answer the client cannot know every address, so it returns none."""

    def answer(query: bytes, _transport: str) -> list[bytes]:
        return [reply(query, _records(query))] if question(query)[1] == A else []

    with dns_server(answer) as server:
        assert resolver_lookup([server], timeout=0.3)("www.example.com").addresses == ()


def test_a_cname_to_a_missing_name_is_dangling():
    """NXDOMAIN after a CNAME means the target is gone, so the name is dangling and keeps its chain."""

    def answer(query: bytes, _transport: str) -> list[bytes]:
        return [reply(query, [(question(query)[0], CNAME, "gone.cloud.example.net")], rcode=3)]

    with dns_server(answer) as server:
        result = resolver_lookup([server])("app.example.com")

    assert (result.addresses, result.aliases, result.dangling) == ((), ("gone.cloud.example.net",), True)


def test_a_missing_name_without_a_cname_is_not_dangling():
    """A name that itself does not exist points nowhere, so it is not dangling."""
    with dns_server(lambda query, _transport: [reply(query, rcode=3)]) as server:
        result = resolver_lookup([server])("missing.example.com")

    assert (result.aliases, result.dangling) == ((), False)
