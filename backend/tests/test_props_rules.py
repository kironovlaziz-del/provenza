"""
Property-based tests (Hypothesis) for what decides a call: argument rules
(app/services/argument_rules.py), hidden text in tool definitions
(app/pvp/hidden_text.py), the egress proxy's path checks (app/pvp/egress_proxy.py)
and which addresses the server may connect to (app/core/outbound.py). Each
property is a promise the docs make, tried on inputs nobody wrote by hand.
"""

import ipaddress
import posixpath

from hypothesis import given, strategies as st

from app.core import outbound
from app.pvp import egress_proxy, hidden_text
from app.services.argument_rules import evaluate_argument_rules, validate_argument_rules

label = st.from_regex(r"[a-z0-9]([a-z0-9-]{0,8}[a-z0-9])?", fullmatch=True)
domain = st.lists(label, min_size=2, max_size=4).map(".".join)
local = st.from_regex(r"[a-z0-9._%+-]{1,10}", fullmatch=True)
address = st.builds(lambda l, d: f"{l}@{d}", local, domain)
display = st.builds(lambda name, a: f"{name} <{a}>", st.from_regex(r"[A-Za-z]{1,8}", fullmatch=True), address)
separator = st.sampled_from([",", ", ", ";", "; ", " ", "\n"])


def _verdict(rule, tool, data):
    return evaluate_argument_rules([rule], tool, data)[0]


@given(st.lists(domain, min_size=1, max_size=3), st.lists(address | display, min_size=1, max_size=5), separator)
def test_domain_in_allows_a_value_only_when_every_address_is_allowed(allowed, recipients, sep):
    rule = {"tool": "mail.send", "arg": "to", "op": "domain_in", "value": allowed}
    validate_argument_rules([rule])

    def ok(r):
        d = r.rstrip(">").rsplit("@", 1)[1]
        return any(d == a or d.endswith("." + a) for a in allowed)

    expected = "ok" if all(ok(r) for r in recipients) else "deny"
    assert _verdict(rule, "mail.send", {"to": sep.join(recipients)}) == expected
    assert _verdict(rule, "mail.send", {"to": recipients}) == expected


@given(st.lists(domain, min_size=1, max_size=3), st.text(max_size=60))
def test_domain_in_never_allows_text_without_an_allowed_address(allowed, text):
    rule = {"tool": "mail.send", "arg": "to", "op": "domain_in", "value": allowed}
    if _verdict(rule, "mail.send", {"to": text}) == "ok":
        assert "@" in text
        for part in text.split("@")[1:]:
            d = ""
            for ch in part:
                if ch.isspace() or ch in ",;<>\"'()@":
                    break
                d += ch
            d = d.rstrip(".").lower()
            assert any(d == a or d.endswith("." + a) for a in allowed)


segment = st.from_regex(r"[a-zA-Z0-9_.-]{1,6}", fullmatch=True) | st.sampled_from(["..", ".", ""])
paths = st.lists(segment, min_size=1, max_size=6).map(lambda parts: "/" + "/".join(parts))
folders = st.lists(st.from_regex(r"[a-z0-9]{1,5}", fullmatch=True), min_size=1, max_size=3).map(lambda p: "/" + "/".join(p))


@given(folders, st.booleans(), st.sampled_from(["", "/", "x", "2/", "-old/", "/../", "/a/../../", "/./"]), paths | st.just(""))
def test_starts_with_allows_only_the_folder_and_what_is_inside_it(folder, slash, joint, tail):
    path = folder + joint + tail.lstrip("/") if joint.endswith("/") else folder + joint + tail
    rule = {"tool": "files.read", "arg": "path", "op": "starts_with", "value": [folder + "/" if slash else folder]}
    validate_argument_rules([rule])
    where = posixpath.normpath(path)
    inside = where == folder or where.startswith(folder + "/")
    assert (_verdict(rule, "files.read", {"path": path}) == "ok") == inside


@given(st.sampled_from(["max", "min"]), st.integers(-1000, 1000),
       st.one_of(st.integers(), st.floats(), st.text(max_size=8), st.booleans(), st.none(), st.lists(st.integers(), max_size=3)))
def test_a_number_limit_holds_only_for_numbers_within_it(op, limit, value):
    rule = {"tool": "t", "arg": "x", "op": op, "value": limit}
    if _verdict(rule, "t", {"x": value}) == "ok":
        for item in value if isinstance(value, list) else [value]:
            assert not isinstance(item, bool)
            n = float(item)
            assert (n <= limit) if op == "max" else (n >= limit)


@given(st.from_regex(r"[a-z_]{1,6}(\.[a-z_]{1,6}){0,2}", fullmatch=True),
       st.dictionaries(st.from_regex(r"[A-Z0-9]{1,5}", fullmatch=True), st.text(max_size=5), max_size=4))
def test_a_missing_argument_never_passes(arg, data):
    # the data's keys are upper case or digits, the argument's lower case: it is never there
    for op, value in (("equals", "x"), ("not_in", ["x"]), ("max", 1), ("not_matches", "x"), ("starts_with", "/")):
        assert _verdict({"tool": "t", "arg": arg, "op": op, "value": value}, "t", data) == "deny"


# --- hidden text ------------------------------------------------------------------

REFUSING = [chr(0xE0041), "‮", "\x1b", chr(0xE0100)]
CONFIRMING = ["​", "⁠", ""]
plain = st.text(st.characters(categories=("L", "N", "P", "Zs")), max_size=12)
confirming = st.builds(lambda a, c, b: a + c + b, plain, st.sampled_from(CONFIRMING), plain)
definitions = st.recursive(
    plain | confirming,
    lambda inner: st.lists(inner, max_size=6) | st.dictionaries(plain, inner, max_size=6),
    max_leaves=80,
) | st.lists(confirming, min_size=hidden_text.MAX_FINDINGS, max_size=hidden_text.MAX_FINDINGS + 20)  # more findings than the list keeps


@given(definitions, st.sampled_from(REFUSING), st.data())
def test_one_refusing_character_anywhere_refuses_the_definition(definition, bad, data):
    """However many other findings there are, and wherever it is."""
    path = data.draw(st.lists(st.text(max_size=4), max_size=3))
    planted = node = {"d": definition}
    for key in path:
        node[key] = {}
        node = node[key]
    node["x"] = "text" + bad
    found = hidden_text.scan(planted)
    assert len(found) <= hidden_text.MAX_FINDINGS
    assert hidden_text.level(found) == "refuse"
    assert not hidden_text.servable(planted)


@given(definitions)
def test_what_a_definition_is_judged_does_not_depend_on_the_list_limit(definition):
    found = hidden_text.scan(definition)
    assert len(found) <= hidden_text.MAX_FINDINGS
    assert hidden_text.level(found) in ("clean", "confirm")


@given(st.recursive(st.none() | st.booleans() | st.integers() | st.floats() | st.text(),
                    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(st.text(max_size=4), inner, max_size=4),
                    max_leaves=30))
def test_scanning_never_raises(value):
    hidden_text.summary(hidden_text.scan(value))


# --- egress proxy paths ---------------------------------------------------------------

@given(st.text(st.sampled_from(list("/.%2eEfF5cCa\\")), max_size=30))
def test_a_forwarded_path_has_no_dot_segment_in_any_spelling(path):
    from urllib.parse import unquote

    if egress_proxy.path_problem(path) is None:
        assert path.startswith("/")
        for seg in path.split("/"):
            assert unquote(seg) not in (".", "..")
            assert "/" not in unquote(seg) and "\\" not in unquote(seg)


@given(folders, st.from_regex(r"[a-z0-9._-]{1,6}", fullmatch=True), paths)
def test_a_route_prefix_is_a_whole_folder(prefix, more, rest):
    assert egress_proxy.prefix_allows(prefix, [prefix])
    assert egress_proxy.prefix_allows(prefix + rest, [prefix])        # rest starts with "/"
    assert not egress_proxy.prefix_allows(prefix + more, [prefix])     # /api is not /apix
    assert not egress_proxy.prefix_allows(prefix + more + rest, [prefix + "/"])


# --- outbound addresses -----------------------------------------------------------------

private_v4 = st.sampled_from(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
                              "100.64.0.0/10", "0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4"]).flatmap(
    lambda net: st.integers(0, ipaddress.ip_network(net).num_addresses - 1).map(
        lambda i: ipaddress.ip_network(net)[i]))


@given(private_v4, st.integers(0, 2 ** 80 - 1), st.integers(0, 2 ** 32 - 1))
def test_a_private_ipv4_address_is_refused_however_ipv6_wraps_it(v4, low_bits, server):
    n = int(v4)
    wrapped = [
        v4,
        ipaddress.IPv6Address((0xFFFF << 32) | n),                                   # ::ffff:a.b.c.d
        ipaddress.IPv6Address(n),                                                     # ::a.b.c.d
        ipaddress.IPv6Address((0x2002 << 112) | (n << 80) | low_bits),                # 6to4
        ipaddress.IPv6Address((0x0064FF9B << 96) | n),                                # NAT64
        ipaddress.IPv6Address((0x0064FF9B0001 << 80) | ((low_bits & 0xFFFF) << 32) | n),
        ipaddress.IPv6Address((0x20010000 << 96) | (server << 64) | (n ^ 0xFFFFFFFF)),  # Teredo client
    ]
    for ip in wrapped:
        assert not outbound.ip_allowed(ip), ip
