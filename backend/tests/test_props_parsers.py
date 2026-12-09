"""
Property-based tests (Hypothesis) for the parsers that read bytes and text
from outside: the strict CBOR decoder of WebAuthn (app/core/cbor.py), WebAuthn
authenticator data, the DER reader of RFC 3161 time-stamps (app/core/rfc3161.py),
policy documents in YAML (app/core/policy_doc.py) and the deep check of HTTP
tool arguments (app/pvp/schema_check.py). Whatever arrives, each answers or
refuses with its own error - never an IndexError, a RecursionError or a 500.
"""

import cbor2
from hypothesis import example, given, strategies as st

from app.core import cbor, policy_doc, rfc3161, webauthn
from app.pvp import schema_check

# --- CBOR -------------------------------------------------------------------

cbor_values = st.recursive(
    st.none() | st.booleans() | st.integers(-(2 ** 64), 2 ** 64 - 1) | st.binary(max_size=40) | st.text(max_size=20),
    lambda inner: st.lists(inner, max_size=5)
    | st.dictionaries(st.integers(-1000, 1000) | st.text(max_size=8), inner, max_size=5),
    max_leaves=25,
)


@given(st.binary(max_size=300))
def test_cbor_refuses_garbage_only_with_its_own_error(data):
    try:
        cbor.loads(data)
    except cbor.CBORError:
        pass


@given(cbor_values)
def test_cbor_reads_what_a_canonical_encoder_writes(value):
    data = cbor2.dumps(value, canonical=True)
    assert cbor.loads(data) == value
    assert cbor.load_prefix(data + b"\x00\x01") == (value, len(data))


@given(cbor_values, st.binary(min_size=1, max_size=4))
def test_cbor_refuses_trailing_bytes(value, extra):
    data = cbor2.dumps(value, canonical=True) + extra
    try:
        cbor.loads(data)
    except cbor.CBORError:
        return
    raise AssertionError("trailing bytes were accepted")


@given(st.integers(0, 23), st.sampled_from([(24, 1), (25, 2), (26, 4), (27, 8)]))
def test_cbor_refuses_a_number_written_longer_than_it_needs(value, form):
    info, size = form
    data = bytes([info]) + value.to_bytes(size, "big")  # major type 0 with a non-minimal length
    try:
        cbor.loads(data)
    except cbor.CBORError:
        return
    raise AssertionError(f"non-minimal encoding {data.hex()} was accepted")


@given(st.binary(max_size=200), st.integers(0, 255))
def test_authenticator_data_refuses_garbage_only_with_its_own_error(tail, flags):
    raw = bytes(32) + bytes([flags]) + bytes(4) + tail
    try:
        webauthn.parse_auth_data(raw)
    except webauthn.WebAuthnError:
        pass


# --- DER (RFC 3161) -----------------------------------------------------------

@given(st.binary(max_size=300))
def test_der_refuses_garbage_only_with_its_own_error(data):
    try:
        nodes = rfc3161.read_all(data)
    except rfc3161.TimestampError:
        return
    assert b"".join(n.raw for n in nodes) == data  # what it read is exactly the input, in order


def _tlv(tag, value):
    n = len(value)
    length = bytes([n]) if n < 128 else bytes([0x80 | 2]) + n.to_bytes(2, "big")
    return bytes([tag]) + length + value


der_trees = st.recursive(
    st.tuples(st.sampled_from([0x02, 0x04, 0x06, 0x0C, 0x18]), st.binary(max_size=200)).map(lambda t: _tlv(*t)),
    lambda inner: st.lists(inner, max_size=4).map(lambda kids: _tlv(0x30, b"".join(kids))),
    max_leaves=12,
)


@given(der_trees)
def test_der_reads_back_what_was_written(data):
    node = rfc3161.read_one(data)
    assert node.raw == data
    if node.constructed:
        assert b"".join(c.raw for c in node.children()) == node.value


# --- policy documents -------------------------------------------------------------

yaml_like = st.text(st.sampled_from(list("abcdefgxyz0123456789 :-[]{},'\"&*!|>#\n\t.%@`?")), max_size=200)


@given(st.text(max_size=300) | yaml_like)
def test_a_policy_document_is_read_or_refused_with_a_policy_error(text):
    try:
        policy_doc.from_yaml(text)
    except policy_doc.PolicyDocError:
        pass


patterns = st.lists(st.from_regex(r"[a-z][a-z0-9.*_-]{0,15}", fullmatch=True), max_size=4, unique=True)
argument_rule = st.fixed_dictionaries({
    "tool": st.from_regex(r"[a-z]{1,6}(\.[a-z*]{1,6})?", fullmatch=True),
    "arg": st.from_regex(r"[a-z]{1,6}(\.[a-z]{1,6})?", fullmatch=True),
    "op": st.just("max"), "value": st.integers(0, 1000),
    "effect": st.sampled_from(["deny", "require_approval"]),
}) | st.fixed_dictionaries({
    "tool": st.just("mail.send"), "arg": st.just("to"), "op": st.just("domain_in"),
    "value": st.lists(st.from_regex(r"[a-z]{1,8}\.[a-z]{2,4}", fullmatch=True), min_size=1, max_size=3),
    "effect": st.just("deny"),
})
policy_docs = st.fixed_dictionaries({}, optional={
    "version": st.just(1),
    "description": st.text(max_size=40),
    "limits": st.fixed_dictionaries({}, optional={"requests_per_minute": st.integers(1, 100_000),
                                                  "max_tokens": st.integers(1, 1_000_000),
                                                  "max_delegation_depth": st.integers(0, 10)}),
    "models": st.fixed_dictionaries({}, optional={"allow": patterns}),
    "providers": st.fixed_dictionaries({}, optional={"allow": patterns}),
    "tools": st.fixed_dictionaries({}, optional={"allow": patterns, "deny": patterns, "require_approval": patterns,
                                                 "arguments": st.lists(argument_rule, max_size=3)}),
})


@given(policy_docs)
@example({"description": "line\x85separator"})  # was read back with a space: YAML folds U+0085
@example({"tools": {"deny": ["shell\u2028run"]}})
def test_a_policy_document_written_as_yaml_reads_back_the_same(doc):
    clean = policy_doc.validate(doc)
    assert policy_doc.from_yaml(policy_doc.to_yaml(clean)) == clean


@given(st.lists(policy_docs, min_size=1, max_size=3), policy_docs,
       st.from_regex(r"[a-z][a-z0-9.]{0,10}", fullmatch=True))
def test_a_lower_level_only_tightens(levels, lower, probe):
    """Adding a level below never raises a limit, allows what was refused,
    drops a deny or an approval, or loses an argument rule."""
    above = [(f"level{i}", policy_doc.validate(d)) for i, d in enumerate(levels)]
    before = policy_doc.Effective(policy_doc.resolve(above))
    after = policy_doc.Effective(policy_doc.resolve(above + [("lower", policy_doc.validate(lower))]))
    for (section, key), (mode, _t, _b) in policy_doc.FIELDS.items():
        name = f"{section}.{key}"
        if mode == "min" and before.limit(name) is not None:
            assert after.limit(name) <= before.limit(name)
        elif mode == "allow" and before.refusing(name, probe) is not None:
            assert after.refusing(name, probe) is not None
        elif mode == "union":
            assert set(map(repr, before.items(name))) <= set(map(repr, after.items(name)))
            if name != "tools.arguments" and before.listed(name, probe) is not None:
                assert after.listed(name, probe) is not None


# --- HTTP tool arguments -------------------------------------------------------------

json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False, allow_infinity=False) | st.text(max_size=10),
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(st.text(max_size=6), inner, max_size=4),
    max_leaves=20,
)
schemas = st.recursive(
    st.fixed_dictionaries({"type": st.sampled_from(["string", "integer", "number", "boolean", "null"])}, optional={
        "minLength": st.integers(0, 5), "maxLength": st.integers(0, 50), "pattern": st.sampled_from(["^a", "[0-9]+", "x$"]),
        "minimum": st.integers(-10, 10), "maximum": st.integers(-10, 100), "enum": st.lists(json_values, max_size=3),
    }),
    lambda inner: st.fixed_dictionaries({"type": st.just("array")}, optional={"items": inner, "maxItems": st.integers(0, 5)})
    | st.fixed_dictionaries({"type": st.just("object")}, optional={
        "properties": st.dictionaries(st.text(max_size=5), inner, max_size=3),
        "required": st.lists(st.text(max_size=5), max_size=2, unique=True),
        "additionalProperties": st.booleans()}),
    max_leaves=8,
)


@given(json_values | schemas, json_values)
def test_checking_arguments_never_raises(schema, value):
    schema_check.schema_problems(schema)
    problems = schema_check.value_problems(schema, value)
    assert isinstance(problems, list) and len(problems) <= schema_check.MAX_PROBLEMS


@given(schemas, json_values)
def test_a_value_is_judged_the_same_on_every_call(schema, value):
    assert schema_check.value_problems(schema, value) == schema_check.value_problems(schema, value)
