"""
Property-based tests (Hypothesis) for the forms that get signed and hashed:
Provenza's canonical JSON (app/core/agent_signing.py), RFC 8785 JCS for the
TRACE export (app/pvp/jcs.py), and Ed25519 signing over them. Every SDK and
enforcement point reproduces these bytes (sdk/testdata/canonical-vectors.json),
so they must be a pure function of the value.
"""

import base64
import json

from hypothesis import assume, given, strategies as st

from app.core import agent_signing
from app.pvp import jcs

# JSON values as a client sends them: no floats here (agents sign integers),
# floats on their own below
scalars = st.none() | st.booleans() | st.integers(-(2 ** 63), 2 ** 63) | st.text(max_size=20)
json_values = st.recursive(
    scalars,
    lambda inner: st.lists(inner, max_size=5) | st.dictionaries(st.text(max_size=10), inner, max_size=5),
    max_leaves=30,
)
finite_floats = st.floats(allow_nan=False, allow_infinity=False)


@given(json_values)
def test_canonical_text_is_ascii_and_a_fixed_point(value):
    text = agent_signing.canonical_text(value)
    assert text.isascii()
    assert json.loads(text) == value
    assert agent_signing.canonical_text(json.loads(text)) == text


@given(st.dictionaries(st.text(max_size=10), json_values, max_size=8), st.randoms())
def test_canonical_bytes_do_not_depend_on_key_order(value, rnd):
    keys = list(value)
    rnd.shuffle(keys)
    shuffled = {k: value[k] for k in keys}
    assert agent_signing.canonical_bytes(shuffled) == agent_signing.canonical_bytes(value)
    assert agent_signing.content_hash(shuffled) == agent_signing.content_hash(value)


@given(finite_floats)
def test_a_float_survives_the_canonical_form(x):
    text = agent_signing.canonical_text({"x": x})
    assert json.loads(text)["x"] == x
    assert agent_signing.canonical_text(json.loads(text)) == text


@given(json_values, json_values)
def test_different_values_hash_differently(a, b):
    # 1 and 1.0 / True are told apart by type here: no floats or bools collide with ints
    assume(json.dumps(a, sort_keys=True) != json.dumps(b, sort_keys=True))
    assert agent_signing.content_hash(a) != agent_signing.content_hash(b)


# --- JCS (RFC 8785) ---------------------------------------------------------

# JCS writes a double of 2^53 or more in integer digits ("9007199254740992"),
# which Python reads back as an int outside I-JSON - so the round trip below
# keeps doubles under 2^53; TRACE claims carry integers, digests and text
jcs_floats = st.floats(min_value=-(2 ** 53), max_value=2 ** 53, exclude_min=True, exclude_max=True)
jcs_values = st.recursive(
    st.none() | st.booleans() | st.integers(-jcs.MAX_SAFE, jcs.MAX_SAFE) | jcs_floats | st.text(max_size=20),
    lambda inner: st.lists(inner, max_size=5) | st.dictionaries(st.text(max_size=10), inner, max_size=5),
    max_leaves=30,
)


@given(jcs_values)
def test_jcs_is_utf8_json_of_the_same_value_and_a_fixed_point(value):
    out = jcs.canonicalize(value)
    back = json.loads(out.decode("utf-8"))
    assert back == value
    assert jcs.canonicalize(back) == out


@given(finite_floats)
def test_jcs_numbers_read_back_exactly_in_ecmascript_form(x):
    s = jcs._number(x)
    assert float(s) == x
    if x == 0:
        assert s == "0"
    mantissa = s.lstrip("-").split("e")[0]
    assert not (mantissa.endswith("0") and "." in mantissa)  # no trailing zeros after the point
    if "e" in s:
        assert abs(x) < 1e-6 or abs(x) >= 1e21
        assert s.split("e")[1][0] in "+-"
    else:
        assert 1e-6 <= abs(x) < 1e21 or x == 0


@given(st.integers(jcs.MAX_SAFE + 1, 2 ** 200), st.booleans())
def test_jcs_refuses_integers_outside_i_json(n, negative):
    n = -n if negative else n
    try:
        jcs.canonicalize({"n": n})
    except ValueError:
        return
    raise AssertionError("an integer outside +-(2^53 - 1) was written")


@given(st.dictionaries(st.text(max_size=6), st.integers(0, 9), min_size=2, max_size=8))
def test_jcs_sorts_members_by_utf16_code_units(value):
    out = json.loads(jcs.canonicalize(value).decode("utf-8"), object_pairs_hook=list)
    names = [k for k, _ in out]
    assert names == sorted(names, key=lambda k: k.encode("utf-16-be", "surrogatepass"))


# --- Ed25519 ----------------------------------------------------------------

PRIV, PUB = agent_signing.generate_keypair()


@given(st.dictionaries(st.text(max_size=10), json_values, max_size=6))
def test_a_signature_verifies_and_any_other_payload_does_not(payload):
    sig = agent_signing.sign_payload(payload, PRIV)
    assert agent_signing.verify_payload(payload, sig, PUB)
    other = dict(payload, __extra__=1)
    assert not agent_signing.verify_payload(other, sig, PUB)


@given(st.dictionaries(st.text(max_size=10), json_values, max_size=6), st.integers(0, 63), st.integers(0, 7))
def test_a_signature_with_one_bit_flipped_does_not_verify(payload, byte, bit):
    raw = bytearray(base64.b64decode(agent_signing.sign_payload(payload, PRIV)))
    raw[byte] ^= 1 << bit
    assert not agent_signing.verify_payload(payload, base64.b64encode(bytes(raw)).decode(), PUB)


@given(st.text(max_size=80), st.text(max_size=120))
def test_verification_never_raises_on_garbage(key, sig):
    assert agent_signing.verify_payload({"a": 1}, sig, key) in (True, False)
    assert agent_signing.verify_agent_signature({"a": 1}, sig, sig, key, key) in (True, False)


@given(st.binary(min_size=0, max_size=40) | st.text(max_size=60).map(str.encode))
def test_a_public_key_is_accepted_only_as_a_strong_point(raw):
    text = base64.b64encode(raw).decode()
    try:
        canonical = agent_signing.normalize_public_key(text)
    except ValueError:
        return
    assert len(base64.b64decode(canonical)) == 32
    assert agent_signing.normalize_public_key(canonical) == canonical


@given(st.binary(min_size=32, max_size=32))
def test_random_32_bytes_are_a_strong_key_or_refused_never_a_weak_one(raw):
    point = agent_signing._decode_point(raw)
    try:
        agent_signing.normalize_public_key(base64.b64encode(raw).decode())
    except ValueError:
        return
    assert point is not None
    assert agent_signing._is_identity(agent_signing._mul(agent_signing._L, point))
    assert not agent_signing._is_identity(agent_signing._mul(8, point))

