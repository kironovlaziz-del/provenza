"""
Property-based tests (Hypothesis) for the audit log's Merkle tree (RFC 9162,
app/core/audit_chain.py) and for what a record's metadata becomes before it
is hashed: every inclusion and consistency proof the server builds verifies,
and none verifies for anything else; metadata hashes the same before the
insert and after PostgreSQL JSONB hands it back.
"""

import json

import psycopg2
import pytest
from hypothesis import given, strategies as st

from app.core import audit_chain as ac
from app.core.config import settings

leaves = st.lists(st.binary(min_size=32, max_size=32), min_size=1, max_size=40, unique=True)


@given(leaves)
def test_the_frontier_root_is_the_tree_root(data):
    tree = ac._Tree(data)
    f = ac.Frontier()
    for i, d in enumerate(data, 1):
        f.append(d)
        assert f.root() == tree.mth(0, i)  # every prefix, in one pass
    assert ac.merkle_root(data) == tree.mth(0, len(data))


@given(leaves, st.data())
def test_every_inclusion_proof_verifies_for_its_leaf_only(data, draw):
    n = len(data)
    i = draw.draw(st.integers(0, n - 1))
    root = ac.merkle_root(data)
    proof = ac.inclusion_proof(i, data)
    assert ac.verify_inclusion(i, n, data[i], proof, root)
    assert not ac.verify_inclusion(i, n, data[i] + b"x", proof, root)
    assert not ac.verify_inclusion(i, n, data[i], proof, bytes(32))
    if n > 1:
        j = (i + draw.draw(st.integers(1, n - 1))) % n  # another leaf's place
        assert not ac.verify_inclusion(j, n, data[i], proof, root)
    if proof:
        k = draw.draw(st.integers(0, len(proof) - 1))
        bad = list(proof)
        bad[k] = bytes(b ^ 1 for b in bad[k])
        assert not ac.verify_inclusion(i, n, data[i], bad, root)
        assert not ac.verify_inclusion(i, n, data[i], proof[:-1], root)


@given(leaves, st.data())
def test_every_consistency_proof_verifies_and_a_rewritten_past_does_not(data, draw):
    n = len(data)
    m = draw.draw(st.integers(1, n))
    old_root, new_root = ac.merkle_root(data[:m]), ac.merkle_root(data)
    proof = ac.consistency_proof(m, data)
    assert ac.verify_consistency(m, n, old_root, new_root, proof)
    # the old tree with one leaf changed is not a prefix of the new one
    k = draw.draw(st.integers(0, m - 1))
    rewritten = list(data[:m])
    rewritten[k] = bytes(b ^ 0xFF for b in rewritten[k])
    assert not ac.verify_consistency(m, n, ac.merkle_root(rewritten), new_root, proof)
    if proof:
        bad = list(proof)
        bad[0] = bytes(b ^ 1 for b in bad[0])
        assert not ac.verify_consistency(m, n, old_root, new_root, bad)


@given(st.integers(-5, 50), st.integers(-5, 50), st.lists(st.binary(max_size=33), max_size=8))
def test_verifiers_never_raise_on_nonsense(a, b, proof):
    assert ac.verify_inclusion(a, b, b"x", proof, bytes(32)) in (True, False)
    assert ac.verify_consistency(a, b, bytes(32), bytes(32), proof) in (True, False)


# --- metadata --------------------------------------------------------------

# any text, NUL and other control characters included (a JSON body can carry
# "\u0000"); not lone surrogates, which PostgreSQL cannot store at all
any_text = st.text(st.characters(exclude_categories=("Cs",)), max_size=12)
metadata = st.recursive(
    st.none() | st.booleans() | st.integers(-(2 ** 70), 2 ** 70) | st.floats() | any_text,
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(any_text, inner, max_size=4),
    max_leaves=20,
)


@given(metadata)
def test_normalized_metadata_is_a_fixed_point(value):
    once = ac.normalize_metadata(value)
    assert ac.normalize_metadata(once) == once
    assert ac.record_hash({"metadata": once}) == ac.record_hash({"metadata": ac.normalize_metadata(once)})


@pytest.fixture(scope="module")
def pg():
    conn = psycopg2.connect(host=settings.POSTGRES_HOST, port=settings.POSTGRES_PORT, user=settings.POSTGRES_USER,
                            password=settings.POSTGRES_PASSWORD, dbname="ai_control_tower_test")
    conn.autocommit = True
    yield conn
    conn.close()


@given(metadata)
def test_metadata_hashes_the_same_after_a_round_trip_through_jsonb(pg, value):
    once = ac.normalize_metadata(value)
    with pg.cursor() as cur:
        cur.execute("SELECT %s::jsonb::text", (json.dumps(once),))
        back = json.loads(cur.fetchone()[0])
    assert ac.record_hash({"metadata": back}) == ac.record_hash({"metadata": once})
