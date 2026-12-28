#!/usr/bin/env python3
# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Verify Provenza audit proofs offline - standalone, needs only `cryptography`
(pip install cryptography). It does not talk to a Provenza server and does
not share code with one, so what it says does not depend on trusting either.

  verify PROOF.json [--fingerprint SHA256:...]...
        a record's proof (Audit Log -> Proof, or GET /audit-logs/{id}/proof):
        the record hashes to record_hash, the inclusion path leads from it
        to the checkpoint's Merkle root, and the checkpoint is signed
  checkpoint CHECKPOINT.json [--fingerprint SHA256:...]... [--tsa-ca TSA.pem] [PUBLICATION]
        one signed checkpoint (GET /audit-logs/checkpoints, or the
        "checkpoint" part of a proof)
  consistency CONSISTENCY.json [--pinned CHECKPOINT.json] [--fingerprint SHA256:...]... [--tsa-ca TSA.pem]
              [PUBLICATION]
        GET /audit-logs/consistency?from_size=N: the newer checkpoint
        extends the older one - nothing in the first N records was changed
        or removed. With --pinned, the older checkpoint must also be the one
        you saved earlier

  --tsa-ca: the checkpoints' RFC 3161 time-stamps ("timestamps") must
        verify against this TSA certificate or CA (rfc3161.py, next to this
        file): a third party saw exactly that state of the log at that time

  PUBLICATION: [--require-rekor] [--publishing-key SHA256:...]... [--rekor-key REKOR.pem]...
        the Rekor entries a checkpoint carries ("publications") are checked
        always: each is a hashedrekord of exactly that checkpoint's
        statement, signed by the organization's publishing key, and its
        signed entry timestamp verifies with the log's key - the Sigstore
        log's is built in, --rekor-key adds another instance's. An entry
        that does not verify fails the check; one from a log you gave no key
        for is named as not checked. --require-rekor: at least one must
        verify (for consistency: on the older checkpoint) - the state of the
        log was public at that time. --publishing-key pins the publishing
        key (fingerprint on the Audit Log page). An S3 copy is named; fetch
        the object and run `checkpoint` on it

  receipt RECEIPT.json [--fingerprint SHA256:...]... [--agent-fingerprint SHA256:...]
                       [--approver-passkey SHA256:...]...
        a PVP receipt (GET /pvp/receipts/{action_id}): the action is signed
        by its agent (or was executed by a Provenza gateway), its signed
        payload names this very action, it matches its check, it is a leaf
        of a seal, the seal is a record of the audit log, and that log is
        signed - action -> seal -> audit record -> checkpoint. When a
        person's approval let it run, the receipt carries that approval:
        the reviewer's session key signed it for exactly this call, and the
        reviewer's passkey (a WebAuthn assertion with the person verified)
        certified that session key. --approver-passkey pins the passkeys
        you trust to approve (fingerprints from My profile -> Passkeys).
        An action an egress proxy with its own key handled carries the
        proxy's signed receipt (witness); --proxy-fingerprint pins that key
  release RELEASE.json [--passkey SHA256:...]...
        a signed policy release (GET /policy-releases/{id}): the policy
        bundle and key manifest hash to what was signed, and the quorum of
        the manifest that governs it signed exactly this release with
        passkeys it lists (user verified). Chain releases by checking each
        one's governing manifest against the release before it
  authority PROOF.json [--fingerprint SHA256:...]... [--agent-fingerprint SHA256:...]
                       [--passkey SHA256:...]... [--require-full]
        a Proof of Authority (GET /pvp/authority/{action_id};
        docs/proof-of-authority.md): the receipt as above, and the chain of
        authority behind it - the signed policy release it was decided
        under, verified back to the organization's first release; the
        agent's rights and key in that release; the tool definition the
        call was checked with against the one that release pins; each
        delegation hop signed
        by the delegating agent's key, and which chain its first hop
        started signed by the root agent (chain.bind); the agent's own signature on the
        call; the approver's passkey listed in the signed manifest; and the
        task a person gave, when the call names one - signed with their
        passkey-certified session key, for this agent, tool and time. It
        also shows who let the agent in and who answers for it, when they
        signed: the enrollment a person signed with their passkey is the one
        the agent's own key signed. A link that is absent (no signed release, a keyless agent) is reported as
        not proven; --require-full makes that a failure
  completeness REPORT.json [--fingerprint SHA256:...]... [--list N] [--require-full]
        GET /pvp/completeness?agent_id=&since=&until=: consecutive chained
        seals, each one's record in the signed log and its root the Merkle
        root of exactly the actions given - so the agent's actions listed
        are all Provenza recorded for it between the first and the last
  incident BUNDLE.json [--fingerprint SHA256:...]... [--agent-fingerprint SHA256:...]
                       [--passkey SHA256:...]... [--list N] [--require-full]
        an incident bundle (GET /pvp/incidents/{id}/bundle;
        docs/incident-bundle.md): the agent's actions in the window shown to
        be all of them (as completeness), the audit records about it in the
        signed log, the agent's own signature on each call it asked for, the
        tasks, approvals and release people signed with their passkeys, and
        the delegation hops - then one timeline, each line saying who vouches
        for it. What only the server says (the incident itself, unless its
        quarantine record is in the log; checks the agent did not sign) is
        named as such; --require-full makes any such gap a failure
  revocations LIST.json [--fingerprint SHA256:...]... [--list N] [--crl OUT.jsonl] [--require-full]
        GET /agent-manifests/revocations: the organization's Agent Manifest
        revocations, numbered from the first with none missing, each
        chained to the one before it and a record of the signed audit log,
        each signed as the agent-manifest SDK checks it. --crl writes them
        as the JSON lines FileCRL / SQLiteCRL load. A revocation made after
        the list was issued is not in it
  watch --server URL --state DIR [--key-file FILE] [--fingerprint SHA256:...]... [--max-age 24h]
        [--require-rekor] [--publishing-key SHA256:...]... [--offline] [--webhook URL]
        an outside monitor, run on a schedule (cron, a systemd timer) on
        another machine with an audit_monitor export key: each run checks
        that the newest checkpoint extends the one it pinned (nothing
        changed or removed), is signed by a key you confirmed, that the
        Rekor receipts verify and the public log holds them, that records do
        not wait unsigned and Rekor does not fall silent longer than
        --max-age, and that no Agent Manifest revocation ever leaves the
        list. Exit 1 and an ALERT (and --webhook) when anything does not
        hold; the pin advances only over a proven extension
  trace EXPORT.json [--fingerprint SHA256:...]...
        a TRACE v0.2 Trust Record export (GET /pvp/receipts/{id}/trace or
        /pvp/chains/{id}/trace): the JWT is signed EdDSA by the key in
        cnf.jwk (and ML-DSA-65 beside it for a hybrid key), its claims hash
        the receipts it carries (RFC 8785 JCS, implemented here), and every
        receipt verifies as above
  stop PROOF.json [--fingerprint SHA256:...]... [--passkey SHA256:...]... [--require-all]
        a stop receipt (GET /kill-switch/events/{id}/proof): the receipt is
        in the signed audit log; each enforcement point that acknowledged
        the stop (an egress sensor or proxy) signed exactly this stop with
        its own key, and - with the signed policy release it carries - that
        key is the one the release's manifest lists for that point, so the
        server could not have written the acknowledgement itself. Points not
        reached, or without a key, are listed; --require-all fails (exit 1)
        unless every point acknowledged
  stop-check CHECK.json [--nonce=NONCE] [--fingerprint SHA256:...]... [--passkey SHA256:...]... [--require-all]
        an answer to "is it still stopped?" (GET /kill-switch/events/{id}/
        checks/{c}/proof): each point that answered signed, with its own
        key, the nonce you asked with and what it holds now - so with
        --nonce it cannot be older than your question; keys as for stop.
        A point that did not answer is "not proven either way"
  report REPORT.json [--fingerprint SHA256:...]...
        a compliance report (Compliance -> the report -> Download report
        file, or GET /compliance/reports/{id}/file): its text hashes to the
        SHA-256 printed on it, and the audit log holds the record made with
        it, with that SHA-256 - so it is what the server evaluated then,
        unchanged since. Not that the organization complies

--fingerprint names an audit key you trust (repeat it for several): take it
from a checkpoint you saved earlier or from where the organization
published it - never from the file you are checking. Without any, the tool
proves the file is internally consistent and signed by the key it names -
not whose key that is.

Key changes. When the organization rotated its audit key, the file carries
the signed handovers (old key consents, new key countersigns). A key you
pass with --fingerprint is trusted directly - that is what confirming it
means. But history that crosses a key change (consistency from a checkpoint
signed by the old key, or a proof checked against your old pin) is accepted
only if BOTH hold:
  1. a chain of valid handovers leads from the key you trusted to the new one, and
  2. you confirmed the new fingerprint independently: --fingerprint NEW.
Either alone is refused, and a key handed over twice (a fork) is refused. When a check fails, the trust chain is printed
FIRST - which keys you trusted, where each fingerprint came from, how the
handovers link them - because a mismatch there, not a broken signature, is
the usual cause after a rotation.

Formats are in docs/audit-proofs.md. Merkle hashing is RFC 9162:
leaf = SHA-256(0x00 || record_hash bytes), node = SHA-256(0x01 || left || right).

Exit status: 0 = verified, 1 = not verified, 2 = usage / input error.
"""

import argparse
import base64
import fnmatch
import hashlib
import json
import re
import sys
import time

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError:  # pragma: no cover
    sys.exit("this tool needs the 'cryptography' package: pip install cryptography")

HYBRID = "ed25519+ml-dsa-65"
CLASSIC = "ed25519"


class Fail(Exception):
    pass


HANDOVER_TYPE = "provenza.audit.key_handover"
DOCUMENTS_KEY_TYPE = "provenza.audit.documents_key"


def canonical(payload) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def fingerprint(pub_b64, pq_b64=None) -> str:
    raw = base64.b64decode(pub_b64) + (base64.b64decode(pq_b64) if pq_b64 else b"")
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def _leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _node(a: bytes, b: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + a + b).digest()


def _hex32(value, what) -> bytes:
    try:
        raw = bytes.fromhex(value)
    except (TypeError, ValueError):
        raise Fail(f"{what} is not hex")
    if len(raw) != 32:
        raise Fail(f"{what} is not 32 bytes")
    return raw


def inclusion_ok(index, size, data, path, root) -> bool:
    """RFC 9162 2.1.3.2"""
    if not 0 <= index < size:
        return False
    fn, sn, r = index, size - 1, _leaf(data)
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = _node(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = _node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def consistency_ok(m, n, root_m, root_n, path) -> bool:
    """RFC 9162 2.1.4.2"""
    if not 0 < m <= n:
        return False
    if m == n:
        return not path and root_m == root_n
    path = list(path)
    if m & (m - 1) == 0:
        path.insert(0, root_m)
    if not path:
        return False
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = _node(c, fr), _node(c, sr)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = _node(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == root_m and sr == root_n


def _verify_ed25519(pub_b64, sig_b64, msg) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64)).verify(base64.b64decode(sig_b64), msg)
        return True
    except Exception:  # noqa: BLE001
        return False


def _verify_mldsa(pub_b64, sig_b64, msg) -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        raise Fail("this checkpoint is signed with ML-DSA-65 too; checking it needs cryptography >= 48")
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(base64.b64decode(pub_b64)).verify(base64.b64decode(sig_b64), msg)
        return True
    except Exception:  # noqa: BLE001
        return False


def _verify_pair(label, pub, pq_pub, sig_, pq_sig, msg):
    if not _verify_ed25519(pub, sig_, msg):
        raise Fail(f"{label}: Ed25519 signature does not verify")
    if pq_pub:
        if not pq_sig:
            raise Fail(f"{label}: hybrid key but the ML-DSA-65 signature is missing")
        if not _verify_mldsa(pq_pub, pq_sig, msg):
            raise Fail(f"{label}: ML-DSA-65 signature does not verify")


def _statement(obj, label, kind):
    text = obj.get("statement")
    if not isinstance(text, str) or not text:
        raise Fail(f"{label}: statement missing")
    try:
        st = json.loads(text)
    except ValueError:
        raise Fail(f"{label}: statement is not JSON")
    if canonical(st).decode("utf-8") != text:
        raise Fail(f"{label}: statement is not in canonical form")
    if st.get("type") != kind:
        raise Fail(f"{label}: not a Provenza {kind}")
    return st, text.encode("ascii")


def signer_of(cp) -> str:
    """Fingerprint of the key a checkpoint names - computed from its public
    keys, before anything is verified (for the trust report)."""
    return fingerprint(cp["public_key"], cp.get("pq_public_key"))


def check_checkpoint(cp, pin=None) -> str:
    """Raises Fail; returns the key fingerprint. `pin`: a fingerprint or a
    list of them, one of which must have signed it."""
    for k in ("statement", "signature", "public_key", "tree_size", "root_hash", "org_id"):
        if cp.get(k) in (None, ""):
            raise Fail(f"checkpoint: {k} missing")
    st, msg = _statement(cp, "checkpoint", "provenza.audit.checkpoint")
    for k in ("org_id", "tree_size", "root_hash", "issued_at", "algorithm", "key_fingerprint"):
        if st.get(k) != cp.get(k):
            raise Fail(f"checkpoint: {k} differs from the signed statement")
    _hex32(st["root_hash"], "checkpoint root_hash")
    fp = signer_of(cp)
    if st.get("key_fingerprint") != fp:
        raise Fail("checkpoint: the signed fingerprint does not match the public key(s)")
    scheme = HYBRID if cp.get("pq_public_key") else CLASSIC
    if st.get("algorithm") != scheme:
        raise Fail(f"checkpoint: signed algorithm {st.get('algorithm')!r} does not match the keys ({scheme})")
    _verify_pair("checkpoint", cp["public_key"], cp.get("pq_public_key"), cp["signature"], cp.get("pq_signature"), msg)
    pins = [pin] if isinstance(pin, str) else list(pin or [])
    if pins and fp not in pins:
        raise Fail(f"checkpoint: signed by {fp}, expected {' or '.join(pins)}")
    return fp


def check_handover(h, org_id=None):
    """A key handover: both keys signed the same statement. Returns (old_fp, new_fp, statement)."""
    label = f"key handover (rotation {h.get('rotation_id')})"
    for k in ("old_public_key", "old_signature", "new_public_key", "new_signature"):
        if not h.get(k):
            raise Fail(f"{label}: {k} missing")
    st, msg = _statement(h, label, HANDOVER_TYPE)
    for k in ("org_id", "rotation_id", "tree_size", "root_hash", "issued_at", "old_key_fingerprint",
              "new_key_fingerprint"):
        if st.get(k) != h.get(k):
            raise Fail(f"{label}: {k} differs from the signed statement")
    old_fp = fingerprint(h["old_public_key"], h.get("old_pq_public_key"))
    new_fp = fingerprint(h["new_public_key"], h.get("new_pq_public_key"))
    if st["old_key_fingerprint"] != old_fp or st["new_key_fingerprint"] != new_fp:
        raise Fail(f"{label}: a signed fingerprint does not match its public key(s)")
    if old_fp == new_fp:
        raise Fail(f"{label}: hands a key over to itself")
    for side in ("old", "new"):
        scheme = HYBRID if h.get(f"{side}_pq_public_key") else CLASSIC
        if st.get(f"{side}_algorithm") != scheme:
            raise Fail(f"{label}: {side}_algorithm does not match the {side} key")
    if org_id is not None and st["org_id"] != org_id:
        raise Fail(f"{label}: belongs to another organization")
    approvals, quorum = st.get("approvals"), st.get("quorum")
    if (not isinstance(approvals, list) or not all(isinstance(a, int) for a in approvals)
            or not isinstance(quorum, int) or quorum < 1 or len(set(approvals)) < quorum):
        raise Fail(f"{label}: approvals do not meet the quorum it states")
    _verify_pair(f"{label}, old key's consent", h["old_public_key"], h.get("old_pq_public_key"),
                 h["old_signature"], h.get("old_pq_signature"), msg)
    _verify_pair(f"{label}, new key's countersignature", h["new_public_key"], h.get("new_pq_public_key"),
                 h["new_signature"], h.get("new_pq_signature"), msg)
    return old_fp, new_fp, st


def check_documents_key(key, org_id):
    """The key a revocation list or trust record names, when it is not the
    audit key itself: an audit key held outside the server certifies it.
    Returns the audit key's fingerprint, or None without a certificate."""
    cert = key.get("certificate")
    if cert is None:
        return None
    label = "documents key certificate"
    if not isinstance(cert, dict):
        raise Fail(f"{label}: not an object")
    st, msg = _statement(cert, label, DOCUMENTS_KEY_TYPE)
    for k in ("public_key", "signature"):
        if not cert.get(k):
            raise Fail(f"{label}: {k} missing")
    audit_fp = fingerprint(cert["public_key"], cert.get("pq_public_key"))
    if st.get("audit_key_fingerprint") != audit_fp or cert.get("key_fingerprint") != audit_fp:
        raise Fail(f"{label}: the audit key does not have the fingerprint it states")
    if st.get("audit_algorithm") != (HYBRID if cert.get("pq_public_key") else CLASSIC):
        raise Fail(f"{label}: audit_algorithm does not match the audit key")
    if st.get("documents_key_fingerprint") != fingerprint(key["public_key"], key.get("pq_public_key")):
        raise Fail(f"{label}: certifies another key")
    if st.get("documents_algorithm") != (HYBRID if key.get("pq_public_key") else CLASSIC):
        raise Fail(f"{label}: documents_algorithm does not match the key")
    if type(st.get("org_id")) is not int or st["org_id"] != org_id:
        raise Fail(f"{label}: belongs to another organization")
    _verify_pair(label, cert["public_key"], cert.get("pq_public_key"), cert["signature"], cert.get("pq_signature"), msg)
    return audit_fp


_FP_BODY = re.compile(r"[A-Za-z0-9+/]{43}")


def norm_fingerprint(text):
    """A key fingerprint as a person types it: "SHA256:" + base64 of SHA-256,
    the prefix in any case or left out, padding or not. The same key in the one
    form every fingerprint here is compared in; anything else stays as it was
    (and matches nothing). The offline page (tools/verifier) does the same."""
    s = str(text or "").strip()
    body = s[7:] if s[:7].lower() == "sha256:" else s
    body = body.rstrip("=")
    return "SHA256:" + body if _FP_BODY.fullmatch(body) else s


# the options that take a key fingerprint (main() below)
_FP_OPTIONS = ("fingerprint", "publishing_key", "proxy_fingerprint", "approver_passkey", "passkey", "agent_fingerprint")


class Trust:
    """Fingerprints the user trusts, with where each one came from."""

    def __init__(self, fingerprints=None, pinned=None):
        self.sources = {}
        for fp in fingerprints or []:
            self.sources.setdefault(norm_fingerprint(fp), "--fingerprint")
        if pinned:
            self.sources.setdefault(pinned, "the pinned checkpoint file")

    def __bool__(self):
        return bool(self.sources)

    def __contains__(self, fp):
        return fp in self.sources


def handover_links(doc, org_id):
    """{old_fp: (new_fp, statement)} from the file's handovers - each verified."""
    links = {}
    for h in doc.get("key_handovers") or []:
        old_fp, new_fp, st = check_handover(h, org_id)
        if old_fp in links and links[old_fp][0] != new_fp:
            # a key can be handed over once; two successors means someone holding
            # the old key signed a second handover - never pick one silently
            raise Fail(f"key {old_fp} was handed over twice ({links[old_fp][0]} and {new_fp}): "
                       "the old key may be compromised")
        links[old_fp] = (new_fp, st)
    return links


def chain_between(links, start, target):
    """Handover statements leading from start to target, or None."""
    path, fp, seen = [], start, set()
    while fp != target:
        if fp in seen or fp not in links:
            return None
        seen.add(fp)
        fp, st = links[fp]
        path.append(st)
    return path


def trust_report(target, links, trust):
    """Lines describing the trust chain to `target` (what the user trusts,
    from where, how handovers link it) and a verdict:
    "trusted" | "no_pins" | "unconfirmed_change" | "unknown"."""
    lines = ["trust chain:"]
    for fp, src in trust.sources.items():
        lines.append(f"  you trust      {fp}  (from {src})")
    if not trust:
        lines.append("  you trust      nothing yet (no --fingerprint, no --pinned)")
    best = None
    for fp in trust.sources:
        path = chain_between(links, fp, target)
        if path is not None and (best is None or len(path) > len(best[1])):  # show the full linkage
            best = (fp, path)
    if best and best[1]:
        for st in best[1]:
            lines.append(f"  handover       {st['old_key_fingerprint']} -> {st['new_key_fingerprint']}  "
                         f"(rotation {st['rotation_id']}, at {st['tree_size']} records, {st['issued_at']}, "
                         f"{len(st['approvals'])} of {st['quorum']} admins approved; old and new key signatures valid)")
    lines.append(f"  signed by      {target}  (named by the file itself)")
    if target in trust:
        verdict = "trusted"
    elif not trust:
        verdict = "no_pins"
    elif best:
        verdict = "unconfirmed_change"
        lines.append(f"  -> the key changed to {target}; the old key consented, but you have not confirmed the")
        lines.append("     new fingerprint independently. Compare it with where the organization published it,")
        lines.append(f"     then add --fingerprint {target}")
    else:
        verdict = "unknown"
        lines.append("  -> no valid handover leads from a key you trust to this one: compare the fingerprint")
        lines.append("     sources above first - a wrong or outdated pin is the usual cause, not the signature")
    return verdict, lines


class TrustFail(Fail):
    def __init__(self, message, lines):
        super().__init__(message)
        self.lines = lines


def _require_trust(target, links, trust, what):
    verdict, lines = trust_report(target, links, trust)
    if verdict == "unconfirmed_change":
        raise TrustFail(f"{what} is signed by a new audit key that you have not confirmed", lines)
    if verdict == "unknown":
        raise TrustFail(f"{what} is signed by {target}, which you do not trust", lines)
    return verdict, lines


def check_proof(doc, pin=None):
    if doc.get("format") != "provenza.audit.proof/1":
        raise Fail("not a Provenza audit proof (format)")
    rec, cp = doc.get("record") or {}, doc.get("checkpoint") or {}
    trust = pin if isinstance(pin, Trust) else Trust([pin] if isinstance(pin, str) else pin)
    links = handover_links(doc, cp.get("org_id"))
    _require_trust(signer_of(cp), links, trust, "the checkpoint")  # trust first, signatures after
    fp = check_checkpoint(cp)
    text = rec.get("canonical")
    if not isinstance(text, str):
        raise Fail("record: canonical text missing")
    payload = json.loads(text)
    if canonical(payload).decode("utf-8") != text:
        raise Fail("record: canonical text is not in canonical form")
    if rec.get("payload") is not None and canonical(rec["payload"]).decode("utf-8") != text:
        raise Fail("record: payload differs from the canonical text")
    h = hashlib.sha256(text.encode("utf-8")).hexdigest()
    if h != rec.get("record_hash"):
        raise Fail("record: does not hash to record_hash - the record was altered")
    if payload.get("org_id") != cp["org_id"]:
        raise Fail("record: belongs to another organization than the checkpoint")
    seq = payload.get("seq")
    if not isinstance(seq, int) or doc.get("leaf_index") != seq - 1:
        raise Fail("record: leaf_index does not match seq")
    if doc.get("tree_size") != cp["tree_size"]:
        raise Fail("tree_size differs from the checkpoint")
    path = [_hex32(x, "inclusion path") for x in doc.get("inclusion_path") or []]
    if not inclusion_ok(seq - 1, cp["tree_size"], bytes.fromhex(h), path, bytes.fromhex(cp["root_hash"])):
        raise Fail("inclusion path does not lead to the checkpoint root - the record is not in that log")
    return payload, cp, fp


def check_consistency(doc, pinned=None, pin=None):
    if doc.get("format") != "provenza.audit.consistency/1":
        raise Fail("not a Provenza consistency proof (format)")
    old, new = doc.get("old") or {}, doc.get("new") or {}
    trust = pin if isinstance(pin, Trust) else Trust([pin] if isinstance(pin, str) else pin)
    if pinned is not None:
        trust.sources.setdefault(signer_of(pinned), "the pinned checkpoint file")
    if old.get("org_id") != new.get("org_id"):
        raise Fail("the two checkpoints belong to different organizations")
    links = handover_links(doc, new.get("org_id"))
    fp_old, fp_new = signer_of(old), signer_of(new)
    lines = []
    if fp_old != fp_new:
        steps = chain_between(links, fp_old, fp_new)
        if steps is None:
            _, lines = trust_report(fp_new, links, trust)
            raise TrustFail(f"the checkpoints are signed by different keys ({fp_old} / {fp_new}) and no valid "
                            "handover links them", lines)
        for st in steps:
            if not old["tree_size"] <= st["tree_size"] <= new["tree_size"]:
                raise Fail(f"key handover (rotation {st['rotation_id']}) is not between the two checkpoints")
        if not trust:
            _, lines = trust_report(fp_new, links, trust)
            raise TrustFail("the audit key changed between the checkpoints; confirm the new fingerprint "
                            "independently and pass it with --fingerprint", lines)
    if trust:
        _, lines = _require_trust(fp_new, links, trust, "the newer checkpoint")
    check_checkpoint(old)
    check_checkpoint(new)
    if pinned is not None:
        check_checkpoint(pinned)
        for k in ("org_id", "tree_size", "root_hash"):
            if pinned.get(k) != old.get(k):
                raise Fail(f"the older checkpoint is not the pinned one ({k} differs)")
    path = [_hex32(x, "consistency path") for x in doc.get("consistency_path") or []]
    if not consistency_ok(old["tree_size"], new["tree_size"], bytes.fromhex(old["root_hash"]),
                          bytes.fromhex(new["root_hash"]), path):
        raise Fail("the newer checkpoint does NOT extend the older one - history was rewritten")
    return old, new, fp_old, fp_new


# ---------------------------------------------------------------------------
# PVP receipts and TRACE exports
# ---------------------------------------------------------------------------

SEAL_ENTITY = "pvp_action_seal"
TRACE_PROFILE = "tag:agentrust-io.com,2026:trace-v0.2"
ACTION_FIELDS = ("check_id", "agent_id", "chain_id", "action_type", "tool_name", "input_sha256", "output_sha256")


APPROVAL_TYPE = "provenza.approval"
CERTIFICATE_TYPE = "provenza.session.certificate"
APPROVAL_FIELDS = ("agent_id", "chain_id", "action_type", "tool_name", "input_sha256")
# who may have read the state a call was checked in (docs/pvp/spec.md, 3.4)
STATE_SOURCES = ("agent", "http_gateway", "mcp_gateway", "egress_proxy")


def state_of(action):
    """The SHA-256 of the state the action was checked in, or None (it came
    without one). A malformed state member is refused."""
    st = action.get("state")
    if st is None:
        return None
    if not isinstance(st, dict) or set(st) != {"sha256", "by"} or st.get("by") not in STATE_SOURCES \
            or not isinstance(st.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", st["sha256"]):
        raise Fail("the action's state is not a state reference")
    return st["sha256"]


def passkey_fingerprint(spki_b64) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(spki_b64)).digest()).decode().rstrip("=")


def _verify_passkey(passkey, assertion, challenge: bytes, label="approval", rp_id=None):
    """A WebAuthn assertion (docs/pvp/edge.md, section 2) by this passkey
    over this challenge, made with the person verified (PIN or biometric) -
    and, given the relying party a signed manifest names, made for it."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding

    client_raw = _b64url_decode(assertion["client_data_json"])
    auth = _b64url_decode(assertion["authenticator_data"])
    client = json.loads(client_raw.decode("utf-8"))
    if client.get("type") != "webauthn.get":
        raise Fail(f"{label}: the passkey certificate is not a WebAuthn assertion")
    if client.get("challenge") != base64.urlsafe_b64encode(challenge).decode().rstrip("="):
        raise Fail(f"{label}: the passkey did not sign this session certificate")
    if len(auth) < 37 or auth[32] & 0x05 != 0x05:
        raise Fail(f"{label}: the passkey was used without verifying the person (PIN or biometric)")
    check_rp(auth, rp_id, label)
    key = serialization.load_der_public_key(base64.b64decode(passkey["public_key"]))
    signed, sig = auth + hashlib.sha256(client_raw).digest(), _b64url_decode(assertion["signature"])
    try:
        if passkey["alg"] == -7:
            key.verify(sig, signed, ec.ECDSA(hashes.SHA256()))
        elif passkey["alg"] == -8:
            key.verify(sig, signed)
        elif passkey["alg"] == -257:
            key.verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
        else:
            raise Fail(f"{label}: unsupported passkey algorithm {passkey['alg']}")
    except (InvalidSignature, TypeError, AttributeError):
        raise Fail(f"{label}: the passkey's signature on the session certificate does not verify")


def _rp_hash(rp_id: str) -> bytes:
    return hashlib.sha256(rp_id.encode("idna")).digest()


def check_rp(auth: bytes, rp_id, label):
    """The assertion was made for the relying party the signed manifest names
    (its rpIdHash, the first 32 bytes of the authenticator data)."""
    if rp_id is not None and auth[:32] != _rp_hash(rp_id):
        raise Fail(f"{label}: the passkey signed for another relying party than {rp_id}")


def _assertion_rp(assertion, rp_id, label):
    check_rp(_b64url_decode(assertion["authenticator_data"]), rp_id, label)


def check_approval(ap, action, check, passkey_fps=None) -> str:
    """The approval that let the action run: the reviewer's session key
    signed the decision on exactly this call, and the reviewer's passkey
    certified that session key. Returns the passkey fingerprint."""
    st, cert = ap["statement"], ap["certificate"]["statement"]
    if st.get("type") != APPROVAL_TYPE or st.get("decision") != "approved":
        raise Fail("approval: not a signed approval")
    for k in APPROVAL_FIELDS:
        if st.get(k) != action.get(k):
            raise Fail(f"approval: it approves another call ({k})")
    # approval vs state: the call ran in exactly the state the person approved it in
    if st.get("state_sha256") != state_of(action):
        raise Fail("approval: it approves the call in another state than it ran in")
    if check is None or check.get("decision") != "allowed":
        raise Fail("approval: no allowed check to go with it")
    if cert.get("type") != CERTIFICATE_TYPE or cert.get("public_key") != ap["session_public_key"]:
        raise Fail("approval: the session certificate is not for the key that signed")
    for k in ("org_id", "user_id", "session_id"):
        if st.get(k) != cert.get(k):
            raise Fail(f"approval: signed in another session than the certificate names ({k})")
    if not cert["not_before"] <= st["issued_at"] <= cert["not_after"]:
        raise Fail("approval: signed outside the session's validity")
    if not _verify_ed25519(ap["session_public_key"], ap["signature"], canonical(st)):
        raise Fail("approval: the session key's signature does not verify")
    _verify_passkey(ap["passkey"], ap["certificate"]["assertion"], hashlib.sha256(canonical(cert)).digest())
    fp = passkey_fingerprint(ap["passkey"]["public_key"])
    if passkey_fps and fp not in passkey_fps:
        raise Fail(f"approval: signed with passkey {fp}, not one of the passkeys you gave")
    return fp


MANDATE_TYPE = "provenza.mandate"
MANDATE_END_TYPE = "provenza.mandate.end"
MANDATE_END_FIELDS = ("type", "v", "org_id", "user_id", "session_id", "mandate_id", "statement_sha256", "issued_at")
CHECK_WINDOW = 300          # seconds a check may wait for its record (CHECK_TTL_SECONDS)
CLOCK_SKEW = 60             # seconds between the server's clocks a verdict tolerates
MANDATE_FIELDS = ("type", "v", "org_id", "user_id", "session_id", "agent_id", "task", "tools", "valid_hours", "nonce",
                  "issued_at")


def check_mandate(m, action, org_id=None, root_agent_id=None) -> str:
    """The task a person gave, that the action names (Proof of Authority):
    the statement is the one the evidence names, gives the task to this agent
    (or to the root of its delegation chain), covers the tool and the time,
    and the person's session key signed it, certified by their passkey.
    Returns the passkey fingerprint."""
    ref = action.get("mandate") or {}
    st = m.get("statement") or {}
    if set(st) != set(MANDATE_FIELDS) or st.get("type") != MANDATE_TYPE or st.get("v") != 1:
        raise Fail("task: not a signed task statement")
    if m.get("mandate_id") != ref.get("id") or _sha(st) != ref.get("statement_sha256"):
        raise Fail("task: not the task the action's evidence names")
    if org_id is not None and st["org_id"] != org_id:
        raise Fail("task: given in another organization")
    # a refused call may have named a task outside which it was: only an
    # allowed one must be inside it
    allowed = action.get("decision") == "allowed"
    if allowed and st["agent_id"] not in (action.get("agent_id"), root_agent_id):
        raise Fail(f"task: given to agent {st['agent_id']}, not to agent {action.get('agent_id')} or the root of "
                   f"its delegation chain, yet the action was allowed")
    if allowed and st["tools"] is not None and action.get("action_type") != "model_call" \
            and action.get("tool_name") not in st["tools"]:
        raise Fail(f"task: it does not include the tool {action.get('tool_name')}, yet the action was allowed")
    # checked while the task was in force, recorded at most CHECK_WINDOW later
    at, until = action.get("recorded_at"), st["issued_at"] + st["valid_hours"] * 3600
    if allowed and isinstance(at, int) and not st["issued_at"] <= at <= until + CHECK_WINDOW:
        raise Fail("task: the action was allowed outside the time the task was given for")
    fp = _session_signed(m, "task")
    # what ended it, signed by a person: their end statement, or the statement
    # of the task that replaced it
    end = m.get("ended")
    if end:
        est = end.get("statement") or {}
        if est.get("type") == MANDATE_END_TYPE:
            if set(est) != set(MANDATE_END_FIELDS) or est.get("mandate_id") != m.get("mandate_id") \
                    or est.get("statement_sha256") != ref.get("statement_sha256"):
                raise Fail("task: the end statement ends another task")
        elif est.get("type") == MANDATE_TYPE:
            if set(est) != set(MANDATE_FIELDS) or est.get("agent_id") != st["agent_id"] \
                    or not isinstance(est.get("issued_at"), int) or est["issued_at"] < st["issued_at"] \
                    or _sha(est) == ref.get("statement_sha256"):
                raise Fail("task: the task said to have replaced it does not replace it")
        else:
            raise Fail("task: what ended it is not a signed statement")
        if est.get("org_id") != st["org_id"]:
            raise Fail("task: ended in another organization")
        _session_signed(end, "task end")
        if allowed and isinstance(at, int) and est["issued_at"] + CHECK_WINDOW < at:
            raise Fail("task: the action was allowed after the task was ended")
    elif m.get("status") == "ended":
        raise Fail("task: said to be ended, but the file carries no signed statement that ended it")
    return fp


def task_end(m):
    """(unix time, user id) of the signed statement that ended the task, or None."""
    est = (m.get("ended") or {}).get("statement")
    return (est["issued_at"], est["user_id"]) if est else None


def _session_signed(m, label) -> str:
    """A statement a person signed with their session key (a task, its end):
    the key is the one their passkey certified, for this person and session,
    and it signed inside the certificate's validity. Returns the passkey
    fingerprint."""
    st, cert = m.get("statement") or {}, (m.get("certificate") or {}).get("statement") or {}
    if cert.get("type") != CERTIFICATE_TYPE or cert.get("public_key") != m.get("session_public_key"):
        raise Fail(f"{label}: the session certificate is not for the key that signed")
    for k in ("org_id", "user_id", "session_id"):
        if st.get(k) != cert.get(k):
            raise Fail(f"{label}: signed in another session than the certificate names ({k})")
    if not isinstance(st.get("issued_at"), int) or not cert["not_before"] <= st["issued_at"] <= cert["not_after"]:
        raise Fail(f"{label}: signed outside the session's validity")
    if not _verify_ed25519(m["session_public_key"], m.get("signature"), canonical(st)):
        raise Fail(f"{label}: the session key's signature does not verify")
    _verify_passkey(m["passkey"], m["certificate"]["assertion"], hashlib.sha256(canonical(cert)).digest(), label)
    return passkey_fingerprint(m["passkey"]["public_key"])


RELEASE_TYPE = "provenza.policy.release"


def _sha(doc) -> str:
    return hashlib.sha256(canonical(doc)).hexdigest()


def check_release(doc, passkey_fps=None):
    """A signed policy release (GET /policy-releases/{id}): both documents
    hash to what was signed, and the quorum of the manifest that governs it
    (the release before; for the first release its own) signed exactly this
    release with passkeys that manifest lists, the person verified each
    time. Returns (release summary, fingerprints of the passkeys that signed)."""
    rel, bundle, manifest = doc["release"], doc["bundle"], doc["manifest"]
    if _sha(bundle) != rel["bundle"]["sha256"] or _sha(manifest) != rel["manifest"]["sha256"]:
        raise Fail("a document does not hash to what the release names")
    gov = doc.get("governed_by")
    governing = gov["manifest"] if gov else manifest
    if gov:
        if _sha(governing) != gov["manifest_sha256"]:
            raise Fail("the governing manifest does not hash to its name")
        if bundle.get("previous") != gov["bundle_sha256"] or bundle.get("version") != gov["bundle_version"] + 1:
            raise Fail("the bundle does not follow the governing release's")
        if rel["manifest"]["sha256"] != gov["manifest_sha256"] and (
                manifest.get("previous") != gov["manifest_sha256"]
                or manifest.get("version") != governing.get("version", 0) + 1):
            raise Fail("the manifest does not follow the governing one")
    for m, what in ((manifest, "manifest"), (governing, "governing manifest")):
        for uid, person in (m.get("signers") or {}).items():
            for key in (person.get("passkeys") or {}).values():
                if key.get("fingerprint") != passkey_fingerprint(key["public_key"]):
                    raise Fail(f"the {what} lists a passkey of user {uid} whose fingerprint is not its key's")
    signed, skipped = {}, []
    rp_id = governing.get("rp_id")
    for s in doc.get("signatures") or []:
        st = s["statement"]
        want = {"type": RELEASE_TYPE, "v": 1, "org_id": bundle["org_id"], "user_id": s["user_id"],
                "release": rel["number"], "bundle": {"version": bundle["version"], "sha256": rel["bundle"]["sha256"]},
                "manifest": {"version": manifest["version"], "sha256": rel["manifest"]["sha256"]},
                "not_after": bundle["not_after"], "issued_at": st.get("issued_at")}
        if st != want:
            continue
        person = (governing.get("signers") or {}).get(str(s["user_id"])) or {}
        key = (person.get("passkeys") or {}).get(s["credential_id"])
        if person.get("role") != "admin" or not key:
            continue
        try:
            _verify_passkey(key, s["assertion"], hashlib.sha256(canonical(st)).digest(),
                            f"release signature of user {s['user_id']}", rp_id)
        except Fail as e:
            skipped.append(str(e))
            continue
        signed[s["user_id"]] = passkey_fingerprint(key["public_key"])
    quorum = max(1, int(governing.get("quorum") or 1))
    # people, and passkeys: one passkey listed for two administrators counts once
    if min(len(signed), len(set(signed.values()))) < quorum:
        distinct = len(set(signed.values()))
        raise Fail(f"{len(signed)} valid administrator signature(s)"
                   f"{'' if distinct == len(signed) else f' with {distinct} distinct passkey(s)'}; the governing "
                   f"manifest requires {quorum}" + (f" ({skipped[0]})" if skipped else ""))
    if passkey_fps and not set(signed.values()) & set(passkey_fps):
        raise Fail("none of the passkeys you gave signed this release")
    return rel, signed


REQUEST_FIELDS = ("type", "agent_id", "chain_id", "action_type", "tool_name", "input_sha256", "tool_version",
                  "tool_digest", "nonce", "issued_at")
REQUEST_OPTIONAL = ("mandate_id", "state_sha256")   # signed only when present


def check_requested(req, action) -> str:
    """The agent's own signed action.request (Proof of Authority): it asks
    for exactly this call, and the agent's key signed it. Returns the key
    fingerprint."""
    p, sig = req.get("payload") or {}, req.get("signed_by") or {}
    if set(p) - set(REQUEST_OPTIONAL) != set(REQUEST_FIELDS) or p.get("type") != "action.request":
        raise Fail("the agent's request: not a signed action.request")
    for k in ("agent_id", "chain_id", "action_type", "tool_name", "input_sha256"):
        if p.get(k) != action.get(k):
            raise Fail(f"the agent's request asks for another call ({k})")
    named = (action.get("mandate") or {}).get("id")
    if (named is not None or action.get("decision") == "allowed") and p.get("mandate_id") != named:
        raise Fail("the agent's request names another task than the action's evidence")
    # the state the agent reported is the one the call was checked in
    state = state_of(action)
    if (state is None or action["state"]["by"] == "agent") and p.get("state_sha256") != state:
        raise Fail("the agent's request names another state than the action's evidence")
    _verify_pair("the agent's request", sig["public_key"], sig.get("pq_public_key"), sig["signature"],
                 sig.get("pq_signature"), canonical(p))
    return fingerprint(sig["public_key"], sig.get("pq_public_key"))


WITNESS_TYPE = "provenza.proxy.receipt"
WITNESS_FIELDS = ("check_id", "agent_id", "chain_id", "action_type", "tool_name", "input_sha256", "output_sha256",
                  "decision")


def check_witness(w, action, proxy_fps=None) -> str:
    """The executor's own signed receipt (an egress proxy): it names exactly
    this action and its key signed it. Returns the key fingerprint."""
    st = w.get("statement") or {}
    if st.get("type") != WITNESS_TYPE:
        raise Fail("witness: not a proxy receipt")
    for k in WITNESS_FIELDS:
        if st.get(k) != action.get(k):
            raise Fail(f"witness: the proxy's receipt names another action ({k})")
    fp = fingerprint(w["public_key"])
    if fp != w.get("key_fingerprint"):
        raise Fail("witness: the key fingerprint does not match its key")
    if not _verify_ed25519(w["public_key"], w["signature"], canonical(st)):
        raise Fail("witness: the proxy's signature does not verify")
    if proxy_fps and fp not in proxy_fps:
        raise Fail(f"witness: signed by proxy key {fp}, not one of the keys you gave")
    return fp


def check_receipt(doc, trust=None, agent_fp=None, passkey_fps=None, proxy_fps=None):
    """Returns (action, checkpoint, audit key fingerprint); with a signed
    approval in the receipt, that is checked too (check_approval)."""
    if doc.get("pvp") != "pvp/1" or doc.get("type") != "receipt":
        raise Fail("not a PVP receipt (pvp/1)")
    action, seal = doc.get("action") or {}, doc.get("seal")
    if seal is None or doc.get("audit_proof") is None:
        raise Fail("the receipt carries no seal / audit proof - it is not anchored to the audit log")
    # 1. the audit log: the seal's record is in a signed checkpoint
    payload, cp, fp = check_proof(doc["audit_proof"], trust if trust is not None else Trust())
    meta = payload.get("metadata") or {}
    if (payload.get("entity_type"), payload.get("entity_id")) != (SEAL_ENTITY, seal["seal_id"]) \
            or doc["audit_proof"]["record"].get("id") != seal["audit_log_id"]:
        raise Fail("the audit record is not this receipt's seal")
    if meta.get("root") != seal["root"] or meta.get("size") != seal["size"]:
        raise Fail("the seal differs from what the audit log recorded for it")
    # 2. the seal: the action's evidence is one of its leaves
    leaf = hashlib.sha256(canonical(action)).digest()
    path = [_hex32(x, "seal path") for x in seal.get("inclusion_path") or []]
    if not inclusion_ok(seal["leaf_index"], seal["size"], leaf, path, bytes.fromhex(seal["root"])):
        raise Fail("the action is not in its seal - its evidence was altered")
    # 3. the action: signed by its agent, and the signature is about this action
    signed_by = action.get("signed_by")
    if signed_by is None:
        if not action.get("executed_by"):
            raise Fail("the action is not signed and no Provenza gateway executed it")
    else:
        sp = action.get("signed_payload") or {}
        if set(sp) != set(ACTION_FIELDS) or any(sp[k] != action.get(k) for k in ACTION_FIELDS):
            raise Fail("the signed payload does not name this action")
        _verify_pair("agent signature", signed_by["public_key"], signed_by.get("pq_public_key"),
                     signed_by["signature"], signed_by.get("pq_signature"), canonical(sp))
        if agent_fp and fingerprint(signed_by["public_key"], signed_by.get("pq_public_key")) != agent_fp:
            raise Fail("the action was signed by another key than the agent fingerprint you gave")
    # 3a. the agent's own signed request for this call (a gateway executed it)
    if action.get("requested") is not None:
        rfp = check_requested(action["requested"], action)
        if agent_fp and rfp != agent_fp:
            raise Fail("the request was signed by another key than the agent fingerprint you gave")
    # 3b. the executor's own receipt (an egress proxy with a key)
    if action.get("witness") is not None:
        check_witness(action["witness"], action, proxy_fps)
    elif proxy_fps:
        raise Fail("the action carries no proxy receipt, yet you gave proxy keys")
    # 4. the check it was recorded under
    check = doc.get("check")
    if check is not None:
        for k in ("check_id", "agent_id", "chain_id", "action_type", "tool_name", "input_sha256"):
            if check.get(k) != action.get(k):
                raise Fail(f"the action differs from its check ({k})")
        if check.get("state_sha256") != state_of(action):
            raise Fail("the action differs from its check (state_sha256)")
        if check.get("decision") != "allowed" and action.get("decision") == "allowed":
            raise Fail("the check refused the action, yet it is recorded as allowed")
    # 5. the person's approval that let it run, when one did
    if doc.get("approval") is not None:
        if (doc["approval"].get("statement") or {}).get("org_id") != cp["org_id"]:
            raise Fail("approval: signed in another organization than the audit log's")
        check_approval(doc["approval"], action, check, passkey_fps)
    elif passkey_fps:
        raise Fail("the receipt carries no approval, yet you gave approver passkeys")
    return action, cp, fp


# ---------------------------------------------------------------- Proof of Authority

def check_release_chain(docs, passkey_fps=None):
    """Every release from the organization's first one to the last in the
    file verifies (check_release), and each is governed by the one before it
    - the history is unbroken. --passkey pins the release last in the file
    (the one the action was decided under). Returns (last document, [(number,
    {user_id: passkey fingerprint})] for each release)."""
    prev, signed_by = None, []
    for i, d in enumerate(docs):
        last = i == len(docs) - 1
        rel, signed = check_release(d, passkey_fps if last else None)
        gov = d.get("governed_by")
        if prev is None:
            if rel["number"] != 1:
                raise Fail(f"the releases in the file start at #{rel['number']} - the history must start at the "
                           f"organization's first release, #1")
            if gov is not None:
                raise Fail(f"release #{rel['number']} is governed by release #{gov.get('number')}, which the file "
                           f"does not carry - the history must start at the organization's first release")
        elif gov is None or gov.get("number") != prev["release"]["number"] \
                or gov.get("manifest_sha256") != prev["release"]["manifest"]["sha256"] \
                or gov.get("bundle_sha256") != prev["release"]["bundle"]["sha256"]:
            raise Fail(f"release #{rel['number']} is not governed by release #{prev['release']['number']} "
                       f"before it - the history is broken")
        prev = d
        signed_by.append((rel["number"], signed))
    return prev, signed_by


ENROLL_TYPE = "provenza.agent.enroll"
ROTATE_TYPE = "provenza.agent.key_rotation"
ENROLLMENT_TYPE = "provenza.agent.enrollment"
OWNER_TYPE = "provenza.agent.owner"
ENROLL_FIELDS = ("type", "v", "challenge", "org_id", "enrollment_id", "public_key", "pq_public_key", "name")
ROTATE_FIELDS = ("type", "v", "challenge", "agent_id", "old_key_fingerprint", "new_key_fingerprint",
                 "new_public_key", "new_pq_public_key")
ENROLLMENT_FIELDS = ("type", "v", "org_id", "user_id", "session_id", "enrollment_id", "purpose", "agent_id", "name",
                     "agent_type", "team_id", "role_id", "capabilities", "allowed_tools", "allowed_models",
                     "max_delegation_depth", "require_hybrid", "expires_at", "issued_at")
OWNER_FIELDS = ("type", "v", "org_id", "user_id", "session_id", "agent_id", "name", "key_fingerprint", "issued_at")


def _signed_by(st, fields, kind) -> bool:
    return isinstance(st, dict) and set(st) == set(fields) and st.get("type") == kind and st.get("v") == 1


def check_sponsor(s, action, org_id, key_fp):
    """Who let the agent in, and who answered for it (Proof of Authority):

    - a person signed an enrollment with their passkey-certified session key;
      the agent's key signed that same enrollment; and every key after it was
      taken over by the one before, up to the key that signed this action;
    - its owner signed for the agent and one of these keys.

    Returns ({"enrollment": passkey fingerprint, "owner": ...}, the first key's
    statement), each only when it is there."""
    aid, at = action.get("agent_id"), action.get("recorded_at")
    if not s.get("enrollment") and not s.get("owner"):
        raise Fail("added: the file says somebody signed for the agent, but carries no signature")
    if key_fp is None:
        raise Fail("added: no key of the agent signed this action, so nobody can be shown to have let it in")
    signed, first, known = {}, None, {key_fp}
    if s.get("enrollment"):
        keys = s.get("keys") or []
        first = (keys[0].get("statement") if keys else None) or {}
        if not _signed_by(first, ENROLL_FIELDS, ENROLL_TYPE):
            raise Fail("added: the agent's key did not sign an enrollment")
        _verify_pair("added: the agent's enrollment", first["public_key"], first["pq_public_key"],
                     keys[0].get("signature"), keys[0].get("pq_signature"), canonical(first))
        pub = (first["public_key"], first["pq_public_key"])
        known = {fingerprint(*pub)}
        for k in keys[1:]:
            st = k.get("statement") or {}
            if not _signed_by(st, ROTATE_FIELDS, ROTATE_TYPE) or st["agent_id"] != aid:
                raise Fail("added: not a rotation of this agent's key")
            new = (st["new_public_key"], st["new_pq_public_key"])
            if st["old_key_fingerprint"] != fingerprint(*pub) or st["new_key_fingerprint"] != fingerprint(*new):
                raise Fail("added: a key rotation does not follow the key before it")
            _verify_pair("added: a key rotation, by the key before", *pub, k.get("old_signature"),
                         k.get("old_pq_signature"), canonical(st))
            _verify_pair("added: a key rotation, by the new key", *new, k.get("signature"), k.get("pq_signature"),
                         canonical(st))
            pub = new
            known.add(fingerprint(*pub))
        if fingerprint(*pub) != key_fp:
            raise Fail(f"added: the enrollment leads to key {fingerprint(*pub)}, not to {key_fp} that signed the action")
        e = s["enrollment"].get("statement") or {}
        if not _signed_by(e, ENROLLMENT_FIELDS, ENROLLMENT_TYPE):
            raise Fail("added: not a signed enrollment statement")
        if e["org_id"] != org_id or first["org_id"] != org_id:
            raise Fail("added: signed in another organization")
        if e["enrollment_id"] != first["enrollment_id"]:
            raise Fail(f"added: the person signed enrollment #{e['enrollment_id']}, the agent's key "
                       f"enrollment #{first['enrollment_id']}")
        if e["purpose"] == "rekey" and e["agent_id"] != aid:
            raise Fail(f"added: the person signed a new key for agent {e['agent_id']}, not for agent {aid}")
        if e["name"] is not None and e["purpose"] == "new" and e["name"] != first["name"]:
            raise Fail("added: the person signed for an agent of another name")
        if e["require_hybrid"] and not first["pq_public_key"]:
            raise Fail("added: the person asked for a hybrid key, and the agent joined without one")
        signed["enrollment"] = _session_signed(s["enrollment"], "added")
    if s.get("owner"):
        o = s["owner"].get("statement") or {}
        if not _signed_by(o, OWNER_FIELDS, OWNER_TYPE):
            raise Fail("owner: not a signed statement of the agent's owner")
        if o["org_id"] != org_id:
            raise Fail("owner: signed in another organization")
        if o["agent_id"] != aid:
            raise Fail(f"owner: signed for agent {o['agent_id']}, not for agent {aid}")
        if o["key_fingerprint"] not in known:
            raise Fail(f"owner: signed for key {o['key_fingerprint']}, which is not a key of this agent here")
        signed["owner"] = _session_signed(s["owner"], "owner")
    for kind, label in (("enrollment", "added"), ("owner", "owner")):
        if kind in signed and isinstance(at, int) and s[kind]["statement"]["issued_at"] > at + CLOCK_SKEW:
            raise Fail(f"{label}: signed after the action was recorded")
    return signed, first


def _signer_of_passkey(manifest, fp):
    """(user id, role) of the person whose passkey has this fingerprint in a
    signed manifest, or None."""
    for uid, person in (manifest.get("signers") or {}).items():
        for key in (person.get("passkeys") or {}).values():
            if passkey_fingerprint(key["public_key"]) == fp:
                return uid, person.get("role")
    return None


def _outside_their_teams(manifest, bundle, uid, agent_id):
    """True when the signed manifest lists the person as one who administers
    teams, and the signed policy has the agent in none of those."""
    teams = ((manifest.get("signers") or {}).get(uid) or {}).get("teams")
    if teams is None:
        return False
    team = (((bundle or {}).get("agents") or {}).get(str(agent_id)) or {}).get("team_id")
    return team is None or team not in teams


def delegation_path(deleg, action):
    """The hops that brought the acting agent into its chain, from the agent
    back to the chain's root: at each step the latest hop to that agent
    before the one after it."""
    hops, root, cur = deleg.get("hops") or [], deleg.get("root_agent_id"), action["agent_id"]
    path, below = [], None
    while cur != root:
        cands = [h for h in hops if h["to_agent_id"] == cur and (below is None or h["hop_id"] < below)]
        if not cands or len(path) > len(hops):
            raise Fail(f"no delegation in the file brings agent {cur} into chain {deleg.get('chain_id')}")
        h = max(cands, key=lambda x: x["hop_id"])
        path.append(h)
        cur, below = h["from_agent_id"], h["hop_id"]
    return path


def check_hop(h, manifest=None):
    """A delegation hop: the delegating agent's key signed exactly it, and -
    with a signed manifest - that key is the one the manifest lists. Returns
    the key fingerprint, or None for an unsigned hop (a keyless agent)."""
    p, sig = h.get("signed_payload"), h.get("signed_by")
    if not p or not sig:
        return None
    if p.get("from_agent_id") != h["from_agent_id"] or p.get("to_agent_id") != h["to_agent_id"]:
        raise Fail(f"delegation hop {h['hop_id']}: the signed delegation names other agents")
    # the hop that starts a chain is signed before the chain has an id (null); any other names it
    if p.get("chain_id") not in (None, h.get("chain_id")):
        raise Fail(f"delegation hop {h['hop_id']}: signed for chain {p.get('chain_id')}, not chain "
                   f"{h.get('chain_id')}")
    _verify_pair(f"delegation hop {h['hop_id']}", sig["public_key"], sig.get("pq_public_key"), sig["signature"],
                 sig.get("pq_signature"), canonical(p))
    fp = fingerprint(sig["public_key"], sig.get("pq_public_key"))
    if manifest is not None and (manifest.get("agents") or {}).get(str(h["from_agent_id"])) != fp:
        raise Fail(f"delegation hop {h['hop_id']}: agent {h['from_agent_id']}'s key is not the one in the "
                   f"signed manifest")
    return fp


CHAIN_BIND_FIELDS = ("type", "agent_id", "chain_id", "chain_root", "nonce", "issued_at")


def check_chain_bind(deleg):
    """The chain bound to its first hop (docs/agent-signing.md): the root
    agent's chain.bind statement names this chain and the SHA-256 of the
    chain's first hop, and is signed by the key that signed that hop.
    Returns (first hop, its SHA-256, bound by the root agent's signature);
    raises Fail when the statement or the chain's recorded first hop does not
    hold. (None, None, False) when the file carries no signed first hop."""
    first = [h for h in deleg.get("hops") or []
             if h.get("signed_payload") and h["signed_payload"].get("chain_id") is None]
    if len(first) > 1:
        raise Fail(f"delegation chain {deleg.get('chain_id')}: more than one hop signed as its first "
                   f"({', '.join(str(h['hop_id']) for h in first)})")
    if not first:
        if deleg.get("bind"):
            raise Fail(f"delegation chain {deleg.get('chain_id')}: a chain.bind statement, but no signed first hop")
        return None, None, False
    hop = first[0]
    root = _sha(hop["signed_payload"])
    if deleg.get("root_sha256") not in (None, root):
        raise Fail(f"delegation chain {deleg.get('chain_id')}: the first hop the server recorded "
                   f"({str(deleg.get('root_sha256'))[:16]}) is not hop {hop['hop_id']} ({root[:16]})")
    if hop.get("from_agent_id") != deleg.get("root_agent_id"):
        raise Fail(f"delegation chain {deleg.get('chain_id')}: its first hop {hop['hop_id']} is not from the "
                   f"chain's root agent {deleg.get('root_agent_id')}")
    bind = deleg.get("bind")
    if not bind:
        return hop, root, False
    st, sb = bind.get("statement") or {}, bind.get("signed_by") or {}
    if set(st) != set(CHAIN_BIND_FIELDS) or st.get("type") != "chain.bind":
        raise Fail(f"delegation chain {deleg.get('chain_id')}: the chain.bind statement has other fields")
    if st.get("chain_id") != deleg.get("chain_id") or st.get("agent_id") != deleg.get("root_agent_id"):
        raise Fail(f"delegation chain {deleg.get('chain_id')}: the chain.bind statement names chain "
                   f"{st.get('chain_id')} of agent {st.get('agent_id')}")
    if st.get("chain_root") != root:
        raise Fail(f"delegation chain {deleg.get('chain_id')}: the root agent bound the chain to another first "
                   f"hop ({str(st.get('chain_root'))[:16]}), not hop {hop['hop_id']} ({root[:16]})")
    hsb = hop.get("signed_by") or {}
    if (sb.get("public_key"), sb.get("pq_public_key")) != (hsb.get("public_key"), hsb.get("pq_public_key")):
        raise Fail(f"delegation chain {deleg.get('chain_id')}: the chain.bind statement is not signed by the key "
                   f"that signed hop {hop['hop_id']}")
    _verify_pair(f"delegation chain {deleg.get('chain_id')} chain.bind", sb["public_key"], sb.get("pq_public_key"),
                 sb.get("signature"), sb.get("pq_signature"), canonical(st))
    return hop, root, True


DEFINITION_FORM = "json-sorted-compact-utf8"   # docs/pvp/spec.md, 3.4: tool_definition
DIGEST_SOURCES = ("agent", "mcp_gateway", "a2a_gateway", "http_gateway", "egress_proxy")
_GLOB = set("*?[")


def _norm_digest(value):
    """A reported digest as the server keeps it: lowercase hex without
    "sha256:"; a value that is not a SHA-256 is not kept (None)."""
    if not isinstance(value, str) or not value:
        return None
    value = value.strip().lower()
    value = value[7:] if value.startswith("sha256:") else value
    return value if len(value) == 64 and all(c in "0123456789abcdef" for c in value) else None


def registry_entry(entries, tool):
    """The Tool Registry entry that applies to a tool, found as the server
    finds it: its exact name first, else the longest matching glob.
    Returns (pattern, entry) or (None, None)."""
    if tool in entries:
        return tool, entries[tool]
    globs = [p for p in entries if _GLOB & set(p) and fnmatch.fnmatchcase(tool, p)]
    if not globs:
        return None, None
    best = max(globs, key=len)
    return best, entries[best]


def check_tool_definition(action, bundle=None):
    """The tool's definition as the call was checked (the evidence's
    tool_definition): the digest the check was given against the one pinned
    for the tool - in the signed release when there is one. Returns (line or
    None, links not proven); raises Fail when an allowed call contradicts
    the signed Tool Registry."""
    td = action.get("tool_definition")
    if td is None:
        return None, []     # older evidence, or a call the supply chain does not judge
    if td.get("form") != DEFINITION_FORM or td.get("alg") != "sha-256" or td.get("by") not in DIGEST_SOURCES:
        raise Fail(f"tool definition: unknown form, algorithm or source ({td.get('form')}, {td.get('alg')}, "
                   f"{td.get('by')})")
    digest, pinned, by = td.get("digest"), td.get("pinned"), td["by"]
    allowed, tool, gaps = action.get("decision") == "allowed", action["tool_name"], []
    if by == "agent":
        req = action.get("requested")
        if req is not None and _norm_digest(req["payload"].get("tool_digest")) != digest:
            raise Fail("tool definition: the digest is not the one the agent signed in its request")
        who = "reported by the agent"
        gaps.append("tool: the definition's digest is the agent's own report - no Provenza gateway or proxy "
                    "computed it")
    else:
        who = f"computed by the Provenza {by}"
    shown = digest[:16] if digest else "none"
    if bundle is not None:
        reg = bundle.get("tool_registry") or {}
        mode = reg.get("mode") or "enforce"
        pattern, entry = registry_entry(reg.get("entries") or {}, tool)
        signed_pin = (entry or {}).get("pinned_digest")
        if signed_pin is None:
            return (f"tool:       definition {shown} ({who}); the signed Tool Registry pins none for {tool}",
                    gaps)
        if digest == signed_pin:
            return (f"tool:       definition {shown} ({who}) is the one the signed Tool Registry pins for "
                    f"{pattern}", gaps)
        if allowed and mode == "enforce" and entry.get("status") == "approved":
            raise Fail(f"tool definition: {'no digest' if digest is None else 'digest ' + shown} - the signed "
                       f"Tool Registry pins {signed_pin[:16]} for {pattern} (enforce), yet the action was allowed")
        if allowed:
            gaps.append(f"tool: the definition ({shown}) is not the one the signed Tool Registry pins for "
                        f"{pattern} ({signed_pin[:16]}); the registry was in {mode} mode or the entry "
                        f"{entry.get('status')} - it did not refuse it")
            return None, gaps
        return (f"tool:       definition {shown} ({who}) is not the one the signed Tool Registry pins for "
                f"{pattern} ({signed_pin[:16]}) - the call was refused", gaps)
    # no signed release: the pin is the server's word
    if pinned is None:
        return f"tool:       definition {shown} ({who}); nothing was pinned for it", gaps
    same = "is" if digest == pinned else "is NOT"
    return (f"tool:       definition {shown} ({who}) {same} the one the Tool Registry pinned ({pinned[:16]}; "
            f"the server's word - no signed release)", gaps)


def check_authority(doc, trust=None, agent_fp=None, passkey_fps=None):
    """Proof of Authority (docs/proof-of-authority.md). Returns (lines to
    print, links not proven)."""
    if doc.get("pvp") != "pvp/1" or doc.get("type") != "authority":
        raise Fail("not a Proof of Authority (pvp/1)")
    receipt = doc.get("receipt") or {}
    action, cp, fp = check_receipt(receipt, trust, agent_fp)
    lines, gaps = [], []
    allowed = action.get("decision") == "allowed"
    # the organization is the one whose signed audit log holds the action - never the file's word
    org_id, at = cp["org_id"], action.get("recorded_at")
    if doc.get("org_id") is not None and doc["org_id"] != org_id:
        raise Fail(f"the file names organization {doc['org_id']}, but the action is in the audit log of "
                   f"organization {org_id}")

    # the agent's key: its signed record, or its signed request for a gateway-executed call
    key_fp, how = None, None
    if action.get("signed_by"):
        sb = action["signed_by"]
        key_fp, how = fingerprint(sb["public_key"], sb.get("pq_public_key")), "signed the action record"
    elif action.get("requested"):
        sb = action["requested"]["signed_by"]
        key_fp, how = fingerprint(sb["public_key"], sb.get("pq_public_key")), "signed the request for this call"

    # 1-2. the signed policy and the agent's rights in it
    manifest = bundle = None
    ref = action.get("release")
    docs = []
    if ref:
        docs = doc.get("releases") or []
        if not docs:
            raise Fail(f"the action names signed release #{ref['number']}, but the file carries no releases")
        last, signed_by = check_release_chain(docs, passkey_fps)
        rel = last["release"]
        if rel["number"] != ref["number"] or rel["bundle"]["sha256"] != ref["bundle_sha256"]:
            raise Fail(f"the releases in the file end at #{rel['number']}, not at release #{ref['number']} the "
                       f"action was decided under")
        for d in docs:
            if d["bundle"].get("org_id") != org_id or d["manifest"].get("org_id") != org_id:
                raise Fail(f"release #{d['release']['number']} is another organization's, not organization "
                           f"{org_id}'s whose audit log holds the action")
        bundle, manifest = last["bundle"], last["manifest"]
        # in force when the verdict was given: signed before it, and not yet past its not_after
        # (the check comes at most CHECK_WINDOW before the record)
        times = [x["statement"].get("issued_at") for x in last.get("signatures") or []
                 if x.get("user_id") in signed_by[-1][1]]
        if allowed and isinstance(at, int):
            if isinstance(bundle.get("not_after"), int) and at > bundle["not_after"] + CHECK_WINDOW:
                raise Fail(f"release #{rel['number']} had expired (not_after) when the action was recorded, "
                           f"yet the action was allowed")
            if times and all(isinstance(t, int) for t in times) and min(times) > at + CLOCK_SKEW:
                raise Fail(f"release #{rel['number']} was signed after the action was recorded - it was not "
                           f"the release in force for it")
        signers = ", ".join(f"administrator {u} (passkey {f})" for u, f in sorted(signed_by[-1][1].items()))
        lines.append(f"policy:     release #{rel['number']} (bundle v{bundle['version']} {rel['bundle']['sha256'][:16]}) "
                     f"signed by {signers}; history verified from release #{signed_by[0][0]}")
        entry = (bundle.get("agents") or {}).get(str(action["agent_id"]))
        if entry is None:
            raise Fail(f"agent {action['agent_id']} is not in the signed policy (release #{rel['number']})")
        if allowed:
            if entry.get("status") != "active":
                raise Fail(f"the signed policy has agent {action['agent_id']} {entry.get('status')}, yet the action "
                           f"was allowed")
            if action.get("action_type") != "model_call" and action["tool_name"] not in (entry.get("allowed_tools") or []):
                raise Fail(f"the signed policy does not give agent {action['agent_id']} the tool "
                           f"{action['tool_name']}, yet the action was allowed")
        signed_fp = (manifest.get("agents") or {}).get(str(action["agent_id"]))
        if key_fp and signed_fp != key_fp:
            raise Fail(f"the agent's key {key_fp} is not the one the signed manifest lists ({signed_fp})")
        lines.append(f"rights:     the signed policy gives agent {action['agent_id']} "
                     f"{'the tool ' + action['tool_name'] if action.get('action_type') != 'model_call' else 'its models'}"
                     f"{'' if not signed_fp else '; its key ' + signed_fp + ' is the one in the signed manifest'}")
    else:
        gaps.append("policy: the action names no signed release - the organization had none in force, or the "
                    "action predates Proof of Authority; its rights rest on the server's word")

    # 2a. the tool's definition: the one approved, pinned in the signed policy
    tline, tgaps = check_tool_definition(action, bundle)
    if tline:
        lines.append(tline)
    gaps += tgaps

    # 3. the delegation chain
    if action.get("chain_id"):
        deleg = doc.get("delegation")
        if not deleg or deleg.get("chain_id") != action["chain_id"]:
            raise Fail(f"the action is in delegation chain {action['chain_id']}, but the file does not carry it")
        path = delegation_path(deleg, action)
        steps = []
        for h in path:
            if h.get("chain_id") != deleg["chain_id"]:
                raise Fail(f"delegation hop {h['hop_id']} is in chain {h.get('chain_id')}, not chain "
                           f"{deleg['chain_id']}")
            hfp = check_hop(h, manifest)
            steps.append(f"agent {h['from_agent_id']} -> agent {h['to_agent_id']} (hop {h['hop_id']}, "
                         f"{'signed by ' + hfp if hfp else 'NOT signed'})")
            if hfp is None:
                listed = manifest is not None and (manifest.get("agents") or {}).get(str(h["from_agent_id"]))
                gaps.append(f"delegation: hop {h['hop_id']} is not signed" + (
                    f" - the signed manifest lists a key for agent {h['from_agent_id']}; that it had none when it "
                    f"delegated rests on the server's word" if listed else " (a keyless agent)"))
        # which chain its first hop started: bound by the root agent's own signature,
        # or - a chain from an older SDK - only by the server's word
        first, root, bound = check_chain_bind(deleg)
        if first is not None and any(h["hop_id"] == first["hop_id"] for h in path):
            if bound:
                lines.append(f"chain:      chain {deleg['chain_id']} started with hop {first['hop_id']} "
                             f"(SHA-256 {root[:16]}) - bound by agent {deleg['root_agent_id']}'s own signature "
                             f"(chain.bind)")
            else:
                gaps.append(f"delegation: that hop {first['hop_id']} started chain {deleg['chain_id']} rests on the "
                            f"server's word - the root agent signed no chain.bind (an older SDK)")
        incoming = path[0] if path else None
        signed_hop = (incoming or {}).get("signed_payload") or {}
        tools = signed_hop.get("delegated_tools")
        if allowed and tools is not None and action["tool_name"] not in tools:
            raise Fail(f"the delegation to agent {action['agent_id']} does not pass on {action['tool_name']}, yet "
                       f"the action was allowed")
        # the grant's lifetime counts from its signed issued_at (expires_in seconds)
        ttl, issued = signed_hop.get("expires_in"), signed_hop.get("issued_at")
        if allowed and isinstance(at, int) and isinstance(ttl, int) and ttl > 0 and isinstance(issued, int) \
                and at > issued + ttl + CHECK_WINDOW:
            raise Fail(f"the delegation to agent {action['agent_id']} (hop {incoming['hop_id']}) had expired when "
                       f"the action was recorded, yet the action was allowed")
        verified_root = deleg.get("root_agent_id")
        lines.append("delegation: " + ("; ".join(reversed(steps)) if steps else
                                       f"agent {action['agent_id']} is the chain's root"))
    else:
        verified_root = None
        lines.append(f"delegation: none - agent {action['agent_id']} acted on its own rights")

    # 3a. who let the agent in, and who answers for it, when they signed
    if "sponsor" in doc and doc["sponsor"] is None:
        lines.append(f"added:      nobody signed for agent {action['agent_id']} - who added it rests on the server's word")
    elif doc.get("sponsor"):
        sp = doc["sponsor"]
        signed, first = check_sponsor(sp, action, org_id, key_fp)
        who = {}
        for kind, sfp in signed.items():
            who[kind] = f"user {sp[kind]['statement']['user_id']} with passkey {sfp}"
            if manifest is None:
                continue
            # in any release of the history: whoever added the agent may have left since
            found = next(filter(None, (_signer_of_passkey(d["manifest"], sfp) for d in reversed(docs))), None)
            if found is None:
                gaps.append(f"{'added' if kind == 'enrollment' else 'owner'}: passkey {sfp} is in no signed manifest - "
                            f"the standing of the person who signed for the agent rests on the server's word")
            else:
                who[kind] = f"{found[1]} {found[0]} with passkey {sfp} (listed in a signed manifest)"
        if "enrollment" in signed:
            e, turns = sp["enrollment"]["statement"], len(sp["keys"]) - 1
            what = f"added as '{first['name']}'" if e["purpose"] == "new" else "given a new key"
            lines.append(f"added:      agent {action['agent_id']} was {what} by {who['enrollment']} on "
                         f"{_when(e['issued_at'])}; the agent's own key signed the same enrollment "
                         f"#{e['enrollment_id']}" + (f", and was rotated {turns} time(s) since" if turns else ""))
        if "owner" in signed:
            lines.append(f"owner:      {who['owner']} answers for agent {action['agent_id']}, signed "
                         f"{_when(sp['owner']['statement']['issued_at'])}")
    # 4. the agent's own signature
    if key_fp:
        lines.append(f"agent:      agent {action['agent_id']} {how} with key {key_fp}")
    elif action.get("executed_by"):
        gaps.append(f"agent: the agent did not sign this call - only its API key identified it to the "
                    f"{action['executed_by']}")
    # 4a. the egress proxy's own receipt: its key, registered before the release, is in the signed manifest
    if action.get("witness"):
        wfp = action["witness"]["key_fingerprint"]          # check_receipt verified it is the receipt's key
        listed = sorted(pid for pid, px in ((manifest or {}).get("egress_proxies") or {}).items()
                        if px.get("key_fingerprint") == wfp)
        if listed:
            lines.append(f"witness:    egress proxy {', '.join(listed)} signed its receipt for this action with key "
                         f"{wfp}, the one in the signed manifest")
        elif manifest is not None:
            gaps.append(f"witness: the proxy key {wfp} that signed the receipt is not in the signed manifest "
                        f"(registered after the release?) - which proxy it is rests on the server's word")
        else:
            lines.append(f"witness:    an egress proxy signed its receipt for this action with key {wfp}")
    # 0. the task a person gave, when the call names one
    if action.get("mandate"):
        m = doc.get("mandate")
        if not m:
            raise Fail(f"the action names task #{action['mandate']['id']}, but the file does not carry it")
        # the root of the action's own chain, walked above - never a root the file names otherwise
        mfp = check_mandate(m, action, org_id, verified_root)
        st, who, listed = m["statement"], f"user {m['statement']['user_id']}", False
        if manifest is not None:
            found = _signer_of_passkey(manifest, mfp)
            if found is None:
                gaps.append(f"task: passkey {mfp} is not in the signed manifest (added after the release?) - the "
                            f"standing of the person who gave the task rests on the server's word")
            else:
                who, listed = f"{found[1]} {found[0]}", True
                if _outside_their_teams(manifest, bundle, found[0], st["agent_id"]):
                    gaps.append(f"task: the signed policy has agent {st['agent_id']} in none of the teams user "
                                f"{found[0]} administers - that they could give it the task rests on the server's word")
        scope = "all of its tools" if st["tools"] is None else ", ".join(st["tools"])
        lines.insert(0, f"task:       task #{m['mandate_id']} given by {who} with passkey {mfp}"
                        f"{' (listed in the signed manifest)' if listed else ''} to agent {st['agent_id']} for "
                        f"{st['valid_hours']} h ({scope}): {st['task'][:120]}")
        ended = task_end(m)
        if ended:
            when = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ended[0]))
            lines.insert(1, f"            ended {when} by user {ended[1]}, signed"
                            f"{' (a new task replaced it)' if m['ended']['statement']['type'] == MANDATE_TYPE else ''}")
    # 5. the person's approval
    if receipt.get("approval"):
        ap = receipt["approval"]
        afp = passkey_fingerprint(ap["passkey"]["public_key"])
        who = f"user {ap['statement']['user_id']}"
        listed = False
        if manifest is not None:
            found = _signer_of_passkey(manifest, afp)
            if found is None:
                gaps.append(f"approval: passkey {afp} is not in the signed manifest (added after the release?) - "
                            f"the approver's standing rests on the server's word")
            else:
                who, listed = f"{found[1]} {found[0]}", True
                if _outside_their_teams(manifest, bundle, found[0], action["agent_id"]):
                    raise Fail(f"approval: user {found[0]} administers teams, and agent {action['agent_id']} is in none "
                               f"of them in the signed policy")
        lines.append(f"approval:   approved by {who} with passkey {afp}"
                     f"{' (listed in the signed manifest)' if listed else ''}")
    # 5a. every passkey assertion was made for the relying party the signed manifests name
    #     (the release signatures were checked against their governing manifest's)
    if manifest is not None:
        rp_id = manifest.get("rp_id")
        if rp_id is None or any(d["manifest"].get("rp_id") is None or
                                (d.get("governed_by") or {}).get("manifest", d["manifest"]).get("rp_id") is None
                                for d in doc.get("releases") or []):
            gaps.append("passkeys: a signed manifest names no relying party (a release made before manifests "
                        "named it) - which site the passkeys signed for was not checked")
        if rp_id is not None:
            if receipt.get("approval"):
                _assertion_rp(receipt["approval"]["certificate"]["assertion"], rp_id, "approval")
            if doc.get("mandate"):
                _assertion_rp(doc["mandate"]["certificate"]["assertion"], rp_id, "task")
                end = doc["mandate"].get("ended")
                if end and end.get("certificate"):
                    _assertion_rp(end["certificate"]["assertion"], rp_id, "task end")
            for kind, label in (("enrollment", "added"), ("owner", "owner")):
                if (doc.get("sponsor") or {}).get(kind):
                    _assertion_rp(doc["sponsor"][kind]["certificate"]["assertion"], rp_id, label)
            lines.append(f"passkeys:   every passkey signature here was made for {rp_id}, the relying party the "
                         f"signed manifest names")
    # 6. the record
    lines.append(f"record:     sealed in seal {receipt['seal']['seal_id']}; checkpoint of {cp['tree_size']} records "
                 f"of organization {cp['org_id']} signed by {fp}")
    return action, lines, gaps


def merkle_root(hashes):
    """RFC 9162 Merkle tree hash over leaf data (here: evidence hashes)."""
    if not hashes:
        return hashlib.sha256(b"").digest()
    level = [_leaf(h) for h in hashes]

    def mth(nodes):
        if len(nodes) == 1:
            return nodes[0]
        k = 1
        while k * 2 < len(nodes):
            k *= 2
        return _node(mth(nodes[:k]), mth(nodes[k:]))
    return mth(level)


def check_completeness(doc, trust=None):
    """A completeness report: consecutive chained seals, each one's audit
    record in the signed log and its root exactly the Merkle root of the
    evidence given for it. Returns (all members, the agent's members,
    first seal, last seal, checkpoint fingerprints)."""
    if doc.get("pvp") != "pvp/1" or doc.get("type") != "completeness":
        raise Fail("not a completeness report (pvp/1)")
    seals_ = doc.get("seals") or []
    if not seals_:
        raise Fail("the report carries no seals")
    prev, members_all, fps, org = None, [], set(), None
    for s in seals_:
        payload, cp, fp = check_proof(s["audit_proof"], trust if trust is not None else Trust())
        fps.add(fp)
        if (payload.get("entity_type"), payload.get("entity_id")) != (SEAL_ENTITY, s["seal_id"]):
            raise Fail(f"seal {s['seal_id']}: its audit record is not that seal's")
        org = payload["org_id"] if org is None else org
        if payload["org_id"] != org:
            raise Fail("the seals belong to different organizations")
        meta = payload.get("metadata") or {}
        if "prev_seal_id" not in meta:
            raise Fail(f"seal {s['seal_id']} predates the seal chain - completeness cannot be shown that far back")
        members = s.get("members") or []
        if len(members) != meta.get("size"):
            raise Fail(f"seal {s['seal_id']}: {len(members)} actions given, the seal holds {meta.get('size')}")
        ids = [m["action_id"] for m in members]
        if ids != sorted(ids) or len(set(ids)) != len(ids) or (ids and (ids[0], ids[-1]) != (
                meta.get("first_action_id"), meta.get("last_action_id"))):
            raise Fail(f"seal {s['seal_id']}: the actions given are not the ones it seals")
        root = merkle_root([hashlib.sha256(canonical(m)).digest() for m in members])
        if root.hex() != meta.get("root"):
            raise Fail(f"seal {s['seal_id']}: the actions given do not hash to its root - one was added, "
                       f"dropped or altered")
        if prev is not None and (meta.get("prev_seal_id"), meta.get("prev_root")) != (prev[0], prev[1]):
            raise Fail(f"seal {s['seal_id']} does not follow seal {prev[0]} - a seal is missing between them")
        prev = (s["seal_id"], meta.get("root"))
        members_all += members
    mine = [m for m in members_all if m.get("agent_id") == doc.get("agent_id")]
    return members_all, mine, seals_[0]["seal_id"], seals_[-1]["seal_id"], fps


def _first_is_genesis(doc) -> bool:
    """The report's first seal is the organization's very first one: nothing
    was sealed before it."""
    rec = doc["seals"][0]["audit_proof"]["record"]
    meta = (json.loads(rec["canonical"]).get("metadata") or {})
    return "prev_seal_id" in meta and meta["prev_seal_id"] is None


def _jcs_number(x):
    if isinstance(x, bool):
        raise ValueError("bool is not a number")
    if isinstance(x, int):
        if abs(x) > 2 ** 53 - 1:
            raise ValueError("integer outside the I-JSON range")
        return str(x)
    from decimal import Decimal
    import math
    if not math.isfinite(x):
        raise ValueError("non-finite number")
    if x == 0:
        return "0"
    _, digits, exp = Decimal(repr(abs(x))).as_tuple()
    digits = list(digits)
    while len(digits) > 1 and digits[-1] == 0:
        digits.pop()
        exp += 1
    d = "".join(map(str, digits))
    k, n = len(d), exp + len(d)
    sign = "-" if x < 0 else ""
    if k <= n <= 21:
        return sign + d + "0" * (n - k)
    if 0 < n <= 21:
        return sign + d[:n] + "." + d[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + d
    e = n - 1
    return f"{sign}{d[0]}{'.' + d[1:] if k > 1 else ''}e{'+' if e > 0 else '-'}{abs(e)}"


def jcs(v) -> bytes:
    """RFC 8785, written independently of the server's app/pvp/jcs.py."""
    def ser(v):
        if v is None:
            return "null"
        if v is True or v is False:
            return "true" if v else "false"
        if isinstance(v, (int, float)):
            return _jcs_number(v)
        if isinstance(v, str):
            return json.dumps(v, ensure_ascii=False)
        if isinstance(v, list):
            return "[" + ",".join(ser(i) for i in v) + "]"
        if isinstance(v, dict):
            keys = sorted(v, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
            return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + ser(v[k]) for k in keys) + "}"
        raise ValueError("not a JSON value")
    return ser(v).encode("utf-8")


def _b64url_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _jcs_digest(v):
    return "sha256:" + hashlib.sha256(jcs(v)).hexdigest()


REVOCATIONS_FORMAT = "provenza.manifest-revocations/1"
REVOCATION_ENTITY = "agent_manifest_revocation"
REVOCATION_FIELDS = ("manifest_id", "revoked_at", "reason", "revoked_by")


def check_revocations(doc, trust):
    """The organization's Agent Manifest revocations (GET
    /agent-manifests/revocations): numbered 1..n with none missing, each
    linked to the one before it by hash, each an audit record in the signed
    log carrying exactly these fields, and each record signed (Ed25519, as
    the agent-manifest SDK checks it) by the key the list names. Returns
    (entries, checkpoint fingerprints, the records' key fingerprint)."""
    if doc.get("format") != REVOCATIONS_FORMAT:
        raise Fail("not a Provenza manifest revocation list (format)")
    key = doc.get("key") or {}
    pub = key.get("public_key")
    if not isinstance(pub, str):
        raise Fail("the list names no key")
    kfp = fingerprint(pub, key.get("pq_public_key"))
    if kfp != key.get("fingerprint"):
        raise Fail("the list's key does not have the fingerprint it states")
    kid = hashlib.sha256(base64.b64decode(pub)).hexdigest()
    audit_fp = check_documents_key(key, doc.get("org_id"))
    entries = doc.get("revocations") or []
    prev, fps = None, set()
    for i, e in enumerate(entries, 1):
        rec = e.get("record") or {}
        if e.get("seq") != i:
            raise Fail(f"revocation {i}: the list goes on with number {e.get('seq')} - one is missing or repeated")
        fields = {k: rec.get(k) for k in REVOCATION_FIELDS}
        if not all(isinstance(v, str) for v in fields.values()):
            raise Fail(f"revocation {i}: a signed field is missing")
        h = hashlib.sha256(jcs(fields)).hexdigest()
        if h != e.get("record_sha256"):
            raise Fail(f"revocation {i}: its fields do not hash to record_sha256 - it was altered")
        if e.get("prev_record_sha256") != prev:
            raise Fail(f"revocation {i} does not follow revocation {i - 1} - one between them was removed")
        if not e.get("audit_proof"):
            raise Fail(f"revocation {i} is not shown in the audit log")
        payload, cp, fp = check_proof(e["audit_proof"], trust)
        fps.add(fp)
        meta = payload.get("metadata") or {}
        if (payload.get("org_id") != doc.get("org_id") or payload.get("entity_type") != REVOCATION_ENTITY
                or payload.get("action") != "agent_manifest_revoked"):
            raise Fail(f"revocation {i}: its audit record is not this organization's revocation")
        if (meta.get("seq"), meta.get("record_sha256"), meta.get("prev_record_sha256")) != (i, h, prev) or any(
                meta.get(k) != fields[k] for k in REVOCATION_FIELDS):
            raise Fail(f"revocation {i}: differs from the one the audit log recorded")
        if rec.get("signer_key_id") != kid:
            raise Fail(f"revocation {i}: signer_key_id does not name the list's key")
        sig = rec.get("revocation_signature")
        if not isinstance(sig, str) or not _verify_ed25519(pub, base64.b64encode(_b64url_decode(sig)).decode(),
                                                           jcs(fields)):
            raise Fail(f"revocation {i}: the signature does not verify with the list's key")
        prev = h
    vouching = {kfp, audit_fp} - {None}   # the audit key itself, or the one that certified this key
    if entries and not vouching & fps and not any(fp in trust for fp in vouching):
        raise Fail(f"the records are signed by {kfp}, which signed none of the checkpoints and you did not name")
    return entries, fps, kfp


def check_trace(doc, trust):
    if doc.get("format") != "provenza.trace-export/1":
        raise Fail("not a Provenza TRACE export (format)")
    parts = (doc.get("jwt") or "").split(".")
    if len(parts) != 3:
        raise Fail("jwt: not a compact JWS")
    header, claims = json.loads(_b64url_decode(parts[0])), json.loads(_b64url_decode(parts[1]))
    if header.get("alg") != "EdDSA":
        raise Fail("jwt: alg must be EdDSA")
    if claims.get("eat_profile") != TRACE_PROFILE:
        raise Fail("jwt: not a TRACE v0.2 record (eat_profile)")
    if doc.get("claims") is not None and doc["claims"] != claims:
        raise Fail("the claims shown beside the JWT are not the signed ones")
    jwk = (claims.get("cnf") or {}).get("jwk") or {}
    if (jwk.get("kty"), jwk.get("crv")) != ("OKP", "Ed25519"):
        raise Fail("cnf.jwk is not an Ed25519 key")
    pub = base64.b64encode(_b64url_decode(jwk["x"])).decode()
    key = doc.get("key") or {}
    if key.get("public_key") != pub:
        raise Fail("the export's key is not the key in cnf.jwk")
    fp = fingerprint(pub, key.get("pq_public_key"))
    if header.get("kid") != fp or jwk.get("kid") != fp:
        raise Fail("kid does not name the signing key")
    subject = str(claims.get("subject") or "")
    org = re.match(r"did:provenza:org-([0-9]{1,18}):", subject)
    audit_fp = check_documents_key(key, int(org.group(1)) if org else None)
    if trust and fp not in trust:
        _require_trust(audit_fp or fp, {}, trust, "the trust record")
    _verify_pair("trust record", pub, key.get("pq_public_key"), base64.b64encode(_b64url_decode(parts[2])).decode(),
                 doc.get("pq_signature"), f"{parts[0]}.{parts[1]}".encode("ascii"))
    receipts = doc.get("receipts") or []
    refs = {r["id"]: r for r in claims.get("references") or [] if r.get("rel") == "pvp-receipt"}
    if not receipts or len(refs) != len(receipts):
        raise Fail("the export does not carry the receipts the record references")
    for r in receipts:
        ref = refs.get(str((r.get("action") or {}).get("action_id")))
        if ref is None or ref.get("digest") != _jcs_digest(r):
            raise Fail("a receipt differs from the one the signed record references")
        check_receipt(r, trust)
    transcript = (claims.get("tool_transcript") or {})
    if transcript.get("hash") != _jcs_digest([r["action"] for r in receipts]) \
            or transcript.get("call_count") != len(receipts):
        raise Fail("tool_transcript does not hash the actions carried")
    return claims, fp


def cmd_receipt(args) -> int:
    doc = _load(args.file)
    trust = Trust(args.fingerprint)
    action, cp, fp = check_receipt(doc, trust, args.agent_fingerprint, args.approver_passkey, args.proxy_fingerprint)
    # a refused call was never executed: the gateway decided it and is the witness of that
    did = {"allowed": "executed", "denied": "refused"}.get(action.get("decision"), "recorded")
    who = (f"signed by agent key {fingerprint(action['signed_by']['public_key'], action['signed_by'].get('pq_public_key'))}"
           if action.get("signed_by") else f"{did} and witnessed by the Provenza {action['executed_by']}")
    print(f"VERIFIED  action {action['action_id']} ({action['tool_name']}, {action['decision']}) of agent "
          f"{action['agent_id']}: {who}")
    # the decision in plain words, as the sealed record holds it (part of what was verified)
    why = action.get("reason") or "no reason recorded"
    code = f" ({action['reason_code']})" if action.get("reason_code") else ""
    rel = action.get("release")
    under = (f"; policy release #{rel['number']} (its signatures: 'authority')"
             if isinstance(rel, dict) and rel.get("number") else "")
    print(f"          decided: {action['decision']} - {why}{code}{under}")
    print(f"          sealed in seal {doc['seal']['seal_id']}, audit record of organization {cp['org_id']}, "
          f"checkpoint of {cp['tree_size']} records signed by {fp}")
    if action.get("witness"):
        w = action["witness"]["statement"]
        print(f"          witnessed by egress proxy key {action['witness']['key_fingerprint']} (agent signature "
              f"{w.get('agent_signature')}; signed policy "
              f"{'release #%s' % w['policy']['release'] if w.get('policy') else 'none'})")
    if action.get("tool_definition"):
        td = action["tool_definition"]
        print(f"          tool definition {(td.get('digest') or 'none')[:16]} ({td.get('form')}, by {td.get('by')}); "
              f"pinned {(td.get('pinned') or 'none')[:16]} - checked against the signed release by 'authority'")
    if doc.get("approval"):
        ap = doc["approval"]
        print(f"          approved by user {ap['statement']['user_id']} (approval {ap['approval_id']}): signed with "
              f"their session key, certified by passkey {passkey_fingerprint(ap['passkey']['public_key'])}")
        if not args.approver_passkey:
            print("note: no --approver-passkey given - this proves a passkey approved it, not whose")
    if doc.get("current_decision") and doc["current_decision"] != action["decision"]:
        print(f"          decided later: {doc['current_decision']} (a human approval; not part of the proof)")
    if not args.agent_fingerprint and action.get("signed_by"):
        print("note: no --agent-fingerprint given - this proves the action was signed, not by whose key")
    _note(trust)
    return 0


def cmd_release(args) -> int:
    rel, signed = check_release(_load(args.file), args.passkey)
    print(f"VERIFIED  policy release #{rel['number']}: bundle v{rel['bundle']['version']} "
          f"{rel['bundle']['sha256'][:16]}, manifest v{rel['manifest']['version']} {rel['manifest']['sha256'][:16]}")
    for uid, fp in sorted(signed.items()):
        print(f"          signed by administrator {uid} with passkey {fp}")
    if not args.passkey:
        print("note: no --passkey given - this proves the quorum of the manifest it names signed, not that "
              "the manifest's passkeys are the ones you trust")
    return 0


def cmd_authority(args) -> int:
    doc = _load(args.file)
    trust = Trust(args.fingerprint)
    action, lines, gaps = check_authority(doc, trust, args.agent_fingerprint, args.passkey)
    head = "VERIFIED" if not gaps else "VERIFIED, WITH GAPS"
    print(f"{head}  proof of authority for action {action['action_id']} ({action['tool_name']}, "
          f"{action['decision']}) of agent {action['agent_id']}")
    for line in lines:
        print("          " + line)
    for g in gaps:
        print("not proven: " + g)
    if not args.passkey and action.get("release"):
        print("note: no --passkey given - this proves the policy's quorum signed, not that those passkeys are the "
              "ones you trust")
    _note(trust)
    return 1 if gaps and args.require_full else 0


def _when(t):
    import datetime as _dt
    return _dt.datetime.fromtimestamp(t, _dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def cmd_completeness(args) -> int:
    doc = _load(args.file)
    trust = Trust(args.fingerprint)
    members, mine, first, last, fps = check_completeness(doc, trust)
    span = (min(m["recorded_at"] for m in members), max(m["recorded_at"] for m in members))
    period = doc.get("period") or {}
    since, until = period.get("since", span[0]), period.get("until", span[1])
    inside = [m for m in mine if since <= m["recorded_at"] <= until]
    print(f"VERIFIED  seals {first}..{last} are unbroken: {len(members)} action(s) recorded between "
          f"{_when(span[0])} and {_when(span[1])}, signed by {', '.join(sorted(fps))}")
    print(f"          agent {doc.get('agent_id')}: {len(inside)} action(s) in the period "
          f"{_when(since)} - {_when(until)}, and no other in these seals")
    by = {}
    for m in inside:
        by[m["decision"]] = by.get(m["decision"], 0) + 1
    if by:
        print("          " + ", ".join(f"{n} {d}" for d, n in sorted(by.items())))
    for m in inside[: args.list]:
        print(f"          #{m['action_id']}  {_when(m['recorded_at'])}  {m['tool_name']}  {m['decision']}")
    gap = False
    if span[0] > since and not _first_is_genesis(doc):
        gap = True
        print(f"not proven: the seals start at {_when(span[0])}, after the period's start - an earlier seal "
              f"may hold actions of the period")
    if span[1] < until:
        issued = doc.get("issued_at")
        print(f"note: the last sealed action is at {_when(span[1])}; for the rest of the period the report rests "
              f"on the server's word that nothing more was recorded"
              f"{' before it was issued at ' + _when(issued) if isinstance(issued, int) else ''}")
    if gap and args.require_full:
        _note(trust)
        return 1
    print("note: actions Provenza never saw (a tool called directly, without the egress lockdown or the "
          "sensor) cannot be in any report")
    _note(trust)
    return 0


def cmd_revocations(args) -> int:
    doc = _load(args.file)
    trust = Trust(args.fingerprint)
    entries, fps, kfp = check_revocations(doc, trust)
    issued = doc.get("issued_at")
    if not entries:
        print(f"the list of organization {doc.get('org_id')} holds no revocation - an empty list cannot be "
              f"proven complete; compare it with one you saved earlier")
        return 0 if not args.require_full else 1
    last = entries[-1]["record"]
    print(f"VERIFIED  {len(entries)} Agent Manifest revocation(s) of organization {doc.get('org_id')}, numbers "
          f"1 to {len(entries)} with none missing or altered, each a record of the signed audit log "
          f"(checkpoints signed by {', '.join(sorted(fps))})")
    print(f"          the records are signed by {kfp} (signer_key_id {doc['key']['signer_key_id'][:16]}...), "
          f"as the agent-manifest SDK checks them")
    for e in entries[-args.list:] if args.list else entries:
        r = e["record"]
        print(f"          #{e['seq']}  {r['revoked_at']}  {r['reason']:<19} {r['manifest_id']}  agent {e.get('agent_id')}")
    if args.crl:
        with open(args.crl, "w", encoding="utf-8") as f:
            for e in entries:
                f.write(json.dumps(e["record"], separators=(",", ":")) + "\n")
        print(f"          wrote {args.crl}: FileCRL / SQLiteCRL with trusted_signer_key = the key above")
    print(f"note: the newest revocation listed is #{len(entries)} ({last['revoked_at']}); one made after the list "
          f"was issued{' at ' + _when(issued) if isinstance(issued, int) else ''} is not in it. A newer list must "
          f"still hold these {len(entries)} first")
    _note(trust)
    return 0


def cmd_trace(args) -> int:
    doc = _load(args.file)
    trust = Trust(args.fingerprint)
    claims, fp = check_trace(doc, trust)
    print(f"VERIFIED  TRACE v0.2 trust record (level {doc.get('level')}) for {claims['subject']}: "
          f"{claims['tool_transcript']['call_count']} action(s), appraisal {claims['appraisal']['status']}, "
          f"policy {claims['policy']['enforcement_mode']}")
    print(f"          signed EdDSA{' + ML-DSA-65' if doc.get('pq_signature') else ''} by {fp}; every receipt verifies")
    _note(trust)
    return 0


# ---------------------------------------------------------------------------
# Incident bundle (docs/incident-bundle.md)
# ---------------------------------------------------------------------------

AGENT_RELEASE_TYPE = "provenza.agent.release"
# audit records about what governs every agent (app/pvp/incident_bundle.py CONTEXT)
INCIDENT_CONTEXT = ("kill_switch", "behavior_monitor", "policy_release", "agent_identity", "tool_registry")


def _audit_time(payload):
    import datetime as _dt
    t = _dt.datetime.strptime(payload["created_at"], "%Y-%m-%dT%H:%M:%S.%fZ")
    return t.replace(tzinfo=_dt.timezone.utc).timestamp()


def _signed_by_person(m, label, passkey_fps):
    fp = _session_signed(m, label)
    if passkey_fps and fp not in passkey_fps:
        raise Fail(f"{label}: signed with passkey {fp}, not one of the passkeys you gave")
    return fp


def check_incident(doc, trust=None, agent_fp=None, passkey_fps=None):
    """An incident bundle. Returns (summary lines, timeline events, gaps);
    an event is (unix time, who vouches for it, text)."""
    if doc.get("pvp") != "pvp/1" or doc.get("type") != "incident":
        raise Fail("not an incident bundle (pvp/1)")
    org, agent, inc = doc["org_id"], doc["agent"], doc["incident"]
    aid = agent["id"]
    since, until = doc["window"]["since"], doc["window"]["until"]
    if inc.get("agent_id") != aid:
        raise Fail("the incident is not about the agent the bundle describes")
    trust = trust if trust is not None else Trust()
    lines, events, gaps = [], [], []
    keys = set()

    # every action recorded in the window, shown to be all of them
    comp = doc.get("completeness")
    if comp:
        if comp.get("org_id") != org or comp.get("agent_id") != aid:
            raise Fail("the completeness report is about another agent or organization")
        members, mine, first, last, fps = check_completeness(comp, trust)
        keys |= fps
        inside = [m for m in mine if since <= m["recorded_at"] <= until]
        for m in inside:
            events.append((m["recorded_at"], "signed log",
                           f"action #{m['action_id']} {m.get('tool_name')} {m.get('decision')}"))
        lines.append(f"actions: {len(inside)} recorded in the window, and no other (seals {first}..{last})")
        span = (min(x["recorded_at"] for x in members), max(x["recorded_at"] for x in members))
        if span[0] > since and not _first_is_genesis(comp):
            gaps.append(f"the seals start at {_when(span[0])}, after the window's start - an earlier seal may "
                        f"hold actions of the window")
    else:
        gaps.append(f"no proof that the actions are all of them: {doc.get('completeness_gap') or 'not given'}")

    # the audit records about the agent, each in the signed log
    task_ids = {t.get("mandate_id") for t in doc.get("tasks") or []}
    quarantine = None
    for p in doc.get("audit") or []:
        payload, cp, fp = check_proof(p, trust)
        keys.add(fp)
        if payload["org_id"] != org:
            raise Fail("an audit record of another organization")
        et, eid, meta = payload.get("entity_type"), payload.get("entity_id"), payload.get("metadata") or {}
        if not ((et == "agent" and eid == aid) or et in INCIDENT_CONTEXT or (et == "task_mandate" and eid in task_ids)):
            raise Fail(f"audit record {payload['seq']} ({et} {eid}) is not about this agent")
        who = f" by user {payload['actor_user_id']}" if payload.get("actor_user_id") else ""
        text = f"{et} {payload.get('action')}{who}"
        if et == "agent" and payload.get("action") == "quarantined":
            c = meta.get("contained") or {}
            text += f" - {c.get('reason') or 'behaviour score ' + str(meta.get('score'))}"
            if meta.get("incident_id") == inc["id"]:
                quarantine = meta
        events.append((_audit_time(payload), "signed log", text))
    if doc.get("audit_truncated"):
        gaps.append("more audit records fell in the window than the bundle carries")

    # the incident: in the signed log when it is a quarantine, otherwise the server's word
    if quarantine is not None:
        lines.append(f"incident #{inc['id']} ({inc['incident_type']}): its record is in the signed audit log")
    else:
        gaps.append(f"incident #{inc['id']} ({inc['incident_type']}) itself rests on the server's word")
    events.append((inc["at"], "signed log" if quarantine is not None else "server",
                   f"INCIDENT #{inc['id']} {inc['incident_type']} ({inc.get('severity')})"))
    for o in doc.get("other_incidents") or []:
        events.append((o["at"], "server", f"incident #{o['id']} {o['incident_type']} ({o.get('severity')})"))

    # the checks: those the agent asked for itself carry its signed request
    checks = doc.get("checks") or []
    signed_checks, by_id = 0, {}
    for c in checks:
        by_id[c["check_id"]] = c
        flag = " [past its boundaries]" if c.get("boundary") else ""
        text = f"check #{c['check_id']} {c.get('tool_name')} {c.get('decision')}{flag}: {c.get('reason')}"
        if c.get("requested"):
            as_checked = {**c, "agent_id": aid, "mandate": {"id": c.get("mandate_id")}}
            as_checked["state"] = {"sha256": c["state_sha256"], "by": c.get("state_by") or "agent"} \
                if c.get("state_sha256") else None
            fp = check_requested(c["requested"], as_checked)
            if agent_fp and fp != agent_fp:
                raise Fail(f"check #{c['check_id']}: the request is signed by {fp}, not the agent key you gave")
            keys.add(fp)
            signed_checks += 1
            events.append((c["at"], "agent's key", text))
        else:
            events.append((c["at"], "server", text))
    boundary = [c for c in checks if c.get("boundary")]
    lines.append(f"checks: {len(checks)} in the window, {signed_checks} asked for in the agent's own signed "
                 f"request; {len(boundary)} refused for reaching past its boundaries"
                 + (f" ({', '.join(sorted({str(c.get('tool_name')) for c in boundary}))})" if boundary else ""))
    if len(checks) > signed_checks:
        gaps.append(f"{len(checks) - signed_checks} check(s) the agent did not sign rest on the server's word")
    if doc.get("checks_truncated"):
        gaps.append("more checks fell in the window than the bundle carries")
    if quarantine is not None:
        led = [r.get("check_id") for r in (quarantine.get("contained") or {}).get("refusals") or []]
        if led:
            own = [i for i in led if (by_id.get(i) or {}).get("requested")]
            lines.append(f"the quarantine names {len(led)} refusal(s) that led to it; the agent signed the "
                         f"request of {len(own)} of them")

    # what people signed: tasks, decisions on held calls, the release
    for m in doc.get("tasks") or []:
        st = m.get("statement") or {}
        check_mandate(m, {"mandate": {"id": m.get("mandate_id"), "statement_sha256": _sha(st)},
                          "decision": "denied"}, org)
        _signed_by_person(m, "task", passkey_fps)
        to = "" if st.get("agent_id") == aid else f" (given to agent {st.get('agent_id')})"
        events.append((st["issued_at"], "person's passkey",
                       f"task #{m['mandate_id']} given by user {st['user_id']}{to}: {str(st.get('task'))[:80]}"))
        end = task_end(m)
        if end:
            events.append((end[0], "person's passkey", f"task #{m['mandate_id']} ended by user {end[1]}"))
    for a in doc.get("approvals") or []:
        if not a.get("signed"):
            events.append((a["decided_at"], "server", f"held call #{a['action_id']}: {a['decision']}"))
            continue
        st = a["signed"].get("statement") or {}
        if st.get("type") != APPROVAL_TYPE or st.get("action_id") != a["action_id"] \
                or st.get("decision") != a["decision"] \
                or any(st.get(k) != a["action"].get(k) for k in APPROVAL_FIELDS) or st.get("agent_id") != aid \
                or st.get("state_sha256") != a["action"].get("state_sha256"):
            raise Fail(f"approval {a['approval_id']}: the signed decision is about another call")
        _signed_by_person(a["signed"], "approval", passkey_fps)
        events.append((st["issued_at"], "person's passkey",
                       f"held call #{a['action_id']} {a['action'].get('tool_name')}: {a['decision']} by user "
                       f"{st['user_id']}"))
    rel = doc.get("release")
    if rel:
        st = rel.get("statement") or {}
        if st.get("type") != AGENT_RELEASE_TYPE or st.get("agent_id") != aid or st.get("org_id") != org:
            raise Fail("release: not a signed release of this agent")
        _signed_by_person(rel, "release", passkey_fps)
        events.append((st["issued_at"], "person's passkey",
                       f"released from quarantine (incident #{st.get('incident_id')}) by user {st['user_id']}"))

    # the delegation hops, each signed by the agent that delegated
    for d in doc.get("delegation") or []:
        for h in d.get("hops") or []:
            fp = check_hop(h)
            if fp and agent_fp and h["from_agent_id"] == aid and fp != agent_fp:
                raise Fail(f"delegation hop {h['hop_id']}: signed by {fp}, not the agent key you gave")
        state = d.get("status")
        if d.get("breaker_tripped_at"):
            events.append((d["breaker_tripped_at"], "server", f"chain #{d['chain_id']} halted ({state})"))

    # the stops that covered the agent: what they reached, signed by the points themselves
    for s in doc.get("stops") or []:
        sid = s.get("stop_id")
        if not s.get("receipt"):
            gaps.append(f"stop #{sid}: no receipt in the file ({s.get('receipt_gap') or 'not given'})")
        else:
            receipt, _, fp, anchored = check_stop(s["receipt"], trust, passkey_fps)
            keys.add(fp)
            srv = receipt.get("server") or {}
            if receipt["stop_id"] != sid or receipt["org_id"] != org or \
                    aid not in set(srv.get("agents_covered") or []) | set(srv.get("agents_suspended") or []):
                raise Fail(f"stop #{sid}: the receipt is not about a stop of this agent")
            pts = receipt.get("points") or []
            acked = [p for p in pts if p["result"] == "acknowledged"]
            events.append((_iso_time(receipt.get("engaged_at")), "signed log",
                           f"STOP #{sid} ({receipt['scope']}) by user {receipt.get('engaged_by')}: "
                           f"{len(acked)} of {len(pts)} enforcement point(s) acknowledged it, signed with their own keys"))
            for p in acked:
                events.append((p["statement"].get("acknowledged_at"), "point's key",
                               f"stop #{sid} acknowledged by {_point_name(p)}"))
            if len(acked) != len(pts):
                gaps.append(f"stop #{sid}: {len(pts) - len(acked)} enforcement point(s) did not acknowledge it")
            if acked and not anchored:
                gaps.append(f"stop #{sid}: the acknowledging keys are not anchored in a signed policy release")
        for c in s.get("checks") or []:
            result, anchored, _ = check_stop_check(c, None, trust, passkey_fps)
            if result.get("stop_id") != sid:
                raise Fail(f"stop #{sid}: a check of another stop")
            pts = result.get("points") or []
            ok = [p for p in pts if p["result"] == "answered"]
            events.append((_iso_time(result.get("requested_at")), "points' keys" if ok else "server",
                           f"stop #{sid} checked by user {result.get('requested_by')} (their nonce): {len(ok)} of "
                           f"{len(pts)} point(s) still held it"))
            if len(ok) != len(pts):
                gaps.append(f"stop #{sid}, check {result['check_id']}: {len(pts) - len(ok)} point(s) did not answer")
    events.sort(key=lambda e: (e[0] or 0))
    return lines, events, gaps, keys


def _iso_time(text):
    """Unix seconds of a server timestamp (2026-12-17T10:02:11.000000Z)."""
    import datetime as _dt

    if not isinstance(text, str):
        return None
    return int(_dt.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())


def cmd_incident(args) -> int:
    doc = _load(args.file)
    trust = Trust(args.fingerprint)
    lines, events, gaps, _ = check_incident(doc, trust, args.agent_fingerprint, args.passkey)
    inc, agent, w = doc["incident"], doc["agent"], doc["window"]
    print(f"{'VERIFIED' if not gaps else 'VERIFIED, WITH GAPS'}  incident #{inc['id']} ({inc['incident_type']}, "
          f"{inc.get('severity')}) of agent {agent['id']} \"{agent.get('name')}\"")
    print(f"          window {_when(w['since'])} - {_when(w['until'])}")
    for line in lines:
        print("          " + line)
    print("timeline (who vouches for each line):")
    shown = events if args.list <= 0 else events[: args.list]
    for t, who, text in shown:
        print(f"  {_when(t) if t else '?':<24} {who:<17} {text}")
    if len(shown) < len(events):
        print(f"  ... and {len(events) - len(shown)} more (--list 0 shows all)")
    for g in gaps:
        print("not proven: " + g)
    if not args.agent_fingerprint and agent.get("key_fingerprint"):
        print(f"note: no --agent-fingerprint given - the file says the agent's key is {agent['key_fingerprint']}")
    if not args.passkey:
        print("note: no --passkey given - what people signed verifies, but not that those passkeys are the ones "
              "you trust")
    _note(trust)
    return 1 if gaps and args.require_full else 0


def _no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            # parsers disagree on which value wins: what one shows is not what another verifies
            raise ValueError(f"the member {k!r} appears twice in one object")
        out[k] = v
    return out


def _load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f, object_pairs_hook=_no_duplicates)
    except (OSError, ValueError) as e:
        print(f"cannot read {path}: {e}", file=sys.stderr)
        raise SystemExit(2)


def _note(trust):
    if not trust:
        print("note: no --fingerprint given - this proves integrity, not whose key signed it")


def _print_chain(target, doc, trust, org_id):
    links = handover_links(doc, org_id)
    if links:
        for line in trust_report(target, links, trust)[1]:
            print("          " + line)


def check_report(doc, trust=None):
    """(content, audit record, checkpoint, signer) of a compliance report file."""
    if doc.get("format") != "provenza.compliance.report/1":
        raise Fail("not a Provenza compliance report file (format)")
    text = doc.get("canonical")
    if not isinstance(text, str):
        raise Fail("report: canonical text missing")
    try:
        content = json.loads(text, object_pairs_hook=_no_duplicates)
    except ValueError:
        raise Fail("report: canonical text is not JSON")
    if not isinstance(content, dict):
        raise Fail("report: canonical text is not a report")
    if canonical(doc.get("content")) != canonical(content):
        raise Fail("report: its content differs from the canonical text - the report was altered")
    sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    if sha != doc.get("sha256"):
        raise Fail("report: does not hash to its sha256 - the report was altered")
    proof = doc.get("audit_proof")
    if not isinstance(proof, dict):
        raise Fail("report: no audit proof")
    record, cp, fp = check_proof(proof, trust)
    if record.get("entity_type") != "compliance_report" or record.get("action") != "generated":
        raise Fail("audit proof: not the record of a compliance report")
    meta = record.get("metadata")
    if not isinstance(meta, dict) or meta.get("sha256") != sha:
        raise Fail("audit proof: its record holds another sha256 - it is not the record of this report")
    if type(doc.get("report_id")) is not int or doc["report_id"] != record.get("entity_id"):
        raise Fail("report: report_id is not the one in the audit log")
    if content.get("org_id") != cp["org_id"]:
        raise Fail("report: of another organization than the audit log")
    return content, record, cp, fp


def cmd_report(args) -> int:
    doc = _load(args.file)
    trust = Trust(args.fingerprint)
    content, record, cp, fp = check_report(doc, trust)
    org, by = content.get("organization") or {}, content.get("prepared_by") or {}
    print(f"VERIFIED  compliance report #{record['entity_id']} of {org.get('name') or 'organization'} "
          f"(organization {cp['org_id']}), generated {content['generated_at']}, unchanged since")
    print(f"          SHA-256 {doc['sha256']} - the one printed on the report")
    if by.get("name"):
        print(f"          prepared by {by['name']}")
    for s in (content.get("summary") or {}).values():
        score = "no applicable requirement" if s.get("score") is None else f"{s['score']}%"
        print(f"          {s['name']}: {score}")
    print(f"          audit record seq {record['seq']} ({record['created_at']}), checkpoint of {cp['tree_size']} "
          f"records signed by {fp}")
    _print_chain(fp, doc["audit_proof"], trust, cp["org_id"])
    print("note: this proves what Provenza evaluated then, not that the organization complies")
    _note(trust)
    return 0


def cmd_verify(args) -> int:
    doc = _load(args.file)
    trust = Trust(args.fingerprint)
    payload, cp, fp = check_proof(doc, trust)
    print(f"VERIFIED  record seq {payload['seq']} ({payload['entity_type']} {payload['action']}, "
          f"{payload['created_at']}) is in the audit log of organization {cp['org_id']}")
    print(f"          checkpoint: {cp['tree_size']} records, root {cp['root_hash']}, issued {cp['issued_at']}")
    print(f"          signed by {fp} ({cp['algorithm']})")
    _print_chain(fp, doc, trust, cp["org_id"])
    _note(trust)
    return 0


def _tsa():
    """rfc3161.py beside this file: standalone, like this tool."""
    import importlib.util
    import os

    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rfc3161.py")
    spec = importlib.util.spec_from_file_location("provenza_rfc3161", path)
    if spec is None or not os.path.exists(path):
        raise Fail("--tsa-ca needs rfc3161.py next to this tool")
    if spec.name in sys.modules:
        return sys.modules[spec.name]
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod   # its dataclasses look themselves up there
    spec.loader.exec_module(mod)
    return mod


def check_timestamps(cp, tsa_ca_path):
    """Every time-stamp the checkpoint carries is for its statement and
    chains to the given TSA. At least one is required."""
    tsa = _tsa()
    with open(tsa_ca_path, encoding="utf-8") as f:
        anchors = tsa.load_anchors(f.read())
    stamps = cp.get("timestamps") or []
    if not stamps:
        raise Fail(f"checkpoint {cp['tree_size']} carries no time-stamp")
    digest = hashlib.sha256(cp["statement"].encode("utf-8")).digest()
    out = []
    for st in stamps:
        try:
            tok = tsa.verify_token(base64.b64decode(st["token"]), digest, anchors)
        except tsa.TimestampError as e:
            raise Fail(f"time-stamp of checkpoint {cp['tree_size']} from {st.get('tsa_url')}: {e.code} {e.detail}")
        out.append(tok)
    return out


def _print_stamps(cp, toks):
    for tok in toks:
        print(f"          time-stamped {tok.gen_time.isoformat()} by {tok.tsa_subject} (serial {tok.serial}): "
              f"the log had these {cp['tree_size']} records then")


# ---------------------------------------------------------------------------
# Publication outside the server (Sigstore Rekor)
# ---------------------------------------------------------------------------

# The public Rekor's key, as Sigstore distributes it (github.com/sigstore/root-signing,
# targets/rekor.pub; valid from 2021-01-12). Its log ID is the SHA-256 of its DER encoding.
SIGSTORE_REKOR_KEY = """-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr
kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==
-----END PUBLIC KEY-----
"""
SIGSTORE_REKOR_LOG_ID = "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d"


def _p256(pem, label):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    try:
        key = serialization.load_pem_public_key(pem.encode() if isinstance(pem, str) else pem)
    except (ValueError, TypeError) as e:
        raise Fail(f"{label}: not a public key ({e})")
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise Fail(f"{label}: an ECDSA P-256 key is expected")
    return key


def _spki(key) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _ecdsa_ok(key, sig: bytes, msg: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    try:
        key.verify(sig, msg, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def rekor_logs(paths=()):
    """{log ID: (name, key)}: the Sigstore log, built in, and each --rekor-key."""
    key = _p256(SIGSTORE_REKOR_KEY, "built-in Sigstore key")
    logs = {hashlib.sha256(_spki(key)).hexdigest(): ("Sigstore Rekor", key)}
    for path in paths:
        try:
            with open(path, encoding="utf-8") as f:
                key = _p256(f.read(), f"--rekor-key {path}")
        except OSError as e:
            print(f"cannot read {path}: {e}", file=sys.stderr)
            raise SystemExit(2)
        log_id = hashlib.sha256(_spki(key)).hexdigest()
        logs.setdefault(log_id, (f"Rekor log {log_id[:16]}", key))
    return logs


def rekor_set_payload(entry) -> bytes:
    """What a Rekor v1 signed entry timestamp signs: body, integrated time,
    log ID and index as canonical JSON."""
    return canonical({"body": entry["body"], "integratedTime": entry["integratedTime"],
                      "logID": entry["logID"], "logIndex": entry["logIndex"]})


def check_rekor_set(entry, logs, label="Rekor entry"):
    """The entry's signed entry timestamp verifies with the key of the log it
    names. Returns the log's name, or None when that log is not one you gave."""
    log_id = entry.get("logID")
    if not isinstance(log_id, str) or log_id not in logs:
        return None
    name, key = logs[log_id]
    if not isinstance(entry.get("integratedTime"), int) or not isinstance(entry.get("logIndex"), int) \
            or entry["integratedTime"] <= 0 or entry["logIndex"] < 0:
        raise Fail(f"{label}: no integrated time or index")
    try:
        sig = base64.b64decode(entry["verification"]["signedEntryTimestamp"], validate=True)
    except (KeyError, TypeError, ValueError):
        raise Fail(f"{label}: no signed entry timestamp")
    if not _ecdsa_ok(key, sig, rekor_set_payload(entry)):
        raise Fail(f"{label}: the signed entry timestamp does not verify with the key of {name}")
    return name


def check_rekor_publication(cp, pub, logs, publishing_pins=()):
    """A Rekor publication of this checkpoint: the entry is a hashedrekord of
    the checkpoint's own statement, signed by the publishing key, and the
    log vouches for it. Returns (verified, line)."""
    label = f"Rekor entry of checkpoint {cp.get('tree_size')}"
    try:
        entry = pub["receipt"]["entry"]
        body = json.loads(base64.b64decode(entry["body"], validate=True))
        spec = body["spec"]
        digest = spec["data"]["hash"]
        sig = base64.b64decode(spec["signature"]["content"], validate=True)
        pub_pem = base64.b64decode(spec["signature"]["publicKey"]["content"], validate=True)
    except (KeyError, TypeError, ValueError) as e:
        raise Fail(f"{label}: malformed ({type(e).__name__}: {e})")
    if body.get("kind") != "hashedrekord" or body.get("apiVersion") != "0.0.1":
        raise Fail(f"{label}: not a hashedrekord 0.0.1 entry")
    statement = cp["statement"].encode("utf-8")
    if digest.get("algorithm") != "sha256" or digest.get("value") != hashlib.sha256(statement).hexdigest():
        raise Fail(f"{label}: the entry is for another statement, not this checkpoint")
    key = _p256(pub_pem, f"{label}: publishing key")
    pfp = "SHA256:" + base64.b64encode(hashlib.sha256(_spki(key)).digest()).decode().rstrip("=")
    if not _ecdsa_ok(key, sig, statement):
        raise Fail(f"{label}: the publishing key's signature over the statement does not verify")
    if publishing_pins and pfp not in publishing_pins:
        raise Fail(f"{label}: published with key {pfp}, expected {' or '.join(publishing_pins)}")
    if pub.get("log_index") is not None and pub["log_index"] != entry.get("logIndex"):
        raise Fail(f"{label}: the listed index differs from the entry's")
    name = check_rekor_set(entry, logs, label)
    if name is None:
        return False, (f"not checked  a Rekor entry in log {str(entry.get('logID'))[:16]}..., which is not "
                       "the Sigstore log: pass that log's key with --rekor-key")
    when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(entry["integratedTime"]))
    where = (f"https://search.sigstore.dev/?logIndex={entry['logIndex']}" if entry["logID"] == SIGSTORE_REKOR_LOG_ID
             else f"index {entry['logIndex']}")
    return True, (f"published in {name} at {when} ({where}) with publishing key {pfp}: "
                  f"the log had these {cp['tree_size']} records then")


def check_publications(cp, logs, publishing_pins=()):
    """Every Rekor publication the checkpoint carries verifies (or is named
    as unchecked); S3 copies are named. Returns (lines to print, how many
    Rekor entries verified)."""
    lines, verified = [], 0
    for pub in cp.get("publications") or []:
        target = pub.get("target")
        if target == "rekor":
            ok, line = check_rekor_publication(cp, pub, logs, publishing_pins)
            verified += ok
            lines.append(line)
        elif target == "s3":
            lines.append(f"stored in {pub.get('location')} (S3, Object Lock): not checked here - fetch that "
                         "object and run `checkpoint` on it")
        else:
            lines.append(f"not checked  a publication to {target!r}, which this tool does not know")
    return lines, verified


def _require_rekor(cp, lines, verified):
    if not verified:
        raise Fail(f"checkpoint {cp.get('tree_size')} carries no Rekor entry that verifies"
                   + (" (" + "; ".join(lines) + ")" if lines else ""))


def _print_publications(lines):
    for line in lines:
        print("          " + line)


def cmd_checkpoint(args) -> int:
    cp = _load(args.file)
    trust = Trust(args.fingerprint)
    if trust:
        _require_trust(signer_of(cp), {}, trust, "the checkpoint")
    fp = check_checkpoint(cp)
    toks = check_timestamps(cp, args.tsa_ca) if args.tsa_ca else []
    pubs, verified = check_publications(cp, rekor_logs(args.rekor_key), args.publishing_key)
    if args.require_rekor:
        _require_rekor(cp, pubs, verified)
    print(f"VERIFIED  checkpoint of organization {cp['org_id']}: {cp['tree_size']} records, root {cp['root_hash']}")
    print(f"          signed by {fp} ({cp['algorithm']})")
    _print_stamps(cp, toks)
    _print_publications(pubs)
    _note(trust)
    return 0


def cmd_consistency(args) -> int:
    pinned = _load(args.pinned) if args.pinned else None
    doc = _load(args.file)
    trust = Trust(args.fingerprint)
    old, new, fp_old, fp = check_consistency(doc, pinned, trust)
    # the auditor's own copy, when it has its tokens: the server's need not be trusted for them
    stamped = pinned if pinned is not None and pinned.get("timestamps") else old
    toks_old = check_timestamps(stamped, args.tsa_ca) if args.tsa_ca else []
    # the older end must have been published (that is what fixes the history);
    # the newer one may not be yet - its publications are checked when present
    # (and the auditor's own copy's, when it carries any)
    logs = rekor_logs(args.rekor_key)
    pubs_old, verified = check_publications(old, logs, args.publishing_key)
    if pinned is not None and pinned.get("publications"):
        mine, n = check_publications(pinned, logs, args.publishing_key)
        pubs_old, verified = pubs_old + [x for x in mine if x not in pubs_old], verified + n
    if args.require_rekor:
        _require_rekor(old, pubs_old, verified)
    pubs_new, _ = check_publications(new, logs, args.publishing_key)
    print(f"VERIFIED  the log of organization {new['org_id']} at {new['tree_size']} records extends "
          f"the one at {old['tree_size']}: nothing in the first {old['tree_size']} was changed or removed")
    print(f"          signed by {fp}" + (f" (key changed from {fp_old})" if fp != fp_old else ""))
    _print_stamps(old, toks_old)
    _print_publications(pubs_old)
    if pubs_new:
        print(f"          the newer checkpoint ({new['tree_size']} records):")
        _print_publications(pubs_new)
    _print_chain(fp, doc, trust, new["org_id"])
    _note(trust)
    return 0


# ---------------------------------------------------------------------------
# watch: an outside monitor, run on a schedule on another machine
# ---------------------------------------------------------------------------

WATCH_STATE = "provenza-watch.json"
WATCH_VERSION = 1
MAX_ANSWER_BYTES = 64 * 1024 * 1024
SIGSTORE_REKOR_URL = "https://rekor.sigstore.dev"


class WatchAlert(Exception):
    pass


def _duration(text) -> int:
    """'24h', '90m', '2d', '3600' -> seconds."""
    text = str(text).strip().lower()
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    n, unit = (text[:-1], units[text[-1]]) if text and text[-1] in units else (text, 1)
    value = int(n) * unit
    if value <= 0:
        raise ValueError("a duration must be positive")
    return value


def _http_get(url, headers, timeout=20):
    import urllib.error
    import urllib.request

    req = urllib.request.Request(url, headers={"Accept": "application/json",
                                               "User-Agent": "provenza-audit-watch", **headers})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - https, checked by the caller
        data = r.read(MAX_ANSWER_BYTES + 1)
    if len(data) > MAX_ANSWER_BYTES:
        raise ValueError("the answer is too large")
    return json.loads(data, object_pairs_hook=_no_duplicates)


def _http_post(url, body, timeout=10):
    import urllib.request

    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "provenza-audit-watch"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - the URL the operator gave
        r.read(4096)


def server_fetch(server, key):
    """GET a path of the Provenza server with the monitor's export key."""
    import urllib.error

    def fetch(path):
        try:
            return _http_get(server.rstrip("/") + path, {"X-Export-Key": key})
        except urllib.error.HTTPError as e:
            raise WatchAlert(f"the server answered {e.code} to {path}"
                             + (" - is the export key revoked, or not an audit_monitor key?" if e.code == 401 else ""))
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise WatchAlert(f"cannot read {path} from the server: {e}")
    return fetch


def rekor_fetch(entry):
    """The entry at this index of the public Sigstore log, as Rekor serves it."""
    return _http_get(f"{SIGSTORE_REKOR_URL}/api/v1/log/entries?logIndex={int(entry['logIndex'])}", {})


def _rekor_online(cp, rekor, notes):
    """Each Rekor receipt the checkpoint carries is what the public log holds
    at that index now (not only a receipt the server kept). Without network
    the receipts were still checked offline; that is said."""
    seen = []
    for pub in cp.get("publications") or []:
        entry = (pub.get("receipt") or {}).get("entry") or {}
        if pub.get("target") != "rekor" or entry.get("logID") != SIGSTORE_REKOR_LOG_ID:
            continue
        try:
            got = rekor(entry)
        except Exception as e:  # noqa: BLE001 - no network is not an alert
            notes.append(f"Rekor index {entry.get('logIndex')} not looked up online ({type(e).__name__}); "
                         f"its receipt verified offline")
            continue
        found = list(got.values()) if isinstance(got, dict) else []
        if len(found) != 1 or any(found[0].get(k) != entry.get(k) for k in ("body", "integratedTime", "logIndex")):
            raise WatchAlert(f"Rekor does not hold, at index {entry.get('logIndex')}, the entry the checkpoint of "
                             f"{cp.get('tree_size')} records carries - its receipt is not what the public log holds")
        seen.append(entry["integratedTime"])
        notes.append(f"Rekor index {entry['logIndex']} holds this checkpoint (looked up online)")
    return seen


def _ts_epoch(text):
    import datetime as _dt

    return int(_dt.datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=_dt.timezone.utc).timestamp())


def _ago(seconds):
    seconds = int(seconds)
    return f"{seconds // 3600}h {seconds % 3600 // 60}m" if seconds >= 3600 else f"{seconds // 60}m"


def load_watch_state(path):
    try:
        with open(path, encoding="utf-8") as f:
            st = json.load(f, object_pairs_hook=_no_duplicates)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        print(f"cannot read the state file {path}: {e}", file=sys.stderr)
        raise SystemExit(2)
    if st.get("version") != WATCH_VERSION:
        print(f"{path} is not a state file of this version", file=sys.stderr)
        raise SystemExit(2)
    return st


def save_watch_state(path, st):
    import os

    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(st, f, indent=1, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def watch_once(state, fetch, *, fingerprints=(), max_age=86400, require_rekor=False, publishing_keys=(),
               rekor_keys=(), rekor=rekor_fetch, now=None):
    """One look at the server. Returns (new state, alerts, notes). The pinned
    checkpoint advances only when the newer one is proven to extend it;
    every other finding is an alert."""
    now = int(now if now is not None else time.time())
    alerts, notes = [], []
    st = json.loads(json.dumps(state)) if state else {
        "version": WATCH_VERSION, "fingerprints": [], "checkpoint": None, "org_id": None,
        "revocations": [], "rekor_seen": False, "last_published": None}
    trust = Trust(list(st["fingerprints"]) + list(fingerprints))
    if not trust:
        raise Fail("the first run needs --fingerprint: the audit key you trust, from where the organization "
                   "published it - never from the server being watched")
    integ = fetch("/api/v1/audit-logs/integrity")
    cp, head = integ.get("checkpoint"), integ.get("head_seq") or 0
    pinned = st["checkpoint"]
    if cp is None:
        if head or pinned:
            alerts.append("the server shows no signed checkpoint" + (" any more" if pinned else ""))
        return st, alerts, notes
    if st["org_id"] is not None and cp.get("org_id") != st["org_id"]:
        alerts.append(f"the server shows organization {cp.get('org_id')}, not {st['org_id']}")
        return st, alerts, notes

    # 1. the history: what was pinned is still there, unchanged
    new = None
    try:
        if pinned is None:
            _require_trust(signer_of(cp), {}, trust, "the checkpoint")
            check_checkpoint(cp)
            new = cp
            notes.append(f"pinned the checkpoint of {cp['tree_size']} records, signed by {signer_of(cp)}")
        elif cp["tree_size"] < pinned["tree_size"]:
            alerts.append(f"the newest checkpoint has {cp['tree_size']} records, fewer than the {pinned['tree_size']} "
                          f"pinned - the log was rolled back, or this is not the log you watch")
        elif cp["tree_size"] == pinned["tree_size"]:
            if (cp.get("root_hash"), cp.get("org_id")) != (pinned.get("root_hash"), pinned.get("org_id")):
                alerts.append(f"a different log of {cp['tree_size']} records than the one pinned - history was "
                              f"rewritten (a fork)")
            else:
                check_checkpoint(cp)
                new = cp
                notes.append(f"no new checkpoint since {pinned['issued_at']} ({cp['tree_size']} records)")
        else:
            doc = fetch(f"/api/v1/audit-logs/consistency?from_size={pinned['tree_size']}&to_size={cp['tree_size']}")
            _, new, fp_old, fp = check_consistency(doc, pinned, trust)
            if (new.get("root_hash"), new.get("statement")) != (cp.get("root_hash"), cp.get("statement")):
                raise Fail("the consistency proof ends at another checkpoint than the newest one shown")
            new = {**new, "publications": cp.get("publications") or new.get("publications") or []}
            notes.append(f"{new['tree_size']} records extend the {pinned['tree_size']} pinned: nothing before was "
                         f"changed or removed" + (f" (audit key changed from {fp_old} to {fp})" if fp != fp_old else ""))
    except TrustFail as e:
        alerts.append(str(e) + ". Check the new fingerprint where the organization publishes it, then run again "
                      "with --fingerprint NEW")
        notes.extend(e.lines)
    except Fail as e:
        alerts.append(str(e))

    # 2. freshness: the log grew, and no checkpoint signs it
    age = now - _ts_epoch(cp["issued_at"])
    unsigned = integ.get("unsigned_records") or 0
    if unsigned and age > max_age:
        alerts.append(f"{unsigned} record(s) are not signed by any checkpoint, and the newest checkpoint is "
                      f"{_ago(age)} old")

    # 3. publication in Rekor: the newest published checkpoint is part of this
    # history, its receipts verify, the public log holds them, they keep coming
    if new is not None:
        try:
            listed = fetch("/api/v1/audit-logs/checkpoints?limit=50")
            published = sorted((c for c in listed if isinstance(c, dict) and c.get("tree_size", 0) <= new["tree_size"]
                                and any(p.get("target") == "rekor" for p in c.get("publications") or [])),
                               key=lambda c: c["tree_size"], reverse=True)
            if published:
                pub = published[0]
                if pub["tree_size"] < new["tree_size"]:
                    doc = fetch(f"/api/v1/audit-logs/consistency?from_size={pub['tree_size']}"
                                f"&to_size={new['tree_size']}")
                    _, end_cp, _, _ = check_consistency(doc, pub, trust)
                    if end_cp.get("root_hash") != new.get("root_hash"):
                        raise Fail("the published checkpoint is shown against another log than the one watched")
                elif pub.get("root_hash") != new.get("root_hash"):
                    raise Fail(f"the published checkpoint of {pub['tree_size']} records is not the one watched")
                lines, verified = check_publications(pub, rekor_logs(rekor_keys), publishing_keys)
                notes.extend(lines)
                if verified:
                    seen = _rekor_online(pub, rekor, notes)
                    stamps = seen or [p["receipt"]["entry"]["integratedTime"] for p in pub.get("publications") or []
                                      if p.get("target") == "rekor"]
                    st["rekor_seen"] = True
                    st["last_published"] = max([st["last_published"] or 0] + stamps)
        except WatchAlert as e:
            alerts.append(str(e))
        except Fail as e:
            alerts.append(f"publication: {e}")
    if st["rekor_seen"] or require_rekor:
        last = st["last_published"]
        if last is None:
            alerts.append("no checkpoint was ever seen published in Rekor (--require-rekor)")
        elif now - last > max_age:
            alerts.append(f"no new checkpoint was published in Rekor for {_ago(now - last)} - publication stopped, "
                          f"or the server no longer shows it")

    # 4. Agent Manifest revocations: none ever leaves the list
    try:
        inv = fetch("/api/v1/agent-manifests/revocations")
        entries, _, _ = check_revocations(inv, trust)
        hashes = [e["record_sha256"] for e in entries]
        before = st["revocations"]
        if hashes[:len(before)] != before:
            gone = next(i for i, h in enumerate(before, 1) if i > len(hashes) or hashes[i - 1] != h)
            alerts.append(f"the Agent Manifest revocation list no longer holds revocation {gone} as it was - "
                          f"{len(before)} were seen, now {len(hashes)}")
        else:
            if len(hashes) > len(before):
                notes.append(f"{len(hashes) - len(before)} new Agent Manifest revocation(s), {len(hashes)} in all")
            st["revocations"] = hashes
    except WatchAlert as e:
        alerts.append(str(e))
    except Fail as e:
        alerts.append(f"the Agent Manifest revocation list: {e}")

    if new is not None:
        st["checkpoint"] = {k: v for k, v in new.items() if k not in ("timestamps", "publications")}
        st["org_id"] = new["org_id"]
        st["fingerprints"] = sorted(set(st["fingerprints"]) | set(fingerprints) | {signer_of(new)})
    st["checked_at"] = now
    return st, alerts, notes


def _no_rekor(entry):
    raise OSError("--offline")


def cmd_watch(args) -> int:
    import os

    server = args.server.rstrip("/")
    from urllib.parse import urlparse

    u = urlparse(server)
    if u.scheme != "https" and not (u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1")):
        print("--server must be https://", file=sys.stderr)
        return 2
    key = os.environ.get("PROVENZA_MONITOR_KEY")
    if args.key_file:
        try:
            with open(args.key_file, encoding="utf-8") as f:
                key = f.read().strip()
        except OSError as e:
            print(f"cannot read {args.key_file}: {e}", file=sys.stderr)
            return 2
    if not key:
        print("give the audit_monitor export key with --key-file or PROVENZA_MONITOR_KEY", file=sys.stderr)
        return 2
    try:
        max_age = _duration(args.max_age)
    except (ValueError, KeyError):
        print(f"--max-age {args.max_age!r}: use 24h, 90m, 2d or seconds", file=sys.stderr)
        return 2
    os.makedirs(args.state, mode=0o700, exist_ok=True)
    path = os.path.join(args.state, WATCH_STATE)
    state = load_watch_state(path)
    try:
        st, alerts, notes = watch_once(state, server_fetch(server, key), fingerprints=args.fingerprint,
                                       max_age=max_age, require_rekor=args.require_rekor,
                                       publishing_keys=args.publishing_key, rekor_keys=args.rekor_key,
                                       rekor=_no_rekor if args.offline else rekor_fetch)
    except WatchAlert as e:
        st, alerts, notes = state, [str(e)], []
    except Fail as e:
        print(f"NOT STARTED  {e}", file=sys.stderr)
        return 2
    if st is not None:
        save_watch_state(path, st)
    when = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    if alerts:
        print(f"ALERT  {server}  {when}")
        for a in alerts:
            print("  - " + a)
    else:
        cp = (st or {}).get("checkpoint") or {}
        print(f"OK  {server}  {when}: {cp.get('tree_size')} records, history unchanged")
    for n in notes:
        print("    " + n)
    if alerts and args.webhook:
        text = f"Provenza audit watch: ALERT for {server}\n" + "\n".join("- " + a for a in alerts)
        try:
            _http_post(args.webhook, {"text": text})
        except Exception as e:  # noqa: BLE001
            print(f"the webhook could not be reached: {e}", file=sys.stderr)
    return 1 if alerts else 0


STOP_ACK_TYPE = "provenza.stop.ack"
STOP_RECEIPT_TYPE = "provenza.stop.receipt"
STOP_PROOF_FORMAT = "provenza.stop.proof/1"
_STOP_SECTIONS = {"egress_sensor": "egress_sensors", "egress_proxy": "egress_proxies"}


def check_stop(doc, trust=None, passkey_fps=None):
    """A stop receipt (GET /kill-switch/events/{id}/proof). Returns
    (receipt, checkpoint, audit key fingerprint, anchored): anchored is True
    when the signed policy release in the file verifies and lists, for every
    point that acknowledged, the very key it signed with."""
    if doc.get("format") != STOP_PROOF_FORMAT:
        raise Fail("not a Provenza stop proof (format)")
    payload, cp, fp = check_proof(doc.get("record") or {}, trust)
    if (payload.get("entity_type"), payload.get("action")) != ("kill_switch", "stop_receipt"):
        raise Fail("the sealed record is not a stop receipt")
    receipt = payload.get("metadata") or {}
    if receipt.get("type") != STOP_RECEIPT_TYPE or receipt.get("v") != 1:
        raise Fail("the sealed record does not hold a stop receipt")
    if receipt.get("stop_id") != payload.get("entity_id") or receipt.get("org_id") != cp["org_id"]:
        raise Fail("the receipt names another stop or organization than its record")
    manifest = _stop_release(doc, receipt.get("policy_release"), cp["org_id"], passkey_fps)
    anchored = manifest is not None
    seen = set()
    for pt in receipt.get("points") or []:
        where = f"{pt.get('point')} {pt.get('point_id')}"
        if pt.get("point") not in _STOP_SECTIONS or (pt.get("point"), pt.get("point_id")) in seen:
            raise Fail(f"{where}: not an enforcement point, or listed twice")
        seen.add((pt["point"], pt["point_id"]))
        if pt.get("result") != "acknowledged":
            if pt.get("result") not in ("not_reached", "no_key"):
                raise Fail(f"{where}: unknown result {pt.get('result')!r}")
            continue
        want = {"type": STOP_ACK_TYPE, "v": 1, "org_id": receipt["org_id"], "stop_id": receipt["stop_id"],
                "point": pt["point"], "point_id": pt["point_id"]}
        if not _stop_point(pt, want, manifest, "acknowledgement"):
            anchored = False
    return receipt, cp, fp, anchored


def _stop_point(pt, want, manifest, what):
    """One point's signed statement about a stop: it names exactly `want` and
    verifies with its key. Returns False when a manifest is given but lists
    no key for the point (enrolled after that release: signed, not anchored)."""
    where = f"{pt.get('point')} {pt.get('point_id')}"
    st = pt.get("statement") or {}
    for k, v in want.items():
        if st.get(k) != v:
            raise Fail(f"{where}: its {what} names another {k}")
    key_fp = fingerprint(pt.get("public_key") or "")
    if key_fp != pt.get("key_fingerprint"):
        raise Fail(f"{where}: the key fingerprint does not match its key")
    if not _verify_ed25519(pt["public_key"], pt.get("signature") or "", canonical(st)):
        raise Fail(f"{where}: its signature does not verify")
    if manifest is None:
        return True
    listed = ((manifest.get(_STOP_SECTIONS[pt["point"]]) or {}).get(str(pt["point_id"])) or {})
    if listed.get("key_fingerprint") == key_fp:
        return True
    if not listed.get("key_fingerprint"):
        return False
    raise Fail(f"{where}: signed with key {key_fp}, but the signed policy lists {listed['key_fingerprint']} for it")


def _stop_release(doc, named, org_id, passkey_fps):
    """The signed release in a stop file: it verifies and is the one named.
    Returns its manifest, or None when the file carries none."""
    if doc.get("release") is None:
        return None
    if not named:
        raise Fail("the file carries a policy release the record does not name")
    rel, _ = check_release(doc["release"], passkey_fps)
    if rel["number"] != named.get("number") or rel["manifest"]["sha256"] != named.get("manifest_sha256"):
        raise Fail("the policy release in the file is not the one the record names")
    if doc["release"]["bundle"].get("org_id") != org_id:
        raise Fail("the policy release belongs to another organization")
    return doc["release"]["manifest"]


STOP_ATTEST_TYPE = "provenza.stop.attestation"
STOP_CHECK_TYPE = "provenza.stop.check"
STOP_CHECK_FORMAT = "provenza.stop.check/1"


def check_stop_check(doc, nonce=None, trust=None, passkey_fps=None):
    """A check that a stop still holds (GET /kill-switch/events/{id}/checks/{c}/proof).
    Each answer is signed by the point's own key over the asker's nonce, so -
    given the nonce you chose - it cannot be older than your question.
    Returns (result, anchored, sealed): sealed is (checkpoint, audit key
    fingerprint) once the file carries the record's audit proof, else None."""
    if doc.get("format") != STOP_CHECK_FORMAT:
        raise Fail("not a Provenza stop check (format)")
    result = doc.get("result") or {}
    if result.get("type") != STOP_CHECK_TYPE or result.get("v") != 1:
        raise Fail("the file does not hold a stop check")
    if nonce is not None and result.get("nonce") != nonce:
        raise Fail("the answers name another nonce than the one you gave - not an answer to your question")
    sealed = None
    if doc.get("record") is not None:
        payload, cp, fp = check_proof(doc["record"], trust)
        if (payload.get("entity_type"), payload.get("action"), payload.get("entity_id")) != \
                ("kill_switch", "stop_checked", result.get("stop_id")):
            raise Fail("the sealed record is not this stop's check")
        if payload.get("metadata") != result or cp["org_id"] != result.get("org_id"):
            raise Fail("the sealed record differs from the check in the file")
        sealed = (cp, fp)
    manifest = _stop_release(doc, result.get("policy_release"), result.get("org_id"), passkey_fps)
    anchored = manifest is not None
    seen = set()
    for pt in result.get("points") or []:
        if pt.get("point") not in _STOP_SECTIONS or (pt.get("point"), pt.get("point_id")) in seen:
            raise Fail(f"{pt.get('point')} {pt.get('point_id')}: not an enforcement point, or listed twice")
        seen.add((pt["point"], pt["point_id"]))
        if pt.get("result") != "answered":
            if pt.get("result") != "no_answer":
                raise Fail(f"{pt['point']} {pt['point_id']}: unknown result {pt.get('result')!r}")
            continue
        want = {"type": STOP_ATTEST_TYPE, "v": 1, "org_id": result["org_id"], "stop_id": result["stop_id"],
                "check_id": result["check_id"], "nonce": result["nonce"], "point": pt["point"],
                "point_id": pt["point_id"]}
        if not _stop_point(pt, want, manifest, "answer"):
            anchored = False
    return result, anchored, sealed


def cmd_stop_check(args) -> int:
    doc = _load(args.file)
    trust = Trust(args.fingerprint)
    result, anchored, sealed = check_stop_check(doc, args.nonce, trust, args.passkey)
    points = result.get("points") or []
    answered = [p for p in points if p["result"] == "answered"]
    print(f"VERIFIED  check {result['check_id']} of stop {result['stop_id']}, asked by user "
          f"{result.get('requested_by')} at {result.get('requested_at')}: {len(answered)} of {len(points)} "
          f"enforcement point(s) answered that they still hold it, each signed with its own key over the nonce")
    for p in answered:
        st = p["statement"]
        print(f"          still holds: {_point_name(p)}, key {p['key_fingerprint']}, at {_when(st.get('attested_at'))}; "
              f"holds {json.dumps(st.get('holds'), sort_keys=True)}")
    for p in points:
        if p["result"] != "answered":
            print(f"          {_point_name(p)}: no answer within {result.get('check_seconds')}s - not proven either way")
    rel = result.get("policy_release")
    if anchored:
        print(f"          keys: as signed policy release #{rel['number']} lists them (its signatures verified)")
    elif answered:
        print("note: the answering keys are not anchored in a signed policy release - this proves each point "
              "signed, not that the key is the point's")
    if sealed:
        cp, fp = sealed
        print(f"          sealed in audit record {doc['record']['leaf_index'] + 1} of organization {cp['org_id']}, "
              f"checkpoint of {cp['tree_size']} records signed by {fp}")
    else:
        print("note: not in a signed checkpoint yet - the answers still prove freshness against the nonce")
    if args.nonce is None:
        print(f"note: no --nonce given - this proves the points answered nonce {result.get('nonce')}, not that it "
              f"is one you chose")
    if sealed:
        _note(trust)
    if args.require_all and len(answered) != len(points):
        print(f"NOT VERIFIED  --require-all: {len(points) - len(answered)} point(s) did not answer")
        return 1
    return 0


def _point_name(pt):
    kind = "egress sensor" if pt["point"] == "egress_sensor" else "egress proxy"
    return f"{kind} {pt['point_id']}" + (f" ({pt['name']})" if pt.get("name") else "")


def cmd_stop(args) -> int:
    doc = _load(args.file)
    trust = Trust(args.fingerprint)
    receipt, cp, fp, anchored = check_stop(doc, trust, args.passkey)
    points = receipt.get("points") or []
    acked = [p for p in points if p["result"] == "acknowledged"]
    target = receipt.get("target") or {}
    what = receipt["scope"] + (f" '{target['name']}'" if target.get("name") else "")
    print(f"VERIFIED  stop {receipt['stop_id']} ({what}) by user {receipt.get('engaged_by')} at "
          f"{receipt.get('engaged_at')}: {len(acked)} of {len(points)} enforcement point(s) acknowledged it, "
          f"each signed with its own key")
    srv = receipt.get("server") or {}
    print(f"          the server: {len(srv.get('agents_suspended') or [])} agent(s) suspended, "
          f"{len(srv.get('chains_terminated') or [])} chain(s) terminated, "
          f"{len(srv.get('approvals_closed') or [])} waiting call(s) closed, "
          f"{len(srv.get('approvals_voided') or [])} unused approval(s) voided - its gateways and SDK checks "
          f"refuse from the stop on (the server's own record: no key of their own)")
    for p in points:
        if p["result"] == "acknowledged":
            st = p["statement"]
            print(f"          acknowledged: {_point_name(p)}, key {p['key_fingerprint']}, at "
                  f"{_when(st.get('acknowledged_at'))}; holds {json.dumps(st.get('holds'), sort_keys=True)}")
    for p in points:
        if p["result"] != "acknowledged":
            why = "not reached within %ss" % receipt.get("ack_seconds") if p["result"] == "not_reached" \
                else "has no key of its own: cannot acknowledge"
            print(f"          {_point_name(p)}: {why}")
    rel = receipt.get("policy_release")
    if anchored:
        print(f"          keys: as signed policy release #{rel['number']} lists them (its signatures verified)")
    elif acked:
        print("note: the acknowledging keys are not anchored in a signed policy release "
              + ("(none in force)" if not rel else "(release not in the file, or a point enrolled after it)")
              + " - this proves each point signed, not that the key is the point's")
    print(f"          sealed in audit record {doc['record']['leaf_index'] + 1} of organization {cp['org_id']}, "
          f"checkpoint of {cp['tree_size']} records signed by {fp}")
    _note(trust)
    if args.require_all and len(acked) != len(points):
        print(f"NOT VERIFIED  --require-all: {len(points) - len(acked)} point(s) did not acknowledge")
        return 1
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify")
    v.add_argument("file")
    v.add_argument("--fingerprint", action="append", default=[])
    rp = sub.add_parser("report")
    rp.add_argument("file")
    rp.add_argument("--fingerprint", action="append", default=[])
    c = sub.add_parser("checkpoint")
    c.add_argument("file")
    c.add_argument("--fingerprint", action="append", default=[])
    c.add_argument("--tsa-ca")
    c.add_argument("--rekor-key", action="append", default=[],
                   help="PEM of another Rekor log's key whose entries you accept (the Sigstore log's is built in)")
    c.add_argument("--publishing-key", action="append", default=[],
                   help="fingerprint of the organization's publishing key (Audit Log page); repeatable")
    c.add_argument("--require-rekor", action="store_true",
                   help="fail (exit 1) unless the checkpoint carries a Rekor entry that verifies")
    s = sub.add_parser("consistency")
    s.add_argument("file")
    s.add_argument("--pinned")
    s.add_argument("--fingerprint", action="append", default=[])
    s.add_argument("--tsa-ca")
    s.add_argument("--rekor-key", action="append", default=[],
                   help="PEM of another Rekor log's key whose entries you accept (the Sigstore log's is built in)")
    s.add_argument("--publishing-key", action="append", default=[],
                   help="fingerprint of the organization's publishing key (Audit Log page); repeatable")
    s.add_argument("--require-rekor", action="store_true",
                   help="fail (exit 1) unless the older checkpoint carries a Rekor entry that verifies")
    r = sub.add_parser("receipt")
    r.add_argument("file")
    r.add_argument("--fingerprint", action="append", default=[])
    r.add_argument("--agent-fingerprint")
    r.add_argument("--proxy-fingerprint", action="append", default=[],
                   help="fingerprint of an egress proxy key you trust (its receipt must be signed by it); repeatable")
    r.add_argument("--approver-passkey", action="append", default=[],
                   help="fingerprint of a passkey trusted to approve (My profile -> Passkeys); repeatable")
    rr = sub.add_parser("release")
    rr.add_argument("file")
    rr.add_argument("--passkey", action="append", default=[],
                    help="fingerprint of an administrator passkey you trust; repeatable")
    au = sub.add_parser("authority")
    au.add_argument("file")
    au.add_argument("--fingerprint", action="append", default=[])
    au.add_argument("--agent-fingerprint")
    au.add_argument("--passkey", action="append", default=[],
                    help="fingerprint of an administrator passkey you trust; one of them must have signed the "
                         "release the action was decided under; repeatable")
    au.add_argument("--require-full", action="store_true",
                    help="fail (exit 1) when a link is not proven, not only when one is broken")
    co = sub.add_parser("completeness")
    co.add_argument("file")
    co.add_argument("--fingerprint", action="append", default=[])
    co.add_argument("--list", type=int, default=20, help="how many of the agent's actions to list (default 20)")
    co.add_argument("--require-full", action="store_true",
                    help="fail (exit 1) when the seals do not cover the whole period asked for")
    ic = sub.add_parser("incident")
    ic.add_argument("file")
    ic.add_argument("--fingerprint", action="append", default=[])
    ic.add_argument("--agent-fingerprint")
    ic.add_argument("--passkey", action="append", default=[],
                    help="fingerprint of a passkey you trust to give tasks, decide and release; repeatable")
    ic.add_argument("--list", type=int, default=100, help="how many timeline lines to print (0: all)")
    ic.add_argument("--require-full", action="store_true",
                    help="fail (exit 1) when anything rests on the server's word, not only when a link is broken")
    rv = sub.add_parser("revocations")
    rv.add_argument("file")
    rv.add_argument("--fingerprint", action="append", default=[])
    rv.add_argument("--list", type=int, default=20, help="how many of the newest revocations to list (0: all)")
    rv.add_argument("--crl", help="write the verified records here, one JSON line each, for FileCRL / SQLiteCRL")
    rv.add_argument("--require-full", action="store_true", help="fail (exit 1) on an empty list")
    w = sub.add_parser("watch")
    w.add_argument("--server", required=True, help="the Provenza server, https://...")
    w.add_argument("--state", required=True, help="directory where the monitor keeps what it pinned")
    w.add_argument("--key-file", help="file with the audit_monitor export key (else PROVENZA_MONITOR_KEY)")
    w.add_argument("--fingerprint", action="append", default=[],
                   help="audit key you trust (required on the first run; again to confirm a new key)")
    w.add_argument("--max-age", default="24h", help="alert when unsigned records wait longer, or Rekor is silent "
                                                    "longer (default 24h)")
    w.add_argument("--require-rekor", action="store_true", help="alert unless checkpoints are published in Rekor")
    w.add_argument("--publishing-key", action="append", default=[],
                   help="fingerprint of the organization's publishing key (Audit Log page); repeatable")
    w.add_argument("--rekor-key", action="append", default=[],
                   help="PEM of another Rekor log's key whose entries you accept (the Sigstore log's is built in)")
    w.add_argument("--offline", action="store_true", help="do not look entries up in Rekor online")
    w.add_argument("--webhook", help="POST {\"text\": ...} here on an alert (Slack-compatible)")
    t = sub.add_parser("trace")
    t.add_argument("file")
    t.add_argument("--fingerprint", action="append", default=[])
    sp = sub.add_parser("stop")
    sp.add_argument("file")
    sp.add_argument("--fingerprint", action="append", default=[])
    sp.add_argument("--passkey", action="append", default=[],
                    help="fingerprint of an administrator passkey you trust; one of them must have signed the "
                         "policy release that lists the points' keys; repeatable")
    sp.add_argument("--require-all", action="store_true",
                    help="fail (exit 1) unless every enforcement point acknowledged the stop")
    sc = sub.add_parser("stop-check")
    sc.add_argument("file")
    sc.add_argument("--nonce", help="the nonce you asked with: the answers must name it")
    sc.add_argument("--fingerprint", action="append", default=[])
    sc.add_argument("--passkey", action="append", default=[],
                    help="fingerprint of an administrator passkey you trust; repeatable")
    sc.add_argument("--require-all", action="store_true",
                    help="fail (exit 1) unless every enforcement point answered")
    args = p.parse_args(argv)
    for name in _FP_OPTIONS:   # SHA256:... with or without its prefix
        v = getattr(args, name, None)
        if isinstance(v, list):
            setattr(args, name, [norm_fingerprint(x) for x in v])
        elif isinstance(v, str):
            setattr(args, name, norm_fingerprint(v))
    try:
        return {"verify": cmd_verify, "checkpoint": cmd_checkpoint, "consistency": cmd_consistency,
                "receipt": cmd_receipt, "trace": cmd_trace, "release": cmd_release,
                "authority": cmd_authority, "completeness": cmd_completeness,
                "incident": cmd_incident, "report": cmd_report, "revocations": cmd_revocations,
                "watch": cmd_watch, "stop": cmd_stop,
                "stop-check": cmd_stop_check}[args.cmd](args)
    except TrustFail as e:
        for line in e.lines:  # the trust chain first: it, not the signature, is the usual culprit
            print(line)
        print(f"NOT VERIFIED  {e}")
        return 1
    except Fail as e:
        print(f"NOT VERIFIED  {e}")
        return 1
    except (KeyError, TypeError, ValueError) as e:
        print(f"NOT VERIFIED  malformed file: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
