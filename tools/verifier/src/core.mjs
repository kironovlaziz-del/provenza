// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

// The checks of tools/provenza_audit.py, written again for the browser: the
// same rules, in the same order, with the same messages, so that one file
// read by both gives the same verdict (tools/verifier/test and
// backend/tests/test_offline_verifier.py hold them to it). This part: the
// audit log, passkeys, policy releases and receipts.

import {
  b64decode, b64urlDecode, b64urlEncode, b64encode, concat, equalBytes, fromHex, hex, sha256, utf8,
  verifyEd25519, verifyMlDsa, verifyPasskeySig,
} from "./crypto.mjs";
import { PyNum, canonical, eq, get, int, isInt, isNum, numValue, parse, show } from "./json.mjs";

export const HYBRID = "ed25519+ml-dsa-65";
export const CLASSIC = "ed25519";
export const HANDOVER_TYPE = "provenza.audit.key_handover";
export const DOCUMENTS_KEY_TYPE = "provenza.audit.documents_key";

export class Fail extends Error {}

export class TrustFail extends Fail {
  constructor(message, lines) {
    super(message);
    this.lines = lines;
  }
}

/** A key fingerprint as a person types it: "SHA256:" + base64 of SHA-256, the
 * prefix in any case or left out, padding or not. The same key in the one form
 * every fingerprint here is compared in; anything else stays as it was
 * (and matches nothing). tools/provenza_audit.py normalizes the same way. */
export function normFingerprint(text) {
  const s = String(text || "").trim();
  const m = /^sha256:(.*)$/i.exec(s);
  const body = (m ? m[1] : s).replace(/=+$/, "");
  return /^[A-Za-z0-9+/]{43}$/.test(body) ? "SHA256:" + body : s;
}

/** The fingerprints the person trusts, with where each one came from. */
export class Trust {
  constructor(fingerprints = [], pinned = null, source = "--fingerprint") {
    this.sources = new Map();
    for (const fp of fingerprints) if (fp && fp.trim()) this.sources.set(normFingerprint(fp), source);
    if (pinned && !this.sources.has(pinned)) this.sources.set(pinned, "the pinned checkpoint file");
  }

  get size() {
    return this.sources.size;
  }

  has(fp) {
    return this.sources.has(fp);
  }
}

export function canonicalBytes(v) {
  return utf8(canonical(v));
}

export function shaHex(doc) {
  return hex(sha256(canonicalBytes(doc)));
}

function b64(text) {
  const out = b64decode(text);
  if (out === null) throw new Fail("a key or signature is not base64");
  return out;
}

export function fingerprint(pubB64, pqB64 = null) {
  const raw = pqB64 ? concat(b64(pubB64), b64(pqB64)) : b64(pubB64);
  return "SHA256:" + b64encode(sha256(raw)).replace(/=+$/, "");
}

const leaf = (data) => sha256(concat(new Uint8Array([0]), data));
const node = (a, b) => sha256(concat(new Uint8Array([1]), a, b));

export function hex32(value, what) {
  const raw = fromHex(value);
  if (raw === null) throw new Fail(`${what} is not hex`);
  if (raw.length !== 32) throw new Fail(`${what} is not 32 bytes`);
  return raw;
}

/** RFC 9162 2.1.3.2 */
export function inclusionOk(index, size, data, path, root) {
  if (!(index >= 0 && index < size)) return false;
  let fn = index, sn = size - 1, r = leaf(data);
  for (const p of path) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = node(p, r);
      if (fn % 2 === 0) {
        while (fn && fn % 2 === 0) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); }
      }
    } else {
      r = node(r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && equalBytes(r, root);
}

/** RFC 9162 2.1.4.2 */
export function consistencyOk(m, n, rootM, rootN, pathIn) {
  if (!(m > 0 && m <= n)) return false;
  if (m === n) return pathIn.length === 0 && equalBytes(rootM, rootN);
  const path = [...pathIn];
  if ((m & (m - 1)) === 0) path.unshift(rootM);
  if (!path.length) return false;
  let fn = m - 1, sn = n - 1;
  while (fn % 2 === 1) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); }
  let fr = path[0], sr = path[0];
  for (const c of path.slice(1)) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      fr = node(c, fr);
      sr = node(c, sr);
      if (fn % 2 === 0) {
        while (fn && fn % 2 === 0) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); }
      }
    } else {
      sr = node(sr, c);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && equalBytes(fr, rootM) && equalBytes(sr, rootN);
}

export function verifyPair(label, pub, pqPub, sig, pqSig, msg) {
  if (!verifyEd25519(pub, sig, msg)) throw new Fail(`${label}: Ed25519 signature does not verify`);
  if (pqPub) {
    if (!pqSig) throw new Fail(`${label}: hybrid key but the ML-DSA-65 signature is missing`);
    if (!verifyMlDsa(pqPub, pqSig, msg)) throw new Fail(`${label}: ML-DSA-65 signature does not verify`);
  }
}

export { verifyEd25519 };

function statement(obj, label, kind) {
  const text = get(obj, "statement");
  if (typeof text !== "string" || !text) throw new Fail(`${label}: statement missing`);
  let st;
  try {
    st = parse(text);
  } catch {
    throw new Fail(`${label}: statement is not JSON`);
  }
  if (canonical(st) !== text) throw new Fail(`${label}: statement is not in canonical form`);
  if (get(st, "type") !== kind) throw new Fail(`${label}: not a Provenza ${kind}`);
  return [st, utf8(text)];
}

export function signerOf(cp) {
  return fingerprint(cp.public_key, get(cp, "pq_public_key"));
}

const empty = (v) => v === null || v === undefined || v === "";

export function checkCheckpoint(cp, pin = null) {
  for (const k of ["statement", "signature", "public_key", "tree_size", "root_hash", "org_id"]) {
    if (empty(get(cp, k))) throw new Fail(`checkpoint: ${k} missing`);
  }
  const [st, msg] = statement(cp, "checkpoint", "provenza.audit.checkpoint");
  for (const k of ["org_id", "tree_size", "root_hash", "issued_at", "algorithm", "key_fingerprint"]) {
    if (!eq(get(st, k), get(cp, k))) throw new Fail(`checkpoint: ${k} differs from the signed statement`);
  }
  hex32(st.root_hash, "checkpoint root_hash");
  const fp = signerOf(cp);
  if (get(st, "key_fingerprint") !== fp) {
    throw new Fail("checkpoint: the signed fingerprint does not match the public key(s)");
  }
  const scheme = get(cp, "pq_public_key") ? HYBRID : CLASSIC;
  if (get(st, "algorithm") !== scheme) {
    throw new Fail(`checkpoint: signed algorithm '${show(get(st, "algorithm"))}' does not match the keys (${scheme})`);
  }
  verifyPair("checkpoint", cp.public_key, get(cp, "pq_public_key"), cp.signature, get(cp, "pq_signature"), msg);
  const pins = typeof pin === "string" ? [pin] : [...(pin || [])];
  if (pins.length && !pins.includes(fp)) throw new Fail(`checkpoint: signed by ${fp}, expected ${pins.join(" or ")}`);
  return fp;
}

export function checkHandover(h, orgId = null) {
  const label = `key handover (rotation ${show(get(h, "rotation_id"))})`;
  for (const k of ["old_public_key", "old_signature", "new_public_key", "new_signature"]) {
    if (!get(h, k)) throw new Fail(`${label}: ${k} missing`);
  }
  const [st, msg] = statement(h, label, HANDOVER_TYPE);
  for (const k of ["org_id", "rotation_id", "tree_size", "root_hash", "issued_at", "old_key_fingerprint",
    "new_key_fingerprint"]) {
    if (!eq(get(st, k), get(h, k))) throw new Fail(`${label}: ${k} differs from the signed statement`);
  }
  const oldFp = fingerprint(h.old_public_key, get(h, "old_pq_public_key"));
  const newFp = fingerprint(h.new_public_key, get(h, "new_pq_public_key"));
  if (st.old_key_fingerprint !== oldFp || st.new_key_fingerprint !== newFp) {
    throw new Fail(`${label}: a signed fingerprint does not match its public key(s)`);
  }
  if (oldFp === newFp) throw new Fail(`${label}: hands a key over to itself`);
  for (const side of ["old", "new"]) {
    const scheme = get(h, `${side}_pq_public_key`) ? HYBRID : CLASSIC;
    if (get(st, `${side}_algorithm`) !== scheme) throw new Fail(`${label}: ${side}_algorithm does not match the ${side} key`);
  }
  if (orgId !== null && !eq(st.org_id, orgId)) throw new Fail(`${label}: belongs to another organization`);
  const approvals = get(st, "approvals"), quorum = get(st, "quorum");
  if (!Array.isArray(approvals) || !approvals.every(isInt) || !isInt(quorum) || numValue(quorum) < 1
      || new Set(approvals.map(show)).size < numValue(quorum)) {
    throw new Fail(`${label}: approvals do not meet the quorum it states`);
  }
  verifyPair(`${label}, old key's consent`, h.old_public_key, get(h, "old_pq_public_key"), h.old_signature,
    get(h, "old_pq_signature"), msg);
  verifyPair(`${label}, new key's countersignature`, h.new_public_key, get(h, "new_pq_public_key"), h.new_signature,
    get(h, "new_pq_signature"), msg);
  return [oldFp, newFp, st];
}

/** The key a revocation list or trust record names, when it is not the audit
 * key itself: an audit key held outside the server certifies it. The audit
 * key's fingerprint, or null without a certificate. */
export function checkDocumentsKey(key, orgId) {
  const cert = get(key, "certificate");
  if (cert === null) return null;
  const label = "documents key certificate";
  if (typeof cert !== "object" || Array.isArray(cert) || cert instanceof PyNum) throw new Fail(`${label}: not an object`);
  const [st, msg] = statement(cert, label, DOCUMENTS_KEY_TYPE);
  for (const k of ["public_key", "signature"]) if (!get(cert, k)) throw new Fail(`${label}: ${k} missing`);
  const auditFp = fingerprint(cert.public_key, get(cert, "pq_public_key"));
  if (get(st, "audit_key_fingerprint") !== auditFp || get(cert, "key_fingerprint") !== auditFp) {
    throw new Fail(`${label}: the audit key does not have the fingerprint it states`);
  }
  if (get(st, "audit_algorithm") !== (get(cert, "pq_public_key") ? HYBRID : CLASSIC)) {
    throw new Fail(`${label}: audit_algorithm does not match the audit key`);
  }
  if (get(st, "documents_key_fingerprint") !== fingerprint(key.public_key, get(key, "pq_public_key"))) {
    throw new Fail(`${label}: certifies another key`);
  }
  if (get(st, "documents_algorithm") !== (get(key, "pq_public_key") ? HYBRID : CLASSIC)) {
    throw new Fail(`${label}: documents_algorithm does not match the key`);
  }
  if (!isInt(get(st, "org_id")) || !eq(st.org_id, orgId)) throw new Fail(`${label}: belongs to another organization`);
  verifyPair(label, cert.public_key, get(cert, "pq_public_key"), cert.signature, get(cert, "pq_signature"), msg);
  return auditFp;
}

export function handoverLinks(doc, orgId) {
  const links = new Map();
  for (const h of get(doc, "key_handovers") || []) {
    const [oldFp, newFp, st] = checkHandover(h, orgId);
    if (links.has(oldFp) && links.get(oldFp)[0] !== newFp) {
      throw new Fail(`key ${oldFp} was handed over twice (${links.get(oldFp)[0]} and ${newFp}): `
        + "the old key may be compromised");
    }
    links.set(oldFp, [newFp, st]);
  }
  return links;
}

export function chainBetween(links, start, target) {
  const path = [], seen = new Set();
  let fp = start;
  while (fp !== target) {
    if (seen.has(fp) || !links.has(fp)) return null;
    seen.add(fp);
    const [next, st] = links.get(fp);
    path.push(st);
    fp = next;
  }
  return path;
}

export function trustReport(target, links, trust) {
  const lines = ["trust chain:"];
  for (const [fp, src] of trust.sources) lines.push(`  you trust      ${fp}  (from ${src})`);
  if (!trust.size) lines.push("  you trust      nothing yet (no audit key fingerprint given)");
  let best = null;
  for (const fp of trust.sources.keys()) {
    const path = chainBetween(links, fp, target);
    if (path !== null && (best === null || path.length > best[1].length)) best = [fp, path];
  }
  if (best && best[1].length) {
    for (const st of best[1]) {
      lines.push(`  handover       ${st.old_key_fingerprint} -> ${st.new_key_fingerprint}  (rotation `
        + `${show(st.rotation_id)}, at ${show(st.tree_size)} records, ${show(st.issued_at)}, ${st.approvals.length} of `
        + `${show(st.quorum)} admins approved; old and new key signatures valid)`);
    }
  }
  lines.push(`  signed by      ${target}  (named by the file itself)`);
  let verdict;
  if (trust.has(target)) verdict = "trusted";
  else if (!trust.size) verdict = "no_pins";
  else if (best) {
    verdict = "unconfirmed_change";
    lines.push(`  -> the key changed to ${target}; the old key consented, but you have not confirmed the`);
    lines.push("     new fingerprint independently. Compare it with where the organization published it,");
    lines.push(`     then add it to the audit keys you trust`);
  } else {
    verdict = "unknown";
    lines.push("  -> no valid handover leads from a key you trust to this one: compare the fingerprint");
    lines.push("     sources above first - a wrong or outdated pin is the usual cause, not the signature");
  }
  return [verdict, lines];
}

export function requireTrust(target, links, trust, what) {
  const [verdict, lines] = trustReport(target, links, trust);
  if (verdict === "unconfirmed_change") throw new TrustFail(`${what} is signed by a new audit key that you have not confirmed`, lines);
  if (verdict === "unknown") throw new TrustFail(`${what} is signed by ${target}, which you do not trust`, lines);
  return [verdict, lines];
}

function asTrust(pin) {
  if (pin instanceof Trust) return pin;
  return new Trust(typeof pin === "string" ? [pin] : (pin || []));
}

export function checkProof(doc, pin = null) {
  if (get(doc, "format") !== "provenza.audit.proof/1") throw new Fail("not a Provenza audit proof (format)");
  const rec = get(doc, "record") || {}, cp = get(doc, "checkpoint") || {};
  const trust = asTrust(pin);
  const links = handoverLinks(doc, get(cp, "org_id"));
  requireTrust(signerOf(cp), links, trust, "the checkpoint");
  const fp = checkCheckpoint(cp);
  const text = get(rec, "canonical");
  if (typeof text !== "string") throw new Fail("record: canonical text missing");
  let payload;
  try {
    payload = parse(text);
  } catch {
    throw new Fail("record: canonical text is not JSON");
  }
  if (canonical(payload) !== text) throw new Fail("record: canonical text is not in canonical form");
  if (get(rec, "payload") !== null && canonical(rec.payload) !== text) throw new Fail("record: payload differs from the canonical text");
  const h = hex(sha256(utf8(text)));
  if (h !== get(rec, "record_hash")) throw new Fail("record: does not hash to record_hash - the record was altered");
  if (!eq(get(payload, "org_id"), cp.org_id)) throw new Fail("record: belongs to another organization than the checkpoint");
  const seq = get(payload, "seq");
  if (!isInt(seq) || !eq(get(doc, "leaf_index"), int(seq) - 1)) throw new Fail("record: leaf_index does not match seq");
  if (!eq(get(doc, "tree_size"), cp.tree_size)) throw new Fail("tree_size differs from the checkpoint");
  const path = (get(doc, "inclusion_path") || []).map((x) => hex32(x, "inclusion path"));
  if (!inclusionOk(int(seq) - 1, int(cp.tree_size), fromHex(h), path, fromHex(cp.root_hash))) {
    throw new Fail("inclusion path does not lead to the checkpoint root - the record is not in that log");
  }
  return [payload, cp, fp];
}

export function checkConsistency(doc, pinned = null, pin = null) {
  if (get(doc, "format") !== "provenza.audit.consistency/1") throw new Fail("not a Provenza consistency proof (format)");
  const old = get(doc, "old") || {}, neu = get(doc, "new") || {};
  const trust = asTrust(pin);
  if (pinned !== null && !trust.has(signerOf(pinned))) trust.sources.set(signerOf(pinned), "the pinned checkpoint file");
  if (!eq(get(old, "org_id"), get(neu, "org_id"))) throw new Fail("the two checkpoints belong to different organizations");
  const links = handoverLinks(doc, get(neu, "org_id"));
  const fpOld = signerOf(old), fpNew = signerOf(neu);
  if (fpOld !== fpNew) {
    const steps = chainBetween(links, fpOld, fpNew);
    if (steps === null) {
      const [, lines] = trustReport(fpNew, links, trust);
      throw new TrustFail(`the checkpoints are signed by different keys (${fpOld} / ${fpNew}) and no valid `
        + "handover links them", lines);
    }
    for (const st of steps) {
      if (!(numValue(old.tree_size) <= numValue(st.tree_size) && numValue(st.tree_size) <= numValue(neu.tree_size))) {
        throw new Fail(`key handover (rotation ${show(st.rotation_id)}) is not between the two checkpoints`);
      }
    }
    if (!trust.size) {
      const [, lines] = trustReport(fpNew, links, trust);
      throw new TrustFail("the audit key changed between the checkpoints; confirm the new fingerprint "
        + "independently and give it as an audit key you trust", lines);
    }
  }
  if (trust.size) requireTrust(fpNew, links, trust, "the newer checkpoint");
  checkCheckpoint(old);
  checkCheckpoint(neu);
  if (pinned !== null) {
    checkCheckpoint(pinned);
    for (const k of ["org_id", "tree_size", "root_hash"]) {
      if (!eq(get(pinned, k), get(old, k))) throw new Fail(`the older checkpoint is not the pinned one (${k} differs)`);
    }
  }
  const path = (get(doc, "consistency_path") || []).map((x) => hex32(x, "consistency path"));
  if (!consistencyOk(int(old.tree_size), int(neu.tree_size), fromHex(old.root_hash), fromHex(neu.root_hash), path)) {
    throw new Fail("the newer checkpoint does NOT extend the older one - history was rewritten");
  }
  return [old, neu, fpOld, fpNew];
}

// ---------------------------------------------------------------- passkeys and people's signatures

export const APPROVAL_TYPE = "provenza.approval";
export const CERTIFICATE_TYPE = "provenza.session.certificate";
export const APPROVAL_FIELDS = ["agent_id", "chain_id", "action_type", "tool_name", "input_sha256"];
// who may have read the state a call was checked in (docs/pvp/spec.md, 3.4)
const STATE_SOURCES = ["agent", "http_gateway", "mcp_gateway", "egress_proxy"];

/** The SHA-256 of the state the action was checked in, or null (it came
 *  without one). A malformed state member is refused. */
export function stateOf(action) {
  const st = get(action, "state");
  if (st === null) return null;
  const keys = st !== null && typeof st === "object" && !Array.isArray(st) && !(st instanceof PyNum) ? Object.keys(st) : null;
  if (keys === null || keys.length !== 2 || !keys.includes("sha256") || !keys.includes("by")
      || !STATE_SOURCES.includes(get(st, "by")) || typeof get(st, "sha256") !== "string"
      || !/^[0-9a-f]{64}$/.test(st.sha256)) {
    throw new Fail("the action's state is not a state reference");
  }
  return st.sha256;
}

export function passkeyFingerprint(spkiB64) {
  return "SHA256:" + b64encode(sha256(b64(spkiB64))).replace(/=+$/, "");
}

function rpHash(rpId) {
  let ascii = String(rpId);
  try {
    if (/[^\x00-\x7f]/.test(ascii)) ascii = new URL(`https://${ascii}`).hostname;
  } catch { /* left as it is */ }
  return sha256(utf8(ascii.toLowerCase()));
}

export function checkRp(auth, rpId, label) {
  if (rpId !== null && rpId !== undefined && !equalBytes(auth.slice(0, 32), rpHash(rpId))) {
    throw new Fail(`${label}: the passkey signed for another relying party than ${rpId}`);
  }
}

export function assertionRp(assertion, rpId, label) {
  checkRp(b64urlDecode(assertion.authenticator_data) || new Uint8Array(), rpId, label);
}

export function verifyPasskey(passkey, assertion, challenge, label = "approval", rpId = null) {
  const clientRaw = b64urlDecode(get(assertion, "client_data_json"));
  const auth = b64urlDecode(get(assertion, "authenticator_data"));
  if (!clientRaw || !auth) throw new Fail(`${label}: the passkey certificate is not a WebAuthn assertion`);
  let client;
  try {
    client = parse(new TextDecoder("utf-8", { fatal: true }).decode(clientRaw));
  } catch {
    throw new Fail(`${label}: the passkey certificate is not a WebAuthn assertion`);
  }
  if (get(client, "type") !== "webauthn.get") throw new Fail(`${label}: the passkey certificate is not a WebAuthn assertion`);
  if (get(client, "challenge") !== b64urlEncode(challenge)) throw new Fail(`${label}: the passkey did not sign this session certificate`);
  if (auth.length < 37 || (auth[32] & 0x05) !== 0x05) {
    throw new Fail(`${label}: the passkey was used without verifying the person (PIN or biometric)`);
  }
  checkRp(auth, rpId, label);
  const alg = numValue(get(passkey, "alg"));
  if (![-7, -8, -257].includes(alg)) throw new Fail(`${label}: unsupported passkey algorithm ${show(get(passkey, "alg"))}`);
  const signed = concat(auth, sha256(clientRaw));
  const sig = b64urlDecode(get(assertion, "signature")) || new Uint8Array();
  if (!verifyPasskeySig(alg, get(passkey, "public_key"), sig, signed)) {
    throw new Fail(`${label}: the passkey's signature on the session certificate does not verify`);
  }
}

export function checkApproval(ap, action, check, passkeyFps = null) {
  const st = ap.statement, cert = ap.certificate.statement;
  if (get(st, "type") !== APPROVAL_TYPE || get(st, "decision") !== "approved") throw new Fail("approval: not a signed approval");
  for (const k of APPROVAL_FIELDS) {
    if (!eq(get(st, k), get(action, k))) throw new Fail(`approval: it approves another call (${k})`);
  }
  // approval vs state: the call ran in exactly the state the person approved it in
  if (!eq(get(st, "state_sha256"), stateOf(action))) {
    throw new Fail("approval: it approves the call in another state than it ran in");
  }
  if (check === null || check === undefined || get(check, "decision") !== "allowed") {
    throw new Fail("approval: no allowed check to go with it");
  }
  if (get(cert, "type") !== CERTIFICATE_TYPE || get(cert, "public_key") !== ap.session_public_key) {
    throw new Fail("approval: the session certificate is not for the key that signed");
  }
  for (const k of ["org_id", "user_id", "session_id"]) {
    if (!eq(get(st, k), get(cert, k))) throw new Fail(`approval: signed in another session than the certificate names (${k})`);
  }
  if (!(numValue(cert.not_before) <= numValue(st.issued_at) && numValue(st.issued_at) <= numValue(cert.not_after))) {
    throw new Fail("approval: signed outside the session's validity");
  }
  if (!verifyEd25519(ap.session_public_key, ap.signature, canonicalBytes(st))) {
    throw new Fail("approval: the session key's signature does not verify");
  }
  verifyPasskey(ap.passkey, ap.certificate.assertion, sha256(canonicalBytes(cert)));
  const fp = passkeyFingerprint(ap.passkey.public_key);
  if (passkeyFps && passkeyFps.length && !passkeyFps.includes(fp)) {
    throw new Fail(`approval: signed with passkey ${fp}, not one of the passkeys you gave`);
  }
  return fp;
}

export const MANDATE_TYPE = "provenza.mandate";
export const MANDATE_END_TYPE = "provenza.mandate.end";
const MANDATE_END_FIELDS = ["type", "v", "org_id", "user_id", "session_id", "mandate_id", "statement_sha256", "issued_at"];
export const CHECK_WINDOW = 300;
export const CLOCK_SKEW = 60;
const MANDATE_FIELDS = ["type", "v", "org_id", "user_id", "session_id", "agent_id", "task", "tools", "valid_hours", "nonce",
  "issued_at"];

export const sameKeys = (o, keys) => o && typeof o === "object" && !Array.isArray(o)
  && Object.keys(o).length === keys.length && keys.every((k) => Object.prototype.hasOwnProperty.call(o, k));

export function checkMandate(m, action, orgId = null, rootAgentId = null) {
  const ref = get(action, "mandate") || {};
  const st = get(m, "statement") || {};
  if (!sameKeys(st, MANDATE_FIELDS) || st.type !== MANDATE_TYPE || !eq(st.v, 1)) throw new Fail("task: not a signed task statement");
  if (!eq(get(m, "mandate_id"), get(ref, "id")) || shaHex(st) !== get(ref, "statement_sha256")) {
    throw new Fail("task: not the task the action's evidence names");
  }
  if (orgId !== null && !eq(st.org_id, orgId)) throw new Fail("task: given in another organization");
  const allowed = get(action, "decision") === "allowed";
  if (allowed && !eq(st.agent_id, get(action, "agent_id")) && !eq(st.agent_id, rootAgentId)) {
    throw new Fail(`task: given to agent ${show(st.agent_id)}, not to agent ${show(get(action, "agent_id"))} or the root of `
      + "its delegation chain, yet the action was allowed");
  }
  if (allowed && st.tools !== null && get(action, "action_type") !== "model_call"
      && !st.tools.some((t) => eq(t, get(action, "tool_name")))) {
    throw new Fail(`task: it does not include the tool ${show(get(action, "tool_name"))}, yet the action was allowed`);
  }
  const at = get(action, "recorded_at");
  const until = numValue(st.issued_at) + numValue(st.valid_hours) * 3600;
  if (allowed && isInt(at) && !(numValue(st.issued_at) <= numValue(at) && numValue(at) <= until + CHECK_WINDOW)) {
    throw new Fail("task: the action was allowed outside the time the task was given for");
  }
  const fp = sessionSigned(m, "task");
  const end = get(m, "ended");
  if (end) {
    const est = get(end, "statement") || {};
    if (get(est, "type") === MANDATE_END_TYPE) {
      if (!sameKeys(est, MANDATE_END_FIELDS) || !eq(est.mandate_id, get(m, "mandate_id"))
          || est.statement_sha256 !== get(ref, "statement_sha256")) {
        throw new Fail("task: the end statement ends another task");
      }
    } else if (get(est, "type") === MANDATE_TYPE) {
      if (!sameKeys(est, MANDATE_FIELDS) || !eq(est.agent_id, st.agent_id) || !isInt(get(est, "issued_at"))
          || numValue(est.issued_at) < numValue(st.issued_at) || shaHex(est) === get(ref, "statement_sha256")) {
        throw new Fail("task: the task said to have replaced it does not replace it");
      }
    } else {
      throw new Fail("task: what ended it is not a signed statement");
    }
    if (!eq(get(est, "org_id"), st.org_id)) throw new Fail("task: ended in another organization");
    sessionSigned(end, "task end");
    if (allowed && isInt(at) && numValue(est.issued_at) + CHECK_WINDOW < numValue(at)) {
      throw new Fail("task: the action was allowed after the task was ended");
    }
  } else if (get(m, "status") === "ended") {
    throw new Fail("task: said to be ended, but the file carries no signed statement that ended it");
  }
  return fp;
}

export function taskEnd(m) {
  const est = get(get(m, "ended"), "statement");
  return est ? [numValue(est.issued_at), est.user_id] : null;
}

export function sessionSigned(m, label) {
  const st = get(m, "statement") || {}, cert = get(get(m, "certificate"), "statement") || {};
  if (get(cert, "type") !== CERTIFICATE_TYPE || get(cert, "public_key") !== get(m, "session_public_key")) {
    throw new Fail(`${label}: the session certificate is not for the key that signed`);
  }
  for (const k of ["org_id", "user_id", "session_id"]) {
    if (!eq(get(st, k), get(cert, k))) throw new Fail(`${label}: signed in another session than the certificate names (${k})`);
  }
  if (!isInt(get(st, "issued_at")) || !(numValue(cert.not_before) <= numValue(st.issued_at)
      && numValue(st.issued_at) <= numValue(cert.not_after))) {
    throw new Fail(`${label}: signed outside the session's validity`);
  }
  if (!verifyEd25519(m.session_public_key, get(m, "signature"), canonicalBytes(st))) {
    throw new Fail(`${label}: the session key's signature does not verify`);
  }
  verifyPasskey(m.passkey, m.certificate.assertion, sha256(canonicalBytes(cert)), label);
  return passkeyFingerprint(m.passkey.public_key);
}

// ---------------------------------------------------------------- signed policy releases

export const RELEASE_TYPE = "provenza.policy.release";

export function checkRelease(doc, passkeyFps = null) {
  const rel = doc.release, bundle = doc.bundle, manifest = doc.manifest;
  if (shaHex(bundle) !== rel.bundle.sha256 || shaHex(manifest) !== rel.manifest.sha256) {
    throw new Fail("a document does not hash to what the release names");
  }
  const gov = get(doc, "governed_by");
  const governing = gov ? gov.manifest : manifest;
  if (gov) {
    if (shaHex(governing) !== gov.manifest_sha256) throw new Fail("the governing manifest does not hash to its name");
    if (!eq(get(bundle, "previous"), gov.bundle_sha256) || !eq(get(bundle, "version"), numValue(gov.bundle_version) + 1)) {
      throw new Fail("the bundle does not follow the governing release's");
    }
    if (rel.manifest.sha256 !== gov.manifest_sha256 && (!eq(get(manifest, "previous"), gov.manifest_sha256)
        || !eq(get(manifest, "version"), (get(governing, "version") === null ? 0 : numValue(governing.version)) + 1))) {
      throw new Fail("the manifest does not follow the governing one");
    }
  }
  for (const [m, what] of [[manifest, "manifest"], [governing, "governing manifest"]]) {
    for (const [uid, person] of Object.entries(get(m, "signers") || {})) {
      for (const key of Object.values(get(person, "passkeys") || {})) {
        if (get(key, "fingerprint") !== passkeyFingerprint(key.public_key)) {
          throw new Fail(`the ${what} lists a passkey of user ${uid} whose fingerprint is not its key's`);
        }
      }
    }
  }
  const signed = new Map(), skipped = [];
  const rpId = get(governing, "rp_id");
  for (const s of get(doc, "signatures") || []) {
    const st = s.statement;
    const want = {
      type: RELEASE_TYPE, v: 1, org_id: bundle.org_id, user_id: s.user_id, release: rel.number,
      bundle: { version: bundle.version, sha256: rel.bundle.sha256 },
      manifest: { version: manifest.version, sha256: rel.manifest.sha256 },
      not_after: bundle.not_after, issued_at: get(st, "issued_at"),
    };
    if (!eq(st, want)) continue;
    const person = get(get(governing, "signers") || {}, show(s.user_id)) || {};
    const key = get(get(person, "passkeys") || {}, s.credential_id);
    if (get(person, "role") !== "admin" || !key) continue;
    try {
      verifyPasskey(key, s.assertion, sha256(canonicalBytes(st)), `release signature of user ${show(s.user_id)}`, rpId);
    } catch (e) {
      if (!(e instanceof Fail)) throw e;
      skipped.push(e.message);
      continue;
    }
    signed.set(show(s.user_id), passkeyFingerprint(key.public_key));
  }
  const quorum = Math.max(1, Math.trunc(numValue(get(governing, "quorum")) || 1));
  const distinct = new Set(signed.values()).size;
  if (Math.min(signed.size, distinct) < quorum) {
    throw new Fail(`${signed.size} valid administrator signature(s)`
      + `${distinct === signed.size ? "" : ` with ${distinct} distinct passkey(s)`}; the governing `
      + `manifest requires ${quorum}` + (skipped.length ? ` (${skipped[0]})` : ""));
  }
  if (passkeyFps && passkeyFps.length && ![...signed.values()].some((fp) => passkeyFps.includes(fp))) {
    throw new Fail("none of the passkeys you gave signed this release");
  }
  return [rel, signed];
}

// ---------------------------------------------------------------- receipts

export const SEAL_ENTITY = "pvp_action_seal";
export const ACTION_FIELDS = ["check_id", "agent_id", "chain_id", "action_type", "tool_name", "input_sha256", "output_sha256"];
const REQUEST_FIELDS = ["type", "agent_id", "chain_id", "action_type", "tool_name", "input_sha256", "tool_version",
  "tool_digest", "nonce", "issued_at"];
const REQUEST_OPTIONAL = ["mandate_id", "state_sha256"];   // signed only when present

export function checkRequested(req, action) {
  const p = get(req, "payload") || {}, sig = get(req, "signed_by") || {};
  const keys = Object.keys(p).filter((k) => !REQUEST_OPTIONAL.includes(k));
  if (!(keys.length === REQUEST_FIELDS.length && REQUEST_FIELDS.every((k) => keys.includes(k))) || p.type !== "action.request") {
    throw new Fail("the agent's request: not a signed action.request");
  }
  for (const k of ["agent_id", "chain_id", "action_type", "tool_name", "input_sha256"]) {
    if (!eq(get(p, k), get(action, k))) throw new Fail(`the agent's request asks for another call (${k})`);
  }
  const named = get(get(action, "mandate") || {}, "id");
  if ((named !== null || get(action, "decision") === "allowed") && !eq(get(p, "mandate_id"), named)) {
    throw new Fail("the agent's request names another task than the action's evidence");
  }
  // the state the agent reported is the one the call was checked in
  const state = stateOf(action);
  if ((state === null || action.state.by === "agent") && !eq(get(p, "state_sha256"), state)) {
    throw new Fail("the agent's request names another state than the action's evidence");
  }
  verifyPair("the agent's request", sig.public_key, get(sig, "pq_public_key"), sig.signature, get(sig, "pq_signature"),
    canonicalBytes(p));
  return fingerprint(sig.public_key, get(sig, "pq_public_key"));
}

export const WITNESS_TYPE = "provenza.proxy.receipt";
const WITNESS_FIELDS = ["check_id", "agent_id", "chain_id", "action_type", "tool_name", "input_sha256", "output_sha256",
  "decision"];

export function checkWitness(w, action, proxyFps = null) {
  const st = get(w, "statement") || {};
  if (get(st, "type") !== WITNESS_TYPE) throw new Fail("witness: not a proxy receipt");
  for (const k of WITNESS_FIELDS) {
    if (!eq(get(st, k), get(action, k))) throw new Fail(`witness: the proxy's receipt names another action (${k})`);
  }
  const fp = fingerprint(w.public_key);
  if (fp !== get(w, "key_fingerprint")) throw new Fail("witness: the key fingerprint does not match its key");
  if (!verifyEd25519(w.public_key, w.signature, canonicalBytes(st))) throw new Fail("witness: the proxy's signature does not verify");
  if (proxyFps && proxyFps.length && !proxyFps.includes(fp)) throw new Fail(`witness: signed by proxy key ${fp}, not one of the keys you gave`);
  return fp;
}

export function checkReceipt(doc, trust = null, agentFp = null, passkeyFps = null, proxyFps = null) {
  if (get(doc, "pvp") !== "pvp/1" || get(doc, "type") !== "receipt") throw new Fail("not a PVP receipt (pvp/1)");
  const action = get(doc, "action") || {}, seal = get(doc, "seal");
  if (seal === null || get(doc, "audit_proof") === null) {
    throw new Fail("the receipt carries no seal / audit proof - it is not anchored to the audit log");
  }
  const [payload, cp, fp] = checkProof(doc.audit_proof, trust !== null ? trust : new Trust());
  const meta = get(payload, "metadata") || {};
  if (get(payload, "entity_type") !== SEAL_ENTITY || !eq(get(payload, "entity_id"), seal.seal_id)
      || !eq(get(doc.audit_proof.record, "id"), seal.audit_log_id)) {
    throw new Fail("the audit record is not this receipt's seal");
  }
  if (!eq(get(meta, "root"), seal.root) || !eq(get(meta, "size"), seal.size)) {
    throw new Fail("the seal differs from what the audit log recorded for it");
  }
  const lf = sha256(canonicalBytes(action));
  const path = (get(seal, "inclusion_path") || []).map((x) => hex32(x, "seal path"));
  if (!inclusionOk(int(seal.leaf_index), int(seal.size), lf, path, fromHex(seal.root) || new Uint8Array())) {
    throw new Fail("the action is not in its seal - its evidence was altered");
  }
  const signedBy = get(action, "signed_by");
  if (signedBy === null) {
    if (!get(action, "executed_by")) throw new Fail("the action is not signed and no Provenza gateway executed it");
  } else {
    const sp = get(action, "signed_payload") || {};
    if (!sameKeys(sp, ACTION_FIELDS) || ACTION_FIELDS.some((k) => !eq(sp[k], get(action, k)))) {
      throw new Fail("the signed payload does not name this action");
    }
    verifyPair("agent signature", signedBy.public_key, get(signedBy, "pq_public_key"), signedBy.signature,
      get(signedBy, "pq_signature"), canonicalBytes(sp));
    if (agentFp && fingerprint(signedBy.public_key, get(signedBy, "pq_public_key")) !== agentFp) {
      throw new Fail("the action was signed by another key than the agent fingerprint you gave");
    }
  }
  if (get(action, "requested") !== null) {
    const rfp = checkRequested(action.requested, action);
    if (agentFp && rfp !== agentFp) throw new Fail("the request was signed by another key than the agent fingerprint you gave");
  }
  if (get(action, "witness") !== null) checkWitness(action.witness, action, proxyFps);
  else if (proxyFps && proxyFps.length) throw new Fail("the action carries no proxy receipt, yet you gave proxy keys");
  const check = get(doc, "check");
  if (check !== null) {
    for (const k of ["check_id", "agent_id", "chain_id", "action_type", "tool_name", "input_sha256"]) {
      if (!eq(get(check, k), get(action, k))) throw new Fail(`the action differs from its check (${k})`);
    }
    if (!eq(get(check, "state_sha256"), stateOf(action))) throw new Fail("the action differs from its check (state_sha256)");
    if (get(check, "decision") !== "allowed" && get(action, "decision") === "allowed") {
      throw new Fail("the check refused the action, yet it is recorded as allowed");
    }
  }
  if (get(doc, "approval") !== null) {
    if (!eq(get(get(doc.approval, "statement") || {}, "org_id"), cp.org_id)) {
      throw new Fail("approval: signed in another organization than the audit log's");
    }
    checkApproval(doc.approval, action, check, passkeyFps);
  } else if (passkeyFps && passkeyFps.length) {
    throw new Fail("the receipt carries no approval, yet you gave approver passkeys");
  }
  return [action, cp, fp];
}

export { isNum, b64urlDecode };
