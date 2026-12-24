// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

// Incident bundles, Agent Manifest revocation lists, TRACE exports, and the
// Sigstore Rekor publications of a checkpoint - tools/provenza_audit.py, the
// same rules and messages.

import { p256 } from "@noble/curves/nist.js";

import { pointName, when, checkCompleteness, checkHop, checkStop, checkStopCheck, firstIsGenesis } from "./authority.mjs";
import {
  b64decode, b64encode, b64urlDecode, concat, equalBytes, fromHex, hex, parseSpki, sha256, verifyEd25519,
  verifyP256Der,
} from "./crypto.mjs";
import {
  APPROVAL_FIELDS, APPROVAL_TYPE, Fail, canonicalBytes, checkDocumentsKey, checkMandate, checkProof, checkReceipt, checkRequested,
  fingerprint, requireTrust, sessionSigned, shaHex, taskEnd, verifyPair,
} from "./core.mjs";
import { PyNum, at, eq, get, isInt, isNum, numValue, parse, pget, pyKey, show, truthy } from "./json.mjs";

const utf8 = (s) => new TextEncoder().encode(s);

// ---------------------------------------------------------------- RFC 8785 (JCS)

function jcsNumber(x) {
  if (x instanceof PyNum && x.int) throw new Error("integer outside the I-JSON range");
  const v = numValue(x);
  if (!Number.isFinite(v)) throw new Error("non-finite number");
  return Object.is(v, -0) ? "0" : String(v);       // ECMAScript's Number to string is what RFC 8785 asks for
}

function jcsString(s) {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdfff) {               // Python cannot write a lone surrogate as UTF-8
      const n = s.charCodeAt(i + 1);
      if (c > 0xdbff || !(n >= 0xdc00 && n <= 0xdfff)) throw new Error("a lone surrogate cannot be encoded");
      out += s[i] + s[i + 1];
      i++;
      continue;
    }
    if (c === 0x22) out += '\\"';
    else if (c === 0x5c) out += "\\\\";
    else if (c === 0x0a) out += "\\n";
    else if (c === 0x0d) out += "\\r";
    else if (c === 0x09) out += "\\t";
    else if (c === 0x08) out += "\\b";
    else if (c === 0x0c) out += "\\f";
    else if (c < 0x20) out += "\\u" + c.toString(16).padStart(4, "0");
    else out += s[i];
  }
  return out + '"';
}

/** RFC 8785, as the audit tool's jcs() writes it. */
export function jcs(v) {
  const ser = (v) => {
    if (v === null) return "null";
    if (v === true || v === false) return v ? "true" : "false";
    if (isNum(v)) return jcsNumber(v);
    if (typeof v === "string") return jcsString(v);
    if (Array.isArray(v)) return "[" + v.map(ser).join(",") + "]";
    if (typeof v === "object") {
      const keys = Object.keys(v).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));   // UTF-16 code units
      return "{" + keys.map((k) => jcsString(k) + ":" + ser(v[k])).join(",") + "}";
    }
    throw new Error("not a JSON value");
  };
  return utf8(ser(v));
}

const jcsDigest = (v) => "sha256:" + hex(sha256(jcs(v)));

/** json.loads on bytes: UTF-8 (a BOM allowed), a key given twice keeps the last. */
function loadsBytes(bytes) {
  let b = bytes;
  if (b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) b = b.slice(3);
  const text = new TextDecoder("utf-8", { fatal: true }).decode(b);
  return parse(text.replace(/^[ \t\n\r]+|[ \t\n\r]+$/g, ""), { lastWins: true });
}

function urlB64(text) {
  if (typeof text !== "string") throw new TypeError("not a string");
  const out = b64urlDecode(text);
  if (out === null) throw new Error("Incorrect padding");
  return out;
}

// ---------------------------------------------------------------- Agent Manifest revocations

const REVOCATIONS_FORMAT = "provenza.manifest-revocations/1";
const REVOCATION_ENTITY = "agent_manifest_revocation";
const REVOCATION_FIELDS = ["manifest_id", "revoked_at", "reason", "revoked_by"];

export function checkRevocations(doc, trust) {
  if (get(doc, "format") !== REVOCATIONS_FORMAT) throw new Fail("not a Provenza manifest revocation list (format)");
  const key = get(doc, "key") || {};
  const pub = pget(truthy(key) ? key : {}, "public_key");
  if (typeof pub !== "string") throw new Fail("the list names no key");
  const kfp = fingerprint(pub, get(key, "pq_public_key"));
  if (kfp !== get(key, "fingerprint")) throw new Fail("the list's key does not have the fingerprint it states");
  const raw = b64decode(pub);
  if (raw === null) throw new Error("Incorrect padding");
  const kid = hex(sha256(raw));
  const auditFp = checkDocumentsKey(key, get(doc, "org_id"));
  const entries = truthy(get(doc, "revocations")) ? doc.revocations : [];
  let prev = null;
  const fps = new Set();
  let i = 0;
  for (const e of entries) {
    i++;
    const rec = truthy(pget(e, "record")) ? e.record : {};
    if (!eq(get(e, "seq"), i)) {
      throw new Fail(`revocation ${i}: the list goes on with number ${show(get(e, "seq"))} - one is missing or repeated`);
    }
    const fields = {};
    for (const k of REVOCATION_FIELDS) fields[k] = pget(rec, k);
    if (!REVOCATION_FIELDS.every((k) => typeof fields[k] === "string")) throw new Fail(`revocation ${i}: a signed field is missing`);
    const h = hex(sha256(jcs(fields)));
    if (h !== get(e, "record_sha256")) throw new Fail(`revocation ${i}: its fields do not hash to record_sha256 - it was altered`);
    if (!eq(get(e, "prev_record_sha256"), prev)) {
      throw new Fail(`revocation ${i} does not follow revocation ${i - 1} - one between them was removed`);
    }
    if (!truthy(get(e, "audit_proof"))) throw new Fail(`revocation ${i} is not shown in the audit log`);
    const [payload, , fp] = checkProof(e.audit_proof, trust);
    fps.add(fp);
    const meta = truthy(get(payload, "metadata")) ? payload.metadata : {};
    if (!eq(get(payload, "org_id"), get(doc, "org_id")) || get(payload, "entity_type") !== REVOCATION_ENTITY
        || get(payload, "action") !== "agent_manifest_revoked") {
      throw new Fail(`revocation ${i}: its audit record is not this organization's revocation`);
    }
    if (!eq(pget(meta, "seq"), i) || !eq(get(meta, "record_sha256"), h) || !eq(get(meta, "prev_record_sha256"), prev)
        || REVOCATION_FIELDS.some((k) => !eq(get(meta, k), fields[k]))) {
      throw new Fail(`revocation ${i}: differs from the one the audit log recorded`);
    }
    if (get(rec, "signer_key_id") !== kid) throw new Fail(`revocation ${i}: signer_key_id does not name the list's key`);
    const sig = get(rec, "revocation_signature");
    if (typeof sig !== "string" || !verifyEd25519(pub, b64encode(urlB64(sig)), jcs(fields))) {
      throw new Fail(`revocation ${i}: the signature does not verify with the list's key`);
    }
    prev = h;
  }
  const vouching = auditFp === null ? [kfp] : [kfp, auditFp]; // the audit key itself, or the one that certified this key
  if (entries.length && !vouching.some((fp) => fps.has(fp) || trust.has(fp))) {
    throw new Fail(`the records are signed by ${kfp}, which signed none of the checkpoints and you did not name`);
  }
  return [entries, fps, kfp];
}

// ---------------------------------------------------------------- TRACE

const TRACE_PROFILE = "tag:agentrust-io.com,2026:trace-v0.2";

export function checkTrace(doc, trust) {
  if (get(doc, "format") !== "provenza.trace-export/1") throw new Fail("not a Provenza TRACE export (format)");
  const jwt = truthy(get(doc, "jwt")) ? doc.jwt : "";
  if (typeof jwt !== "string") throw new TypeError("jwt is not a string");
  const parts = jwt.split(".");
  if (parts.length !== 3) throw new Fail("jwt: not a compact JWS");
  const header = loadsBytes(urlB64(parts[0])), claims = loadsBytes(urlB64(parts[1]));
  if (pget(header, "alg") !== "EdDSA") throw new Fail("jwt: alg must be EdDSA");
  if (pget(claims, "eat_profile") !== TRACE_PROFILE) throw new Fail("jwt: not a TRACE v0.2 record (eat_profile)");
  if (get(doc, "claims") !== null && !eq(doc.claims, claims)) throw new Fail("the claims shown beside the JWT are not the signed ones");
  const cnf = truthy(get(claims, "cnf")) ? claims.cnf : {};
  const jwk = truthy(pget(cnf, "jwk")) ? cnf.jwk : {};
  if (pget(jwk, "kty") !== "OKP" || get(jwk, "crv") !== "Ed25519") throw new Fail("cnf.jwk is not an Ed25519 key");
  const pub = b64encode(urlB64(at(jwk, "x")));
  const key = truthy(get(doc, "key")) ? doc.key : {};
  if (pget(key, "public_key") !== pub) throw new Fail("the export's key is not the key in cnf.jwk");
  const fp = fingerprint(pub, get(key, "pq_public_key"));
  if (get(header, "kid") !== fp || get(jwk, "kid") !== fp) throw new Fail("kid does not name the signing key");
  const subject = truthy(get(claims, "subject")) ? show(claims.subject) : "";
  const org = /^did:provenza:org-([0-9]{1,18}):/.exec(subject);
  const auditFp = checkDocumentsKey(key, org ? parse(String(BigInt(org[1]))) : null);
  if (trust.size && !trust.has(fp)) requireTrust(auditFp === null ? fp : auditFp, new Map(), trust, "the trust record");
  verifyPair("trust record", pub, get(key, "pq_public_key"), b64encode(urlB64(parts[2])), get(doc, "pq_signature"),
    utf8(`${parts[0]}.${parts[1]}`));
  const receipts = truthy(get(doc, "receipts")) ? doc.receipts : [];
  const refs = new Map();
  for (const r of truthy(get(claims, "references")) ? claims.references : []) {
    if (pget(r, "rel") === "pvp-receipt") refs.set(pyKey(at(r, "id")), r);
  }
  if (!receipts.length || refs.size !== receipts.length) throw new Fail("the export does not carry the receipts the record references");
  for (const r of receipts) {
    const action = truthy(pget(r, "action")) ? r.action : {};
    const ref = refs.get("s" + show(pget(action, "action_id")));
    if (ref === undefined || pget(ref, "digest") !== jcsDigest(r)) throw new Fail("a receipt differs from the one the signed record references");
    checkReceipt(r, trust);
  }
  const transcript = truthy(get(claims, "tool_transcript")) ? claims.tool_transcript : {};
  if (pget(transcript, "hash") !== jcsDigest(receipts.map((r) => at(r, "action")))
      || !eq(get(transcript, "call_count"), receipts.length)) {
    throw new Fail("tool_transcript does not hash the actions carried");
  }
  return [claims, fp];
}

// ---------------------------------------------------------------- incident bundles

const AGENT_RELEASE_TYPE = "provenza.agent.release";
const INCIDENT_CONTEXT = ["kill_switch", "behavior_monitor", "policy_release", "agent_identity", "tool_registry"];

const DAYS = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
function validDate(y, m, d) {
  if (y < 1 || y > 9999 || m < 1 || m > 12 || d < 1) return false;
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  return d <= (m === 2 && leap ? 29 : DAYS[m - 1]);
}

/** The audit record's created_at (%Y-%m-%dT%H:%M:%S.%fZ) as unix seconds. */
function auditTime(payload) {
  const t = at(payload, "created_at");
  const m = typeof t === "string" && /^(\d{4})-(\d{1,2})-(\d{1,2})T(\d{1,2}):(\d{1,2}):(\d{1,2})\.(\d{1,6})Z$/.exec(t);
  if (!m) throw new Error(`time data ${show(t)} does not match format`);
  const [y, mo, d, h, mi, s] = m.slice(1, 7).map(Number);
  if (!validDate(y, mo, d) || h > 23 || mi > 59 || s > 59) throw new Error("time out of range");
  return Date.UTC(y, mo - 1, d, h, mi, s) / 1000 + Number("0." + m[7]);
}

/** Unix seconds of a server timestamp, as datetime.fromisoformat reads the
 *  ones Provenza writes (2026-12-17T10:02:11.000000Z); null for no text. */
export function isoTime(text) {
  if (typeof text !== "string") return null;
  const s = text.replace(/Z/g, "+00:00");
  const m = /^(\d{4})-(\d{2})-(\d{2})(?:.(\d{2})(?::(\d{2})(?::(\d{2})(?:[.,](\d+))?)?)?)?(?:([+-])(\d{2}):?(\d{2})?)?$/su.exec(s);
  if (!m) throw new Error(`Invalid isoformat string: ${show(text)}`);
  const [y, mo, d] = [m[1], m[2], m[3]].map(Number);
  const h = Number(m[4] || 0), mi = Number(m[5] || 0), sec = Number(m[6] || 0);
  if (!validDate(y, mo, d) || h > 23 || mi > 59 || sec > 59) throw new Error("time out of range");
  let off = 0;
  if (m[8]) {
    const oh = Number(m[9]), om = Number(m[10] || 0);
    if (oh > 23 || om > 59) throw new Error("offset out of range");
    off = (m[8] === "-" ? -1 : 1) * (oh * 3600 + om * 60);
  }
  return Math.trunc(Date.UTC(y, mo - 1, d, h, mi, sec) / 1000 + (m[7] ? Number("0." + m[7]) : 0) - off);
}

function signedByPerson(m, label, passkeyFps) {
  const fp = sessionSigned(m, label);
  if (passkeyFps && passkeyFps.length && !passkeyFps.includes(fp)) {
    throw new Fail(`${label}: signed with passkey ${fp}, not one of the passkeys you gave`);
  }
  return fp;
}

const list = (v) => (truthy(v) ? v : []);
const t0 = (v) => (truthy(v) ? numValue(v === true ? 1 : v) : 0);

/** An incident bundle: [summary lines, timeline events, gaps, keys]; an event
 *  is [unix time, who vouches for it, text]. */
export function checkIncident(doc, trust, agentFp = null, passkeyFps = null) {
  if (get(doc, "pvp") !== "pvp/1" || get(doc, "type") !== "incident") throw new Fail("not an incident bundle (pvp/1)");
  const org = at(doc, "org_id"), agent = at(doc, "agent"), inc = at(doc, "incident");
  const aid = at(agent, "id");
  const since = at(at(doc, "window"), "since"), until = at(doc.window, "until");
  if (!eq(pget(inc, "agent_id"), aid)) throw new Fail("the incident is not about the agent the bundle describes");
  const lines = [], events = [], gaps = [];
  const keys = new Set();
  const num = (v) => {
    if (typeof v === "boolean") return v ? 1 : 0;
    if (!isNum(v)) throw new TypeError("'<=' not supported between these values");
    return numValue(v);
  };
  const le = (a, b) => num(a) <= num(b);

  const comp = get(doc, "completeness");
  if (truthy(comp)) {
    if (!eq(pget(comp, "org_id"), org) || !eq(get(comp, "agent_id"), aid)) {
      throw new Fail("the completeness report is about another agent or organization");
    }
    const [members, mine, first, last, fps] = checkCompleteness(comp, trust);
    for (const f of fps) keys.add(f);
    const inside = mine.filter((m) => le(since, at(m, "recorded_at")) && le(m.recorded_at, until));
    for (const m of inside) {
      events.push([m.recorded_at, "signed log", `action #${show(at(m, "action_id"))} ${show(pget(m, "tool_name"))} ${show(get(m, "decision"))}`]);
    }
    lines.push(`actions: ${inside.length} recorded in the window, and no other (seals ${show(first)}..${show(last)})`);
    if (!members.length) throw new Error("min() arg is an empty sequence");
    const lo = Math.min(...members.map((x) => num(at(x, "recorded_at"))));
    if (lo > num(since) && !firstIsGenesis(comp)) {
      gaps.push(`the seals start at ${when(lo)}, after the window's start - an earlier seal may hold actions of the window`);
    }
  } else {
    gaps.push(`no proof that the actions are all of them: ${show(truthy(get(doc, "completeness_gap")) ? doc.completeness_gap : "not given")}`);
  }

  const taskIds = new Set(list(get(doc, "tasks")).map((t) => pyKey(pget(t, "mandate_id"))));
  let quarantine = null;
  for (const p of list(get(doc, "audit"))) {
    const [payload, , fp] = checkProof(p, trust);
    keys.add(fp);
    if (!eq(at(payload, "org_id"), org)) throw new Fail("an audit record of another organization");
    const et = get(payload, "entity_type"), eid = get(payload, "entity_id");
    const meta = truthy(get(payload, "metadata")) ? payload.metadata : {};
    let ok = (et === "agent" && eq(eid, aid)) || INCIDENT_CONTEXT.includes(et);
    if (!ok && et === "task_mandate") {
      try { ok = taskIds.has(pyKey(eid)); } catch { throw new TypeError("unhashable type"); }
    }
    if (!ok) throw new Fail(`audit record ${show(at(payload, "seq"))} (${show(et)} ${show(eid)}) is not about this agent`);
    const who = truthy(get(payload, "actor_user_id")) ? ` by user ${show(payload.actor_user_id)}` : "";
    let text = `${show(et)} ${show(get(payload, "action"))}${who}`;
    if (et === "agent" && get(payload, "action") === "quarantined") {
      const c = truthy(pget(meta, "contained")) ? meta.contained : {};
      text += ` - ${truthy(pget(c, "reason")) ? show(c.reason) : "behaviour score " + show(get(meta, "score"))}`;
      if (eq(get(meta, "incident_id"), at(inc, "id"))) quarantine = meta;
    }
    events.push([auditTime(payload), "signed log", text]);
  }
  if (truthy(get(doc, "audit_truncated"))) gaps.push("more audit records fell in the window than the bundle carries");

  if (quarantine !== null) {
    lines.push(`incident #${show(inc.id)} (${show(at(inc, "incident_type"))}): its record is in the signed audit log`);
  } else {
    gaps.push(`incident #${show(at(inc, "id"))} (${show(at(inc, "incident_type"))}) itself rests on the server's word`);
  }
  events.push([at(inc, "at"), quarantine !== null ? "signed log" : "server",
    `INCIDENT #${show(inc.id)} ${show(inc.incident_type)} (${show(get(inc, "severity"))})`]);
  for (const o of list(get(doc, "other_incidents"))) {
    events.push([at(o, "at"), "server", `incident #${show(at(o, "id"))} ${show(at(o, "incident_type"))} (${show(pget(o, "severity"))})`]);
  }

  const checks = list(get(doc, "checks"));
  let signedChecks = 0;
  const byId = new Map();
  for (const c of checks) {
    byId.set(pyKey(at(c, "check_id")), c);
    const flag = truthy(pget(c, "boundary")) ? " [past its boundaries]" : "";
    const text = `check #${show(c.check_id)} ${show(get(c, "tool_name"))} ${show(get(c, "decision"))}${flag}: ${show(get(c, "reason"))}`;
    if (truthy(get(c, "requested"))) {
      const action = Object.assign(Object.create(null), c, { agent_id: aid, mandate: { id: get(c, "mandate_id") } });
      action.state = truthy(get(c, "state_sha256"))
        ? { sha256: c.state_sha256, by: truthy(get(c, "state_by")) ? c.state_by : "agent" } : null;
      const fp = checkRequested(c.requested, action);
      if (agentFp && fp !== agentFp) throw new Fail(`check #${show(c.check_id)}: the request is signed by ${fp}, not the agent key you gave`);
      keys.add(fp);
      signedChecks++;
      events.push([at(c, "at"), "agent's key", text]);
    } else {
      events.push([at(c, "at"), "server", text]);
    }
  }
  const boundary = checks.filter((c) => truthy(get(c, "boundary")));
  const tools = [...new Set(boundary.map((c) => show(get(c, "tool_name"))))].sort();
  lines.push(`checks: ${checks.length} in the window, ${signedChecks} asked for in the agent's own signed request; `
    + `${boundary.length} refused for reaching past its boundaries` + (boundary.length ? ` (${tools.join(", ")})` : ""));
  if (checks.length > signedChecks) gaps.push(`${checks.length - signedChecks} check(s) the agent did not sign rest on the server's word`);
  if (truthy(get(doc, "checks_truncated"))) gaps.push("more checks fell in the window than the bundle carries");
  if (quarantine !== null) {
    const contained = truthy(pget(quarantine, "contained")) ? quarantine.contained : {};
    const led = list(pget(contained, "refusals")).map((r) => pget(r, "check_id"));
    if (led.length) {
      const own = led.filter((i) => truthy(get(byId.get(pyKey(i)) || {}, "requested")));
      lines.push(`the quarantine names ${led.length} refusal(s) that led to it; the agent signed the request of ${own.length} of them`);
    }
  }

  for (const m of list(get(doc, "tasks"))) {
    const st = truthy(pget(m, "statement")) ? m.statement : {};
    checkMandate(m, { mandate: { id: get(m, "mandate_id"), statement_sha256: shaHex(st) }, decision: "denied" }, org);
    signedByPerson(m, "task", passkeyFps);
    const to = eq(pget(st, "agent_id"), aid) ? "" : ` (given to agent ${show(get(st, "agent_id"))})`;
    events.push([at(st, "issued_at"), "person's passkey",
      `task #${show(m.mandate_id)} given by user ${show(at(st, "user_id"))}${to}: ${[...show(get(st, "task"))].slice(0, 80).join("")}`]);
    const end = taskEnd(m);
    if (end) events.push([end[0], "person's passkey", `task #${show(m.mandate_id)} ended by user ${show(end[1])}`]);
  }
  for (const a of list(get(doc, "approvals"))) {
    if (!truthy(pget(a, "signed"))) {
      events.push([at(a, "decided_at"), "server", `held call #${show(at(a, "action_id"))}: ${show(at(a, "decision"))}`]);
      continue;
    }
    const st = truthy(pget(a.signed, "statement")) ? a.signed.statement : {};
    const action = at(a, "action");
    if (pget(st, "type") !== APPROVAL_TYPE || !eq(get(st, "action_id"), at(a, "action_id"))
        || !eq(get(st, "decision"), at(a, "decision"))
        || APPROVAL_FIELDS.some((k) => !eq(get(st, k), pget(action, k))) || !eq(get(st, "agent_id"), aid)
        || !eq(get(st, "state_sha256"), pget(action, "state_sha256"))) {
      throw new Fail(`approval ${show(at(a, "approval_id"))}: the signed decision is about another call`);
    }
    signedByPerson(a.signed, "approval", passkeyFps);
    events.push([at(st, "issued_at"), "person's passkey",
      `held call #${show(a.action_id)} ${show(get(action, "tool_name"))}: ${show(a.decision)} by user ${show(at(st, "user_id"))}`]);
  }
  const rel = get(doc, "release");
  if (truthy(rel)) {
    const st = truthy(pget(rel, "statement")) ? rel.statement : {};
    if (pget(st, "type") !== AGENT_RELEASE_TYPE || !eq(get(st, "agent_id"), aid) || !eq(get(st, "org_id"), org)) {
      throw new Fail("release: not a signed release of this agent");
    }
    signedByPerson(rel, "release", passkeyFps);
    events.push([at(st, "issued_at"), "person's passkey",
      `released from quarantine (incident #${show(get(st, "incident_id"))}) by user ${show(at(st, "user_id"))}`]);
  }

  for (const d of list(get(doc, "delegation"))) {
    for (const h of list(pget(d, "hops"))) {
      const fp = checkHop(h);
      if (fp && agentFp && eq(at(h, "from_agent_id"), aid) && fp !== agentFp) {
        throw new Fail(`delegation hop ${show(at(h, "hop_id"))}: signed by ${fp}, not the agent key you gave`);
      }
    }
    const state = get(d, "status");
    if (truthy(get(d, "breaker_tripped_at"))) {
      events.push([d.breaker_tripped_at, "server", `chain #${show(at(d, "chain_id"))} halted (${show(state)})`]);
    }
  }

  for (const s of list(get(doc, "stops"))) {
    const sid = pget(s, "stop_id");
    if (!truthy(get(s, "receipt"))) {
      gaps.push(`stop #${show(sid)}: no receipt in the file (${show(truthy(get(s, "receipt_gap")) ? s.receipt_gap : "not given")})`);
    } else {
      const [receipt, , fp, anchored] = checkStop(s.receipt, trust, passkeyFps);
      keys.add(fp);
      const srv = truthy(get(receipt, "server")) ? receipt.server : {};
      const covered = new Set([...list(pget(srv, "agents_covered")), ...list(get(srv, "agents_suspended"))].map(pyKey));
      if (!eq(at(receipt, "stop_id"), sid) || !eq(at(receipt, "org_id"), org) || !covered.has(pyKey(aid))) {
        throw new Fail(`stop #${show(sid)}: the receipt is not about a stop of this agent`);
      }
      const pts = list(get(receipt, "points"));
      const acked = pts.filter((p) => at(p, "result") === "acknowledged");
      events.push([isoTime(get(receipt, "engaged_at")), "signed log",
        `STOP #${show(sid)} (${show(at(receipt, "scope"))}) by user ${show(get(receipt, "engaged_by"))}: `
        + `${acked.length} of ${pts.length} enforcement point(s) acknowledged it, signed with their own keys`]);
      for (const p of acked) events.push([pget(at(p, "statement"), "acknowledged_at"), "point's key", `stop #${show(sid)} acknowledged by ${pointName(p)}`]);
      if (acked.length !== pts.length) gaps.push(`stop #${show(sid)}: ${pts.length - acked.length} enforcement point(s) did not acknowledge it`);
      if (acked.length && !anchored) gaps.push(`stop #${show(sid)}: the acknowledging keys are not anchored in a signed policy release`);
    }
    for (const c of list(get(s, "checks"))) {
      const [result] = checkStopCheck(c, null, trust, passkeyFps);
      if (!eq(pget(result, "stop_id"), sid)) throw new Fail(`stop #${show(sid)}: a check of another stop`);
      const pts = list(get(result, "points"));
      const ok = pts.filter((p) => at(p, "result") === "answered");
      events.push([isoTime(get(result, "requested_at")), ok.length ? "points' keys" : "server",
        `stop #${show(sid)} checked by user ${show(get(result, "requested_by"))} (their nonce): ${ok.length} of `
        + `${pts.length} point(s) still held it`]);
      if (ok.length !== pts.length) gaps.push(`stop #${show(sid)}, check ${show(at(result, "check_id"))}: ${pts.length - ok.length} point(s) did not answer`);
    }
  }
  for (const e of events) {
    if (truthy(e[0]) && e[0] !== true && !isNum(e[0])) throw new TypeError("a time that is not a number");
  }
  const order = events.map((e, i) => [t0(e[0]), i]).sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  return [lines, order.map(([, i]) => events[i]), gaps, keys];
}

// ---------------------------------------------------------------- Sigstore Rekor

const SIGSTORE_REKOR_KEY = "-----BEGIN PUBLIC KEY-----\n"
  + "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr\n"
  + "kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==\n"
  + "-----END PUBLIC KEY-----\n";
export const SIGSTORE_REKOR_LOG_ID = "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d";
const P256_SPKI_PREFIX = fromHex("3059301306072a8648ce3d020106082a8648ce3d030107034200");
const P256_SPKI_COMPRESSED = fromHex("3039301306072a8648ce3d020106082a8648ce3d030107032200");

/** Strict base64, as base64.b64decode(..., validate=True) reads it. */
function b64strict(text) {
  if (typeof text !== "string" || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(text)) {
    throw new Error("Non-base64 digit found");
  }
  return b64decode(text);
}

const B64_STRICT = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** The body of the first PEM block, as the Python tool's PEM reader takes it:
 *  text around the block ignored, header lines skipped, whitespace dropped,
 *  base64 with exact padding and no stray bits. null when there is none. */
function pemBody(text) {
  const b = text.indexOf("-----BEGIN ");
  if (b < 0 || text[b - 1] === "-") return null;
  const l0 = b + 11, l1 = text.indexOf("-----", l0);
  if (l1 < 0) return null;
  const label = text.slice(l0, l1);
  if (/[\r\n]/.test(label)) return null;
  const endMark = `-----END ${label}-----`;
  const e = text.indexOf("-----END ", l1 + 5);
  if (e < 0 || !text.startsWith(endMark, e)) return null;
  let body = text.slice(l1 + 5, e).replace(/^[ \t]*[\r\n]*/, "");
  const blank = /\r?\n\r?\n/.exec(body);
  if (blank) {                                          // headers (Name: value), then an empty line
    if (!body.slice(0, blank.index).split(/\r?\n/).every((h) => h.includes(":"))) return null;
    body = body.slice(blank.index + blank[0].length);
  }
  body = body.replace(/[ \t\r\n]/g, "");
  if (!B64_STRICT.test(body)) return null;
  const pad = body.endsWith("==") ? 2 : body.endsWith("=") ? 1 : 0;
  if (pad) {
    const last = B64.indexOf(body[body.length - pad - 1]);
    if (last & (pad === 2 ? 0x0f : 0x03)) return null;
  }
  return { label, der: b64decode(body) };
}

/** A P-256 public key from PEM: its DER SubjectPublicKeyInfo, encoded again
 *  as the Python tool encodes it (uncompressed point). */
function p256Pem(pem, label) {
  const block = typeof pem === "string" ? pemBody(pem) : null;
  if (!block || block.label !== "PUBLIC KEY" || !block.der) throw new Fail(`${label}: not a public key`);
  // exactly the DER of a named-curve P-256 key, its point uncompressed or compressed
  const der = block.der;
  const named = (prefix, n) => der.length === prefix.length + n && equalBytes(der.slice(0, prefix.length), prefix);
  let raw = null;
  if (named(P256_SPKI_PREFIX, 65)) raw = der.slice(P256_SPKI_PREFIX.length);
  else if (named(P256_SPKI_COMPRESSED, 33)) raw = der.slice(P256_SPKI_COMPRESSED.length);
  if (raw === null) {
    let kind = null;
    try {
      kind = parseSpki(der).kind;
    } catch {
      kind = null;
    }
    throw new Fail(kind && kind !== "p256" ? `${label}: an ECDSA P-256 key is expected` : `${label}: not a public key`);
  }
  try {
    return concat(P256_SPKI_PREFIX, p256Point(raw));
  } catch {
    throw new Fail(`${label}: not a public key`);
  }
}

function p256Point(bytes) {
  return p256.Point.fromBytes(bytes).toBytes(false);
}

/** {log id: [name, spki]}: the Sigstore log, built in, and each extra key. */
export function rekorLogs(pems = []) {
  const spki = p256Pem(SIGSTORE_REKOR_KEY, "built-in Sigstore key");
  const logs = new Map([[hex(sha256(spki)), ["Sigstore Rekor", spki]]]);
  for (const pem of pems) {
    const k = p256Pem(pem, "Rekor key");
    const id = hex(sha256(k));
    if (!logs.has(id)) logs.set(id, [`Rekor log ${id.slice(0, 16)}`, k]);
  }
  return logs;
}

const pyIntLike = (v) => isInt(v) || typeof v === "boolean";

function rekorSetPayload(entry) {
  return canonicalBytes({ body: at(entry, "body"), integratedTime: at(entry, "integratedTime"), logID: at(entry, "logID"),
    logIndex: at(entry, "logIndex") });
}

function checkRekorSet(entry, logs, label) {
  const logId = pget(entry, "logID");
  if (typeof logId !== "string" || !logs.has(logId)) return null;
  const [name, key] = logs.get(logId);
  const it = get(entry, "integratedTime"), li = get(entry, "logIndex");
  if (!pyIntLike(it) || !pyIntLike(li) || numValue(it === true ? 1 : it) <= 0 || numValue(li === true ? 1 : li) < 0) {
    throw new Fail(`${label}: no integrated time or index`);
  }
  let sig;
  try {
    sig = b64strict(at(at(entry, "verification"), "signedEntryTimestamp"));
  } catch {
    throw new Fail(`${label}: no signed entry timestamp`);
  }
  if (!verifyP256Der(key, sig, rekorSetPayload(entry))) {
    throw new Fail(`${label}: the signed entry timestamp does not verify with the key of ${name}`);
  }
  return name;
}

function isoSeconds(t) {
  return new Date(numValue(t) * 1000).toISOString().replace(/\.\d+Z$/, "Z");
}

function checkRekorPublication(cp, pub, logs, publishingPins) {
  const label = `Rekor entry of checkpoint ${show(get(cp, "tree_size"))}`;
  let entry, body, spec, digest, sig, pubPem;
  try {
    entry = at(at(pub, "receipt"), "entry");
    body = loadsBytes(b64strict(at(entry, "body")));
    spec = at(body, "spec");
    digest = at(at(spec, "data"), "hash");
    sig = b64strict(at(at(spec, "signature"), "content"));
    pubPem = b64strict(at(at(at(spec, "signature"), "publicKey"), "content"));
  } catch (e) {
    throw new Fail(`${label}: malformed (${e && e.message ? e.message : e})`);
  }
  if (pget(body, "kind") !== "hashedrekord" || get(body, "apiVersion") !== "0.0.1") {
    throw new Fail(`${label}: not a hashedrekord 0.0.1 entry`);
  }
  if (typeof at(cp, "statement") !== "string") throw new TypeError("the statement is not text");
  const statement = utf8(cp.statement);
  if (pget(digest, "algorithm") !== "sha256" || get(digest, "value") !== hex(sha256(statement))) {
    throw new Fail(`${label}: the entry is for another statement, not this checkpoint`);
  }
  const key = p256Pem(String.fromCharCode(...pubPem), `${label}: publishing key`);
  const pfp = "SHA256:" + b64encode(sha256(key)).replace(/=+$/, "");
  if (!verifyP256Der(key, sig, statement)) {
    throw new Fail(`${label}: the publishing key's signature over the statement does not verify`);
  }
  if (publishingPins.length && !publishingPins.includes(pfp)) {
    throw new Fail(`${label}: published with key ${pfp}, expected ${publishingPins.join(" or ")}`);
  }
  if (pget(pub, "log_index") !== null && !eq(pub.log_index, get(entry, "logIndex"))) {
    throw new Fail(`${label}: the listed index differs from the entry's`);
  }
  const name = checkRekorSet(entry, logs, label);
  if (name === null) {
    return [false, `not checked  a Rekor entry in log ${show(get(entry, "logID")).slice(0, 16)}..., which is not the `
      + "Sigstore log: give that log's key under More options"];
  }
  const where = entry.logID === SIGSTORE_REKOR_LOG_ID
    ? `https://search.sigstore.dev/?logIndex=${show(entry.logIndex)}` : `index ${show(entry.logIndex)}`;
  return [true, `published in ${name} at ${isoSeconds(entry.integratedTime)} (${where}) with publishing key ${pfp}: `
    + `the log had these ${show(at(cp, "tree_size"))} records then`];
}

/** [lines, how many Rekor entries verified] for a checkpoint's publications. */
export function checkPublications(cp, logs, publishingPins = []) {
  const lines = [];
  let verified = 0;
  for (const pub of list(get(cp, "publications"))) {
    const target = pget(pub, "target");
    if (target === "rekor") {
      const [ok, line] = checkRekorPublication(cp, pub, logs, publishingPins);
      verified += ok ? 1 : 0;
      lines.push(line);
    } else if (target === "s3") {
      lines.push(`stored in ${show(get(pub, "location"))} (S3, Object Lock): not checked here - fetch that object and check it`);
    } else {
      lines.push(`not checked  a publication to ${typeof target === "string" ? `'${target}'` : show(target)}, which this page does not know`);
    }
  }
  return [lines, verified];
}

export function requireRekor(cp, lines, verified) {
  if (!verified) {
    throw new Fail(`checkpoint ${show(get(cp, "tree_size"))} carries no Rekor entry that verifies`
      + (lines.length ? " (" + lines.join("; ") + ")" : ""));
  }
}

export { equalBytes };
