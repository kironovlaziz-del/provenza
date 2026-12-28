// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

// Proof of Authority, completeness reports, stop receipts and stop checks -
// tools/provenza_audit.py, the same rules and messages.

import { fromHex, hex, sha256 } from "./crypto.mjs";
import {
  CHECK_WINDOW, CLOCK_SKEW, Fail, SEAL_ENTITY, Trust, assertionRp, canonicalBytes, checkMandate, checkProof,
  checkReceipt, checkRelease, fingerprint, passkeyFingerprint, sameKeys, sessionSigned, shaHex, taskEnd, verifyEd25519, verifyPair,
} from "./core.mjs";
import { eq, get, int, isInt, numValue, parse, show } from "./json.mjs";

export function when(t) {
  const d = new Date(numValue(t === true ? 1 : t === false ? 0 : t) * 1000);
  const y = d.getUTCFullYear();
  if (Number.isNaN(y) || y < 1 || y > 9999) throw new RangeError("year is out of range");   // as Python's datetime
  return d.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
}

export function checkReleaseChain(docs, passkeyFps = null) {
  let prev = null;
  const signedBy = [];
  docs.forEach((d, i) => {
    const last = i === docs.length - 1;
    const [rel, signed] = checkRelease(d, last ? passkeyFps : null);
    const gov = get(d, "governed_by");
    if (prev === null) {
      if (!eq(rel.number, 1)) {
        throw new Fail(`the releases in the file start at #${show(rel.number)} - the history must start at the `
          + "organization's first release, #1");
      }
      if (gov !== null) {
        throw new Fail(`release #${show(rel.number)} is governed by release #${show(get(gov, "number"))}, which the file `
          + "does not carry - the history must start at the organization's first release");
      }
    } else if (gov === null || !eq(get(gov, "number"), prev.release.number)
        || get(gov, "manifest_sha256") !== prev.release.manifest.sha256
        || get(gov, "bundle_sha256") !== prev.release.bundle.sha256) {
      throw new Fail(`release #${show(rel.number)} is not governed by release #${show(prev.release.number)} `
        + "before it - the history is broken");
    }
    prev = d;
    signedBy.push([rel.number, signed]);
  });
  return [prev, signedBy];
}

const ENROLL_FIELDS = ["type", "v", "challenge", "org_id", "enrollment_id", "public_key", "pq_public_key", "name"];
const ROTATE_FIELDS = ["type", "v", "challenge", "agent_id", "old_key_fingerprint", "new_key_fingerprint",
  "new_public_key", "new_pq_public_key"];
const ENROLLMENT_FIELDS = ["type", "v", "org_id", "user_id", "session_id", "enrollment_id", "purpose", "agent_id", "name",
  "agent_type", "team_id", "role_id", "capabilities", "allowed_tools", "allowed_models",
  "max_delegation_depth", "require_hybrid", "expires_at", "issued_at"];
const OWNER_FIELDS = ["type", "v", "org_id", "user_id", "session_id", "agent_id", "name", "key_fingerprint", "issued_at"];

const signedAs = (st, fields, kind) => !!sameKeys(st, fields) && st.type === kind && eq(st.v, 1);

/** Who let the agent in, and who answered for it: tools/provenza_audit.py check_sponsor. */
export function checkSponsor(s, action, orgId, keyFp) {
  const aid = get(action, "agent_id"), at = get(action, "recorded_at");
  if (!get(s, "enrollment") && !get(s, "owner")) {
    throw new Fail("added: the file says somebody signed for the agent, but carries no signature");
  }
  if (keyFp === null) throw new Fail("added: no key of the agent signed this action, so nobody can be shown to have let it in");
  const signed = {};
  let first = null, known = new Set([keyFp]);
  if (get(s, "enrollment")) {
    const keys = get(s, "keys") || [];
    first = (keys.length ? get(keys[0], "statement") : null) || {};
    if (!signedAs(first, ENROLL_FIELDS, "provenza.agent.enroll")) throw new Fail("added: the agent's key did not sign an enrollment");
    verifyPair("added: the agent's enrollment", first.public_key, first.pq_public_key,
      get(keys[0], "signature"), get(keys[0], "pq_signature"), canonicalBytes(first));
    let pub = [first.public_key, first.pq_public_key];
    known = new Set([fingerprint(...pub)]);
    for (const k of keys.slice(1)) {
      const st = get(k, "statement") || {};
      if (!signedAs(st, ROTATE_FIELDS, "provenza.agent.key_rotation") || !eq(st.agent_id, aid)) {
        throw new Fail("added: not a rotation of this agent's key");
      }
      const next = [st.new_public_key, st.new_pq_public_key];
      if (st.old_key_fingerprint !== fingerprint(...pub) || st.new_key_fingerprint !== fingerprint(...next)) {
        throw new Fail("added: a key rotation does not follow the key before it");
      }
      verifyPair("added: a key rotation, by the key before", ...pub, get(k, "old_signature"), get(k, "old_pq_signature"),
        canonicalBytes(st));
      verifyPair("added: a key rotation, by the new key", ...next, get(k, "signature"), get(k, "pq_signature"),
        canonicalBytes(st));
      pub = next;
      known.add(fingerprint(...pub));
    }
    if (fingerprint(...pub) !== keyFp) {
      throw new Fail(`added: the enrollment leads to key ${fingerprint(...pub)}, not to ${keyFp} that signed the action`);
    }
    const e = get(s.enrollment, "statement") || {};
    if (!signedAs(e, ENROLLMENT_FIELDS, "provenza.agent.enrollment")) throw new Fail("added: not a signed enrollment statement");
    if (!eq(e.org_id, orgId) || !eq(first.org_id, orgId)) throw new Fail("added: signed in another organization");
    if (!eq(e.enrollment_id, first.enrollment_id)) {
      throw new Fail(`added: the person signed enrollment #${show(e.enrollment_id)}, the agent's key `
        + `enrollment #${show(first.enrollment_id)}`);
    }
    if (e.purpose === "rekey" && !eq(e.agent_id, aid)) {
      throw new Fail(`added: the person signed a new key for agent ${show(e.agent_id)}, not for agent ${show(aid)}`);
    }
    if (e.name !== null && e.purpose === "new" && e.name !== first.name) {
      throw new Fail("added: the person signed for an agent of another name");
    }
    if (e.require_hybrid && !first.pq_public_key) {
      throw new Fail("added: the person asked for a hybrid key, and the agent joined without one");
    }
    signed.enrollment = sessionSigned(s.enrollment, "added");
  }
  if (get(s, "owner")) {
    const o = get(s.owner, "statement") || {};
    if (!signedAs(o, OWNER_FIELDS, "provenza.agent.owner")) throw new Fail("owner: not a signed statement of the agent's owner");
    if (!eq(o.org_id, orgId)) throw new Fail("owner: signed in another organization");
    if (!eq(o.agent_id, aid)) throw new Fail(`owner: signed for agent ${show(o.agent_id)}, not for agent ${show(aid)}`);
    if (!known.has(o.key_fingerprint)) {
      throw new Fail(`owner: signed for key ${show(o.key_fingerprint)}, which is not a key of this agent here`);
    }
    signed.owner = sessionSigned(s.owner, "owner");
  }
  for (const [kind, label] of [["enrollment", "added"], ["owner", "owner"]]) {
    if (kind in signed && isInt(at) && numValue(s[kind].statement.issued_at) > numValue(at) + CLOCK_SKEW) {
      throw new Fail(`${label}: signed after the action was recorded`);
    }
  }
  return [signed, first];
}

function signerOfPasskey(manifest, fp) {
  for (const [uid, person] of Object.entries(get(manifest, "signers") || {})) {
    for (const key of Object.values(get(person, "passkeys") || {})) {
      if (passkeyFingerprint(key.public_key) === fp) return [uid, get(person, "role")];
    }
  }
  return null;
}

function outsideTheirTeams(manifest, bundle, uid, agentId) {
  const teams = get(get(get(manifest, "signers") || {}, uid) || {}, "teams");
  if (teams === null) return false;
  const team = get(get(get(bundle || {}, "agents") || {}, show(agentId)) || {}, "team_id");
  return team === null || !teams.some((t) => eq(t, team));
}

export function delegationPath(deleg, action) {
  const hops = get(deleg, "hops") || [], root = get(deleg, "root_agent_id");
  let cur = action.agent_id, below = null;
  const path = [];
  while (!eq(cur, root)) {
    const cands = hops.filter((h) => eq(h.to_agent_id, cur) && (below === null || numValue(h.hop_id) < below));
    if (!cands.length || path.length > hops.length) {
      throw new Fail(`no delegation in the file brings agent ${show(cur)} into chain ${show(get(deleg, "chain_id"))}`);
    }
    const h = cands.reduce((a, b) => (numValue(b.hop_id) > numValue(a.hop_id) ? b : a));
    path.push(h);
    cur = h.from_agent_id;
    below = numValue(h.hop_id);
  }
  return path;
}

export function checkHop(h, manifest = null) {
  const p = get(h, "signed_payload"), sig = get(h, "signed_by");
  if (!p || !sig || !Object.keys(p).length || !Object.keys(sig).length) return null;
  if (!eq(get(p, "from_agent_id"), h.from_agent_id) || !eq(get(p, "to_agent_id"), h.to_agent_id)) {
    throw new Fail(`delegation hop ${show(h.hop_id)}: the signed delegation names other agents`);
  }
  if (get(p, "chain_id") !== null && !eq(get(p, "chain_id"), get(h, "chain_id"))) {
    throw new Fail(`delegation hop ${show(h.hop_id)}: signed for chain ${show(get(p, "chain_id"))}, not chain `
      + `${show(get(h, "chain_id"))}`);
  }
  verifyPair(`delegation hop ${show(h.hop_id)}`, sig.public_key, get(sig, "pq_public_key"), sig.signature,
    get(sig, "pq_signature"), canonicalBytes(p));
  const fp = fingerprint(sig.public_key, get(sig, "pq_public_key"));
  if (manifest !== null && get(get(manifest, "agents") || {}, show(h.from_agent_id)) !== fp) {
    throw new Fail(`delegation hop ${show(h.hop_id)}: agent ${show(h.from_agent_id)}'s key is not the one in the `
      + "signed manifest");
  }
  return fp;
}

const CHAIN_BIND_FIELDS = ["type", "agent_id", "chain_id", "chain_root", "nonce", "issued_at"];

export function checkChainBind(deleg) {
  const cid = show(get(deleg, "chain_id"));
  const first = (get(deleg, "hops") || []).filter((h) => get(h, "signed_payload")
    && Object.keys(h.signed_payload).length && get(h.signed_payload, "chain_id") === null);
  if (first.length > 1) {
    throw new Fail(`delegation chain ${cid}: more than one hop signed as its first `
      + `(${first.map((h) => show(h.hop_id)).join(", ")})`);
  }
  if (!first.length) {
    if (get(deleg, "bind")) throw new Fail(`delegation chain ${cid}: a chain.bind statement, but no signed first hop`);
    return [null, null, false];
  }
  const hop = first[0];
  const root = shaHex(hop.signed_payload);
  if (get(deleg, "root_sha256") !== null && get(deleg, "root_sha256") !== root) {
    throw new Fail(`delegation chain ${cid}: the first hop the server recorded `
      + `(${show(get(deleg, "root_sha256")).slice(0, 16)}) is not hop ${show(hop.hop_id)} (${root.slice(0, 16)})`);
  }
  if (!eq(get(hop, "from_agent_id"), get(deleg, "root_agent_id"))) {
    throw new Fail(`delegation chain ${cid}: its first hop ${show(hop.hop_id)} is not from the `
      + `chain's root agent ${show(get(deleg, "root_agent_id"))}`);
  }
  const bind = get(deleg, "bind");
  if (!bind) return [hop, root, false];
  const st = get(bind, "statement") || {}, sb = get(bind, "signed_by") || {};
  const keys = Object.keys(st);
  if (!(keys.length === CHAIN_BIND_FIELDS.length && CHAIN_BIND_FIELDS.every((k) => keys.includes(k))) || st.type !== "chain.bind") {
    throw new Fail(`delegation chain ${cid}: the chain.bind statement has other fields`);
  }
  if (!eq(get(st, "chain_id"), get(deleg, "chain_id")) || !eq(get(st, "agent_id"), get(deleg, "root_agent_id"))) {
    throw new Fail(`delegation chain ${cid}: the chain.bind statement names chain `
      + `${show(get(st, "chain_id"))} of agent ${show(get(st, "agent_id"))}`);
  }
  if (get(st, "chain_root") !== root) {
    throw new Fail(`delegation chain ${cid}: the root agent bound the chain to another first `
      + `hop (${show(get(st, "chain_root")).slice(0, 16)}), not hop ${show(hop.hop_id)} (${root.slice(0, 16)})`);
  }
  const hsb = get(hop, "signed_by") || {};
  if (get(sb, "public_key") !== get(hsb, "public_key") || get(sb, "pq_public_key") !== get(hsb, "pq_public_key")) {
    throw new Fail(`delegation chain ${cid}: the chain.bind statement is not signed by the key `
      + `that signed hop ${show(hop.hop_id)}`);
  }
  verifyPair(`delegation chain ${cid} chain.bind`, sb.public_key, get(sb, "pq_public_key"), get(sb, "signature"),
    get(sb, "pq_signature"), canonicalBytes(st));
  return [hop, root, true];
}

const DEFINITION_FORM = "json-sorted-compact-utf8";
const DIGEST_SOURCES = ["agent", "mcp_gateway", "a2a_gateway", "http_gateway", "egress_proxy"];

function normDigest(value) {
  if (typeof value !== "string" || !value) return null;
  let v = value.trim().toLowerCase();
  if (v.startsWith("sha256:")) v = v.slice(7);
  return v.length === 64 && /^[0-9a-f]+$/.test(v) ? v : null;
}

/** Python's fnmatch.fnmatchcase. */
export function fnmatch(name, pat) {
  let re = "";
  for (let i = 0; i < pat.length;) {
    const c = pat[i++];
    if (c === "*") re += "[\\s\\S]*";
    else if (c === "?") re += "[\\s\\S]";
    else if (c === "[") {
      let j = i;
      if (j < pat.length && pat[j] === "!") j++;
      if (j < pat.length && pat[j] === "]") j++;
      while (j < pat.length && pat[j] !== "]") j++;
      if (j >= pat.length) re += "\\[";
      else {
        let stuff = pat.slice(i, j).replace(/\\/g, "\\\\");
        i = j + 1;
        if (stuff[0] === "!") stuff = "^" + stuff.slice(1);
        else if (stuff[0] === "^") stuff = "\\" + stuff;
        re += `[${stuff}]`;
      }
    } else re += c.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
  }
  try {
    return new RegExp(`^(?:${re})$`, "u").test(name);
  } catch {
    return false;
  }
}

function registryEntry(entries, tool) {
  if (Object.prototype.hasOwnProperty.call(entries, tool)) return [tool, entries[tool]];
  const globs = Object.keys(entries).filter((p) => /[*?[]/.test(p) && fnmatch(tool, p));
  if (!globs.length) return [null, null];
  const best = globs.reduce((a, b) => (b.length > a.length ? b : a));
  return [best, entries[best]];
}

export function checkToolDefinition(action, bundle = null) {
  const td = get(action, "tool_definition");
  if (td === null) return [null, []];
  if (get(td, "form") !== DEFINITION_FORM || get(td, "alg") !== "sha-256" || !DIGEST_SOURCES.includes(get(td, "by"))) {
    throw new Fail(`tool definition: unknown form, algorithm or source (${show(get(td, "form"))}, ${show(get(td, "alg"))}, `
      + `${show(get(td, "by"))})`);
  }
  const digest = get(td, "digest"), pinned = get(td, "pinned"), by = td.by;
  const allowed = get(action, "decision") === "allowed", tool = action.tool_name, gaps = [];
  let who;
  if (by === "agent") {
    const req = get(action, "requested");
    if (req !== null && normDigest(get(req.payload, "tool_digest")) !== digest) {
      throw new Fail("tool definition: the digest is not the one the agent signed in its request");
    }
    who = "reported by the agent";
    gaps.push("tool: the definition's digest is the agent's own report - no Provenza gateway or proxy computed it");
  } else {
    who = `computed by the Provenza ${by}`;
  }
  const shown = digest ? digest.slice(0, 16) : "none";
  if (bundle !== null) {
    const reg = get(bundle, "tool_registry") || {};
    const mode = get(reg, "mode") || "enforce";
    const [pattern, entry] = registryEntry(get(reg, "entries") || {}, tool);
    const signedPin = get(entry || {}, "pinned_digest");
    if (signedPin === null) {
      return [`tool:       definition ${shown} (${who}); the signed Tool Registry pins none for ${tool}`, gaps];
    }
    if (digest === signedPin) {
      return [`tool:       definition ${shown} (${who}) is the one the signed Tool Registry pins for ${pattern}`, gaps];
    }
    if (allowed && mode === "enforce" && get(entry, "status") === "approved") {
      throw new Fail(`tool definition: ${digest === null ? "no digest" : "digest " + shown} - the signed `
        + `Tool Registry pins ${signedPin.slice(0, 16)} for ${pattern} (enforce), yet the action was allowed`);
    }
    if (allowed) {
      gaps.push(`tool: the definition (${shown}) is not the one the signed Tool Registry pins for `
        + `${pattern} (${signedPin.slice(0, 16)}); the registry was in ${mode} mode or the entry `
        + `${show(get(entry, "status"))} - it did not refuse it`);
      return [null, gaps];
    }
    return [`tool:       definition ${shown} (${who}) is not the one the signed Tool Registry pins for `
      + `${pattern} (${signedPin.slice(0, 16)}) - the call was refused`, gaps];
  }
  if (pinned === null) return [`tool:       definition ${shown} (${who}); nothing was pinned for it`, gaps];
  const same = digest === pinned ? "is" : "is NOT";
  return [`tool:       definition ${shown} (${who}) ${same} the one the Tool Registry pinned (${pinned.slice(0, 16)}; `
    + "the server's word - no signed release)", gaps];
}

export function checkAuthority(doc, trust = null, agentFp = null, passkeyFps = null) {
  if (get(doc, "pvp") !== "pvp/1" || get(doc, "type") !== "authority") throw new Fail("not a Proof of Authority (pvp/1)");
  const receipt = get(doc, "receipt") || {};
  const [action, cp, fp] = checkReceipt(receipt, trust, agentFp);
  const lines = [], gaps = [];
  const allowed = get(action, "decision") === "allowed";
  const orgId = cp.org_id, at = get(action, "recorded_at");
  if (get(doc, "org_id") !== null && !eq(doc.org_id, orgId)) {
    throw new Fail(`the file names organization ${show(doc.org_id)}, but the action is in the audit log of `
      + `organization ${show(orgId)}`);
  }
  let keyFp = null, how = null;
  if (get(action, "signed_by")) {
    const sb = action.signed_by;
    keyFp = fingerprint(sb.public_key, get(sb, "pq_public_key"));
    how = "signed the action record";
  } else if (get(action, "requested")) {
    const sb = action.requested.signed_by;
    keyFp = fingerprint(sb.public_key, get(sb, "pq_public_key"));
    how = "signed the request for this call";
  }
  let manifest = null, bundle = null;
  const ref = get(action, "release");
  let docs = [];
  if (ref) {
    docs = get(doc, "releases") || [];
    if (!docs.length) throw new Fail(`the action names signed release #${show(ref.number)}, but the file carries no releases`);
    const [last, signedBy] = checkReleaseChain(docs, passkeyFps);
    const rel = last.release;
    if (!eq(rel.number, ref.number) || rel.bundle.sha256 !== get(ref, "bundle_sha256")) {
      throw new Fail(`the releases in the file end at #${show(rel.number)}, not at release #${show(ref.number)} the `
        + "action was decided under");
    }
    for (const d of docs) {
      if (!eq(get(d.bundle, "org_id"), orgId) || !eq(get(d.manifest, "org_id"), orgId)) {
        throw new Fail(`release #${show(d.release.number)} is another organization's, not organization `
          + `${show(orgId)}'s whose audit log holds the action`);
      }
    }
    bundle = last.bundle;
    manifest = last.manifest;
    const lastSigned = signedBy[signedBy.length - 1][1];
    const times = (get(last, "signatures") || []).filter((x) => lastSigned.has(show(get(x, "user_id"))))
      .map((x) => get(x.statement, "issued_at"));
    if (allowed && isInt(at)) {
      if (isInt(get(bundle, "not_after")) && numValue(at) > numValue(bundle.not_after) + CHECK_WINDOW) {
        throw new Fail(`release #${show(rel.number)} had expired (not_after) when the action was recorded, `
          + "yet the action was allowed");
      }
      if (times.length && times.every(isInt) && Math.min(...times.map(numValue)) > numValue(at) + CLOCK_SKEW) {
        throw new Fail(`release #${show(rel.number)} was signed after the action was recorded - it was not `
          + "the release in force for it");
      }
    }
    const signers = [...lastSigned.entries()].sort((a, b) => cmpUid(a[0], b[0]))
      .map(([u, f]) => `administrator ${u} (passkey ${f})`).join(", ");
    lines.push(`policy:     release #${show(rel.number)} (bundle v${show(bundle.version)} ${rel.bundle.sha256.slice(0, 16)}) `
      + `signed by ${signers}; history verified from release #${show(signedBy[0][0])}`);
    const entry = get(get(bundle, "agents") || {}, show(action.agent_id));
    if (entry === null) throw new Fail(`agent ${show(action.agent_id)} is not in the signed policy (release #${show(rel.number)})`);
    if (allowed) {
      if (get(entry, "status") !== "active") {
        throw new Fail(`the signed policy has agent ${show(action.agent_id)} ${show(get(entry, "status"))}, yet the action `
          + "was allowed");
      }
      if (get(action, "action_type") !== "model_call" && !(get(entry, "allowed_tools") || []).includes(action.tool_name)) {
        throw new Fail(`the signed policy does not give agent ${show(action.agent_id)} the tool `
          + `${action.tool_name}, yet the action was allowed`);
      }
    }
    const signedFp = get(get(manifest, "agents") || {}, show(action.agent_id));
    if (keyFp && signedFp !== keyFp) {
      throw new Fail(`the agent's key ${keyFp} is not the one the signed manifest lists (${show(signedFp)})`);
    }
    lines.push(`rights:     the signed policy gives agent ${show(action.agent_id)} `
      + `${get(action, "action_type") !== "model_call" ? "the tool " + action.tool_name : "its models"}`
      + `${!signedFp ? "" : "; its key " + signedFp + " is the one in the signed manifest"}`);
  } else {
    gaps.push("policy: the action names no signed release - the organization had none in force, or the "
      + "action predates Proof of Authority; its rights rest on the server's word");
  }
  const [tline, tgaps] = checkToolDefinition(action, bundle);
  if (tline) lines.push(tline);
  gaps.push(...tgaps);

  let verifiedRoot = null;
  if (get(action, "chain_id")) {
    const deleg = get(doc, "delegation");
    if (!deleg || !eq(get(deleg, "chain_id"), action.chain_id)) {
      throw new Fail(`the action is in delegation chain ${show(action.chain_id)}, but the file does not carry it`);
    }
    const path = delegationPath(deleg, action);
    const steps = [];
    for (const h of path) {
      if (!eq(get(h, "chain_id"), deleg.chain_id)) {
        throw new Fail(`delegation hop ${show(h.hop_id)} is in chain ${show(get(h, "chain_id"))}, not chain `
          + `${show(deleg.chain_id)}`);
      }
      const hfp = checkHop(h, manifest);
      steps.push(`agent ${show(h.from_agent_id)} -> agent ${show(h.to_agent_id)} (hop ${show(h.hop_id)}, `
        + `${hfp ? "signed by " + hfp : "NOT signed"})`);
      if (hfp === null) {
        const listed = manifest !== null && get(get(manifest, "agents") || {}, show(h.from_agent_id));
        gaps.push(`delegation: hop ${show(h.hop_id)} is not signed` + (listed
          ? ` - the signed manifest lists a key for agent ${show(h.from_agent_id)}; that it had none when it `
            + "delegated rests on the server's word" : " (a keyless agent)"));
      }
    }
    const [first, root, bound] = checkChainBind(deleg);
    if (first !== null && path.some((h) => eq(h.hop_id, first.hop_id))) {
      if (bound) {
        lines.push(`chain:      chain ${show(deleg.chain_id)} started with hop ${show(first.hop_id)} `
          + `(SHA-256 ${root.slice(0, 16)}) - bound by agent ${show(deleg.root_agent_id)}'s own signature (chain.bind)`);
      } else {
        gaps.push(`delegation: that hop ${show(first.hop_id)} started chain ${show(deleg.chain_id)} rests on the `
          + "server's word - the root agent signed no chain.bind (an older SDK)");
      }
    }
    const incoming = path.length ? path[0] : null;
    const signedHop = get(incoming || {}, "signed_payload") || {};
    const tools = get(signedHop, "delegated_tools");
    if (allowed && tools !== null && !tools.includes(action.tool_name)) {
      throw new Fail(`the delegation to agent ${show(action.agent_id)} does not pass on ${action.tool_name}, yet `
        + "the action was allowed");
    }
    const ttl = get(signedHop, "expires_in"), issued = get(signedHop, "issued_at");
    if (allowed && isInt(at) && isInt(ttl) && numValue(ttl) > 0 && isInt(issued)
        && numValue(at) > numValue(issued) + numValue(ttl) + CHECK_WINDOW) {
      throw new Fail(`the delegation to agent ${show(action.agent_id)} (hop ${show(incoming.hop_id)}) had expired when `
        + "the action was recorded, yet the action was allowed");
    }
    verifiedRoot = get(deleg, "root_agent_id");
    lines.push("delegation: " + (steps.length ? [...steps].reverse().join("; ")
      : `agent ${show(action.agent_id)} is the chain's root`));
  } else {
    lines.push(`delegation: none - agent ${show(action.agent_id)} acted on its own rights`);
  }
  if (Object.prototype.hasOwnProperty.call(doc, "sponsor") && doc.sponsor === null) {
    lines.push(`added:      nobody signed for agent ${show(action.agent_id)} - who added it rests on the server's word`);
  } else if (get(doc, "sponsor")) {
    const sp = doc.sponsor;
    const [signed, first] = checkSponsor(sp, action, orgId, keyFp);
    const who = {};
    for (const [kind, sfp] of Object.entries(signed)) {
      who[kind] = `user ${show(sp[kind].statement.user_id)} with passkey ${sfp}`;
      if (manifest === null) continue;
      let found = null;
      for (let i = docs.length - 1; i >= 0 && found === null; i--) found = signerOfPasskey(docs[i].manifest, sfp);
      if (found === null) {
        gaps.push(`${kind === "enrollment" ? "added" : "owner"}: passkey ${sfp} is in no signed manifest - `
          + "the standing of the person who signed for the agent rests on the server's word");
      } else {
        who[kind] = `${show(found[1])} ${found[0]} with passkey ${sfp} (listed in a signed manifest)`;
      }
    }
    if (signed.enrollment) {
      const e = sp.enrollment.statement, turns = sp.keys.length - 1;
      const what = e.purpose === "new" ? `added as '${first.name}'` : "given a new key";
      lines.push(`added:      agent ${show(action.agent_id)} was ${what} by ${who.enrollment} on `
        + `${when(e.issued_at)}; the agent's own key signed the same enrollment `
        + `#${show(e.enrollment_id)}${turns ? `, and was rotated ${turns} time(s) since` : ""}`);
    }
    if (signed.owner) {
      lines.push(`owner:      ${who.owner} answers for agent ${show(action.agent_id)}, signed ${when(sp.owner.statement.issued_at)}`);
    }
  }
  if (keyFp) lines.push(`agent:      agent ${show(action.agent_id)} ${how} with key ${keyFp}`);
  else if (get(action, "executed_by")) {
    gaps.push(`agent: the agent did not sign this call - only its API key identified it to the ${action.executed_by}`);
  }
  if (get(action, "witness")) {
    const wfp = action.witness.key_fingerprint;
    const listed = Object.entries(get(manifest || {}, "egress_proxies") || {})
      .filter(([, px]) => get(px, "key_fingerprint") === wfp).map(([pid]) => pid).sort();
    if (listed.length) {
      lines.push(`witness:    egress proxy ${listed.join(", ")} signed its receipt for this action with key `
        + `${wfp}, the one in the signed manifest`);
    } else if (manifest !== null) {
      gaps.push(`witness: the proxy key ${wfp} that signed the receipt is not in the signed manifest `
        + "(registered after the release?) - which proxy it is rests on the server's word");
    } else {
      lines.push(`witness:    an egress proxy signed its receipt for this action with key ${wfp}`);
    }
  }
  if (get(action, "mandate")) {
    const m = get(doc, "mandate");
    if (!m) throw new Fail(`the action names task #${show(action.mandate.id)}, but the file does not carry it`);
    const mfp = checkMandate(m, action, orgId, verifiedRoot);
    const st = m.statement;
    let who = `user ${show(st.user_id)}`, listed = false;
    if (manifest !== null) {
      const found = signerOfPasskey(manifest, mfp);
      if (found === null) {
        gaps.push(`task: passkey ${mfp} is not in the signed manifest (added after the release?) - the `
          + "standing of the person who gave the task rests on the server's word");
      } else {
        who = `${show(found[1])} ${found[0]}`;
        listed = true;
        if (outsideTheirTeams(manifest, bundle, found[0], st.agent_id)) {
          gaps.push(`task: the signed policy has agent ${show(st.agent_id)} in none of the teams user `
            + `${found[0]} administers - that they could give it the task rests on the server's word`);
        }
      }
    }
    const scope = st.tools === null ? "all of its tools" : st.tools.join(", ");
    lines.unshift(`task:       task #${show(m.mandate_id)} given by ${who} with passkey ${mfp}`
      + `${listed ? " (listed in the signed manifest)" : ""} to agent ${show(st.agent_id)} for `
      + `${show(st.valid_hours)} h (${scope}): ${String(st.task).slice(0, 120)}`);
    const ended = taskEnd(m);
    if (ended) {
      lines.splice(1, 0, `            ended ${when(ended[0])} by user ${show(ended[1])}, signed`
        + `${m.ended.statement.type === "provenza.mandate" ? " (a new task replaced it)" : ""}`);
    }
  }
  if (get(receipt, "approval")) {
    const ap = receipt.approval;
    const afp = passkeyFingerprint(ap.passkey.public_key);
    let who = `user ${show(ap.statement.user_id)}`, listed = false;
    if (manifest !== null) {
      const found = signerOfPasskey(manifest, afp);
      if (found === null) {
        gaps.push(`approval: passkey ${afp} is not in the signed manifest (added after the release?) - `
          + "the approver's standing rests on the server's word");
      } else {
        who = `${show(found[1])} ${found[0]}`;
        listed = true;
        if (outsideTheirTeams(manifest, bundle, found[0], action.agent_id)) {
          throw new Fail(`approval: user ${found[0]} administers teams, and agent ${show(action.agent_id)} is in none `
            + "of them in the signed policy");
        }
      }
    }
    lines.push(`approval:   approved by ${who} with passkey ${afp}${listed ? " (listed in the signed manifest)" : ""}`);
  }
  if (manifest !== null) {
    const rpId = get(manifest, "rp_id");
    if (rpId === null || (get(doc, "releases") || []).some((d) => get(d.manifest, "rp_id") === null
        || get(get(get(d, "governed_by") || {}, "manifest") || d.manifest, "rp_id") === null)) {
      gaps.push("passkeys: a signed manifest names no relying party (a release made before manifests "
        + "named it) - which site the passkeys signed for was not checked");
    }
    if (rpId !== null) {
      if (get(receipt, "approval")) assertionRp(receipt.approval.certificate.assertion, rpId, "approval");
      if (get(doc, "mandate")) {
        assertionRp(doc.mandate.certificate.assertion, rpId, "task");
        const end = get(doc.mandate, "ended");
        if (end && get(end, "certificate")) assertionRp(end.certificate.assertion, rpId, "task end");
      }
      for (const [kind, label] of [["enrollment", "added"], ["owner", "owner"]]) {
        const s = get(get(doc, "sponsor") || {}, kind);
        if (s) assertionRp(s.certificate.assertion, rpId, label);
      }
      lines.push(`passkeys:   every passkey signature here was made for ${rpId}, the relying party the `
        + "signed manifest names");
    }
  }
  lines.push(`record:     sealed in seal ${show(receipt.seal.seal_id)}; checkpoint of ${show(cp.tree_size)} records `
    + `of organization ${show(cp.org_id)} signed by ${fp}`);
  return [action, lines, gaps];
}

function cmpUid(a, b) {
  const x = Number(a), y = Number(b);
  return Number.isFinite(x) && Number.isFinite(y) ? x - y : (a < b ? -1 : a > b ? 1 : 0);
}

// ---------------------------------------------------------------- completeness

export function merkleRoot(hashes) {
  if (!hashes.length) return sha256(new Uint8Array());
  const leafOf = (h) => sha256(new Uint8Array([0, ...h]));
  const nodeOf = (a, b) => sha256(new Uint8Array([1, ...a, ...b]));
  const mth = (nodes) => {
    if (nodes.length === 1) return nodes[0];
    let k = 1;
    while (k * 2 < nodes.length) k *= 2;
    return nodeOf(mth(nodes.slice(0, k)), mth(nodes.slice(k)));
  };
  return mth(hashes.map(leafOf));
}

export function checkCompleteness(doc, trust = null) {
  if (get(doc, "pvp") !== "pvp/1" || get(doc, "type") !== "completeness") throw new Fail("not a completeness report (pvp/1)");
  const seals = get(doc, "seals") || [];
  if (!seals.length) throw new Fail("the report carries no seals");
  let prev = null, org = null;
  const all = [], fps = new Set();
  for (const s of seals) {
    const [payload, , fp] = checkProof(s.audit_proof, trust !== null ? trust : new Trust());
    fps.add(fp);
    if (get(payload, "entity_type") !== SEAL_ENTITY || !eq(get(payload, "entity_id"), s.seal_id)) {
      throw new Fail(`seal ${show(s.seal_id)}: its audit record is not that seal's`);
    }
    org = org === null ? payload.org_id : org;
    if (!eq(payload.org_id, org)) throw new Fail("the seals belong to different organizations");
    const meta = get(payload, "metadata") || {};
    if (!Object.prototype.hasOwnProperty.call(meta, "prev_seal_id")) {
      throw new Fail(`seal ${show(s.seal_id)} predates the seal chain - completeness cannot be shown that far back`);
    }
    const members = get(s, "members") || [];
    if (!eq(members.length, get(meta, "size"))) {
      throw new Fail(`seal ${show(s.seal_id)}: ${members.length} actions given, the seal holds ${show(get(meta, "size"))}`);
    }
    const ids = members.map((m) => numValue(m.action_id));
    const sorted = [...ids].sort((a, b) => a - b);
    if (!ids.every((x, k) => x === sorted[k]) || new Set(ids).size !== ids.length
        || (ids.length && (!eq(ids[0], get(meta, "first_action_id")) || !eq(ids[ids.length - 1], get(meta, "last_action_id"))))) {
      throw new Fail(`seal ${show(s.seal_id)}: the actions given are not the ones it seals`);
    }
    const root = merkleRoot(members.map((m) => sha256(canonicalBytes(m))));
    if (hex(root) !== get(meta, "root")) {
      throw new Fail(`seal ${show(s.seal_id)}: the actions given do not hash to its root - one was added, `
        + "dropped or altered");
    }
    if (prev !== null && (!eq(get(meta, "prev_seal_id"), prev[0]) || get(meta, "prev_root") !== prev[1])) {
      throw new Fail(`seal ${show(s.seal_id)} does not follow seal ${show(prev[0])} - a seal is missing between them`);
    }
    prev = [s.seal_id, get(meta, "root")];
    all.push(...members);
  }
  const mine = all.filter((m) => eq(get(m, "agent_id"), get(doc, "agent_id")));
  return [all, mine, seals[0].seal_id, seals[seals.length - 1].seal_id, fps];
}

export function firstIsGenesis(doc) {
  const rec = doc.seals[0].audit_proof.record;
  const meta = get(parse(rec.canonical), "metadata") || {};
  return Object.prototype.hasOwnProperty.call(meta, "prev_seal_id") && meta.prev_seal_id === null;
}

// ---------------------------------------------------------------- stops

const STOP_ACK_TYPE = "provenza.stop.ack";
const STOP_RECEIPT_TYPE = "provenza.stop.receipt";
const STOP_PROOF_FORMAT = "provenza.stop.proof/1";
const STOP_SECTIONS = { egress_sensor: "egress_sensors", egress_proxy: "egress_proxies" };
const STOP_ATTEST_TYPE = "provenza.stop.attestation";
const STOP_CHECK_TYPE = "provenza.stop.check";
const STOP_CHECK_FORMAT = "provenza.stop.check/1";

function stopPoint(pt, want, manifest, what) {
  const where = `${show(get(pt, "point"))} ${show(get(pt, "point_id"))}`;
  const st = get(pt, "statement") || {};
  for (const [k, v] of Object.entries(want)) {
    if (!eq(get(st, k), v)) throw new Fail(`${where}: its ${what} names another ${k}`);
  }
  const keyFp = fingerprint(get(pt, "public_key") || "");
  if (keyFp !== get(pt, "key_fingerprint")) throw new Fail(`${where}: the key fingerprint does not match its key`);
  if (!verifyEd25519(pt.public_key, get(pt, "signature") || "", canonicalBytes(st))) {
    throw new Fail(`${where}: its signature does not verify`);
  }
  if (manifest === null) return true;
  const listed = get(get(get(manifest, STOP_SECTIONS[pt.point]) || {}, show(pt.point_id)) || {}, "key_fingerprint");
  if (listed === keyFp) return true;
  if (!listed) return false;
  throw new Fail(`${where}: signed with key ${keyFp}, but the signed policy lists ${listed} for it`);
}

function stopRelease(doc, named, orgId, passkeyFps) {
  if (get(doc, "release") === null) return null;
  if (!named) throw new Fail("the file carries a policy release the record does not name");
  const [rel] = checkRelease(doc.release, passkeyFps);
  if (!eq(rel.number, get(named, "number")) || rel.manifest.sha256 !== get(named, "manifest_sha256")) {
    throw new Fail("the policy release in the file is not the one the record names");
  }
  if (!eq(get(doc.release.bundle, "org_id"), orgId)) throw new Fail("the policy release belongs to another organization");
  return doc.release.manifest;
}

export function checkStop(doc, trust = null, passkeyFps = null) {
  if (get(doc, "format") !== STOP_PROOF_FORMAT) throw new Fail("not a Provenza stop proof (format)");
  const [payload, cp, fp] = checkProof(get(doc, "record") || {}, trust);
  if (get(payload, "entity_type") !== "kill_switch" || get(payload, "action") !== "stop_receipt") {
    throw new Fail("the sealed record is not a stop receipt");
  }
  const receipt = get(payload, "metadata") || {};
  if (get(receipt, "type") !== STOP_RECEIPT_TYPE || !eq(get(receipt, "v"), 1)) {
    throw new Fail("the sealed record does not hold a stop receipt");
  }
  if (!eq(get(receipt, "stop_id"), get(payload, "entity_id")) || !eq(get(receipt, "org_id"), cp.org_id)) {
    throw new Fail("the receipt names another stop or organization than its record");
  }
  const manifest = stopRelease(doc, get(receipt, "policy_release"), cp.org_id, passkeyFps);
  let anchored = manifest !== null;
  const seen = new Set();
  for (const pt of get(receipt, "points") || []) {
    const where = `${show(get(pt, "point"))} ${show(get(pt, "point_id"))}`;
    const key = `${get(pt, "point")}:${show(get(pt, "point_id"))}`;
    if (!Object.prototype.hasOwnProperty.call(STOP_SECTIONS, get(pt, "point")) || seen.has(key)) throw new Fail(`${where}: not an enforcement point, or listed twice`);
    seen.add(key);
    if (get(pt, "result") !== "acknowledged") {
      if (!["not_reached", "no_key"].includes(get(pt, "result"))) throw new Fail(`${where}: unknown result '${show(get(pt, "result"))}'`);
      continue;
    }
    const want = { type: STOP_ACK_TYPE, v: 1, org_id: receipt.org_id, stop_id: receipt.stop_id, point: pt.point,
      point_id: pt.point_id };
    if (!stopPoint(pt, want, manifest, "acknowledgement")) anchored = false;
  }
  return [receipt, cp, fp, anchored];
}

export function checkStopCheck(doc, nonce = null, trust = null, passkeyFps = null) {
  if (get(doc, "format") !== STOP_CHECK_FORMAT) throw new Fail("not a Provenza stop check (format)");
  const result = get(doc, "result") || {};
  if (get(result, "type") !== STOP_CHECK_TYPE || !eq(get(result, "v"), 1)) throw new Fail("the file does not hold a stop check");
  if (nonce !== null && get(result, "nonce") !== nonce) {
    throw new Fail("the answers name another nonce than the one you gave - not an answer to your question");
  }
  let sealed = null;
  if (get(doc, "record") !== null) {
    const [payload, cp, fp] = checkProof(doc.record, trust);
    if (get(payload, "entity_type") !== "kill_switch" || get(payload, "action") !== "stop_checked"
        || !eq(get(payload, "entity_id"), get(result, "stop_id"))) {
      throw new Fail("the sealed record is not this stop's check");
    }
    if (!eq(get(payload, "metadata"), result) || !eq(cp.org_id, get(result, "org_id"))) {
      throw new Fail("the sealed record differs from the check in the file");
    }
    sealed = [cp, fp];
  }
  const manifest = stopRelease(doc, get(result, "policy_release"), get(result, "org_id"), passkeyFps);
  let anchored = manifest !== null;
  const seen = new Set();
  for (const pt of get(result, "points") || []) {
    const key = `${get(pt, "point")}:${show(get(pt, "point_id"))}`;
    if (!Object.prototype.hasOwnProperty.call(STOP_SECTIONS, get(pt, "point")) || seen.has(key)) {
      throw new Fail(`${show(get(pt, "point"))} ${show(get(pt, "point_id"))}: not an enforcement point, or listed twice`);
    }
    seen.add(key);
    if (get(pt, "result") !== "answered") {
      if (get(pt, "result") !== "no_answer") throw new Fail(`${pt.point} ${show(pt.point_id)}: unknown result '${show(get(pt, "result"))}'`);
      continue;
    }
    const want = { type: STOP_ATTEST_TYPE, v: 1, org_id: result.org_id, stop_id: result.stop_id,
      check_id: result.check_id, nonce: result.nonce, point: pt.point, point_id: pt.point_id };
    if (!stopPoint(pt, want, manifest, "answer")) anchored = false;
  }
  return [result, anchored, sealed];
}

export function pointName(pt) {
  const kind = pt.point === "egress_sensor" ? "egress sensor" : "egress proxy";
  return `${kind} ${show(pt.point_id)}` + (get(pt, "name") ? ` (${pt.name})` : "");
}

export { fromHex, int };
