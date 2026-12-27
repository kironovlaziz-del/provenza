// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

// One entry point for every kind of file: what it is, and what checking it
// gives - the lines tools/provenza_audit.py prints for it, as data.
//
//   verify(text, options) -> {kind, status, headline, lines, gaps, notes, trust}
//     status   "verified" | "gaps" (verified, with links that rest on the
//              server's word) | "failed" | "unreadable"
//     options  {fingerprints: [audit keys you trust], passkeys: [...],
//               agentFingerprint, nonce, requireAll, publishingKeys: [...],
//               rekorKeys: [PEM, ...], pinned: the text of a checkpoint you saved,
//               trustSource: how the trust chain names where your audit keys
//               came from (default "--fingerprint", as the Python tool prints)}
//     A fingerprint may be given without its "SHA256:" prefix.
//     trustFailed  true when the file is refused because a key you trust did
//                  not sign it (the trust chain says why), not because it broke
//     unused   the options given that this kind of file does not use

import {
  checkAuthority, checkCompleteness, checkStop, checkStopCheck, firstIsGenesis, pointName, when,
} from "./authority.mjs";
import {
  Fail, Trust, TrustFail, checkCheckpoint, checkConsistency, checkProof, checkReceipt, checkRelease, fingerprint,
  handoverLinks, normFingerprint, passkeyFingerprint, requireTrust, signerOf, trustReport,
} from "./core.mjs";
import { JsonError, at, canonical, get, numValue, parse, pget, show, truthy } from "./json.mjs";
import { checkReport } from "./report.mjs";
import { checkIncident, checkPublications, checkRevocations, checkTrace, rekorLogs, requireRekor } from "./more.mjs";

export const KINDS = {
  receipt: "Receipt of an agent's action",
  authority: "Proof of Authority",
  completeness: "Completeness report",
  release: "Signed policy release",
  audit_proof: "Audit log record",
  checkpoint: "Audit log checkpoint",
  consistency: "Audit log consistency proof",
  stop: "Stop receipt (kill switch)",
  stop_check: "Stop check (is it still stopped?)",
  incident: "Incident bundle",
  revocations: "Agent Manifest revocation list",
  trace: "TRACE trust record",
  report: "Compliance report",
};

export function detect(doc) {
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return null;
  const fmt = get(doc, "format"), type = get(doc, "type");
  if (get(doc, "pvp") === "pvp/1") {
    if (type === "receipt") return "receipt";
    if (type === "authority") return "authority";
    if (type === "completeness") return "completeness";
    if (type === "incident") return "incident";
  }
  if (fmt === "provenza.audit.proof/1") return "audit_proof";
  if (fmt === "provenza.audit.consistency/1") return "consistency";
  if (fmt === "provenza.stop.proof/1") return "stop";
  if (fmt === "provenza.stop.check/1") return "stop_check";
  if (fmt === "provenza.manifest-revocations/1") return "revocations";
  if (fmt === "provenza.trace-export/1") return "trace";
  if (fmt === "provenza.compliance.report/1") return "report";
  if (get(doc, "release") && get(doc, "bundle") && get(doc, "manifest")) return "release";
  if (typeof get(doc, "statement") === "string" && get(doc, "root_hash") && get(doc, "tree_size") !== null) return "checkpoint";
  return null;
}

const NOTE_NO_PIN = "no audit key fingerprint given - this proves integrity, not whose key signed it";
const NOTE_TSA = "its RFC 3161 time-stamps are not checked here - tools/provenza_audit.py checkpoint --tsa-ca checks them "
  + "against the time-stamping authority's certificate";

function chainLines(target, doc, trust, orgId) {
  const links = handoverLinks(doc, orgId);
  return links.size ? trustReport(target, links, trust)[1] : [];
}

const RUN = {
  audit_proof(doc, o) {
    const [payload, cp, fp] = checkProof(doc, o.trust);
    return {
      headline: `record seq ${show(payload.seq)} (${show(payload.entity_type)} ${show(payload.action)}, `
        + `${show(payload.created_at)}) is in the audit log of organization ${show(cp.org_id)}`,
      lines: [`checkpoint: ${show(cp.tree_size)} records, root ${cp.root_hash}, issued ${show(cp.issued_at)}`,
        `signed by ${fp} (${show(cp.algorithm)})`, ...chainLines(fp, doc, o.trust, cp.org_id)],
      notes: o.trust.size ? [] : [NOTE_NO_PIN],
    };
  },

  report(doc, o) {
    const [content, record, cp, fp] = checkReport(doc, o.trust);
    const org = get(content, "organization"), by = get(content, "prepared_by"), summary = get(content, "summary");
    const lines = [`SHA-256 ${doc.sha256} - the one printed on the report`];
    if (truthy(get(by, "name"))) lines.push(`prepared by ${show(by.name)}`);
    for (const s of Object.values(summary || {})) {
      const score = pget(s, "score");
      lines.push(`${show(at(s, "name"))}: ${score === null ? "no applicable requirement" : `${show(score)}%`}`);
    }
    lines.push(`audit record seq ${show(record.seq)} (${show(record.created_at)}), checkpoint of ${show(cp.tree_size)} `
      + `records signed by ${fp}`, ...chainLines(fp, doc.audit_proof, o.trust, cp.org_id));
    const notes = ["this proves what Provenza evaluated then, not that the organization complies"];
    if (!o.trust.size) notes.push(NOTE_NO_PIN);
    return {
      headline: `compliance report #${show(record.entity_id)} of ${show(truthy(get(org, "name")) ? org.name : "organization")} `
        + `(organization ${show(cp.org_id)}), generated ${show(at(content, "generated_at"))}, unchanged since`,
      lines, notes,
    };
  },

  checkpoint(doc, o) {
    if (o.trust.size) requireTrust(signerOf(doc), new Map(), o.trust, "the checkpoint");
    const fp = checkCheckpoint(doc);
    const [pubs, verified] = checkPublications(doc, rekorLogs(o.rekorKeys), o.publishingKeys);
    if (o.requireAll) requireRekor(doc, pubs, verified);
    const notes = [];
    if (truthy(get(doc, "timestamps"))) notes.push(NOTE_TSA);
    if (!o.trust.size) notes.push(NOTE_NO_PIN);
    return {
      headline: `checkpoint of organization ${show(doc.org_id)}: ${show(doc.tree_size)} records, root ${doc.root_hash}`,
      lines: [`signed by ${fp} (${show(doc.algorithm)})`, ...pubs], notes,
    };
  },

  consistency(doc, o) {
    const [old, neu, fpOld, fp] = checkConsistency(doc, o.pinned, o.trust);
    const logs = rekorLogs(o.rekorKeys);
    let [pubsOld, verified] = checkPublications(old, logs, o.publishingKeys);
    if (o.pinned !== null && truthy(pget(o.pinned, "publications"))) {
      const [mine, n] = checkPublications(o.pinned, logs, o.publishingKeys);
      pubsOld = pubsOld.concat(mine.filter((x) => !pubsOld.includes(x)));
      verified += n;
    }
    if (o.requireAll) requireRekor(old, pubsOld, verified);
    const [pubsNew] = checkPublications(neu, logs, o.publishingKeys);
    const lines = [`signed by ${fp}` + (fp !== fpOld ? ` (key changed from ${fpOld})` : ""), ...pubsOld];
    if (pubsNew.length) lines.push(`the newer checkpoint (${show(neu.tree_size)} records):`, ...pubsNew);
    lines.push(...chainLines(fp, doc, o.trust, neu.org_id));
    const notes = [];
    if (truthy(get(old, "timestamps")) || (o.pinned !== null && truthy(get(o.pinned, "timestamps")))) notes.push(NOTE_TSA);
    if (!o.trust.size) notes.push(NOTE_NO_PIN);
    return {
      headline: `the log of organization ${show(neu.org_id)} at ${show(neu.tree_size)} records extends the one at `
        + `${show(old.tree_size)}: nothing in the first ${show(old.tree_size)} was changed or removed`,
      lines, notes,
    };
  },

  revocations(doc, o) {
    const [entries, fps, kfp] = checkRevocations(doc, o.trust);
    const issued = get(doc, "issued_at");
    if (!entries.length) {
      return {
        headline: `the list of organization ${show(get(doc, "org_id"))} holds no revocation`,
        gaps: ["an empty list cannot be proven complete; compare it with one you saved earlier"],
        notes: [], failIfGaps: o.requireAll,
      };
    }
    const last = at(entries[entries.length - 1], "record");
    const lines = [`the records are signed by ${kfp} (signer_key_id ${String(at(doc.key, "signer_key_id")).slice(0, 16)}...), `
      + "as the agent-manifest SDK checks them"];
    const shown = entries.slice(-20);
    if (shown.length < entries.length) lines.push(`... ${entries.length - shown.length} earlier, then the newest ${shown.length}:`);
    for (const e of shown) {
      const r = at(e, "record");
      lines.push(`#${show(at(e, "seq"))}  ${show(at(r, "revoked_at"))}  ${show(at(r, "reason"))}  ${show(at(r, "manifest_id"))}  `
        + `agent ${show(pget(e, "agent_id"))}`);
    }
    const notes = [`the newest revocation listed is #${entries.length} (${show(at(last, "revoked_at"))}); one made after `
      + `the list was issued${typeof issued === "number" && Number.isInteger(issued) ? " at " + when(issued) : ""} is not in it. `
      + `A newer list must still hold these ${entries.length} first`];
    if (!o.trust.size) notes.push(NOTE_NO_PIN);
    return {
      headline: `${entries.length} Agent Manifest revocation(s) of organization ${show(get(doc, "org_id"))}, numbers 1 to `
        + `${entries.length} with none missing or altered, each a record of the signed audit log (checkpoints signed by `
        + `${[...fps].sort().join(", ")})`,
      lines, notes,
    };
  },

  trace(doc, o) {
    const [claims, fp] = checkTrace(doc, o.trust);
    const headline = `TRACE v0.2 trust record (level ${show(get(doc, "level"))}) for ${show(at(claims, "subject"))}: `
      + `${show(at(at(claims, "tool_transcript"), "call_count"))} action(s), appraisal ${show(at(at(claims, "appraisal"), "status"))}, `
      + `policy ${show(at(at(claims, "policy"), "enforcement_mode"))}`;
    return {
      headline,
      lines: [`signed EdDSA${truthy(get(doc, "pq_signature")) ? " + ML-DSA-65" : ""} by ${fp}; every receipt verifies`],
      notes: o.trust.size ? [] : [NOTE_NO_PIN],
    };
  },

  incident(doc, o) {
    const [lines, events, gaps] = checkIncident(doc, o.trust, o.agentFingerprint, o.passkeys);
    const inc = doc.incident, agent = doc.agent, w = doc.window;
    const head = `incident #${show(at(inc, "id"))} (${show(at(inc, "incident_type"))}, ${show(pget(inc, "severity"))}) of agent `
      + `${show(at(agent, "id"))} "${show(pget(agent, "name"))}"`;
    const out = [`window ${when(at(w, "since"))} - ${when(at(w, "until"))}`, ...lines];
    const timeline = [];
    for (const [t, who, text] of events.slice(0, 100)) {
      timeline.push(`${truthy(t) ? when(t) : "?"} · ${who} · ${text}`);
    }
    if (events.length > 100) timeline.push(`... and ${events.length - 100} more`);
    const notes = [];
    if (!o.agentFingerprint && truthy(get(agent, "key_fingerprint"))) {
      notes.push(`no agent fingerprint given - the file says the agent's key is ${show(agent.key_fingerprint)}`);
    }
    if (!o.passkeys.length) {
      notes.push("no passkey given - what people signed verifies, but not that those passkeys are the ones you trust");
    }
    if (!o.trust.size) notes.push(NOTE_NO_PIN);
    return { headline: head, lines: out, timeline, gaps, notes, failIfGaps: o.requireAll };
  },

  release(doc, o) {
    const [rel, signed] = checkRelease(doc, o.passkeys);
    return {
      headline: `policy release #${show(rel.number)}: bundle v${show(rel.bundle.version)} ${rel.bundle.sha256.slice(0, 16)}, `
        + `manifest v${show(rel.manifest.version)} ${rel.manifest.sha256.slice(0, 16)}`,
      lines: [...signed.entries()].sort((a, b) => Number(a[0]) - Number(b[0]))
        .map(([uid, fp]) => `signed by administrator ${uid} with passkey ${fp}`),
      notes: o.passkeys.length ? [] : ["no administrator passkey given - this proves the quorum of the manifest it "
        + "names signed, not that the manifest's passkeys are the ones you trust"],
    };
  },

  receipt(doc, o) {
    const [action, cp, fp] = checkReceipt(doc, o.trust, o.agentFingerprint, o.passkeys, o.proxyFingerprints);
    const did = { allowed: "executed", denied: "refused" }[get(action, "decision")] || "recorded";
    const who = get(action, "signed_by")
      ? `signed by agent key ${fingerprintOf(action.signed_by)}`
      : `${did} and witnessed by the Provenza ${show(get(action, "executed_by"))}`;
    const lines = [];
    const why = get(action, "reason") || "no reason recorded";
    const code = get(action, "reason_code") ? ` (${action.reason_code})` : "";
    const rel = get(action, "release");
    const under = rel && typeof rel === "object" && get(rel, "number")
      ? `; policy release #${show(rel.number)} (its signatures: check the Proof of Authority)` : "";
    lines.push(`decided: ${show(get(action, "decision"))} - ${why}${code}${under}`);
    lines.push(`sealed in seal ${show(doc.seal.seal_id)}, audit record of organization ${show(cp.org_id)}, `
      + `checkpoint of ${show(cp.tree_size)} records signed by ${fp}`);
    if (get(action, "witness")) {
      const w = action.witness.statement;
      lines.push(`witnessed by egress proxy key ${action.witness.key_fingerprint} (agent signature `
        + `${show(get(w, "agent_signature"))}; signed policy `
        + `${get(w, "policy") ? "release #" + show(get(w.policy, "release")) : "none"})`);
    }
    if (get(action, "tool_definition")) {
      const td = action.tool_definition;
      lines.push(`tool definition ${(get(td, "digest") || "none").slice(0, 16)} (${show(get(td, "form"))}, by `
        + `${show(get(td, "by"))}); pinned ${(get(td, "pinned") || "none").slice(0, 16)} - checked against the signed `
        + "release by the Proof of Authority");
    }
    const notes = [];
    if (get(doc, "approval")) {
      const ap = doc.approval;
      lines.push(`approved by user ${show(ap.statement.user_id)} (approval ${show(ap.approval_id)}): signed with their `
        + `session key, certified by passkey ${passkeyFingerprint(ap.passkey.public_key)}`);
      if (!o.passkeys.length) notes.push("no approver passkey given - this proves a passkey approved it, not whose");
    }
    if (get(doc, "current_decision") && get(doc, "current_decision") !== get(action, "decision")) {
      lines.push(`decided later: ${doc.current_decision} (a human approval; not part of the proof)`);
    }
    if (!o.agentFingerprint && get(action, "signed_by")) {
      notes.push("no agent fingerprint given - this proves the action was signed, not by whose key");
    }
    if (!o.trust.size) notes.push(NOTE_NO_PIN);
    return {
      headline: `action ${show(action.action_id)} (${show(action.tool_name)}, ${show(action.decision)}) of agent `
        + `${show(action.agent_id)}: ${who}`,
      lines, notes,
    };
  },

  authority(doc, o) {
    const [action, lines, gaps] = checkAuthority(doc, o.trust, o.agentFingerprint, o.passkeys);
    const notes = [];
    if (!o.passkeys.length && get(action, "release")) {
      notes.push("no administrator passkey given - this proves the policy's quorum signed, not that those passkeys "
        + "are the ones you trust");
    }
    if (!o.trust.size) notes.push(NOTE_NO_PIN);
    return {
      headline: `proof of authority for action ${show(action.action_id)} (${show(action.tool_name)}, `
        + `${show(action.decision)}) of agent ${show(action.agent_id)}`,
      lines, gaps, notes, failIfGaps: o.requireAll,
    };
  },

  completeness(doc, o) {
    const [members, mine, first, last, fps] = checkCompleteness(doc, o.trust);
    const times = members.map((m) => numValue(m.recorded_at));
    const span = [Math.min(...times), Math.max(...times)];
    const period = get(doc, "period") || {};
    const since = get(period, "since") !== null ? numValue(period.since) : span[0];
    const until = get(period, "until") !== null ? numValue(period.until) : span[1];
    const inside = mine.filter((m) => since <= numValue(m.recorded_at) && numValue(m.recorded_at) <= until);
    const lines = [`agent ${show(get(doc, "agent_id"))}: ${inside.length} action(s) in the period ${when(since)} - `
      + `${when(until)}, and no other in these seals`];
    const by = {};
    for (const m of inside) by[m.decision] = (by[m.decision] || 0) + 1;
    if (Object.keys(by).length) lines.push(Object.keys(by).sort().map((d) => `${by[d]} ${d}`).join(", "));
    for (const m of inside.slice(0, 20)) {
      lines.push(`#${show(m.action_id)}  ${when(m.recorded_at)}  ${show(m.tool_name)}  ${show(m.decision)}`);
    }
    const gaps = [], notes = [];
    if (span[0] > since && !firstIsGenesis(doc)) {
      gaps.push(`the seals start at ${when(span[0])}, after the period's start - an earlier seal may hold actions `
        + "of the period");
    }
    if (span[1] < until) {
      const issued = get(doc, "issued_at");
      notes.push(`the last sealed action is at ${when(span[1])}; for the rest of the period the report rests on the `
        + `server's word that nothing more was recorded${issued !== null ? " before it was issued at " + when(issued) : ""}`);
    }
    notes.push("actions Provenza never saw (a tool called directly, without the egress lockdown or the sensor) cannot "
      + "be in any report");
    if (!o.trust.size) notes.push(NOTE_NO_PIN);
    return {
      headline: `seals ${show(first)}..${show(last)} are unbroken: ${members.length} action(s) recorded between `
        + `${when(span[0])} and ${when(span[1])}, signed by ${[...fps].sort().join(", ")}`,
      lines, gaps, notes, failIfGaps: o.requireAll,
    };
  },

  stop(doc, o) {
    const [receipt, cp, fp, anchored] = checkStop(doc, o.trust, o.passkeys);
    const points = get(receipt, "points") || [];
    const acked = points.filter((p) => p.result === "acknowledged");
    const target = get(receipt, "target") || {};
    const what = receipt.scope + (get(target, "name") ? ` '${target.name}'` : "");
    const srv = get(receipt, "server") || {};
    const lines = [`the server: ${(get(srv, "agents_suspended") || []).length} agent(s) suspended, `
      + `${(get(srv, "chains_terminated") || []).length} chain(s) terminated, `
      + `${(get(srv, "approvals_closed") || []).length} waiting call(s) closed, `
      + `${(get(srv, "approvals_voided") || []).length} unused approval(s) voided - its gateways and SDK checks refuse `
      + "from the stop on (the server's own record: no key of their own)"];
    for (const p of acked) {
      lines.push(`acknowledged: ${pointName(p)}, key ${p.key_fingerprint}, at ${when(p.statement.acknowledged_at)}; `
        + `holds ${canonical(get(p.statement, "holds"))}`);
    }
    for (const p of points) {
      if (p.result !== "acknowledged") {
        lines.push(`${pointName(p)}: ` + (p.result === "not_reached"
          ? `not reached within ${show(get(receipt, "ack_seconds"))}s` : "has no key of its own: cannot acknowledge"));
      }
    }
    const notes = [];
    const rel = get(receipt, "policy_release");
    if (anchored) lines.push(`keys: as signed policy release #${show(rel.number)} lists them (its signatures verified)`);
    else if (acked.length) {
      notes.push("the acknowledging keys are not anchored in a signed policy release "
        + (!rel ? "(none in force)" : "(release not in the file, or a point enrolled after it)")
        + " - this proves each point signed, not that the key is the point's");
    }
    lines.push(`sealed in audit record ${show(numValue(doc.record.leaf_index) + 1)} of organization ${show(cp.org_id)}, `
      + `checkpoint of ${show(cp.tree_size)} records signed by ${fp}`);
    if (!o.trust.size) notes.push(NOTE_NO_PIN);
    const gaps = o.requireAll && acked.length !== points.length
      ? [`${points.length - acked.length} point(s) did not acknowledge`] : [];
    return {
      headline: `stop ${show(receipt.stop_id)} (${what}) by user ${show(get(receipt, "engaged_by"))} at `
        + `${show(get(receipt, "engaged_at"))}: ${acked.length} of ${points.length} enforcement point(s) acknowledged it, `
        + "each signed with its own key",
      lines, gaps, notes, failIfGaps: o.requireAll,
    };
  },

  stop_check(doc, o) {
    const [result, anchored, sealed] = checkStopCheck(doc, o.nonce || null, o.trust, o.passkeys);
    const points = get(result, "points") || [];
    const answered = points.filter((p) => p.result === "answered");
    const lines = [];
    for (const p of answered) {
      lines.push(`still holds: ${pointName(p)}, key ${p.key_fingerprint}, at ${when(p.statement.attested_at)}; `
        + `holds ${canonical(get(p.statement, "holds"))}`);
    }
    for (const p of points) {
      if (p.result !== "answered") {
        lines.push(`${pointName(p)}: no answer within ${show(get(result, "check_seconds"))}s - not proven either way`);
      }
    }
    const notes = [];
    const rel = get(result, "policy_release");
    if (anchored) lines.push(`keys: as signed policy release #${show(rel.number)} lists them (its signatures verified)`);
    else if (answered.length) {
      notes.push("the answering keys are not anchored in a signed policy release - this proves each point signed, "
        + "not that the key is the point's");
    }
    if (sealed) {
      const [cp, fp] = sealed;
      lines.push(`sealed in audit record ${show(numValue(doc.record.leaf_index) + 1)} of organization ${show(cp.org_id)}, `
        + `checkpoint of ${show(cp.tree_size)} records signed by ${fp}`);
    } else {
      notes.push("not in a signed checkpoint yet - the answers still prove freshness against the nonce");
    }
    if (!o.nonce) {
      notes.push(`no nonce given - this proves the points answered nonce ${show(get(result, "nonce"))}, not that it is `
        + "one you chose");
    }
    if (sealed && !o.trust.size) notes.push(NOTE_NO_PIN);
    const gaps = o.requireAll && answered.length !== points.length
      ? [`${points.length - answered.length} point(s) did not answer`] : [];
    return {
      headline: `check ${show(result.check_id)} of stop ${show(result.stop_id)}, asked by user `
        + `${show(get(result, "requested_by"))} at ${show(get(result, "requested_at"))}: ${answered.length} of `
        + `${points.length} enforcement point(s) answered that they still hold it, each signed with its own key over the nonce`,
      lines, gaps, notes, failIfGaps: o.requireAll,
    };
  },
};

function fingerprintOf(sb) {
  return fingerprint(sb.public_key, get(sb, "pq_public_key"));
}

/** PEM blocks, given as a list or all in one text. */
function pems(v) {
  if (Array.isArray(v)) return v.filter((x) => typeof x === "string" && x.trim());
  if (typeof v !== "string" || !v.trim()) return [];
  return v.match(/-----BEGIN [^\n]*?-----[\s\S]*?-----END [^\n]*?-----/g) || [v];
}

function options(opts) {
  const list = (v) => (Array.isArray(v) ? v : (v ? String(v).split(/[\s,]+/) : [])).map((x) => x.trim()).filter(Boolean);
  const fps = (v) => list(v).map(normFingerprint);
  const agent = (opts.agentFingerprint || "").trim();
  return {
    trust: new Trust(list(opts.fingerprints), null, opts.trustSource || "--fingerprint"),
    passkeys: fps(opts.passkeys),
    proxyFingerprints: fps(opts.proxyFingerprints),
    agentFingerprint: agent ? normFingerprint(agent) : null,
    nonce: (opts.nonce || "").trim() || null,
    requireAll: !!(opts.requireAll || opts.requireFull),
    publishingKeys: fps(opts.publishingKeys),
    rekorKeys: pems(opts.rekorKeys),
    pinned: null,
  };
}

// Which options each kind of file uses (RUN above, and what tools/provenza_audit.py
// takes for it). An option given for a file that does not use it changes
// nothing; the result says so, rather than leaving the person to think it was checked.
const USES = {
  fingerprints: Object.keys(KINDS).filter((k) => k !== "release"),
  passkeys: ["receipt", "release", "authority", "incident", "stop", "stop_check"],
  agentFingerprint: ["receipt", "authority", "incident"],
  nonce: ["stop_check"],
  publishingKeys: ["checkpoint", "consistency"],
  rekorKeys: ["checkpoint", "consistency"],
  pinned: ["consistency"],
  requireAll: ["authority", "completeness", "incident", "revocations", "stop", "stop_check", "checkpoint", "consistency"],
};

function unusedOptions(kind, o, opts) {
  const given = {
    fingerprints: o.trust.size > 0, passkeys: o.passkeys.length > 0, agentFingerprint: o.agentFingerprint !== null,
    nonce: o.nonce !== null, publishingKeys: o.publishingKeys.length > 0, rekorKeys: o.rekorKeys.length > 0,
    pinned: typeof opts.pinned === "string" && opts.pinned.trim() !== "", requireAll: o.requireAll,
  };
  return Object.keys(USES).filter((k) => given[k] && !USES[k].includes(kind));
}

/** Check one file. Never throws: every outcome is in the result. */
export function verify(text, opts = {}) {
  let doc;
  try {
    doc = parse(typeof text === "string" ? text.replace(/^\uFEFF/, "") : "");
  } catch (e) {
    return { kind: null, status: "unreadable", headline: `not a JSON file (${e instanceof JsonError ? e.message : "cannot read"})`,
      lines: [], gaps: [], notes: [], trust: [] };
  }
  const kind = detect(doc);
  if (kind === null) {
    return { kind: null, status: "unreadable", headline: "not a Provenza evidence file this page knows",
      lines: [], gaps: [], notes: [], trust: [] };
  }
  const o = options(opts);
  if (typeof opts.pinned === "string" && opts.pinned.trim() && kind === "consistency") {
    try {
      o.pinned = parse(opts.pinned.replace(/^\uFEFF/, ""));
    } catch (e) {
      return { kind, status: "unreadable", headline: `your saved checkpoint is not a JSON file (${e.message})`,
        lines: [], gaps: [], notes: [], trust: [] };
    }
  }
  const unused = unusedOptions(kind, o, opts);
  try {
    const r = RUN[kind](doc, o);
    const gaps = r.gaps || [];
    const failed = gaps.length > 0 && !!r.failIfGaps;
    const notes = r.notes || [];
    return { kind, status: failed ? "failed" : (gaps.length ? "gaps" : "verified"), headline: r.headline,
      lines: r.lines || [], timeline: r.timeline || [], gaps, notes, trust: [], unpinned: notes.includes(NOTE_NO_PIN),
      unused };
  } catch (e) {
    if (e instanceof TrustFail) {
      return { kind, status: "failed", headline: e.message, lines: [], gaps: [], notes: [], trust: e.lines,
        trustFailed: true, unused };
    }
    if (e instanceof Fail) {
      return { kind, status: "failed", headline: e.message, lines: [], gaps: [], notes: [], trust: [], unused };
    }
    // what the Python tool reports as a malformed file
    return { kind, status: "failed", headline: `malformed file: ${e && e.message ? e.message : String(e)}`,
      lines: [], gaps: [], notes: [], trust: [], unused };
  }
}
