// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

// A compliance report file (check_report in tools/provenza_audit.py): its text
// hashes to its SHA-256, and the audit log holds the record made with it.

import { Fail, checkProof } from "./core.mjs";
import { hex, sha256, utf8 } from "./crypto.mjs";
import { canonical, eq, get, isInt, parse } from "./json.mjs";

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v) && !isInt(v);

export function checkReport(doc, trust = null) {
  if (get(doc, "format") !== "provenza.compliance.report/1") throw new Fail("not a Provenza compliance report file (format)");
  const text = get(doc, "canonical");
  if (typeof text !== "string") throw new Fail("report: canonical text missing");
  let content;
  try {
    content = parse(text);
  } catch {
    throw new Fail("report: canonical text is not JSON");
  }
  if (!isObject(content)) throw new Fail("report: canonical text is not a report");
  if (canonical(get(doc, "content")) !== canonical(content)) {
    throw new Fail("report: its content differs from the canonical text - the report was altered");
  }
  const sha = hex(sha256(utf8(text)));
  if (sha !== get(doc, "sha256")) throw new Fail("report: does not hash to its sha256 - the report was altered");
  const proof = get(doc, "audit_proof");
  if (!isObject(proof)) throw new Fail("report: no audit proof");
  const [record, cp, fp] = checkProof(proof, trust);
  if (get(record, "entity_type") !== "compliance_report" || get(record, "action") !== "generated") {
    throw new Fail("audit proof: not the record of a compliance report");
  }
  if (get(get(record, "metadata"), "sha256") !== sha) {
    throw new Fail("audit proof: its record holds another sha256 - it is not the record of this report");
  }
  if (!isInt(get(doc, "report_id")) || !eq(doc.report_id, get(record, "entity_id"))) {
    throw new Fail("report: report_id is not the one in the audit log");
  }
  if (!eq(get(content, "org_id"), cp.org_id)) throw new Fail("report: of another organization than the audit log");
  return [content, record, cp, fp];
}
