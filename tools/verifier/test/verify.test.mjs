// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

// The published sample files, through the page's own entry point.
// backend/tests/test_offline_verifier.py compares every verdict with
// tools/provenza_audit.py, on these files and altered copies of them.

import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { b64decode, b64urlDecode, verifyEd25519 } from "../src/crypto.mjs";
import { normFingerprint } from "../src/core.mjs";
import { verify } from "../src/run.mjs";

const SAMPLES = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "sdk", "testdata", "authority");
const files = readdirSync(SAMPLES).filter((f) => f.endsWith(".json")).sort();

test("every published sample verifies", () => {
  assert.ok(files.length >= 10);
  for (const f of files) {
    const r = verify(readFileSync(join(SAMPLES, f), "utf8"), {});
    assert.ok(["verified", "gaps"].includes(r.status), `${f}: ${r.status} ${r.headline}`);
  }
});

test("one changed character is caught", () => {
  const text = readFileSync(join(SAMPLES, "receipt-allowed.json"), "utf8");
  const doc = JSON.parse(text);
  const sig = doc.audit_proof.checkpoint.signature;
  doc.audit_proof.checkpoint.signature = (sig[0] === "A" ? "B" : "A") + sig.slice(1);
  assert.equal(verify(JSON.stringify(doc), {}).status, "failed");
});

test("a pinned audit key that is not the signer fails", () => {
  const text = readFileSync(join(SAMPLES, "receipt-allowed.json"), "utf8");
  const r = verify(text, { fingerprints: ["SHA256:" + "A".repeat(43)] });
  assert.equal(r.status, "failed");
});

test("a fingerprint is the same key with or without its SHA256: prefix", () => {
  const text = readFileSync(join(SAMPLES, "receipt-allowed.json"), "utf8");
  const fp = JSON.parse(text).audit_proof.checkpoint.key_fingerprint;
  assert.ok(fp.startsWith("SHA256:"));
  for (const given of [fp, fp.slice(7), "sha256:" + fp.slice(7), ` ${fp.slice(7)}= `]) {
    const r = verify(text, { fingerprints: given });
    assert.equal(r.status, "verified", `${given}: ${r.headline}`);
    assert.equal(r.unpinned, false, given);
  }
  assert.equal(normFingerprint("not a fingerprint"), "not a fingerprint");   // left alone, matches nothing
  assert.equal(normFingerprint("SHA256:" + "A".repeat(42)), "SHA256:" + "A".repeat(42));
});

test("refused for a key you trust that did not sign it: said so, not that the file broke", () => {
  const text = readFileSync(join(SAMPLES, "receipt-allowed.json"), "utf8");
  const r = verify(text, { fingerprints: "A".repeat(43), trustSource: "what you entered" });
  assert.equal(r.status, "failed");
  assert.equal(r.trustFailed, true);
  assert.match(r.headline, /which you do not trust/);
  assert.ok(r.trust.some((l) => l.includes("SHA256:" + "A".repeat(43)) && l.includes("(from what you entered)")));
  assert.ok(!r.trust.some((l) => l.includes("--fingerprint")));
  // a file that broke is not that
  const doc = JSON.parse(text);
  const sig = doc.audit_proof.checkpoint.signature;
  doc.audit_proof.checkpoint.signature = (sig[0] === "A" ? "B" : "A") + sig.slice(1);
  assert.notEqual(verify(JSON.stringify(doc), {}).trustFailed, true);
  // the command-line wording stays the default
  assert.ok(verify(text, { fingerprints: "A".repeat(43) }).trust.some((l) => l.includes("(from --fingerprint)")));
});

test("an option this kind of file does not use is named, not silently dropped", () => {
  const text = readFileSync(join(SAMPLES, "receipt-allowed.json"), "utf8");
  const fp = JSON.parse(text).audit_proof.checkpoint.key_fingerprint;
  const r = verify(text, { fingerprints: fp, nonce: "n-1", publishingKeys: "C".repeat(43), requireAll: true });
  assert.equal(r.status, "verified");
  assert.deepEqual(r.unused, ["nonce", "publishingKeys", "requireAll"]);
  assert.deepEqual(verify(text, {}).unused, []);
  const proof = { format: "provenza.audit.proof/1", ...JSON.parse(text).audit_proof };
  assert.deepEqual(verify(JSON.stringify(proof), { passkeys: "B".repeat(43) }).unused, ["passkeys"]);
});

test("files that are not evidence are said to be unreadable", () => {
  for (const t of ["", "not json", "[]", '{"x":1}', '{"a":1,"a":2}']) {
    assert.equal(verify(t, {}).status, "unreadable", t);
  }
});

test("strict base64 and Ed25519", () => {
  // what Python's base64.b64decode refuses and accepts
  for (const bad of ["AAA", "AA=A", "A=AA", "AA==AAA", "caf\u00e9"]) assert.equal(b64decode(bad), null, bad);
  assert.deepEqual([...b64decode("AA==BB==")], [0, 0, 0x41]);
  assert.deepEqual([...b64decode("AA=A=")], [0, 0]);
  assert.deepEqual([...b64urlDecode("AA-_")], [0, 0x0f, 0xbf]);
  // RFC 8032, test 1
  const pub = Buffer.from("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "hex").toString("base64");
  const sig = Buffer.from("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", "hex").toString("base64");
  assert.ok(verifyEd25519(pub, sig, new Uint8Array()));
  assert.ok(!verifyEd25519(pub, sig, new Uint8Array([0])));
});
