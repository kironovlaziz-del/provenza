// The verifier as a command, for the cross-check with tools/provenza_audit.py
// (backend/tests/test_offline_verifier.py): reads one JSON request per line
// on stdin - {"file": PATH, "options": {...}} - and writes one result per line.
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { verify } from "../src/run.mjs";

const rl = createInterface({ input: process.stdin });
for await (const line of rl) {
  if (!line.trim()) continue;
  const req = JSON.parse(line);
  const text = readFileSync(req.file, "utf8");
  process.stdout.write(JSON.stringify(verify(text, req.options || {})) + "\n");
}
