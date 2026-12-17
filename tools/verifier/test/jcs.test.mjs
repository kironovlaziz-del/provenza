// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

// RFC 8785 as the audit tool writes it (Agent Manifest revocations and
// TRACE records are hashed and signed in this form). The expected strings
// were written by tools/provenza_audit.py's jcs().

import assert from "node:assert/strict";
import { test } from "node:test";

import { parse } from "../src/json.mjs";
import { jcs } from "../src/more.mjs";

const PY = [
  [
    "{\"b\":[1,2.5,1e21,1e-7,-0.0,0.1,100.0,1e+300],\"a\":\"\\u00e9\\u2028\\u0001\\\"x\",\"\\ud83d\\ude00\":null,\"\\uffff\":true}",
    "{\"a\":\"\u00e9\u2028\\u0001\\\"x\",\"b\":[1,2.5,1e+21,1e-7,0,0.1,100,1e+300],\"\ud83d\ude00\":null,\"\uffff\":true}"
  ],
  [
    "{\"numbers\":[333333333.33333329,1E30,4.50,2e-3,0.000001,1e-7,9007199254740991]}",
    "{\"numbers\":[333333333.3333333,1e+30,4.5,0.002,0.000001,1e-7,9007199254740991]}"
  ],
  [
    "{\"\\u20ac\":\"Euro\",\"\\r\":\"cr\",\"1\":\"one\",\"\\u0080\":\"ctl\",\"\\u00f6\":\"o\"}",
    "{\"\\r\":\"cr\",\"1\":\"one\",\"\u0080\":\"ctl\",\"\u00f6\":\"o\",\"\u20ac\":\"Euro\"}"
  ]
];

test("JCS is byte for byte what the Python tool writes", () => {
  for (const [input, want] of PY) assert.equal(new TextDecoder().decode(jcs(parse(input))), want, input);
});

test("what the Python tool cannot write is refused", () => {
  assert.throws(() => jcs(parse("[9007199254740992]")));     // outside I-JSON
  assert.throws(() => jcs(parse('["\\ud800"]')));             // a lone surrogate
});
