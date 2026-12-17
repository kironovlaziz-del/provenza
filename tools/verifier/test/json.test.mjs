// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

// The page hashes JSON exactly as Python's json.dumps(sort_keys=True,
// separators=(",", ":"), ensure_ascii=True) writes it. The expected strings
// below were written by Python.

import assert from "node:assert/strict";
import { test } from "node:test";

import { JsonError, KeyMissing, canonical, eq, get, parse, show } from "../src/json.mjs";

const PY = [
  ['{"b":1,"a":[1.0,2.5,1e100,-0.0,1e-7,123456789012345678901234567890]}',
    '{"a":[1.0,2.5,1e+100,-0.0,1e-07,123456789012345678901234567890],"b":1}'],
  ['{"\\u00e9":"caf\\u00e9","\\ud83d\\ude00":"x","Z":"a\\u2028b","z":"\\u0000\\u001f\\"\\\\/"}',
    '{"Z":"a\\u2028b","z":"\\u0000\\u001f\\"\\\\/","\\u00e9":"caf\\u00e9","\\ud83d\\ude00":"x"}'],
  ['{"n":null,"t":true,"f":false,"e":{},"l":[]}', '{"e":{},"f":false,"l":[],"n":null,"t":true}'],
  ["[0.1,0.30000000000000004,1e16,1e15,123.0,5e-324,1.7976931348623157e308]",
    "[0.1,0.30000000000000004,1e+16,1000000000000000.0,123.0,5e-324,1.7976931348623157e+308]"],
  ['{"\\uffff":1,"\\ud800\\udc00":2,"~":3}', '{"~":3,"\\uffff":1,"\\ud800\\udc00":2}'],
  ['"\\ud800"', '"\\ud800"'],
];

test("canonical JSON is byte for byte what Python writes", () => {
  for (const [input, want] of PY) assert.equal(canonical(parse(input)), want, input);
});

test("a key given twice is refused, as the Python tool refuses it", () => {
  assert.throws(() => parse('{"a":1,"a":2}'), JsonError);
  assert.throws(() => parse('{"x":{"a":1,"a":1}}'), JsonError);
});

test("not JSON is refused", () => {
  for (const bad of ["", "{", '{"a":1,}', "[1 2]", "NaN", "{'a':1}", '{"a":1} x']) {
    assert.throws(() => parse(bad), JsonError, bad);
  }
});

test("a missing key read directly fails like Python's d[key]; get() gives null", () => {
  const d = parse('{"a":1}');
  assert.throws(() => d.b, KeyMissing);
  assert.equal(get(d, "b"), null);
  assert.equal(show(d.a), "1");
});

test("numbers compare the way Python compares them", () => {
  const d = parse('{"i":1,"f":1.0,"t":true,"big":123456789012345678901234567890}');
  assert.ok(eq(d.i, d.f));
  assert.ok(eq(d.i, d.t));
  assert.ok(!eq(d.big, parse("123456789012345678901234567891")));
  assert.equal(show(d.f), "1.0");
});
