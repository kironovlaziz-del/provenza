// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

// JSON as tools/provenza_audit.py reads and writes it. Provenza signs and
// hashes Python's canonical form:
//
//   json.dumps(value, sort_keys=True, separators=(",", ":"))   (ensure_ascii)
//
// so a value read here must keep what Python keeps: an integer of any size,
// and a float that stays a float (100.0 is not 100). Numbers are read as
//   integers within 2^53   a JS number
//   other integers        PyNum {int: true,  text}
//   floats                PyNum {int: false, value}
// and written back the way Python writes them. Duplicate keys are refused,
// as the Python tool refuses them.

export class PyNum {
  constructor(int, text) {
    this.int = int;
    this.text = text;                       // the integer's digits, or the float's source text
    this.value = Number(text);
  }
}

export class JsonError extends Error {}

/** A key the file does not have, read as Python's d["key"] reads it. */
export class KeyMissing extends Error {
  constructor(key) {
    super(`'${String(key)}'`);
    this.key = key;
  }
}

// properties the JS runtime itself asks objects about: never a missing key
const RUNTIME = new Set(["toJSON", "then", "constructor", "__proto__", "valueOf", "toString", "length",
  "nodeType", "asymmetricMatch", "$$typeof", "@@__IMMUTABLE_ITERABLE__@@", "@@__IMMUTABLE_RECORD__@@"]);

const STRICT = {
  get(t, k) {
    if (typeof k === "symbol" || Object.prototype.hasOwnProperty.call(t, k)) return t[k];
    if (RUNTIME.has(k)) return undefined;
    throw new KeyMissing(k);
  },
};

/** An object whose missing keys throw when read with dot access, as
 *  Python's d["key"] does; get() reads them as d.get("key"). */
export function strict(obj) {
  return new Proxy(obj, STRICT);
}

/** Parse JSON text into the values above. */
/** JSON as Python's json reads it. A key given twice is refused, as the
 *  audit tool's loader refuses it; with lastWins, the last one is kept, as
 *  a bare json.loads keeps it (what the tool uses inside signed blobs). */
export function parse(text, { lastWins = false } = {}) {
  let i = 0;
  const ws = () => { while (i < text.length && " \t\n\r".includes(text[i])) i++; };
  const fail = (what) => { throw new JsonError(`${what} at character ${i}`); };
  const value = () => {
    ws();
    const c = text[i];
    if (c === "{") {
      i++;
      const out = Object.create(null);
      const seen = new Set();
      ws();
      if (text[i] === "}") { i++; return strict(out); }
      for (;;) {
        ws();
        if (text[i] !== '"') fail("expected a key");
        const k = string();
        if (seen.has(k) && !lastWins) fail(`duplicate key ${JSON.stringify(k)}`);
        seen.add(k);
        ws();
        if (text[i] !== ":") fail("expected ':'");
        i++;
        out[k] = value();
        ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "}") { i++; return strict(out); }
        fail("expected ',' or '}'");
      }
    }
    if (c === "[") {
      i++;
      const out = [];
      ws();
      if (text[i] === "]") { i++; return out; }
      for (;;) {
        out.push(value());
        ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "]") { i++; return out; }
        fail("expected ',' or ']'");
      }
    }
    if (c === '"') return string();
    if (text.startsWith("true", i)) { i += 4; return true; }
    if (text.startsWith("false", i)) { i += 5; return false; }
    if (text.startsWith("null", i)) { i += 4; return null; }
    const m = /^-?(?:0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/.exec(text.slice(i, i + 400));
    if (!m) fail("unexpected character");
    i += m[0].length;
    if (m[1] === undefined && m[2] === undefined) {
      const n = Number(m[0]);
      return Number.isSafeInteger(n) ? (Object.is(n, -0) ? 0 : n) : new PyNum(true, BigInt(m[0]).toString());
    }
    const f = new PyNum(false, m[0]);
    if (!Number.isFinite(f.value)) fail("a number out of range");
    return f;
  };
  const string = () => {
    i++;
    let out = "";
    for (;;) {
      const c = text[i];
      if (c === undefined) fail("unterminated string");
      if (c === '"') { i++; return out; }
      if (c === "\\") {
        const e = text[i + 1];
        const map = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
        if (e in map) { out += map[e]; i += 2; continue; }
        if (e === "u") {
          const hex = text.slice(i + 2, i + 6);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail("bad \\u escape");
          out += String.fromCharCode(parseInt(hex, 16));
          i += 6;
          continue;
        }
        fail("bad escape");
      }
      if (c.charCodeAt(0) < 0x20) fail("control character in a string");
      out += c;
      i++;
    }
  };
  const v = value();
  ws();
  if (i !== text.length) fail("trailing data after the JSON value");
  return v;
}

// ---------------------------------------------------------------- writing (Python's json.dumps)

const SHORT = { '"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\b": "\\b", "\f": "\\f" };

function pyStr(s, ascii = true) {
  let out = '"';
  for (let k = 0; k < s.length; k++) {
    const ch = s[k];
    const code = s.charCodeAt(k);
    if (SHORT[ch] !== undefined) out += SHORT[ch];
    else if (code < 0x20 || (ascii && code > 0x7e)) out += "\\u" + code.toString(16).padStart(4, "0");
    else out += ch;
  }
  return out + '"';
}

/** Python's repr of a float. */
export function pyFloat(x) {
  if (!Number.isFinite(x)) throw new JsonError("not a finite number");
  if (x === 0) return Object.is(x, -0) ? "-0.0" : "0.0";
  let text = String(x);                                   // shortest round trip, as Python's repr
  let sign = "";
  if (text.startsWith("-")) { sign = "-"; text = text.slice(1); }
  const [mant, expPart] = text.split("e");
  const exp = expPart === undefined ? 0 : parseInt(expPart, 10);
  const dot = mant.indexOf(".");
  const intLen = dot === -1 ? mant.length : dot;
  let digits = mant.replace(".", "");
  const lead = digits.length - digits.replace(/^0+/, "").length;
  digits = digits.slice(lead).replace(/0+$/, "");
  const e10 = intLen - 1 - lead + exp;
  if (e10 >= -4 && e10 < 16) {
    if (e10 < 0) return `${sign}0.${"0".repeat(-e10 - 1)}${digits}`;
    const whole = digits.slice(0, e10 + 1).padEnd(e10 + 1, "0");
    const frac = digits.slice(e10 + 1);
    return `${sign}${whole}.${frac || "0"}`;
  }
  const m = digits.length > 1 ? `${digits[0]}.${digits.slice(1)}` : digits;
  return `${sign}${m}e${e10 < 0 ? "-" : "+"}${String(Math.abs(e10)).padStart(2, "0")}`;
}

function byCodePoint(a, b) {
  const x = Array.from(a), y = Array.from(b);
  for (let k = 0; k < Math.min(x.length, y.length); k++) {
    const d = x[k].codePointAt(0) - y[k].codePointAt(0);
    if (d !== 0) return d;
  }
  return x.length - y.length;
}

function write(v, ascii) {
  if (v === null || v === undefined) return "null";
  if (v === true) return "true";
  if (v === false) return "false";
  if (typeof v === "number") {
    if (!Number.isInteger(v)) return pyFloat(v);           // a float computed here
    return String(v);
  }
  if (v instanceof PyNum) return v.int ? v.text : pyFloat(v.value);
  if (typeof v === "string") return pyStr(v, ascii);
  if (Array.isArray(v)) return "[" + v.map((x) => write(x, ascii)).join(",") + "]";
  const keys = Object.keys(v).sort(byCodePoint);
  return "{" + keys.map((k) => pyStr(k, ascii) + ":" + write(v[k], ascii)).join(",") + "}";
}

/** Python's canonical text: sorted keys, no spaces, ASCII. */
export function canonical(v) {
  return write(v, true);
}

/** Python's json.dumps(v, ensure_ascii=False) of a string (JCS strings). */
export function pyStrUnicode(s) {
  return pyStr(s, false);
}

// ---------------------------------------------------------------- Python's comparisons

export function isNum(v) {
  return typeof v === "number" || v instanceof PyNum;
}

/** isinstance(v, int) for a JSON value (bool is not an int here: Python's
 *  json never makes one, and a bool in its place is a different value). */
export function isInt(v) {
  return (typeof v === "number" && Number.isInteger(v)) || (v instanceof PyNum && v.int);
}

export function numValue(v) {
  if (typeof v === "number") return v;
  if (v instanceof PyNum) return v.value;
  return NaN;
}

function bigOf(v) {
  if (typeof v === "number" && Number.isInteger(v)) return BigInt(v);
  if (v instanceof PyNum && v.int) return BigInt(v.text);
  return null;
}

/** Python's ==: numbers by value (1 == 1.0, True == 1), containers element
 *  by element, None == None. */
export function eq(a, b) {
  if (a === undefined) a = null;
  if (b === undefined) b = null;
  if (typeof a === "boolean" && isNum(b)) a = a ? 1 : 0;
  if (typeof b === "boolean" && isNum(a)) b = b ? 1 : 0;
  if (isNum(a) && isNum(b)) {
    const x = bigOf(a), y = bigOf(b);
    if (x !== null && y !== null) return x === y;
    return numValue(a) === numValue(b);
  }
  if (a === null || b === null) return a === b;
  if (typeof a !== typeof b) return false;
  if (typeof a !== "object") return a === b;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) return a.length === b.length && a.every((x, k) => eq(x, b[k]));
  const ka = Object.keys(a), kb = Object.keys(b);
  if (ka.length !== kb.length) return false;
  return ka.every((k) => Object.prototype.hasOwnProperty.call(b, k) && eq(a[k], b[k]));
}

/** Python's str() of a value, for messages: ints as digits, None as None. */
export function show(v) {
  if (v === null || v === undefined) return "None";
  if (v instanceof PyNum) return v.int ? v.text : pyFloat(v.value);
  if (typeof v === "number") return Number.isInteger(v) ? String(v) : pyFloat(v);
  if (v === true) return "True";
  if (v === false) return "False";
  if (typeof v === "string") return v;
  return canonical(v);
}

/** d.get(k) for a parsed object (undefined -> null). */
export function get(d, k) {
  if (d === null || d === undefined || typeof d !== "object" || Array.isArray(d)) return null;
  return Object.prototype.hasOwnProperty.call(d, k) ? d[k] : null;
}

/** A plain JS number from an int value (ids, sizes, timestamps). */
export function int(v) {
  if (typeof v === "number") return v;
  if (v instanceof PyNum) return v.value;
  return v;
}

/** Python's bool(v) for a JSON value: empty containers, "", 0, 0.0 and None
 *  are false. */
export function truthy(v) {
  if (v === null || v === undefined || v === false) return false;
  if (v === true) return true;
  if (typeof v === "string") return v.length > 0;
  if (typeof v === "number") return v !== 0;
  if (v instanceof PyNum) return v.value !== 0;
  if (Array.isArray(v)) return v.length > 0;
  return Object.keys(v).length > 0;
}

/** Python's d[k]: a missing key, or a value that cannot be indexed so, is an
 *  error (what the audit tool reports as a malformed file). */
export function at(d, k) {
  if (Array.isArray(d)) {
    if (!Number.isInteger(k)) throw new TypeError("list indices must be integers");
    const i = k < 0 ? d.length + k : k;
    if (i < 0 || i >= d.length) throw new RangeError("list index out of range");
    return d[i];
  }
  if (d === null || typeof d !== "object" || d instanceof PyNum) throw new TypeError(`cannot read ${String(k)} of ${show(d)}`);
  if (!Object.prototype.hasOwnProperty.call(d, k)) throw new KeyMissing(k);
  return d[k];
}

/** Python's d.get(k), on a value that must be a dict. */
export function pget(d, k) {
  if (d === null || typeof d !== "object" || Array.isArray(d) || d instanceof PyNum) {
    throw new TypeError(`${show(d)} has no attribute 'get'`);
  }
  return get(d, k);
}

/** A key for a Python dict or set: 1, 1.0 and True are one key. */
export function pyKey(v) {
  if (typeof v === "string") return "s" + v;
  if (v === null) return "N";
  if (typeof v === "boolean") return "n" + (v ? 1 : 0);
  if (v instanceof PyNum) {
    if (v.int) return "n" + v.text;
    return Number.isInteger(v.value) ? "n" + BigInt(v.value).toString() : "n" + String(v.value);
  }
  if (typeof v === "number") return "n" + (Number.isInteger(v) ? BigInt(v).toString() : String(v));
  throw new TypeError("unhashable type");
}
