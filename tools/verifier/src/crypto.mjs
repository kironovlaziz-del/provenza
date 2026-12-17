// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

// The cryptography the verifier needs, all in this file (no WebCrypto: it
// works the same in every browser, opened from disk, and in Node for the
// tests): SHA-256, Ed25519, ML-DSA-65 (FIPS 204), ECDSA P-256 and RSA
// PKCS#1 v1.5 for passkeys.

import { ed25519 } from "@noble/curves/ed25519.js";
import { p256 } from "@noble/curves/nist.js";
import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const enc = new TextEncoder();

export function utf8(s) {
  return enc.encode(s);
}

export function sha256(bytes) {
  return nobleSha256(typeof bytes === "string" ? utf8(bytes) : bytes);
}

export function hex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function fromHex(text) {
  if (typeof text !== "string" || text.length % 2 || !/^[0-9a-fA-F]*$/.test(text)) return null;
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(text.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** Python's base64.b64decode, as CPython's binascii reads it without
 *  validate=True: characters outside the alphabet are skipped, "=" counts
 *  only after two or more data characters of a group, and the input is
 *  good when it ends on a whole group or on a group finished by enough "=".
 *  Non-ASCII text is refused, as Python refuses it. null when it cannot be
 *  decoded. */
export function b64decode(text) {
  if (typeof text !== "string" || /[^\x00-\x7f]/.test(text)) return null;
  const out = [];
  let quad = 0, pads = 0, left = 0;
  for (const c of text) {
    if (c === "=") {
      if (quad >= 2) pads++;
      continue;
    }
    const v = B64.indexOf(c);
    if (v < 0) continue;
    pads = 0;
    if (quad === 0) { left = v; quad = 1; }
    else if (quad === 1) { out.push(((left << 2) | (v >> 4)) & 0xff); left = v & 0x0f; quad = 2; }
    else if (quad === 2) { out.push(((left << 4) | (v >> 2)) & 0xff); left = v & 0x03; quad = 3; }
    else { out.push(((left << 6) | v) & 0xff); quad = 0; }
  }
  if (quad !== 0 && quad + pads < 4) return null;      // "Incorrect padding"
  return new Uint8Array(out);
}

export function b64encode(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63];
    out += i + 1 < bytes.length ? B64[(n >> 6) & 63] : "=";
    out += i + 2 < bytes.length ? B64[n & 63] : "=";
  }
  return out;
}

/** urlsafe base64 without padding, as Python's _b64url_decode reads it. */
export function b64urlDecode(text) {
  if (typeof text !== "string") return null;
  const t = text.replace(/-/g, "+").replace(/_/g, "/");
  return b64decode(t + "=".repeat((4 - (t.length % 4)) % 4));
}

export function b64urlEncode(bytes) {
  return b64encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// ---------------------------------------------------------------- signatures

export function verifyEd25519(pubB64, sigB64, msg) {
  try {
    const pub = b64decode(pubB64), sig = b64decode(sigB64);
    if (!pub || !sig || pub.length !== 32 || sig.length !== 64) return false;
    // RFC 8032 as OpenSSL checks it (the Python tool's library)
    return ed25519.verify(sig, msg, pub, { zip215: false });
  } catch {
    return false;
  }
}

export function verifyMlDsa(pubB64, sigB64, msg) {
  try {
    const pub = b64decode(pubB64), sig = b64decode(sigB64);
    if (!pub || !sig) return false;
    return ml_dsa65.verify(sig, msg, pub);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- DER (SubjectPublicKeyInfo)

function derRead(buf, at) {
  const tag = buf[at];
  let len = buf[at + 1], off = at + 2;
  if (len === undefined) throw new Error("DER: truncated");
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error("DER: length");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[off + i];
    off += n;
  }
  if (off + len > buf.length) throw new Error("DER: truncated");
  return { tag, start: off, end: off + len };
}

function derChildren(buf, node) {
  const out = [];
  for (let at = node.start; at < node.end;) {
    const c = derRead(buf, at);
    out.push(c);
    at = c.end;
  }
  return out;
}

const OID_EC = "2a8648ce3d0201", OID_P256 = "2a8648ce3d030107", OID_ED25519 = "2b6570", OID_RSA = "2a864886f70d010101";

/** {kind: "p256"|"ed25519"|"rsa", ...} from a DER SubjectPublicKeyInfo. */
export function parseSpki(der) {
  const top = derRead(der, 0);
  if (top.tag !== 0x30 || top.end !== der.length) throw new Error("not a SubjectPublicKeyInfo");
  const [alg, bits] = derChildren(der, top);
  const algParts = derChildren(der, alg);
  const oid = hex(der.slice(algParts[0].start, algParts[0].end));
  if (bits.tag !== 0x03 || der[bits.start] !== 0) throw new Error("bad key bits");
  const key = der.slice(bits.start + 1, bits.end);
  if (oid === OID_EC) {
    const curve = algParts[1] && hex(der.slice(algParts[1].start, algParts[1].end));
    if (curve !== OID_P256) throw new Error("not a P-256 key");
    return { kind: "p256", point: key };
  }
  if (oid === OID_ED25519) return { kind: "ed25519", raw: key };
  if (oid === OID_RSA) {
    const seq = derRead(key, 0);
    const [n, e] = derChildren(key, seq);
    return { kind: "rsa", n: bigFrom(key.slice(n.start, n.end)), e: bigFrom(key.slice(e.start, e.end)),
             size: (n.end - n.start) - (key[n.start] === 0 ? 1 : 0) };
  }
  throw new Error("unsupported key type");
}

function bigFrom(bytes) {
  return bytes.length ? BigInt("0x" + hex(bytes)) : 0n;
}

function modPow(b, e, m) {
  let r = 1n;
  b %= m;
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
}

const SHA256_DIGEST_INFO = fromHex("3031300d060960864801650304020105000420");

function verifyRsaPkcs1Sha256(key, sig, msg) {
  if (sig.length !== key.size) return false;
  const m = modPow(bigFrom(sig), key.e, key.n);
  const em = fromHex(m.toString(16).padStart(key.size * 2, "0"));
  const t = concat(SHA256_DIGEST_INFO, sha256(msg));
  if (key.size < t.length + 11) return false;
  const want = concat(new Uint8Array([0, 1]), new Uint8Array(key.size - t.length - 3).fill(0xff),
    new Uint8Array([0]), t);
  return equalBytes(em, want);
}

/** A passkey's signature (COSE alg -7 ES256, -8 EdDSA, -257 RS256) over msg. */
export function verifyPasskeySig(alg, spkiB64, sig, msg) {
  const der = b64decode(spkiB64);
  if (!der) return false;
  let key;
  try {
    key = parseSpki(der);
  } catch {
    return false;
  }
  try {
    if (alg === -7 && key.kind === "p256") {
      return p256.verify(sig, msg, key.point, { prehash: true, format: "der", lowS: false });
    }
    if (alg === -8 && key.kind === "ed25519") return ed25519.verify(sig, msg, key.raw, { zip215: false });
    if (alg === -257 && key.kind === "rsa") return verifyRsaPkcs1Sha256(key, sig, msg);
  } catch {
    return false;
  }
  return false;
}

/** ECDSA P-256 (SHA-256) with a PEM public key - Rekor's and a publishing key. */
export function pemToDer(pem) {
  if (typeof pem !== "string") return null;
  const body = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  return b64decode(body);
}

export function verifyP256Der(spkiDer, sig, msg) {
  try {
    const key = parseSpki(spkiDer);
    if (key.kind !== "p256") return false;
    return p256.verify(sig, msg, key.point, { prehash: true, format: "der", lowS: false });
  } catch {
    return false;
  }
}

export function randomBytes(n) {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}
