# Offline verifier: one HTML page

`provenza-verify.html` checks a Provenza evidence file in the browser: open
the page, drop the file on it, read the verdict. It is one file with nothing
to install, it works without the internet, and the file you check never leaves
your computer. It runs the same checks as
[`tools/provenza_audit.py`](../tools/provenza_audit.py), for people who do not
run Python: an auditor, a customer, someone handed a receipt.

## What it checks

| File | Where it comes from | Same check as |
|---|---|---|
| Receipt of an agent's action | `GET /api/v1/pvp/receipts/{action_id}` | `provenza_audit.py receipt` |
| Proof of Authority | [Proof of Authority](proof-of-authority.md#get-one) | `provenza_audit.py authority` |
| Completeness report | [Completeness](proof-of-authority.md#completeness) | `provenza_audit.py completeness` |
| Stop receipt | [Kill switch](kill-switch.md#the-stop-receipt) | `provenza_audit.py stop` |
| Stop check (is it still stopped?) | [Kill switch](kill-switch.md#checking-that-a-stop-still-holds) | `provenza_audit.py stop-check` |
| Signed policy release | `GET /api/v1/policy-releases/{id}` | `provenza_audit.py release` |
| Audit log record, checkpoint, consistency proof | [Audit log](audit-proofs.md) | `provenza_audit.py verify`, `checkpoint`, `consistency` |

The page finds out by itself what kind of file it was given. Not on the page
yet - use `provenza_audit.py` for them: the [incident bundle](incident-bundle.md),
the Agent Manifest revocation list, TRACE exports, and a checkpoint's RFC 3161
time-stamps and Sigstore Rekor publications (the page checks the checkpoint's
signature and says that those were not checked).

## The verdict

- **VERIFIED** - the file is exactly as it was signed, and every signature in
  it checks out.
- **VERIFIED, WITH GAPS** - everything signed checks out, but some links rest
  on the server's word (a stop no enforcement point acknowledged, a delegation
  chain without its binding statement); the page lists them under *Not
  proven*. Tick *Fail unless every link is proven* to treat them as failures,
  as `--require-all` / `--require-full` does.
- **NOT VERIFIED** - something does not hold: the file was changed, or it is
  not what it says. The page says which check failed.
- **CANNOT CHECK** - not a file the page can read.

Under *What was checked* are the same lines `provenza_audit.py` prints.

## What you trust

A signature proves the file was not changed since a key signed it. Whose key
it was comes from outside the file, so the page asks for it under *What you
trust*:

- **Audit key fingerprints** - the organization's audit key (its Audit Log
  page, or where it published it). Without one the page says who signed was
  not checked.
- **Passkey fingerprints** - administrators' or approvers' passkeys you trust,
  from the people themselves.
- **The agent's key fingerprint** - to check the agent signed with its own key.
- **Your nonce** - for a stop check: the nonce you asked with, so the answers
  cannot be older than your question.

These are the `--fingerprint`, `--passkey` / `--approver-passkey`,
`--agent-fingerprint` and `--nonce` of `provenza_audit.py`.

## Getting the page

The page is [`tools/verifier/dist/provenza-verify.html`](../tools/verifier/dist/provenza-verify.html)
in this repository. Take it from the repository yourself, at a release tag,
rather than from the person whose evidence you are checking: the page is code
your browser runs, and a page that came with the evidence could say anything.
Save it and open it from disk (`file://`); it needs no web server.

To see that the page is what its sources build:

```bash
cd tools/verifier
npm ci
npm run build          # writes dist/provenza-verify.html
git diff --exit-code dist/
```

The build is reproducible: the same sources and the same locked dependencies
give the same bytes, and CI rebuilds the page on every pull request and fails
if it differs from the one committed.

## Why it can be trusted

- **The same rules, written twice.** The page does not reuse
  `provenza_audit.py`; it is a separate JavaScript implementation of its
  checks. `backend/tests/test_offline_verifier.py` gives both the published
  samples, the [audit log test vectors](audit-proofs.md#test-vectors), stop
  receipts and checks made by a test server, and hundreds of altered copies of
  each (a changed character, number or flag, a key removed), and fails unless
  both give the same verdict on every one. JSON is hashed exactly as Python
  writes it, and a file with a key given twice is refused by both.
- **No network.** The page's Content Security Policy is
  `connect-src 'none'`, it holds no code that makes a request, and CI checks
  both. Everything is in the one file: no fonts, scripts or images from
  elsewhere.
- **Small, pinned cryptography.** Ed25519, ML-DSA-65, ECDSA P-256 and SHA-256
  come from the [noble](https://paulmillr.com/noble/) libraries
  (`@noble/curves`, `@noble/hashes`, `@noble/post-quantum`), at exact versions
  in `package-lock.json`; RSA (for passkeys) is a few lines of the page's own.
  The page does not depend on the browser's WebCrypto, so it gives the same
  answer in every browser and from `file://`.

## Limits

- It checks what `provenza_audit.py` checks, no more: a VERIFIED page is the
  same claim as a VERIFIED line from the tool ([security model](security-model.md)).
- The kinds of file in [What it checks](#what-it-checks) only; the rest is
  still for `provenza_audit.py`.
- It is in English and Uzbek.
