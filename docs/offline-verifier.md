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
| Incident bundle | [Incident bundle](incident-bundle.md) | `provenza_audit.py incident` |
| Stop receipt | [Kill switch](kill-switch.md#the-stop-receipt) | `provenza_audit.py stop` |
| Stop check (is it still stopped?) | [Kill switch](kill-switch.md#checking-that-a-stop-still-holds) | `provenza_audit.py stop-check` |
| Signed policy release | `GET /api/v1/policy-releases/{id}` | `provenza_audit.py release` |
| Agent Manifest revocation list | `GET /api/v1/agent-manifests/revocations` | `provenza_audit.py revocations` |
| Compliance report | Compliance → the report → *Download report file* (`GET /api/v1/compliance/reports/{id}/file`) | `provenza_audit.py report` |
| TRACE trust record | `GET /api/v1/pvp/receipts/{action_id}/trace`, `/pvp/chains/{id}/trace` | `provenza_audit.py trace` |
| Audit log record, checkpoint, consistency proof - with their Sigstore Rekor publications | [Audit log](audit-proofs.md) | `provenza_audit.py verify`, `checkpoint`, `consistency` |

The page finds out by itself what kind of file it was given. One check stays
with the command line: a checkpoint's RFC 3161 time-stamps, which need the
time-stamping authority's certificate (`provenza_audit.py checkpoint
--tsa-ca`); the page says when a checkpoint carries some it did not check.
Writing a revocation list out for `FileCRL` (`revocations --crl`) and the
`watch` monitor are command-line tools too.

A compliance report's file proves that the report is what the server evaluated
on that date and was not changed since: the audit log holds the SHA-256 printed
on it. It does not prove that the organization complies.

An incident bundle is shown as the command line shows it: what was proven,
then a timeline in which every line says who vouches for it - the signed
audit log, a person's passkey, the agent's own key, an enforcement point's
key, or only the server.

## The verdict

- **VERIFIED** - the file is exactly as it was signed, and every signature in
  it checks out.
- **VERIFIED, WITH GAPS** - everything signed checks out, but some links rest
  on the server's word (a stop no enforcement point acknowledged, a delegation
  chain without its binding statement); the page lists them under *Not
  proven*. Tick *Fail unless every link is proven* to treat them as failures,
  as `--require-all` / `--require-full` does.
- **NOT VERIFIED** - something does not hold: the file was changed, or it is
  not what it says. The page says which check failed. When the only thing
  that fails is that a key you trust did not sign it, the page says that
  instead, with the trust chain: compare the fingerprint you entered with the
  organization's first - a wrong or outdated one is the usual cause.
- **CANNOT CHECK** - not a file the page can read.

Under *What was checked* are the same lines `provenza_audit.py` prints.

## What you trust

A signature proves the file was not changed since a key signed it. Whose key
it was comes from outside the file, so the page asks for it under *What you
trust*:

- **Audit key fingerprints** - the organization's audit key (**Audit Log →
  Integrity**, or where it published it). Without one the page says who signed was
  not checked.
- **Passkey fingerprints** - administrators' or approvers' passkeys you trust,
  from the people themselves.
- **The agent's key fingerprint** - to check the agent signed with its own key.
- **Your nonce** - for a stop check: the nonce you asked with, so the answers
  cannot be older than your question.
- **The publishing key fingerprints** - the key that publishes the
  organization's checkpoints in Sigstore Rekor (its Audit Log page). The
  public Sigstore log's own key is built into the page, as into the tool.
- **A checkpoint you saved earlier** - for a consistency proof: the proof must
  extend exactly your copy, so the server cannot pick the older end.
- **Another Rekor log's key** (PEM) - only for an organization that runs its
  own Rekor log.

A fingerprint is `SHA256:` followed by 43 characters; the page and
`provenza_audit.py` take it with or without the `SHA256:`. A field the file's
kind does not use (a nonce for an audit record, say) changes nothing; the page
names it under *Notes* rather than let it look checked.

These are the `--fingerprint`, `--passkey` / `--approver-passkey`,
`--agent-fingerprint`, `--nonce`, `--publishing-key`, `--pinned` and
`--rekor-key` of `provenza_audit.py`. *Fail unless every link is proven* is
their `--require-full`, `--require-all` and `--require-rekor`.

## Getting the page

Every release carries the page, built in the release job from the tag's
sources and signed with the rest of the release ([Releases](releases.md)):

```text
https://github.com/kironovlaziz-del/provenza/releases/latest/download/provenza-verify.html
```

Take it from there yourself rather than from the person whose evidence you
are checking: the page is code your browser runs, and a page that came with
the evidence could say anything. To see that it is the one the release
signed:

```bash
gh attestation verify provenza-verify.html -R kironovlaziz-del/provenza \
  --signer-workflow kironovlaziz-del/provenza/.github/workflows/release-build.yml
```

Save it and open it from disk (`file://`); it needs no web server. The same
page is also in the repository, at
[`tools/verifier/dist/provenza-verify.html`](../tools/verifier/dist/provenza-verify.html).

To see that the page is what its sources build:

```bash
cd tools/verifier
npm ci --ignore-scripts
npm run build          # writes dist/provenza-verify.html
git diff --exit-code dist/
```

The build is reproducible: the same sources and the same locked dependencies
give the same bytes. CI rebuilds the page on every pull request and fails if
it differs from the one committed, and the release job refuses to publish a
page that differs from the one committed at the tag.

## Why it can be trusted

- **The same rules, written twice.** The page does not reuse
  `provenza_audit.py`; it is a separate JavaScript implementation of its
  checks. `backend/tests/test_offline_verifier.py` gives both the published
  samples, the [audit log test vectors](audit-proofs.md#test-vectors) (a real
  Sigstore Rekor entry among them), and stop receipts and checks, incident
  bundles, revocation lists and TRACE records made by a test server, and
  hundreds of altered copies of each (a changed character, number or flag, a key removed), and fails unless
  both give the same verdict on every one. JSON is hashed exactly as Python
  writes it, and a file with a key given twice is refused by both.
- **No network.** The page's Content Security Policy is
  `connect-src 'none'`, it holds no code that makes a request, and CI checks
  both. Everything is in the one file: no fonts, scripts or images from
  elsewhere.
- **Small, pinned cryptography.** Ed25519, ML-DSA-65, ECDSA P-256 (passkeys,
  Rekor) and SHA-256
  come from the [noble](https://paulmillr.com/noble/) libraries
  (`@noble/curves`, `@noble/hashes`, `@noble/post-quantum`), at exact versions
  in `package-lock.json`; RSA (for passkeys) is a few lines of the page's own.
  The page does not depend on the browser's WebCrypto, so it gives the same
  answer in every browser and from `file://`.

## Limits

- It checks what `provenza_audit.py` checks, no more: a VERIFIED page is the
  same claim as a VERIFIED line from the tool ([security model](security-model.md)).
- RFC 3161 time-stamps are left to `provenza_audit.py` (above).
- It is in English and Uzbek.
