# Tamper-evident audit log

Every change made through Provenza is written to the audit log
(`ai_audit_logs`). This document describes how that log is protected and
how anyone can check it without trusting the Provenza server.

## What it guarantees

| Layer | Protects against | Does not protect against |
|-------|------------------|--------------------------|
| **Append-only trigger** in PostgreSQL | application bugs, SQL injection through the app, an operator "fixing" a record by hand: `UPDATE` is refused always, `DELETE`/`TRUNCATE` unless the transaction sets `provenza.allow_purge` (only `scripts/delete_org.py` does) | a superuser, who can switch the trigger off. On an installation made with `install.sh` the services run as a role that does not own the tables, and the table owner (the migrations' role) cannot switch the triggers off either ([database roles](self-hosting.md#database-roles)); with the Docker Compose files everything runs as the superuser |
| **Hash chain** per organization | silent changes: altering, removing or reordering one record breaks every link after it, and **Verify whole log** reports where | someone who rewrites the record *and* recomputes every hash after it |
| **Signed checkpoints** (Merkle root, Ed25519 + ML-DSA-65) | that, too - once a checkpoint is kept outside the server. Any later checkpoint must be provably an extension of it (consistency proof); a rewritten history cannot produce one | records written after the last checkpoint you kept; a compromised server signing a *different* history for someone who never saw the old checkpoint |

In short: keep a checkpoint somewhere the server cannot reach (download it,
email it to the auditor, commit it to a repository). From then on, nobody -
including whoever runs the server - can change or delete what it covers
without being caught by `tools/provenza_audit.py`.

## Records and the chain

Each organization has its own chain. A record gets the next sequence
number `seq` (1, 2, 3, ...) and

```
record_hash = hex(SHA-256(canonical(payload)))
payload = {
  "v": 1,
  "org_id": 7,
  "seq": 42,
  "prev_hash": "<record_hash of seq 41, or 64 zeros for seq 1>",
  "created_at": "2026-10-05T09:15:02.123456Z",
  "actor_user_id": 3,            // null for system actions
  "entity_type": "policy",
  "entity_id": 12,               // may be null
  "action": "approved",
  "metadata": { ... }            // the record's details, may be null
}
```

`canonical()` is the same form Provenza uses for every signed payload
(docs/agent-signing.md): `json.dumps(payload, sort_keys=True,
separators=(",", ":"))` - keys sorted at every level, no whitespace,
non-ASCII escaped as `\uXXXX`.

Metadata is normalized before it is stored so it hashes the same after a
round trip through PostgreSQL JSONB: integral floats become integers,
NaN/Infinity become strings, values JSON cannot encode become their text.

Appends of one organization are serialized by a transaction-level advisory
lock; `(org_id, seq)` is unique. Existing records were chained by the
migration in the order they were written.

## Merkle tree and checkpoints

The record hashes, in `seq` order, are the leaves of a Merkle tree with the
hashing of RFC 9162 (Certificate Transparency v2):

```
leaf = SHA-256(0x00 || record_hash bytes)
node = SHA-256(0x01 || left || right)
```

A **checkpoint** is the server's signature over

```json
{"algorithm":"ed25519+ml-dsa-65","issued_at":"2026-10-05T09:20:00.000000Z",
 "key_fingerprint":"SHA256:...","org_id":7,"root_hash":"<hex>",
 "tree_size":42,"type":"provenza.audit.checkpoint","v":1}
```

(canonical form, signed as is). Each organization has its own audit key,
created with its first checkpoint and kept by the server encrypted with
`ENCRYPTION_KEY` (`scripts/rotate_encryption_key.py` re-encrypts it with
everything else). It is Ed25519 plus ML-DSA-65 (FIPS 204) when the server's
`cryptography` is 48 or newer - both signatures must verify. Its
fingerprint is SHA-256 over the raw Ed25519 key followed by the ML-DSA key,
like agent keys. Organizations whose logs were signed before
per-organization keys existed keep the server-wide key until they rotate.

Celery beat signs a checkpoint every 5 minutes for each log that grew;
admins can also press **Sign now**. Checkpoints are append-only too.

## Changing the audit key

A key change is the one moment a forged history could be slipped in, so it
needs two independent things, and verifiers require both:

1. **The old key consents.** The change ends with a *handover*: a statement
   naming the old and the new fingerprint and the log position
   (`tree_size`, `root_hash`), signed by the old key and countersigned by
   the new one (append-only table `audit_key_handovers`).
2. **The new fingerprint is published outside Provenza** - to the auditor,
   a repository, the company site - and confirmed from there. A stolen old
   key could sign a handover to the thief's key; it cannot also make the
   thief's fingerprint appear where the organization publishes its own.

How it runs (Audit Log -> Integrity -> Audit key, or the API):

| Step | Who | API |
|------|-----|-----|
| Propose: a new key pair is created, its fingerprint shown and announced | an admin | `POST /audit-logs/keys/rotations` |
| Publish the fingerprint outside Provenza | the organization | - |
| Approve, **typing the fingerprint as found where it was published** | `AUDIT_KEY_ROTATION_QUORUM` distinct active admins (default 2, the proposer counts) | `POST .../{id}/approve` |
| Wait for the announcement period | `AUDIT_KEY_ROTATION_NOTICE_HOURS` (default 24) | - |
| Hand over: the old key signs a last checkpoint and the handover, checkpoints switch to the new key | any admin, or the scheduler | `POST .../{id}/complete` |
| Cancel at any point before | any single admin | `POST .../{id}/cancel` |

Only the organization's active admins at the moment of the proposal may
approve (promoting or creating an admin afterwards does not help reach the
quorum), and only while they are still active admins; a proposal is refused
when the organization has fewer active admins than the quorum. every step
is in the audit log and sent to channels subscribed to
`audit_key_rotation`. The old key's private half stays encrypted in the
database (old checkpoints carry their public keys and keep verifying) but is
never used again.

A key whose old half is lost (e.g. `ENCRYPTION_KEY` lost) cannot be handed
over; that is a reset of trust - verifiers must pin the new fingerprint from
scratch - and is deliberately not offered as a button.

## An audit key held outside the server

A [module](modules.md) can hold the audit key in a KMS or an HSM, which signs
but never gives the key out. A copy of the server or of its database is then
not a copy of the audit key. Whoever controls the running server can still ask
for signatures while they do; they cannot take the key with them.

Moving to such a key, from one to another, or back to a key held here is an
ordinary [key change](#changing-the-audit-key): quorum, published fingerprint,
announcement period, handover. `GET /audit-logs/keys` names the holder in
`current.held_by`.

**What it signs.** Checkpoints, handovers, and one certificate. Agent
Manifests, their revocations and TRACE records are signed by a **documents
key**, which the server holds and the audit key certifies when it takes over.
So stopping an agent revokes its manifests at once even when the KMS does not
answer, and the KMS signs only short statements (under 2 KB).

**The certificate** travels with what the documents key signed
(`key.certificate` in the revocation list and the TRACE export,
`key_certificate` beside a manifest, `documents_key` in `GET /audit-logs/keys`):
the canonical statement below, the audit key's signatures over it and its
public keys.

```json
{"audit_algorithm":"ed25519+ml-dsa-65","audit_key_fingerprint":"SHA256:...",
 "documents_algorithm":"ed25519+ml-dsa-65","documents_key_fingerprint":"SHA256:...",
 "issued_at":"2026-12-24T09:00:00.000000Z","org_id":7,"type":"provenza.audit.documents_key","v":1}
```

`tools/provenza_audit.py` and the [offline page](offline-verifier.md) check it:
you still trust one fingerprint, the audit key's. The `agent-manifest` SDK does
not know the certificate: check it first (`provenza_audit.py revocations`
does), then give the SDK the documents key.

**When the holder does not answer** nothing is signed by the audit key:
checkpoints stop (the log goes on, and the scheduler signs all of it once the
holder answers) and requests that need a signature get
`503 audit.signer_unavailable`. If the outside key is lost for good, it cannot
sign its handover: see the reset of trust above.

## Proofs

**Inclusion proof** - `GET /audit-logs/{id}/proof`, or **Proof → Download
proof** on the Audit Log page. It holds the record itself, so it is for those
who read the audit log: administrators, approvers, auditors and compliance
officers. Checkpoints and consistency proofs hold no record and are open to
every user of the organization.

```json
{
  "format": "provenza.audit.proof/1",
  "record": {"id": 913, "payload": {...}, "canonical": "<exact text>", "record_hash": "<hex>"},
  "leaf_index": 41,
  "tree_size": 57,
  "inclusion_path": ["<hex>", "..."],
  "checkpoint": {"org_id": 7, "tree_size": 57, "root_hash": "...", "statement": "...",
                 "signature": "...", "pq_signature": "...", "public_key": "...",
                 "pq_public_key": "...", "key_fingerprint": "SHA256:...", "algorithm": "...",
                 "issued_at": "..."}
}
```

It shows one record is in the signed log without revealing any other
record.

**Consistency proof** - `GET /audit-logs/consistency?from_size=N[&to_size=M]`:
the checkpoint of `N` records, a later one (the latest by default) and the
RFC 9162 consistency path between them.

## Verifying offline

`tools/provenza_audit.py` needs only Python and `cryptography`, does not
contact the server and shares no code with it.
Without Python, the [offline verifier](offline-verifier.md) page checks
records, checkpoints and consistency proofs in a browser, with their Sigstore
Rekor publications; time-stamps stay with the command line.

```bash
# a record is in the log, signed by the audit key you expect
python tools/provenza_audit.py verify proof.json --fingerprint SHA256:...

# a checkpoint on its own
python tools/provenza_audit.py checkpoint checkpoint.json --fingerprint SHA256:...

# today's log extends the checkpoint you saved last month
python tools/provenza_audit.py consistency consistency.json --pinned saved-checkpoint.json

# ... and that checkpoint was published in Sigstore Rekor (see Publication)
python tools/provenza_audit.py consistency consistency.json --pinned saved-checkpoint.json --require-rekor

# a signed policy release (GET /policy-releases/{id}): the quorum's passkeys signed exactly it
python tools/provenza_audit.py release release.json --passkey SHA256:...

# an approved action's receipt, with the approver's passkey
python tools/provenza_audit.py receipt receipt.json --approver-passkey SHA256:...
```

Exit status 0 = verified, 1 = not verified, 2 = bad input. Take the
fingerprint from a checkpoint you saved earlier or got through another
channel - not from the file you are checking. `--fingerprint` can be given
several times.

After a key change, proofs and consistency files carry the handovers
(`key_handovers`). A fingerprint you pass with `--fingerprint` is trusted
directly. History that crosses the change - a consistency proof from a
checkpoint signed by the old key, or a proof checked against your old pin -
is accepted only if a chain of valid handovers leads from the key you
trusted to the new one **and** you pass the new fingerprint with
`--fingerprint`, confirmed where it was published. A key handed over twice
(a fork) is always refused:

```bash
python tools/provenza_audit.py consistency consistency.json \
    --pinned checkpoint-before-rotation.json --fingerprint SHA256:<new, as published>
```

### When verification fails after a rotation

Look at the trust chain before the signatures. The tool prints it first:
which fingerprints you trust and where each came from (`--fingerprint`,
the pinned file), the handovers linking them, and the key the file names.
The usual causes, in order:

1. the pinned fingerprint is outdated or came from the file itself rather
   than an independent source;
2. the new fingerprint was not passed, or differs from the published one
   (a typo, a different organization's key);
3. the file lacks the handovers (an old export) - download it again;
4. only then: a signature that does not verify, i.e. a forged file.

**Audit Log → Integrity** does the same in the browser: pin the key once
("Pin this key in this browser"), and after a change it says whether the
old key handed over to the current one.

The Audit Log page runs the same checks in the browser (record hash,
inclusion path, both signatures, fingerprint) when you press **Check**.

## Time-stamps (RFC 3161)

A checkpoint signed by the server's own key shows what the log was, but not
independently *when*. Set a Time-Stamp Authority under **Audit log → Time-stamps**
(for example FreeTSA, DigiCert, or your own TSA). Every checkpoint is then
time-stamped there: the TSA signs the SHA-256 of the checkpoint's statement
together with the time. Only that hash leaves the server, never the log.

- Before the settings are saved, the TSA is asked once and its answer verified
  against the certificate or CA you gave. A configuration that cannot
  time-stamp is refused.
- A background job stamps new checkpoints a couple of minutes after they are
  signed, oldest first. A TSA that fails is shown with its error and retried.
- Every token is verified before it is kept: the status is granted, the
  imprint is our hash, the nonce is ours, and the CMS signature verifies.
  The signer must be a time-stamping certificate (EKU timeStamping,
  critical), valid at the stamped time, and chain to your trust anchor.
  Tokens are append-only, like the checkpoints.
- Checkpoints carry their tokens (`timestamps`) in `GET /audit-logs/checkpoints`
  and in both ends of `GET /audit-logs/consistency`.

What this adds: a checkpoint with its token is a third party's signed
statement that this exact state of the log existed then. Nobody can backdate
a checkpoint, not even with the audit key.

What it does not add: the TSA keeps no history for you. If someone restores
the database to an older state, the tokens issued after it disappear with
the rows. The rewrite is caught by whoever kept a copy. **Download
checkpoints regularly** (Audit log → Time-stamps → Download) and keep them
outside the server; later, check that the log still extends them:

```sh
python tools/provenza_audit.py checkpoint checkpoint-1-420.json --tsa-ca tsa.pem
python tools/provenza_audit.py consistency consistency.json --pinned checkpoint-1-420.json --tsa-ca tsa.pem
```

`--tsa-ca` makes the time-stamps a requirement and verifies them with
`tools/rfc3161.py`, a standalone copy of the server's verifier kept identical
by a test.

## Publication

A checkpoint you kept proves what the log was. **Publication** keeps a copy
for you, automatically, where the server cannot rewrite it: every interval
(1 hour by default, from 5 minutes to 24 hours) the latest checkpoint is
published, if the log grew since the last one.

| Target | Default | What leaves the server |
|---|---|---|
| **Sigstore Rekor** (`rekor.sigstore.dev`), a public append-only transparency log | on | the SHA-256 of the checkpoint's statement, a signature over it and the publishing key |
| **An S3 bucket with Object Lock** (Amazon S3, or an S3-compatible store: MinIO, Backblaze B2, Wasabi, Ceph) | off until set up | the signed checkpoint itself, one object per checkpoint, locked |

Each target is outbound traffic to the host it names. **Audit Log → Integrity** lists
them with their host, the last publication and the last error, and switches
each one off (`GET`/`PUT /audit-logs/publication`, `POST
/audit-logs/publication/run` to publish now).

**The publishing key.** Rekor does not take the audit key's Ed25519 + ML-DSA-65
signatures, so each organization has a publishing key (ECDSA P-256), made with
its first publication and never replaced through the API. It signs only what
is sent to Rekor and says nothing about the log's contents - the checkpoint
is signed by the audit key as always. Its fingerprint is on **Audit Log →
Integrity**; anyone can list the organization's entries in Rekor by that key.

**What is checked.** Rekor's answer is kept only if the entry is exactly the
one sent and its *signed entry timestamp* verifies with the log's key: for
`rekor.sigstore.dev`, the key Sigstore distributes (built in, log ID
`c0d23d6a…`); for another Rekor instance, the key the administrator gave.
A failure is shown with its error and retried every 5 minutes. Publications
are append-only, and every checkpoint lists its own (`publications`) in
`GET /audit-logs/checkpoints` and in both ends of `GET /audit-logs/consistency`,
with the full receipt: the entry, its index and integrated time.

**S3 with Object Lock.** Each checkpoint becomes one object,
`<prefix>org-<id>/checkpoint-<tree size>.json` - the signed checkpoint as
`GET /audit-logs/checkpoints` returns it, so `tools/provenza_audit.py
checkpoint` verifies it as is - written with
`x-amz-object-lock-mode: COMPLIANCE` and a retain-until date the
administrator chooses (1 to 3650 days, 365 by default). In compliance mode
nobody, not the bucket's owner and not the account's root user, can delete
or overwrite the object, or shorten its lock, before that date. After each
write Provenza reads the lock back; a bucket without Object Lock, or a store
that ignores it, is refused rather than trusted.

- The bucket needs **Object Lock** switched on (which needs versioning).
- The access key needs, on the prefix: `s3:PutObject`,
  `s3:PutObjectRetention`, `s3:GetObject` and `s3:GetObjectRetention`.
  Nothing else; in particular not `s3:DeleteObject` or
  `s3:BypassGovernanceRetention`.
- Requests are signed with AWS Signature Version 4: the secret key never
  leaves the server, and it is kept encrypted with `ENCRYPTION_KEY`.
- Amazon S3 is addressed as `<bucket>.s3.<region>.amazonaws.com`; another
  endpoint path-style (`<endpoint>/<bucket>/<key>`). An endpoint must use
  HTTPS unless it is on your own network (`OUTBOUND_PRIVATE_ALLOWLIST`).
- Saving the settings writes a small test object, locked for one day, and
  reads its lock back: settings that cannot publish are not saved
  (`PUT /audit-logs/publication/s3`).
- Locked objects are billed until their lock ends: one small JSON file per
  publication, at most one per interval.

**Checking a publication offline.** `tools/provenza_audit.py` checks the
Rekor entries a checkpoint carries without contacting Rekor or the server:
the entry is a `hashedrekord` of exactly that checkpoint's statement, the
publishing key signed that statement, and the entry's signed entry timestamp
verifies with the log's key - the key Sigstore distributes is built into the
tool, a key of another Rekor instance is given with `--rekor-key`. An entry
that does not verify fails the check; one from a log the tool has no key for
is named as not checked.

```sh
# the checkpoint was public in Rekor at the time it names
python tools/provenza_audit.py checkpoint checkpoint.json --require-rekor \
    --publishing-key SHA256:<from Audit Log -> Integrity>

# today's log extends the checkpoint published then
python tools/provenza_audit.py consistency consistency.json --pinned saved-checkpoint.json --require-rekor
```

`--require-rekor` fails unless at least one entry verifies (for
`consistency`, on the older checkpoint: the newer one may not be published
yet). `--publishing-key` pins the organization's publishing key; with it, a
history published under another key is refused, and the key's entries in
Rekor list every checkpoint the organization published. The S3 copy is the
checkpoint itself: download the object and run `checkpoint` on it.

**What it adds.** A rewritten history can no longer be shown to extend a
checkpoint published before the rewrite, and the published copy - with
Rekor's time, or locked in your bucket - is out of the server's reach:
whoever keeps the server cannot quietly undo it.

## Watching the log from another machine

Every check above proves something when someone runs it. `watch` runs it
for you: on a machine that is not the Provenza server, on a schedule, it
keeps the last checkpoint it verified and raises an alert when the server's
log stops agreeing with it.

Each run checks that:

1. the newest checkpoint **extends the one it pinned** - nothing in the
   history it saw was changed or removed, and the log was not rolled back to
   fewer records;
2. it is signed by an audit key **you confirmed**. After a key change the
   monitor checks the handover, then waits: it raises an alert until you run
   it once with `--fingerprint NEW`, the new fingerprint as the organization
   published it;
3. the newest **published** checkpoint is part of the same history, its
   Rekor receipts verify, and the public log holds the same entry at that
   index (looked up on `rekor.sigstore.dev`; without network the receipt is
   still checked offline and the run says so);
4. records do not wait unsigned, and Rekor does not fall silent, longer than
   `--max-age` (24 hours by default). Silence in Rekor is an alert once the
   monitor has seen a publication, or from the start with `--require-rekor`;
5. no [Agent Manifest revocation](agent-manifest.md#revocation) it saw ever
   leaves the list.

The pin advances only over a proven extension. Anything else is an
**ALERT**: exit status 1, the reasons on stdout, and with `--webhook` a POST
of `{"text": "..."}` (Slack-compatible).

**Setting it up.**

1. An administrator makes a key: **Settings → SIEM & OpenTelemetry → New
   key**, *What it reads*: **Audit log monitor**. It reads the checkpoints,
   consistency proofs and the revocation list, never a record, and can be
   revoked at any time (`POST /api/v1/export-keys/` with
   `"scope": "audit_monitor"`).
2. On the other machine, with Python 3 and `pip install cryptography`, copy
   `tools/provenza_audit.py` and put the key in a file only that user can read.
3. Run it once with the audit key's fingerprint, taken from where the
   organization published it, never from the server you are watching:

   ```bash
   python3 provenza_audit.py watch --server https://provenza.example.com \
       --key-file ~/.provenza-monitor-key --state ~/provenza-watch \
       --fingerprint SHA256:... --publishing-key SHA256:...
   ```

4. Then on a schedule, for example every 15 minutes with cron (cron mails
   the output of a run that fails):

   ```text
   */15 * * * * python3 /opt/provenza-watch/provenza_audit.py watch --server https://provenza.example.com --key-file /home/watch/.provenza-monitor-key --state /home/watch/provenza-watch --webhook https://hooks.example.com/...
   ```

The state directory holds the pinned checkpoint, the confirmed fingerprints
and the revocations seen (`provenza-watch.json`, readable by its owner
only). Keep it: a monitor that starts over pins whatever the server shows
then.

**What it cannot see.** It sees what the server shows it, and only the
checkpoints, not the records. A server that showed it one history and others
another would be caught by Rekor (one public log for everyone) and by
anyone else who keeps a checkpoint. A monitor that is down raises nothing:
run it where someone notices when it stops.

## If the audit key is compromised

The audit key is kept on the server, encrypted with `ENCRYPTION_KEY`. Whoever
gets a copy of its private half (from the server itself, or from a copy of the
database together with `ENCRYPTION_KEY`) can sign what only Provenza should:
checkpoints of a history that never existed, a key handover to a key of their
own, [Agent Manifests](agent-manifest.md) and TRACE Trust Records
([spec](pvp/spec.md#53-trace-export)).

A copy of the key does not give them:

- a change to a record that a checkpoint kept outside the server already
  covers: a later log must be provably an extension of that checkpoint, and
  that depends on the hashes, not on the key;
- their own fingerprint where the organization publishes its fingerprints,
  which a key change needs ([Changing the audit key](#changing-the-audit-key));
- a Rekor entry, a time-stamp or a locked S3 object dated before they had the
  key.

So two things matter: the earliest moment the key could have been copied
(below, **T**), and what was kept outside the server before T.

### What the organization does

1. **Find T**: the start of the intrusion, or the date of the leaked backup.
   When unsure, take the earlier date.
2. **Change the key** as described in [Changing the audit
   key](#changing-the-audit-key). The server still has the old key, so the old
   key signs the handover and the change runs as usual: the quorum approves,
   the announcement period passes. Where you publish the new
   fingerprint, also publish the old fingerprint and T, and say that the old
   key is not to be trusted from T on.
3. **If `ENCRYPTION_KEY` or a copy of the database leaked**, everything kept
   with it leaked too. Replace the secrets it protected (provider keys, the
   S3 access key and the others), then change `ENCRYPTION_KEY` with
   `scripts/rotate_encryption_key.py` (`deploy/README.md`).
4. **Tell your verifiers**: the old fingerprint, T, the new fingerprint, and
   where the new one is published.

### What a verifier does

- **Records before T.** Pin the latest checkpoint signed by the old key that
  was kept outside the server before T: one in Rekor with an integrated time
  before T, one locked in your S3 bucket before T, one with a TSA time-stamp
  before T, or one you downloaded yourself before T. Everything it covers can
  be trusted as before.
- **Records after that checkpoint, until the key change.** A checkpoint
  signed by the old key after T may be signed by someone else, so stop
  passing the old fingerprint with `--fingerprint`. The records written in
  this window are only as trustworthy as the server was at the time: no
  checkpoint you can trust covers them as they were then.
- **From the key change on.** Check today's log against the checkpoint you
  pinned, with the new fingerprint as published:

  ```bash
  python tools/provenza_audit.py consistency consistency.json \
      --pinned checkpoint-before-T.json --fingerprint SHA256:<new, as published>
  ```

  Accept it only if the tool says the newer checkpoint is signed by the new
  key (`signed by SHA256:<new> (key changed from SHA256:<old>)`). If it is
  still signed by the old key, the change has not happened yet, or the file
  is not one to trust. A file in which the old key is handed over to two
  different keys is refused.
- **Agent Manifests.** Remove the old key from `trusted_keys`. From then on a
  manifest signed by the old key no longer verifies, a real one included;
  the organization downloads it again and Provenza issues a new one signed by
  the new key.
  The old manifest is [revoked](agent-manifest.md#revocation) when the new
  one is issued, but a revocation list names only the manifests Provenza
  issued: one made with a copy of the old key is in no list, and keeps
  verifying for anyone who still trusts that key until it expires (at most
  90 days). Removing the old key is what protects.
- **TRACE Trust Records.** They are signed by the audit key too. Export them
  again after the change.
- **With an audit key [held outside the server](#an-audit-key-held-outside-the-server)**
  the server holds only the documents key, which signs the manifests,
  revocations and TRACE records. If that one may have been copied, change the
  audit key: the new one certifies a new documents key.

## Test vectors

`sdk/testdata/audit-vectors.json` holds public test vectors for everything on
this page: record proofs, checkpoints, consistency proofs, audit key changes,
RFC 3161 time-stamps and Rekor publications. Each case is a document, the
options a verifier is given and the verdict it must reach, with why. Write your
own verifier - in any language, from this page alone - and check it against
them; when it agrees on every case, you no longer depend on Provenza's tools
either.

```sh
python tools/audit_vectors.py --list                 # the cases, and why each passes or fails
python tools/audit_vectors.py                        # tools/provenza_audit.py over all of them
python tools/audit_vectors.py --exec "./my-verifier" # yours, with the same command line
```

With `--exec`, each case runs `PROGRAM COMMAND FILE [options]`, the command line
of `tools/provenza_audit.py`, and the exit status is the verdict (0 verified,
1 not verified). To read the file directly instead:

| Field | Meaning |
|---|---|
| `command` | what the document is: `verify` (a record's proof), `checkpoint`, `consistency` |
| `document` | the file a verifier is given, exactly as Provenza exports it |
| `args.fingerprint` | the audit keys you trust (`--fingerprint`) |
| `args.pinned` | an older checkpoint you saved earlier (`--pinned`) |
| `args.tsa_ca` | the Time-Stamp Authority you trust (`--tsa-ca`, PEM) |
| `args.rekor_key`, `args.require_rekor`, `args.publishing_key` | a Rekor log's key besides Sigstore's, whether a publication is required, the publishing keys you trust |
| `expect` | `verified` or `not_verified` |
| `why` | what the case is about; `reason`: part of what `tools/provenza_audit.py` prints |

Most cases are made from a seven-record log of an example organization; each
failing one changes one thing - a record, a hash of a path, half of a hybrid
signature, a handover, the time of a Rekor entry - or gives the verifier
options it must refuse (a key it was not told to trust, a second successor of
a key). One is real: a checkpoint of Provenza's own server published in the
public Sigstore Rekor, checked with the key Sigstore distributes. The
generator is `backend/scripts/audit_vectors.py`; `backend/tests/test_audit_vectors.py`
checks every case with the standalone tool and with the server's own code.

Proof of Authority, receipts and completeness reports have vectors of their
own, in the same format: `sdk/testdata/authority-vectors.json`
([proof-of-authority.md](proof-of-authority.md#samples-and-test-vectors)).

## Verifying on the server

**Verify whole log** (admin, `POST /audit-logs/verify`) recomputes every
record hash and link, the root of every checkpoint and every checkpoint
signature, and lists the problems it finds: `record_altered`,
`broken_link`, `sequence_gap`, `checkpoint_mismatch`,
`checkpoint_signature`, `checkpoint_beyond_log`, and for key changes
`handover_signature`, `handover_mismatch`, `handover_broken_chain`,
`checkpoint_unexpected_key` (a checkpoint signed by a key nobody handed
over to). The run itself is
recorded in the audit log.

## Operations

- **Deleting an organization** (`scripts/delete_org.py`) removes its audit
  log and checkpoints; it sets `provenza.allow_purge` for its own
  transaction only. Nothing else can delete audit records.
- **Raw inserts are not possible**: `seq`, `prev_hash` and `record_hash`
  are required, so records must be written through the application
  (`AuditService.log`). The demo seed no longer inserts audit records.
- **Stronger separation**: run the application as a database role that does
  not own `ai_audit_logs` (it needs only `SELECT` and `INSERT` on it), so
  even the application cannot switch the trigger off.
- **Cost**: proofs read all record hashes of the organization (32 bytes
  each) - fine for millions of records.
