#!/usr/bin/env python3
"""Writes a release's build provenance as two files for the GitHub release.

    release_signature_files.py BUNDLES PREFIX [SHA256SUMS]

BUNDLES holds Sigstore bundles, one JSON object per line: the file
actions/attest-build-provenance writes (its bundle-path output) or the one
`gh attestation download` writes. The SLSA provenance bundle among them is
written as

    PREFIX.sigstore.json   the Sigstore bundle as it is
                           (gh attestation verify FILE --bundle PREFIX.sigstore.json)
    PREFIX.intoto.jsonl    its DSSE envelope, one line: the signed in-toto
                           statement, the form supply-chain tools look for on
                           a release (OpenSSF Scorecard's Signed-Releases)

With SHA256SUMS (the release's own), only a bundle that signs every file it
lists, with those hashes, counts: a workflow run again for the same tag
leaves a second provenance for the same archive, and this picks the one
that belongs to the published files. Exactly one bundle must remain;
anything else is an error, so a release never gets a signature file for the
wrong thing.
"""
import base64
import json
import sys

SLSA = "https://slsa.dev/provenance/v1"


def bundles(text: str):
    for line in text.splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        # `gh attestation download` may wrap the bundle with its metadata
        if "dsseEnvelope" not in obj and isinstance(obj.get("bundle"), dict):
            obj = obj["bundle"]
        yield obj


def statement(bundle: dict) -> dict:
    env = bundle.get("dsseEnvelope") or {}
    if env.get("payloadType") != "application/vnd.in-toto+json":
        return {}
    return json.loads(base64.b64decode(env["payload"]))


def sums(path: str) -> dict:
    want = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                digest, name = line.split(None, 1)
                want[name.strip().lstrip("*")] = digest
    return want


def covers(st: dict, want: dict) -> bool:
    have = {s.get("name"): s.get("digest", {}).get("sha256") for s in st.get("subject", [])}
    return all(have.get(name) == digest for name, digest in want.items())


def main() -> int:
    if len(sys.argv) not in (3, 4):
        print(__doc__, file=sys.stderr)
        return 2
    path, prefix = sys.argv[1], sys.argv[2]
    want = sums(sys.argv[3]) if len(sys.argv) == 4 else {}
    with open(path, encoding="utf-8") as f:
        found = [(b, s) for b in bundles(f.read()) for s in [statement(b)]
                 if s.get("predicateType") == SLSA and covers(s, want)]
    if len(found) == 0 or len(found) > 1:
        print(f"{path}: expected one SLSA provenance bundle, found {len(found)}", file=sys.stderr)
        return 1
    bundle, st = found[0]
    with open(prefix + ".sigstore.json", "w", encoding="utf-8") as f:
        json.dump(bundle, f, separators=(",", ":"))
        f.write("\n")
    with open(prefix + ".intoto.jsonl", "w", encoding="utf-8") as f:
        json.dump(bundle["dsseEnvelope"], f, separators=(",", ":"))
        f.write("\n")
    for s in st.get("subject", []):
        print(f"signed: {s.get('name')} sha256:{s.get('digest', {}).get('sha256')}")
    print(f"wrote {prefix}.sigstore.json and {prefix}.intoto.jsonl")
    return 0


if __name__ == "__main__":
    sys.exit(main())
