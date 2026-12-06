# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
.github/scripts/release_signature_files.py: the release's SLSA provenance
bundle becomes PREFIX.sigstore.json and PREFIX.intoto.jsonl, and only a
bundle that signs the published files does.
"""

import base64
import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / ".github" / "scripts" / "release_signature_files.py"
SLSA = "https://slsa.dev/provenance/v1"


def _bundle(subjects: dict, predicate_type: str = SLSA) -> dict:
    st = {"_type": "https://in-toto.io/Statement/v1", "predicateType": predicate_type,
          "subject": [{"name": n, "digest": {"sha256": d}} for n, d in subjects.items()], "predicate": {}}
    payload = base64.b64encode(json.dumps(st).encode()).decode()
    return {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {"certificate": {"rawBytes": "AAAA"}},
            "dsseEnvelope": {"payload": payload, "payloadType": "application/vnd.in-toto+json",
                             "signatures": [{"sig": "c2ln"}]}}


def _run(tmp_path: Path, lines: list, sums: dict = None):
    bundles = tmp_path / "attestation.jsonl"
    bundles.write_text("".join(json.dumps(b) + "\n" for b in lines))
    args = [sys.executable, str(SCRIPT), str(bundles), str(tmp_path / "provenza-v9.9.9")]
    if sums is not None:
        (tmp_path / "SHA256SUMS").write_text("".join(f"{d}  {n}\n" for n, d in sums.items()))
        args.append(str(tmp_path / "SHA256SUMS"))
    return subprocess.run(args, capture_output=True, text=True, timeout=30)


FILES = {"provenza-v9.9.9.tar.gz": "a" * 64, "release.json": "b" * 64}


def test_the_provenance_bundle_becomes_two_release_files(tmp_path):
    good = _bundle({**FILES, "SHA256SUMS": "c" * 64})
    sbom = _bundle({"provenza-v9.9.9.tar.gz": "a" * 64}, "https://spdx.dev/Document/v2.3")
    out = _run(tmp_path, [sbom, good])
    assert out.returncode == 0, out.stderr
    assert json.loads((tmp_path / "provenza-v9.9.9.sigstore.json").read_text()) == good
    lines = (tmp_path / "provenza-v9.9.9.intoto.jsonl").read_text().splitlines()
    assert len(lines) == 1 and json.loads(lines[0]) == good["dsseEnvelope"]
    assert "signed: provenza-v9.9.9.tar.gz sha256:" + "a" * 64 in out.stdout


def test_gh_attestation_download_lines_and_a_rerun_pick_the_published_files(tmp_path):
    rerun = _bundle({"provenza-v9.9.9.tar.gz": "a" * 64, "release.json": "e" * 64})   # another release.json
    good = _bundle(FILES)
    out = _run(tmp_path, [{"bundle": rerun}, {"bundle": good}], sums=FILES)
    assert out.returncode == 0, out.stderr
    assert json.loads((tmp_path / "provenza-v9.9.9.sigstore.json").read_text()) == good


def test_none_or_two_matching_bundles_write_nothing(tmp_path):
    out = _run(tmp_path, [_bundle(FILES, "https://spdx.dev/Document/v2.3")])
    assert out.returncode == 1 and "found 0" in out.stderr
    out = _run(tmp_path, [_bundle(FILES), _bundle(FILES)], sums=FILES)
    assert out.returncode == 1 and "found 2" in out.stderr
    assert not (tmp_path / "provenza-v9.9.9.sigstore.json").exists()
