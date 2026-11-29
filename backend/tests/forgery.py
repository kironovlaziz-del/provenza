# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Forgeries of a Proof of Authority, as someone holding the file would make
them with keys of their own (tests/test_authority_forgery.py,
tests/test_authority_vectors.py). Each returns a changed copy.
"""

import base64
import copy
import hashlib
import json

from cryptography.hazmat.primitives import serialization

from tests.webauthn_helpers import SoftAuthenticator, b64url

RELEASE_TYPE = "provenza.policy.release"


def canonical(v) -> bytes:
    return json.dumps(v, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha(v) -> str:
    return hashlib.sha256(canonical(v)).hexdigest()


def spki(device: SoftAuthenticator) -> str:
    return base64.b64encode(device.key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()


def passkey_fp(spki_b64: str) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(spki_b64)).digest()).decode().rstrip("=")


def resign_first_release(doc, claimed_fp=None, admins=("1",), quorum=None, rp_id=None):
    """The file's only release, made again: the same bundle (the evidence
    names its hash), a manifest that lists the forger's passkey for the
    administrators, and their signatures with it (made on the relying party
    `rp_id`, when given, instead of the test one). `claimed_fp`: the
    fingerprint the manifest claims for that passkey (a lie, when it is
    someone else's); `quorum`: the manifest's quorum."""
    doc = copy.deepcopy(doc)
    assert len(doc["releases"]) == 1, "a file whose named release is the first"
    d = doc["releases"][0]
    device = SoftAuthenticator()
    key = {"alg": -7, "public_key": spki(device), "fingerprint": claimed_fp or passkey_fp(spki(device))}
    manifest = d["manifest"]
    for uid in admins:
        manifest["signers"][uid] = {**manifest["signers"].get(uid, {}), "role": "admin",
                                    "passkeys": {device.id: dict(key)}}
    if quorum is not None:
        manifest["quorum"] = quorum
    d["release"]["manifest"]["sha256"] = sha(manifest)
    bundle, rel = d["bundle"], d["release"]
    issued = d["signatures"][0]["statement"]["issued_at"]
    d["signatures"] = []
    for uid in admins:
        st = {"type": RELEASE_TYPE, "v": 1, "org_id": bundle["org_id"], "user_id": int(uid),
              "release": rel["number"], "bundle": {"version": bundle["version"], "sha256": rel["bundle"]["sha256"]},
              "manifest": {"version": manifest["version"], "sha256": rel["manifest"]["sha256"]},
              "not_after": bundle["not_after"], "issued_at": issued}
        d["signatures"].append({"user_id": int(uid), "credential_id": device.id, "statement": st,
                                "assertion": device.get(b64url(hashlib.sha256(canonical(st)).digest()),
                                                        **({"rp_id": rp_id} if rp_id else {}))})
    return doc


def unsign_hop(doc, tools=None):
    """The incoming delegation hop with its signature taken off - and, with
    `tools`, the tools it passes on rewritten."""
    doc = copy.deepcopy(doc)
    hop = doc["delegation"]["hops"][-1]
    hop["signed_by"] = None
    if tools is not None:
        hop["signed_payload"]["delegated_tools"] = tools
    hop["signed_payload"] = None if tools is None else hop["signed_payload"]
    return doc
