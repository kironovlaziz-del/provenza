# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
The private half of an organization's audit key - the only module that
touches it. Everything the key signs goes through the two functions here:

  checkpoints and key handovers      app/services/audit_proofs.py, audit_keys.py
  Agent Manifests                    app/services/agent_manifest.py
  Agent Manifest revocations         app/services/manifest_revocation.py
  TRACE Trust Records                app/pvp/trace.py

A caller hands over the exact bytes to sign and gets raw signature bytes
back; it never sees key material. That is what a key held outside the server
(a KMS or an HSM, which signs but does not give the key out) needs, and why
signing is async although a key held here signs in process.

Ed25519 and ML-DSA-65 are separate calls because a COSE_Sign has each signer
sign different bytes.
"""

from __future__ import annotations

import base64
from typing import Any, Dict, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.core import agent_signing as sig
from app.core.crypto import decrypt_secret, encrypt_secret
from app.models.audit_log import AuditSigningKey

# private keys by key id (they never change for an id), decrypted once per process
_ED: Dict[int, Ed25519PrivateKey] = {}
_PQ: Dict[int, Any] = {}


def create(org_id: int) -> AuditSigningKey:
    """A fresh audit key pair (Ed25519, plus ML-DSA-65 when available), not
    yet added to a session."""
    priv, pub = sig.generate_keypair()
    pq_seed = pq_pub = None
    if sig.pq_available():
        pq_seed, pq_pub = sig.generate_pq_keypair()
    return AuditSigningKey(
        org_id=org_id,
        algorithm=sig.scheme_of(pq_pub),
        public_key=pub,
        pq_public_key=pq_pub,
        private_key_enc=encrypt_secret(priv),
        pq_seed_enc=encrypt_secret(pq_seed) if pq_seed else None,
        fingerprint=sig.key_fingerprint(pub, pq_pub),
        active=True,
    )


async def sign_ed25519(key: AuditSigningKey, data: bytes) -> bytes:
    if key.id not in _ED:
        _ED[key.id] = Ed25519PrivateKey.from_private_bytes(base64.b64decode(decrypt_secret(key.private_key_enc)))
    return _ED[key.id].sign(data)


async def sign_mldsa65(key: AuditSigningKey, data: bytes) -> Optional[bytes]:
    """None when the key has no ML-DSA-65 half."""
    if not key.pq_public_key:
        return None
    if key.id not in _PQ:
        _PQ[key.id] = sig._mldsa().MLDSA65PrivateKey.from_seed_bytes(base64.b64decode(decrypt_secret(key.pq_seed_enc)))
    return _PQ[key.id].sign(data)


async def sign_payload(key: AuditSigningKey, payload: Dict[str, Any]) -> Tuple[str, Optional[str]]:
    """Both signatures (base64) over the canonical bytes of a payload."""
    data = sig.canonical_bytes(payload)
    ed, pq = await sign_ed25519(key, data), await sign_mldsa65(key, data)
    return base64.b64encode(ed).decode(), base64.b64encode(pq).decode() if pq else None
