# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
The private halves of an organization's audit and documents keys - the only
module that touches them. Everything they sign goes through here:

  checkpoints, key handovers, the documents key's certificate
                                     the audit key (audit_proofs.py, audit_keys.py)
  Agent Manifests, their revocations, TRACE Trust Records
                                     audit_proofs.documents_key(): the audit key
                                     itself, or a key it certified

A caller hands over the exact bytes to sign and gets raw signature bytes
back; it never sees key material. Ed25519 and ML-DSA-65 are separate calls
because a COSE_Sign has each signer sign different bytes.

An audit key can be held outside the server, by a module (docs/modules.md): a
KMS or an HSM that signs but does not give the key out. The row then has no
private half; it names the module (held_by) and the module's own reference to
the key (held_ref). What comes back is checked against the public key before it
is used, and a key that does not answer in time raises SignerUnavailable.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import secrets
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple, Union

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.core import agent_signing as sig
from app.core.crypto import decrypt_secret, encrypt_secret
from app.models.audit_log import AuditDocumentsKey, AuditSigningKey

log = logging.getLogger(__name__)

OUTSIDE_TIMEOUT = 10.0   # seconds one signature of an outside key may take
PROBE_TYPE = "provenza.audit.key_probe"

AnyKey = Union[AuditSigningKey, AuditDocumentsKey]

# private keys by fingerprint, decrypted once per process
_ED: Dict[str, Ed25519PrivateKey] = {}
_PQ: Dict[str, Any] = {}


class SignerUnavailable(RuntimeError):
    """The key held outside the server gave no valid signature."""


@dataclass(frozen=True)
class OutsideKey:
    """An audit key a module holds: its public halves (base64, as everywhere),
    the module's name and the module's own reference to the key."""
    held_by: str
    held_ref: str
    public_key: str
    pq_public_key: Optional[str] = None


def _pair() -> Dict[str, Any]:
    """A fresh pair: Ed25519, plus ML-DSA-65 when available."""
    priv, pub = sig.generate_keypair()
    pq_seed = pq_pub = None
    if sig.pq_available():
        pq_seed, pq_pub = sig.generate_pq_keypair()
    return dict(algorithm=sig.scheme_of(pq_pub), public_key=pub, pq_public_key=pq_pub,
                private_key_enc=encrypt_secret(priv), pq_seed_enc=encrypt_secret(pq_seed) if pq_seed else None,
                fingerprint=sig.key_fingerprint(pub, pq_pub))


def create(org_id: int) -> AuditSigningKey:
    """A fresh audit key held here, not yet added to a session."""
    return AuditSigningKey(org_id=org_id, active=True, **_pair())


def create_documents(org_id: int, audit_key_id: int) -> AuditDocumentsKey:
    """A fresh documents key, not yet certified nor added to a session."""
    return AuditDocumentsKey(org_id=org_id, audit_key_id=audit_key_id, **_pair())


async def adopt(org_id: int, outside: OutsideKey) -> AuditSigningKey:
    """A key held outside as an audit key, not yet added to a session. Raises
    ValueError for a public key that is not one, SignerUnavailable when its
    holder does not sign with it."""
    pub = sig.normalize_public_key(outside.public_key)
    pq = sig.normalize_pq_public_key(outside.pq_public_key) if outside.pq_public_key else None
    key = AuditSigningKey(org_id=org_id, algorithm=sig.scheme_of(pq), public_key=pub, pq_public_key=pq, active=True,
                          held_by=outside.held_by, held_ref=outside.held_ref, fingerprint=sig.key_fingerprint(pub, pq))
    await sign_payload(key, {"type": PROBE_TYPE, "org_id": int(org_id), "nonce": secrets.token_hex(16)})
    return key


async def _outside(key: AuditSigningKey, algorithm: str, data: bytes) -> bytes:
    from app.core import modules

    try:
        signer = modules.audit_signer(key.held_by)
        signature = await asyncio.wait_for(getattr(signer, f"sign_{algorithm}")(key.held_ref, data), OUTSIDE_TIMEOUT)
        if algorithm == "ed25519":
            Ed25519PublicKey.from_public_bytes(base64.b64decode(key.public_key)).verify(signature, data)
        else:
            sig._mldsa().MLDSA65PublicKey.from_public_bytes(base64.b64decode(key.pq_public_key)).verify(signature, data)
    except Exception as exc:  # noqa: BLE001 - whatever went wrong there, there is no signature
        log.error("audit key %s, held by %s: no valid %s signature: %s", key.fingerprint, key.held_by, algorithm,
                  str(exc) or type(exc).__name__)
        raise SignerUnavailable(f"the audit key held by {key.held_by} gave no valid signature") from exc
    return signature


async def sign_ed25519(key: AnyKey, data: bytes) -> bytes:
    if getattr(key, "held_by", None):
        return await _outside(key, "ed25519", data)
    if key.fingerprint not in _ED:
        _ED[key.fingerprint] = Ed25519PrivateKey.from_private_bytes(
            base64.b64decode(decrypt_secret(key.private_key_enc)))
    return _ED[key.fingerprint].sign(data)


async def sign_mldsa65(key: AnyKey, data: bytes) -> Optional[bytes]:
    """None when the key has no ML-DSA-65 half."""
    if not key.pq_public_key:
        return None
    if getattr(key, "held_by", None):
        return await _outside(key, "mldsa65", data)
    if key.fingerprint not in _PQ:
        _PQ[key.fingerprint] = sig._mldsa().MLDSA65PrivateKey.from_seed_bytes(
            base64.b64decode(decrypt_secret(key.pq_seed_enc)))
    return _PQ[key.fingerprint].sign(data)


async def sign_payload(key: AnyKey, payload: Dict[str, Any]) -> Tuple[str, Optional[str]]:
    """Both signatures (base64) over the canonical bytes of a payload."""
    data = sig.canonical_bytes(payload)
    ed, pq = await sign_ed25519(key, data), await sign_mldsa65(key, data)
    return base64.b64encode(ed).decode(), base64.b64encode(pq).decode() if pq else None
