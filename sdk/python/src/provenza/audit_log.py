# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
A local, signed, hash-chained audit log (JSON Lines) - what an agent keeps
when there is no server (standalone mode), and where a connected agent
writes a gap: an action that ran but that the server did not record.

Each line is one entry:

    {"v": 1, "seq": n, "prev_hash": <hash of entry n-1, or 64 zeros>,
     "ts": <unix seconds>, "agent": <name>,
     "status": "recorded" | "denied" | "unchecked" | "unavailable" | "unrecorded",
     "tool": ..., "action_type": ..., "input_sha256": ..., "output_sha256": ...,
     "duration_ms": ..., "reason": ..., "check_id": ...,
     "signature": <Ed25519 over the canonical entry without signature/pq_signature/hash>,
     "pq_signature": <ML-DSA-65, hybrid keys>, "hash": <SHA-256 of the canonical entry with signatures>}

status says what happened to the call:

    recorded     standalone mode: the call ran; no policy was checked
    denied       standalone mode: refused, the tool is not in allowed_tools; it did not run
    unchecked    connected mode, fail open: the server was unreachable, so the call ran unchecked
    unavailable  connected mode, fail closed: the server was unreachable, so the call did not run
    unrecorded   connected mode: the server checked and allowed the call (check_id), it ran,
                 but recording it on the server failed

Only hashes of inputs and outputs are written, never the content. Change,
drop or reorder a line and verify() names it. Like any log the agent writes
itself, it shows that it was not changed after the fact by someone without
the key - not that the agent wrote down everything it did.

From a shell: python -m provenza.audit_log PATH --agent NAME (the public key
from that agent's identity file) or --public-key KEY. It prints each problem
and exits 0 when the log is intact, 1 otherwise; an intact log is reported
with its number of entries, so an empty one does not pass for a full check.
"""

import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from provenza.crypto import Keys, canonical, content_hash

GENESIS = "0" * 64
_SIGNATURE_FIELDS = ("signature", "pq_signature", "hash")

try:  # POSIX: serialize appends between processes too
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None


def _signed_part(entry: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in entry.items() if k not in _SIGNATURE_FIELDS}


def _entry_hash(entry: Dict[str, Any]) -> str:
    return content_hash({k: v for k, v in entry.items() if k != "hash"})


class AuditLog:
    def __init__(self, path: Path, keys: Keys, agent: str):
        self.path, self.keys, self.agent = Path(path), keys, agent
        self._lock = threading.Lock()

    @staticmethod
    def _last(fd: int) -> Dict[str, Any]:
        """The last entry, read backwards from the end - O(entry), not O(log)."""
        end = os.lseek(fd, 0, os.SEEK_END)
        buf, pos = b"", end
        while pos > 0:
            step = min(4096, pos)
            pos -= step
            os.lseek(fd, pos, os.SEEK_SET)
            buf = os.read(fd, step) + buf
            lines = [x for x in buf.split(b"\n") if x.strip()]
            if len(lines) > 1 or (lines and pos == 0):
                return json.loads(lines[-1])
        return {"seq": 0, "hash": GENESIS}

    def append(self, **fields: Any) -> Dict[str, Any]:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self._lock:
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                prev = self._last(fd)
                entry = {"v": 1, "seq": prev["seq"] + 1, "prev_hash": prev["hash"], "ts": int(time.time()),
                         "agent": self.agent, **fields}
                sig, pq = self.keys.sign(_signed_part(entry))
                entry["signature"] = sig
                if pq:
                    entry["pq_signature"] = pq
                entry["hash"] = _entry_hash(entry)
                os.write(fd, canonical(entry) + b"\n")   # O_APPEND: lands at the end
                os.fsync(fd)
            finally:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
        return entry

    def entries(self) -> Iterator[Dict[str, Any]]:
        if not self.path.exists():
            return
        with open(self.path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    yield json.loads(line)


def verify(path: Path, public_key: str, pq_public_key: Optional[str] = None) -> List[str]:
    """Problems found in a log, by line; empty when every entry is signed by
    this key and the chain is unbroken."""
    import base64

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    problems: List[str] = []
    pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key))
    prev_hash, prev_seq = GENESIS, 0
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                problems.append(f"line {n}: not JSON")
                continue
            if entry.get("seq") != prev_seq + 1 or entry.get("prev_hash") != prev_hash:
                problems.append(f"line {n}: chain broken (an entry was removed, inserted or reordered)")
            if entry.get("hash") != _entry_hash(entry):
                problems.append(f"line {n}: hash does not match the entry (altered)")
            try:
                pub.verify(base64.b64decode(entry.get("signature", "")), canonical(_signed_part(entry)))
            except Exception:  # noqa: BLE001
                problems.append(f"line {n}: signature does not verify")
            if pq_public_key:
                from provenza.crypto import _mldsa

                try:
                    _mldsa().MLDSA65PublicKey.from_public_bytes(base64.b64decode(pq_public_key)).verify(
                        base64.b64decode(entry.get("pq_signature", "")), canonical(_signed_part(entry)))
                except Exception:  # noqa: BLE001
                    problems.append(f"line {n}: ML-DSA-65 signature does not verify")
            prev_hash, prev_seq = entry.get("hash", ""), entry.get("seq", prev_seq + 1)
    return problems


def main(argv: Optional[List[str]] = None) -> int:
    """python -m provenza.audit_log: verify() from a shell."""
    import argparse

    from provenza import identity as ids
    from provenza.errors import ProvenzaConfigError

    p = argparse.ArgumentParser(prog="python -m provenza.audit_log",
                                description="Verify a local audit log: its chain, hashes and signatures. Prints "
                                            "each problem; exits 0 when the log is intact, 1 otherwise.")
    p.add_argument("path", metavar="PATH", type=Path, help="the log, e.g. ~/.config/provenza/agents/NAME.audit.jsonl")
    key = p.add_mutually_exclusive_group(required=True)
    key.add_argument("--agent", metavar="NAME",
                     help="take the public key from this agent's identity file (~/.config/provenza/agents/NAME.json)")
    key.add_argument("--public-key", metavar="KEY", help="the agent's Ed25519 public key, base64")
    args = p.parse_args(argv)
    public_key, pq_public_key = args.public_key, None
    if args.agent is not None:
        identity_path = ids.default_path(args.agent)
        try:
            keys = ids.load(identity_path).keys
        except FileNotFoundError:
            print(f"no identity for agent {args.agent!r}: {identity_path} does not exist", file=sys.stderr)
            return 1
        except ProvenzaConfigError as exc:
            print(exc, file=sys.stderr)
            return 1
        public_key, pq_public_key = keys.public_key, keys.pq_public_key   # hybrid: ML-DSA-65 checked too
    try:
        problems = verify(args.path, public_key, pq_public_key)
    except OSError as exc:
        print(f"cannot read {args.path}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    except (AttributeError, TypeError, ValueError) as exc:   # not a key, or a line that is not an entry
        print(f"cannot verify {args.path}: {exc}", file=sys.stderr)
        return 1
    for problem in problems:
        print(problem)
    if problems:
        return 1
    with open(args.path, encoding="utf-8") as f:
        count = sum(1 for line in f if line.strip())
    print(f"{args.path}: intact ({count} {'entry' if count == 1 else 'entries'})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
