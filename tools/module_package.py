#!/usr/bin/env python3
# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Pack a Provenza module into one file that `provenza module add` installs
(docs/modules.md, "Packages"). Standard library only.

    python tools/module_package.py WHEEL [--deps DIR] [--console DIR] [--add FILE ...] [--out DIR]

  WHEEL       the module's wheel: it names the package, its version and, by its
              entry points, its modules
  --deps      wheels it needs beyond what Provenza already has
  --console   its console sections (a directory with an index.ts)
  --add       files for people: a licence, a README

The same input gives the same file, byte for byte, with the same Python and zlib.
Sign it with an Ed25519 key:

    openssl pkeyutl -sign -rawin -inkey key.pem -in FILE -out FILE.sig
"""

import argparse
import configparser
import email
import gzip
import hashlib
import io
import re
import sys
import tarfile
import zipfile
from pathlib import Path

FORMAT = 1
NAME = re.compile(r"[a-z][a-z0-9-]{0,49}")
VERSION = re.compile(r"[0-9][0-9A-Za-z.+]{0,39}")
MODULE = re.compile(r"[a-z][a-z0-9_]{0,30}")      # backend/app/core/modules.py
FILE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._+-]*")
SKIP = {"node_modules", "__pycache__", ".next"}


def describe(wheel: Path) -> dict:
    """The package's name, version and modules, as its wheel says."""
    with zipfile.ZipFile(wheel) as z:
        def read(name):
            found = [n for n in z.namelist() if re.fullmatch(rf"[^/]+\.dist-info/{name}", n)]
            return z.read(found[0]).decode() if found else ""
        meta = email.message_from_string(read("METADATA"))
        points = configparser.ConfigParser(delimiters=("=",))
        points.optionxform = str
        points.read_string(read("entry_points.txt"))
    name = re.sub(r"[-_.]+", "-", meta["Name"] or "").lower()
    version = meta["Version"] or ""
    modules = sorted(points["provenza.modules"]) if points.has_section("provenza.modules") else []
    if not NAME.fullmatch(name) or not VERSION.fullmatch(version):
        raise ValueError(f"not a name and version for a package: {name!r} {version!r}")
    if not modules or not all(MODULE.fullmatch(m) for m in modules):
        raise ValueError(f"{wheel.name} announces no module (entry points of the group provenza.modules)")
    return {"format": str(FORMAT), "name": name, "version": version, "modules": ",".join(modules)}


def contents(wheel: Path, deps: Path | None, console: Path | None, extra: list[Path]) -> dict[str, bytes]:
    about = describe(wheel)
    files = {"PACKAGE": "".join(f"{k}={v}\n" for k, v in about.items()).encode(),
             f"python/{wheel.name}": wheel.read_bytes()}
    for f in sorted(deps.iterdir()) if deps else []:
        if f.suffix != ".whl":
            raise ValueError(f"{f} is not a wheel")
        files[f"python/deps/{f.name}"] = f.read_bytes()
    if console:
        if not (console / "index.ts").is_file():
            raise ValueError(f"{console} has no index.ts")
        for f in sorted(console.rglob("*")):
            rel = f.relative_to(console)
            if f.is_symlink():
                raise ValueError(f"{f} is a symbolic link")
            if f.is_file() and not SKIP & set(rel.parts):
                files[f"console/{rel.as_posix()}"] = f.read_bytes()
    for f in extra:
        files.setdefault(f.name, f.read_bytes())
    for name in files:
        if not all(FILE.fullmatch(part) for part in name.split("/")):
            raise ValueError(f"not a file name for a package: {name}")
    return files


def pack(wheel: Path, deps: Path | None = None, console: Path | None = None, extra: list[Path] = (),
         out: Path = Path(".")) -> Path:
    about = describe(wheel)
    files = contents(wheel, deps, console, list(extra))
    top = f"{about['name']}-{about['version']}"
    tar = io.BytesIO()
    with tarfile.open(fileobj=tar, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for name in sorted(files):
            info = tarfile.TarInfo(f"{top}/{name}")
            info.size, info.mode = len(files[name]), 0o644
            t.addfile(info, io.BytesIO(files[name]))
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{top}.tar.gz"
    with open(path, "wb") as f, gzip.GzipFile(filename="", fileobj=f, mode="wb", mtime=0) as z:
        z.write(tar.getvalue())
    return path


def main() -> int:
    p = argparse.ArgumentParser(description="Pack a Provenza module (docs/modules.md, Packages).")
    p.add_argument("wheel", type=Path)
    p.add_argument("--deps", type=Path)
    p.add_argument("--console", type=Path)
    p.add_argument("--add", type=Path, action="append", default=[], metavar="FILE")
    p.add_argument("--out", type=Path, default=Path("."))
    a = p.parse_args()
    try:
        path = pack(a.wheel, a.deps, a.console, a.add, a.out)
    except (OSError, ValueError, zipfile.BadZipFile, configparser.Error) as e:
        print(f"module_package: {e}", file=sys.stderr)
        return 1
    print(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
