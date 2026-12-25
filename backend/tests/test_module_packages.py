# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Module packages (docs/modules.md, "Packages"): what tools/module_package.py
makes, what the server's scripts take (deploy/scripts/lib.sh, open_package and
stage_package), and that a module holding an audit key stays. The whole way,
on a server, is in .github/workflows/quickstart.yml.
"""

import importlib.util
import io
import os
import shutil
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("module_package", ROOT / "tools" / "module_package.py")
module_package = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(module_package)

pytestmark = pytest.mark.skipif(not shutil.which("openssl") or not shutil.which("bash"), reason="needs bash and openssl")


def _wheel(where: Path, version="1.0.0", modules=("alpha", "beta"), name="Example_Pack") -> Path:
    where.mkdir(parents=True, exist_ok=True)
    path = where / f"example_pack-{version}-py3-none-any.whl"
    info = f"example_pack-{version}.dist-info"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("example_pack/__init__.py", "")
        z.writestr(f"{info}/METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
        z.writestr(f"{info}/entry_points.txt",
                   "[provenza.modules]\n" + "".join(f"{m} = example_pack:{m}\n" for m in modules) if modules else "")
    return path


def _key(where: Path, name: str) -> Path:
    key = where / f"{name}.key"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", key], check=True)
    subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", where / f"{name}.pem"], check=True)
    return key


def _sign(package: Path, key: Path) -> Path:
    subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", package,
                    "-out", f"{package}.sig"], check=True)
    return package


@pytest.fixture
def server(tmp_path):
    """A checkout's scripts with nothing installed, and a trusted publisher."""
    deploy = tmp_path / "server" / "deploy"
    (deploy / "scripts").mkdir(parents=True)
    shutil.copy(ROOT / "deploy/scripts/lib.sh", deploy / "scripts/lib.sh")
    (deploy / ".env").write_text("SECRET=a=b\nPROVENZA_MODULES=other\n")
    (deploy / ".modules/keys").mkdir(parents=True)
    key = _key(tmp_path, "publisher")
    shutil.copy(tmp_path / "publisher.pem", deploy / ".modules/keys/one.pem")

    def bash(script: str, *args) -> subprocess.CompletedProcess:
        return subprocess.run(["bash", "-c", f'set -euo pipefail; . "{deploy}/scripts/lib.sh"; STAGE=$(mktemp -d); {script}',
                               "-", *map(str, args)], capture_output=True, text=True, cwd=tmp_path,
                              env={**os.environ, "TMPDIR": str(tmp_path)})
    return bash, key, deploy


def test_the_same_input_gives_the_same_package(tmp_path):
    console, deps = tmp_path / "console", tmp_path / "deps"
    (console / "node_modules/x").mkdir(parents=True)
    (console / "node_modules/x/y.js").write_text("")
    (console / "index.ts").write_text("export const parts = [];")
    shutil.copy(_wheel(tmp_path / "w"), tmp_path / "w/dep-1-py3-none-any.whl")
    deps.mkdir()
    shutil.move(tmp_path / "w/dep-1-py3-none-any.whl", deps / "dep-1-py3-none-any.whl")
    a, b = [module_package.pack(_wheel(tmp_path / "w"), deps, console, [ROOT / "LICENSE"], tmp_path / d) for d in "ab"]
    os.utime(console / "index.ts", (0, 0))
    assert a.name == "example-pack-1.0.0.tar.gz" and a.read_bytes() == b.read_bytes()
    with tarfile.open(a) as t:
        assert t.getnames() == [f"example-pack-1.0.0/{n}" for n in (
            "LICENSE", "PACKAGE", "console/index.ts", "python/deps/dep-1-py3-none-any.whl",
            "python/example_pack-1.0.0-py3-none-any.whl")]
        assert t.extractfile("example-pack-1.0.0/PACKAGE").read() == \
            b"format=1\nname=example-pack\nversion=1.0.0\nmodules=alpha,beta\n"


@pytest.mark.parametrize("wheel", [{"modules": ()}, {"modules": ("Bad-Name",)}, {"name": "9x"}])
def test_what_cannot_be_packed(tmp_path, wheel):
    with pytest.raises(ValueError):
        module_package.pack(_wheel(tmp_path, **wheel), out=tmp_path)


OPEN = 'open_package "$1" "$STAGE/in"; echo "$PKG_NAME|$PKG_VERSION|$PKG_MODULES|$PKG_SIGNER"'


def test_only_a_trusted_publisher_s_unchanged_package_is_opened(server, tmp_path):
    bash, key, deploy = server
    package = _sign(module_package.pack(_wheel(tmp_path), out=tmp_path), key)
    r = bash(OPEN, package)
    assert r.returncode == 0, r.stderr
    assert r.stdout.startswith("example-pack|1.0.0|alpha,beta|SHA256:")

    good, signature = package.read_bytes(), Path(f"{package}.sig").read_bytes()
    for changed in (good + b"x", good[:200] + bytes([good[200] ^ 1]) + good[201:]):
        package.write_bytes(changed)
        r = bash(OPEN, package)
        assert r.returncode == 1 and "NOT signed by a publisher this server trusts" in r.stderr
    package.write_bytes(good)
    _sign(package, _key(tmp_path, "stranger"))
    assert "NOT signed" in bash(OPEN, package).stderr
    Path(f"{package}.sig").unlink()
    assert ".sig is missing" in bash(OPEN, package).stderr
    Path(f"{package}.sig").write_bytes(signature)
    (deploy / ".modules/keys/one.pem").unlink()
    assert "no publisher is trusted" in bash(OPEN, package).stderr


@pytest.mark.parametrize("entries,why", [
    ([("a-1/PACKAGE", None), ("a-1/python/x", "/etc/passwd")], "plain files only"),
    ([("a-1/PACKAGE", None), ("a-1/../../x", None)], "not allowed"),
    ([("/etc/x", None)], "not allowed"),
    ([("a-1/PACKAGE", None), ("b-1/x", None)], "one directory"),
    ([("a-1/PACKAGE", None)], "no Python package"),
    ([("a-1/x", None)], "no PACKAGE"),
])
def test_a_signed_file_is_still_only_what_a_package_is(server, tmp_path, entries, why):
    bash, key, _ = server
    path = tmp_path / "a.tar.gz"
    with tarfile.open(path, "w:gz") as t:
        for name, link in entries:
            info, body = tarfile.TarInfo(name), b"format=1\nname=a\nversion=1\nmodules=a\n"
            if link:
                info.type, info.linkname, body = tarfile.SYMTYPE, link, b""
            info.size = len(body)
            t.addfile(info, io.BytesIO(body))
    r = bash(OPEN, _sign(path, key))
    assert r.returncode == 1 and why in r.stderr, r.stderr


def test_a_newer_version_keeps_what_was_on(server, tmp_path):
    bash, key, deploy = server
    one = _sign(module_package.pack(_wheel(tmp_path / "1"), out=tmp_path), key)
    two = _sign(module_package.pack(_wheel(tmp_path / "2", "1.1.0", ("alpha", "beta", "gamma")), out=tmp_path), key)
    add = 'open_package "$1" "$STAGE/in"; stage_package "$STAGE" "${2:-}"; commit_packages "$STAGE" "$NEXT_MODULES"; env_get PROVENZA_MODULES'
    assert bash(add, one).stdout.strip() == "other,alpha,beta", "all of a new package"
    assert bash(add, one, "beta").stdout.strip() == "other,beta"
    assert bash(add, two).stdout.strip() == "other,beta", "a new module is not switched on by itself"
    assert (deploy / ".modules/packages/example-pack/PACKAGE").read_text().count("1.1.0") == 1
    r = bash('revert_packages; env_get PROVENZA_MODULES; package_get version "$MODULES_DIR/packages/example-pack"')
    assert r.stdout.split() == ["other,beta", "1.0.0"], r.stderr
    assert bash(add, two, "nope").returncode == 1
    assert (deploy / ".env").read_text() == "SECRET=a=b\nPROVENZA_MODULES=other,beta\n"


def test_the_console_sections_of_every_package_are_listed(tmp_path):
    front = tmp_path / "frontend"
    shutil.copytree(ROOT / "frontend/modules", front / "modules")
    script = ROOT / "deploy/scripts/module-console.sh"
    example = ROOT / "examples/module/console"
    subprocess.run([script, front, f"one={example}", f"two={example}"], check=True)
    text = (front / "modules/installed.ts").read_text()
    assert 'import { parts as one } from "./one";' in text and "= [...one, ...two];" in text
    assert (front / "modules/two/AgentNote.tsx").is_file()
    assert subprocess.run([script, front, f"../x={example}"], capture_output=True).returncode == 1


@pytest.mark.asyncio
async def test_a_module_that_holds_an_audit_key_is_in_use(db_session, org_and_users, monkeypatch):
    from contextlib import asynccontextmanager

    from app.core import database
    from app.models.audit_log import AuditSigningKey
    from scripts import modules_check

    @asynccontextmanager
    async def session():
        yield db_session

    monkeypatch.setattr(database, "AsyncSessionLocal", session)
    assert await modules_check.in_use(["alpha"]) == []
    db_session.add(AuditSigningKey(org_id=org_and_users["org"].id, algorithm="ed25519", public_key="x",
                                   fingerprint="SHA256:test-in-use", held_by="alpha", held_ref="r"))
    await db_session.flush()
    assert len(await modules_check.in_use(["alpha"])) == 1
    assert await modules_check.in_use(["beta"]) == []

    # a module may have reasons of its own; only those of the one switched off count
    async def why(db):
        return ["one agent runs on time"]

    monkeypatch.setattr("app.core.modules.in_use", lambda: {"beta": why})
    assert await modules_check.in_use(["beta"]) == ["one agent runs on time"]
    assert len(await modules_check.in_use(["alpha"])) == 1
