"""
python -m provenza.audit_log: verify a local audit log from a shell, with the
public key from the agent's identity file (--agent) or given (--public-key).
The logs are written by the SDK itself, in standalone mode.
"""

import json
import os
import subprocess
import sys

import pytest

from provenza import Agent
from provenza import identity as ids
from provenza.audit_log import main
from provenza.crypto import content_hash


def _agent(name, **kwargs):
    """A standalone agent, its identity where --agent NAME looks, three calls in its log."""
    a = Agent(name, mode="standalone", identity_path=str(ids.default_path(name)), **kwargs)

    @a.tool(name="calc.add")
    def add(x, y):
        return x + y

    for i in range(3):
        add(i, i)
    return a


@pytest.fixture
def solo(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    return _agent("solo")


def _rewrite(agent, lines):
    agent.audit_log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_an_intact_log_exits_0(solo, capsys):
    log = str(solo.audit_log.path)
    assert main([log, "--agent", "solo"]) == 0
    assert main([log, "--public-key", solo.identity.keys.public_key]) == 0
    out, err = capsys.readouterr()
    assert out.splitlines() == [f"{log}: intact (3 entries)"] * 2 and err == ""


def test_an_edited_entry_exits_1_and_names_the_line(solo, capsys):
    lines = solo.audit_log.path.read_text(encoding="utf-8").splitlines()
    edited = json.loads(lines[1])
    edited["tool"] = "calc.sub"
    _rewrite(solo, [lines[0], json.dumps(edited), lines[2]])
    assert main([str(solo.audit_log.path), "--agent", "solo"]) == 1
    assert capsys.readouterr().out.splitlines() == ["line 2: hash does not match the entry (altered)",
                                                    "line 2: signature does not verify"]


def test_a_removed_line_exits_1(solo, capsys):
    lines = solo.audit_log.path.read_text(encoding="utf-8").splitlines()
    _rewrite(solo, [lines[0], lines[2]])
    assert main([str(solo.audit_log.path), "--public-key", solo.identity.keys.public_key]) == 1
    assert capsys.readouterr().out.splitlines() == [
        "line 2: chain broken (an entry was removed, inserted or reordered)"]


def test_the_count_shows_an_empty_or_one_entry_log(solo, capsys):
    log = solo.audit_log.path
    lines = log.read_text(encoding="utf-8").splitlines()
    _rewrite(solo, lines[:1])
    assert main([str(log), "--agent", "solo"]) == 0
    log.write_text("", encoding="utf-8")
    assert main([str(log), "--agent", "solo"]) == 0
    assert capsys.readouterr().out.splitlines() == [f"{log}: intact (1 entry)", f"{log}: intact (0 entries)"]


def test_a_hybrid_agent_is_checked_with_both_of_its_keys(tmp_path, monkeypatch, capsys):
    pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    a = _agent("pq", hybrid=True)
    log = str(a.audit_log.path)
    assert main([log, "--agent", "pq"]) == 0
    lines = a.audit_log.path.read_text(encoding="utf-8").splitlines()
    last = json.loads(lines[2])
    last["pq_signature"] = json.loads(lines[1])["pq_signature"]      # another entry's: valid, not for this one
    last["hash"] = content_hash({k: v for k, v in last.items() if k != "hash"})
    _rewrite(a, [lines[0], lines[1], json.dumps(last)])
    assert main([log, "--public-key", a.identity.keys.public_key]) == 0    # Ed25519 alone does not see it
    assert main([log, "--agent", "pq"]) == 1
    assert capsys.readouterr().out.splitlines()[-1] == "line 3: ML-DSA-65 signature does not verify"


def test_agent_and_public_key_are_one_or_the_other(solo, capsys):
    log = str(solo.audit_log.path)
    for argv in ([log], [log, "--agent", "solo", "--public-key", solo.identity.keys.public_key]):
        with pytest.raises(SystemExit) as exc:
            main(argv)
        assert exc.value.code == 2      # argparse: a usage error
    assert capsys.readouterr().err.count("usage:") == 2


def test_what_cannot_be_read_is_one_line_and_exit_1(solo, tmp_path, capsys):
    log = str(solo.audit_log.path)
    broken = ids.config_dir() / "broken.json"
    broken.write_text("{", encoding="utf-8")
    os.chmod(broken, 0o600)             # else, on POSIX, refused for its mode before it is read
    assert main([str(tmp_path / "missing.jsonl"), "--agent", "solo"]) == 1
    assert main([log, "--agent", "nobody"]) == 1
    assert main([log, "--agent", "broken"]) == 1
    assert main([log, "--public-key", "not a key"]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    missing, nobody, unreadable, bad_key = err.splitlines()
    assert missing.startswith("cannot read ") and "missing.jsonl" in missing
    assert nobody.startswith("no identity for agent 'nobody': ")
    assert unreadable.startswith("cannot read the identity at ")
    assert bad_key.startswith(f"cannot verify {log}: ")


def test_python_dash_m(solo):
    """The command itself, in a new interpreter: exit status, and no runpy
    warning (`import provenza` must not import provenza.audit_log)."""
    log = str(solo.audit_log.path)

    def run():
        return subprocess.run([sys.executable, "-m", "provenza.audit_log", log, "--agent", "solo"],
                              capture_output=True, text=True, timeout=60)

    p = run()
    assert (p.returncode, p.stdout) == (0, f"{log}: intact (3 entries)\n") and "RuntimeWarning" not in p.stderr, \
        p.stderr
    lines = solo.audit_log.path.read_text(encoding="utf-8").splitlines()
    _rewrite(solo, [lines[0], lines[2]])
    p = run()
    assert p.returncode == 1 and "line 2: chain broken" in p.stdout, p.stderr
