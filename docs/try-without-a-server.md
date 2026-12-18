# Try Provenza in 10 minutes, no server

The Python SDK runs without a server. In standalone mode a call is not
checked against policies - it runs, and it is written to a local, signed,
hash-chained audit log. Only hashes of arguments and results are written,
never the content. This page wraps one existing function, reads the log it
leaves, and verifies it - no server, no account, no network.

| Step | | Time |
|---|---|---|
| 1 | Install | 1 min |
| 2 | Wrap one function | 2 min |
| 3 | Read the log | 2 min |
| 4 | Verify it | 3 min |
| 5 | Restrict calls | 2 min |

## 1. Install

Python 3.10 or newer:

```bash
pip install provenza
```

## 2. Wrap one function

With `PROVENZA_URL` unset in the environment the SDK runs standalone: the
first `Agent(...)` makes the agent's keys on your machine and stores them in
`~/.config/provenza/agents/<name>.json` (mode 600).

```python
from provenza import Agent

agent = Agent("my-agent")   # no PROVENZA_URL: standalone mode

@agent.tool(name="wordcount")
def wordcount(text: str) -> dict:
    return {"words": len(text.split()), "chars": len(text)}

wordcount(text="governed actions for AI agents")   # runs, and is written to the local audit log
# {'words': 5, 'chars': 30}
```

The call returns what the function returns; nothing else changes.

## 3. Read the log

The audit log is written on the first call, one entry per line, next to the
identity: `~/.config/provenza/agents/my-agent.audit.jsonl`. The entry for the
call above (your keys, hashes and timestamps differ):

```json
{"v": 1, "seq": 1, "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
 "ts": 1796565513, "agent": "my-agent", "status": "recorded", "tool": "wordcount",
 "action_type": "tool_call",
 "input_sha256": "0fa4810a336a0f62114f4576d887fa330e4cc8c37dd305e521251780e1bd722d",
 "output_sha256": "aad74fb5743313bd53556fc6906867a28f9ac956037a630d2a4ebf082215c7b3",
 "duration_ms": 0, "reason": "",
 "signature": "f/1dJhTiaRW7ZIUXQP40KC4ubwKMxesAogDfb64liasg8R3/QlU4eiloAT0duqXmPLLe349vi9HBGTiEdfBLCQ==",
 "hash": "dd654c1ec222fcb5a982cb31a4fdc35fdcb7bcffd09b3fbde4ae2afcd363ce10"}
```

`input_sha256` and `output_sha256` are all that is kept of the arguments and
the result - the text never reaches the file. Each entry signs the previous
one's `hash`, and the first one points at 64 zeros.

`status` says what happened to the call:

| `status` | Mode | What it means |
|---|---|---|
| `recorded` | standalone | The call ran and was written here; no policy was checked. |
| `denied` | standalone | Refused: the tool is not in `allowed_tools` (step 5). It did not run. |
| `unchecked` | connected, the tool may fail open | The server was unreachable, so the call ran without a check. |
| `unavailable` | connected, the tool fails closed (the default) | The server was unreachable, so the call was refused. It did not run. |
| `unrecorded` | connected | The server checked and allowed the call (`check_id`) and it ran, but recording it on the server failed. |

In standalone mode you will only see `recorded` and `denied`. The other
three are written once the agent is connected, for calls the server's own
record does not cover. Which tools may fail open is set per tool
([Agent frameworks](integrations.md#when-provenza-is-unreachable)).

## 4. Verify it

`provenza.audit_log.verify(path, public_key)` returns the problems it found,
by line; an empty list means every entry is signed by that key and the chain
is unbroken. The public key is in the identity file:

```python
import json
from pathlib import Path
from provenza import audit_log

identity = json.loads(Path("~/.config/provenza/agents/my-agent.json").expanduser().read_text())
log = Path("~/.config/provenza/agents/my-agent.audit.jsonl").expanduser()
problems = audit_log.verify(log, identity["public_key"])
print(problems or "verified")
```

Change one character of the file, drop a line, or reorder two, and the
answer names the line instead: `line 1: hash does not match the entry
(altered)`, `chain broken (an entry was removed, inserted or reordered)`.

From a shell, the same check prints each problem, or the number of entries
it verified (so an empty log does not pass for a full check):

```bash
python -m provenza.audit_log ~/.config/provenza/agents/my-agent.audit.jsonl --agent my-agent
# /home/you/.config/provenza/agents/my-agent.audit.jsonl: intact (1 entry)
```

Give whoever checks later the file and the public key (or
`agent.fingerprint`, the `SHA256:…` short form of it, to compare over a
channel the agent cannot change).

## 5. Restrict calls

`allowed_tools=[...]` is the one check standalone mode makes. A call to a
tool not in the list raises `ProvenzaDenied` and is written to the log as
`denied`; the tools in the list run and are recorded as usual:

```python
from provenza import Agent, ProvenzaDenied

strict = Agent("strict-agent", allowed_tools=["wordcount"])

@strict.tool(name="wordcount")
def wordcount(text: str) -> dict:
    return {"words": len(text.split()), "chars": len(text)}

@strict.tool(name="spend.money")
def spend(amount: int) -> dict:
    return {"spent": amount}

wordcount(text="one two three")   # {'words': 3, 'chars': 13}
try:
    spend(amount=500)
except ProvenzaDenied:
    ...   # not in this agent's allowed_tools (standalone)
```

## Moving to connected mode later

When you have a server, enroll with a token and set `PROVENZA_URL`
([quickstart](quickstart.md), [the SDK](../sdk/python/README.md)): the same
decorated function then has every call checked on the server first, and the
record moves from your file to Provenza's signed audit log.
