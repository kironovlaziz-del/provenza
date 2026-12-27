# Sample evidence files

Made by a Provenza server with test keys, the way it makes them for an
organization (`backend/tests/test_authority_vectors.py`). Check any of them
with `tools/provenza_audit.py`, which shares no code with the server and needs
only Python and `cryptography`. The audit key to give it is
`keys.audit` in [`../authority-vectors.json`](../authority-vectors.json):
`SHA256:eGqZEV9vETiYd0NBuV+b83UmkBsS7Zet6FclYaVINss`. In real use the key comes
from outside the file ([Check it](../../../docs/proof-of-authority.md#check-it)).
Or drop any of them on the [offline verifier](../../../docs/offline-verifier.md)
page, with the same key under *What you trust*.

## Allowed, denied, missing authority

Three calls to the same tool of the same MCP server, through the Provenza
gateway, under the same signed policy release:

| File | Outcome | Why |
|---|---|---|
| `receipt-allowed.json` | **allowed** | within the agent's rights and its argument rule; sent on to the tool |
| `receipt-denied.json` | **denied** | same agent, same tool, an argument its rule forbids (a path under `secrets/`); never sent on |
| `receipt-missing-authority.json` | **denied** | another agent, whose rights in the signed policy do not include the tool; never sent on |

```sh
python3 tools/provenza_audit.py receipt sdk/testdata/authority/receipt-denied.json \
  --fingerprint SHA256:eGqZEV9vETiYd0NBuV+b83UmkBsS7Zet6FclYaVINss
```

The first two lines say what happened and why:

```
VERIFIED  action 8 (files.read, allowed) of agent 6: executed and witnessed by the Provenza mcp_gateway
          decided: allowed - Action permitted (ok); policy release #1 (its signatures: 'authority')

VERIFIED  action 9 (files.read, denied) of agent 6: refused and witnessed by the Provenza mcp_gateway
          decided: denied - Blocked by policy 'no secrets': argument 'path' must satisfy not_matches '^secrets/' (argument.pattern_matched); policy release #1 (its signatures: 'authority')

VERIFIED  action 10 (files.read, denied) of agent 7: refused and witnessed by the Provenza mcp_gateway
          decided: denied - Tool 'files.read' is not in the agent's allowed tools (tool.not_allowed); policy release #1 (its signatures: 'authority')
```

`VERIFIED` is about the record, not the outcome: a denied call is verified as
denied. It means this decision is what the server sealed into its signed audit
log, and nobody changed it afterwards. Change one character of the file and the
tool says `NOT VERIFIED`. In the JSON, the same facts are in `action`:
`decision`, `reason`, `reason_code`, `checked` (the argument rules that were
evaluated, without the values) and `release`.

A receipt proves the record. Whether the policy release it names was signed by
the organization's administrators, and whether the agent's rights in it are as
shown, is checked by a Proof of Authority (`proof-of-authority-*.json`,
`provenza_audit.py authority`).

## The other samples

| File | What it shows |
|---|---|
| `proof-of-authority-mcp-task.json` | every link: a task an administrator signed, the signed release, the agent's rights and key in it, the MCP tool's definition checked against its pin, the agent's signed request, the sealed record |
| `proof-of-authority-approved.json` | a payment held for a person and approved with the approver's passkey |
| `proof-of-authority-delegated.json` | an action in a delegation chain, each hop signed, the chain bound to its first hop |
| `receipt-proxy-witness.json` | a call the egress proxy sent with the credential it holds, with the proxy's own signed receipt |
| `proof-of-authority-proxy-witness.json` | the same call's Proof of Authority |
| `completeness.json` | every action of one agent over a period |
| `proof-of-authority-agent-added.json` | who let the agent in: the enrollment an administrator signed with their passkey, the agent's key that signed the same one, a key rotation since, and its owner's signature |
| `proof-of-authority-two-releases.json` | a history of two signed policy releases |

Failing cases, each a copy with one thing changed and the verdict a verifier
must reach, are in [`../authority-vectors.json`](../authority-vectors.json):

```sh
python3 tools/audit_vectors.py sdk/testdata/authority-vectors.json --list
python3 tools/audit_vectors.py sdk/testdata/authority-vectors.json
```

These are test keys from published seeds, never for anything real.
