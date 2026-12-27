# What Provenza does not cover

Provenza governs an organization's own AI agents and its people's use of AI:
it decides what an agent may do, enforces that where it sits in the path,
records what happened and lets anyone check the record. This page collects,
in one place, where that stops. Each point says what is outside, and what
covers part of it where something does. How the rest is protected is in the
[security model](security-model.md) and the [assurance case](assurance-case.md).

## What it governs

1. **Only the organization's own agents and AI use.** Provenza governs the
   agents an organization runs and the AI its people use. It does not vet,
   rate or trust other companies' agents: an agent from outside is an
   outside service like any other, reached through the gateways and the
   egress policy.

2. **Not what prompts and answers say.** The LLM gateway records who called
   which model, the outcome, tokens and time; the prompt and the answer pass
   through and are never stored or judged. There is no content filtering,
   no moderation and no check of whether an answer is true. The one
   exception is the browser extension: on the employee's computer it notices
   a secret (an API key, a private key, a card number) pasted into an AI
   site and reports only its type, never the text.

3. **Not prompt injection itself.** Provenza does not detect that an agent
   was steered by text it read. It limits what a steered agent can do: tool
   allow-lists, rules on arguments, a person's approval for risky actions,
   and checks for hidden text in tool definitions.

## What it sees

4. **A tool call is seen when the agent reports it, or when the path goes
   through Provenza.** Model calls through the LLM gateway, and tool calls
   through the MCP, A2A and HTTP gateways, are enforced there. A call an
   agent makes on its own, without asking first, is invisible - unless
   egress lockdown leaves it one way out through the egress proxy, the
   egress sensor enforces its rules in the kernel, or the proxy runs the
   action itself ([egress lockdown](egress-lockdown.md)).

5. **Kernel enforcement only on Linux.** The egress sensor works on Linux.
   An agent on Windows or macOS is governed through the gateways, the SDKs
   and the egress proxy, not in the kernel of its host.

6. **Shadow AI discovery sees what its collectors see.** The endpoint agent,
   the browser extension, network discovery and imported DNS or proxy logs
   report AI use from the computers and networks they cover. A personal
   phone, an unmanaged device or a network without a collector is not seen
   ([collectors](shadow-ai.md)).

7. **Not an antivirus or EDR.** Provenza does not look for malware or
   intrusions on computers. It governs what agents and AI services are
   allowed to do, and records it.

## What its evidence proves

8. **A record proves what was signed, not who holds the key.** A valid
   signature shows that a record matches a key. That the key belongs to the
   agent, and the agent to its owner, is confirmed by comparing
   fingerprints with the owner, outside Provenza
   ([agent signatures](agent-signing.md)).

9. **A compromised Provenza server is limited, not harmless.** It cannot
   sign as an agent, loosen the policy the egress proxy and the sensor
   follow (only a release signed with administrators' passkeys does), or
   rewrite the audit log without the published checkpoints showing it. It
   can stop recording, refuse service, and show people wrong data on its
   own pages. A rewritten log is caught by whoever checks the published
   checkpoints - which is why someone should ([audit proofs](audit-proofs.md)).

10. **Root is out of scope.** Whoever is root on the Provenza server, or the
    PostgreSQL superuser, can do anything the software can; so can root on a
    host that runs agents, including the sensor. No program can control
    that. What stays true is what was already published outside: audit
    checkpoints in Sigstore Rekor or S3 with Object Lock.

11. **Compliance support, not certification.** Provenza maps its controls
    and evidence to frameworks (EU AI Act, GDPR, ISO/IEC 42001, NIST AI RMF,
    OWASP, MITRE ATLAS, NIS2, DORA) and helps collect the proof an auditor
    asks for. What the records do not tell is shown as *Not verified*, never
    as met. It does not certify an organization, and its view is not
    legal advice.

## How it runs

12. **One server, no automatic failover.** The standard installation
    (`install.sh`) runs everything on one server, with a daily backup and a
    restore script, and an upgrade stops it briefly (usually under a minute). There is no
    cluster or standby server built in. While Provenza is unreachable, the
    egress proxy keeps to the last signed policy for a set time and then
    refuses everything ([self-hosting](self-hosting.md)).
