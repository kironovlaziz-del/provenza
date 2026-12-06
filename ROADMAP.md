# Roadmap

What is planned for the next year, in order. There are no dates: each item
ships when it is done and tested. Ideas and questions are welcome in
[issues](https://github.com/kironovlaziz-del/provenza/issues).

## Before 1.0

- **Recognisable agent keys.** New agent keys start with `pvz_agent_`, so
  secret scanners (GitHub secret scanning, gitleaks) can find a leaked one.
  Existing keys keep working.
- **An independent audit-log monitor.** A `watch` mode for
  `tools/provenza_audit.py` that runs on another machine on a schedule, checks
  each new checkpoint against the last one it pinned and against Sigstore
  Rekor, and raises an alert when they do not match or a publication is
  missing.
- **Delegation chains bound to their first hop.** A delegation chain's
  identifier is bound to its first signed delegation.
- **Fixes from the code review of December 2026.** Tracked as
  [issues](https://github.com/kironovlaziz-del/provenza/issues); several are
  marked `good first issue` and `help wanted`.
- **Project hygiene.** OpenSSF Baseline level 2, the OpenSSF Best Practices
  silver badge, and SLSA Build Level 3 for release artifacts.

## 1.0

Version 1.0 marks what Provenza commits to keep compatible within the 1.x
series:

- the evidence format (`pvp/1`) and the published test vectors,
- the REST API the SDKs use,
- the SDKs' public interfaces.

## After 1.0

Provenza is feature-complete for its scope: discovering AI in an organization,
governing its agents, and proving what they did. After 1.0 the work is fixing
what users find, security updates, and keeping dependencies current. New
features are considered when users ask for them.
