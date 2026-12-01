# Dependencies

How Provenza chooses its dependencies, fetches them and keeps track of them.

## Choosing

- **Fewer is better.** A dependency is added only when writing the code
  ourselves would be worse - cryptography, protocol parsers, the web and
  database frameworks. The Go SDK uses the standard library only; the Python
  and JS SDKs keep their optional integrations (OpenTelemetry, agent
  frameworks) optional.
- **Maintained and widely used.** A new dependency should have an active
  upstream, a security policy or a history of fixed advisories, and a
  license compatible with Apache 2.0.
- **Reviewed like code.** A pull request that adds or upgrades a dependency
  is reviewed like any other change, including its lock file.

## Fetching

Each component uses its ecosystem's standard tooling, with exact versions:

| Component | Manifest | Pinned by |
|---|---|---|
| Backend | `backend/requirements.txt` | exact versions (`==`) |
| Frontend | `frontend/package.json` | `package-lock.json`, installed with `npm ci` |
| JS SDK | `sdk/js/package.json` | `package-lock.json` |
| Python SDK | `sdk/python/pyproject.toml` | version ranges (a library), tested in CI |
| Sensor, egress proxy, endpoint agent, Go SDK | `go.mod` | `go.sum` checksums |
| CI | `.github/workflows/*.yml` | every action pinned to a commit hash |
| Container images | `Dockerfile`s | official base images by release line (`python:3.12-slim`, `node:24-slim`, `golang:1.27`, distroless) |

## Tracking

- **Updates.** Dependabot proposes updates weekly for the backend (pip),
  the frontend (npm), the sensor and the endpoint agent (Go modules), and
  monthly for GitHub Actions
  ([.github/dependabot.yml](../.github/dependabot.yml)); each one goes
  through CI and review like any other pull request. The SDKs and the
  egress proxy are not covered by Dependabot yet.
- **Known vulnerabilities.** CI fails a pull request on a known
  vulnerability: `pip-audit` for the backend, `npm audit` for the frontend's
  production dependencies, `govulncheck` for every Go module (the job
  "Dependency audit" in [ci.yml](../.github/workflows/ci.yml)).
- **Code scanning.** CodeQL scans every pull request and `main`
  ([codeql.yml](../.github/workflows/codeql.yml)); OpenSSF Scorecard checks
  the supply chain weekly and on every push to `main`.
- **What a release contains.** Every release publishes an SBOM of its
  dependencies ([releases.md](releases.md)).
