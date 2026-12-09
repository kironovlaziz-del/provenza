# Contributing to Provenza

Thanks for your interest! This document explains how to file issues,
set up a development environment, and submit changes.

## Code of Conduct

By participating in this project you agree to abide by the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Ways to contribute

- **Report bugs** — open an issue using the *Bug report* template.
- **Suggest features** — open an issue using the *Feature request* template.
- **Fix a bug or implement a feature** — open a pull request.
- **Improve docs** — README, CONTRIBUTING, examples, comments.
- **Add tests** — more coverage is always welcome.
- **Answer questions** — in GitHub Discussions or issues.

## Development setup

Running Provenza from source (Postgres and Redis in Docker, the backend,
Celery and the frontend with hot reload) is described in
[docs/development.md](docs/development.md). In short:

```bash
git clone git@github.com:kironovlaziz-del/provenza.git
cd provenza
cp .env.example .env
cp backend/.env.example backend/.env    # set SECRET_KEY and ENCRYPTION_KEY
docker compose up -d                    # Postgres and Redis

cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload --port 8000

# in another terminal
cd frontend
npm install
npm run dev
```

Open http://localhost:3000.

## Making changes

### Branching

`main` is protected: all changes go through pull requests. Create a branch
from `main` with a descriptive name:

- `feature/short-description`
- `fix/short-description`
- `docs/short-description`
- `refactor/short-description`

### Commits

Write clear, focused commit messages. Prefer the imperative mood:

- ✅ `Add retry logic to discovery worker`
- ❌ `added retry logic`
- ❌ `fixes stuff`

Group related changes into a single commit; avoid mixing refactors with
features.

### Sign-off (DCO)

Every commit in a pull request must be signed off: by adding a
`Signed-off-by:` line you certify the
[Developer Certificate of Origin](https://developercertificate.org/) - that
you wrote the change, or otherwise have the right to submit it under this
project's license. Git adds the line for you:

```bash
git commit -s -m "Add retry logic to discovery worker"
```

It uses the `user.name` and `user.email` from your Git config. Forgot it?
`git commit --amend -s` fixes the last commit; for several,
`git rebase --signoff main`, then push with `--force-with-lease`. The
**DCO** check on the pull request says which commits miss the line. Merge
commits are not checked.

### Coding conventions

**Backend (Python):**

- 4-space indentation, 100-character lines (see `.editorconfig`).
- Async everywhere in request handlers.
- New list endpoints return `Page[T]` (see `schemas/pagination.py`).
- Raise `api_error(status, "domain.code", **context)` instead of
  hard-coded messages, so the frontend can translate.
- Keep user-facing text out of backend code.
- `ruff check backend/app tools sdk/python/src` passes (rules in
  `ruff.toml`).

**Frontend (TypeScript/React):**

- 2-space indentation.
- Client components need `"use client"` at the top.
- API calls go through `lib/api.ts`; components never call axios directly.
- All UI text lives in `locales/en.json` and `locales/uz.json`. No
  hard-coded strings in JSX.
- Prefer CSS classes (see the utility set in `globals.css`) over inline
  styles.
- `npm run lint` passes with no errors and no warnings (rules in
  `eslint.config.mjs`). A line that must break a rule carries
  `// eslint-disable-next-line <rule> -- <why>`, with the reason.

**Go (egress proxy, egress sensor, endpoint agent, Go SDK):**

- `gofmt` formatting and a clean `go vet ./...`, both checked in CI.

### Tests

Backend tests live in `backend/tests/`:

```bash
cd backend
source .venv/bin/activate
pytest                        # run all
pytest tests/test_auth.py     # one file
pytest -k test_login          # filter by name
pytest --cov=app              # with coverage
```

`tests/test_props_*.py` are property-based tests
([Hypothesis](https://hypothesis.readthedocs.io/)): the canonical forms that
get signed, the audit log's Merkle proofs, the parsers of outside input and the
rules that decide a call, each tried on a hundred generated inputs per run. To
try many more before changing one of those, run them with
`HYPOTHESIS_PROFILE=thorough pytest tests/test_props_*.py` (2000 each). A
failure prints the smallest input it found and a `@reproduce_failure` line to
replay it.

CI fails when the backend's statement coverage drops below 85%.
New behaviour should come with a test. Bug fixes should come with a
regression test that would have caught the bug.

Frontend:

```bash
cd frontend
npx tsc --noEmit              # type check
npm run lint                  # ESLint, no warnings allowed
npm run build                 # production build (must pass)
```

## Pull requests

1. Push your branch and open a PR against `main`.
2. Fill in the PR template.
3. Make sure CI is green (tests, build, security scan).
4. A reviewer will look at the PR; expect comments and follow-ups.
5. Once approved, the PR is squash-merged or merged via rebase, depending
   on the reviewer's choice.

Keep PRs small and focused. If a change touches more than ~500 lines,
consider splitting it.

## Reporting security issues

**Do not open a public issue for security vulnerabilities.** See
[SECURITY.md](SECURITY.md) for the responsible disclosure process.

## Licence

By contributing, you agree that your contributions will be licensed under
the Apache License 2.0 (see [LICENSE](LICENSE)).
