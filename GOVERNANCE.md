# Governance

Provenza is an open-source project with one maintainer. This page says who
can change what, how decisions are made, and what happens if the maintainer
can no longer look after the project.

## Members and their access

| Member | Role | Access to sensitive resources |
|---|---|---|
| [@kironovlaziz-del](https://github.com/kironovlaziz-del) | Maintainer, security contact | Admin of this repository (settings, branch protection, secrets, security advisories); owner of the `provenza` packages on PyPI and npm (published only from GitHub Actions with trusted publishing, no long-lived tokens); the container images in GitHub Packages; the public demo server; the project's entries in the MCP Registry and on OpenSSF Best Practices |

No one else has write, maintain or admin access to the repository, or
access to the package registries, the demo server or the release signing.
Release artifacts are signed with keyless Sigstore attestations inside
GitHub Actions, so there is no signing key for anyone to hold.

## Roles

- **Maintainer.** Reviews and merges pull requests, decides what goes into
  the project and when, cuts releases, handles security reports
  ([SECURITY.md](SECURITY.md)), and keeps the repository settings,
  branch protection and CI.
- **Contributor.** Anyone who opens an issue or a pull request. Contributors
  have no access to the repository beyond that; every pull request is
  reviewed by the maintainer, and CI on a pull request from a fork runs only
  after the maintainer has read the change. See
  [CONTRIBUTING.md](CONTRIBUTING.md).
- **Security reporter.** Anyone who reports a vulnerability privately, as
  [SECURITY.md](SECURITY.md) describes.

Access beyond contributing is given only after a long record of reviewed
contributions, and starts at the lowest level that does the job (triage
before write). It is listed in the table above when given.

## How decisions are made

The maintainer decides. Proposals and questions go to
[issues](https://github.com/kironovlaziz-del/provenza/issues); the plan for
the coming year is in [ROADMAP.md](ROADMAP.md). Changes reach `main` only
through pull requests that pass the required checks; nobody pushes to `main`
directly.

## Continuity

If the maintainer can no longer support the project:

- A successor is designated on GitHub for the maintainer's personal account
  ([GitHub's account successor](https://docs.github.com/en/account-and-profile/setting-up-and-managing-your-personal-account-on-github/managing-access-to-your-personal-repositories/maintaining-ownership-continuity-of-your-personal-accounts-repositories)),
  so the repository does not become orphaned.
- Releases need no personal key or token: the SDKs, the container images and
  the signed release are all built and published by the workflows in
  [.github/workflows](.github/workflows), so whoever controls the
  repository can release.
- The code is under the Apache License 2.0, so anyone can fork it and carry
  it on.
