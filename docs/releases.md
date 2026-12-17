# Releases

A release of Provenza is a tag `vX.Y.Z` on `main`. The tag starts the
release workflow (`.github/workflows/release.yml`), which calls the build
workflow (`.github/workflows/release-build.yml`); that one publishes on the
GitHub release:

| File | What |
|------|------|
| `provenza-vX.Y.Z.tar.gz` | the source of the tag (`git archive`) |
| `provenza-vX.Y.Z.spdx.json` | SBOM in SPDX: the dependencies the source pins - Python, npm and Go modules |
| `provenza-vX.Y.Z.cdx.json` | the same SBOM in CycloneDX |
| `provenza-verify.html` | the [offline verifier](offline-verifier.md): one HTML page that checks Provenza evidence in a browser, built in the release job from `tools/verifier` (and refused if it differs from the page committed at the tag) |
| `release.json` | the release record: tag, commit, tree and the SHA-256 of each file above |
| `SHA256SUMS` | the hash of each file |
| `provenza-vX.Y.Z.sigstore.json` | the signature of the files above: a Sigstore bundle with their build provenance |
| `provenza-vX.Y.Z.intoto.jsonl` | the same provenance as a DSSE envelope (the signed in-toto statement), the form supply-chain tools look for on a release |

Each file is signed with a **build provenance attestation**: a Sigstore
signature, keyless, that says *this workflow, in this repository, at this
commit, made exactly this file*. No signing key is kept anywhere - the
identity is the workflow's own, issued by GitHub for that run and logged in
the public transparency log. The signature is kept with the repository and,
from v0.9.0 on, also on the release as the last two files. The source
archive also carries an attested SBOM.

### SLSA Build Level 3

The files are built and signed in a reusable workflow of their own,
`release-build.yml`, and the signature names it as the signer (the Build
Signer URI), not the workflow the tag started. That keeps the build and its
signing apart from what triggers a release: the build runs on GitHub's hosted
runners, the signing identity exists only inside that workflow's run, and
nothing in the triggering workflow can change how the files are made or
what the provenance says - what [SLSA v1.0 Build Level
3](https://slsa.dev/spec/v1.0/levels#build-l3) asks of a build. The images are
built the same way, in `images-build.yml`. Releases up to v0.8.0 were signed
by `release.yml` itself (Build Level 2).

## Checking a release

With the [GitHub CLI](https://cli.github.com/):

```bash
gh release download v0.9.0 -R kironovlaziz-del/provenza
gh attestation verify provenza-v0.9.0.tar.gz -R kironovlaziz-del/provenza \
  --signer-workflow kironovlaziz-del/provenza/.github/workflows/release-build.yml
gh attestation verify release.json -R kironovlaziz-del/provenza \
  --signer-workflow kironovlaziz-del/provenza/.github/workflows/release-build.yml
sha256sum -c SHA256SUMS
```

The offline verifier page is checked the same way:
`gh attestation verify provenza-verify.html -R kironovlaziz-del/provenza
--signer-workflow kironovlaziz-del/provenza/.github/workflows/release-build.yml`.

`--signer-workflow` checks that the build workflow signed it; leave it out
for a release up to v0.8.0. Without asking GitHub for the attestation, the
bundle on the release does the same:

```bash
gh attestation verify provenza-v0.9.0.tar.gz -R kironovlaziz-del/provenza \
  --bundle provenza-v0.9.0.sigstore.json
```

Against a checkout: the tag must point at the commit the record names.

```bash
git rev-parse v0.4.0^{commit}
grep '"commit"' release.json
```

## Rebuilding the source archive

The source archive is reproducible: anyone can make it again from the tag
and get the same bytes. Git writes the same tar for a commit on every
system; the gzip around it depends on the zlib git was built with, so the
release record also names the hash of the tar inside, `source_tar_sha256`,
from v0.9.0 on:

```bash
git archive --format=tar --prefix=provenza-v0.9.0/ "v0.9.0^{commit}" | sha256sum
grep source_tar_sha256 release.json
gzip -dc provenza-v0.9.0.tar.gz | sha256sum      # the same, from the published file
```

The release checks this itself: after the build, a second job rebuilds the
tar on macOS from the same commit and fails the release if a single byte
differs, and CI does the same on every pull request. The container images
are not reproducible bit for bit (the packages they install change over
time); they are signed instead, and a server installed with `install.sh`
builds its own from the checked source.

## What install.sh and upgrade.sh check

Before installing or upgrading to a tagged release, they fetch its
`release.json` and compare its commit with the checkout:

- the same commit: `✓ vX.Y.Z is the published release` - and, when the
  GitHub CLI is installed and signed in, that the record is signed by the
  release workflow;
- another commit: `THIS IS NOT THE RELEASED CODE` - the tag in this checkout
  was moved, or the checkout came from somewhere else;
- no record: a release made before records existed, or one not published yet;
- not a tag (the default branch): nothing to check against, and it says so.

These are warnings: the scripts go on, and `upgrade.sh` still asks before
upgrading. They catch a moved tag or a substituted mirror; the signature
check (`gh attestation verify`) is what proves the record itself.

## Container images

A release tag also publishes the images of the backend and the console, for
`linux/amd64` and `linux/arm64`, each built on a runner of that architecture
(`.github/workflows/images.yml`):

```
ghcr.io/kironovlaziz-del/provenza-backend:v0.4.1    (and :latest for the newest release)
ghcr.io/kironovlaziz-del/provenza-web:v0.4.1
```

They are what [`docker-compose.try.yml`](../docker-compose.try.yml) runs, for
trying Provenza on a computer. A server installed with `install.sh` builds its
own images from the checked checkout and does not use them. Each image carries
a build provenance attestation pushed with it:

```bash
gh attestation verify oci://ghcr.io/kironovlaziz-del/provenza-backend:v0.9.0 -R kironovlaziz-del/provenza \
  --signer-workflow kironovlaziz-del/provenza/.github/workflows/images-build.yml
```

(images up to v0.8.0 were signed by `images.yml`: leave out `--signer-workflow`).

**Actions → Images → Run workflow** publishes `main` as `:main`.

## Making a release

1. Versions and `CHANGELOG.md` on `main` (the SDKs are released with their own tags, `sdk-python-v…`, `sdk-js-v…`).
2. `git tag v0.4.0 && git push origin v0.4.0` - the tag must be on `main`.
3. The workflow creates the release as a **draft** with the files above.
   Check that both of its jobs passed (the second one rebuilds the source on
   macOS), write the notes, then publish it. Releases are immutable once
   published: their files and tag cannot change.
4. The images are published at the same time. The first time, make the two
   packages public: GitHub → the package → **Package settings → Change
   visibility → Public**.
5. Publishing the release archives it on [Zenodo](https://zenodo.org), which
   gives it a DOI, with the metadata of [CITATION.cff](../CITATION.cff). A
   draft is not archived. The first time, before publishing: sign in to
   Zenodo with the GitHub account, open **GitHub** in the profile menu,
   **Sync now**, and switch the repository on. Each release gets a DOI of its
   own; the concept DOI [10.5281/zenodo.24883899](https://doi.org/10.5281/zenodo.24883899), in
   `CITATION.cff`, always resolves to the latest one.
