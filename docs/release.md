# Release checklist

Use this checklist for every code or installer release. Replace `vX.Y.Z` with
the next unused stable version.

## 1. Make and validate the change

Keep the working tree focused. Do not modify an already-published release.

Run the local checks (or `./check.sh full` plus `cargo package`):

```sh
cargo fmt --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
cargo build --all-features --locked
cargo build --release --all-features --locked
cargo package --locked --allow-dirty

sh -n install.sh
shellcheck install.sh scripts/release/*.sh tests/installers/*.sh
bash tests/installers/test-manifests.sh
bash tests/installers/test-install-sh.sh
git diff --check
```

Windows installer syntax and `WhatIf` checks and the macOS check job run in CI.
Let CI complete before publishing.

## 2. Prepare the version

1. Update `package.version` in `Cargo.toml` to the next version.
2. Update the matching root `gitler` package entry in `Cargo.lock`.
3. Add a concise entry to `CHANGELOG.md`.
4. Update documentation only when the user-facing behavior changed.
5. Review the complete diff and confirm the version is consistent.

For a documentation-only change, push the change without creating a binary
release unless the release assets or package version need updating.

## 3. Commit `main`

Make sure the tag version is on the protected default branch:

```sh
git status
git diff --check

# Stage only the specific files belonging to this release (avoid broad directories):
git add Cargo.toml Cargo.lock CHANGELOG.md
# Add any other modified release files explicitly, e.g.:
# git add README.md install.sh install.ps1 .github/workflows/ci.yml .github/workflows/release.yml

git commit -m "Prepare vX.Y.Z release"
git push origin main
```

Only stage files belonging to this release. Do not stage unrelated or untracked
files.

## 4. Create the annotated tag

Create and push the tag after `main` contains the release commit:

```sh
git tag -a vX.Y.Z -m "Release vX.Y.Z"
git push origin vX.Y.Z
```

Verify that it is annotated and visible on the remote:

```sh
git cat-file -t vX.Y.Z
git ls-remote --exit-code origin refs/tags/vX.Y.Z
```

The first command must print `tag`. Never reuse a published tag or version.

## 5. Run the GitHub release workflow

On GitHub:

1. Open **Actions → Release**.
2. Click **Run workflow**.
3. Select branch **`main`**.
4. Enter the exact tag `vX.Y.Z`.
5. Run the workflow.

Do **not** create the GitHub Release manually. The workflow validates the tag
(including checking that no existing release or draft release uses `vX.Y.Z`),
builds the four supported binaries with `--all-features --locked`, assembles
the seven-file release contract, and runs the `draft` job in this order:

1. Downloads the assembled seven-file artifact (`release-assets`).
2. Generates provenance attestations (`actions/attest`) for every asset.
3. Verifies every local asset attestation against the repository.
4. Creates the draft release with the matching `## [X.Y.Z]` section from
   `CHANGELOG.md` (or fallback text if missing).
5. Uploads the complete seven-file asset set once:
   - Windows x86_64 binary
   - macOS Intel binary
   - macOS Apple Silicon binary
   - Linux x86_64 glibc binary
   - `install.sh`
   - `install.ps1`
   - `SHA256SUMS`
6. Re-downloads all seven draft assets through the GitHub API and verifies
   asset count/names, `SHA256SUMS` equality, per-file SHA-256 checksums,
   `gh attestation verify` on every re-downloaded draft asset, and the Linux
   binary's `--version` and `--help` output.

After the draft verification succeeds, review the draft and approve the
`production` environment. The workflow then publishes the release as latest.

If a release run fails after creating a **draft** release (before publication),
delete that draft release before re-running the workflow for the same tag:

```sh
gh release delete vX.Y.Z --yes
```

`preflight` rejects any existing release — including drafts — so retries fail
fast until the stale draft is removed. Never delete or modify an
already-published release.

## 6. Verify after publication

Confirm the tag and latest release, then test on clean supported machines:

```sh
git ls-remote --exit-code origin refs/tags/vX.Y.Z
curl -fsSL https://github.com/BhargavJadhav28/gitler/releases/latest/download/install.sh | sh
```

```powershell
irm https://github.com/BhargavJadhav28/gitler/releases/latest/download/install.ps1 | iex
```

Check `gitler --version`, PATH setup, send/receive behavior, and uninstall on
at least one Windows, macOS, and Linux machine when possible.

If the workflow fails, inspect the failed job and fix the cause. Do not create a
second release or mutate published asset bytes; use a higher version for a
corrective release.
