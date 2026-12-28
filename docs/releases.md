# Preparing a release

1. Set the version in [`workspace.package`](../Cargo.toml) and update the
   exact version pins in `workspace.dependencies`. Update the workspace
   and [fuzz](../crates/keymason-keystore/fuzz/Cargo.lock) lockfiles.
2. Move the [Unreleased](../CHANGELOG.md#unreleased) entries under a new
   heading such as `## 0.12.0 - 2026-12-27`. Use the release date and
   leave `## Unreleased` above it.
3. Merge the changes into `master`. The [release workflow](../.github/workflows/release.yml)
   drafts a GitHub release for that commit once [continuous integration](ci.md) passes.
4. Review the notes, target commit and six archives before publishing
   the draft on GitHub. Publishing the six workspace crates to crates.io
   is a separate step. The fuzz crate stays private.

If a later push to `master` has no new release entry, it won't retry a
failed draft. Rerun the failed job on the original push in GitHub Actions.
It uses that commit and its packages as long as the commit remains on `master`.

## Checking packages locally

After [building OpenSSL and SoftHSM2](building.md), run
`python -B scripts/check_packages.py`. Add `--allow-dirty` to include
uncommitted changes.

The [package check](../scripts/check_packages.py) builds each unpacked
crate against the other archives. This catches missing files and incorrect
dependency versions that a workspace build can miss. It writes
`SHA256SUMS` beside the archives.
