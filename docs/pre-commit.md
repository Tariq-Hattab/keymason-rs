# Git hooks

| Hook | Checks |
| --- | --- |
| [`pre-commit`](../.github/hooks/pre-commit) | Git whitespace checks, Gitleaks, typos, `reuse lint` and the tools below |
| [`commit-msg`](../.github/hooks/commit-msg) | [Commit header](../.github/CONTRIBUTING.md#commits), blank line before the body and a `BREAKING CHANGE:` footer for headers with `!` |

Enable both hooks from the repository root with
`git config --local core.hooksPath .github/hooks`. They require Python 3.11 or later.

Install the [license checker](https://reuse.software/) with
`uv tool install "reuse[charset-normalizer]==6.3.0"`. For files that cannot
hold a comment header, record the license in [`REUSE.toml`](../REUSE.toml).

Use Gitleaks 8.30.1 to match [continuous integration](../.github/workflows/ci.yml).
The [Gitleaks configuration](../.github/config/gitleaks.toml) lists the
test vectors and format 1 keystore files to skip. In Rust files the
exceptions apply only to specific test values, a key template and a
YubiKey slot label.

## Which tools run before a commit?

[The hook](../.github/scripts/checks.py) selects tools by staged path.
Typos reads the whole working tree. The hook stops if any changes remain
unstaged, including new files unless Git ignores them.

| Staged change | Additional checks |
| --- | --- |
| Rust source | rustfmt, Clippy and Vale |
| Cargo manifest | rustfmt and Clippy |
| Cargo lockfile | Clippy and cargo-audit for that lockfile |
| Markdown or Vale rules | Vale |
| Python | Ruff lint and format |
| Shell script or Git hook | shfmt and ShellCheck |
| `.yml` or `.yaml` | actionlint |

Clippy requires the [OpenSSL and SoftHSM2 build](building.md).
Changes under `crates/keymason-sys/` also run Clippy.
Changes under `crates/keymason-keystore/fuzz/` add a separate Clippy run
for the fuzz targets.

## Commit messages

Git doesn't pass `--cleanup` to the `commit-msg` hook. To strip comment
lines before validation and commit, use
`git -c commit.cleanup=strip commit -F message.txt`.

## Rust formatting and lint

```sh
python -B .github/scripts/checks.py quality rust
python -B .github/scripts/checks.py clippy
```

The first command checks formatting in both workspaces. The second runs
[Clippy](../.github/config/clippy.toml) on all targets and features of the
six main crates. Warnings fail the check. Append a crate name to narrow
the run, e.g. `python -B .github/scripts/checks.py clippy keymason-tls`.
