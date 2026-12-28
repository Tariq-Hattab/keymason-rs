# Continuous integration

On pull requests and pushes to `master`, [continuous integration (CI)](../.github/workflows/ci.yml)
checks commit messages, whitespace, secrets (Gitleaks), spelling (typos)
and license information ([REUSE](../REUSE.toml)).
The changed files determine which other jobs run.

```mermaid
flowchart LR
    A["Workspace Markdown"] --> B["Vale"]
    C["Python scripts"] --> D["Ruff and CI script tests"]
    W["Workflow files"] --> X["actionlint and CI script tests"]
    E["Shell scripts or hooks"] --> F["shfmt and ShellCheck"]
    G["Crate source in Rust"] --> H["rustfmt, Vale, Hunspell<br/>Clippy and packages<br/>Linux, Windows and macOS tests"]
    I["Keystore source or<br/>its dependencies"] --> J["Cloud tests and fuzzing"]
    K["Workspace version only"] --> L["Verify six Cargo packages"]
```

## Test selection by crate dependency

For source changes, [CI](../.github/scripts/changes.py) tests the changed
crate and all crates that depend on it, directly or indirectly. This
includes optional and build dependencies.

| Changed crate | Additional crates tested |
| --- | --- |
| `keymason-sys` | All five other crates |
| `keymason` | `keymason-tls`, `keymason-cloud`, `keymason-keystore`, `keymason-cli` |
| `keymason-tls` | `keymason-cloud`, `keymason-keystore`, `keymason-cli` |
| `keymason-cloud` | `keymason-keystore`, `keymason-cli` |
| `keymason-keystore` | `keymason-cli` |
| `keymason-cli` | None |

Changes confined to a crate's `tests/` directory run that crate's tests
alone. Changes to either [guide included in rustdoc](../crates/keymason/src/lib.rs)
run the core crate's [doctests](documentation.md#examples-and-command-help).

Changes to `mock_aws.py` or `mock_cloud.py` run the Windows mock tests
and both [Linux cloud tests](testing.md#cloud-tests). They skip fuzzing.

Without a base commit or with an unclassified path, CI runs all checks.
See the [selection tests](../.github/scripts/test_changes.py) for examples.

## Build and test jobs

| Workflow | Jobs |
| --- | --- |
| [Linux](../.github/workflows/linux.yml) | Feature checks, documentation and tests on Rust 1.95.0 and stable. Stable also runs Clippy, cloud tests and packaging. |
| [Windows](../.github/workflows/windows.yml) | Clippy and tests on Rust 1.95.0 with Visual Studio 2022. The Python mock tests run separately. |
| [macOS](../.github/workflows/macos.yml) | Clippy and tests on Rust 1.95.0 with Apple silicon. Experimental. |
| [docs.rs](../.github/workflows/ci.yml) | Build library documentation on stable Rust without compiling OpenSSL or SoftHSM2 |
| [Fuzzing](../.github/workflows/fuzz.yml) | Six keystore targets under AddressSanitizer. See [run and input time limits](testing.md#fuzzing). |

## When does CI rebuild OpenSSL and SoftHSM2?

Editing `crates/keymason-cli/src/main.rs` lets CI reuse OpenSSL and
SoftHSM2. Changing a SoftHSM2 patch, the root `Cargo.lock` or the
runner image changes the cache key.

- **Cache miss.** One job builds the libraries for each platform that
  needs them. Other jobs on that platform reuse the installation.
- **Cache hit.** `keymason-sys` checks the installed files and build tools
  against [`openssl-build.json`](../crates/keymason-sys/README.md#reusing-an-installation).
  A mismatch fails the job.

[Linux](../.github/actions/linux/action.yml) also saves the patched
SoftHSM2 source to rebuild the module with AddressSanitizer during fuzzing.
[Windows](../.github/actions/windows/action.yml) and
[macOS](../.github/actions/macos/action.yml) cache the installation alone.

## Dependency advisories

The six Keymason crates share the [workspace lockfile](../Cargo.lock).
The [fuzz workspace](../crates/keymason-keystore/fuzz/Cargo.toml) pins
`libfuzzer-sys` and its other dependencies in a
[separate lockfile](../crates/keymason-keystore/fuzz/Cargo.lock).

[Cargo audit](../.github/workflows/advisories.yml) checks both files when
dependencies change. It runs again every Monday to catch new advisories
even if the dependencies haven't changed.

## Who publishes a release?

| Who | Step |
| --- | --- |
| Maintainer | [Update the version and lockfiles](releases.md), date the changelog entry and merge into `master`. |
| CI | Run Vale, verify all six packages and run any other checks the changes require. |
| [Release workflow](../.github/workflows/release.yml) | After CI passes, verify the checksums and draft a GitHub release with the notes and archives. |
| Maintainer | Review the draft and publish it on GitHub. |
