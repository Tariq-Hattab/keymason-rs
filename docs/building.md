# Building Keymason

`keymason-sys` builds OpenSSL, its FIPS provider, Jitterentropy and SoftHSM2
on the target machine. The other crates use that installation.

## Prerequisites

Use Rust 1.95 or newer, C and C++ compilers, CMake and Perl with
`IPC::Cmd` and `Locale::Maketext::Simple`.

- On Linux, install make and the `pcsc-lite` development headers
  (`libpcsclite-dev` on Ubuntu) for the default keystore features.
- On Windows, install the Microsoft Visual C++ (MSVC) tools from Visual
  Studio 2022, nmake and the Netwide Assembler (NASM). Install jom for
  parallel compilation.
- On macOS, install make. Support is experimental.

## Why the build checks permissions

To prevent the build from running someone else's code under your account,
keep other users from replacing the compiler between build steps. Install
build tools in a directory only you or a system administrator can change.
The same protection must cover its parent directories. Renaming a parent
can redirect the build to a different compiler.

A remote server or mount owner can misrepresent file permissions.
Keep your home directory, tools and build output on local disks mounted
by you or a system administrator. Windows and Linux reject network shares.
Linux also rejects Filesystem in Userspace (FUSE) mounts owned by other
users except root. On macOS you need to check both conditions yourself.

Links and Windows junctions can redirect build output. Choose a directory
without either in its path. Protect the directory and its parents from
changes by other users.

If a tool appears to be missing, check the build log for skipped `PATH`
entries. Relative entries can select another program when a step changes
directories. Use absolute paths to directories only you or an administrator
can change. See [how the build selects programs](../crates/keymason-sys/src/builder.rs).

## Locales

OpenSSL tests whether text comparisons work under both the C and Turkish
locales. On Linux, install the Turkish UTF-8 locale or point
`KEYMASON_TEST_LOCALE_DIR` at a private directory containing
`tr_TR.utf8`. On Ubuntu with the `locales` package installed, run

```sh
KEYMASON_TEST_LOCALE_DIR=$(mktemp -d "$HOME/keymason-locales.XXXXXXXX")
export KEYMASON_TEST_LOCALE_DIR
localedef --no-archive -i tr_TR -f UTF-8 "$KEYMASON_TEST_LOCALE_DIR/tr_TR.utf8"
```

## Sources

`keymason-sys` downloads the five archives in `openssl-sources.json`.
It checks the SHA-256 hash of the OpenSSL 3.5.9 archive. GitHub can
repack a commit without changing its contents. For Jitterentropy,
SoftHSM2, OpenSSL fuzz inputs and Wycheproof vectors, the build checks
the [hash of the source tree](../crates/keymason-sys/src/sources/tree.rs) instead.

For an offline build, populate the Cargo cache and download each archive
from its `url` in the [manifest](../crates/keymason-sys/openssl-sources.json). Name the OpenSSL
archive `openssl-3.5.9.tar.gz` and each GitHub archive `<commit>.tar.gz`.
Set `KEYMASON_SOURCE_DIR` to their directory. Cargo's `--offline` flag
alone does not prevent the build from downloading these archives.

The executable embeds the patches so it can run without the source
checkout. It verifies each patch against the manifest before applying
it. The FIPS provider uses unmodified source. The manifest lists patches for
OpenSSL's cryptographic library (`libcrypto`) and each other component.

## Build OpenSSL and SoftHSM2

From the workspace root, choose a new private directory and run

```sh
cargo run --locked --release -p keymason-sys -- /absolute/path/to/output
```

## Link Keymason to this OpenSSL build

Cargo can pick up a system copy of OpenSSL that lacks the provider
Keymason expects. To select the build you just made, use the `[env]`
table printed by `keymason-sys`.

Either set `OPENSSL_DIR`, `OPENSSL_STATIC` and `OPENSSL_LIBS` in your shell
or save the table in a local file outside the checkout. For example,
if you saved it as `../keymason-openssl.toml`, run

```sh
cargo build --config ../keymason-openssl.toml --locked --release -p keymason
```

Pass the same `--config` file to later Cargo commands. If you set the
variables in your shell, omit `--config`.

## Troubleshooting

- **OpenSSL tests failed.** Check `build/logs` under the output directory.
  The provider and `libcrypto` have separate test logs.
- **Keymason rejected an existing installation.** Check that `OPENSSL_DIR`
  points to the intended `install` directory. If the recorded tools or
  installed files changed, rebuild in a new directory.
