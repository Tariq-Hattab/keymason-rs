# Keymason

## Regression tests

- A request can succeed under one [library policy](crates/keymason/docs/providers.md#keymason-policies)
  and fail under the other. When changing an algorithm restriction, test
  the same request under both policies.
- If a crash interrupts a write, the [rollback check](docs/GLOSSARY.md#detecting-a-rollback)
  may reject the file on disk. Test a crash after recording the pending
  write but before replacing the file. Then try to reopen the keystore.
- A cloud key can rotate while existing slots still depend on its old
  version. Test opening an existing slot and replacing it. Check which
  key version each operation uses.
- The server can select any [key exchange group](crates/keymason-tls/docs/getting-started.md#key-exchange)
  both sides support. To test a hybrid-only client, offer it a server
  that supports only P-384 and check that the handshake fails.
- Scripts use both JSON output and exit status. For example, a signature
  mismatch must return `"valid":false` and exit with status 1.

## Builds and test data

- Changes to the [OpenSSL and SoftHSM2 build inputs](crates/keymason-sys/build.rs)
  can invalidate an installation. Keep the [Linux](.github/actions/linux/action.yml),
  [Windows](.github/actions/windows/action.yml) and [macOS](.github/actions/macos/action.yml)
  cache keys in sync with those inputs.
- An unexpected OpenSSL test skip can hide a change in coverage. Find out
  why the test stopped running before editing [the skip list](crates/keymason-sys/openssl-test-skips.json).
- The disk-full test fills its filesystem. Use the [isolated test setup](docs/testing.md#keystore-tests).
  Reserve hardware tests that lock the PIN for a dedicated device.
- A change to [job selection](.github/scripts/changes.py) can silently skip
  a dependent crate. Add a [regression case](.github/scripts/test_changes.py)
  showing which jobs should run and which should stay idle.

## Documentation

- Check `--help` after editing argument descriptions.
- Follow the [writing guidelines](docs/documentation.md)
  and [acronym rule](.github/vale/styles/Keymason/Acronyms.yml).
- Put user-visible changes under **Unreleased** in the [changelog](CHANGELOG.md).
  Include migration steps when users must act.
