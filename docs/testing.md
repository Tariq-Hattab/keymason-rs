# Testing Keymason

## Core and TLS

[Build OpenSSL and SoftHSM2](building.md) first.

```sh
cargo test --locked --release -p keymason -p keymason-tls --no-fail-fast
```

## Keystore tests

- The Linux disk-full test **fills the filesystem** at `KEYMASON_TEST_FULL_FS_DIR`.
  Use a private 4 MiB `tmpfs` mount. See the [Linux setup](../.github/workflows/linux.yml).
- Token tests initialize [software tokens](GLOSSARY.md#tokens).
  Set `SOFTHSM2_CONF` to a configuration with an empty private token directory
  and `KEYMASON_TEST_PKCS11_MODULE` to the SoftHSM2 library.
- One manual test under `yubikey-test` locks the PIN. Use a dedicated device
  and have its PIN unblocking key (PUK) available.

Tests leave files in `KEYMASON_TEST_DIRECTORY`. Use a private directory
and test data. Set `KEYMASON_TEST_PYTHON` to a Python interpreter with
`cryptography` for the independent keystore reader. See the pinned packages
for [Windows](../scripts/ci/windows-test-requirements.txt) and
[macOS](../scripts/ci/macos-test-requirements.txt).

```sh
cargo test --locked --release -p keymason-keystore --features pkcs11
```

## Cloud tests

Install Python's `cryptography` package and the command-line interface (CLI)
for each provider you want to test. Amazon Web Services (AWS) requires
CLI v2. The tests simulate login and key operations locally.
They cannot verify a cloud account's permissions.

| Test | Command |
| --- | --- |
| Rotation and recovery for one provider | `python -B scripts/ci/test_cloud_cli.py gcloud` |
| All three providers | `python -B scripts/ci/test_cloud_cli.py` |
| AWS Key Management Service (KMS) recovery and deletion | `python -B scripts/ci/test_kms.py` |

Use `gcloud` for Google Cloud, `aws` for AWS or `az` for Azure.
After rotation, existing [slots](GLOSSARY.md#keys-and-access) must still unlock.
A replacement slot must use the new key version unless it pins an older one.

For Rust tests that launch Python, set `KEYMASON_CLOUD_TEST_PYTHON` if
`python3` on Unix or `python` on Windows lacks the required packages.
The AWS tests schedule keys for deletion. If you set
`KEYMASON_TEST_KMS_EMULATOR_PORT` yourself, use a dedicated test emulator.

## Fuzzing

[libFuzzer](https://llvm.org/docs/LibFuzzer.html#options) generates inputs
indefinitely by default. To limit runner time, the [workflow](../.github/workflows/fuzz.yml)
allows 120 seconds per run. A passing run only covers the inputs tried
in that time. To catch hangs, the [script](../scripts/ci/fuzz.sh) fails
the run if a single input takes longer than 60 seconds.

```sh
bash scripts/ci/fuzz.sh 120 token_files
```

Omit `token_files` to run all six targets. The script runs `token_files`
twice so AddressSanitizer can also check SoftHSM2. Each run gets its own
120 seconds.
