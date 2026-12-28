# Run Keymason from the shell

## Build

1. [Build OpenSSL and SoftHSM2](../../../docs/building.md) and set the
   environment variables printed by `keymason-sys`.
2. Compile the command-line tool.

   ```sh
   cargo build --locked --release -p keymason-cli
   ```

The program is `target/release/keymason`. These Cargo features determine
which [unlock slots][slots] you can add to a keystore.

| Feature | Slot kind | Default |
| --- | --- | --- |
| `yubikey` | A key in a YubiKey's Personal Identity Verification (PIV) slot | On |
| `pkcs11` | A key on a Public-Key Cryptography Standards (PKCS) #11 [token][tokens] | Off |
| `cloud` | A cloud key | Off |

## Run a command

```text
keymason [GLOBAL OPTIONS] crypto COMMAND [OPTIONS]
keymason crypto dgst --input report.pdf
```

- Use `--input -` to read from standard input.
- Commands print JSON on standard output. `dgst` prints one result per file.
- Help goes to standard output. Prompts and logs go to standard error.
- Errors use `{"error":"MESSAGE"}`. If the authentication tag fails
  verification, `enc --decrypt` returns this error and exits with status 1.
- When verifying a signature or message authentication code (MAC), a
  mismatch returns `"valid":false` and exits with status 1.

| Exit status | Meaning |
| --- | --- |
| 0 | The command succeeded. |
| 1 | The operation failed, or a signature or tag did not match. |
| 2 | The arguments or a JSON request are not valid. |
| 3 | Process protection, OpenSSL or the FIPS provider failed to start. |

## Secrets

To keep other users from reading a secret in the process list, supply
it through a prompt, a private file or standard input.

- `--wrapping-key SPEC` states where a passphrase or PIN comes from.
  `file:PATH` reads a file that only this account can read. `stdin` reads
  standard input. For a cloud slot, `SPEC` is the uniform resource
  identifier (URI) of the cloud key.
- Without `--wrapping-key`, the command prompts at the terminal. It prompts
  twice for a new passphrase.
- Exactly one line ending is removed from the end of a passphrase.
- `--key-file` takes a file that holds a key as one line of hex. Restrict read
  access to your account.
- With [`enc --key-stdin --input -`](crypto.md#enc), put the key on the
  first line and the message after the newline.

To retain access if you lose your password, save the recovery key
separately. The command that creates its slot displays it only once.

The JSON reader for `provider --run` and `key --import-version` keeps its
own copy of the request text until the program exits.

## Global options

| Option | Meaning |
| --- | --- |
| `--log-level LEVEL` | `off`, `error`, `warn`, `info`, `debug` or `trace`. The default is `warn`. |
| `--log-format FORMAT` | `text` or `json`. The default is `text`. |
| `--cache-dir PATH` | The private folder that holds the extracted FIPS provider. `auto` uses the per-user cache folder. |
| `--entropy-source SOURCE` | Seeds the random generator from the operating system (`SEED-SRC`) or variations in CPU timing (`JITTER`). |
| `--unrestricted` | Switches supported commands from [approved-only](../../keymason/docs/providers.md#keymason-policies) to OpenSSL's default provider. |

[slots]: ../../../docs/GLOSSARY.md#keys-and-access
[tokens]: ../../../docs/GLOSSARY.md#tokens
