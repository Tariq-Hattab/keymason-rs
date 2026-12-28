# Cryptographic commands

See [global options](getting-started.md#global-options) and
[how to pass secrets](getting-started.md#secrets).

## `dgst`

```sh
keymason crypto dgst --input report.pdf
keymason crypto dgst --algorithm sha384 --input a.bin --input b.bin
keymason crypto dgst --hex-stdin
keymason crypto dgst --key-file mac.key --input report.pdf
```

- Repeat `--input` to process several files. Each file gets its own line of JSON.
- `--hex-stdin` reads the data as one line of hex from standard input.
- `--algorithm` defaults to `sha256`.
- `--expected HEX` compares the result and fails on a difference.
- `--key-file` computes an HMAC with the key in the file.

```json
{"algorithm":"sha256","implementation":"openssl-fips-provider","digest":"9f86d0…","file":"report.pdf"}
```

## `enc`

`enc` returns hex in `output` but decryption reads binary input.
This example uses a 32-byte hex key in `data.key` and Python 3 to decode
the ciphertext. It stops if `notes.sealed` already exists.

```sh
keymason crypto enc --encrypt --key-file data.key --input notes.txt |
  python -c '
import json, sys
sealed = bytes.fromhex(json.load(sys.stdin)["output"])
with open("notes.sealed", "xb") as file:
    file.write(sealed)
' &&
  keymason crypto enc --decrypt --key-file data.key --input notes.sealed
```

- `--algorithm` is `aes-256-gcm`, `chacha20-poly1305` or `aes-128-ecb`. The
  default is `aes-256-gcm`.
- The two authenticated algorithms derive a key per message. The
  [encrypted output][sealed] includes the derivation ID, nonce, ciphertext
  and tag. If you use `--aad HEX`, supply the same associated data for
  decryption or the tag check will fail.
- `aes-128-ecb` is unauthenticated, and equal blocks of data give equal
  blocks of output. It needs `--allow-unauthenticated`. The data must be
  whole 16-byte blocks.
- `--key-stdin` reads the key as the first line of standard input. The data
  can follow on the same stream with `--input -` or come from a file.
- `chacha20-poly1305` needs `--unrestricted`.

The `bytes` field counts input bytes. Authenticated encryption accepts
up to 16 MiB of plaintext. Decryption allows 44 extra bytes for the
message header and tag.

## `rand`

```sh
keymason crypto rand --bytes 32
keymason crypto rand --bytes 48 --format base64
```

Choose 8 to 1024 bytes with `--bytes`. Read the result from `key`.

## `genpkey` and `pkeyutl`

```sh
keymason crypto genpkey --private-key signer/private.pem --public-key signer/public.pem &&
  signature=$(
    keymason crypto pkeyutl --sign --private-key signer/private.pem --input release.tar |
      python -c 'import json, sys; print(json.load(sys.stdin)["signature"])'
  ) &&
  keymason crypto pkeyutl --verify --public-key signer/public.pem \
    --signature "$signature" --input release.tar
```

- `genpkey` defaults to the [composite signature][signature]
  `mldsa65-ecdsa-p384-sha512`. Both parts must verify.
  Use `--algorithm ecdsa-p384-sha384` for a P-384 signature alone.
- Give `genpkey` two distinct names in the same new folder. The parent
  of that folder must already exist. The command publishes the folder in
  one rename after both files have been written and flushed. A failure
  can leave a private staging folder at the reported path.
  `--wrapping-key` supplies the passphrase for the private key.
- `pkeyutl --sign` prints the base64 signature and the key identifier.
- `pkeyutl --verify --expect-key-id sha384:HEX` also checks which key the
  public key file holds.
- A signature that does not match prints `"valid":false` and exits with 1.

## `provider`

`provider --capabilities` lists the provider's algorithms, Keymason's
support for each one and the restrictions it applies. For the conditions
that govern a particular operation, see [approved mode](../../keymason/docs/providers.md#approved-mode).

`provider --run --input REQUEST` runs one operation from a JSON request.
Pass a file path or `-` for standard input.

- `version` is `1`.
- `operation` is `digest`, `mac`, `cipher`, `kdf`, `random`,
  `key-management`, `signature`, `asymmetric-cipher`, `key-agreement` or
  `kem`. Use `kdf` for [key derivation][derive] and `kem` for
  [key encapsulation][kem].
- Use the exact `algorithm` name from `provider --capabilities`.
- A field whose name ends in `_hex` holds bytes as hex.
- A field whose name ends in `_pem` holds a key in PEM text.
- An unknown field is rejected.

```sh
keymason crypto provider --run --input -
```

```json
{
  "version": 1,
  "operation": "kdf",
  "algorithm": "HKDF",
  "digest": "SHA256",
  "mode": "EXTRACT_AND_EXPAND",
  "purpose": "key-establishment",
  "key_hex": "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
  "salt_hex": "000102030405060708090a0b0c",
  "info_hex": "f0f1f2f3f4f5f6f7f8f9",
  "output_bytes": 42
}
```

Read the derived key from `result.data_hex`.

```json
{
  "status": "ok",
  "operation": "provider-run",
  "request_version": 1,
  "service": "kdf",
  "algorithm": "HKDF",
  "result": {
    "kind": "bytes",
    "data_hex": "3cb25f…"
  }
}
```

A verification that fails prints `"valid":false` and exits with 1.

[sealed]: ../../../docs/GLOSSARY.md#encrypted-messages
[signature]: https://datatracker.ietf.org/doc/html/rfc10073#section-3.2
[derive]: https://csrc.nist.gov/glossary/term/key_derivation_function
[kem]: https://csrc.nist.gov/glossary/term/key_encapsulation_mechanism
