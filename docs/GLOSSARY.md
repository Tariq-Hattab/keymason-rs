# Glossary

## Keys and access

- A **named key** keeps its name across rotations. An application that
  encrypts with `records` picks up the new version automatically.
- The **master key** protects the keystore contents and the credentials
  for the local [SoftHSM2 token](#tokens).
- Each **unlock slot** gives you an independent way to recover the
  master key. If you add a recovery slot, you can open the keystore even
  if you forget the password.

## Tokens

A **token** stores cryptographic keys. For example, it can sign a
message and return the signature without exposing the private key.

Keymason uses [SoftHSM2](https://www.softhsm.org/) as its local software
token. It keeps the named keys in the [token directory][token-dir].
An optional hardware token such as a YubiKey can unlock the keystore.
The named keys stay in SoftHSM2.

A **token slot** is where a driver looks for a token. For example, a
smart card reader provides a slot and the card is the token. A slot
index can point to a different device after you reconnect it. Use
`OpenOptions::token_serial` to select the device that should receive the PIN.

## Data key

A [data key][envelope] encrypts a file or message. A second key encrypts
the data key. This is called [key wrapping][wrap]. You can replace the
wrapping key without encrypting the file again.

## Wrapping and rotation

| Operation | Effect on existing data |
| --- | --- |
| Rotate `records` | New messages use the new version. Earlier messages still need the version that encrypted them. |
| Rotate a cloud key | Existing unlock slots still need the old key or version. |
| Rewrap a data key | Only the wrapped copy changes. The same data key still decrypts the messages. |
| Reencrypt the keystore | Keymason replaces the master key, token key and token credentials. Old backups may still grant access to old keys. |

A **wrap context** lets you restrict where a wrapped key works. If you
wrap it for account `42`, unwrapping it with account `39` fails.
Use the account ID from your application when you unwrap the key.
See [cloud provider support][cloud] and [revoking access][revoke].

## Detecting a rollback

An old backup can pass every integrity check. To detect a **rollback**,
keep a separate record of the latest write. Keymason compares that
record with the file's write count (**generation**). If the record says
42 and the file says 39, a normal open fails. Restoring both from the
same backup hides the rollback.

- **Substitution** means a different keystore has replaced yours at the
  same path. Save the **store identity** separately when you create the
  keystore and compare it when opening the file.
- **Store identity** combines a random ID with a **commitment** computed
  from that ID and the master key. A replacement file with a different
  master key cannot match the identity by copying the ID.
- An **anchor** identifies one saved copy by its store identity,
  generation and [message authentication code][mac] for the header.
  This code distinguishes different contents at the same write count.
- `FreshnessStore` records the keystore at each path, its last completed
  write and any pending write. The command-line interface (CLI) stores
  this information in the file you specify with `--witness`.

Use **restore** to accept an older copy you have verified. Use **salvage** to
recover readable records from a damaged file. See [recovery][recovery].

### Audit chain

Each entry after the first links to the preceding entry. The **audit
head** identifies the last entry. When you import a key, Keymason records
the source's audit head so you can trace the import. It does not verify
the source's history.

## Encrypted messages

Keep the entire output of `aead_seal`. It contains a **derivation ID**
that Keymason uses with your key to recreate the message key, followed
by the [nonce, ciphertext and authentication tag][aead].

If you encrypt a record with its account ID as [associated data][aead],
supply that ID separately when decrypting. A different ID causes
decryption to fail.

## Key derivation

To reproduce a wrapping key with `derive_key_encryption_key`, supply the
original passphrase, [salt and iteration count][salt] to the
[key derivation function][kdf].

## Signatures

A cloud key can change without a change to its name. To detect a
replacement, append `#sha256=` and the expected public key **fingerprint**
to the signer's uniform resource identifier (URI). Keymason compares it with
the SHA-256 hash of the public key's DER-encoded `SubjectPublicKeyInfo`.

For a [composite signature][composite], Keymason checks both signatures.
If either fails, verification fails.

### Cloud signing inputs

Keymason includes the signing context when it computes the
[external mu digest][mu] for the Module-Lattice-Based Digital Signature
Algorithm (ML-DSA). Passing the digest to `gcloud` as a message would
hash it again. Keymason gets an [access token][access] from `gcloud`
and submits the digest directly to Google Cloud.

## Key encapsulation

After [key encapsulation][kem] with `kem`, send the ciphertext to the
recipient and keep the shared secret private.
See [FIPS 203][mlkem] for the Module-Lattice-Based Key-Encapsulation
Mechanism (ML-KEM).

## Server identity

### Subject alternative names

If you connect to an IP address and pass `api.example.com` as `host`,
Keymason checks the certificate's [subject alternative names][san]
against `api.example.com`. A match in the common name alone fails the
[identity check][identity]. For an internationalized name, pass the
[A-label][alabel] form, such as `xn--bcher-kva.example`.

### Trust roots and mutual TLS

`Roots::Mozilla` uses Mozilla's trusted certificates. `Roots::Pem` trusts
only the certificates you supply. For [mutual TLS][mutual], provide a
`ClientIdentity` so the server can authenticate the client too.

## Key exchange groups

Keymason's [group list][tls] controls what the server can select.
Requiring hybrid exchange excludes `P-384` and `P-256` on their own.
A server that supports only those two groups cannot connect.

### TLS preferences

Moving a [group][groups] to the top of the list expresses a preference.
The server can still choose any group both sides allow. In TLS 1.3,
[OpenSSL][shares] sends a [key share][share] for the first available
group. Choosing another group can cost an extra round trip.

Keymason lists `SecP384r1MLKEM1024` first for its ML-KEM-1024 parameters.
The [Commercial National Security Algorithm Suite (CNSA) 2.0][suite]
specifies those parameters. Keymason chooses the order. Requiring hybrid
exchange still permits both groups that use ML-KEM-768.

## Storage and memory

- **Secret buffers**. By default, Keymason [locks memory][lock] for keys
  and passwords. Decrypted messages can use unlocked memory. Keymason
  wipes its secret buffers on drop. Other copies need separate protection.
- **Staging file**. Keymason writes a replacement file before renaming
  it over the destination. A crash can leave the temporary file behind.
- [Hard links and junctions][links] can give another path access to
  the same files. See [token directory checks][token-dir].

## Providers and builds

The **provider cache** is the private directory where Keymason extracts
the [OpenSSL provider][provider] at runtime. [`keymason-sys`][build]
builds the provider that Keymason embeds. See [approved mode][policy]
for the restrictions on its use.

### Test inputs

Each [fuzz target][fuzz] exercises one part of the keystore with generated
inputs. To catch memory errors inside SoftHSM2, the [fuzzing script][fuzzing]
runs `token_files` a second time with [AddressSanitizer][asan] enabled in
the C++ module.

[wrap]: https://csrc.nist.gov/glossary/term/key_wrapping
[envelope]: https://docs.cloud.google.com/kms/docs/envelope-encryption
[cloud]: ../crates/keymason-cloud/docs/getting-started.md
[revoke]: ../crates/keymason-keystore/docs/storage.md#revoking-access
[recovery]: ../crates/keymason-keystore/docs/storage.md#recovery
[mac]: https://csrc.nist.gov/glossary/term/message_authentication_code
[aead]: https://datatracker.ietf.org/doc/html/rfc5116#section-2.1
[salt]: https://datatracker.ietf.org/doc/html/rfc8018#section-4
[kdf]: https://csrc.nist.gov/glossary/term/key_derivation_function
[composite]: https://datatracker.ietf.org/doc/html/rfc10073#section-3.2
[mu]: https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions/asymmetricSign#Digest
[access]: https://datatracker.ietf.org/doc/html/rfc6749#section-1.4
[kem]: https://csrc.nist.gov/glossary/term/key_encapsulation_mechanism
[mlkem]: https://csrc.nist.gov/pubs/fips/203/final
[san]: https://datatracker.ietf.org/doc/html/rfc5280#section-4.2.1.6
[identity]: https://datatracker.ietf.org/doc/html/rfc9525#section-6
[alabel]: https://datatracker.ietf.org/doc/html/rfc5890#section-2.3.2.1
[mutual]: https://datatracker.ietf.org/doc/html/rfc8446#section-4.4.2
[tls]: ../crates/keymason-tls/docs/getting-started.md#key-exchange
[groups]: https://datatracker.ietf.org/doc/html/rfc8446#section-4.2.7
[share]: https://datatracker.ietf.org/doc/html/rfc8446#section-4.2.8
[shares]: https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/#description
[suite]: https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF#page=7
[lock]: https://man7.org/linux/man-pages/man2/mlock.2.html
[links]: https://learn.microsoft.com/en-us/windows/win32/fileio/hard-links-and-junctions
[token-dir]: ../crates/keymason-keystore/docs/storage.md#the-token-directory
[provider]: https://docs.openssl.org/3.5/man7/provider/
[policy]: ../crates/keymason/docs/providers.md#approved-mode
[build]: ../crates/keymason-sys/README.md
[fuzzing]: testing.md#fuzzing
[fuzz]: https://llvm.org/docs/LibFuzzer.html#fuzz-target
[asan]: https://clang.llvm.org/docs/AddressSanitizer.html
