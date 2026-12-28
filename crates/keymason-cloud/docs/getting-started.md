# Use a cloud key

Use `WrappingKey` for [key wrapping][wrap] and `Signer` for signatures.
For HMAC-SHA-256, `MacKey` accepts an Amazon Web Services (AWS) key
or a Google Cloud key version. Keymason has no Azure HMAC adapter.

Sign in with the provider's
command-line interface (CLI) before using a key. Parsing a uniform
resource identifier (URI) checks only its syntax.

A wrap context binds a key to its intended use. If you supply one,
reconstruct it from trusted application data when unwrapping.

| Provider | Example wrapping key | CLI | Wrap context |
| --- | --- | --- | --- |
| Google Cloud Key Management Service (KMS) | `gcp-kms://projects/my-project/locations/global/keyRings/keys/cryptoKeys/wrapper` | `gcloud` | Supported |
| AWS KMS | `aws-kms://arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab` | `aws` | Supported |
| Azure Key Vault | `azure-kv://example-vault.vault.azure.net/keys/wrapper` | `az` | Rejected |

To keep existing data readable after rotation, store both the wrapped
bytes and the key URI returned by `wrap_new_key`. In Azure the returned
URI identifies the exact key version needed to unwrap the data key.
Keymason checks the key identifier and algorithm returned by
`az keyvault key decrypt`.

## Credentials and plaintext

To prevent another user from substituting a command that receives
plaintext keys, install each CLI in a `PATH` directory other users cannot
modify. Protect the credentials and configuration that select the account.

Plaintext keys travel through pipes. Some Google Cloud CLI commands read
signing messages and wrap contexts from private files. A crash can leave
those files behind. Use only non-secret data for those inputs.

## Google Cloud signing

To preserve the signing context for the Module-Lattice-Based Digital
Signature Algorithm (ML-DSA), Keymason computes [external mu][signing]
locally. Passing it to `gcloud` would hash it again. Keymason uses
`gcloud` to obtain an access token and sends the signing input directly
to Cloud KMS over HTTPS. The connection requires TLS 1.3 and a
[hybrid group][hybrid].

[wrap]: https://csrc.nist.gov/glossary/term/key_wrapping
[signing]: https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions/asymmetricSign#Digest
[hybrid]: ../../keymason-tls/docs/getting-started.md#key-exchange
