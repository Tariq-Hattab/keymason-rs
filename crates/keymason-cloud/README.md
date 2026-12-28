# keymason-cloud

Wrap data keys and sign messages with cloud keys.

[Get started with keymason-cloud](docs/getting-started.md)

## Providers

| Provider | Command | Operations |
| --- | --- | --- |
| Amazon Web Services (AWS) Key Management Service (KMS) | `aws` | [Key wrapping](docs/getting-started.md), signing and HMAC-SHA-256 |
| Google Cloud KMS | `gcloud` | Key wrapping, [signing](docs/getting-started.md#google-cloud-signing) and HMAC-SHA-256 |
| Azure Key Vault | `az` | [Key wrapping](docs/getting-started.md) and signing |

Sign in with the provider's command-line tool before using a key.
See [credentials and plaintext](docs/getting-started.md#credentials-and-plaintext)
for how the tools handle sensitive inputs.

## Documentation

- [Build Keymason](../../docs/building.md)
- [Wrap and rotate keys](../../docs/GLOSSARY.md#wrapping-and-rotation)
- [Changelog](../../CHANGELOG.md)
