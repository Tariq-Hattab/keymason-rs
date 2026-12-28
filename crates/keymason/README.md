# keymason

Hash and authenticate messages, encrypt data, wrap keys and verify signatures.

[Get started with keymason](docs/getting-started.md)

## Examples

| Task | Example |
| --- | --- |
| Authentication | [Detect a change to an invoice](docs/getting-started.md#authenticate-a-message) |
| Key wrapping | [Bind a data key to an account](docs/getting-started.md#wrap-a-data-key) |
| Signatures | [Verify a release manifest](docs/getting-started.md#verify-a-signature) |

## Library policies

`Library::approved_only()` selects the OpenSSL FIPS provider.
`Library::unrestricted()` selects OpenSSL's default provider.
See [approved mode](docs/providers.md#approved-mode) for the conditions
of certificate #5586 and [Keymason policies](docs/providers.md#keymason-policies)
for the restrictions each library applies.

## Documentation

- [Build Keymason](../../docs/building.md)
- [Configure the provider cache and memory protection](docs/getting-started.md#build-and-runtime-requirements)
- [Changelog](../../CHANGELOG.md)
