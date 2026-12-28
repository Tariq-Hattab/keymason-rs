# keymason-tls

Connect to TLS servers from Tokio using the OpenSSL FIPS provider.

[Get started with keymason-tls](docs/getting-started.md)

## Connection settings

| Task | Guide |
| --- | --- |
| Verify the server | [Choose a host name and trust roots](docs/getting-started.md#server-identity) |
| Require hybrid key exchange | [Set the allowed groups](docs/getting-started.md#key-exchange) |
| Handle an interrupted connection | [Detect a truncated message](docs/getting-started.md#limits) |

## Build

[Build OpenSSL and SoftHSM2](../../docs/building.md) and set the environment
variables printed by `keymason-sys`. The client uses the same
[provider cache](../keymason/docs/getting-started.md#build-and-runtime-requirements)
as `keymason`.

[Changelog](../../CHANGELOG.md)
