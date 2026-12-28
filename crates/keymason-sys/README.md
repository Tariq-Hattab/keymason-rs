# keymason-sys

Build OpenSSL, its FIPS provider, Jitterentropy and SoftHSM2 from pinned sources.
The output includes the OpenSSL utility, static libraries, headers,
a patched SoftHSM2 module and the build record in `openssl-build.json`.
The build copies upstream licenses to `install/licenses/`.

[Build Keymason](../../docs/building.md)

## Build inputs

| Input | Purpose |
| --- | --- |
| [Source manifest](openssl-sources.json) | Archive locations, hashes and patches |
| [Third-party notices](NOTICES/) | Attribution and license terms for the code in the patches |
| [OpenSSL test exceptions](openssl-test-skips.json) | Expected skips and failures by platform |
| [Local archives](../../docs/building.md#sources) | Sources for an offline build |

## Reusing an installation

A change to the source files or build tools can invalidate an existing
installation. `keymason-sys` checks the build record before reuse.
If the check fails, build into a new directory.

## Documentation

- [Link Keymason to OpenSSL](../../docs/building.md#link-keymason-to-this-openssl-build)
- [Troubleshoot missing tools](../../docs/building.md#why-the-build-checks-permissions)
- [OpenSSL provider requirements](../keymason/docs/providers.md#approved-mode)
- [Changelog](../../CHANGELOG.md)
