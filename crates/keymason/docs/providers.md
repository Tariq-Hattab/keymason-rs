# OpenSSL providers

## Approved mode

[Certificate #5586][certificate] covers the OpenSSL FIPS Provider 3.5.9
in approved mode. It does not cover Keymason or applications that use it.

The [provider][provider] can change modes between operations. The caller
must also meet the requirements for key use, operation order and entropy
in [section 2.4 of the security policy][policy]. [Section 11][provider-setup]
covers installation.

### Keymason policies

- `Library::approved_only()` selects the FIPS provider and applies
  Keymason's restrictions on algorithms, key sizes and uses. Selecting
  this policy alone does not establish that an operation ran in approved mode.
- `Library::unrestricted()` selects OpenSSL's default provider. It allows
  algorithms such as ChaCha20-Poly1305 that the FIPS provider does not
  implement. Input checks and caller-defined restrictions still apply.

The command line uses the approved-only policy by default. The
`--unrestricted` flag selects the default provider for commands that
support it. TLS requires an approved-only library.

OpenSSL keeps its random generator once initialized. To select the
approved-only policy at startup, call `Library::approved_only()` before
other code uses that generator. Set the provider cache directory before
initialization.

[provider]: https://docs.openssl.org/3.5/man7/provider/
[certificate]: https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586
[policy]: https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5586.pdf#page=10
[provider-setup]: https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5586.pdf#page=90
