# Documenting Keymason

- Document public items in rustdoc. Cover defaults, units, side effects
  and [failure conditions][errors] that matter to callers. Show the expected
  result in a [doctest][doctests].
- Explain why each `unsafe` block meets its requirements in a `// SAFETY:`
  comment. For a workaround, link the issue or test that explains the risk.
- Link unfamiliar terms to the official definition or the
  [Keymason glossary](GLOSSARY.md). Cite the section
  that imposes a requirement. Distinguish it from a Keymason default.

[errors]: https://rust-lang.github.io/api-guidelines/documentation.html#function-docs-include-error-panic-and-safety-considerations-c-failure
[doctests]: https://doc.rust-lang.org/rustdoc/write-documentation/documentation-tests.html

## Examples and command help

The examples in [Getting started](../crates/keymason/docs/getting-started.md)
run as documentation tests. After [building Keymason](building.md), run
`cargo test --locked --release -p keymason --doc`.

After changing a flag, check its spelling, default and input format in
the command's help, e.g. `keymason crypto enc --help`.

## Spelling and style

The [pre-commit hook](pre-commit.md) runs Vale on changes to Markdown and
Rust files. The [acronym rule](../.github/vale/styles/Keymason/Acronyms.yml)
lists terms that need no expansion. For a new product name, check the
[Vale vocabulary](../.github/vale/styles/config/vocabularies/Keymason/accept.txt)
and [Hunspell dictionary](../.github/config/keymason.dic).

## Hosted documentation

To reproduce the docs.rs build on Linux, install the OpenSSL and
`pcsc-lite` development headers and run
`DOCS_RS=1 cargo doc --locked --release --workspace --no-deps`.
This build omits OpenSSL and SoftHSM2. Leave `DOCS_RS` unset for other
builds, tests and package verification.
