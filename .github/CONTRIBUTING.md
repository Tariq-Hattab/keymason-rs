# Contributing to Keymason

## Development

- [Build Keymason](../docs/building.md)
- [Enable `pre-commit` and `commit-msg`](../docs/pre-commit.md)
- [Run the tests](../docs/testing.md)
- [Check examples and documentation](../docs/documentation.md)
- [See which jobs run in continuous integration](../docs/ci.md)
- [Prepare a release](../docs/releases.md)

## Commits

Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/).
Scope a change to one crate with its short name, as in
`fix(keystore): reject a missing token before opening the store`.

Use `feat` for features, `fix` for bug fixes and `perf` for performance
improvements. Describe migration steps in a `BREAKING CHANGE:` footer.
