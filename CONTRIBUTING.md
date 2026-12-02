# Contributing

Thanks for helping. Issues and pull requests are welcome.

## Before you start

For anything larger than a small fix, open an issue first so we can agree on the approach. Security problems go
through [SECURITY.md](SECURITY.md), never a public issue.

## Working on it

```sh
cargo fmt --all
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

The PostgreSQL storage tests need a database: set `OAUTH_PROVIDER_TEST_POSTGRES_URL` to an empty database they may
write to, for example `postgres://postgres:postgres@localhost:5432/oauth_provider_test`. Without it they're skipped
locally, and they fail in CI.

## What we look for

- A test for every change in behaviour. A change to `Storage` comes with a conformance test in
  `oauth-provider-storage-tests`, and every implementation must pass it.
- Docs on every public item, saying what it does and when it errors.
- No new dependency without a reason. The core crate stays free of web frameworks and databases.
- An entry in `CHANGELOG.md` under Unreleased.
- Specs cited by number (RFC 8707, section 2) where a rule comes from one.

By contributing, you agree that your contributions are licensed under the Apache-2.0 licence.

## Releasing

A release is a version bump: change `version` under `[workspace.package]` in `Cargo.toml`, move the changelog's
Unreleased entries under the new version, and merge. Once CI passes on main, `.github/workflows/release.yml` publishes
every crate to crates.io with trusted publishing (GitHub's OIDC token, no stored crates.io token).
