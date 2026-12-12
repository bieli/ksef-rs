# Contributing to ksef-rs

Thank you for helping! Contributions in English or Polish are welcome.

1. Open an issue first for larger changes, so we can agree on the API.
2. Keep the crate faithful to the **official** KSeF API
   (<https://api.ksef.mf.gov.pl/docs/v2/index.html>, <https://github.com/CIRFMF/ksef-docs>).
   Do not add support for third-party proxies.
3. Every change needs tests:
   - unit tests next to the code (`#[cfg(test)]`);
   - a mock-server test in `tests/mock_api.rs` for new endpoints;
   - if it affects a real flow, extend `tests/live_test_env.rs`.
4. Before pushing:
   ```bash
   cargo fmt --all
   cargo clippy --all-targets --all-features -- -D warnings
   cargo test --all-features
   cargo test --all-features --test live_test_env -- --ignored --test-threads=1   # optional, needs network
   ```
5. Add an entry under `## [Unreleased]` in `CHANGELOG.md`.

Never put real company data, real NIPs or real credentials into tests or
issues. The KSeF TEST environment is shared by all integrators.

## Releasing (maintainers)

1. Move the `Unreleased` entries in `CHANGELOG.md` to a new `## [X.Y.Z]` section and bump `version` in `Cargo.toml`.
2. Get the commit onto `main`, then `git tag vX.Y.Z && git push origin vX.Y.Z`. Tags on other branches are rejected.
3. The `Release` workflow checks the tag, the changelog, fmt, clippy, tests and semver, then publishes to crates.io and creates the GitHub release. Versions like `1.0.0-rc.1` become GitHub pre-releases.

crates.io credentials: the secret `CRATES_TOKEN` in the GitHub environment `crates-io` (or in the repository), or Trusted
Publishing. Details are at the top of `.github/workflows/release.yml`.
