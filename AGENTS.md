# Repository instructions

This repository owns the published Rust client and agent SDK crate for supported Thalovant public API and HiveMind runtime contracts. Read the platform contracts in `../infra-manifests/docs/thalovant-platform/` when available.

Rules:

- `Cargo.lock` is committed. Change it together with the dependencies in `Cargo.toml`, with `CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback` set, so that every version builds on Rust 1.88. CI fails when it is out of date.
- Preserve semantic-version compatibility with the documented Rust and Thalovant API support window.
- Update public types, implementation, examples, tests, changelog, version, and public documentation together for observable contract changes.
- Consume additive server behavior only after compatible server support exists.
- Never publish credentials, crates.io tokens, identity files, or generated secrets.
- Do not create a release for internal platform changes with no Rust SDK impact; record `no SDK impact` in the coordinated change instead.
- Validate package contents and an install from crates.io before declaring a release complete.
- Update affected `docs.thalovant.com` SDK pages in the same release train.
- Sign-in: keep device login (`login_with_browser`, `login_with_browser_as`, `begin_device_login`, `poll_device_login`, `describe_device_login`) unchanged; `interactive_login` prefers browser sign-in and falls back to device login only before the browser is opened. Never log or return the authorization code, the PKCE verifier, the state or a token in an error. `tests/conformance/browser-login-vectors.json` is the shared contract, vendored byte for byte from the Python reference (its `docs/browser-login-porting.md`); `tests/browser_login.rs` and `src/loopback_tests.rs` run it.

Validate with `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all-features`, and `cargo package --allow-dirty --list`. A published release also requires a clean crate to resolve `thalovant@<version>` from crates.io and pass `cargo check`.

Rollback by yanking the broken crate version when necessary and publishing a corrected patch release. Never replace an existing crate artifact.
