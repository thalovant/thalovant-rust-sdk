## 2026-12-15: default port 5679 and `hub_http_port`

Changed: `src/identity.rs` (`DEFAULT_PORT`, the `hub_http_port` alias, `THALOVANT_HUB_HTTP_PORT`, test `default_port_is_5679_and_every_spelling_is_read`), `Cargo.toml`/`Cargo.lock` 0.19.11, `contracts/sdk-parity.json`, `CHANGELOG.md`, `AUDIT.md`. Seven of eight SDKs defaulted to 5679; Rust alone used 443.

Verification: `cargo test` (353 lib tests and the integration suites pass), `cargo clippy --all-targets -- -D warnings`, `cargo fmt`, `check-sdk-parity.py --release`.

Transparency Report: AI model Claude Sonnet 5.5 (Claude Code). Actions: counted the defaults, changed the default and aliases, wrote the test and notes. Oversight: decision confirmed by the owner; PR review and CI.

