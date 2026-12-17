## 2026-12-17: records Python reference f6b116c53a12

Changed: `contracts/sdk-parity.json` only. In the Python SDK a connection attempt no longer holds the session's lock, so a redial that hangs blocks neither later questions nor `close()` (thalovant-python-sdk #131). Read, not reproduced: `warm`, `connect` and `run` hold the `held` mutex across `ensure`, and `call_within` and `close` lock it with no bound (`src/session.rs`). No code change in this entry; it is listed for a follow-up.

Verification: `check-sdk-parity.py --workspace` with all eight consumers; CI.

Transparency Report: AI model Claude Sonnet 5.5 (Claude Code). Actions: read the reference change and this SDK's session, appended the digest, this entry. Oversight: task set by the owner; CI; no line-by-line human review.

## 2026-12-17 - A question waits for a connection that dropped

Before: a question asked while the link was down for a second or two (a hub restart, a wifi roam), or whose link died before its first byte went out, failed at once and was lost. Now `Client::ask_with_options()` (`src/client.rs`, `src/question.rs`) and `HubSession::ask()` (`src/session.rs`) wait for the link, at most 6 s, and send it then. Nothing is sent again once any byte of it may have been written: the hub does not deduplicate by request id, and a second copy could switch a light twice or set two timers.

Verification: `src/transport_noise_tests.rs` cuts a real local connection (down for a while, dead before the first byte, dead after the question arrived, never back), plus the full test suite. `contracts/sdk-parity.json` records Python reference `74308d18b1bf` and the new evidence hashes. Not tried against a production hub or on a device.

Transparency Report: AI model Claude Sonnet 5.5 (Claude Code). Actions: implementation, tests and these notes. Oversight: task delegated by the owner; CI on the PR; no line-by-line human review before merge.

## 2026-12-15: default port 5679 and `hub_http_port`

Changed: `src/identity.rs` (`DEFAULT_PORT`, the `hub_http_port` alias, `THALOVANT_HUB_HTTP_PORT`, test `default_port_is_5679_and_every_spelling_is_read`), `Cargo.toml`/`Cargo.lock` 0.19.11, `contracts/sdk-parity.json`, `CHANGELOG.md`, `AUDIT.md`. Seven of eight SDKs defaulted to 5679; Rust alone used 443.

Verification: `cargo test` (353 lib tests and the integration suites pass), `cargo clippy --all-targets -- -D warnings`, `cargo fmt`, `check-sdk-parity.py --release`.

Transparency Report: AI model Claude Sonnet 5.5 (Claude Code). Actions: counted the defaults, changed the default and aliases, wrote the test and notes. Oversight: decision confirmed by the owner; PR review and CI.

