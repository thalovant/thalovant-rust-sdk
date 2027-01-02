# Audit

## 2027-01-01: fixed, the tests and the SBOM tool ran in the job that publishes

Not run: a publish workflow cannot be tried without publishing. The next release is the test.

Found on `main` at `a8fb285`: the job `publish` of `.github/workflows/publish.yml` (line 32) is bound to the environment `crates` and has `id-token: write` (line 44), and any step of such a job can ask for the identity. In it ran `cargo clippy` (line 111), `cargo test` (119), `cargo package`, which compiles the crate (130, 134), `cargo install cargo-cyclonedx` (138) and `cargo publish --dry-run`, which compiles it again (185). A build script, a macro, a test dependency or the SBOM tool could have published a crate or signed an attestation.

Fixed: the job `build` does all of that with `contents: read` and no environment. The job `publish` compiles nothing and installs nothing: `cargo package --locked --no-verify`, `cmp` against the crate `build` compiled, `cargo publish --locked --no-verify`, `cmp` against what crates.io serves.

Still open:

- **The SBOM is signed as the build job wrote it.** The crate is compared byte for byte; the SBOM is only looked up by its file name.
- **cargo and rustup still run in the publish job**, installed by the pinned `dtolnay/rust-toolchain`, because only cargo can publish a crate. They read this repository's files at the tag (a `.cargo/config.toml`, if one is ever added) and the registry index, and run no code of a dependency.
- **`auto-release.yml` runs the tests in the job that then creates the release.** The token of its `release` job can write contents and start workflows (`auto-release.yml:10-12`) and is given to the last two steps, after clippy and the tests ran in the same job. It cannot publish, which needs the approval. Not changed here.

## 2027-01-01: fixed, the access key went out unencrypted on `ws://`; two API reads were missing

Nothing here was compiled or run: it was written on a machine that may not build. The tests named below have never run.

Found on `main` at `bc8a43a`:

- **The access key on a cleartext link.** `authorized_wss_url` (`src/transport.rs:3688`) took `ws://` for any host and put `authorization` (base64 of `user-agent:access_key`) in the URL. The key alone opens no session, since the Noise key comes from the password, but it should not be readable.
- **No `get_profile` and no `list_clients`.** The Python reference has both (`src/thalovant/control.py:1376` and `:2931`).
- **`Cargo.lock` was ignored** (`.gitignore:2`). `publish.yml` passed `--locked` to `cargo package` and `cargo publish`, but the lock file it obeyed was made in the same job by the clippy step: the dependencies of a release were whatever was newest that minute.

Fixed:

- `ws://` is refused before the key is added and before the dial, unless the host is loopback (`is_loopback_host`) or the caller set `allow_cleartext(true)`. Tests: `a_ws_endpoint_off_this_machine_is_refused`, `a_ws_endpoint_on_this_machine_is_dialled`, `allow_cleartext_lifts_the_refusal_and_wss_never_needed_it` (`src/transport.rs`); `a_ws_hub_off_this_machine_is_refused_before_the_dial`, `allow_cleartext_is_off_by_default_and_shared_by_clones` (`src/transport_noise_tests.rs`).
- `HubSession::run` returns that refusal at once (`keep_up`, `src/session.rs`), and a question does not wait for the link (`worth_waiting_for`, `src/question.rs`). `ThalovantError::is_cleartext_refused` reads it from how the message begins, as `is_hub_refused` does, so `Connection(_)` still catches it. `HubSession::for_identity_with_cleartext` opts in. Tests (`src/session.rs`): `run_returns_a_refused_ws_address_at_once`, `run_reports_a_refused_ws_address_a_warm_already_met`, `a_question_does_not_wait_for_a_refused_ws_address`, `a_session_for_an_identity_can_allow_cleartext`; and `a_refused_cleartext_address_is_a_connection_error_of_its_own_kind` (`src/errors.rs`).
- `ControlPlane::get_profile` and `list_clients` (`src/control.rs`). Tests: `get_profile_reads_what_is_inside_data`, `list_clients_sends_the_references_query_and_returns_the_answer`, `profile_and_client_reads_are_refused_like_every_other_read`.
- `Cargo.lock` is committed, made with `CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback` so that it builds on Rust 1.88. `auto-release.yml` raises this crate's version in it in the version commit, and checks it with `cargo metadata --locked` before the push. Clippy and the tests run with `--locked` in `ci.yml`, `auto-release.yml` and `publish.yml`. The `security` job audits the committed file. `publish.yml` takes the published crate's lock file only for a tag that holds none. None of these workflow changes has run.

Still open:

- **CI no longer meets the newest dependencies.** A program that uses this crate resolves its own, and a new release of a dependency that breaks this crate shows here only when `Cargo.lock` is refreshed. Before, every CI run resolved afresh.
- **A tag without `Cargo.lock` that is not on crates.io can no longer be published**: `cargo clippy --locked` stops `publish.yml`. The next version is the way out.
- **The HTTPS and MQTT refusals of cleartext are still retried for ever** by `HubSession::run` (`keep_up`, `src/session.rs`): they are plain `Connection` errors, as before. Only the `ws://` refusal stops it.
- **`localhost` is trusted by name**, here and in `validate_control_request_url` (`src/control.rs`). A machine whose `localhost` points elsewhere sends the key there.
- **The SDKs differ on rare spellings.** `::ffff:127.0.0.1` is refused here and in Python, accepted in Go. `127.1` is accepted here, because the URL parser turns it into `127.0.0.1` before the dial, and refused in the other two.

## 2026-12-26: fixed, releases no longer depend on a stored crates.io token

Up to 0.19.22 every version was published with the long-lived `CARGO_REGISTRY_TOKEN`. 0.19.23 and 0.19.24 were published with trusted publishing, as crates.io records for both. The stored token was then deleted, from the repository and from the `crates` environment. If crates.io gives no short-lived token, the release now fails (`.github/workflows/publish.yml`): correct the publisher on crates.io and run the job again.

## 2026-12-26: fixed, a move during a dial was missed, and an old link held up the new one

Found by reading `src/session.rs` against thalovant-python-sdk #139. `HubSession::run` looked for a sleep or a new network only while it waited. A sleep while it was connecting, or a move after a question had brought up another link, was told by the unanswered ping, about 30 s later. The close of the old link also came before the new dial, for up to 2 s (`RuntimeTransport::disconnect`, `src/transport.rs`). It now looks every 2 s beside everything else, each link knows how many moves had been seen when its dial began (`Held::dialled_at`), and an old link holds up the next dial for 250 ms at most (`leave_behind`); `close()` waits for the rest. Since 0.19.24 a reply that is going out is let away first, for 250 ms at most (`Inner::replies`); Python waits for it to end. A reply its caller gave up on is not waited for. Tests: `a_sleep_during_a_dial_replaces_the_link_it_brought_up`, `a_long_dial_is_not_a_sleep`, `a_dial_that_fails_after_a_move_is_tried_again_at_once`, `a_move_just_before_a_dial_does_not_leave_its_link_behind`, `a_link_another_call_brought_up_is_replaced_for_a_later_move_only`, `an_old_link_that_does_not_close_holds_up_the_new_one_for_a_moment_only`, `a_move_does_not_take_the_link_from_under_a_reply`, `a_reply_keeps_its_link_while_it_goes_out`, `an_old_link_that_never_closes_does_not_outlive_the_session`.

## 2026-12-25: fixed, a reply waited for the question it was part of, and a move was noticed late

`HubSession::reply` (`src/session.rs`) took the session's lock, which a question holds until its answer, so a hub that asked something for that answer (`answer_home_requests` in `src/home.rs` among them) heard back only once the question had ended. It now goes over the link held at that moment. `HubSession::run` had no sign of a sleep or a new network but the unanswered ping, 30 s later; `src/moves.rs` looks for both. Tests: `a_reply_does_not_wait_for_the_question_that_holds_the_session`, `run_replaces_a_link_the_computer_moved_away_from`, `run_replaces_a_link_the_computer_slept_on`, `a_move_does_not_take_the_link_from_under_a_question`, `a_new_network_is_tried_at_once_and_from_the_first_step`.

Still open:

- A new network that gives the same address (two home routers handing out the same one) is not noticed; the ping is.
- The other SDKs have no such check (`SUGGESTIONS.md`).
## 2026-12-25: fixed, `sign_ins_run_their_vectors` failed at times on macOS

The fault was in the test's port check, not in the SDK. `tests/browser_login.rs` compares what a sign-in produced with its vector, and `closed` came from `refused(port)`: one `TcpStream::connect` to the sign-in listener's port right after the sign-in ended, counted as "still open" whenever it succeeded. On macOS it sometimes succeeded on a port that was already closed.

Measured on `macos-latest` with the sign-in tests in a loop and the check printing what it saw (run 51851882029, branch since deleted): 42 failures in 400 runs with tests built at `opt-level = 2`, 35 in 400 with the default build, so the build was never the cause (the entry this one replaces said it was, from three runs). The failing case changed from run to run. In all 77 failures the check saw the same thing: the connection opened, to the right port and from another local port; the write went through; the read ended in a reset (`ECONNRESET`) with no byte; and straight after, a second connection was refused and `127.0.0.1:<port>` could be bound again. Where the listener was really waiting (`cancelling_the_sign_in_closes_the_port_and_the_default_name_reaches_the_page`), the same check got the listener's HTTP answer, and the port could not be bound.

So the port was closed when the check ran, as `LoopbackListener::wait` and `LoopbackListener::close` (`src/loopback.rs`) intend: both drop the socket before `ControlPlane::browser_login` returns. Two guesses of the earlier entry are ruled out: nothing else had taken the port, and the SDK does not release it late.

Why macOS completes that one handshake is not established. Five plain orders of closing a listener and connecting at once, on one thread with no SDK code, never showed it in 15,000 tries (runs 51853504578 and 51854129951); it needs what the sign-in tests have around it, two test threads and other loopback traffic.

Fix: `refused` (`tests/browser_login.rs`) counts only a refused connection as refused. A connection that opens is sent `GET /port-check`: the listener answers every request it reads, with a 404 for this one, which changes nothing in a sign-in, so an answer means something listens. A connection that ends without a byte says nothing and the port is asked again, for at most 5 s; a port that never refuses is not refused. The vectors are unchanged. After the fix: 0 failures in 800 looped runs on `macos-latest`, 400 with each build (run 51853855125). The macOS job builds its tests optimized like the others (`.github/workflows/ci.yml`).

Not changed: `refused` in `src/loopback_tests.rs` uses a blocking connect and was not seen failing; in the 77 failures a blocking connect made right after the first one was refused every time.

## 2026-12-25: fixed, a session's question could outlast its timeout

`HubSession::call_within` (`src/session.rs`) put only the wait for the session under the question's deadline; the first connection and the cleanup after a failure were not, and `HubSession::close` waited for an attempt under way (left open on 2026-12-17). The recovery window was opened twice, by the session and by the client. All of it is one deadline and one window now. Tests: `an_attempt_that_hangs_bounds_neither_a_question_nor_close`, `a_question_out_of_time_before_it_is_sent_keeps_the_link` (`src/session.rs`), `a_session_question_has_one_window_for_both_layers`, `the_cleanup_after_a_question_stays_inside_its_time`, `a_question_is_not_written_after_its_window`, `a_question_too_late_for_its_turn_keeps_the_session_link`, `a_question_out_of_time_in_line_is_withdrawn_and_keeps_the_link`, `a_client_that_reconnected_in_the_window_stays_proven`, `another_send_does_not_count_as_the_question_having_gone_out` (`src/transport_noise_tests.rs`).

Still open:

- `HubSession::emit` and `connect` have no deadline: they wait for whoever holds the session, a question included (`reply` too until 0.19.22).
- Only whole messages count as heard on WSS (entry of 2026-12-23): a hub message that takes more than 30 s to arrive drops the link, which is then made again. Reading progress inside a frame would need a layer under the WebSocket library, for links slower than about 2 KB/s.

## 2026-12-25: fixed, a send was judged by a session that had not carried it

`Client::publish` (`src/client.rs`) took hold of the session's `LinkVerdict` before the write. The write runs on a task of its own (`send_detached`, `src/transport.rs`) and waits for the send path, so a drop and a redial by another task could put the frame on a newer session. The send then returned `Ok` from the older session's verdict on a link the hub had refused, or a connection error for a frame the hub had. `ConnectionControl::write_begins` now notes the session under the noise lock, as the first bytes go out, and `publish` asks that one. Tests: `a_send_carried_by_a_refused_session_is_not_sent_though_the_one_before_was_held`, `a_send_carried_by_a_held_session_is_sent_though_the_one_before_ended`, `a_close_before_the_write_does_not_hide_a_drop_after_it` (`src/transport_sent_tests.rs`). They redial inside the write; the race between two free-running tasks was not reproduced.

## 2026-12-24: fixed, a send was reported as sent on a link the hub then refused

`Client::emit` (`src/client.rs`) and every send built on it returned `Ok` once the frame was written, and `Client::healthcheck` read a link as up once this side had finished the handshake. After XX the hub's verdict on the client's key comes after that, as a close. `REFUSAL_SETTLE` only classified a close; nothing waited for it. Now `Client::publish` holds the session's `LinkVerdict` (`src/transport.rs`) across the write and waits for it; tests in `src/transport_sent_tests.rs` (`emit_on_a_link_the_hub_refuses_is_the_refusal` and one per send, `healthcheck_on_a_link_the_hub_refuses_is_not_healthy_and_says_why`, `a_close_on_the_socket_while_the_runtime_is_held_is_still_the_refusal`).

Still open:

- A refusal later than 750 ms after the handshake, and a hub that takes an event and drops it, look like success. By design: only an answer proves more (`ask`).
- `Client::healthcheck` returns a `TransportHealth`, not a `Result`, so a refusal is its `last_error` text and not a typed error (`SUGGESTIONS.md`).
- Over HTTPS a send answered 401 or 403 fails with `is_hub_refused()`, never with `is_client_key_rejected()`: nothing there says how long ago the handshake was (`HttpTransport::send_message_inner`).
- A reader held behind another task's slow write for more than 10 s makes a waiting send fail with "the hub did not confirm the session in time" (`VERDICT_WAIT_LIMIT`), though its frame was written.

## 2026-12-23: fixed, a WSS link that went silent looked up until something was sent

`WssTransport`'s read loop (`src/transport.rs`) waited on the socket with no bound, so a network that went away without closing it was noticed only when a write failed, minutes later. `next_heard` now pings after 20 s of silence and drops the link after 10 more (`a_hub_that_stops_answering_is_noticed_with_nothing_asked`, `a_quiet_hub_that_answers_pings_is_kept`), and `HubSession::ask` no longer waits out its timeout on a link that is gone (`a_question_on_a_lost_link_does_not_wait_out_its_time`). On MQTT the client's own keep-alive of 60 s does this. Open: `Client::ask` without a session still waits for its timeout. Open: only whole messages count as heard, so a hub message of up to 64 KB that takes more than 30 s to arrive (under about 2 KB/s) drops the link, which is then made again.

## 2026-12-17 - Fixed: a question was lost to a short disconnect; open: one written to a dying link

A question asked while the link was down, or whose link died before its first byte, failed at once (`Client::ask_with_options()` (`src/client.rs`, `src/question.rs`); `src/transport_noise_tests.rs`). Fixed by a bounded wait. Still open by design: a question written to a connection that is already dead but not yet known to be, or cut mid-answer, fails and is not resent, because nothing says whether the hub ran it.

## 2026-12-15: fixed, default port 443 differed from every other SDK

A hand-written identity with a host and no port got 443 here and 5679 elsewhere, and `hub_http_port` was ignored. `DEFAULT_PORT` (`src/identity.rs`) is now 5679 and the alias is read. Behaviour change for such identities; sign-in identities name their port.

## 2026-12-15: known trade-off, slashless special-scheme text loses what precedes `@`

Redaction runs on every string a hub or client map holds, so plain text that starts like a slashless special-scheme URL, such as `https:meet me @ 5pm` or `file:notes@2026.txt`, is shortened (`https: 5pm`, `file:2026.txt`). A URL reader treats those values as userinfo plus host, so they are cut on purpose: leaking a password costs more than a mangled note. Raised by CodeRabbit on the Go and Rust pull requests; not changed.

## 2026-12-15: fixed, userinfo kept in `https:user:pw@host`

Found by CodeRabbit in the previous pull request. The URL prefix required a slash or backslash after the scheme, so for a special scheme (`http`, `https`, `ws`, `wss`, `ftp`, `file`) `https:user:pw@host` kept its password in the redacted output and the identity's printed form. the URL prefix regex in `src/protocols.rs` now accepts no slash after a special scheme (case-insensitive) and still requires one for any other scheme, so `mqtt:zoé@example.com` is untouched. Tests: `src/protocols.rs` tests. Same fix as the Python reference thalovant-python-sdk #128.

## 2026-12-14: fixed in 0.19.9, credentials in URLs `Url::parse` refuses

`redact_endpoint_credentials` (`src/protocols.rs`) returned a value `Url::parse` refused unchanged, and `strip_url_userinfo` (`src/redact.rs`) only looked at strings containing `://` that parsed. So `user:pw@` stayed in `https://user:pw@host:99999`, `//user:pw@host`, a broken IPv6 literal or a value with leading whitespace, in `Debug` output and in redacted bootstrap results. Both now cut the raw authority (`parity_0_14_2` tests).

## 2026-12-14: fixed (CodeRabbit, PR 104): `retry_after()` lost the header wait on the sign-in paths

`device_token_once` (`src/control.rs`) read the poll through `send_request`, which drops the headers; `bounded_request` (`src/control/browser_login.rs`) never read them; and `without_secrets` rebuilt the problem through `From<Map>`, which sets no header wait. A 429 whose JSON body named no `retry_after_seconds` therefore read `retry_after() == None` on the device-login poll, the browser configuration and the code exchange. Each path now keeps the `Retry-After` (else `RateLimit-Reset`) wait; the exchange is still never retried. Tests: `src/control/browser_login_tests.rs` (`a_limited_configuration_keeps_its_retry_after`, `a_limited_exchange_keeps_its_retry_after_through_the_scrub_and_is_not_retried`, `a_limited_device_login_poll_keeps_its_retry_after`, `the_scrub_keeps_the_header_wait`).

## 2026-12-14: intercom error privacy, `retry_after`, `message`, `fields` (0.19.6)

Test run behind this entry: `cargo test --all-features --no-fail-fast -- --test-threads=2` on Linux, 17 suites, 523 passed, 0 failed; `cargo fmt --check` and `cargo clippy --all-targets --all-features -- -D warnings` clean. An earlier run at a load average of 45 timed out 13 Noise transport tests in `src/transport_noise_tests.rs`; `origin/main` timed out the same way then, and all 346 library tests passed once the load fell.

- **Fixed: an intercom error kept the API body whole** (review L5). `without_echoes` (`src/control.rs`) rebuilds the error of every method in `src/control/intercom.rs` from `ApiProblem::without_echoes` / `drop_echoes` (`src/redact.rs`), which remove every `input` and `ctx` member at any depth, and makes the display line again from what is left. Tests: `tests/intercom.rs` `an_intercom_error_keeps_no_input_and_no_ctx`, `an_intercom_error_inside_a_detail_object_keeps_no_input_either`, `every_intercom_route_drops_the_echo`, `an_error_on_any_other_route_still_keeps_the_whole_body`.
- **Fixed: a 429's wait was not readable from the error** (was item 1): `ThalovantError::retry_after`. What is left is item 1 below.
- **Fixed: `api_detail()` was `None` for the intercom refusals** (their sentence is in `message`), and **`ApiProblem::fields()` read a nested list when the top-level one named nothing**, unlike the Python reference; both now follow it and the shared vectors fix both (`tests/api_errors.rs`, `a_message_is_the_detail_only_when_there_is_no_detail_sentence`, `a_fields_list_at_the_top_wins_even_when_it_names_nothing`). The shared api-error vectors now cover `fields` (was item 3).
- **Fixed: a native sign-in callback on another port was accepted** (`same_target`, `src/native_auth.rs`; `a_callback_that_reached_another_port_is_refused`).
- **Open: on any other route, the display line prints a validation error's `ctx`.** `error_display_line` (`src/control.rs`) omits each validation `input` (`omit_echoed_inputs`) but not `ctx`, which pydantic fills with the rule (`max_length`, a pattern) and, for a custom validator, its message. Intercom routes drop both.

## 2026-12-09: TLS key exchange is not post-quantum

`ensure_rustls_provider` ([src/tls.rs](src/tls.rs)) installs rustls's ring provider, which rustls 0.23.48 deprecates for having no post-quantum key exchange (X25519MLKEM768 needs aws-lc-rs). Traffic recorded today could be decrypted by a future quantum computer. Open: the deprecation is allowed in that one call; reqwest, tokio-tungstenite and tokio-rustls are all built with ring, so a change of provider moves them together (SUGGESTIONS.md).

## 2026-11-15: fixed in 0.19.1, redacted result kept URL userinfo

`as_value(false)` (`src/control.rs`) returned `selected_endpoint` and hub/client URL strings with `user:pass@`. `redact_value` (`src/redact.rs`) now strips it. Open by design: `serde_json::to_string(&identity)` serialises the secrets (identity file).

## Intercom (0.18.0): `AnnounceOptions` derived `Debug` and printed the text (security review L4), now redacted

`AnnounceOptions` (`src/intercom.rs`) derived `Debug`, so `{:?}`, `{:#?}`, `tracing`'s `#[instrument]` or an error chain that printed it carried `text`. `Debug` is now written by hand and prints `text: <N chars>` (`tests/intercom.rs`, `announce_options_debug_never_prints_the_text`); no error or `Display` of the SDK carries the text either (`no_error_or_display_carries_the_text`). `Clone`, `PartialEq` and `Eq` still see the text. `announce_body` returns a `serde_json::Value` that holds it, but it is `pub(crate)` and never formatted.

## Intercom (0.18.0): the timezone check is a shape check, and the Unicode data is this build's

`valid_timezone` (`src/intercom.rs`) checks that a quiet-hours timezone is at most 64 characters, not padded and `Area/Location`-shaped; it does not know whether the name exists. A well-formed unknown name (`Mars/Phobos`) and a mis-cased one (`europe/paris`, which the API rejects on Linux) reach the API and are its 422 (`tests/intercom.rs`, `an_unusable_do_not_disturb_is_refused_before_anything_is_sent` and `a_valid_do_not_disturb_is_sent` pin what is and is not refused locally). A timezone database was measured and not linked: `chrono-tz` 0.10 with default features off adds 7 crates to a fresh tree (a scratch crate's lock listed 8 packages, itself included; among them chrono, chrono-tz, num-traits, phf, phf_shared and siphasher) and about 19 s of clean build, and bakes one tzdata release into the crate, so a zone the API's newer tzdata knows would be refused here with no way round it. The Python, Node and Go ports ask their platform's database instead. `announcement_text` uses `icu_normalizer` (NFC) and `regex`'s Unicode tables for the categories (Cc, Cf, Co, Zl, Zp): both follow the Unicode version of the crate release, so a character assigned in a newer Unicode than this build's (or the API's) can pass here and be refused there, or the reverse; the API's answer stays authoritative. `icu_normalizer` was already in the tree through `idna_adapter`; it is now a direct dependency with default features off (the defaults would add `utf16_iter` and `write16`), so the lock gains no crate. A lone surrogate cannot exist in a `&str`, so that check is the type's.

## Fixed (final API): the replayed flag and the caps

- **A replayed announcement is marked.** `Announcement::replayed` is read from the response header `Idempotency-Replayed: true` by `ControlPlane::request_replayed` (`src/control.rs`) and survives `wait` (`tests/intercom.rs`, `a_replayed_announcement_says_so_and_a_first_answer_does_not`, `a_replayed_sending_announcement_is_202_and_stays_replayed_after_wait`, `a_failed_wait_keeps_the_replayed_flag_on_the_accepted_announcement`); it is never read from the body (`reads_and_cancel_are_never_replayed_and_a_body_cannot_forge_it`).
- **Rooms, groups and the key length** (was L6): every target list is capped at 50 names of 64 characters and `idempotency_key` at 128 printable ASCII characters (`a_target_list_holds_at_most_50_names_of_at_most_64_characters`, `an_idempotency_key_is_at_most_128_printable_ascii_characters`).
- **The text rule is the API's** (was: 1-280 and control characters only): `<` `>`, format characters, bidi controls, private use and separators are refused first, after NFC, and never echoed (`a_text_the_api_would_refuse_is_refused_first_and_never_echoed`, `the_text_is_nfc_normalised_trimmed_and_counted_after_that`).
- **Quiet hours** that are on need a timezone and `start != end` (`an_unusable_do_not_disturb_is_refused_before_anything_is_sent`).

## Intercom (0.18.0): fixed in review round 2 (CodeRabbit PR 91)

- **`announce` with a huge `poll_interval` could panic after the POST was accepted** (`src/control/intercom.rs`: `now + poll` overflowed): the interval is clamped to the time left first (`tests/intercom.rs`, `a_huge_poll_interval_does_not_overflow_the_clock_after_the_post`).
- **`AnnouncementWaitFailed` carried the latest poll, not the POST's answer** as `src/errors.rs` documents (`a_failed_wait_carries_the_posts_answer_not_a_later_poll`).
- **`urgent_scope_required` with the generic "Insufficient scopes" sentence was `ApiRefusal::Auth`** (`ThalovantError::api_refusal`): the intercom code now wins (`the_urgent_scope_code_wins_over_the_generic_insufficient_scopes_refusal`).
- **A top-level `null` hid the member inside `detail`** (`problem_member`): the first usable member wins (`a_top_level_null_does_not_hide_the_member_inside_detail`).
- **Docs said `wait` needs `intercom:read` as well, and that cancel is owner/admin only**: both were wrong against the API (`thalovant-api` `app/auth/utils.py:232`, `app/routes/intercom.py` `cancel_announcement`); corrected.

## Intercom (0.18.0): a poll that fails after the POST

`ControlPlane::announce` with `wait` (`src/control/intercom.rs`) sends the POST, then polls `get_announcement` (`intercom:read`, which `intercom:send` implies: `thalovant-api` `app/auth/utils.py` `expand_granted_scopes`). A 429 or a network error fails a poll after the announcement was accepted. The error is `ThalovantError::AnnouncementWaitFailed` (`src/errors.rs`), which carries the accepted announcement (`tests/intercom.rs`, `a_failed_poll_keeps_the_accepted_announcement`); a retry still needs the same `idempotency_key` to avoid speaking it again. A caller that matches `ThalovantError::ApiResponse` directly on the result of `announce(wait)` no longer matches a failed poll: use `status_code()` and `api_refusal()`, which look through.

## Intercom (0.18.0): the text is in the request body

`announce_body` (`src/intercom.rs`) builds the body that holds the text and `ControlPlane::announce` (`src/control/intercom.rs`) sends it; nothing logs or returns it, and `Announcement` never carries it (`tests/intercom.rs`, `announce_sends_the_contract_body_and_reads_deliveries`). It is not redacted from a `ThalovantError` the API echoes it in (`api_problem()` keeps the body); the contract says the API never echoes it. The announcement list shape (`items`, `next_cursor`) is taken from the contract; `data` and `cursor` are read too. A 429's `Retry-After` header is not kept on the error (only the problem's `retry_after_seconds`), as SUGGESTIONS #1 already says. Not exercised against a live API.

Written after `cargo test --all-features --no-fail-fast -- --test-threads=2` passed in full on 2026-11-11 (486 passed, 0 failed; `cargo fmt --check` and `cargo clippy --all-targets --all-features -- -D warnings` clean; see `MAINTENANCE_REPORT.md`), and from reading the code. At the default thread count `transport::noise_transport_tests::a_close_right_after_the_handshake_says_whether_it_was_a_refusal` timed out once under load; it passes alone and with two threads.

## Known issues and technical debt

1. **A 429 whose body is not a JSON object has no wait on the error.** `ThalovantError::retry_after` (`src/errors.rs`) reads the problem's `retry_after_seconds`, else the `Retry-After` or `RateLimit-Reset` header kept on the `ApiProblem` (`with_header_wait`). The API's own rate limiter answers a 429 in plain text, so there is no problem to keep the header on, and `retry_after()` is `None` (`tests/intercom.rs`, `a_rate_limit_says_how_long_to_wait_from_the_body_or_the_header`). Adding a member to `ThalovantError::ApiResponse` would break callers that construct or destructure it; `wait_for_admission` reads the header itself (`get_with_retry_after`, `src/control.rs`).
2. **Credentials are not wiped from memory.** `SecretValue` (`src/chat_apps.rs`) holds an ordinary `String`, and the request body built by `exposed_secrets` and `create_bridge` (`src/control/bridges.rs`) is a `serde_json::Value` dropped after sending. The crate has no `zeroize` dependency; this is documented on `SecretValue`.
3. **Most control-plane reads are untyped.** `list_hubs`, `get_hub`, the memory and runtime-group calls in `src/control.rs` return `serde_json::Value`; chat apps (`src/chat_apps.rs`), `OperationResource`, `DeviceLoginRequest` and `AccountProfile` are the typed exceptions.
4. **Releases do not wait for the whole fleet's parity.** The consumer branch of `.github/workflows/sdk-parity.yml` runs `check-sdk-parity.py --consumer thalovant-rust-sdk` without `--release`, and `auto-release.yml` (`planned-parity`) and `publish.yml` reuse it, so a "not yet on par" state is reported but does not stop a release. See `SUGGESTIONS.md` item 5.
5. **The minimum Rust version was not built locally.** Only the current compiler was available; the `minimum-rust` CI job builds and tests on 1.88. The new code uses no feature newer than 1.88 (const `assert!` is 1.57).
6. **A browser sign-in's timeout reads as a device code's.** `browser_login` returns `ThalovantError::DeviceAuthorizationExpired` when the browser does not come back in time, and `DeviceAuthorizationDenied` for a denial, as the porting brief has every SDK reuse its device-login outcomes (`wait_and_exchange` in `src/control/browser_login.rs`). Matching on the variant is right; the fixed `Display` of the expired one says "the code expired before it was approved; call login_with_browser again", which names the device flow (`src/errors.rs`). Changing it would change device login's message. `SUGGESTIONS.md` item 8.
7. **One error variant is new, where the brief says none are.** A consent-page error such as `server_error` must be an error with no status that still carries its code (`sign_ins/another error from the consent page fails the sign-in`). `ThalovantError::Api(String)` has no code and `ApiResponse` always has a status, so `ThalovantError::BrowserLoginFailed { code }` (`src/errors.rs`) carries it and `api_code()` reads it. The enum is `#[non_exhaustive]`, so this is additive.
8. **The Windows exclusive-address path was not compiled here.** `exclusive_address_use` in `src/loopback.rs` (`#[cfg(windows)]`, `setsockopt` with `SO_EXCLUSIVEADDRUSE` from `windows-sys` 0.61) was written against the `windows-sys` 0.61.2 source in the local registry; no Windows target is installed. The CI `windows-latest` job builds it and runs the listener's tests through it. It is the crate's only `unsafe` block.
9. **Rust's control-plane requests have no timeout except a browser sign-in's.** `BROWSER_REQUEST_TIMEOUT` (10 s, `src/control/browser_login.rs`) bounds the configuration and the exchange, as the Python reference bounds every request; the reqwest client in `ControlPlane::new` (`src/control.rs`) has none, so every other call, device login's polls included, waits as long as the API takes. Left as it was: a client-wide timeout would change every other call's behaviour. `SUGGESTIONS.md` item 11.
10. **`default_device_name` runs `hostname(1)` on macOS and the BSDs.** `read_hostname` in `src/native_auth.rs` reads `/proc/sys/kernel/hostname` on Linux and Android and `COMPUTERNAME` on Windows, and otherwise spawns `hostname`, to stay free of `unsafe` and of a new dependency. It runs only when the caller names no device. Only the Linux path ran locally; `the_device_name_defaults_to_this_sdk_on_this_host` runs on the macOS and Windows CI jobs.

## Security notes

- Browser sign-in (`src/control/browser_login.rs`, `src/loopback.rs`): the listener binds `127.0.0.1` only (`the_listener_binds_ipv4_loopback_only`), on Windows with `SO_EXCLUSIVEADDRUSE`, serves at most 32 connections at once (`connections_are_bounded_and_the_callback_still_gets_through`), reaps finished ones as it waits, and logs nothing. The `state` is compared in constant time with `subtle::ConstantTimeEq`, as UTF-8 bytes, so a non-ASCII value is a 400 rather than a panic. Only RFC 6749's error codes are kept from a callback, so an `error` that repeats the state or a code never reaches an error (`callbacks/the state repeated as the error is not kept`). The code, the verifier, the state and the token never reach an error: a refused exchange's body is scrubbed before its message is built (`a_message_cut_to_length_keeps_no_part_of_a_secret`), and `without_secrets` rebuilds the error with them replaced by `[redacted]` in the message and the problem, keys included, in one pass, longest first (`scrubbing_is_one_pass_longest_first_and_leaves_its_marker_alone`); a transport failure carries nothing of the request (`a_transport_failure_during_the_exchange_carries_nothing_of_the_request`); a malformed API URL is never repeated (`an_api_url_that_cannot_be_read_is_never_repeated_in_the_error`). The API URL must be https or loopback before the configuration is asked for, every request stays on the API's origin (`no_request_leaves_the_api_origin`), and a `token_endpoint` with a colon or a broken escape is unusable. The configuration and the exchange are bounded at 10 s each (`a_stalled_configuration_is_bounded_and_auto_falls_back_to_device_login`, `a_stalled_exchange_ends_the_sign_in_and_tells_the_tab`). Dropping the sign-in closes the port at once. The exchange is never retried, since a code presented twice revokes the token the first exchange minted (RFC 9700).
- No credential reaches an error, `Debug` or JSON output: `SecretValue` has no `Display`, `Serialize` or `Deserialize` (checked at compile time by `NO_WAY_TO_PRINT_A_SECRET` in `tests/chat_apps.rs`), its `Debug` prints `<redacted>`, and `a_refused_create_never_prints_the_credentials_it_sent` checks an API that echoes the token.
- `get_bridge_avatar` reads the image as bytes (`request_bytes` in `src/control.rs`), with the same HTTPS-only rule and redirect refusal as every control-plane request, and refuses a body over 4 MiB by its `Content-Length` or while streaming (`a_picture_is_read_whole_and_never_past_its_cap`).
- A refusal of the avatar route is read at most 4 MiB too; past that it is the `ApiResponse` of its status with no problem (`read_at_most` in `src/control.rs`, covered by `a_picture_is_read_whole_and_never_past_its_cap`).
- `OperationStatus` (`src/control.rs`) is a closed public enum: an operation status the API adds later fails `ControlPlane::get_operation`. `Bridge::operation` reads such an operation as `None` (`readable_operation` in `src/chat_apps.rs`, `an_unreadable_operation_leaves_the_bridge_readable`) so the bridge stays readable; opening `OperationStatus` would break exhaustive matches and waits for a breaking release.
- Test assertions about credentials name the printed form by position rather than printing it, so a failing test cannot write a credential to the CI log (code scanning flagged the first version).

Known issues, technical debt and their status, from test runs and code reading. Each entry names the code it concerns.

## Fixed

- **CodeRabbit on #90, and the final reference (39e31d8).** Fixed before merge, each with a test: a malformed API URL repeated in the error (`require_secure_token_exchange`, `src/native_auth.rs`); browser sign-in requests with no bound (`bounded_request`, `src/control/browser_login.rs`); a verifier prefix left in a refusal's display line cut at 200 characters (`redacted_body`); a callback `error` repeating a code or the state reaching `BrowserLoginFailed` (RFC 6749 allow-list, `classify_request`); the tab's 60 s bound, which could report a failure for a sign-in that then succeeded (dropped); finished connection tasks kept until close, and no bound on connections served at once (`wait`, `MAX_CONNECTIONS`); a callback claimed between the end of the wait and `close` losing its grace (claim and check under one lock); an `authorization_endpoint` with a host no browser can open (`real_host`); `token_endpoint` with a colon or a broken escape; `HEAD` answers with a body; an empty `device_name` replaced by the hostname; a test snapshot that dropped a non-Unicode variable. From the re-review: unbounded answer bodies (now 64 KiB, `bounded_request`); a code echoed percent-encoded (escapes in any case), or as a JSON number, left in a refusal (`hidden_forms`, `written_at`, `scrub_value`); an oversized `HEAD` answered with a body (`Head::TooLarge`); an `authorization_endpoint` such as `example.0x10` that passed the host rule but that the URL parser browsers follow refuses (`Url::parse` in `usable_authorization_endpoint`).

- **An oversized request was answered with a reset on macOS** (found by CI on #90 before merge). `serve` in `src/loopback.rs` answered a request head over 16 KiB with its 400 and closed the socket with the rest of the head unread; the kernel then reset the connection, and macOS dropped the answer before the client read it (`an_oversized_head_or_one_that_is_not_a_request_is_400_and_the_wait_goes_on` failed on `macos-latest` with ECONNRESET; Linux keeps an answer that arrived readable). Every answered connection now drains what the browser still sends, for at most 2 s and 1 MiB (`linger`), before it is closed; `an_answer_is_read_whole_although_the_browser_sent_more_than_was_read` sends bodies of up to 300 KiB and a 200 KiB head.

- **Conformance record could carry an earlier run's cases** (CodeRabbit on #64). `record()` in `tests/common/mod.rs` cleared stale shards only when `THALOVANT_CONFORMANCE_OUT` did not exist yet. The documented target, `contracts/conformance-results.json`, is committed, so it always exists. Shards are now scoped to a run, and `tests/conformance_record.rs` fails if an earlier run's shard reaches the record.

- **The 0.11.0 changelog gave the wrong quota-count ceiling** (CodeRabbit on #65, outside the diff). It said counts stop at the signed 64-bit maximum. `whole_count` in `src/refusal.rs` keeps a count only up to `MAX_COUNT`, 2^53 − 1, and reads anything larger as 0. The entry now says so. The `## 0.15.0` heading, replaced by mistake when the 0.16.0 entry was added (13d9640), is back.

- **Test-only gaps from CodeRabbit on #66 and #21** (#88). `an_empty_listing_is_answered_by_its_usual_form` and `an_empty_listing_is_not_retried_when_nearest_is_off` in `src/intents.rs` pin the usual-form retry contract: `en-CA` against a hub that loaded `en-us` keeps `languages == ["en-CA"]` and reports `listed_in == ["en-us"]`, and with `nearest: false` it lists once and reports `["en-CA"]`. The nine test servers in `src/control.rs` that took a single `read()` and then asserted on the body now read the whole request through `read_full_request`.

## Open

- **`usual_form` differs from the Python reference on two kinds of tag** (found while checking CodeRabbit on #66, by running both on the same inputs; not changed here):
  - A tag with an empty subtag: `"en-"`, `"en--US"`, `"en-US-"`. The reference returns `None` because any empty subtag ends it (`thalovant/_language.py`, `usual_form`). `src/language_matching.rs` `usual_form` returns `Some("en-us")`.
  - A language CLDR knows only through its macrolanguage: `"arb"`, `"cmn"`. The reference returns `arb-eg` / `cmn-cn`, checks the macrolanguage's likely subtags and keeps the language's own code. Rust returns `None` because `DATA.likely` has no direct entry.
  - The Go port gives the same answers as Rust on these inputs. No shared vector covers `usual_form`, so the parity gate does not see either difference.
  - Dangling singletons (`"en-u"`, `"en-x"`) already match the reference (`en-us`).
- **The static key needs a filesystem with hard links** (CodeRabbit on #40). `publish_private` in `src/noise_store.rs` publishes a new `noise_key` with `fs::hard_link`, so it never replaces a key another process published first and is never seen half-written. On a filesystem without hard links (FAT32, exFAT, some network shares) the first connect fails with "atomic Noise key publication requires a filesystem supporting hard links". The Python reference does the same (`os.link` in `_noise_runtime.py`). Neither fallback is safe: `fs::rename` replaces another process's key, and `create_new` on the final path is exclusive but can leave a truncated key after a crash. The workaround is a state folder on a filesystem that supports hard links (NTFS, ext4, APFS, and most others; not FAT32 or exFAT, even on a local disk). That folder is either the identity file's own folder, since `Client::from_file` keeps the key beside it, or the one given to `set_noise_state_dir` on the transport.
- **Conformance shards on platforms without a parent process id**. Outside Unix, a run is told apart only by `THALOVANT_CONFORMANCE_RUN` or a deleted target, as before. CI records conformance on Linux.

**Managed hub recovery.** The recovery path accepts only a matching request ID with the explicit interim flag. It never sends a second command.
