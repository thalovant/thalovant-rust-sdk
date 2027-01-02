# Quick facts: thalovant (Rust SDK)

| Fact | Value |
| :-- | :-- |
| Crate | `thalovant` on crates.io |
| Publishing credential | A short-lived token crates.io gives `publish.yml` (trusted publishing), since 0.19.23; no token is stored |
| Publish jobs | `build` (lint, tests, crate, SBOM; can only read), then `publish` (environment `crates`, approval): packages the tag again with `--no-verify`, which must give the bytes `build` compiled, attests, publishes. No code of a dependency runs in `publish` |
| Version | 0.19.26 (`Cargo.toml`; the user agent reads it through `CARGO_PKG_VERSION`) |
| Rust | 1.88 or newer (`rust-version`), edition 2021 |
| Licence | MIT |
| `Cargo.lock` | committed; CI and the release run with `--locked`; `auto-release.yml` raises this crate's version in it with `Cargo.toml` |
| Binaries | none: a library crate |
| Default control API | `https://api.thalovant.com` (`DEFAULT_CONTROL_API_URL`) |
| Release | `auto-release.yml`, on a push to `main`, when `src/` (tests included), `Cargo.toml` or `LICENSE` changed since the latest `v*` tag, or when no such tag exists: publishes the version in `Cargo.toml` when its tag does not exist yet, else bumps the patch and publishes that |
| Parity contract | `contracts/sdk-parity.json`, checked by the Python SDK's `scripts/check-sdk-parity.py` |
| Reference digests accepted | among others, `e1c20e173380…` (Python `main`, 0.14.1) and `98ab2609ccfd…` (Python 0.14.2, this round) |

## Entry points

| Item | Where |
| :-- | :-- |
| `ControlPlane` (control API client) | `src/control.rs`; chat apps in `src/control/bridges.rs`, hub skills in `src/control/hub_skills.rs` |
| `Client` (hub data plane over HTTPS, WSS, MQTTS) | `src/client.rs` |
| Browser sign-in and the chooser (`browser_login`, `interactive_login`) | `src/control/browser_login.rs` |
| Loopback listener (private: `LoopbackListener`, `classify_request`) | `src/loopback.rs`, its suite in `src/loopback_tests.rs` |
| PKCE, URL, redirect, browser rule, configuration | `src/native_auth.rs` (module `thalovant::native_auth`) |
| `ThalovantError`, `ApiProblem`, `ApiRefusal` | `src/errors.rs` |
| Chat apps types and `SecretValue` | `src/chat_apps.rs` (module `thalovant::chat_apps`, re-exported at the crate root) |

## Cleartext, profile and clients

| Item | Value |
| :-- | :-- |
| `ws://` endpoint | refused with `ThalovantError::Connection` before the dial, unless the host is `localhost`, in `127.0.0.0/8` or `::1` (`authorized_wss_url`, `is_loopback_host`, `src/transport.rs`) |
| Recognise it | `ThalovantError::is_cleartext_refused()`; `HubSession::run` and questions return it at once |
| Opt-in | `allow_cleartext(true)` on `Client`, `RuntimeTransport` or `WssTransport`, or `HubSession::for_identity_with_cleartext(identity, policy, true)`; default `false`; shared by clones; HTTPS and MQTT never take cleartext |
| `ControlPlane::get_profile()` | `GET /v1/users/profile`, returns `AccountProfile` (`id`, `email`, `display_name`, `role`; the rest in `extra`) |
| `ControlPlane::list_clients(ClientListOptions)` | `GET /v1/clients?limit=&hub_id=&cursor=&owner_id=&include_spec=false`, returns the API's JSON (`Value`); `limit` 100 by default |

## Sign-in

| `ControlPlane` method | What it does | Returns |
| :-- | :-- | :-- |
| `interactive_login(InteractiveLoginOptions)` | `LoginMethod::Auto` (default): browser when `can_open_browser` and the configuration is usable, else device login; `Browser` / `Device` force one | the token answer (`Value`) |
| `browser_login_as(BrowserLoginOptions, Option<&str>)` | `browser_login` with a registered app's `client_id` in the URL and the exchange in place of `sdk_client_id`; `None` is `browser_login` | the token answer (`Value`) |
| `browser_login(BrowserLoginOptions)` | `GET /v1/auth/native/config`, listen on `127.0.0.1:0`, open `{authorization_endpoint}?response_type=code&client_id&redirect_uri&code_challenge&code_challenge_method=S256&state&scope&device_name`, wait for `GET /callback`, `POST {token_endpoint}` | the token answer (`Value`) |
| `login_with_browser(DeviceLoginOptions)` | device login, unchanged | the token answer (`Value`) |

| Fact | Value |
| :-- | :-- |
| Client id | `thalovant-sdk` (`native_auth::SDK_CLIENT_ID`, or the configuration's `sdk_client_id`) |
| Redirect | `http://127.0.0.1:<port>/callback` (`native_auth::loopback_redirect_uri`), port 1024-65535 |
| PKCE | S256 only; verifier 64 random bytes (86 characters), state 24 random bytes (32 characters), both from the OS |
| Timeout | 300 s browser (`DEFAULT_BROWSER_LOGIN_TIMEOUT`), 900 s device login |
| Device name | `thalovant-rust-sdk on <hostname>` when `None`, left out when empty, at most 120 code points |
| Errors | denied `DeviceAuthorizationDenied`, timeout `DeviceAuthorizationExpired`, other callback error `BrowserLoginFailed`, refused exchange `ApiResponse` 400 `invalid_grant` |
| Request bound | configuration and exchange: 10 s each (`BROWSER_REQUEST_TIMEOUT`); the tab waits for the sign-in to end |
| Vectors | `tests/conformance/browser-login-vectors.json` (119 cases): `tests/browser_login.rs` and `src/loopback_tests.rs`; private edges in `src/control/browser_login_tests.rs` |

## Home bridges and link refusals (0.19.0; ports Python 0.13.0, reference digest `8687c8429e28`; depends on thalovant-api #521, not deployed; safe against the old API)

| Item | Where |
| :-- | :-- |
| `CONNECTION_TYPE_CONNECTOR` (`"connector"`; ids in `spec.connectors`) | `src/control.rs` |
| Replay (`Idempotent-Replayed: true` or `replay.code` `idempotent_replay`) makes the create fail with `ThalovantError::CredentialsNotReplayed { client }` (`replayed_client()`, `replayed_client_id()`; no credentials, never a made-up identity) | `provision_client_identity` in `src/control.rs` |
| `BootstrapIdentityResult::serves()`, `serves_warning()`, `replayed()` | `src/control.rs` |
| New `ApiRefusal` kinds with accessors (`connection_unavailable_reason()`, `connectors_invalid_reason()`, `connectors_known()`, `link_client_id()`, `hub_links()`, `private_hub_settings()`) | `src/errors.rs` |
| Code constants | `thalovant::connection_problem_code` |
| Tests | `tests/connector_connections.rs` |

## Intercom (`src/intercom.rs`, `src/control/intercom.rs`; 0.18.0; scopes `intercom:read`, `intercom:send`, `intercom:urgent` (urgent needs it as well as `intercom:send`), `hubs:write`)

Announce-only text spoken aloud on a hub's speakers. Not a certified safety system; the API does not store the text (keyed hash and length only). Named `announce` / `*_intercom_*`: the mesh already has an `intercom` frame.

| Call | Route | Returns |
| :-- | :-- | :-- |
| `get_intercom_settings(hub_id)` | `GET /v1/hubs/{id}/intercom/settings` | `IntercomSettings` |
| `set_intercom_settings(hub_id, enabled)` | `PUT /v1/hubs/{id}/intercom/settings` | `IntercomSettings` |
| `list_intercom_speakers(hub_id)` | `GET /v1/hubs/{id}/intercom/speakers` | `IntercomSpeakerList` (`policy_synced`, `unavailable_reason`; speakers have `kind`, `can_play`) |
| `update_intercom_speaker(hub_id, client_id, &IntercomSpeakerUpdate)` | `PATCH /v1/hubs/{id}/intercom/speakers/{client_id}` | `IntercomSpeaker` |
| `announce(hub_id, &AnnounceOptions)` | `POST /v1/hubs/{id}/intercom/announce` (urgent needs `intercom:urgent` too) | `Announcement` (`replayed`; deliveries have `detail`) |
| `get_announcement(hub_id, id)` | `GET /v1/hubs/{id}/intercom/announcements/{id}` | `Announcement` |
| `cancel_announcement(hub_id, id)` | `POST /v1/hubs/{id}/intercom/announcements/{id}/cancel` (`intercom:send`; 409 `not_cancellable`, `announcement_status()`) | `Announcement` (`status` `Cancelled`, optional `hub_confirmed: Option<bool>`) |
| `list_announcements(hub_id, &AnnouncementListOptions)` | `GET /v1/hubs/{id}/intercom/announcements` | `AnnouncementList` |

- Refusal kinds for the final API's codes (constants in `thalovant::intercom::problem_code`): `UrgentScopeRequired` (403 `urgent_scope_required`), `UrgentBusy` (429, `urgent_busy_scope()`), `SkillNotInstalled` (409), `NotASpeaker` (422; `not_a_speaker_kind()`, `not_speakers()`), `ReservedName`, `HubLocked`, `ImpersonationNotAllowed`, `TooManyTargets` (`matched_speakers()`), `IntercomUnavailable` (`unavailable_reason()`), `IntercomDisabledPlatform`, `IntercomNotConfigured`, `ManagedClient` (`refused_client_refs()`); `is_intercom_disabled()` and `is_auth()` on `ApiRefusal`. Text rule: NFC, 1-280, no `<` `>`, control/bidi/format/private-use characters; DND on needs a timezone (shape-checked, no tz database linked) and start != end; target lists at most 50 names of 1-64 characters; `idempotency_key` at most 128 printable ASCII.
- Errors (`src/errors.rs`): `ApiRefusal::IntercomDisabled`, `ApiRefusal::HubUnreachable` (502; the text may or may not have been spoken; `ThalovantError::announcement_id()` names the `failed` record: read it before sending again, and use a new key), `ApiRefusal::NotCancellable` (409), `ThalovantError::is_rate_limited()`; `ApiRefusal::Plan` is HTTP 402 or 403 `plan_limit`.
- `announce` with `wait` polls `get_announcement` (`intercom:read`, which `intercom:send` implies); a poll that fails after the POST is `ThalovantError::AnnouncementWaitFailed` (`announcement()` is the accepted announcement).
- Idempotency: one fresh key per announcement (`new_request_id()` or a UUID); the same key replays the stored result (`Idempotency-Replayed: true`) and never re-sends (a replayed `failed` stays `failed`). Ids (hub, client, announcement) that are `.`, `..`, empty or hold `/ ? #`, a backslash or a control character are refused before any request (`valid_id`, `src/intercom.rs`). `AnnounceOptions` `Debug` redacts the text (`<N chars>`). No request timeout is set by the SDK.

## Chat apps (`/v1/bridges`)

| `ControlPlane` method | Route | Returns |
| :-- | :-- | :-- |
| `list_chat_app_connectors()` | `GET /v1/bridges/connectors` | `Vec<ChatAppConnector>` |
| `get_bridge_networks(Option<&str>)` | `GET /v1/bridges/networks?hub_id=` | `BridgeNetworks` |
| `list_bridges(&BridgeListOptions)` | `GET /v1/bridges?hub_id=&owner_id=&limit=` | `Vec<Bridge>` |
| `create_bridge(BridgeCreate)` | `POST /v1/bridges` | `Bridge` |
| `get_bridge(&str)` | `GET /v1/bridges/{id}` | `Bridge` |
| `update_bridge(&str, &BridgeUpdate)` | `PATCH /v1/bridges/{id}` (`If-Match` from `BridgeUpdate::etag`) | `Bridge` |
| `replace_bridge_token(&str, impl Into<SecretValue>)` | `PUT /v1/bridges/{id}/token` | `Bridge` |
| `replace_bridge_secrets(&str, pairs)` | `PUT /v1/bridges/{id}/secrets` | `Bridge` |
| `list_bridge_chats(&str)` | `GET /v1/bridges/{id}/chats` | `BridgeChatList` |
| `send_bridge_test_message(&str, &str)` | `POST /v1/bridges/{id}/test` | `BridgeTestResult` |
| `get_bridge_avatar(&str)` | `GET /v1/bridges/{id}/avatar` | `BridgeAvatar` (bytes, content type) |
| `delete_bridge(&str)` | `DELETE /v1/bridges/{id}` | `()` |

- Open enums (`Other(String)` keeps unknown values): `BridgeState`, `BridgeSessionScope`, `BridgePhase`, `BridgeStatusReason`, `BridgeStatusSource`, `BridgeHoldReason`, `ChatAppStatus`, `ChatAppHelper`.
- Request types: `BridgeCreate` (`with_token`, `with_secrets`, `with_settings`), `BridgeCredentials`, `BridgeUpdate`, `BridgeListOptions`, `BridgeAllowedChat`.
- Errors: `ThalovantError::api_fields()` and `ApiProblem::fields()` name refused settings or secrets (a top-level `fields` list wins, even an empty one); `ThalovantError::retry_after()` is a 429's wait (body, else `Retry-After`, else `RateLimit-Reset`), e.g. for `bridge_rate_limited`.

## A request handled with nothing said (0.19.2; ports Python 0.14.1)

| Item | Where |
| :-- | :-- |
| `ThalovantError::is_no_reply()`: a `Timeout` for an ask or query the hub finished without speech or intent failure | `src/errors.rs`; raised by `collect_ask_reply` and `collect_query_reply` in `src/client.rs` |
| `HubSession` keeps its link on it | `HubSession::call` in `src/session.rs` |
| Vectors | `tests/conformance/no-reply-vectors.json` (6 cases), run in `src/transport_noise_tests.rs` |

## Validate

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features -- --test-threads=2
cargo package --allow-dirty --list
```

**Managed hub recovery.** `ask` normally waits 12 seconds. Only a matching recovery notice before any answer grants up to 45 additional seconds once. An explicit `RequestOptions.timeout` or cancellation still limits the call: on a `HubSession` too it covers waiting for the session, connecting, sending and collecting. The client never repeats the command.

**A silent WSS link.** The client pings a hub that has said nothing for 20 s and drops the link when nothing comes back within 10 s (`WSS_HEARTBEAT`, `src/transport.rs`). The 10 s count from the ping, which waits for a message being written. `HubSession::ask` returns a connection error once its link has been down for 7 s plus `reply_settle` (or `empty_reply_wait` plus 1 s, if longer), unless its own deadline comes first; the question is not resent.

**A computer that moved.** `HubSession::run` replaces the link when the computer slept (a 2 s look took over 20 s by the wall clock) or its outgoing IPv4 or IPv6 address changed (`Moves`, `src/moves.rs`), not under a question or an `emit`, and after letting a reply get away for 250 ms at most; with no link it dials at once and restarts the waits. It looks during a dial too. The old link holds up the new one for 250 ms at most (`LEAVE`, `src/session.rs`). `HubSession::reply` does not wait for a question; `emit` and `connect` do. `HubSession::downgrade` gives a `WeakHubSession` for handlers.

**A send that returns.** `Ok` from `emit`, `reply`, `send_utterance`, `send_action`, `send_code`, `propagate`, `escalate`, `broadcast` (and `HubSession::emit` / `reply`) means the frame was written once and the hub holds the session (`Client::publish`, `src/client.rs`; `LinkVerdict`, `src/transport.rs`). It does not mean the hub acted on it.

| The hub is known to hold the session when | Wait |
| :-- | :-- |
| the handshake was KK | none |
| a frame from the hub decrypted under the session's keys | until it arrives |
| the WSS link is still open `REFUSAL_SETTLE` (750 ms) after an XX handshake | up to 750 ms, once per link |
| HTTPS: every request is answered | none |
| MQTT: no close to read | none (nothing more is known) |

| The link closed before that | The send fails with |
| :-- | :-- |
| code 1000, 1005 or 1008 after XX | `is_client_key_rejected()` (also `is_hub_refused()`) |
| code 1000, 1005 or 1008 otherwise | `is_hub_refused()` |
| any other way | `ThalovantError::Connection` |
| the caller's own `close()` during the wait | nothing: `Ok` |

`Client::healthcheck()` waits for the same signals: a refused link reads `connected: false` with the refusal in `last_error`; an unconfirmed one reads `handshake_complete: false`. No wait is longer than 10.75 s (`VERDICT_WAIT_LIMIT`), and running out of time is an error, never `Ok`.
