# FAQ

**What happens to a question when the connection drops?**
If the link was up and drops, `Client::ask_with_options()` (`src/client.rs`, `src/question.rs`) waits up to 6 seconds (less if the caller's timeout is shorter) for it to come back and sends the question then. If the link goes after any part of the question was written, the call fails and the question is not sent again: it may already have run. Ask again only if running it twice is harmless.

**How long until a dead connection is noticed?**
On WSS, about 30 seconds with nothing asked (longer while a message is still being written): a hub that has said nothing for 20 seconds is pinged, and the link is dropped 10 seconds later when nothing comes back (`WSS_HEARTBEAT` in `src/transport.rs`). A closed socket is noticed at once. `HubSession::run()` then connects again; a question that was waiting fails with a connection error and is not resent.

**And after a sleep or on another network?**
`HubSession::run()` replaces the link within about 2 seconds, without waiting for the ping (`src/moves.rs`), or once the question under way is over. `Client` alone does not.

## Is intercom a safety system, and why is there no `intercom()` method?
It is announce-only text spoken by each speaker's own text-to-speech, and **not a certified safety system**: it does not replace smoke or CO alarms, medical alert devices or emergency services. The mesh already has an `intercom` frame, so the HTTP calls are `announce`, `get_announcement`, `list_announcements` and `*_intercom_*`. The API does not store the text (a keyed hash and the length only), and intercom does not record or store speech; while an alert sounds it only checks whether a reply is an acknowledgement.

## Why did `announce` with `wait` fail after the announcement was accepted?
`wait` polls `get_announcement` (`intercom:read`, which `intercom:send` implies); a poll can still fail on a 429 or the network. The error is `ThalovantError::AnnouncementWaitFailed`: `error.announcement()` is the accepted announcement (the POST's own answer, with its id), and `status_code()` and `api_refusal()` read the poll's own error. Create a fresh `idempotency_key` (`new_request_id()`) **before** the first call and keep that exact key (a new key is a different attempt and can announce twice), then call again with it and `wait` false: the POST replays the stored announcement, with its id, makes no status read and does not say it twice (with `wait` true the repeat call polls again and can fail the same way). If the first call had no key, poll `error.announcement()`'s id instead.

## Why did my second announcement say nothing, and the result is the first one?
The same `idempotency_key` replays the stored announcement (`Idempotency-Replayed: true`) for 24 hours and never sends again, whatever its status. You reused a key (or a constant like `"dinner"`). Use a fresh `new_request_id()` per announcement you mean to send; to send the same text again on purpose, use a new key.

## `announce` failed with `ApiRefusal::HubUnreachable`. Can I send again with the same key?
Not to send again: a replayed `failed` announcement stays `failed`. The hub may have spoken it, and a `failed` record is not proof that it did not. Read `get_announcement(hub_id, error.announcement_id().unwrap())`, weigh the risk of saying it twice, and use a new key only when you choose to send a second attempt.

## How do I stop an urgent announcement that is repeating?
`cancel_announcement(hub_id, announcement_id)` (`intercom:send`): status `cancelled`, `hub_confirmed == Some(false)` when the hub could not confirm. Only while `sending`, else `ApiRefusal::NotCancellable` (409). Other controls: the hub's switch, the platform kill switch, a speaker's `receive`, and somebody acknowledging by voice.

## Why is `get_announcement(hub_id, "..")` refused?
An id that is `.`, `..`, empty, or holds `/`, `?`, `#`, a backslash or a control character is refused (`ThalovantError::Api`) before any request: a dot segment would change the route.

## Does `{:?}` on `AnnounceOptions` print the text?
No. `Debug` prints `text: <N chars>`; the request still carries the text.

## Can an intercom error show the text I announced?

Not through `input` or `ctx`. Every intercom method drops each `input` and `ctx` member of the API's error body, at any depth, before the error and its display line are made (`without_echoes`, `src/control.rs`), so `{}`, `{:?}`, `api_problem()` and `api_detail()` carry neither. Members are removed, not text: a sentence the API wrote into `detail` or `message` is kept as sent. The API leaves the text out of its intercom errors.

## How long should I wait after a 429?

`error.retry_after()`: the problem's `retry_after_seconds`, else the `Retry-After` header, else `RateLimit-Reset`. It is `None` when the API named no wait, and for a 429 whose body is not JSON (the API's own rate limiter answers in plain text). `wait_for_admission` rides out a 429 for that wait on its own.

## Why is `api_detail()` set now for `urgent_scope_required`?

Since 0.19.6 `api_detail()` reads the problem's `message` when it has no `detail` sentence; the intercom refusals put their sentence there.

## Why does an urgent `announce` fail with `ApiRefusal::UrgentScopeRequired`?
`priority` urgent (and so every `repeat`) needs the scope `intercom:urgent` in addition to `intercom:send`. Nothing implies it. Nothing was spent: no rate token, no hub call. Sign in again with the scope (a paid plan), or send a normal announcement. `kind.is_auth()` is true for it.

## Why is a Home Assistant link in the speaker list but `receive: Some(true)` fails with `ApiRefusal::NotASpeaker`?
A connection that cannot play speech (`can_play` false: `home_assistant`, `developer` and `embedded` unless its owner declared `spec.intercom.can_play: true` on the connection) is listed so it can be greyed out, but it cannot receive and is never part of `all`, a room or a group.

## What does `announcement.replayed` mean?
The API answered with `Idempotency-Replayed: true`: this is the stored announcement for your key, nothing new was sent, whatever its status. Do not tell the person it was sent anew.

## Why does everything fail with `ApiRefusal::IntercomDisabledPlatform`?
Intercom ships dark: until the platform operator turns it on, `get_intercom_settings` reads `unavailable_reason: Some(Platform)` for every hub and every write and announcement is a 503 `intercom_disabled_platform`. Reads and `cancel_announcement` still work.

## Why does a wrong timezone name only fail at the API?
`update_intercom_speaker` checks the shape of `quiet_hours.timezone` (at most 64 characters, `Area/Location`, no padding), that an enabled window has one, and that `start != end`. This crate links no timezone database (chrono-tz would add seven crates and bake one tzdata release into the SDK, which then rejects zones the API already knows), so `Mars/Phobos` is the API's 422.

## Why was nobody spoken to?
A speaker is skipped unless its `receive` is true (`skipped_not_receiving`, even for urgent); a normal announcement is skipped inside quiet hours (`skipped_dnd`; urgent bypasses them); an offline speaker is `offline`. `ApiRefusal::IntercomDisabled` means the hub's switch is off; `ApiRefusal::IntercomUnavailable` means a kid or public hub. `delivered` is not "heard": there is no playback receipt.

## Sign-in

**How does a program sign somebody in?**
`ControlPlane::interactive_login(InteractiveLoginOptions::default())`. It opens the browser at the consent page and listens on `127.0.0.1:<port>/callback` for the answer (OAuth authorization code with PKCE, RFC 8252), or prints a device code where the machine has no browser. Both paths keep the token on the control plane (`access_token`, `token_id()`), and `revoke_api_token(None)` revokes it. See `src/control/browser_login.rs`.

**Why did `interactive_login` print a code instead of opening my browser?**
`native_auth::can_open_browser` said this machine cannot show one: `CI`, `SSH_CONNECTION` or `SSH_TTY` is set to a non-empty value (`CI=false` included; an empty one does not count), or it is Linux or a BSD with neither `DISPLAY` nor `WAYLAND_DISPLAY`. Or the API answered `GET /v1/auth/native/config` with a 404 (an API before thalovant-api#501), another failure or an answer the SDK cannot use, or the API URL is cleartext. Force the browser with `method: LoginMethod::Browser`; that never falls back to a device login.

**Why browser sign-in at all, when device login works?**
A device code can be read off one screen and typed in anywhere (device-code phishing). With a loopback redirect the browser that approves delivers the code to its own computer's `127.0.0.1`, so a link or code sent to someone on another computer delivers nothing to the sender. That is all it promises: a forwarded callback port (`ssh -L`) or another user of the same computer can still complete a sign-in.

**What happens if somebody else's tab, or an old attempt's, hits the port?**
A request to any other path is a 404, and a callback with a missing, repeated or wrong `state` is a 400. Neither ends the sign-in, and neither restarts its timeout. Only the first callback with the right state is accepted (`src/loopback.rs`, `classify_request`).

**What does the person see after approving?**
The tab shows `Signed in to Thalovant. You can close this tab.` once the token is stored, or `Sign-in was not completed.` for a denial, another error, a refused exchange or a timeout. The page loads nothing and is sent `no-store` and `no-referrer`.

**The person clicked Deny and nothing happened until the timeout. Why?**
The dashboard sends `error=access_denied` back only from the same release train as thalovant-api#501. Before it ships, a deny never calls back, so the 300-second timeout applies and the result is `DeviceAuthorizationExpired`.

**Which errors can `browser_login` return?**
`DeviceAuthorizationDenied` (denied), `DeviceAuthorizationExpired` (timeout), `BrowserLoginFailed { code }` (another OAuth error, or no code), `ApiResponse` 400 `invalid_grant` (a refused exchange; never retried, because a code presented twice revokes the token), `ApiResponse` 404 (no browser sign-in on this API), and `Api` with no status for an unusable configuration or token answer, or a cleartext API URL.

**How do I test code that calls `browser_login` without a real browser?**
Set `prompt` (it receives the URL) and `open_browser: false`, or set `opener` (it receives every URL the SDK would open, on its own thread). For `interactive_login`, `environment` and `platform` decide the browser rule for another machine. `tests/browser_login.rs` plays the browser with raw HTTP requests to the port in the URL's `redirect_uri`.

**Can I cancel a sign-in?**
Drop its future (or abort its task). The port closes at once and every connection the listener was serving is closed.

**Why does the tab say nothing for a while after I approve?**
It is answered once the sign-in has ended: the page says whether the token was stored, so it waits for the exchange (at most 10 seconds) rather than guess. Closing the sign-in answers it at once.

**How do I keep my hostname off the consent page?**
Pass `device_name: Some(String::new())`. Only `None` gets `thalovant-rust-sdk on <hostname>`; an empty name is left out of the URL, and the chooser's device login then sends no `client_name`.

**Why was my dashboard address refused as unusable?**
`NativeSignInConfig::from_value` takes only an address a browser can open: https (or loopback http), port 1 to 65535, and a host that is an IPv6 address in brackets, an IPv4 address or a DNS name of ASCII labels. `_`, `%`, an empty label, a trailing dot and a non-ASCII name are refused; write an international name in its `xn--` form. A `token_endpoint` with a colon or a broken `%`-escape is refused too, so `auto` uses a device login before anybody approves.

**Why is there a new error variant, `BrowserLoginFailed`?**
The contract reports a consent-page error such as `server_error` as an error with no status that still carries the code (only RFC 6749's codes are kept; any other value is `None`, since it could be the state or a code). `ThalovantError::Api(String)` cannot carry a code, and `ApiResponse` always has a status, so a variant of the existing (`#[non_exhaustive]`) enum carries it; `api_code()` reads it.

## Chat apps

**How do I connect a Telegram bot to a hub?**
Read `ControlPlane::get_bridge_networks(Some(hub_id))` first: `allowance.can_create` must be true (a Free plan allows none). Then `create_bridge(BridgeCreate::with_token(hub_id, "telegram", token))`, add the bot to a group with `bridge.invite_links`, list the chats with `list_bridge_chats`, and set them with `update_bridge(id, &BridgeUpdate { allowed: Some(...), ..Default::default() })`. The first chats start the bridge. See `src/chat_apps.rs` (module example) and the README.

**Which connectors take secrets instead of one token?**
Matrix (`access_token`, settings `homeserver` and optional `user_id`) and Twitch (`refresh_token` and `client_secret`, settings `bot_login` and `client_id`). Use `BridgeCreate::with_secrets(...).with_settings(...)`. `ChatAppConnector::secrets` and `config_schema` from `list_chat_app_connectors()` name what each needs.

**Why does `list_bridge_chats` return nothing for Matrix?**
Connectors without the `discover` helper answer `manual_entry: true` with an empty list: type the ids (Matrix room ids like `!abc:example.org`), which must match `ChatAppTargets::pattern`.

**Which token scope does `list_bridge_chats` need?**
`hubs:write`, unlike the other reads (`hubs:read`): the API asks the network for the chats with the bot's credentials.

**Why does `list_bridge_chats` fail with 409 `bridge_running` on Telegram?**
Telegram lists chats only while the bridge is stopped. Pause it (`paused: Some(true)`), wait a minute, list again.

**How do I pause or resume a bridge?**
`update_bridge(id, &BridgeUpdate { paused: Some(true), ..Default::default() })`, and `Some(false)` to resume. Resuming needs room in the plan (403 `plan_limit` otherwise).

**What is `bridge.hold`?**
Set when the platform paused the bridge: `PlanLimit` (the plan allows fewer running bridges) or `AccountSuspended`. `None` means the owner paused it.

**How do I avoid overwriting someone else's change?**
Set `BridgeUpdate::etag` to the `etag` of the bridge you read. The SDK sends it as `If-Match`; a stale one fails with HTTP 412 and changes nothing. Without it no `If-Match` is sent.

**Can a token end up in a log?**
Not through the SDK. `SecretValue`'s `Debug` prints `<redacted>`; it has no `Display` or `Serialize`; the request body is built only inside the SDK and never put in an error. `tests/chat_apps.rs` checks this with fake tokens, and checks the missing traits at compile time.

**What does a new status reason do to my code?**
Nothing breaks: every chat-apps enum keeps an unknown value in `Other(String)`. Match with a wildcard arm.

**Which settings did the API refuse?**
`error.api_fields()` lists their names (never values) for `bridge_settings_invalid`, `bridge_secrets_invalid` and the `bridge_url_*` codes; `error.api_code()` gives the code.

## Asks and queries

**Why did "stop" fail with a timeout?**
The hub marked the request handled and said nothing, so there is no reply to return. `error.is_no_reply()` is true for exactly that, and a `HubSession` keeps its link on it. It stays a `ThalovantError::Timeout`, so check `is_no_reply()` before any arm or `is_timeout()` branch that treats the error as a hub that did not answer.

**When is it false?**
For anything the hub did not say was over (`ovos.utterance.handled` for an ask, `hive.query.complete` for a query): with no speech and no failure, the deadline is a plain timeout. An ask that got speech or a failure still returns that reply or failure. It is false for an intent failure too, which is its own error.

**Why does the first `emit` after connecting take up to 750 ms?**
The first time a key connects, the hub accepts with silence and refuses by closing the link, a moment after the client is done with the handshake. `emit` (and every other send that waits for no answer) writes the message at once, then waits until the hub has spoken, has kept the link for 750 ms (`REFUSAL_SETTLE`), or has closed it. Before 0.19.17 it returned `Ok` at once, also when the hub then closed the link and the message was lost. A link opened with a key the hub already knows (KK), HTTPS, MQTT and every later send on the same link do not wait. `Client::healthcheck()` waits the same way.

**`emit` failed with "it pinned a different Noise key for this client". Was the event delivered?**
No. The hub closed the link, so nothing was read from it. `error.is_client_key_rejected()` is true and the message names the folder this client's key is in: another program using the same identity made the first connection with its own key. Point both at the same key folder (`set_noise_state_dir`) or pair again. The SDK never sends the event a second time.

**Does `Ok` from `emit` mean the hub handled the event?**
No. It means the event was written and the hub holds the connection. A hub can still drop or deny an event without a word, and a refusal that comes more than 750 ms after the handshake is not seen. Use `ask` when the answer matters.

## Releases and transports

**Why does a test-only change wait for the next release?**
`auto-release.yml` treats every change under `src/` as release-relevant, and unit tests live under `src/` in `#[cfg(test)]` modules. Merging a test-only change there would publish a release with no code change (the version in `Cargo.toml` if its tag does not exist yet, else the next patch), so such changes wait in a draft pull request until the next `src/` change. Changes to `tests/`, `CHANGELOG.md` and these notes files cut no release, once a version tag exists. `SUGGESTIONS.md` item 7 proposes a way out.

**Why does `connect` say "refusing ws:// to <host>"?**
The hub access key is part of the WebSocket URL, so over `ws://` anyone between you and the hub can read it. A `ws://` endpoint is refused before anything is sent, unless its host is `localhost`, in `127.0.0.0/8` or `::1`. No name is resolved: another name for your own machine is refused. Give the identity a `wss://` endpoint. If the hub has none and you trust the network, opt in with `Client::auto(identity)?.allow_cleartext(true)` or, for a session, `HubSession::for_identity_with_cleartext(identity, policy, true)`; this encrypts nothing. In code, `error.is_cleartext_refused()` tells this refusal from other connection errors. `HubSession::run` returns it at once instead of retrying. Code: `authorized_wss_url` and `is_loopback_host` in `src/transport.rs`.

**Why does the publish job package the crate a second time, and what if it says the two differ?**
`cargo publish` cannot upload a file: it packages from source. The tests, the build of the packaged crate and the SBOM tool run in the `build` job of `publish.yml`, which cannot publish. The `publish` job packages the same tag with `--no-verify`, so nothing is compiled and no code of a dependency runs where the crates.io identity is, and it stops unless the result is, byte for byte, the crate `build` compiled. When it stops there, nothing was signed or published: run the workflow again for the same tag.

**Why is `Cargo.lock` committed, and why does CI say it needs to be updated?**
A release is built with the dependency versions in it, so they are the ones that were reviewed and tested. CI runs cargo with `--locked`, which fails when `Cargo.toml` was changed without it. Run `CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback cargo update --workspace` (without `--workspace`, every dependency moves) and commit both files. `fallback` keeps to versions that build on Rust 1.88. The file does not bind programs that use this crate: their own Cargo resolves. A change of `Cargo.lock` alone cuts no release.

**Why does the first connect fail with "atomic Noise key publication requires a filesystem supporting hard links"?**
The state folder is on a filesystem without hard links (FAT32, exFAT, some network shares). The static key is published with a hard link so that two processes never replace each other's key (`publish_private` in `src/noise_store.rs`). Keep the state on a filesystem that supports hard links (NTFS, ext4, APFS; not FAT32 or exFAT, even on a local disk). That is the identity file's folder, since `Client::from_file` keeps the key beside it, or the folder you give the transport's `set_noise_state_dir`.

## Does `as_value(false)` hide `user:pass@` in endpoints?

From 0.19.1, yes: `selected_endpoint` and URL values in `hub` and `client` are stripped; `as_value(true)` keeps them.

**Managed hub recovery.** `ask` normally waits 12 seconds. Only a matching recovery notice before any answer grants up to 45 additional seconds once. An explicit `RequestOptions.timeout` or cancellation still limits the call: on a `HubSession` too it covers waiting for the session, connecting, sending and collecting. The client never repeats the command.
