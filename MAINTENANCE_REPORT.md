## 2027-01-02: Python reference 8fffb9096b07 recorded, no code change

Why: thalovant-python-sdk #145 refuses a redirect of a hub request on a session the caller passes in as well, so its reference moved from `9204bba5f275` to `8fffb9096b07`. The Python release waits until every SDK has recorded it. Nothing is needed here: this SDK already refuses a redirect wherever a request carries the access key or a token.

Limits first: no test here answers a WebSocket upgrade with a redirect; the account API and HTTPS polling have one each (`control_redirects_never_forward_credentials_or_login_bodies` in `src/control.rs`, `http_noise_refuses_redirect_even_with_permissive_custom_builder` in `src/transport_noise_tests.rs`). Over WebSocket the error carries the status only, without the words "answered with a redirect".

Checked at `main` 9aa28376:

- Account API, sign-in and device login: `ControlPlane::new` builds the only client with `redirect::Policy::none()` (`src/control.rs`, line 563); the one sender (line 2536) also turns any 3xx answer into an error (line 2544). The caller cannot supply a client.
- Hub link over HTTPS polling: `HttpTransport::with_options_and_http_client_builder` sets `redirect::Policy::none()` on the builder the caller gives, after the caller's own settings (`src/transport.rs`, line 1477); every request uses that client (line 1920).
- Hub link over WebSocket: `connect_async` of tokio-tungstenite 0.24 (`src/transport.rs`, line 2218) follows no redirect: any answer other than 101 is an error. The caller cannot supply a connector.

Changed: `contracts/sdk-parity.json`. Verification: the sha256 of every evidence file was compared with the manifest, all equal. Not run: the parity checker, the build, the tests.

Transparency Report: AI model Claude Fable 5.2 (Claude Code). Actions: read the request paths, recorded the reference, wrote this entry. Oversight: task set by the owner; reviewed through the pull request.

## 2027-01-01: the tests no longer run in the job that publishes

Why: the job `publish` of `publish.yml` can get the crates.io identity and sign attestations, and it also ran clippy, the tests, the build of the packaged crate and `cargo install cargo-cyclonedx`. Build scripts, macros, test dependencies and the SBOM tool ran where a crate can be published (security review after the theft of CI secrets on 2026-12-31). The committed `Cargo.lock` lowered that risk; this removes it.

Caveats first: `publish.yml` cannot run without publishing, so the next release is its first run. The publish job now packages the tag a second time and stops unless it gets the very bytes the build job compiled; if that comparison ever fails, nothing was signed or published. The SBOM is taken from the build job as it is. The approval for `crates` is now asked once the tests have passed, not before they start.

Changed: `.github/workflows/publish.yml`, two jobs where there was one.

- `build` (new; `contents: read`, no environment, no `id-token`): everything the old job did up to the SBOM, same commands. It hands the crate and the SBOM on as an artifact, and the commit and the Rust release it used as outputs.
- `publish` (environment `crates`): takes the artifact, checks the handed values, asks crates.io whether the version exists, then checks the crate before it signs it. Not published yet: it checks out the tag, which must be the commit `build` had, installs the Rust release `build` had, runs `cargo package --locked --no-verify` and compares with `cmp`. Already published: `cmp` against the published crate. Then the two attestations, `cargo publish --locked --no-verify`, the comparison with what crates.io serves, and the release assets, as before.
- `--no-verify` and not a second build: verifying means compiling, which runs build scripts and macros. The crate that is uploaded is the one `build` compiled: same tag, same commit, same `Cargo.lock`, same cargo, and the bytes are compared before the identity is asked for and again after the upload.
- `cargo publish --dry-run` is gone: without verification it only packages, which the comparison step does.
- `actions/upload-artifact` and `actions/download-artifact` are new in this repository, pinned to the commits the Python and .NET SDKs use.

Not changed: what starts a release, the environment and its approval, the trusted publisher on crates.io (same workflow file, same environment), the crate, the version, `auto-release.yml`, `ci.yml`. `contracts/sdk-parity.json` records no workflow file, so no digest moved.

Verification: `actionlint` 1.7.12 with shellcheck passes on the file. Read: the pinned `dtolnay/rust-toolchain`, which puts its `toolchain` input in a command line (hence the check before it), and the log of the 0.19.26 release, where `cargo publish`, in a step of its own, uploaded the bytes `cargo package` had written. The pull request's checks (CI, Release Guard, SDK parity) do not run `publish.yml`. Not run: `publish.yml`, any cargo command.

Transparency Report. Actions: split the workflow, wrote these notes.
AI: Claude Fable 5.2 (Claude Code), at the owner's request, reviewed through the pull request

## 2027-01-01: the release and CI use a committed `Cargo.lock`

Why: a release was built with whatever dependency versions were newest that minute. With the lock file in the repository they are reviewed like any other change, and the workflows have to keep it in step.

Caveats first: no workflow here has run, and the first release is the real test. `Cargo.lock` is generated on another machine and added in a commit of its own; without it these workflows fail. CI no longer tests against the newest dependencies (`AUDIT.md`).

Changed: `auto-release.yml` (the version commit also raises this crate's version in `Cargo.lock`, checked before the push; `--locked` for clippy and the tests), `publish.yml` (`--locked` for clippy and the tests; the published crate's lock file only for a tag without one), `ci.yml` (`--locked` everywhere, the 1.88 job included; the audit reads the committed file), `.gitignore` (the lock file of `smoke/published`), and the notes. The version is raised with an exact edit of one entry and not with `cargo update --workspace --offline`: a fresh runner has no registry index, which `--offline` needs, and online cargo may write more than that entry.

Not changed: the pinned actions, the permissions, the environments, what counts as a release (`Cargo.lock` alone cuts none), `release_guard.py`, which needs no change for that reason.

Verification: the workflows parse as YAML, the plan script compiles, and its edit was tried on a made-up lock file. Not run: any cargo command, any workflow, `actionlint`.

Transparency Report: AI model Claude Opus 5.6 (Claude Code). Actions: changed the workflows and wrote these notes, at the owner's request. Oversight: reviewed through the pull request.

## 2027-01-01: `HubSession::run` stops on a refused `ws://` address

Why: retrying cannot change an address, and a program that kept trying never said why it was offline. The Python, Node, .NET and Swift SDKs stop the same way.

Caveats first: nothing was compiled, formatted or tested, as for the entry below; the 5 new tests have never run. The HTTPS and MQTT refusals of cleartext are still retried (`AUDIT.md`).

Review finding, same day: a caller that joined another caller's refused attempt got the refusal with a prefix, so `is_cleartext_refused` said false. `ThalovantError::of_shared_attempt` (`src/errors.rs`) gives it the same error; one test.

Changed: `src/errors.rs` (`is_cleartext_refused`), `src/session.rs` (`run`, `for_identity_with_cleartext`), `src/question.rs` (a question does not wait), `src/transport.rs` (the error comes from `errors.rs`, same text), `src/client.rs` (doc comment), `contracts/sdk-parity.json` (sha256, a sentence under `session`), and the notes. A predicate and not a new variant: `ThalovantError` is `#[non_exhaustive]`, so a variant would compile, but a program that matches `Connection(_)` would stop catching this, and the other kinds of connection error are told apart the same way.

Not changed: the shared link-keeping vectors, `LinkSupervisor`, every other retry, the workflows, the version.

Verification: `sha256sum`; `check-sdk-parity.py --consumer thalovant-rust-sdk`: "SDK parity reference and thalovant-rust-sdk acceptance records verified" (it compares hashes, it runs no test). Not run: everything listed below.

Transparency Report: AI models Claude Fable 5.2 and Claude Opus 5.6 (Claude Code). Actions: wrote the change, the tests and these notes, at the owner's request. Oversight: reviewed through the pull request.

## 2027-01-01: no `ws://` to another machine without `allow_cleartext`; `get_profile`, `list_clients`; `Cargo.lock` no longer ignored

Why: a security and parity review found that the WebSocket link took `ws://` for any host while the access key is part of the URL, that two account calls of the Python SDK were missing here, and that releases resolve their dependencies afresh because `Cargo.lock` is ignored.

Caveats first: nothing was compiled, formatted, linted or tested. This machine may not build, so the code and its 8 tests are unproven until CI runs. A `ws://` endpoint to another machine that worked yesterday is now refused, in what the release workflow will number as a patch. `Cargo.lock` itself came later (entry above), and `HubSession::run` retried the refusal without end until the entry above.

Changed: `src/transport.rs` (`authorized_wss_url`, `is_loopback_host`, `allow_cleartext` on `WssTransport` and `RuntimeTransport`), `src/client.rs` (`Client::allow_cleartext`), `src/control.rs` (`get_profile`, `AccountProfile`, `list_clients`, `ClientListOptions`), `src/lib.rs` (exports), `src/transport_noise_tests.rs`, `.gitignore`, `contracts/sdk-parity.json` (sha256 of those five source files, a sentence under `control` and `runtime`), and the notes. `QUICK_FACTS.md` gave the version as 0.19.6; it is 0.19.25.

Not changed: the version, the dependencies, the workflows, the reference digests, `contracts/conformance-results.json`. `list_clients` returns plain JSON because the Python SDK names none of its members.

Verification: read against the Python reference at `c2bbc97`; `sha256sum` of the changed files; `check-sdk-parity.py --consumer thalovant-rust-sdk`: "SDK parity reference and thalovant-rust-sdk acceptance records verified" (it compares hashes, it runs no test). Not run: `cargo fmt --check`, clippy, every test, the conformance recording (`THALOVANT_CONFORMANCE_OUT`), a real hub, the real API. The contract wants the suites run before its digests are refreshed; here they were refreshed without, so CI has to pass before this is merged.

Transparency Report: AI models Claude Fable 5.2 and Claude Opus 5.6 (Claude Code). Actions: wrote the change, the tests and these notes, at the owner's request. Oversight: reviewed through the pull request.

## 2027-01-01: trusted publishing is the only way to publish

Why: the publish workflow still had a path that publishes with a stored token (security review of 2027-01-01, finding 9). The secret does not exist since 2026-12-26; the fallback only waited for someone to add one. The day someone stores a token again "to unblock a release", every build script in the job could read it.

Changed: `.github/workflows/publish.yml`: `CARGO_REGISTRY_TOKEN` is no longer read (it was put in the environment of every step of the job, the tests and `cargo install` included), the authentication step may no longer fail, and the step that said which credential was used is gone.

Not changed: the trusted publisher on the registry (same workflow file and environment), the approval before the publish job.

Verification: the workflow parses (checked on a cluster pod). Not run: Actions is off in this repository since 2026-12-31; the first release is the real test.

Transparency Report: AI model Claude Fable 5.2 (Claude Code). Actions: removed the token path, wrote this entry. Oversight: pull request review.

## 2027-01-01: the version commit is pushed by an app; main takes pull requests only

Why: since 2027-01-01 every default branch of the organisation refuses a direct push (rule "pull request required", after the intruder's pushes of 2026-12-31). Auto Release pushed its version commit to `main` with the workflow token, so every release would have stopped at that push.

Changed: `.github/workflows/auto-release.yml`, job `plan`. The commit is made as before and pushed with a GitHub App token (`actions/create-github-app-token`, pinned to a commit). The app's client id and key are the variable `VERSION_COMMIT_APP_CLIENT_ID` and the secret `VERSION_COMMIT_APP_PRIVATE_KEY` of the new environment `release-commit`, which hands them to runs on `main` only. The token is made only when there is a commit to push and is limited to this repository. The commit message ends with `[skip ci]`: an app's push starts workflows, the workflow token's did not, and the `release` job already tests that commit. The checkout no longer keeps the workflow token.

Not changed: what is released and when.

Verification: the workflow parses and its plan script compiles (checked on a cluster pod). Not run: Actions is off in this repository since 2026-12-31, and the environment has no key yet. The first release after both is the real test.

Transparency Report: AI model Claude Fable 5.2 (Claude Code). Actions: rewrote the push, wrote this entry. Oversight: the owner's decision of 2027-01-01 on who pushes the version commit; pull request review.

## 2026-12-26: the stored crates.io token is gone

Changed: AUDIT and QUICK_FACTS. Both copies of the secret `CARGO_REGISTRY_TOKEN`, in the repository and in the `crates` environment, were deleted. No workflow and no SDK source changed: `publish.yml` already asks for the short-lived token first.

Verification: crates.io names the publish run of this repository for 0.19.23, and trusted publishing for 0.19.24; no other workflow here reads the secret. Not verified: a release without the token stored; the next one shows it.

Transparency Report: AI model Claude Opus 5.6 (Claude Code). Actions: checked the last releases and the workflow, deleted the secret, wrote these notes. Oversight: the owner approved the deletion; no line-by-line human review.

## 2026-12-26: Python reference `ebc9e9832711`, and a move leaves a reply its link

Changed: `src/session.rs`, `contracts/sdk-parity.json`, CHANGELOG (0.19.24), AUDIT, QUICK_FACTS. `526244e701c4` never shipped: the reviews of thalovant-python-sdk #139 changed its session code before the release, so its line is replaced.

Read against `src/session.rs`, change by change. Already so here: a handler added while a link settles hears it, and one taken off hears no more from an old link (`dispatch` asks the registry at each event, `let_go` ends the relay); a reply that fails leaves the link to the question that holds it; an `emit` under way holds the link; a dial that ends the session ends it after a move too. No task to cancel here: the close of an old link ends by itself within `LEFT_CLOSE`, also when it hangs (`an_old_link_that_never_closes_does_not_outlive_the_session`). Changed here: a reply that is going out is let away first, for 250 ms at most; without that bound one stuck on the old network held up the next question (review of #131).

Verification: the whole test suite (616 tests), clippy and `cargo fmt --check`. The conformance cases were recorded afresh with `THALOVANT_CONFORMANCE_OUT` from this code and equal `contracts/conformance-results.json`; the digests of `src/session.rs` in `contracts/sdk-parity.json` follow. Each part of it was undone in turn in a copy, and a test failed each time.

Transparency Report: AI model Claude Opus 5.6 (Claude Code). Actions: compared the two sessions, wrote the change, the tests and these notes. Oversight: task set by the owner; CI; no line-by-line human review.

## 2026-12-26: a session sees a move during a dial, and an old link no longer holds up the new one

Changed: `src/session.rs`, `src/moves.rs`, a test helper in `src/transport.rs`, CHANGELOG (0.19.23), AUDIT, QUICK_FACTS, README. Why: the two points in which this SDK differed from thalovant-python-sdk #139 (`docs/follow-the-computer-porting.md`). No signature changed.

Verification: the whole test suite (613 tests; in the recording run one documentation example failed to link because /tmp was full, and passed when run again), clippy and `cargo fmt --check`. The conformance cases were recorded afresh with `THALOVANT_CONFORMANCE_OUT` from this code and equal `contracts/conformance-results.json`; the digests of the three changed files in `contracts/sdk-parity.json` follow. Each part of the change was undone in turn in a copy, and a test failed each time, but for one: `keep_up` asks again under the lock whether the link is still the one left behind, for a question that replaces it at that very moment, and no test provokes that. Not verified on a computer that really sleeps: the tests move the clock and the address.

Transparency Report: AI model Claude Opus 5.6 (Claude Code). Actions: wrote the change, the tests and these notes. Oversight: task set by the owner; CI on the pull request; no line-by-line human review.

## 2026-12-26: the Python reference follows a sleep and a new network too

Changed: `contracts/sdk-parity.json` (Python reference `526244e701c4`), SUGGESTIONS item 8, and the warning of `.github/workflows/publish.yml` when trusted publishing gives no token: it said "not registered" whatever the cause (review comment on #128). No SDK source: the rule was taken from this SDK (`src/moves.rs`, 0.19.22) and is now written down in thalovant-python-sdk `docs/follow-the-computer-porting.md`.

Verification: the rules of that document read against `src/moves.rs` and `src/session.rs`; the parity check against the Python branch.

Transparency Report: AI model Claude Opus 5.6 (Claude Code). Actions: compared the rule with this repository, the record and this entry. Oversight: task set by the owner; CI; no line-by-line human review.

## 2026-12-26: a release already on crates.io can be finished on a later day

Changed: `.github/workflows/publish.yml` (job `publish`, new step `Use the published crate's dependency versions`, only when the version is already on crates.io).

Why: a run started by hand for v0.19.22, to rehearse the changed workflow, failed in `Verify crates.io artifact matches the attested crate`. `Cargo.lock` is not committed but is part of the packaged crate, and `proc-macro2` 1.0.109 had been released since. The compiler was the same (1.101.0). A release that publishes and verifies in one run was never affected; one interrupted after the upload could not be finished once a dependency had moved.

Verification: the tag packaged with the published crate's `Cargo.lock` gives the published SHA-256 (`cc0f9896befe`); with one source line changed it differs, so the comparison still proves the source. `actionlint` is clean. No file under `src/` changed: no version, no release.

Transparency Report: AI model Claude Opus 5.6 (Claude Code). Actions: ran the rehearsal, found the cause, wrote the step and this note. Oversight: task set by the owner; CI on the pull request; no line-by-line human review.

## 2026-12-26: a release tries trusted publishing before the stored token

Changed: `.github/workflows/publish.yml`, AUDIT, QUICK_FACTS. No SDK source, no test, no version. Why: every version on crates.io was published with the long-lived `CARGO_REGISTRY_TOKEN` (crates.io lists no trusted publisher for 0.19.19 to 0.19.22), because the workflow asked for a short-lived token only when the stored one was absent. It now asks first, on every release: if crates.io answers, that token publishes and the stored one is not read; if it refuses (the crate is not registered for trusted publishing), the step is allowed to fail and the stored token publishes as before. A notice or a warning in the run says which of the two happened.

Verification: `actionlint`; the sign-in action read at its pinned commit (a refused sign-in leaves nothing to revoke: "No token to revoke"). Not verified: a release with this workflow; the next one shows which credential published.

Transparency Report: AI model Claude Fable 5.2 (Claude Code). Actions: the workflow change and these notes. Oversight: task set by the owner (safe secrets); CI on the PR; no line-by-line human review.

## 2026-12-25: the sign-in port check no longer fails at times on macOS

Changed: `refused` in `tests/browser_login.rs`, its digest in `contracts/sdk-parity.json`, `.github/workflows/ci.yml` (macOS tests built at `opt-level = 2` like the other systems), AUDIT. No SDK source. Why: `sign_ins_run_their_vectors` failed in about one macOS run in ten, with `closed` false where the vector expects true. The check took one successful connect as "the port is open"; macOS at times opens a connection to a port that has just closed and resets it at once. The check now takes only a refused connection as refused, and tells a listener by its answer (AUDIT.md has the measurements).

Verification: before, 77 failures in 800 looped runs of the sign-in tests on `macos-latest` (42 of 400 optimized, 35 of 400 default). After: 0 failures in 800 looped runs on `macos-latest`, 400 with each build (run 51853855125). `cargo fmt --check` on the file locally; clippy and the whole suite on the pull request, on the four jobs (macOS in 10 minutes, about 21 before). Parity evidence: the suite run with `THALOVANT_CONFORMANCE_OUT` on Linux recorded its 92 browser-login cases with the digests already in `contracts/conformance-results.json` (the 27 `callbacks` cases belong to `src/loopback_tests.rs`, unchanged), and `check-sdk-parity.py` passes against thalovant-python-sdk main. Not covered: why macOS does this; five plain close orders without the SDK never showed it.

Transparency Report: AI model Claude Fable 5.2 (Claude Code). Actions: diagnosis on temporary CI runs, the test helper, the workflow change and these notes. Oversight: task set by the owner; CI on the PR; no line-by-line human review.

## 2026-12-25: a session follows a sleep and a new network, and replies during a question

Changed: `src/moves.rs` (new), `src/session.rs` (`HubSession::run`, `reply`, `downgrade`, `WeakHubSession`, `LinkSupervisor::moved`), `src/lib.rs`, README, FAQ, QUICK_FACTS, AUDIT, SUGGESTIONS, CHANGELOG, `contracts/sdk-parity.json`. Why: thalo, the terminal, had this code of its own, with a copy of `connect_for_session` beside it; every app built on `HubSession` needs it.

Verification: nine new tests beside the code; `cargo fmt --check`, clippy with `-D warnings`, the whole suite, and the parity check against thalovant-python-sdk main. With thalo built on this branch and connected to a real hub from a private network on Linux: a new link 1.3 s after the address changed, and 0.06 s after the process had been stopped for 25 s (three runs of three; the first version of this change missed it, because the probe was due at the same moment: `run_replaces_a_link_the_computer_slept_on`). A hub's request during a question was answered. Not tried: a real suspend, macOS, Windows.

Transparency Report: AI model Claude Opus 5.6 (Claude Code). Actions: implementation, tests and these notes. Oversight: task set by the owner; CI on the PR; no line-by-line human review.

## 2026-12-25: CI tests built optimized, dependencies kept, audit tool prebuilt

Changed: `.github/workflows/ci.yml`, and the test step of `auto-release.yml` and `publish.yml`. No source, no `Cargo.toml`. Why: the pull request checks took about 24 minutes, nearly all of it in `cargo test` (670 s on Linux, 1,028 s on macOS, 1,202 s on Windows, 1,101 s on the minimum Rust), running Argon2 and other cryptography unoptimized. The tests now build with `opt-level = 2` on Linux, Windows and the minimum Rust, set from the workflow's environment; debug assertions and overflow checks stay on. macOS kept the default build until the port check was fixed the same day (entry above). `Swatinem/rust-cache` keeps compiled dependencies (only `main` writes it), and `cargo-audit` 0.22.2 comes as the released binary instead of 130 s of compiling.

Verification: pull request #126's own run, with nothing cached yet: minimum Rust 20.4 to 5.7 min, Linux 16.2 to 6.4 min, Windows 21.9 to 14.1 min, audit 2.5 min to 16 s. Not covered: the release workflows were not run; their test step carries the same two settings. `sign_ins_run_their_vectors` (`tests/browser_login.rs`) fails at times on macOS (`closed` is false, expected true; AUDIT.md). It did so once in ten macOS runs of the day without this change, on `main` included, and twice in three with the optimized build, so the macOS job was put back on the default build: it stays at about 18 minutes, and the test is as likely to fail there as before, not more.

Transparency Report: AI model Claude Fable 5.2 (Claude Code). Actions: workflow changes and these notes. Oversight: task set by the owner; CI on the PR; no line-by-line human review.

## 2026-12-25: four more sign-in errors keep Retry-After

Changed: `src/control.rs` (`ControlPlane::device_token_once`), `src/control/browser_login.rs` (`native_sign_in_config`), two tests in `src/control/browser_login_tests.rs`, CHANGELOG, the evidence hashes in `contracts/sdk-parity.json`. Why: two comments of the automated review were left on #105, which was closed when #107 replaced it, and #107 has the same gaps. The third, an unused `send_request`, is gone since #107.

Verification: both tests fail without the change and pass with it; `cargo fmt --check` and `cargo clippy --all-targets --all-features -- -D warnings`. The whole suite runs in CI. Not tried against the real API.

Transparency Report: AI model Claude Opus 5.6 (Claude Code). Actions: implementation, tests and these notes. Oversight: task set by the owner; CI on the PR; no line-by-line human review.

## 2026-12-25: an unsent question does not wait for another message

Changed: `src/session.rs` (`alive_now`, used by `HubSession::call_within`), a test-only lock in `src/transport.rs`, CHANGELOG, the evidence hashes in `contracts/sdk-parity.json`. Why: the automated review of #121 pointed out that `alive` reads the noise state, whose lock a message over HTTPS or MQTT holds while it is written. A question whose time was already over then waited for that message.

Verification: the new test fails with the old call (it is still waiting after 2 seconds) and passes here; `cargo fmt --check` and `cargo clippy --all-targets --all-features -- -D warnings`. The whole suite runs in CI. Not tried against a real hub. A link that has died but is still busy is kept for now; the next call finds it and replaces it.

Transparency Report: AI model Claude Opus 5.6 (Claude Code). Actions: implementation, test and these notes. Oversight: task set by the owner; CI on the PR; no line-by-line human review.

## 2026-12-25: the automated review comments still open on merged pull requests

Seventeen threads were left open on #96, #101, #108, #109, #111, #112, #113, #114, #116 and #118. Each was checked against `main` (b04f46d); most were fixed by later changes. What was still true is fixed here.

Changed: `src/session.rs` (`HubSession::establish`, `refresh`, `ensure_for_question`, `call_within`, `closing`), `src/client.rs` (`Client::ask_until`, `reach_link`), `src/question.rs` (`Unsent`), `src/transport.rs` (`RuntimeTransport::connect_unless_closed`, `link_not_back_since`, `Carrier`, `still_in_time`), `src/protocols.rs` (`states_port`, `redact_endpoint_credentials`, `userinfo_patterns`, the `Debug` of `SelectedHubEndpoint`), `src/identity.rs` (`optional_port`, `from_env_prefix`), tests beside them, the evidence hashes in `contracts/sdk-parity.json`, CHANGELOG, README, FAQ, QUICK_FACTS, AUDIT.

Verification: seven of the new or changed tests fail with the code of `main` and pass here; the three that use new internals fail with their part of the fix taken out. The whole suite (`cargo test --all-features`, 595 tests, 0 failures) was run here, `cargo fmt --check` and `cargo clippy --all-targets --all-features -- -D warnings` are clean, and `check-sdk-parity.py --consumer thalovant-rust-sdk` prints verified. The review of this change found four more, fixed in it with tests: the session dropped a healthy link when a question came too late for its turn, an empty port behind a tab and a password with a backslash (`mqtt`) were read as a stated port, and one test depended on timing. Then thalovant-python-sdk #135 was compared rule by rule (`docs/question-deadlines-porting.md` there) and its last differences ported: a question withdrawn from the line, the window's proof, the redaction and port cases. Eight tests fail with those parts taken out. The contract records its digest `6b71813d4c50`. Local connections only, not tried against a real hub.

Transparency Report: AI model Claude Opus 5.6 (Claude Code). Actions: judged each thread in the code and against the Python reference, implementation, tests and these notes. Oversight: task set by the owner; CI on the PR; no line-by-line human review.

## 2026-12-25: a send is judged by the session that carried it

Changed: `src/transport.rs` (`Carried`, `carried`, `ConnectionControl::write_begins`, `send_detached`), `src/client.rs` (`Client::publish`), four tests in `src/transport_sent_tests.rs`, the evidence hashes and the description of `publish` in `contracts/sdk-parity.json`, CHANGELOG, AUDIT. Why: the automated review of #119 pointed out that the verdict was taken before the write, so a send whose write waited through a drop and a redial was judged by a session that had not carried it. #119 listed it as open; it is fixed here.

Verification: the three redial tests fail on `main` (79abfdc) and pass here; a fourth keeps a caller's close on the same link quiet; `cargo fmt --check` and `cargo clippy --all-targets --all-features -- -D warnings`; the whole suite runs in CI (results in the PR). The race between two free-running tasks was not reproduced: the tests redial inside the write. Not tried against a real hub.

Transparency Report: AI model Claude Opus 5.6 (Claude Code). Actions: implementation, tests and these notes. Oversight: task set by the owner; CI on the PR; no line-by-line human review.

## 2026-12-24: a send that returns means the hub holds the session

Changed: `src/transport.rs` (`LinkVerdict`, `ConnectionControl::begin_session` and `link_down`, `RuntimeTransport::verdict` and `held`, `WssTransport::next_judged`, the close classification in the WSS reader), `src/client.rs` (`Client::publish`, `emit`, `healthcheck`), `src/hive.rs` (`send_hive`), new tests in `src/transport_sent_tests.rs` (hooked from `src/transport_noise_tests.rs`, whose fake hub now derives the test key once), the evidence hashes and the Python reference digest `afabee10879a` in `contracts/sdk-parity.json`, CHANGELOG, README, FAQ, QUICK_FACTS, AUDIT, SUGGESTIONS. Why: a send made right after connecting returned `Ok` on a link the hub then closed because it had pinned another client key; the event was lost and nothing said so. Fixed first in the Python SDK (thalovant-python-sdk #134), ported from its porting brief.

Verification: the 21 tests of `src/transport_sent_tests.rs` that use only what existed before were run against `main` (7f91fa2) and against this branch; the counts are in the PR. `cargo fmt --check` and `cargo clippy --all-targets --all-features -- -D warnings` clean. Only the touched suites were run locally; the whole suite runs in CI. Not tried against a real hub.

Transparency Report: AI model Claude Fable 5.2 (Claude Code). Actions: read the Python fix and its porting brief, wrote the implementation, the tests, the contract refresh and these notes. Oversight: task set by the owner; CI on the PR; no line-by-line human review.

## 2026-12-23: a silent WSS link is noticed

Changed: `src/transport.rs` (`WSS_HEARTBEAT`, `WssTransport::next_heard`), `src/session.rs` (`HubSession::ask`, `lost`), five tests in `src/transport_noise_tests.rs`, the evidence hashes in `contracts/sdk-parity.json`, CHANGELOG, README, FAQ, QUICK_FACTS, AUDIT. Why: the Thalovant terminal kept showing a green line after the computer moved to another network, and the next question took its whole timeout to fail. The Python SDK already had a heartbeat of 20 seconds; this one had none.

Verification: `cargo test --all-features`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo fmt --check` (results in the PR). The terminal was built on this branch and run against a real hub in a network namespace: with every packet on the line dropped without a word, a question failed after 33 s (45 s with 0.19.15) and the next one was answered at once; an idle line stayed the same socket for 40 s. After the review on the PR: the ping's grace counts from when it is sent, a link that came back starts a new grace, a session spoilt by a failed send is noticed, and a turn that ended with nothing said keeps its own outcome (`a_slow_send_does_not_count_as_silence`, `a_link_is_lost_only_after_one_whole_grace_down`).

Transparency Report: AI model Claude Opus 5.6 (Claude Code). Actions: implementation, tests and these notes. Oversight: task set by the owner; CI on the PR; no line-by-line human review.

## 2026-12-21: browser sign-in as a registered app

Changed: `ControlPlane::browser_login_as` in `src/control/browser_login.rs` (`browser_login` now calls it with `None`); test `a_registered_app_signs_in_under_its_own_id` in `tests/browser_login.rs`; the browser-login evidence digests and description in `contracts/sdk-parity.json`; CHANGELOG, README, QUICK_FACTS. Why: the Thalovant terminal signs in as its own app (`thalovant-terminal`, connect-only, 15 minutes; thalovant-api #631) so the approval page names it and its token cannot do more than make a connection; `browser_login` always used `sdk_client_id`. Additive: no existing signature changed.

Verification: `cargo test` and `cargo clippy --all-targets -D warnings` (results in the PR); `check-sdk-parity.py --workspace <python + rust> --consumer thalovant-rust-sdk`: verified.

Transparency Report: AI model Claude Opus 5.5 (Claude Code). Actions: wrote the method, its test, the contract refresh and these notes. Oversight: task set by the owner ("switch thalo to the new sign-in apps"); CI; no line-by-line human review.

## 2026-12-17: records Python reference 3518b4993cd9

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

**Managed hub recovery.** Keep the deadline and correlation cases in src/client.rs alongside the shared vectors.
