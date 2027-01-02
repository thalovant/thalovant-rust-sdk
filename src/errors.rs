use std::fmt;
use std::ops::Deref;
use std::time::Duration;

use serde_json::{Map, Value};
use thiserror::Error;

use crate::intercom::problem_code;

/// Whether `code` is one of the intercom problem codes that decide a refusal
/// whatever the status (the two that need their own status, `hub_unreachable`
/// and `not_cancellable`, are not here).
fn is_intercom_code(code: &str) -> bool {
    matches!(
        code,
        problem_code::DISABLED
            | problem_code::UNAVAILABLE
            | problem_code::DISABLED_PLATFORM
            | problem_code::NOT_CONFIGURED
            | problem_code::URGENT_SCOPE_REQUIRED
            | problem_code::URGENT_BUSY
            | problem_code::SKILL_NOT_INSTALLED
            | problem_code::NOT_A_SPEAKER
            | problem_code::RESERVED_NAME
            | problem_code::HUB_LOCKED
            | problem_code::IMPERSONATION_NOT_ALLOWED
            | problem_code::TOO_MANY_TARGETS
            | problem_code::MANAGED_CLIENT
    )
}

/// The `code` of every refusal the connection routes gained with home links
/// and home bridges. Read [`ThalovantError::api_code`] first; the kind of each
/// is [`ApiRefusal`]'s. A code not listed is an ordinary API error.
pub mod connection_problem_code {
    /// 422: no link on this hub; `reason` is `hub_operated_by_another_account`.
    pub const CONNECTION_TYPE_UNAVAILABLE: &str = "connection_type_unavailable";
    /// 422: the kind is not one the API creates; `known` lists the ones it does.
    pub const CONNECTION_TYPE_UNKNOWN: &str = "connection_type_unknown";
    /// 422: `connection_type` and `connectionType` were both sent and differ.
    pub const CONNECTION_TYPE_AMBIGUOUS: &str = "connection_type_ambiguous";
    /// 422: the connector list is empty, repeated or names an id it may not serve.
    pub const CONNECTORS_INVALID: &str = "connectors_invalid";
    /// 403: only the owner, from their own session, adds a device beside a link.
    pub const DEVICE_OWNER_ONLY: &str = "device_owner_only_beside_home_link";
    /// 403: the same, for a device's setup session.
    pub const SETUP_SESSION_OWNER_ONLY: &str = "setup_session_owner_only_beside_home_link";
    /// 403: the same, for downloading a device's identity.
    pub const DEVICE_IDENTITY_OWNER_ONLY: &str = "device_identity_owner_only_beside_home_link";
    /// 409: a hub with links does not scale out.
    pub const HUB_SCALE_OUT_BREAKS_LINKS: &str = "hub_scale_out_breaks_links";
    /// 409: the `Idempotency-Key` made something that was since removed.
    pub const IDEMPOTENCY_KEY_SPENT: &str = "idempotency_key_spent";
    /// 422: the setting is for a private hub only.
    pub const SKILL_CONFIG_PRIVATE_HUB_ONLY: &str = "skill_config_private_hub_only";
    /// Not an error code: the `replay.code` of a connection answered from an
    /// earlier request with the same key.
    pub const IDEMPOTENT_REPLAY: &str = "idempotent_replay";
}

pub type Result<T> = std::result::Result<T, ThalovantError>;

/// What the API said when it refused a control-plane request: the whole error
/// body, parsed.
///
/// Every Thalovant API refusal is a Problem+JSON document, and many carry
/// structured fields beside their sentence: a `platform_image_required` 403
/// names `refused_images`, `allowed_images` and `allowed_repositories`; a
/// `plan_limit` 403 names `resource`, `limit`, `used` and `plan`. They are all
/// here, including fields the API adds after this crate was released.
///
/// [`code`](Self::code) and [`detail`](Self::detail) read the body's
/// machine-readable code and its sentence, and [`fields`](Self::fields) the
/// names of the settings or secrets it refused. The rest is a
/// [`serde_json::Map`]: [`get`](Self::get), or any `Map` method through
/// `Deref`.
///
/// The body is kept as sent, so it can hold a value it echoed back from the
/// request (a validation error repeats what it was given). `Debug` redacts
/// every secret-named key and prints every validation error's `input` as
/// `[omitted]`, so `{:?}` and an `unwrap()` panic never print one; reading
/// the map directly gives the values as they are.
#[derive(Clone, Default)]
pub struct ApiProblem {
    body: Map<String, Value>,
    /// How long the response's `Retry-After` (else `RateLimit-Reset`)
    /// header asked the caller to wait; read by
    /// [`ThalovantError::retry_after`]. Not part of the body, so two
    /// problems with the same body are equal whatever their headers said.
    header_wait: Option<Duration>,
}

impl PartialEq for ApiProblem {
    fn eq(&self, other: &Self) -> bool {
        self.body == other.body
    }
}

impl Eq for ApiProblem {}

impl ApiProblem {
    /// The body's machine-readable code, such as `platform_image_required` or
    /// `plan_limit`.
    ///
    /// `code` when it is a string with at least one non-whitespace character;
    /// else, when `detail` is itself an object (FastAPI's own envelope, which
    /// the API's Problem+JSON handler normally lifts), that object's `code`
    /// under the same rule; else `None`. Returned exactly as sent.
    pub fn code(&self) -> Option<&str> {
        problem_text(self.body.get("code")).or_else(|| problem_text(self.nested()?.get("code")))
    }

    /// The API's own sentence, whole and exactly as sent: never trimmed,
    /// collapsed or shortened.
    ///
    /// `detail` when it is a string with at least one non-whitespace
    /// character; else, when `detail` is itself an object, that object's
    /// `detail` under the same rule; else `message` under the same rule, at
    /// the top and then inside that object (the intercom refusals, such as
    /// `urgent_scope_required`, carry their sentence there); else `None`.
    pub fn detail(&self) -> Option<&str> {
        problem_text(self.body.get("detail"))
            .or_else(|| problem_text(self.nested()?.get("detail")))
            .or_else(|| problem_text(self.body.get("message")))
            .or_else(|| problem_text(self.nested()?.get("message")))
    }

    /// The names of the settings or secrets a refusal is about, such as
    /// `["homeserver"]` on a 422 `bridge_url_not_public`: never their values.
    ///
    /// The string entries of `fields` when it is a list, even one that names
    /// nothing; else, when `detail` is itself an object, the string entries
    /// of that object's `fields` list; else empty. Entries that are not
    /// strings are skipped.
    pub fn fields(&self) -> Vec<&str> {
        field_names(Some(&self.body))
            .or_else(|| field_names(self.nested()))
            .unwrap_or_default()
    }

    /// One member of the body, for example `allowed_images`.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.body.get(key)
    }

    /// The whole body.
    pub fn as_map(&self) -> &Map<String, Value> {
        &self.body
    }

    /// The whole body, owned.
    pub fn into_map(self) -> Map<String, Value> {
        self.body
    }

    fn nested(&self) -> Option<&Map<String, Value>> {
        self.body.get("detail").and_then(Value::as_object)
    }

    /// The `retry_after_seconds` the body names: at its top, or inside a
    /// `detail` that is itself an object (FastAPI's envelope, which is how
    /// the API sends its rate limits). A non-negative number, or nothing.
    pub(crate) fn body_wait(&self) -> Option<Duration> {
        [Some(&self.body), self.nested()]
            .into_iter()
            .flatten()
            .find_map(|source| {
                source
                    .get("retry_after_seconds")
                    .and_then(Value::as_f64)
                    .filter(|seconds| *seconds >= 0.0)
            })
            // Longer than a Duration holds is longer than any wait.
            .map(|seconds| Duration::try_from_secs_f64(seconds).unwrap_or(Duration::MAX))
    }

    /// The wait the response's headers asked for, when they named one.
    pub(crate) fn header_wait(&self) -> Option<Duration> {
        self.header_wait
    }

    /// The same body, with the wait the response's headers asked for.
    pub(crate) fn with_header_wait(mut self, wait: Option<Duration>) -> Self {
        self.header_wait = wait;
        self
    }

    /// The same problem without any `input` or `ctx` member, at any depth:
    /// the members a validation error repeats the request in.
    pub(crate) fn without_echoes(self) -> Self {
        Self {
            body: crate::redact::drop_echoes(&self.body),
            header_wait: self.header_wait,
        }
    }
}

/// The string entries of a body's `fields` when it is a list; `None` when
/// there is no list.
fn field_names(source: Option<&Map<String, Value>>) -> Option<Vec<&str>> {
    source
        .and_then(|source| source.get("fields"))
        .and_then(Value::as_array)
        .map(|entries| entries.iter().filter_map(Value::as_str).collect())
}

/// A string with something in it, exactly as sent; anything else is absent.
fn problem_text(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty())
}

impl Deref for ApiProblem {
    type Target = Map<String, Value>;

    fn deref(&self) -> &Self::Target {
        &self.body
    }
}

impl From<Map<String, Value>> for ApiProblem {
    fn from(map: Map<String, Value>) -> Self {
        Self {
            body: map,
            header_wait: None,
        }
    }
}

impl fmt::Debug for ApiProblem {
    /// Written by hand: `ThalovantError` derives `Debug`, so whatever this
    /// prints is what `{:?}` and an `unwrap()` panic print, and the body can
    /// echo a password the request sent.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ApiProblem")
            .field(&crate::redact::redact_map(
                &crate::redact::omit_echoed_inputs(&self.body),
            ))
            .finish()
    }
}

/// What kind of refusal an API answer is, for a caller that branches on it;
/// see [`ThalovantError::api_refusal`].
///
/// The error itself stays what it always was -- usually
/// [`ThalovantError::ApiResponse`] -- and this names the refusals a caller
/// can do something specific about. `#[non_exhaustive]`: match with a
/// wildcard arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ApiRefusal {
    /// The token itself was refused: HTTP 401 (unknown, expired or revoked),
    /// 423 (the account is locked), or 403 whose detail is exactly
    /// `Insufficient scopes`. Signing in again is the way out of each.
    Auth,
    /// The account's plan does not allow it: HTTP 402, or 403 with code
    /// `plan_limit`, whose problem carries `resource`, `limit` and `used`.
    Plan,
    /// The hub already holds the one connection of this kind it allows: HTTP
    /// 409 `home_assistant_already_linked`.
    /// [`ThalovantError::linked_client_id`] names the connection holding it.
    AlreadyLinked,
    /// Intercom is off for the hub: code `intercom_disabled` (any status).
    /// Turn the hub's switch on with
    /// [`ControlPlane::set_intercom_settings`](crate::ControlPlane::set_intercom_settings)
    /// (`hubs:write`, and a plan with intercom).
    /// [`ApiRefusal::IntercomUnavailable`] and
    /// [`ApiRefusal::IntercomDisabledPlatform`] are the stronger cases, which
    /// that switch cannot change; [`ApiRefusal::is_intercom_disabled`] is true
    /// for all three.
    IntercomDisabled,
    /// Intercom is never available on the hub: HTTP 422 `intercom_unavailable`.
    /// [`ThalovantError::unavailable_reason`] is `kid_hub` or `public_hub`.
    /// Not retryable.
    IntercomUnavailable,
    /// Intercom is switched off for the whole platform: HTTP 503
    /// `intercom_disabled_platform`. Nothing was written, sent or spent. Show
    /// an explanation, not an error toast: only the platform operator can turn
    /// it on. Reads and `cancel_announcement` still work.
    IntercomDisabledPlatform,
    /// Intercom is not configured on this platform yet: HTTP 503
    /// `intercom_not_configured`. Nothing was sent. Say "Intercom is not
    /// available yet".
    IntercomNotConfigured,
    /// An urgent announcement was sent without the scope `intercom:urgent`:
    /// HTTP 403 `urgent_scope_required`. `priority` urgent (and so every
    /// `repeat`) needs it IN ADDITION to `intercom:send`; nothing implies it.
    /// It is checked before the idempotency lookup, the rate limit and the
    /// hub: nothing was spent. Sign in again asking for the scope (the plan
    /// must allow it), or send a normal announcement.
    /// [`ApiRefusal::is_auth`] is true for it.
    UrgentScopeRequired,
    /// The urgent pool is full: HTTP 429 `intercom_urgent_busy`.
    /// [`ThalovantError::urgent_busy_scope`] says whether the `hub` or the
    /// `platform` is full; `retry_after_seconds` says when to ask again.
    /// Nothing was stored and no rate token was spent: cancel one that is
    /// running, or wait. ([`ThalovantError::is_rate_limited`] is true too.)
    UrgentBusy,
    /// The hub has no Intercom skill yet: HTTP 409 `skill_not_installed`. An
    /// urgent announcement needs it active. Nothing was sent.
    SkillNotInstalled,
    /// A connection that cannot play speech was asked to receive: HTTP 422
    /// `not_a_speaker`. [`ThalovantError::not_a_speaker_kind`] for a refused
    /// `receive`, [`ThalovantError::not_speakers`] for an announcement that
    /// named such connections. The owner declares `can_play` on the
    /// connection, never on the speaker.
    NotASpeaker,
    /// A connection was created or renamed onto a name the platform reserves:
    /// HTTP 422 `reserved_name`. Choose another name.
    ReservedName,
    /// The hub is locked: HTTP 403 `hub_locked`. Nothing was changed.
    /// (`owner_locked` and `account_locked` are not kinds of their own:
    /// read [`ThalovantError::api_code`].)
    HubLocked,
    /// An impersonated session cannot announce, enable intercom or change a
    /// speaker: HTTP 403 `impersonation_not_allowed`. Switching intercom off
    /// and cancelling stay open.
    ImpersonationNotAllowed,
    /// `all`, a room or a group resolved to more than 50 speakers: HTTP 422
    /// `too_many_targets`. [`ThalovantError::matched_speakers`] is how many.
    /// Naming that same room or group resolves to the same speakers: choose a
    /// narrower target or name at most 50 speakers.
    TooManyTargets,
    /// The platform-managed Intercom client cannot be edited, paused, deleted,
    /// given credentials or named in an access policy: HTTP 403
    /// `managed_client`. It is identified by `spec.intercomApi == "platform"`.
    /// [`ThalovantError::refused_client_refs`] lists the managed connections an
    /// access policy named. Not retryable.
    ManagedClient,
    /// The API could not reach the hub to speak: HTTP 502 with code
    /// `hub_unreachable`. Whether the text was spoken is not guaranteed either
    /// way: the hub may have spoken it and lost the answer. The API records
    /// the attempt as a `failed` announcement and names it:
    /// [`ThalovantError::announcement_id`]. Do not resend blindly: read that
    /// announcement first. Reusing the same `idempotency_key` does not retry,
    /// it replays the stored failed record and never sends again; to send the
    /// text again on purpose, use a new key.
    HubUnreachable,
    /// The announcement cannot be cancelled: HTTP 409 with code
    /// `not_cancellable`. Only an announcement that is still `sending` can be;
    /// one that completed, failed or was cancelled already cannot.
    /// [`ThalovantError::announcement_status`] is its current status: refresh
    /// the result instead of showing an error.
    NotCancellable,
    /// No link can be made on this hub: HTTP 422 `connection_type_unavailable`.
    /// [`ThalovantError::connection_unavailable_reason`] is
    /// `hub_operated_by_another_account` when a hub another customer runs was
    /// chosen. A link (`home_assistant` or `connector`) is made only on the
    /// caller's own hub or one Thalovant runs; devices are not affected. When
    /// it came from [`ControlPlane::create_client_identity_of_type`](crate::ControlPlane::create_client_identity_of_type)
    /// the error is [`ThalovantError::UnsupportedConnectionType`], as before.
    ConnectionTypeUnavailable,
    /// A home bridge's `spec.connectors` was refused: HTTP 422
    /// `connectors_invalid`. [`ThalovantError::connectors_invalid_reason`] is
    /// `duplicate`, `own_kind` or `unknown_or_malformed`;
    /// [`ThalovantError::connectors_known`] lists the ids a bridge may serve.
    ConnectorsInvalid,
    /// A device was added beside a home link by anybody but the account
    /// owner: HTTP 403 `device_owner_only_beside_home_link`,
    /// `setup_session_owner_only_beside_home_link` or
    /// `device_identity_owner_only_beside_home_link`.
    /// [`ThalovantError::link_client_id`] names the link.
    OwnerOnlyBesideLink,
    /// A change would scale a hub out while it carries links: HTTP 409
    /// `hub_scale_out_breaks_links`. [`ThalovantError::hub_links`] counts
    /// them. Remove the links first; there is no override.
    HubScaleOutBreaksLinks,
    /// An `Idempotency-Key` made something that was since removed: HTTP 409
    /// `idempotency_key_spent`. Send the request again with a new key.
    IdempotencyKeySpent,
    /// A setting is for a private hub only: HTTP 422
    /// `skill_config_private_hub_only`. [`ThalovantError::private_hub_settings`]
    /// names them.
    PrivateHubOnly,
}

impl ApiRefusal {
    /// Whether this is "intercom is off here": [`ApiRefusal::IntercomDisabled`]
    /// or one of its stronger cases, [`ApiRefusal::IntercomUnavailable`] and
    /// [`ApiRefusal::IntercomDisabledPlatform`].
    pub fn is_intercom_disabled(&self) -> bool {
        matches!(
            self,
            Self::IntercomDisabled | Self::IntercomUnavailable | Self::IntercomDisabledPlatform
        )
    }

    /// Whether signing in again (with the right scope) is the way out:
    /// [`ApiRefusal::Auth`], or [`ApiRefusal::UrgentScopeRequired`].
    pub fn is_auth(&self) -> bool {
        matches!(self, Self::Auth | Self::UrgentScopeRequired)
    }
}

/// The numbers behind a refusal that is a spent allowance, not a policy.
///
/// The intent-quota policy denies with `intent_quota_exceeded` and sends which
/// counter ran out (`daily`, `monthly`), what it allows, how much was used,
/// and how many seconds until it resets. Without them a caller can only say
/// "refused", which is what an app showed somebody who had used up the day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quota {
    /// The counter that ran out, as the hub names it.
    pub period: String,
    /// What that counter allows in its period.
    pub limit: u64,
    /// How much of it was used.
    pub used: u64,
    /// Seconds until the counter resets, or 0 when the hub did not say.
    pub reset_after: u64,
}

impl Quota {
    /// The hub's code for a refusal that is a spent quota, not a policy.
    pub const EXCEEDED_CODE: &'static str = "intent_quota_exceeded";
    /// The hub's code for a refusal because its own agent bus is down.
    pub const BACKEND_UNAVAILABLE_CODE: &'static str = "backend_unavailable";
}

/// Advice follows the kind of refusal. Telling somebody who used up their day
/// to "allow this connection to publish recognizer_loop:utterance" sent them
/// to a settings page that could not help.
fn refusal_message(
    denied_type: &str,
    code: &str,
    reason: &str,
    quota: &Option<Box<Quota>>,
) -> String {
    if let Some(quota) = quota {
        if quota.limit == 0 && quota.used == 0 && quota.reset_after == 0 && quota.period.is_empty()
        {
            // Refused on a quota, with none of the numbers. "All questions
            // used" would be inventing one.
            return format!("policy denied: the hub refused `{denied_type}`: a quota has run out.");
        }
        let used = if quota.limit > 0 {
            format!("{} of {}", quota.used, quota.limit)
        } else {
            "all".to_string()
        };
        let period = if quota.period.is_empty() {
            String::new()
        } else {
            format!(" {}", quota.period)
        };
        let resets = if quota.reset_after > 0 {
            format!("; it resets in {}s", quota.reset_after)
        } else {
            String::new()
        };
        return format!(
            "policy denied: the hub refused `{denied_type}`: {used}{period} questions used{resets}."
        );
    }
    if code == Quota::BACKEND_UNAVAILABLE_CODE {
        let detail = if reason.is_empty() {
            String::new()
        } else {
            format!(": {reason}")
        };
        return format!(
            "policy denied: the hub could not reach its assistant{detail}. Try again shortly."
        );
    }
    format!(
        "policy denied: the hub refused `{denied_type}`: {}. Allow this connection to publish `{denied_type}` in the dashboard's connection settings.",
        policy_denied_detail(code, reason)
    )
}

/// Every way an SDK call fails.
///
/// `#[non_exhaustive]`: a caller matching on this enum needs a wildcard arm,
/// so a later release can name a new failure without breaking them.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ThalovantError {
    #[error("missing identity field: {0}")]
    MissingIdentityField(&'static str),
    #[error("invalid identity: {0}")]
    InvalidIdentity(String),
    #[error("connection error: {0}")]
    Connection(String),
    /// Something did not happen in time.
    ///
    /// An ask or a query the hub finished without speaking is one of these
    /// too, and [`ThalovantError::is_no_reply`] tells it apart.
    #[error("timeout: {0}")]
    Timeout(String),
    #[error("listing error: {0}")]
    Listing(String),
    #[error("runtime error: {0}")]
    Runtime(String),
    /// The hub refused a message type this connection may not publish.
    ///
    /// The hub answers `hive.policy.denied` at once, naming the type and the
    /// list it does allow; failing here saves the caller a timeout and tells
    /// the operator exactly what to add to the connection's allow-list.
    #[error("{}", refusal_message(.denied_type, .code, .reason, .quota))]
    PolicyDenied {
        /// The message type the hub refused, for example `recognizer_loop:utterance`.
        denied_type: String,
        /// The hub's code: `acl_disallowed_type`, `intent_quota_exceeded` or
        /// `backend_unavailable`.
        code: String,
        /// The hub's own wording, when it gave one.
        reason: String,
        /// The types this connection may publish, as the hub listed them.
        allowed: Vec<String>,
        /// The numbers behind a spent allowance; `None` for any other refusal.
        ///
        /// Boxed to keep `ThalovantError` small: every `Result` in this crate
        /// carries this enum, and inline the quota pushed it past the size
        /// clippy's `result_large_err` allows. `&*quota` reads it.
        quota: Option<Box<Quota>>,
    },
    /// The hub understood a question and has nothing for it.
    ///
    /// `ovos.intent.unmatched` (`complete_intent_failure` from older hubs) is
    /// neither a refusal nor a fault: nothing went wrong, the question is
    /// outside what this hub can do. As a bare runtime error a caller could
    /// only report that something failed.
    #[error("unanswered: {}", if .said.is_empty() { "the hub has no skill that answers this" } else { .said })]
    Unanswered {
        /// The hub's own words, when it sent any.
        said: String,
    },
    #[error("api error: {0}")]
    Api(String),
    /// [`ControlPlane::announce`](crate::ControlPlane::announce) with `wait`
    /// had the announcement accepted, then failed to follow it.
    ///
    /// The announcement exists: `announcement` is the answer to the POST, with
    /// its id, so the caller can poll it later with
    /// [`ControlPlane::get_announcement`](crate::ControlPlane::get_announcement)
    /// (a poll needs `intercom:read`, which `intercom:send` implies) and knows
    /// it must not be sent again.
    /// `source` is why the poll failed. The accessors that read an API answer
    /// ([`ThalovantError::status_code`], [`ThalovantError::api_refusal`],
    /// [`ThalovantError::api_code`], [`ThalovantError::is_rate_limited`] ...)
    /// look through to it.
    #[error("announcement {} was accepted, but waiting for it failed: {source}", .announcement.id)]
    AnnouncementWaitFailed {
        /// The accepted announcement, as the POST answered it.
        announcement: Box<crate::intercom::Announcement>,
        /// Why following it failed.
        #[source]
        source: Box<ThalovantError>,
    },
    /// The control-plane API answered with an error status.
    ///
    /// The message is one bounded line for display and can be shortened, so
    /// it is never where to read what the API said: use
    /// [`ThalovantError::api_code`], [`ThalovantError::api_detail`] and
    /// [`ThalovantError::api_problem`].
    #[error("api error: HTTP {status_code}: {detail}")]
    ApiResponse {
        /// The HTTP status.
        status_code: u16,
        /// The display line: the body as redacted JSON, whitespace collapsed
        /// and cut at 200 characters, or a fixed sentence when the body is
        /// not a JSON object. Not the API's `detail` member; that is
        /// [`ThalovantError::api_detail`].
        detail: String,
        /// The whole error body, parsed, when it is a JSON object; `None`
        /// for an empty body, one that is not JSON, or JSON that is not an
        /// object, and for a refused redirect.
        ///
        /// Boxed for the same reason as `PolicyDenied::quota`: every
        /// `Result` in this crate carries this enum.
        problem: Option<Box<ApiProblem>>,
    },
    /// The person declined the sign-in. What
    /// [`ControlPlane::login_with_browser`](crate::ControlPlane::login_with_browser)
    /// returns for a denied device login, and what
    /// [`ControlPlane::browser_login`](crate::ControlPlane::browser_login)
    /// returns when the browser comes back with `error=access_denied`. No
    /// status: the API did not answer it.
    #[error("device authorization denied: the sign-in request was denied in the browser")]
    DeviceAuthorizationDenied,
    /// Nobody approved the sign-in in time. What
    /// [`ControlPlane::login_with_browser`](crate::ControlPlane::login_with_browser)
    /// returns for an expired device code, and what
    /// [`ControlPlane::browser_login`](crate::ControlPlane::browser_login)
    /// returns when the browser does not come back within its timeout. No
    /// status: the API did not answer it.
    #[error("device authorization expired: the code expired before it was approved; call login_with_browser again to request a new code")]
    DeviceAuthorizationExpired,
    /// A browser sign-in whose browser came back without a sign-in code.
    ///
    /// [`ControlPlane::browser_login`](crate::ControlPlane::browser_login)
    /// returns it when the browser brings this sign-in's `state` back with an
    /// OAuth `error` other than `access_denied` (a denial is
    /// [`ThalovantError::DeviceAuthorizationDenied`]), or with no single
    /// code. The code was never exchanged, so there is no status;
    /// [`ThalovantError::api_code`] reads `code`.
    #[error(
        "browser sign-in failed: the browser came back without a sign-in code{}",
        .code.as_deref().map(|code| format!(" ({code})")).unwrap_or_default()
    )]
    BrowserLoginFailed {
        /// The `error` the consent page sent, when it is one of RFC 6749's
        /// codes (`invalid_request`, `unauthorized_client`,
        /// `unsupported_response_type`, `invalid_scope`, `server_error`,
        /// `temporarily_unavailable`); `None` for anything else, which could
        /// be the state or a code.
        code: Option<String>,
    },
    /// One [`ControlPlane::poll_device_login`](crate::ControlPlane::poll_device_login)
    /// while nobody has approved the sign-in yet.
    ///
    /// Poll again after `interval`. A `slow_down` from the API has already
    /// lengthened it by five seconds, and it stays lengthened for every later
    /// poll of the same device code (RFC 8628 §3.5).
    #[error("device sign-in pending: nobody has approved it yet; poll again in {interval:?}")]
    DeviceLoginPending {
        /// How long to wait before the next poll.
        interval: Duration,
        /// The HTTP status the API answered with (400).
        status_code: u16,
        /// The body the API answered with, when it was a JSON object.
        problem: Option<Box<ApiProblem>>,
    },
    /// The device code expired before anybody approved it; begin again for a
    /// new code. [`ControlPlane::login_with_browser`](crate::ControlPlane::login_with_browser)
    /// reports the same outcome as [`ThalovantError::DeviceAuthorizationExpired`].
    #[error("device sign-in expired: the code expired before it was approved; call begin_device_login again for a new code")]
    DeviceLoginExpired {
        /// The HTTP status the API answered with (400).
        status_code: u16,
        /// The body the API answered with, when it was a JSON object.
        problem: Option<Box<ApiProblem>>,
    },
    /// The person declined the sign-in.
    /// [`ControlPlane::login_with_browser`](crate::ControlPlane::login_with_browser)
    /// reports the same outcome as [`ThalovantError::DeviceAuthorizationDenied`].
    #[error("device sign-in denied: the sign-in request was denied in the browser")]
    DeviceLoginDenied {
        /// The HTTP status the API answered with (400).
        status_code: u16,
        /// The body the API answered with, when it was a JSON object.
        problem: Option<Box<ApiProblem>>,
    },
    /// The API cannot make a connection of the kind asked for.
    ///
    /// Either it refused the kind (HTTP 422 naming `connection_type`, with
    /// `status_code` and `problem` set), or it made a connection whose kind
    /// did not come back as asked -- an ordinary connection nobody asked for,
    /// which the SDK deletes before failing (`status_code` is `None`; `reason`
    /// says if the delete failed and which connection is left).
    #[error("unsupported connection type `{connection_type}`: {reason}")]
    UnsupportedConnectionType {
        /// The kind asked for, such as `home_assistant`.
        connection_type: String,
        /// What happened, for display.
        reason: String,
        /// The HTTP status of a refusal; `None` when the API made the wrong kind.
        status_code: Option<u16>,
        /// The body of a refusal, when it was a JSON object.
        problem: Option<Box<ApiProblem>>,
    },
    /// A connection create was answered from an earlier request with the same
    /// `Idempotency-Key` (the response header `Idempotent-Replayed: true`, or
    /// a `replay` object with code `idempotent_replay`).
    ///
    /// The connection exists, but its credentials were in the first answer
    /// only: the platform does not store them, so a replay carries none, and
    /// the SDK never hands back an identity it generated itself. `client` is
    /// the replayed resource with every credential removed
    /// ([`ThalovantError::replayed_client`], [`ThalovantError::replayed_client_id`]).
    /// Download the identity from the owner's own session, or delete the
    /// connection and create it again with a new key.
    #[error(
        "credentials not replayed: this create was answered from an earlier request with the same Idempotency-Key; the connection exists, but its credentials were in the first answer only"
    )]
    CredentialsNotReplayed {
        /// The replayed connection, without credentials.
        client: Box<Value>,
    },
    /// A hub did not admit a new connection within the wait.
    ///
    /// Both a connection error and a timeout ([`ThalovantError::is_connection_error`]
    /// and [`ThalovantError::is_timeout`] are both true): the connection
    /// exists and may still be admitted, so waiting longer or connecting later
    /// can succeed.
    #[error(
        "admission timeout: the hub did not admit the connection within {timeout:?}; it may still admit it later"
    )]
    AdmissionTimeout {
        /// How long the wait was.
        timeout: Duration,
    },
    /// The operation that admits a new connection failed or timed out on the
    /// platform, or the API refused the wait itself.
    ///
    /// For a platform failure `error_code` is the operation's own code and
    /// `status_code` is `None`. For a refusal of the wait `error_code` is
    /// `None` and the refusal is `status_code` and `problem`, read as any API
    /// answer is ([`ThalovantError::api_code`], [`ThalovantError::api_detail`]).
    /// A 401 or 403 is never this: it is returned as the
    /// [`ThalovantError::ApiResponse`] it is. A connection error
    /// ([`ThalovantError::is_connection_error`]).
    #[error("admission failed: {reason}")]
    AdmissionFailed {
        /// The operation's own code, such as `gitops_push_rejected`; `None`
        /// when the API refused the wait instead.
        error_code: Option<String>,
        /// What happened, for display.
        reason: String,
        /// The HTTP status when the API refused the wait; `None` when the
        /// operation itself failed.
        status_code: Option<u16>,
        /// The body of that refusal, when it was a JSON object.
        problem: Option<Box<ApiProblem>>,
    },
    #[error("unsupported protocol: {0}")]
    UnsupportedProtocol(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Http(reqwest::Error),
}

fn policy_denied_detail<'a>(code: &'a str, reason: &'a str) -> &'a str {
    [reason, code]
        .into_iter()
        .find(|text| !text.is_empty())
        .unwrap_or("refused by the hub's policy")
}

impl From<reqwest::Error> for ThalovantError {
    /// Strip the request URL before storing a reqwest error. The data-plane URLs
    /// carry the caller's access key in a `?authorization=` query, and reqwest's
    /// `Display` would otherwise append it as " for url (...)" wherever the error
    /// is rendered (notably `TransportHealth::last_error`).
    fn from(error: reqwest::Error) -> Self {
        ThalovantError::Http(error.without_url())
    }
}

/// How a [`ThalovantError::Connection`] that is a refusal of the credentials
/// begins. The finer kinds of connection and API failure ride in the message
/// of the variant they have always been reported as, rather than in variants
/// of their own, so that a caller matching `Connection(_)` or `Api(_)` keeps
/// catching them; the `is_*` methods read them back. Every one is built by
/// the constructors below, and nothing else in the crate begins a message
/// with these words.
const HUB_REFUSED: &str = "the hub refused this connection's credentials";
/// How a [`ThalovantError::Connection`] for a changed hub key begins.
const HUB_KEY_CHANGED: &str = "the hub's Noise key is not the one pinned for it";
/// How a [`ThalovantError::Connection`] for a `ws://` address the SDK will not
/// dial begins.
const CLEARTEXT_REFUSED: &str = "refusing ws:// to ";
/// How a [`ThalovantError::Api`] for an API out of reach begins.
const API_UNREACHABLE: &str = "could not reach the Thalovant API";
/// The whole [`ThalovantError::Timeout`] message for an ask the hub finished
/// without speaking; see [`ThalovantError::is_no_reply`]. It is a kind of
/// timeout in the message, as the kinds above are, so that a caller matching
/// `Timeout(_)` keeps catching it.
const NO_REPLY_TO_ASK: &str = "hub finished without a speak reply";
/// The same for a query.
const NO_REPLY_TO_QUERY: &str = "hub finished the query without a speak reply";
/// What follows [`HUB_REFUSED`] when the hub refused this client's own Noise
/// key; see [`ThalovantError::is_client_key_rejected`].
const CLIENT_KEY_REJECTED: &str =
    "it pinned a different Noise key for this client when the connection first connected";
/// Follows [`CLIENT_KEY_REJECTED`], then the folder this client's key is in,
/// as a JSON string.
const KEY_FOLDER: &str = ". This client's key is in ";
/// Follows the key folder, then the other likely folder, as a JSON string.
const OTHER_KEY_FOLDER: &str =
    ". Another program that reads the same identity may keep its key in ";

impl ThalovantError {
    /// The HTTP status of an error the API answered with.
    pub fn status_code(&self) -> Option<u16> {
        match self {
            Self::AnnouncementWaitFailed { source, .. } => source.status_code(),
            Self::Http(e) => e.status().map(|s| s.as_u16()),
            _ => self.api_answer().map(|(status_code, _)| status_code),
        }
    }

    /// The status and body of an error that is an answer from the API.
    fn api_answer(&self) -> Option<(u16, Option<&ApiProblem>)> {
        match self {
            Self::AnnouncementWaitFailed { source, .. } => source.api_answer(),
            Self::ApiResponse {
                status_code,
                problem,
                ..
            }
            | Self::DeviceLoginPending {
                status_code,
                problem,
                ..
            }
            | Self::DeviceLoginExpired {
                status_code,
                problem,
            }
            | Self::DeviceLoginDenied {
                status_code,
                problem,
            } => Some((*status_code, problem.as_deref())),
            Self::UnsupportedConnectionType {
                status_code: Some(status_code),
                problem,
                ..
            }
            | Self::AdmissionFailed {
                status_code: Some(status_code),
                problem,
                ..
            } => Some((*status_code, problem.as_deref())),
            _ => None,
        }
    }

    /// The error body the API sent, parsed, when it is a JSON object.
    ///
    /// Read from every error that is an answer from the API: `ApiResponse`,
    /// the device-login outcomes, a refused connection type and a refused
    /// admission wait. `None` for every other error, and for an API error
    /// whose body was empty, not JSON, or JSON that is not an object.
    pub fn api_problem(&self) -> Option<&ApiProblem> {
        self.api_answer().and_then(|(_, problem)| problem)
    }

    /// What kind of refusal this API answer is, when it is one a caller can
    /// act on; see [`ApiRefusal`].
    ///
    /// - [`ApiRefusal::Auth`]: HTTP 401, 423, or 403 whose detail is exactly
    ///   `Insufficient scopes`;
    /// - [`ApiRefusal::Plan`]: HTTP 402, or 403 with code `plan_limit`;
    /// - [`ApiRefusal::AlreadyLinked`]: HTTP 409 with code
    ///   `home_assistant_already_linked`;
    /// - [`ApiRefusal::IntercomDisabled`]: code `intercom_disabled`;
    /// - [`ApiRefusal::HubUnreachable`]: HTTP 502 with code `hub_unreachable`;
    /// - [`ApiRefusal::NotCancellable`]: HTTP 409 with code `not_cancellable`;
    /// - the final intercom API's codes, whatever the status:
    ///   `intercom_unavailable`, `intercom_disabled_platform`,
    ///   `intercom_not_configured`, `urgent_scope_required`,
    ///   `intercom_urgent_busy`, `skill_not_installed`, `not_a_speaker`,
    ///   `reserved_name`, `hub_locked`, `impersonation_not_allowed`,
    ///   `too_many_targets` and `managed_client` (the constants are in
    ///   [`crate::intercom::problem_code`]);
    /// - the connection refusals, by status and code (the constants are in
    ///   [`connection_problem_code`]): 422 `connection_type_unavailable`,
    ///   422 `connectors_invalid`, 403 `device_owner_only_beside_home_link`
    ///   (and its two siblings), 409 `hub_scale_out_breaks_links`, 409
    ///   `idempotency_key_spent` and 422 `skill_config_private_hub_only`.
    ///
    /// A 429 is otherwise not a refusal kind of its own here; see
    /// [`ThalovantError::is_rate_limited`].
    ///
    /// `None` for anything else. The error is unchanged: a 402 from
    /// [`ControlPlane::get_hub`](crate::ControlPlane::get_hub) is still
    /// [`ThalovantError::ApiResponse`], and this is how to tell it is a plan
    /// refusal without matching the status yourself.
    pub fn api_refusal(&self) -> Option<ApiRefusal> {
        let (status_code, problem) = self.api_answer()?;
        let code = problem.and_then(ApiProblem::code);
        let detail = problem.and_then(ApiProblem::detail);
        match status_code {
            401 | 423 => Some(ApiRefusal::Auth),
            // A 403 that names an intercom code (`urgent_scope_required` is the
            // one that is a refusal of scope) is that code's own refusal.
            403 if detail == Some("Insufficient scopes") && !code.is_some_and(is_intercom_code) => {
                Some(ApiRefusal::Auth)
            }
            402 => Some(ApiRefusal::Plan),
            403 if code == Some("plan_limit") => Some(ApiRefusal::Plan),
            409 if code == Some("home_assistant_already_linked") => Some(ApiRefusal::AlreadyLinked),
            _ if code == Some(problem_code::DISABLED) => Some(ApiRefusal::IntercomDisabled),
            _ if code == Some(problem_code::UNAVAILABLE) => Some(ApiRefusal::IntercomUnavailable),
            _ if code == Some(problem_code::DISABLED_PLATFORM) => {
                Some(ApiRefusal::IntercomDisabledPlatform)
            }
            _ if code == Some(problem_code::NOT_CONFIGURED) => {
                Some(ApiRefusal::IntercomNotConfigured)
            }
            _ if code == Some(problem_code::URGENT_SCOPE_REQUIRED) => {
                Some(ApiRefusal::UrgentScopeRequired)
            }
            _ if code == Some(problem_code::URGENT_BUSY) => Some(ApiRefusal::UrgentBusy),
            _ if code == Some(problem_code::SKILL_NOT_INSTALLED) => {
                Some(ApiRefusal::SkillNotInstalled)
            }
            _ if code == Some(problem_code::NOT_A_SPEAKER) => Some(ApiRefusal::NotASpeaker),
            _ if code == Some(problem_code::RESERVED_NAME) => Some(ApiRefusal::ReservedName),
            _ if code == Some(problem_code::HUB_LOCKED) => Some(ApiRefusal::HubLocked),
            _ if code == Some(problem_code::IMPERSONATION_NOT_ALLOWED) => {
                Some(ApiRefusal::ImpersonationNotAllowed)
            }
            _ if code == Some(problem_code::TOO_MANY_TARGETS) => Some(ApiRefusal::TooManyTargets),
            _ if code == Some(problem_code::MANAGED_CLIENT) => Some(ApiRefusal::ManagedClient),
            502 if code == Some(problem_code::HUB_UNREACHABLE) => Some(ApiRefusal::HubUnreachable),
            409 if code == Some(problem_code::NOT_CANCELLABLE) => Some(ApiRefusal::NotCancellable),
            422 if code == Some(connection_problem_code::CONNECTION_TYPE_UNAVAILABLE) => {
                Some(ApiRefusal::ConnectionTypeUnavailable)
            }
            422 if code == Some(connection_problem_code::CONNECTORS_INVALID) => {
                Some(ApiRefusal::ConnectorsInvalid)
            }
            403 if matches!(
                code,
                Some(
                    connection_problem_code::DEVICE_OWNER_ONLY
                        | connection_problem_code::SETUP_SESSION_OWNER_ONLY
                        | connection_problem_code::DEVICE_IDENTITY_OWNER_ONLY
                )
            ) =>
            {
                Some(ApiRefusal::OwnerOnlyBesideLink)
            }
            409 if code == Some(connection_problem_code::HUB_SCALE_OUT_BREAKS_LINKS) => {
                Some(ApiRefusal::HubScaleOutBreaksLinks)
            }
            409 if code == Some(connection_problem_code::IDEMPOTENCY_KEY_SPENT) => {
                Some(ApiRefusal::IdempotencyKeySpent)
            }
            422 if code == Some(connection_problem_code::SKILL_CONFIG_PRIVATE_HUB_ONLY) => {
                Some(ApiRefusal::PrivateHubOnly)
            }
            _ => None,
        }
    }

    /// Whether the API answered 429: too many requests. Intercom limits a hub
    /// to 20 normal announcements a minute and 10 urgent ones an hour; the
    /// problem's `retry_after_seconds` (see [`ThalovantError::api_problem`])
    /// says how long to wait, when the body names it.
    pub fn is_rate_limited(&self) -> bool {
        self.status_code() == Some(429)
    }

    /// How long the API asked the caller to wait before trying again, when
    /// it said: the problem's `retry_after_seconds` (at its top, or inside a
    /// `detail` that is itself an object), else the response's
    /// `Retry-After` header in whole seconds, else its `RateLimit-Reset`.
    /// Chat app rate limits (`bridge_rate_limited`,
    /// `bridge_network_rate_limited`) name the wait only in `Retry-After`.
    ///
    /// Read from an answer whose body is a JSON object. A 429 whose body is
    /// not one (the API's own rate limiter answers in plain text) has no
    /// problem to carry the header, so this is `None` for it: back off on
    /// your own schedule then. An HTTP-date `Retry-After` is not read.
    /// `None` for every other error.
    pub fn retry_after(&self) -> Option<Duration> {
        let problem = self.api_problem()?;
        problem.body_wait().or(problem.header_wait)
    }

    /// The same error, with the wait a response's headers asked for kept on
    /// its problem, for [`ThalovantError::retry_after`]. An error with no
    /// problem is returned as it is.
    pub(crate) fn with_header_wait(self, wait: Option<Duration>) -> Self {
        match self {
            Self::ApiResponse {
                status_code,
                detail,
                problem: Some(problem),
            } => Self::ApiResponse {
                status_code,
                detail,
                problem: Some(Box::new(problem.with_header_wait(wait))),
            },
            other => other,
        }
    }

    /// The connection that already holds a hub's link, on an
    /// [`ApiRefusal::AlreadyLinked`] refusal, when the API named it.
    ///
    /// Read from `client_id`, `existing_client_id` or `connection_id`, at the
    /// top of the problem first and then inside a `detail` that is itself an
    /// object. `None` for every other error.
    pub fn linked_client_id(&self) -> Option<&str> {
        if self.api_refusal() != Some(ApiRefusal::AlreadyLinked) {
            return None;
        }
        let problem = self.api_problem()?;
        let nested = problem.get("detail").and_then(Value::as_object);
        [Some(problem.as_map()), nested]
            .into_iter()
            .flatten()
            .flat_map(|source| {
                ["client_id", "existing_client_id", "connection_id"]
                    .into_iter()
                    .map(move |key| source.get(key))
            })
            .find_map(|value| value.and_then(Value::as_str).filter(|id| !id.is_empty()))
    }

    /// A member of the problem body, at its top first and then inside a
    /// `detail` that is itself an object (FastAPI's envelope).
    ///
    /// The first usable one wins: a top-level `null`, or a value of the wrong
    /// type (`usable` says what the member must be), does not hide the member
    /// inside `detail`.
    fn problem_member(&self, key: &str, usable: fn(&Value) -> bool) -> Option<&Value> {
        let problem = self.api_problem()?;
        let nested = problem.get("detail").and_then(Value::as_object);
        [Some(problem.as_map()), nested]
            .into_iter()
            .flatten()
            .find_map(|source| source.get(key).filter(|value| usable(value)))
    }

    /// A non-empty string member of the problem, when this error is `kind`.
    fn problem_text(&self, kind: ApiRefusal, key: &str) -> Option<&str> {
        if self.api_refusal() != Some(kind) {
            return None;
        }
        self.problem_member(key, |value| {
            value.as_str().is_some_and(|text| !text.is_empty())
        })
        .and_then(Value::as_str)
    }

    /// The non-empty strings of a list member of the problem, when this error
    /// is `kind`; empty otherwise, and for a member of the wrong type.
    fn problem_texts(&self, kind: ApiRefusal, key: &str) -> Vec<&str> {
        if self.api_refusal() != Some(kind) {
            return Vec::new();
        }
        self.problem_member(key, Value::is_array)
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|text| !text.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The announcement the API recorded for a failed attempt, on an
    /// [`ApiRefusal::HubUnreachable`] refusal (502 `hub_unreachable`): read it
    /// with [`ControlPlane::get_announcement`](crate::ControlPlane::get_announcement)
    /// before sending again.
    ///
    /// Read from `announcement_id`, at the top of the problem first and then
    /// inside a `detail` that is itself an object. `None` for every other
    /// error, and when the answer names none.
    pub fn announcement_id(&self) -> Option<&str> {
        self.problem_text(ApiRefusal::HubUnreachable, "announcement_id")
    }

    /// The announcement's current status (`completed`, `partial`, `failed` or
    /// `cancelled`), on an [`ApiRefusal::NotCancellable`] refusal: refresh the
    /// result instead of showing an error. `None` for every other error, and
    /// when the answer names none.
    pub fn announcement_status(&self) -> Option<&str> {
        self.problem_text(ApiRefusal::NotCancellable, "announcement_status")
    }

    /// Why intercom is never available on the hub (`kid_hub` or `public_hub`,
    /// an open value), on an [`ApiRefusal::IntercomUnavailable`] refusal.
    /// `None` for every other error, and when the answer names none.
    pub fn unavailable_reason(&self) -> Option<&str> {
        self.problem_text(ApiRefusal::IntercomUnavailable, "reason")
    }

    /// Which urgent pool is full (`hub` or `platform`, an open value), on an
    /// [`ApiRefusal::UrgentBusy`] refusal. `None` for every other error, and
    /// when the answer names none.
    pub fn urgent_busy_scope(&self) -> Option<&str> {
        self.problem_text(ApiRefusal::UrgentBusy, "scope")
    }

    /// The connection kind of a refused `receive` (`home_assistant`,
    /// `developer`, `embedded` ...), on an [`ApiRefusal::NotASpeaker`]
    /// refusal. `None` for every other error, and for the refusal of an
    /// announcement (see [`ThalovantError::not_speakers`]).
    pub fn not_a_speaker_kind(&self) -> Option<&str> {
        self.problem_text(ApiRefusal::NotASpeaker, "kind")
    }

    /// The named connections that cannot play speech, on an
    /// [`ApiRefusal::NotASpeaker`] refusal of an announcement; empty for every
    /// other error.
    pub fn not_speakers(&self) -> Vec<&str> {
        self.problem_texts(ApiRefusal::NotASpeaker, "not_speakers")
    }

    /// How many speakers the targets resolved to, on an
    /// [`ApiRefusal::TooManyTargets`] refusal. `None` for every other error,
    /// and when the member is not a whole number.
    pub fn matched_speakers(&self) -> Option<u64> {
        if self.api_refusal() != Some(ApiRefusal::TooManyTargets) {
            return None;
        }
        self.problem_member("matched", |value| value.as_u64().is_some())
            .and_then(Value::as_u64)
    }

    /// The managed connections an access policy named, on an
    /// [`ApiRefusal::ManagedClient`] refusal; empty for every other error and
    /// for a managed-client refusal that was not about a policy.
    pub fn refused_client_refs(&self) -> Vec<&str> {
        self.problem_texts(ApiRefusal::ManagedClient, "refused_client_refs")
    }

    /// Why no link can be made on the hub (`hub_operated_by_another_account`,
    /// an open value), on an [`ApiRefusal::ConnectionTypeUnavailable`]
    /// refusal. `None` for every other error, and when the answer names none.
    pub fn connection_unavailable_reason(&self) -> Option<&str> {
        self.problem_text(ApiRefusal::ConnectionTypeUnavailable, "reason")
    }

    /// Why a connector list was refused (`duplicate`, `own_kind` or
    /// `unknown_or_malformed`, an open value), on an
    /// [`ApiRefusal::ConnectorsInvalid`] refusal. `None` otherwise.
    pub fn connectors_invalid_reason(&self) -> Option<&str> {
        self.problem_text(ApiRefusal::ConnectorsInvalid, "reason")
    }

    /// The connector ids a home bridge may serve, on an
    /// [`ApiRefusal::ConnectorsInvalid`] refusal; empty for every other error.
    pub fn connectors_known(&self) -> Vec<&str> {
        self.problem_texts(ApiRefusal::ConnectorsInvalid, "known")
    }

    /// The link that closes a device to everybody but the owner, on an
    /// [`ApiRefusal::OwnerOnlyBesideLink`] refusal. `None` for every other
    /// error, and when the answer names none.
    pub fn link_client_id(&self) -> Option<&str> {
        self.problem_text(ApiRefusal::OwnerOnlyBesideLink, "link_client_id")
    }

    /// How many links the hub carries, on an
    /// [`ApiRefusal::HubScaleOutBreaksLinks`] refusal. `None` for every other
    /// error, and when the member is not a whole number.
    pub fn hub_links(&self) -> Option<u64> {
        if self.api_refusal() != Some(ApiRefusal::HubScaleOutBreaksLinks) {
            return None;
        }
        self.problem_member("links", |value| value.as_u64().is_some())
            .and_then(Value::as_u64)
    }

    /// The settings refused for a public hub, by name, on an
    /// [`ApiRefusal::PrivateHubOnly`] refusal; empty for every other error.
    pub fn private_hub_settings(&self) -> Vec<&str> {
        self.problem_texts(ApiRefusal::PrivateHubOnly, "settings")
    }

    /// The connection a create that was answered from an earlier request with
    /// the same `Idempotency-Key` refers to, on
    /// [`ThalovantError::CredentialsNotReplayed`]: the replayed resource
    /// without any credential. `None` for every other error.
    pub fn replayed_client(&self) -> Option<&Value> {
        match self {
            Self::CredentialsNotReplayed { client } => Some(client),
            _ => None,
        }
    }

    /// The id of [`ThalovantError::replayed_client`]'s connection.
    pub fn replayed_client_id(&self) -> Option<&str> {
        self.replayed_client()?
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
    }

    /// An ask the hub finished without speaking.
    pub(crate) fn no_reply_to_ask() -> Self {
        Self::Timeout(NO_REPLY_TO_ASK.into())
    }

    /// A query the hub finished without speaking.
    pub(crate) fn no_reply_to_query() -> Self {
        Self::Timeout(NO_REPLY_TO_QUERY.into())
    }

    /// Whether the hub finished an ask or a query and spoke nothing: a "stop",
    /// or a command that only acts, ends this way.
    ///
    /// The hub did answer. It said the request was over
    /// (`ovos.utterance.handled` for an ask, `hive.query.complete` for a
    /// query), with no speech and no intent failure, so a
    /// [`HubSession`](crate::HubSession) keeps its link on it.
    ///
    /// The error stays a [`ThalovantError::Timeout`]
    /// ([`ThalovantError::is_timeout`] is true too), so code written before
    /// this method keeps working; test for it before treating an error as a
    /// timeout. It is false for a hub that never said it finished: with no
    /// speech and no failure event, the deadline is a plain timeout. (An ask
    /// that did get speech or a failure event still returns that reply or
    /// failure at its deadline.)
    ///
    /// ```no_run
    /// # async fn run(session: thalovant::HubSession) -> thalovant::Result<()> {
    /// match session.ask("stop", Default::default()).await {
    ///     Ok(reply) => println!("{}", reply.text),
    ///     // Done, with nothing to say. Before any arm for `Timeout(_)`.
    ///     Err(error) if error.is_no_reply() => {}
    ///     Err(error) => return Err(error),
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn is_no_reply(&self) -> bool {
        matches!(
            self,
            Self::Timeout(message) if message == NO_REPLY_TO_ASK || message == NO_REPLY_TO_QUERY
        )
    }

    /// Whether this is a timeout: [`ThalovantError::Timeout`], or
    /// [`ThalovantError::AdmissionTimeout`].
    pub fn is_timeout(&self) -> bool {
        match self {
            Self::AnnouncementWaitFailed { source, .. } => source.is_timeout(),
            _ => matches!(self, Self::Timeout(_) | Self::AdmissionTimeout { .. }),
        }
    }

    /// Whether this is a connection error: [`ThalovantError::Connection`]
    /// (a hub that refused the credentials or whose key changed among them),
    /// a control-plane API out of reach ([`ThalovantError::is_api_unreachable`]),
    /// [`ThalovantError::AdmissionTimeout`] or
    /// [`ThalovantError::AdmissionFailed`].
    pub fn is_connection_error(&self) -> bool {
        if let Self::AnnouncementWaitFailed { source, .. } = self {
            return source.is_connection_error();
        }
        matches!(
            self,
            Self::Connection(_) | Self::AdmissionTimeout { .. } | Self::AdmissionFailed { .. }
        ) || self.is_api_unreachable()
    }

    /// Whether a hub turned this connection's credentials away.
    ///
    /// A hub closes the socket during the handshake or within 750 ms after
    /// it, without a status or with 1000, 1005 or 1008, when it does not know
    /// the connection's key -- or does not know it yet: a connection just
    /// created is refused until its hub has admitted it. A handshake message
    /// that does not authenticate under the key the password derives (a wrong
    /// password), and a WebSocket upgrade or an HTTP request answered 401 or
    /// 403, are refusals too; see
    /// [`close_refuses`](crate::transport::close_refuses).
    ///
    /// A close after the hub has sent anything that decrypts is a drop, not
    /// a refusal. A refusal right as an XX handshake ends is the hub turning
    /// this client's own key away, which
    /// [`ThalovantError::is_client_key_rejected`] tells apart; this is true
    /// for it too.
    ///
    /// The error is the [`ThalovantError::Connection`] a failed connect has
    /// always been, so a match on that variant still catches it; this says
    /// which kind of connection error it is.
    pub fn is_hub_refused(&self) -> bool {
        matches!(self, Self::Connection(message) if message.starts_with(HUB_REFUSED))
    }

    /// Whether the hub refused this client's own Noise key: it pinned a
    /// different one for this connection when it first connected.
    ///
    /// A hub pins the first static key a connection presents and refuses any
    /// other for good, closing the link the moment the handshake that showed
    /// it ends. Two programs that read the same identity but keep their keys
    /// in different folders each present their own key, and whichever came
    /// second is locked out. No handshake can recover from this, so
    /// [`HubSession::run`](crate::HubSession::run) stops on it at once. The
    /// fix is to pair again (a new connection pins afresh), or to share the
    /// key folder: point every program that reads this identity at the folder
    /// holding the key the hub trusts
    /// ([`WssTransport::set_noise_state_dir`](crate::WssTransport::set_noise_state_dir)
    /// and its siblings). [`ThalovantError::client_key_folders`] names the
    /// folders.
    ///
    /// Only after an XX handshake: after KK, which the hub can only complete
    /// with the key it pinned, the same close is a plain refusal. Over HTTPS
    /// the same verdict is a request answered 401 or 403 while the client
    /// sends the last frames of the XX handshake it completed, or right
    /// after; over MQTT a hub that refuses the key just stops answering, so
    /// it cannot be told.
    ///
    /// It is a refusal: [`ThalovantError::is_hub_refused`] is true for it too,
    /// and the error is the [`ThalovantError::Connection`] it has always been.
    pub fn is_client_key_rejected(&self) -> bool {
        self.client_key_rejection().is_some()
    }

    /// The folder this client's Noise key is in, and the other folder another
    /// program reading the same identity likely keeps its own key in, for an
    /// error [`ThalovantError::is_client_key_rejected`] answers true for.
    ///
    /// `None` for every other error, and when the folder could not be
    /// resolved. Paths that are not valid Unicode are given lossily.
    pub fn client_key_folders(&self) -> Option<(String, Option<String>)> {
        let rest = self.client_key_rejection()?.strip_prefix(KEY_FOLDER)?;
        let (folder, rest) = leading_json_string(rest)?;
        let other = rest
            .strip_prefix(OTHER_KEY_FOLDER)
            .and_then(leading_json_string)
            .map(|(other, _)| other);
        Some((folder, other))
    }

    /// What follows the fixed opening of a rejected-key message.
    fn client_key_rejection(&self) -> Option<&str> {
        let Self::Connection(message) = self else {
            return None;
        };
        message
            .strip_prefix(HUB_REFUSED)?
            .strip_prefix(": ")?
            .strip_prefix(CLIENT_KEY_REJECTED)
    }

    /// Whether the hub's Noise static key is not the one pinned for it.
    ///
    /// The hub was reinstalled or replaced -- or another machine is answering
    /// at its address. Retrying cannot change that, so
    /// [`HubSession::run`](crate::HubSession::run) stops at once. The SDK
    /// never replaces a pin itself: if the hub really was replaced, drop the
    /// stale pin with [`forget_noise_pin`](crate::forget_noise_pin) and
    /// connect again. Not a refusal.
    ///
    /// Like [`ThalovantError::is_hub_refused`], the error is the
    /// [`ThalovantError::Connection`] it has always been.
    pub fn is_hub_key_changed(&self) -> bool {
        matches!(self, Self::Connection(message) if message.starts_with(HUB_KEY_CHANGED))
    }

    /// Whether the SDK would not dial a `ws://` hub on another machine.
    ///
    /// The access key travels in the WebSocket URL, so over `ws://` anyone on
    /// the path reads it; nothing was sent. It is about the address, not the
    /// network: retrying cannot change it, so
    /// [`HubSession::run`](crate::HubSession::run) stops on it at once and a
    /// question does not wait for the link. Use a `wss://` address, or
    /// [`Client::allow_cleartext`](crate::Client::allow_cleartext) on a
    /// network you trust.
    ///
    /// Like [`ThalovantError::is_hub_refused`], the error is a
    /// [`ThalovantError::Connection`], and it is not a refusal by the hub.
    pub fn is_cleartext_refused(&self) -> bool {
        matches!(self, Self::Connection(message) if message.starts_with(CLEARTEXT_REFUSED))
    }

    /// Whether a control-plane request never got an answer: DNS, the
    /// connection, TLS, a proxy, or the request's own timeout. There is no
    /// status and no problem, and trying again later can work, which is not
    /// true of an answer from the API.
    ///
    /// The error is the [`ThalovantError::Api`] such a failure has always
    /// been, so a match on that variant still catches it.
    pub fn is_api_unreachable(&self) -> bool {
        match self {
            Self::AnnouncementWaitFailed { source, .. } => source.is_api_unreachable(),
            _ => matches!(self, Self::Api(message) if message.starts_with(API_UNREACHABLE)),
        }
    }

    /// The accepted announcement of a failed wait: set for
    /// [`ThalovantError::AnnouncementWaitFailed`], `None` for every other
    /// error. Its id is how to poll it later, and the reason not to announce
    /// again without the same idempotency key.
    pub fn announcement(&self) -> Option<&crate::intercom::Announcement> {
        match self {
            Self::AnnouncementWaitFailed { announcement, .. } => Some(announcement),
            _ => None,
        }
    }

    /// A refusal of the credentials by the hub: a
    /// [`ThalovantError::Connection`] that
    /// [`ThalovantError::is_hub_refused`] answers true for.
    pub(crate) fn hub_refused(detail: impl fmt::Display) -> Self {
        Self::Connection(format!("{HUB_REFUSED}: {detail}"))
    }

    /// The hub refusing this client's own key: a refusal
    /// ([`ThalovantError::is_hub_refused`]) that
    /// [`ThalovantError::is_client_key_rejected`] answers true for, naming
    /// `folder`, where this client's key is, and `other`, where another
    /// program reading the same identity may keep its own.
    pub(crate) fn client_key_rejected(folder: Option<&str>, other: Option<&str>) -> Self {
        let quoted = |path: &str| Value::from(path).to_string();
        let mut message = format!("{HUB_REFUSED}: {CLIENT_KEY_REJECTED}");
        if let Some(folder) = folder {
            message.push_str(KEY_FOLDER);
            message.push_str(&quoted(folder));
            if let Some(other) = other {
                message.push_str(OTHER_KEY_FOLDER);
                message.push_str(&quoted(other));
                message.push_str(", and the hub may have pinned that one");
            }
        }
        message.push_str(
            ". A new handshake cannot fix this. Re-pair, or share the key folder: point every program that uses this identity at the folder holding the key the hub trusts (set_noise_state_dir).",
        );
        Self::Connection(message)
    }

    /// A hub whose key is not the pinned one: a
    /// [`ThalovantError::Connection`] that
    /// [`ThalovantError::is_hub_key_changed`] answers true for.
    pub(crate) fn hub_key_changed(detail: impl fmt::Display) -> Self {
        Self::Connection(format!("{HUB_KEY_CHANGED}: {detail}"))
    }

    /// A `ws://` address on `host`, another machine, that is not dialled: a
    /// [`ThalovantError::Connection`] that
    /// [`ThalovantError::is_cleartext_refused`] answers true for. Takes the
    /// host alone, so it cannot repeat the key or the rest of the URL.
    pub(crate) fn cleartext_refused(host: &str) -> Self {
        Self::Connection(format!(
            "{CLEARTEXT_REFUSED}{host}: the access key would travel unencrypted; use wss://, or set allow_cleartext(true) if you trust this network"
        ))
    }

    /// The failure of a connection attempt another caller made, from the text
    /// its health kept. That text begins with "connection error: ", which
    /// would hide a cleartext refusal from
    /// [`ThalovantError::is_cleartext_refused`].
    pub(crate) fn of_shared_attempt(text: String) -> Self {
        match text.strip_prefix("connection error: ") {
            Some(message) if message.starts_with(CLEARTEXT_REFUSED) => {
                Self::Connection(message.to_string())
            }
            _ => Self::Connection(text),
        }
    }

    /// The message of a [`ThalovantError::Connection`], for a verdict kept
    /// to rebuild the same error later.
    pub(crate) fn into_connection_message(self) -> String {
        match self {
            Self::Connection(message) => message,
            other => other.to_string(),
        }
    }

    /// A control-plane request that never got an answer: a
    /// [`ThalovantError::Api`] that [`ThalovantError::is_api_unreachable`]
    /// answers true for.
    pub(crate) fn api_unreachable(detail: impl fmt::Display) -> Self {
        Self::Api(format!("{API_UNREACHABLE}: {detail}"))
    }

    /// The API's machine-readable code, such as `platform_image_required` or
    /// `plan_limit`; see [`ApiProblem::code`]. For
    /// [`ThalovantError::BrowserLoginFailed`], the OAuth error the consent
    /// page sent back, such as `server_error`.
    pub fn api_code(&self) -> Option<&str> {
        match self {
            Self::BrowserLoginFailed { code } => code.as_deref(),
            _ => self.api_problem().and_then(ApiProblem::code),
        }
    }

    /// The API's own sentence, whole and exactly as sent; see
    /// [`ApiProblem::detail`].
    pub fn api_detail(&self) -> Option<&str> {
        self.api_problem().and_then(ApiProblem::detail)
    }

    /// The names of the settings or secrets the API refused, such as
    /// `["access_token"]` on a 422 `bridge_secrets_invalid`; see
    /// [`ApiProblem::fields`]. Empty for every other error.
    pub fn api_fields(&self) -> Vec<&str> {
        self.api_problem()
            .map(ApiProblem::fields)
            .unwrap_or_default()
    }
}

/// The JSON string at the start of `text`, and what follows it.
fn leading_json_string(text: &str) -> Option<(String, &str)> {
    let mut values = serde_json::Deserializer::from_str(text).into_iter::<String>();
    let value = values.next()?.ok()?;
    Some((value, &text[values.byte_offset()..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_cleartext_address_is_a_connection_error_of_its_own_kind() {
        let error = ThalovantError::cleartext_refused("hub.example.com");
        assert!(error.is_cleartext_refused());
        assert!(matches!(error, ThalovantError::Connection(_)));
        assert!(error.is_connection_error());
        assert!(!error.is_hub_refused() && !error.is_hub_key_changed());

        for other in [
            ThalovantError::Connection("offline".into()),
            ThalovantError::hub_refused("refusing ws:// to hub.example.com"),
            ThalovantError::Runtime("refusing ws:// to hub.example.com".into()),
        ] {
            assert!(!other.is_cleartext_refused(), "{other:?}");
        }
    }

    #[test]
    fn a_caller_that_joined_a_refused_attempt_gets_the_same_refusal() {
        let refused = ThalovantError::cleartext_refused("hub.example.com");
        let joined = ThalovantError::of_shared_attempt(refused.to_string());
        assert!(joined.is_cleartext_refused(), "{joined:?}");
        assert_eq!(joined.to_string(), refused.to_string());

        let offline = ThalovantError::of_shared_attempt("offline".into());
        assert!(matches!(&offline, ThalovantError::Connection(text) if text == "offline"));
        assert!(!offline.is_cleartext_refused());
    }

    #[test]
    fn a_rejected_client_key_is_a_refusal_that_names_its_folders() {
        let folder = "/home/a \"quoted\" user/.config/thalovant";
        let other = "/srv/voice. Another program";
        let error = ThalovantError::client_key_rejected(Some(folder), Some(other));
        assert!(matches!(error, ThalovantError::Connection(_)));
        assert!(error.is_hub_refused() && error.is_client_key_rejected());
        assert!(error.is_connection_error() && !error.is_hub_key_changed());
        assert_eq!(
            error.client_key_folders(),
            Some((folder.to_string(), Some(other.to_string())))
        );
        let message = error.to_string();
        assert!(
            message.contains("Re-pair, or share the key folder"),
            "{message}"
        );

        let alone = ThalovantError::client_key_rejected(Some(folder), None);
        assert_eq!(alone.client_key_folders(), Some((folder.to_string(), None)));
        let unknown = ThalovantError::client_key_rejected(None, None);
        assert!(unknown.is_client_key_rejected());
        assert_eq!(unknown.client_key_folders(), None);

        // A plain refusal is not a rejected key, and says nothing of folders.
        let refused = ThalovantError::hub_refused("closed");
        assert!(refused.is_hub_refused() && !refused.is_client_key_rejected());
        assert_eq!(refused.client_key_folders(), None);
        // Nor is a message a caller wrote that only looks like one.
        let forged = ThalovantError::Runtime(message);
        assert!(!forged.is_client_key_rejected());
        assert_eq!(forged.client_key_folders(), None);
    }

    #[tokio::test]
    async fn http_error_conversion_strips_authorization_url() {
        // Nothing listens on port 1, so the request fails to connect and reqwest
        // attaches the request URL — including the secret `?authorization=` query.
        let secret = "dXNlcjphY2Nlc3Mta2V5";
        let url = format!("http://127.0.0.1:1/connect?authorization={secret}");
        let raw = reqwest::Client::new().get(&url).send().await.unwrap_err();
        assert!(
            raw.url()
                .is_some_and(|value| value.as_str().contains(secret)),
            "precondition: the raw reqwest error must carry the secret URL"
        );

        let converted: ThalovantError = raw.into();
        let rendered = converted.to_string();
        assert!(
            !rendered.contains(secret),
            "converted error leaked secret: {rendered}"
        );
        assert!(
            !rendered.contains("authorization"),
            "converted error leaked query: {rendered}"
        );
    }
}
