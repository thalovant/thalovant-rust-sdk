mod bridges;
mod browser_login;
mod hub_skills;
mod intercom;
pub use browser_login::{
    BrowserLoginOptions, BrowserOpener, BrowserPrompt, InteractiveLoginOptions, LoginMethod,
};
pub use hub_skills::HubSkillWaitOptions;

use crate::{
    errors::{connection_problem_code, ApiProblem, ApiRefusal, Result, ThalovantError},
    identity::Identity,
    protocols::{
        endpoint_from_domain, select_data_plane_endpoint, HubDataPlaneEndpoints, HubProtocol,
        HubProtocolSettings, SelectedHubEndpoint, DEFAULT_PROTOCOL_PREFERENCE,
    },
    tls::ensure_rustls_provider,
};
use base64::{engine::general_purpose, Engine as _};
use rand::{rngs::SysRng, TryRng};
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    future::Future,
    time::Duration,
};
use uuid::Uuid;

pub const DEFAULT_CONTROL_API_URL: &str = "https://api.thalovant.com";
pub const DEFAULT_DEVICE_POLL_INTERVAL: Duration = Duration::from_secs(5);
/// Source type [`SkillInstallOptions`] uses by default: install from the
/// marketplace catalog rather than from a git repository.
pub const DEFAULT_SKILL_SOURCE_TYPE: &str = "catalog";
const DEFAULT_CONTROL_USER_AGENT: &str = concat!("thalovant-rust-sdk/", env!("CARGO_PKG_VERSION"));
const DEFAULT_DEVICE_LOGIN_TIMEOUT: Duration = Duration::from_secs(900);
/// How long a `slow_down` lengthens a device code's poll interval, for good
/// (RFC 8628 §3.5).
const DEVICE_SLOW_DOWN: Duration = Duration::from_secs(5);
/// Time between two reads of an operation the caller is waiting on.
pub const DEFAULT_OPERATION_POLL_INTERVAL: Duration = Duration::from_secs(2);
/// How long [`ControlPlane::wait_for_admission`] waits by default: a hub
/// admits a new connection in about ninety seconds.
pub const DEFAULT_ADMISSION_TIMEOUT: Duration = Duration::from_secs(180);
/// The scopes a Home Assistant link asks for at sign-in, and all a Free plan
/// can approve.
pub const HOME_ASSISTANT_SCOPES: &[&str] = &["hubs:read", "clients:read", "clients:write"];
/// The registered app id Home Assistant signs in as: the `client_id` of a
/// device login ([`ControlPlane::begin_device_login_as`]). The approval screen
/// then shows the platform's own name for it as verified, and approving it
/// again replaces the token the last approval gave it instead of counting a
/// second against the plan.
pub const HOME_ASSISTANT_CLIENT_ID: &str = "thalovant-home-assistant";
/// `spec.connection_type` of a Home Assistant link.
pub const CONNECTION_TYPE_HOME_ASSISTANT: &str = "home_assistant";
/// `spec.connection_type` of a home bridge: a link that serves the connector
/// ids in `spec.connectors` (`jellyfin` and `music_assistant` today). Home Assistant has the
/// kind above and is never one of a bridge's connectors.
pub const CONNECTION_TYPE_CONNECTOR: &str = "connector";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OperationStatus {
    Requested,
    Committed,
    Applied,
    Ready,
    Failed,
    TimedOut,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct OperationResource {
    pub id: String,
    pub kind: String,
    pub aggregate_type: String,
    pub aggregate_id: Option<String>,
    pub status: OperationStatus,
    pub details: Map<String, Value>,
    pub git_commit_sha: Option<String>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub committed_at: Option<String>,
    pub applied_at: Option<String>,
    pub ready_at: Option<String>,
    pub terminal_at: Option<String>,
    pub links: HashMap<String, Option<String>>,
}

/// The signed-in account, from [`ControlPlane::get_profile`].
///
/// `id`, `email`, `display_name` and `role` are the members the Python
/// reference names. Each is `None` when the API leaves it out or sends
/// `null`. Every other member of the answer is kept in `extra`, as sent.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[non_exhaustive]
pub struct AccountProfile {
    /// The account's id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// The account's email address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// The name the account shows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The account's role, as the API names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Every other member of the answer, as the API sent it.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone)]
pub struct ControlPlane {
    pub api_url: String,
    pub access_token: Option<String>,
    pub user_agent: String,
    http_client: reqwest::Client,
    /// The id of the API token in `access_token`, when a device login minted
    /// it; what [`ControlPlane::revoke_api_token`] revokes by default.
    token_id: Option<String>,
    /// Each device code's poll interval, lengthened by every `slow_down`.
    device_intervals: HashMap<String, Duration>,
    /// Whether the token this control plane signed in with has been revoked
    /// and forgotten, so that revoking it again is the no-op it should be.
    /// Every sign-in clears it.
    revoked_own: bool,
    /// How long each request of a browser sign-in may take
    /// (`browser_login::BROWSER_REQUEST_TIMEOUT`; shorter in tests).
    browser_request_timeout: Duration,
}

#[derive(Clone, Debug, Default)]
pub struct BootstrapIdentityOptions {
    pub name: String,
    pub site_id: Option<String>,
    pub spec: Map<String, Value>,
    pub owner_id: Option<String>,
    pub active: Option<bool>,
    pub preferred_protocols: Vec<HubProtocol>,
    pub idempotency_key: Option<String>,
}

// `Debug` is hand-written (below) to redact the MFA `otp_code`/`recovery_code`.
#[derive(Clone, Default)]
pub struct LoginOptions {
    pub scope: Option<String>,
    pub otp_code: Option<String>,
    pub recovery_code: Option<String>,
}

impl fmt::Debug for LoginOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LoginOptions")
            .field("scope", &self.scope)
            .field(
                "otp_code",
                &self.otp_code.as_ref().map(|_| crate::redact::REDACTED),
            )
            .field(
                "recovery_code",
                &self.recovery_code.as_ref().map(|_| crate::redact::REDACTED),
            )
            .finish()
    }
}

/// A pending device authorization grant returned by
/// `POST /v1/auth/device/authorize`, from [`ControlPlane::begin_device_login`]
/// or inside [`ControlPlane::login_with_browser`].
///
/// The user completes the sign-in by visiting `verification_uri` and entering
/// `user_code` (or by opening `verification_uri_complete`, which has the code
/// pre-filled). `raw` keeps the full response payload for custom prompts.
// `Debug` is hand-written (below) to redact `device_code` (a bearer-grade
// secret) and any secret keys the raw response body carries.
#[derive(Clone)]
pub struct DeviceAuthorization {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: Option<String>,
    pub expires_in: Option<u64>,
    pub interval: Option<u64>,
    pub raw: Map<String, Value>,
}

impl fmt::Debug for DeviceAuthorization {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeviceAuthorization")
            .field("device_code", &crate::redact::REDACTED)
            .field("user_code", &self.user_code)
            .field("verification_uri", &self.verification_uri)
            .field("verification_uri_complete", &self.verification_uri_complete)
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .field("raw", &crate::redact::redact_map(&self.raw))
            .finish()
    }
}

impl DeviceAuthorization {
    fn from_value(value: Value) -> Result<Self> {
        let raw = value.as_object().cloned().ok_or_else(|| {
            ThalovantError::Api("device authorization response was not a JSON object".to_string())
        })?;
        Ok(Self {
            device_code: required_device_field(&raw, "device_code")?,
            user_code: required_device_field(&raw, "user_code")?,
            verification_uri: required_device_field(&raw, "verification_uri")?,
            verification_uri_complete: raw.get("verification_uri_complete").and_then(json_string),
            expires_in: raw.get("expires_in").and_then(Value::as_u64),
            interval: raw.get("interval").and_then(Value::as_u64),
            raw,
        })
    }

    /// The polling interval requested by the server, or the protocol default.
    pub fn poll_interval(&self) -> Duration {
        self.interval
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_DEVICE_POLL_INTERVAL)
    }
}

/// An API token the API minted: the credential and what it may do.
///
/// Returned by [`ControlPlane::poll_device_login`], which also keeps it on the
/// control plane. There is no refresh token; a device-login token lives 365
/// days. Keep `token_id` to revoke it later with
/// [`ControlPlane::revoke_api_token`]. `Debug` never prints `access_token`.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApiToken {
    /// The bearer credential. Store it as a secret.
    pub access_token: String,
    /// `bearer` unless the API says otherwise.
    pub token_type: String,
    /// What the token may do, as the API granted it.
    pub scopes: Vec<String>,
    /// When the token stops working: an RFC 3339 timestamp exactly as the API
    /// sent it, or `None` when it sent none.
    pub expires_at: Option<String>,
    /// The token's id, for [`ControlPlane::revoke_api_token`].
    pub token_id: Option<String>,
}

impl fmt::Debug for ApiToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApiToken")
            .field("access_token", &crate::redact::REDACTED)
            .field("token_type", &self.token_type)
            .field("scopes", &self.scopes)
            .field("expires_at", &self.expires_at)
            .field("token_id", &self.token_id)
            .finish()
    }
}

impl ApiToken {
    fn from_value(token: &Value) -> Result<Self> {
        let access_token = access_token_value(token).ok_or_else(|| {
            ThalovantError::Api("token response did not include a usable access_token".to_string())
        })?;
        let text = |key: &str| {
            token
                .get(key)
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
        };
        Ok(Self {
            access_token,
            token_type: text("token_type").unwrap_or_else(|| "bearer".to_string()),
            scopes: token
                .get("scopes")
                .and_then(Value::as_array)
                .map(|scopes| {
                    scopes
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
            expires_at: text("expires_at"),
            token_id: text("token_id"),
        })
    }
}

/// A pending device sign-in as the person approving it sees it, from
/// [`ControlPlane::describe_device_login`].
///
/// `client_verified` is true only when a registered app asked -- it named its
/// `client_id` -- and the API vouches for it: `client_name` is then the
/// platform's own name for that app, and `device_name` whatever the device
/// called itself, which nothing checks. Otherwise `client_name` is the
/// device's own claim.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeviceLoginRequest {
    /// What the token would carry.
    pub scopes: Vec<String>,
    /// Who asked: the platform's name for a registered app, else the
    /// device's own claim.
    pub client_name: Option<String>,
    /// When the code stops being usable: an RFC 3339 timestamp exactly as the
    /// API sent it.
    pub expires_at: Option<String>,
    /// The registered app that asked, when one did.
    pub client_id: Option<String>,
    /// Whether the platform vouches for `client_name`: true only when the API
    /// says so and names the app.
    pub client_verified: bool,
    /// What the device called itself, beside a registered app's name.
    pub device_name: Option<String>,
}

impl DeviceLoginRequest {
    fn from_map(payload: &Map<String, Value>) -> Self {
        let text = |key: &str| {
            payload
                .get(key)
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
        };
        let client_id = text("client_id");
        Self {
            scopes: payload
                .get("scopes")
                .and_then(Value::as_array)
                .map(|scopes| {
                    scopes
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
            client_name: text("client_name"),
            expires_at: text("expires_at"),
            // Verified only as the API says it, and only with the app named:
            // a true without an id says nothing about who asked.
            client_verified: payload.get("client_verified") == Some(&Value::Bool(true))
                && client_id.is_some(),
            client_id,
            device_name: text("device_name"),
        }
    }
}

/// Callback used to present a [`DeviceAuthorization`] to the user instead of
/// the default plain-text prompt on stdout.
pub type DevicePrompt = Box<dyn Fn(&DeviceAuthorization) + Send + Sync>;

/// Options for [`ControlPlane::login_with_browser`].
///
/// The default requests no explicit scopes (the server applies its defaults),
/// opens the verification page in the local browser, prints the plain
/// verification URI and user code on stdout, and waits up to 15 minutes for
/// the sign-in to be approved.
pub struct DeviceLoginOptions {
    pub scopes: Vec<String>,
    pub client_name: Option<String>,
    pub open_browser: bool,
    pub timeout: Duration,
    pub prompt: Option<DevicePrompt>,
}

impl Default for DeviceLoginOptions {
    fn default() -> Self {
        Self {
            scopes: Vec::new(),
            client_name: None,
            open_browser: true,
            timeout: DEFAULT_DEVICE_LOGIN_TIMEOUT,
            prompt: None,
        }
    }
}

impl fmt::Debug for DeviceLoginOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeviceLoginOptions")
            .field("scopes", &self.scopes)
            .field("client_name", &self.client_name)
            .field("open_browser", &self.open_browser)
            .field("timeout", &self.timeout)
            .field("prompt", &self.prompt.as_ref().map(|_| "<callback>"))
            .finish()
    }
}

#[derive(Clone, Debug, Default)]
pub struct AnalyticsOverviewOptions {
    pub range: Option<String>,
    pub bucket: Option<String>,
    pub owner_id: Option<String>,
    pub hub_id: Option<String>,
    pub client_id: Option<String>,
    pub country: Option<String>,
    pub message: Option<String>,
    pub utterance: Option<String>,
    pub intent: Option<String>,
    pub time_start: Option<String>,
    pub time_end: Option<String>,
    pub weekday: Option<u8>,
    pub hour: Option<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct MemoryListOptions {
    pub scope: Option<String>,
    pub kind: Option<String>,
    pub owner_id: Option<String>,
    pub hub_id: Option<String>,
    pub query: Option<String>,
    pub include_deleted: bool,
    pub include_expired: bool,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
}

/// Options for [`ControlPlane::list_clients`].
///
/// The default asks for up to 100 clients, of every hub the caller can see,
/// each with its `spec`: the Python reference's defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientListOptions {
    /// Only the clients of this hub: sent as `hub_id` when not blank.
    pub hub_id: Option<String>,
    /// The most clients to return. Always sent; 100 by default.
    pub limit: u32,
    /// Where to continue a listing: sent as `cursor` when not blank.
    pub cursor: Option<String>,
    /// Only the clients of this owner: sent as `owner_id` when not blank.
    pub owner_id: Option<String>,
    /// Whether each client comes with its `spec`. `true` by default, and
    /// then nothing is sent; `false` sends `include_spec=false`.
    pub include_spec: bool,
}

impl Default for ClientListOptions {
    fn default() -> Self {
        Self {
            hub_id: None,
            limit: 100,
            cursor: None,
            owner_id: None,
            include_spec: true,
        }
    }
}

/// Options for [`ControlPlane::release_hub`] and
/// [`ControlPlane::release_runtime_group`].
///
/// Every field is optional and only the ones you set are sent; omitted fields
/// fall back to the workspace release policy. Setting `images` switches the
/// target to `custom` mode unless you also set `mode`.
///
/// Unless the caller is a platform administrator, each image must be one the
/// platform releases for its key: a catalog pin of the stable or alpha channel,
/// the resource's current, recommended or release-policy image, or the
/// platform's default image. A runtime group's `core` and a hub's `listener`
/// also accept any tag or digest of the platform's own repository
/// (`ghcr.io/thalovant/ovos-core`, `ghcr.io/thalovant/hivemind-listener`);
/// `bus` and `preview_bridge` take only the listed images. The API refuses
/// anything else with HTTP 403 `platform_image_required`, whose
/// [`crate::ThalovantError::api_problem`] names what each refused key may be
/// instead.
#[derive(Clone, Debug, Default)]
pub struct ReleaseOptions {
    pub channel: Option<String>,
    pub mode: Option<String>,
    pub version: Option<String>,
    pub images: Option<BTreeMap<String, String>>,
    pub reason: Option<String>,
}

/// Options for [`ControlPlane::list_marketplace_skills`].
///
/// `owner_id` and `include_inactive` are honored for admin tokens only; the API
/// silently scopes a non-admin caller to their own tenant and to active entries
/// instead of failing.
#[derive(Clone, Debug, Default)]
pub struct MarketplaceSkillsOptions {
    pub owner_id: Option<String>,
    pub include_inactive: bool,
    pub force_refresh: bool,
}

/// Options for [`ControlPlane::install_runtime_group_skill`].
///
/// The default installs an active skill from the marketplace catalog
/// (`source_type` of `catalog`). A `git` install needs `source_ref` set to the
/// repository URL.
#[derive(Clone, Debug)]
pub struct SkillInstallOptions {
    pub marketplace_skill_id: Option<String>,
    pub source_type: String,
    pub source_ref: Option<String>,
    pub version_pin: Option<String>,
    pub active: bool,
}

impl Default for SkillInstallOptions {
    fn default() -> Self {
        Self {
            marketplace_skill_id: None,
            source_type: DEFAULT_SKILL_SOURCE_TYPE.to_string(),
            source_ref: None,
            version_pin: None,
            active: true,
        }
    }
}

// `Debug` is hand-written (below) to redact the client credentials carried by
// the `identity`, `hub`, and `client` fields (`client` holds the raw
// `POST /v1/clients` body with apiKey/password/cryptoKey).
#[derive(Clone)]
pub struct BootstrapIdentityResult {
    pub identity: Identity,
    pub hub: Value,
    pub client: Value,
    pub endpoint: Option<SelectedHubEndpoint>,
}

impl fmt::Debug for BootstrapIdentityResult {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BootstrapIdentityResult")
            // Identity has its own redacting Debug.
            .field("identity", &self.identity)
            .field("hub", &crate::redact::redact_value(&self.hub))
            .field("client", &crate::redact::redact_value(&self.client))
            .field("endpoint", &self.endpoint)
            .finish()
    }
}

impl ControlPlane {
    pub fn new(api_url: impl Into<String>, access_token: Option<String>) -> Self {
        ensure_rustls_provider();
        Self {
            api_url: normalize_control_api_url(api_url.into()),
            access_token,
            user_agent: DEFAULT_CONTROL_USER_AGENT.to_string(),
            http_client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("build control-plane HTTP client"),
            token_id: None,
            device_intervals: HashMap::new(),
            revoked_own: false,
            browser_request_timeout: browser_login::BROWSER_REQUEST_TIMEOUT,
        }
    }

    /// The id of the API token this control plane signed in with, which
    /// [`ControlPlane::revoke_api_token`] revokes by default.
    ///
    /// Every sign-in sets it from its own answer: a device login's token has
    /// one, and a password sign-in's session token has none, so it never
    /// names a token signed in with before.
    pub fn token_id(&self) -> Option<&str> {
        self.token_id.as_deref()
    }

    /// Keep a sign-in's token and the id it came with, or none.
    fn accept_token(&mut self, access_token: String, token_id: Option<String>) {
        self.access_token = Some(access_token);
        self.token_id = token_id;
        self.revoked_own = false;
    }

    pub fn with_access_token(access_token: impl Into<String>) -> Self {
        Self::new(DEFAULT_CONTROL_API_URL, Some(access_token.into()))
    }

    pub async fn login(
        &mut self,
        email: impl Into<String>,
        password: impl Into<String>,
        scope: Option<String>,
    ) -> Result<Value> {
        self.login_with_options(
            email,
            password,
            LoginOptions {
                scope,
                ..Default::default()
            },
        )
        .await
    }

    pub async fn login_with_options(
        &mut self,
        email: impl Into<String>,
        password: impl Into<String>,
        opts: LoginOptions,
    ) -> Result<Value> {
        let mut body = Map::from_iter([
            ("email".to_string(), Value::String(email.into())),
            ("password".to_string(), Value::String(password.into())),
        ]);
        if let Some(scope) = opts.scope.filter(|value| !value.trim().is_empty()) {
            body.insert("scope".to_string(), Value::String(scope));
        }
        if let Some(otp_code) = opts.otp_code.filter(|value| !value.trim().is_empty()) {
            body.insert("otp_code".to_string(), Value::String(otp_code));
        }
        if let Some(recovery_code) = opts.recovery_code.filter(|value| !value.trim().is_empty()) {
            body.insert("recovery_code".to_string(), Value::String(recovery_code));
        }
        let token = self
            .request(
                "POST",
                "/v1/auth/token",
                Some(Value::Object(body)),
                None,
                false,
            )
            .await?;
        // A string, not whatever `json_string` would coerce: a number or an
        // object would be stored and reported as success, leaving a bearer token
        // no request can use.
        let access_token = access_token_value(&token).ok_or_else(|| {
            ThalovantError::Api("token response did not include a usable access_token".to_string())
        })?;
        self.accept_token(access_token, token_id_value(&token));
        Ok(token)
    }

    /// Exchange an authorization code for a scoped access token and store it.
    ///
    /// The other half of [`begin_native_sign_in`](crate::native_auth::begin_native_sign_in).
    /// The verifier is sent here and nowhere else; it never entered the
    /// browser, which is what makes an intercepted code useless to whoever
    /// intercepted it.
    ///
    /// A code presented twice revokes the token the first exchange minted
    /// (RFC 9700), so retrying a failed exchange with the same code destroys
    /// the token it is trying to obtain. Start again instead.
    pub async fn complete_native_sign_in(
        &mut self,
        code: impl Into<String>,
        verifier: impl Into<String>,
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Result<Value> {
        crate::native_auth::require_secure_token_exchange(&self.api_url)?;
        let body = Map::from_iter([
            ("code".to_string(), Value::String(code.into())),
            ("code_verifier".to_string(), Value::String(verifier.into())),
            ("client_id".to_string(), Value::String(client_id.into())),
            (
                "redirect_uri".to_string(),
                Value::String(redirect_uri.into()),
            ),
        ]);
        let token = self
            .request(
                "POST",
                "/v1/auth/native/token",
                Some(Value::Object(body)),
                None,
                false,
            )
            .await?;
        let access_token = access_token_value(&token).ok_or_else(|| {
            ThalovantError::Api("token response did not include a usable access_token".to_string())
        })?;
        self.accept_token(access_token, token_id_value(&token));
        Ok(token)
    }

    /// Sign in through the browser device flow and store the API token.
    ///
    /// This is the sign-in path for accounts without a password (for example
    /// Google sign-in). It requests a device authorization, tells the user to
    /// visit `verification_uri` and enter the short `user_code` (set
    /// `options.prompt` to present the [`DeviceAuthorization`] yourself),
    /// optionally opens the browser at `verification_uri_complete`, and polls
    /// until the request is approved, denied, expired, or `options.timeout`
    /// elapses.
    ///
    /// On approval the returned `access_token` is a durable scoped API token
    /// and is stored on `self.access_token` exactly like [`ControlPlane::login`],
    /// with its id on [`ControlPlane::token_id`] for
    /// [`ControlPlane::revoke_api_token`]. [`ControlPlane::begin_device_login`]
    /// and [`ControlPlane::poll_device_login`] are the same flow one step at a
    /// time, for a caller that runs its own loop.
    ///
    /// Errors: [`ThalovantError::DeviceAuthorizationDenied`],
    /// [`ThalovantError::DeviceAuthorizationExpired`], and
    /// [`ThalovantError::Timeout`] when the wait exceeds `options.timeout`. Any
    /// other failed poll is [`ThalovantError::ApiResponse`], carrying what the
    /// API said.
    pub async fn login_with_browser(&mut self, options: DeviceLoginOptions) -> Result<Value> {
        self.login_with_browser_as(options, None).await
    }

    /// [`ControlPlane::login_with_browser`], signing in as the registered app
    /// `client_id`, such as [`HOME_ASSISTANT_CLIENT_ID`]; see
    /// [`ControlPlane::begin_device_login_as`]. `None` is
    /// [`ControlPlane::login_with_browser`] itself.
    ///
    /// A method rather than a field of [`DeviceLoginOptions`], so that no
    /// options literal stops compiling.
    pub async fn login_with_browser_as(
        &mut self,
        options: DeviceLoginOptions,
        client_id: Option<&str>,
    ) -> Result<Value> {
        self.device_login(options, client_id, None).await
    }

    /// The whole device login, opening the verification page with `opener`
    /// when [`ControlPlane::interactive_login`] was given one, and with the
    /// platform default otherwise.
    async fn device_login(
        &mut self,
        options: DeviceLoginOptions,
        client_id: Option<&str>,
        opener: Option<&BrowserOpener>,
    ) -> Result<Value> {
        let DeviceLoginOptions {
            scopes,
            client_name,
            open_browser,
            timeout,
            prompt,
        } = options;
        let scopes: Vec<&str> = scopes.iter().map(String::as_str).collect();
        let grant = self
            .begin_device_login_as(&scopes, client_name.as_deref(), client_id)
            .await?;
        match prompt.as_ref() {
            Some(prompt) => prompt(&grant),
            None => println!(
                "To sign in, visit {} and enter the code {}",
                grant.verification_uri, grant.user_code
            ),
        }
        if open_browser {
            if let Some(uri) = grant.verification_uri_complete.as_deref() {
                browser_login::open_in_browser(uri, opener);
            }
        }
        let token = self
            .poll_device_token(&grant.device_code, grant.poll_interval(), timeout)
            .await?;
        let access_token = access_token_value(&token).ok_or_else(|| {
            ThalovantError::Api("token response did not include a usable access_token".to_string())
        })?;
        self.accept_token(access_token, token_id_value(&token));
        Ok(token)
    }

    /// Start a device sign-in: a code for a person to approve in a browser.
    ///
    /// The device flow one step at a time, for a caller that runs its own
    /// loop -- a Home Assistant config flow shows the code, then polls on its
    /// own schedule. Show the person `verification_uri` and `user_code` (or
    /// `verification_uri_complete`, which carries the code), then call
    /// [`ControlPlane::poll_device_login`] every
    /// [`DeviceAuthorization::poll_interval`].
    ///
    /// `scopes` are what the token will carry; empty lets the API apply its
    /// defaults. A Home Assistant link asks for [`HOME_ASSISTANT_SCOPES`],
    /// which is also all a Free plan can approve. A blank `client_name` is not
    /// sent. A verification URL that is not HTTP(S), has no host, or carries
    /// credentials fails with [`ThalovantError::Api`]: it is about to be opened
    /// in a browser.
    pub async fn begin_device_login(
        &self,
        scopes: &[&str],
        client_name: Option<&str>,
    ) -> Result<DeviceAuthorization> {
        self.begin_device_login_as(scopes, client_name, None).await
    }

    /// [`ControlPlane::begin_device_login`], signing in as a registered app.
    ///
    /// `client_id` names the app, such as [`HOME_ASSISTANT_CLIENT_ID`]: the
    /// approval screen shows the platform's name for it as verified
    /// (`client_name` becomes the device's own label beside it), and
    /// approving the app again replaces the token it already holds. Such an
    /// app may ask only for its own scopes, and an id the API does not know
    /// is refused (HTTP 400 `unknown_client`, a
    /// [`ThalovantError::ApiResponse`] carrying what the API said). `None`
    /// leaves the field out; any string is sent as given, an empty one
    /// included, which the API refuses rather than signing in unverified.
    pub async fn begin_device_login_as(
        &self,
        scopes: &[&str],
        client_name: Option<&str>,
        client_id: Option<&str>,
    ) -> Result<DeviceAuthorization> {
        let mut body = Map::new();
        if !scopes.is_empty() {
            body.insert(
                "scopes".to_string(),
                Value::Array(scopes.iter().map(|scope| Value::from(*scope)).collect()),
            );
        }
        if let Some(client_name) = client_name.filter(|value| !value.trim().is_empty()) {
            body.insert("client_name".to_string(), Value::from(client_name));
        }
        if let Some(client_id) = client_id {
            body.insert("client_id".to_string(), Value::from(client_id));
        }
        let grant = self
            .request(
                "POST",
                "/v1/auth/device/authorize",
                Some(Value::Object(body)),
                None,
                false,
            )
            .await?;
        let grant = DeviceAuthorization::from_value(grant)?;
        if browser_command(&grant.verification_uri, "linux").is_none()
            || grant
                .verification_uri_complete
                .as_ref()
                .is_some_and(|uri| browser_command(uri, "linux").is_none())
        {
            return Err(ThalovantError::Api("device authorization requires HTTP(S) verification URLs without embedded credentials".into()));
        }
        Ok(grant)
    }

    /// Read a pending device sign-in by its `user_code`, as the person who
    /// would approve it sees it.
    ///
    /// Sends `GET /v1/auth/device/codes/{user_code}`, signed in as that
    /// person. Says which app asked and whether the platform vouches for its
    /// name ([`DeviceLoginRequest::client_verified`]). A code that is
    /// unknown, expired or already answered is a 404, returned as the
    /// [`ThalovantError::ApiResponse`] it is; an answer that is not a JSON
    /// object is [`ThalovantError::Api`].
    pub async fn describe_device_login(&self, user_code: &str) -> Result<DeviceLoginRequest> {
        let detail = self
            .request(
                "GET",
                &format!("/v1/auth/device/codes/{}", urlencoding::encode(user_code)),
                None,
                None,
                true,
            )
            .await?;
        let detail = detail.as_object().ok_or_else(|| {
            ThalovantError::Api("Thalovant API returned an unexpected response shape".to_string())
        })?;
        Ok(DeviceLoginRequest::from_map(detail))
    }

    /// Ask once whether a device sign-in was approved.
    ///
    /// Sends one `POST /v1/auth/device/token`. On approval the token is kept
    /// on this control plane (`access_token`, and [`ControlPlane::token_id`])
    /// and returned. Otherwise:
    ///
    /// - [`ThalovantError::DeviceLoginPending`]: nobody has decided yet; poll
    ///   again after its `interval`, which a `slow_down` has already
    ///   lengthened by five seconds -- for good, for this device code;
    /// - [`ThalovantError::DeviceLoginExpired`]: begin again for a new code;
    /// - [`ThalovantError::DeviceLoginDenied`]: the person said no;
    /// - [`ThalovantError::Api`] for an answer without an `access_token`, and
    ///   [`ThalovantError::ApiResponse`] for any other failure, carrying what
    ///   the API said.
    ///
    /// Neither the device code nor the token ever appears in an error.
    pub async fn poll_device_login(
        &mut self,
        authorization: &DeviceAuthorization,
    ) -> Result<ApiToken> {
        let device_code = authorization.device_code.as_str();
        let interval = *self
            .device_intervals
            .entry(device_code.to_string())
            .or_insert_with(|| authorization.poll_interval());
        match self.device_token_once(device_code, interval).await {
            Ok(token) => {
                self.device_intervals.remove(device_code);
                let token = ApiToken::from_value(&token)?;
                self.accept_token(token.access_token.clone(), token.token_id.clone());
                Ok(token)
            }
            Err(ThalovantError::DeviceLoginPending {
                interval,
                status_code,
                problem,
            }) => {
                self.device_intervals
                    .insert(device_code.to_string(), interval);
                Err(ThalovantError::DeviceLoginPending {
                    interval,
                    status_code,
                    problem,
                })
            }
            Err(error) => {
                if matches!(
                    error,
                    ThalovantError::DeviceLoginExpired { .. }
                        | ThalovantError::DeviceLoginDenied { .. }
                ) {
                    self.device_intervals.remove(device_code);
                }
                Err(error)
            }
        }
    }

    /// Revoke an API token; by default the one this control plane signed in
    /// with.
    ///
    /// Sends `DELETE /v1/auth/api-tokens/{token_id}`, authenticated with the
    /// current token: a token may always revoke itself, whatever its scopes.
    /// Revoking the token in use forgets it here too (`access_token` and
    /// [`ControlPlane::token_id`] become `None`), so a later call fails
    /// locally rather than with a 401.
    ///
    /// Revoking the token in use is idempotent. A token already revoked, or
    /// expired, cannot authenticate its own revoke, so the API answers 401;
    /// the token is dead either way, so that counts as revoked and the token
    /// is forgotten. Revoking it again then sends nothing and succeeds, until
    /// the next sign-in. Revoking another token by id is not: the API's own
    /// answer (404 for one it does not know, 401) is returned as usual.
    /// Without a `token_id` and with no token of its own to revoke, fails
    /// with [`ThalovantError::Api`].
    ///
    /// It takes `&mut self`, as every sign-in does, so no sign-in on this
    /// control plane can run while the revoke is in flight: the token it
    /// forgets is always the one it revoked, never one a sign-in stored
    /// meanwhile. Share a control plane between tasks behind a lock, or give
    /// each task a clone, which holds its own token.
    pub async fn revoke_api_token(&mut self, token_id: Option<&str>) -> Result<()> {
        let target = token_id
            .filter(|id| !id.is_empty())
            .map(str::to_string)
            .or_else(|| self.token_id.clone());
        let Some(target) = target else {
            if self.revoked_own && self.access_token.is_none() {
                // Already revoked and forgotten: revoking again changes nothing.
                return Ok(());
            }
            return Err(ThalovantError::Api(
                "no API token id to revoke: pass one, or sign in with a device login first".into(),
            ));
        };
        let own = self.token_id.as_deref() == Some(target.as_str());
        let revoked = self
            .request(
                "DELETE",
                &format!("/v1/auth/api-tokens/{}", urlencoding::encode(&target)),
                None,
                None,
                true,
            )
            .await;
        match revoked {
            Ok(_) => {}
            // The token in use could not authenticate its own revoke: it is
            // revoked or expired already, which is what was asked.
            Err(error) if own && error.status_code() == Some(401) => {}
            Err(error) => return Err(error),
        }
        if own {
            self.access_token = None;
            self.token_id = None;
            self.revoked_own = true;
        }
        Ok(())
    }

    async fn poll_device_token(
        &self,
        device_code: &str,
        interval: Duration,
        timeout: Duration,
    ) -> Result<Value> {
        let start = std::time::Instant::now();
        self.poll_device_token_with(
            device_code,
            interval,
            timeout,
            tokio::time::sleep,
            move || start.elapsed(),
        )
        .await
    }

    /// Poll the device token endpoint until approval or a terminal state.
    ///
    /// `sleep` and `elapsed` are injectable so tests can drive the loop
    /// without real waiting.
    async fn poll_device_token_with<SleepFut>(
        &self,
        device_code: &str,
        interval: Duration,
        timeout: Duration,
        mut sleep: impl FnMut(Duration) -> SleepFut,
        mut elapsed: impl FnMut() -> Duration,
    ) -> Result<Value>
    where
        SleepFut: Future<Output = ()>,
    {
        let mut wait = interval;
        loop {
            match self.device_token_once(device_code, wait).await {
                Ok(token) => return Ok(token),
                Err(ThalovantError::DeviceLoginPending { interval, .. }) => wait = interval,
                // What this call has always returned for the two decisions.
                Err(ThalovantError::DeviceLoginDenied { .. }) => {
                    return Err(ThalovantError::DeviceAuthorizationDenied)
                }
                Err(ThalovantError::DeviceLoginExpired { .. }) => {
                    return Err(ThalovantError::DeviceAuthorizationExpired)
                }
                Err(error) => return Err(error),
            }
            let remaining = timeout.saturating_sub(elapsed());
            if remaining.is_zero() {
                return Err(ThalovantError::Timeout(
                    "timed out waiting for the device sign-in to be approved".to_string(),
                ));
            }
            sleep(wait.min(remaining)).await;
        }
    }

    /// One `POST /v1/auth/device/token`: the token, or why there is none yet.
    ///
    /// `interval` is the device code's current poll interval; a pending
    /// answer returns it, five seconds longer after a `slow_down`.
    async fn device_token_once(&self, device_code: &str, interval: Duration) -> Result<Value> {
        let body = json!({ "device_code": device_code });
        let (status, text, header_wait) = self
            .send_request_full("POST", "/v1/auth/device/token", Some(body), None, false)
            .await?;
        if status.is_success() {
            if text.trim().is_empty() {
                return Err(ThalovantError::Api(
                    "device token response was empty".to_string(),
                ));
            }
            return serde_json::from_str::<Value>(&text).map_err(ThalovantError::from);
        }
        let parsed = serde_json::from_str::<Value>(&text).ok();
        let error = (status == reqwest::StatusCode::BAD_REQUEST)
            .then(|| {
                parsed
                    .as_ref()
                    .and_then(|value| value.get("error"))
                    .and_then(Value::as_str)
            })
            .flatten()
            .map(str::to_string);
        let status_code = status.as_u16();
        let problem = match parsed {
            Some(Value::Object(map)) => Some(Box::new(
                ApiProblem::from(map).with_header_wait(header_wait),
            )),
            _ => None,
        };
        match error.as_deref() {
            Some("authorization_pending") => Err(ThalovantError::DeviceLoginPending {
                interval,
                status_code,
                problem,
            }),
            Some("slow_down") => Err(ThalovantError::DeviceLoginPending {
                interval: interval.saturating_add(DEVICE_SLOW_DOWN),
                status_code,
                problem,
            }),
            Some("access_denied") => Err(ThalovantError::DeviceLoginDenied {
                status_code,
                problem,
            }),
            Some("expired_token") => Err(ThalovantError::DeviceLoginExpired {
                status_code,
                problem,
            }),
            // Every other failure through the one builder, so it carries what
            // the API said like any other call, its Retry-After wait included.
            _ => Err(api_response_error(status, &text).with_header_wait(header_wait)),
        }
    }

    /// The signed-in account: `GET /v1/users/profile`, with the access token.
    ///
    /// The API wraps the profile in `data`; this returns what is inside, or
    /// the whole answer when it has no `data` object, as the Python reference
    /// does. A refusal is the [`ThalovantError::ApiResponse`] every other read
    /// returns; [`ThalovantError::api_refusal`] tells a token that no longer
    /// works.
    pub async fn get_profile(&self) -> Result<AccountProfile> {
        let mut body = self
            .request("GET", "/v1/users/profile", None, None, true)
            .await?;
        let profile = if body["data"].is_object() {
            body["data"].take()
        } else {
            body
        };
        Ok(serde_json::from_value(profile)?)
    }

    pub async fn list_hubs(
        &self,
        limit: Option<u32>,
        cursor: Option<&str>,
        owner_id: Option<&str>,
    ) -> Result<Value> {
        let mut params = vec![format!("limit={}", limit.unwrap_or(100))];
        if let Some(cursor) = cursor {
            params.push(format!("cursor={}", urlencoding::encode(cursor)));
        }
        if let Some(owner_id) = owner_id {
            params.push(format!("owner_id={}", urlencoding::encode(owner_id)));
        }
        self.request(
            "GET",
            &format!("/v1/hubs?{}", params.join("&")),
            None,
            None,
            true,
        )
        .await
    }

    pub async fn list_public_hubs(
        &self,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<Value> {
        let mut params = vec![format!("limit={}", limit.unwrap_or(24))];
        if let Some(cursor) = cursor {
            params.push(format!("cursor={}", urlencoding::encode(cursor)));
        }
        self.request(
            "GET",
            &format!("/v1/public/hubs?{}", params.join("&")),
            None,
            None,
            false,
        )
        .await
    }

    pub async fn get_operation(&self, operation_id: &str) -> Result<OperationResource> {
        let value = self
            .request(
                "GET",
                &format!("/v1/operations/{}", urlencoding::encode(operation_id)),
                None,
                None,
                true,
            )
            .await?;
        Ok(serde_json::from_value(value)?)
    }

    pub async fn list_memory_items(&self, opts: MemoryListOptions) -> Result<Value> {
        let mut params = Vec::new();
        push_query_param(&mut params, "scope", opts.scope.as_deref());
        push_query_param(&mut params, "kind", opts.kind.as_deref());
        push_query_param(&mut params, "owner_id", opts.owner_id.as_deref());
        push_query_param(&mut params, "hub_id", opts.hub_id.as_deref());
        push_query_param(&mut params, "q", opts.query.as_deref());
        if opts.include_deleted {
            params.push("include_deleted=true".to_string());
        }
        if opts.include_expired {
            params.push("include_expired=true".to_string());
        }
        if let Some(limit) = opts.limit {
            params.push(format!("limit={limit}"));
        }
        if let Some(offset) = opts.offset {
            params.push(format!("offset={offset}"));
        }
        let path = if params.is_empty() {
            "/v1/memory".to_string()
        } else {
            format!("/v1/memory?{}", params.join("&"))
        };
        self.request("GET", &path, None, None, true).await
    }

    pub async fn get_memory_summary(&self, owner_id: Option<&str>) -> Result<Value> {
        let mut params = Vec::new();
        push_query_param(&mut params, "owner_id", owner_id);
        let path = if params.is_empty() {
            "/v1/memory/summary".to_string()
        } else {
            format!("/v1/memory/summary?{}", params.join("&"))
        };
        self.request("GET", &path, None, None, true).await
    }

    pub async fn create_memory_item(&self, payload: Value) -> Result<Value> {
        self.request("POST", "/v1/memory", Some(payload), None, true)
            .await
    }

    pub async fn get_memory_item(&self, memory_id: &str) -> Result<Value> {
        self.request(
            "GET",
            &format!("/v1/memory/{}", urlencoding::encode(memory_id)),
            None,
            None,
            true,
        )
        .await
    }

    pub async fn update_memory_item(&self, memory_id: &str, payload: Value) -> Result<Value> {
        self.request(
            "PATCH",
            &format!("/v1/memory/{}", urlencoding::encode(memory_id)),
            Some(payload),
            None,
            true,
        )
        .await
    }

    pub async fn delete_memory_item(&self, memory_id: &str) -> Result<()> {
        let _ = self
            .request(
                "DELETE",
                &format!("/v1/memory/{}", urlencoding::encode(memory_id)),
                None,
                None,
                true,
            )
            .await?;
        Ok(())
    }

    pub async fn get_analytics_overview(&self, opts: AnalyticsOverviewOptions) -> Result<Value> {
        let mut params = Vec::new();
        push_query_param(&mut params, "range", opts.range.as_deref());
        push_query_param(&mut params, "bucket", opts.bucket.as_deref());
        // `owner_id` is honored only for admin tokens; the API silently scopes a
        // non-admin caller to their own tenant, so it is always safe to send.
        push_query_param(&mut params, "owner_id", opts.owner_id.as_deref());
        push_query_param(&mut params, "hub_id", opts.hub_id.as_deref());
        push_query_param(&mut params, "client_id", opts.client_id.as_deref());
        push_query_param(&mut params, "country", opts.country.as_deref());
        push_query_param(&mut params, "message", opts.message.as_deref());
        push_query_param(&mut params, "utterance", opts.utterance.as_deref());
        push_query_param(&mut params, "intent", opts.intent.as_deref());
        push_query_param(&mut params, "time_start", opts.time_start.as_deref());
        push_query_param(&mut params, "time_end", opts.time_end.as_deref());
        if let Some(weekday) = opts.weekday {
            params.push(format!("weekday={weekday}"));
        }
        if let Some(hour) = opts.hour {
            params.push(format!("hour={hour}"));
        }
        let path = if params.is_empty() {
            "/v1/analytics/overview".to_string()
        } else {
            format!("/v1/analytics/overview?{}", params.join("&"))
        };
        self.request("GET", &path, None, None, true).await
    }

    pub async fn get_hub(&self, hub_id: &str) -> Result<Value> {
        self.request(
            "GET",
            &format!("/v1/hubs/{}", urlencoding::encode(hub_id)),
            None,
            None,
            true,
        )
        .await
    }

    pub async fn get_public_hub(&self, hub_ref: &str) -> Result<Value> {
        self.request(
            "GET",
            &format!("/v1/public/hubs/{}", urlencoding::encode(hub_ref)),
            None,
            None,
            false,
        )
        .await
    }

    /// Create a hub.
    ///
    /// `payload` mirrors the API's hub create body: `name` and `spec` are
    /// required, and `slug`, `namespace`, `runtime_group_id`, `domain`,
    /// `active`, `visibility`, `capacity_profile`, and `owner_id` are optional.
    ///
    /// For safe retries, pass the same explicit `Some(key)` and payload on every attempt.
    /// `None` generates a fresh `Idempotency-Key` for this call only; repeating
    /// such a call after a timeout can create another hub.
    ///
    /// Requires a paid plan and a token with the `hubs:write` scope. A
    /// free-plan token fails with HTTP 402 and a token without the scope with
    /// HTTP 403, both surfaced as [`ThalovantError::ApiResponse`].
    pub async fn create_hub(
        &self,
        payload: Value,
        idempotency_key: Option<String>,
    ) -> Result<Value> {
        let key = idempotency_key.unwrap_or_else(|| Uuid::new_v4().to_string());
        self.request(
            "POST",
            "/v1/hubs",
            Some(payload),
            Some(single_header("Idempotency-Key", &key)?),
            true,
        )
        .await
    }

    /// Partially update a hub.
    ///
    /// The API enforces optimistic locking on this route, so `etag` is
    /// required, not optional: pass the `etag` from the hub resource you read
    /// and the SDK sends it as `If-Match`. A stale value fails the
    /// request with HTTP 412 and changes nothing; re-read the hub with
    /// [`ControlPlane::get_hub`] and retry with the new `etag`. Blank values
    /// fail locally with [`ThalovantError::Api`] before any request is sent.
    ///
    /// Requires a paid plan and a token with the `hubs:write` scope.
    pub async fn update_hub(&self, hub_id: &str, payload: Value, etag: &str) -> Result<Value> {
        if etag.trim().is_empty() {
            return Err(ThalovantError::Api(
                "etag is required for hub updates and deletions".into(),
            ));
        }
        self.request(
            "PATCH",
            &format!("/v1/hubs/{}", urlencoding::encode(hub_id)),
            Some(payload),
            Some(single_header("If-Match", etag)?),
            true,
        )
        .await
    }

    /// Delete a hub along with its dependent clients and ACLs.
    ///
    /// Like [`ControlPlane::update_hub`] this route requires the hub's current
    /// `etag`, sent as `If-Match`; a stale value fails with HTTP 412. Blank
    /// values fail locally with [`ThalovantError::Api`] before any request.
    ///
    /// Requires a paid plan and a token with the `hubs:write` scope.
    pub async fn delete_hub(&self, hub_id: &str, etag: &str) -> Result<()> {
        if etag.trim().is_empty() {
            return Err(ThalovantError::Api(
                "etag is required for hub updates and deletions".into(),
            ));
        }
        let _ = self
            .request(
                "DELETE",
                &format!("/v1/hubs/{}", urlencoding::encode(hub_id)),
                None,
                Some(single_header("If-Match", etag)?),
                true,
            )
            .await?;
        Ok(())
    }

    /// Apply a hub release policy and return the updated hub.
    ///
    /// Every option is optional; omitted fields fall back to the workspace
    /// release policy. Passing `images` switches the hub to `custom` mode
    /// unless you also pass `mode`. Unless you are a platform administrator,
    /// each image must be one the platform releases for its key: a catalog pin
    /// of the stable or alpha channel, the hub's current, recommended or
    /// release-policy image, or the platform's default image. `listener` also
    /// accepts any tag or digest of `ghcr.io/thalovant/hivemind-listener`;
    /// `preview_bridge` takes only those images. The API refuses anything else
    /// with HTTP 403 `platform_image_required`.
    ///
    /// Requires a paid plan and a token with the `hubs:write` scope.
    pub async fn release_hub(&self, hub_id: &str, opts: ReleaseOptions) -> Result<Value> {
        self.request(
            "POST",
            &format!("/v1/hubs/{}/release", urlencoding::encode(hub_id)),
            Some(release_payload(opts)),
            None,
            true,
        )
        .await
    }

    /// Rate a public hub from 1 to 5 and return the updated hub.
    ///
    /// Only public hubs can be rated, and owners cannot rate their own hubs.
    /// Requires a token with the `hubs:write` scope; unlike the provisioning
    /// routes this one is **not** paid-gated, so a free-plan token works.
    pub async fn set_hub_rating(&self, hub_id: &str, rating: u8) -> Result<Value> {
        self.request(
            "PUT",
            &format!("/v1/hubs/{}/rating", urlencoding::encode(hub_id)),
            Some(json!({ "rating": rating })),
            None,
            true,
        )
        .await
    }

    /// Remove the caller's rating from a public hub and return the hub.
    ///
    /// Requires a token with the `hubs:write` scope; not paid-gated.
    pub async fn clear_hub_rating(&self, hub_id: &str) -> Result<Value> {
        self.request(
            "DELETE",
            &format!("/v1/hubs/{}/rating", urlencoding::encode(hub_id)),
            None,
            None,
            true,
        )
        .await
    }

    /// Read the live skill and intent inventory a hub runtime exposes.
    ///
    /// Requires a token with the `hubs:inspect` scope. This is the one
    /// discovery route that fails when nothing is reporting: the API answers
    /// HTTP 409 when the hub has no connected client that can report
    /// inventory. The runtime-group reads
    /// ([`ControlPlane::list_runtime_group_inventory`],
    /// [`ControlPlane::list_runtime_group_marketplace`]) return empty data with
    /// a pending `source` instead.
    pub async fn get_hub_runtime_capabilities(&self, hub_id: &str) -> Result<Value> {
        self.request(
            "GET",
            &format!(
                "/v1/hubs/{}/runtime-capabilities",
                urlencoding::encode(hub_id)
            ),
            None,
            None,
            true,
        )
        .await
    }

    /// List runtime groups visible to the authenticated user.
    ///
    /// Requires a token with the `hubs:read` scope.
    pub async fn list_runtime_groups(&self, owner_id: Option<&str>) -> Result<Value> {
        let mut params = Vec::new();
        push_query_param(&mut params, "owner_id", owner_id);
        let path = if params.is_empty() {
            "/v1/runtime-groups".to_string()
        } else {
            format!("/v1/runtime-groups?{}", params.join("&"))
        };
        self.request("GET", &path, None, None, true).await
    }

    /// Fetch one runtime group.
    ///
    /// Requires a token with the `hubs:read` scope.
    pub async fn get_runtime_group(&self, runtime_group_id: &str) -> Result<Value> {
        self.request(
            "GET",
            &format!(
                "/v1/runtime-groups/{}",
                urlencoding::encode(runtime_group_id)
            ),
            None,
            None,
            true,
        )
        .await
    }

    /// Create a runtime group.
    ///
    /// `payload` takes the API's create body: `name` is required, and
    /// `description`, `environment`, `owner_id`, and `clone_from_default` are
    /// optional. This route reads no `Idempotency-Key`.
    ///
    /// Requires a paid plan and a token with the `hubs:write` scope.
    pub async fn create_runtime_group(&self, payload: Value) -> Result<Value> {
        self.request("POST", "/v1/runtime-groups", Some(payload), None, true)
            .await
    }

    /// Update a runtime group's `name`, `description`, or `spec`.
    ///
    /// `spec` patches `replicas` and container `resources`. Unlike the hub
    /// routes this one does **not** use `If-Match`.
    ///
    /// Requires a paid plan and a token with the `hubs:write` scope.
    pub async fn update_runtime_group(
        &self,
        runtime_group_id: &str,
        payload: Value,
    ) -> Result<Value> {
        self.request(
            "PATCH",
            &format!(
                "/v1/runtime-groups/{}",
                urlencoding::encode(runtime_group_id)
            ),
            Some(payload),
            None,
            true,
        )
        .await
    }

    /// Read a runtime group's runtime configuration and personas.
    ///
    /// Requires a token with the `hubs:read` scope.
    pub async fn get_runtime_group_config(&self, runtime_group_id: &str) -> Result<Value> {
        self.request(
            "GET",
            &format!(
                "/v1/runtime-groups/{}/config",
                urlencoding::encode(runtime_group_id)
            ),
            None,
            None,
            true,
        )
        .await
    }

    /// Deep merge with a revision precondition. Only 412 conflicts retry, at most
    /// three attempts. Older servers fail before a write; no unconditional fallback.
    pub async fn update_runtime_group_config(
        &self,
        runtime_group_id: &str,
        config: Value,
        personas: Option<Value>,
    ) -> Result<Value> {
        if !config.is_object() {
            return Err(ThalovantError::Api("config must be a JSON object".into()));
        }
        validate_config_numbers(&config)?;
        if let Some(personas) = &personas {
            validate_config_numbers(personas)?;
        }
        let path = format!(
            "/v1/runtime-groups/{}/config",
            urlencoding::encode(runtime_group_id)
        );
        for attempt in 0..3 {
            let snapshot = self.get_runtime_group_config(runtime_group_id).await?;
            let revision = snapshot
                .get("revision")
                .and_then(Value::as_str)
                .filter(|s| {
                    s.len() == 64
                        && s.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                });
            let base = snapshot.get("config").filter(|v| v.is_object());
            let (Some(revision), Some(base)) = (revision, base) else {
                return Err(ThalovantError::Api(
                    "safe configuration merge requires a valid config and revision from the API"
                        .into(),
                ));
            };
            validate_config_numbers(base)?;
            let mut body = serde_json::json!({"config": merge_runtime_config(base, &config), "expected_revision": revision});
            if let Some(personas) = &personas {
                body["personas"] = personas.clone();
            }
            let result = self.request("PUT", &path, Some(body), None, true).await;
            if !matches!(&result, Err(e) if e.status_code() == Some(412) && attempt < 2) {
                return result;
            }
        }
        unreachable!("the last attempt always returns")
    }

    /// Explicit unconditional config replacement via PATCH. Personas replace only when supplied.
    pub async fn replace_runtime_group_config(
        &self,
        runtime_group_id: &str,
        config: Value,
        personas: Option<Value>,
    ) -> Result<Value> {
        let mut body = Map::from_iter([("config".to_string(), config)]);
        if let Some(personas) = personas {
            body.insert("personas".to_string(), personas);
        }
        self.request(
            "PATCH",
            &format!(
                "/v1/runtime-groups/{}/config",
                urlencoding::encode(runtime_group_id)
            ),
            Some(Value::Object(body)),
            None,
            true,
        )
        .await
    }

    /// Apply a runtime image policy and return the updated runtime group.
    ///
    /// Options behave like [`ControlPlane::release_hub`], including the
    /// platform-image rule: `core` also accepts any tag or digest of
    /// `ghcr.io/thalovant/ovos-core`, and `bus` takes only the images the
    /// platform releases for it.
    ///
    /// Requires a paid plan and a token with the `hubs:write` scope.
    pub async fn release_runtime_group(
        &self,
        runtime_group_id: &str,
        opts: ReleaseOptions,
    ) -> Result<Value> {
        self.request(
            "POST",
            &format!(
                "/v1/runtime-groups/{}/release",
                urlencoding::encode(runtime_group_id)
            ),
            Some(release_payload(opts)),
            None,
            true,
        )
        .await
    }

    /// Delete a runtime group.
    ///
    /// The API answers HTTP 409 for the workspace default group and for a
    /// group that still has hubs attached.
    ///
    /// Requires a paid plan and a token with the `hubs:write` scope.
    pub async fn delete_runtime_group(&self, runtime_group_id: &str) -> Result<()> {
        let _ = self
            .request(
                "DELETE",
                &format!(
                    "/v1/runtime-groups/{}",
                    urlencoding::encode(runtime_group_id)
                ),
                None,
                None,
                true,
            )
            .await?;
        Ok(())
    }

    /// Install (or re-install) a skill in a runtime group.
    ///
    /// The default [`SkillInstallOptions::source_type`] of `catalog` installs a
    /// marketplace skill and requires the skill to exist in the catalog; `git`
    /// installs need a `source_ref` repository URL. Installing a skill that is
    /// already present updates the existing entry.
    ///
    /// Requires a paid plan and a token with the `hubs:write` scope. Paid
    /// marketplace skills also need marketplace access on the tenant plan.
    pub async fn install_runtime_group_skill(
        &self,
        runtime_group_id: &str,
        skill_id: &str,
        opts: SkillInstallOptions,
    ) -> Result<Value> {
        let mut body = Map::from_iter([
            ("skill_id".to_string(), Value::String(skill_id.to_string())),
            ("source_type".to_string(), Value::String(opts.source_type)),
            ("active".to_string(), Value::Bool(opts.active)),
        ]);
        if let Some(marketplace_skill_id) = opts.marketplace_skill_id {
            body.insert(
                "marketplace_skill_id".to_string(),
                Value::String(marketplace_skill_id),
            );
        }
        if let Some(source_ref) = opts.source_ref {
            body.insert("source_ref".to_string(), Value::String(source_ref));
        }
        if let Some(version_pin) = opts.version_pin {
            body.insert("version_pin".to_string(), Value::String(version_pin));
        }
        self.request(
            "POST",
            &format!(
                "/v1/runtime-groups/{}/skills",
                urlencoding::encode(runtime_group_id)
            ),
            Some(Value::Object(body)),
            None,
            true,
        )
        .await
    }

    /// Remove a skill from a runtime group.
    ///
    /// Requires a paid plan and a token with the `hubs:write` scope.
    pub async fn uninstall_runtime_group_skill(
        &self,
        runtime_group_id: &str,
        skill_id: &str,
    ) -> Result<()> {
        let _ = self
            .request(
                "DELETE",
                &format!(
                    "/v1/runtime-groups/{}/skills/{}",
                    urlencoding::encode(runtime_group_id),
                    urlencoding::encode(skill_id)
                ),
                None,
                None,
                true,
            )
            .await?;
        Ok(())
    }

    /// List the marketplace skill catalog visible to the authenticated user.
    ///
    /// Returns `{"data": [...]}` where each entry carries the catalog fields an
    /// install needs — `skill_id`, `source_type`, `source_ref`,
    /// `package_name`, `version` compatibility, `config_schema` and
    /// `secret_schema` — alongside presentation and access fields such as
    /// `category`, `tags`, `verified`, `access_tier` and `billing_sku`. Global
    /// catalog entries and the caller's own tenant entries are both included.
    ///
    /// [`MarketplaceSkillsOptions::owner_id`] and
    /// [`MarketplaceSkillsOptions::include_inactive`] are honored for admin
    /// tokens only; the API silently scopes a non-admin caller to their own
    /// tenant and to active entries rather than failing.
    /// [`MarketplaceSkillsOptions::force_refresh`] re-syncs the global catalog
    /// from its source before answering, which is slower.
    ///
    /// Requires a token with the `hubs:read` scope. Unlike the provisioning
    /// routes this catalog is **not** paid-gated, so free-plan callers can
    /// browse the marketplace before upgrading — only the install itself needs
    /// a paid plan.
    pub async fn list_marketplace_skills(&self, opts: MarketplaceSkillsOptions) -> Result<Value> {
        let mut params = Vec::new();
        push_query_param(&mut params, "owner_id", opts.owner_id.as_deref());
        if opts.include_inactive {
            params.push("include_inactive=true".to_string());
        }
        if opts.force_refresh {
            params.push("force_refresh=true".to_string());
        }
        let path = if params.is_empty() {
            "/v1/marketplace/skills".to_string()
        } else {
            format!("/v1/marketplace/skills?{}", params.join("&"))
        };
        self.request("GET", &path, None, None, true).await
    }

    /// List the marketplace catalog resolved against one runtime group.
    ///
    /// This is the discovery view to use before installing: every catalog entry
    /// is returned with the group's own state folded in — whether the skill is
    /// desired (`active`, `version_pin`, `source_type`), whether it was
    /// observed running (`observed_source`, `observed_at`, intent counts),
    /// operator status fields, and the access verdict for the tenant plan
    /// (`purchase_required`, `installable`, `access_message`). The envelope
    /// also carries `runtime_group_id`, `observed_at`, `source`,
    /// `operator_phase` and `operator_message`.
    ///
    /// `refresh_inventory` forces a live read from the runtime operator instead
    /// of answering from the cached inventory snapshot.
    ///
    /// Requires a token with the `hubs:inspect` scope; no paid plan is needed
    /// to browse. The API answers HTTP 404 for an unknown group and HTTP 403
    /// when the caller does not own it, and returns empty data with a pending
    /// `source` — never HTTP 409 — when no client is connected.
    pub async fn list_runtime_group_marketplace(
        &self,
        runtime_group_id: &str,
        refresh_inventory: bool,
    ) -> Result<Value> {
        let mut path = format!(
            "/v1/runtime-groups/{}/marketplace",
            urlencoding::encode(runtime_group_id)
        );
        if refresh_inventory {
            path.push_str("?refresh_inventory=true");
        }
        self.request("GET", &path, None, None, true).await
    }

    /// List the skills a runtime group is actually observed running.
    ///
    /// Where [`ControlPlane::list_runtime_group_marketplace`] answers "what
    /// could be installed here", this answers "what is loaded right now": each
    /// entry carries `skill_id`, `version`, `source`, `active`,
    /// `adapt_intents`, `padatious_intents`, `total_intents` and
    /// `observed_at`. The envelope reports `source` — the observation's
    /// provenance, one of `ovos-runtime-operator`, `runtime-group-cache` or
    /// `ovos-runtime-operator-pending` — plus `operator_phase` and
    /// `operator_message`.
    ///
    /// `refresh` forces a live operator read; the API also refreshes on its own
    /// when it holds no cached snapshot. Unlike
    /// [`ControlPlane::get_hub_runtime_capabilities`] this route does not answer
    /// HTTP 409 when nothing is reporting — it returns an empty `data` list
    /// with a pending `source` instead.
    ///
    /// Requires a token with the `hubs:inspect` scope; no paid plan is needed.
    pub async fn list_runtime_group_inventory(
        &self,
        runtime_group_id: &str,
        refresh: bool,
    ) -> Result<Value> {
        let mut path = format!(
            "/v1/runtime-groups/{}/inventory",
            urlencoding::encode(runtime_group_id)
        );
        if refresh {
            path.push_str("?refresh=true");
        }
        self.request("GET", &path, None, None, true).await
    }

    pub async fn create_client(
        &self,
        payload: Value,
        idempotency_key: Option<String>,
    ) -> Result<Value> {
        let key = idempotency_key.unwrap_or_else(|| Uuid::new_v4().to_string());
        self.request(
            "POST",
            "/v1/clients",
            Some(payload),
            Some(single_header("Idempotency-Key", &key)?),
            true,
        )
        .await
    }

    pub async fn create_client_identity_for_hub_id(
        &self,
        hub_id: &str,
        opts: BootstrapIdentityOptions,
    ) -> Result<BootstrapIdentityResult> {
        let hub = self.get_hub(hub_id).await?;
        self.create_client_identity(hub, opts).await
    }

    pub async fn create_client_identity(
        &self,
        hub: Value,
        opts: BootstrapIdentityOptions,
    ) -> Result<BootstrapIdentityResult> {
        self.provision_client_identity(hub, opts, None).await
    }

    /// [`ControlPlane::create_client_identity`] for a connection of a named
    /// kind, such as [`CONNECTION_TYPE_HOME_ASSISTANT`].
    ///
    /// The kind is sent as `spec.connection_type` (over any the caller's
    /// `opts.spec` holds) and decides what the connection may send and
    /// receive. The API must say the connection is of that kind:
    ///
    /// - a 422 that names `connection_type` in its `detail` or `code`, or in a
    ///   validation error's `loc` or `msg` -- never in the rest of the body,
    ///   which echoes the request -- and a created connection whose
    ///   `spec.connection_type` did not come back as asked, fail with
    ///   [`ThalovantError::UnsupportedConnectionType`]. The second is an
    ///   ordinary connection nobody asked for, so it is deleted first
    ///   (`DELETE` with `If-Match:` the answer's `etag`);
    /// - every other refusal is what it always is, usually
    ///   [`ThalovantError::ApiResponse`]; [`ThalovantError::api_refusal`]
    ///   tells a plan refusal, a hub already linked (with
    ///   [`ThalovantError::linked_client_id`]) and a token to sign in again
    ///   apart.
    ///
    /// [`BootstrapIdentityResult::operation`] tracks the hub admitting the
    /// connection, about ninety seconds; [`ControlPlane::wait_for_admission`]
    /// waits for it.
    pub async fn create_client_identity_of_type(
        &self,
        hub: Value,
        connection_type: &str,
        opts: BootstrapIdentityOptions,
    ) -> Result<BootstrapIdentityResult> {
        let connection_type = connection_type.trim();
        if connection_type.is_empty() {
            return Err(ThalovantError::Api(
                "connection type must not be blank".to_string(),
            ));
        }
        self.provision_client_identity(hub, opts, Some(connection_type))
            .await
    }

    async fn provision_client_identity(
        &self,
        hub: Value,
        opts: BootstrapIdentityOptions,
        connection_type: Option<&str>,
    ) -> Result<BootstrapIdentityResult> {
        if opts.name.trim().is_empty() {
            return Err(ThalovantError::Api("client name is required".to_string()));
        }
        let hub_id = hub
            .get("id")
            .and_then(json_string)
            .ok_or_else(|| ThalovantError::Api("hub resource is missing id".to_string()))?;
        let site_id = clean_site_id(opts.site_id.as_deref().unwrap_or(&opts.name));
        let api_key = new_secret();
        let password = new_secret();

        let mut spec = sanitize_caller_spec(&opts.spec);
        spec.entry("version".to_string())
            .or_insert_with(|| Value::String("1".to_string()));
        if let Some(connection_type) = connection_type {
            spec.insert("connection_type".to_string(), Value::from(connection_type));
        }
        spec.insert("apiKey".to_string(), Value::String(api_key.clone()));
        spec.insert("password".to_string(), Value::String(password.clone()));
        spec.insert("siteId".to_string(), Value::String(site_id.clone()));

        let mut payload = Map::from_iter([
            ("hub_id".to_string(), Value::String(hub_id)),
            ("name".to_string(), Value::String(opts.name.clone())),
            ("spec".to_string(), Value::Object(spec)),
            (
                "active".to_string(),
                Value::Bool(opts.active.unwrap_or(true)),
            ),
        ]);
        if let Some(owner_id) = opts.owner_id {
            payload.insert("owner_id".to_string(), Value::String(owner_id));
        }

        let key = opts
            .idempotency_key
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let created = self
            .request_flagged(
                "POST",
                "/v1/clients",
                Some(Value::Object(payload)),
                Some(single_header("Idempotency-Key", &key)?),
                true,
                "idempotent-replayed",
            )
            .await;
        let (client, header_replay) = match (created, connection_type) {
            (Ok(answer), _) => answer,
            // A kind the API refused for a reason of its own keeps that reason.
            (Err(error), Some(kind))
                if refuses_connection_type(&error)
                    && error.api_refusal() != Some(ApiRefusal::ConnectorsInvalid) =>
            {
                return Err(ThalovantError::UnsupportedConnectionType {
                    connection_type: kind.to_string(),
                    reason: format!(
                        "the Thalovant API cannot create one yet (HTTP {})",
                        error.status_code().unwrap_or(422)
                    ),
                    status_code: error.status_code(),
                    problem: error.api_problem().cloned().map(Box::new),
                });
            }
            (Err(error), _) => return Err(error),
        };
        if header_replay || has_replay_marker(&client) {
            return Err(ThalovantError::CredentialsNotReplayed {
                client: Box::new(scrub_client_secrets(&client)),
            });
        }
        if let Some(kind) = connection_type {
            self.require_connection_type(&client, kind).await?;
        }
        let protocols = HubProtocolSettings::from_value(&hub);
        let endpoints = HubDataPlaneEndpoints::from_hub(&hub);
        let preferred = if opts.preferred_protocols.is_empty() {
            DEFAULT_PROTOCOL_PREFERENCE
        } else {
            opts.preferred_protocols.as_slice()
        };
        let endpoint = select_data_plane_endpoint(&endpoints, &protocols, preferred);
        let default_master = default_master(&hub, &endpoints, endpoint.as_ref())?;
        let identity = if let Some(initial_identify) =
            client.get("initial_identify").and_then(Value::as_object)
        {
            let mut identity = initial_identify.clone();
            identity.insert(
                "data_plane_endpoints".to_string(),
                Value::Object(endpoints.as_map(false)),
            );
            identity.insert("protocols".to_string(), protocols.as_spec_value());
            Identity::from_value(Value::Object(identity))?
        } else {
            Identity {
                access_key: api_key,
                password,
                site_id,
                default_master,
                default_port: 443,
                default_path: String::new(),
                public_key: None,
                metadata: Map::new(),
                name: Some(opts.name),
                data_plane_endpoints: endpoints,
                protocols,
                mqtt: None,
            }
        };
        Ok(BootstrapIdentityResult {
            identity,
            hub,
            client,
            endpoint,
        })
    }

    /// Delete and refuse a connection the API did not make of the kind asked.
    async fn require_connection_type(&self, client: &Value, connection_type: &str) -> Result<()> {
        let echoed = client
            .get("spec")
            .and_then(|spec| spec.get("connection_type"))
            .and_then(Value::as_str);
        if echoed == Some(connection_type) {
            return Ok(());
        }
        let answered = echoed
            .map(|kind| format!("a `{kind}`"))
            .unwrap_or_else(|| "an untyped".to_string());
        let mut reason = format!("the Thalovant API made {answered} connection instead");
        if let Some(client_id) = client
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
        {
            let etag = client
                .get("etag")
                .and_then(Value::as_str)
                .filter(|etag| !etag.is_empty());
            if self.delete_client(client_id, etag).await.is_ok() {
                reason.push_str(", and it was deleted");
            } else {
                reason.push_str(&format!(
                    "; deleting it ({client_id}) failed, so remove it in the dashboard"
                ));
            }
        }
        Err(ThalovantError::UnsupportedConnectionType {
            connection_type: connection_type.to_string(),
            reason,
            status_code: None,
            problem: None,
        })
    }

    /// Fetch one client (a hub connection), with the `etag` a change needs.
    pub async fn get_client(&self, client_id: &str) -> Result<Value> {
        self.request(
            "GET",
            &format!("/v1/clients/{}", urlencoding::encode(client_id)),
            None,
            None,
            true,
        )
        .await
    }

    /// List the clients (hub connections) visible to the caller:
    /// `GET /v1/clients`, with the access token.
    ///
    /// Returns the API's answer as it is, like [`ControlPlane::list_hubs`]:
    /// the Python reference names none of its members. With `include_spec`
    /// it can hold connection settings, so do not log it whole.
    pub async fn list_clients(&self, opts: ClientListOptions) -> Result<Value> {
        let mut params = vec![format!("limit={}", opts.limit)];
        push_query_param(&mut params, "hub_id", opts.hub_id.as_deref());
        push_query_param(&mut params, "cursor", opts.cursor.as_deref());
        push_query_param(&mut params, "owner_id", opts.owner_id.as_deref());
        if !opts.include_spec {
            params.push("include_spec=false".to_string());
        }
        let path = format!("/v1/clients?{}", params.join("&"));
        self.request("GET", &path, None, None, true).await
    }

    /// Delete a client (a hub connection).
    ///
    /// The API wants the client's current `etag` as `If-Match`. Without one
    /// (`None`, or blank) this reads it first with [`ControlPlane::get_client`];
    /// when another writer changed the client in between (HTTP 412) it reads
    /// it once more and retries, once. A client that is already gone (HTTP
    /// 404, on the read or the delete) counts as deleted.
    pub async fn delete_client(&self, client_id: &str, etag: Option<&str>) -> Result<()> {
        let path = format!("/v1/clients/{}", urlencoding::encode(client_id));
        let mut etag = etag
            .filter(|etag| !etag.trim().is_empty())
            .map(str::to_string);
        let mut attempt = 0;
        loop {
            attempt += 1;
            let result = match etag.take() {
                Some(etag) => Ok(etag),
                None => self.get_client(client_id).await.and_then(|client| {
                    client
                        .get("etag")
                        .and_then(Value::as_str)
                        .filter(|etag| !etag.is_empty())
                        .map(str::to_string)
                        .ok_or_else(|| {
                            ThalovantError::Api("client resource is missing etag".to_string())
                        })
                }),
            };
            let result = match result {
                Ok(etag) => self
                    .request(
                        "DELETE",
                        &path,
                        None,
                        Some(single_header("If-Match", &etag)?),
                        true,
                    )
                    .await
                    .map(|_| ()),
                Err(error) => Err(error),
            };
            match result {
                Ok(()) => return Ok(()),
                Err(error) if error.status_code() == Some(404) => return Ok(()),
                Err(error) if error.status_code() == Some(412) && attempt < 2 => continue,
                Err(error) => return Err(error),
            }
        }
    }

    /// Wait until a hub has admitted a new connection, about ninety seconds
    /// after it was created.
    ///
    /// `operation` is [`BootstrapIdentityResult::operation`]. This polls
    /// `GET /v1/operations/{id}` every `poll_interval`
    /// ([`DEFAULT_OPERATION_POLL_INTERVAL`]) for up to `timeout`
    /// ([`DEFAULT_ADMISSION_TIMEOUT`]):
    ///
    /// - `ready` returns; so does no operation at all, and one the API no
    ///   longer tracks (HTTP 404), at once;
    /// - `failed` and `timed_out` fail with [`ThalovantError::AdmissionFailed`]
    ///   carrying the operation's `error_code` and no status;
    /// - a 401 or 403 is the token, not the connection: it is returned as the
    ///   [`ThalovantError::ApiResponse`] it is ([`ThalovantError::api_refusal`]
    ///   says `Auth`), never a failed admission;
    /// - any other refusal of the wait itself is
    ///   [`ThalovantError::AdmissionFailed`] with no `error_code`, keeping its
    ///   status and problem ([`ThalovantError::api_code`],
    ///   [`ThalovantError::api_detail`]);
    /// - a 5xx is ridden out, and so is a 429: the next poll waits the
    ///   problem's `retry_after_seconds` (at its top, or inside a `detail`
    ///   object), else the `Retry-After` header, else `RateLimit-Reset`, or
    ///   `poll_interval` when that is longer; a 429 asking for longer than is
    ///   left is [`ThalovantError::AdmissionTimeout`] at once;
    /// - when `timeout` passes first -- every read is bounded by it --
    ///   [`ThalovantError::AdmissionTimeout`], which is both a connection
    ///   error and a timeout: the hub may still admit the connection later.
    ///
    /// An operation whose `links.self` is an absolute URL on another origin
    /// than this control plane's -- scheme, host and port, with default ports
    /// spelled out -- fails with [`ThalovantError::Api`] and is never
    /// fetched, because the token goes nowhere else. An API out of reach
    /// (the [`ThalovantError::Api`] that
    /// [`ThalovantError::is_api_unreachable`] is true for) is returned as it
    /// is, and so is any other error that is not an answer from the API,
    /// such as no token.
    pub async fn wait_for_admission(
        &self,
        operation: Option<&OperationResource>,
        timeout: Duration,
        poll_interval: Duration,
    ) -> Result<()> {
        let Some(operation) = operation else {
            return Ok(());
        };
        if poll_interval.is_zero() {
            return Err(ThalovantError::Api(
                "the admission poll interval must be positive".into(),
            ));
        }
        let link = operation
            .links
            .get("self")
            .and_then(Option::as_deref)
            .map(str::trim)
            .unwrap_or_default();
        let lowered = link.to_ascii_lowercase();
        if lowered.starts_with("http://") || lowered.starts_with("https://") {
            let same_origin = match (url::Url::parse(link), url::Url::parse(&self.api_url)) {
                (Ok(link), Ok(api)) => link.origin() == api.origin(),
                _ => false,
            };
            if !same_origin {
                return Err(ThalovantError::Api(
                    "the admission operation points outside the Thalovant API, so it was not fetched"
                        .into(),
                ));
            }
        }
        let operation_id = Some(operation.id.trim())
            .filter(|id| !id.is_empty())
            .or_else(|| operation_id_from_link(link))
            .ok_or_else(|| ThalovantError::Api("an operation needs an id to wait on".into()))?
            .to_string();
        let path = format!("/v1/operations/{}", urlencoding::encode(&operation_id));
        let deadline = tokio::time::Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| ThalovantError::Api("the admission timeout is too large".into()))?;
        let timed_out = || ThalovantError::AdmissionTimeout { timeout };
        loop {
            let mut wait = poll_interval;
            // Every read is bounded by what is left of the wait: a read the
            // API is slow to answer must not carry the wait past it.
            let (polled, asked) =
                tokio::time::timeout_at(deadline, self.get_with_retry_after(&path))
                    .await
                    .map_err(|_| timed_out())?;
            match polled {
                Ok(current) => match current.get("status").and_then(Value::as_str) {
                    Some("ready") => return Ok(()),
                    Some(status @ ("failed" | "timed_out")) => {
                        let error_code = current
                            .get("error_code")
                            .and_then(Value::as_str)
                            .filter(|code| !code.is_empty())
                            .map(str::to_string);
                        let said = current
                            .get("error_message")
                            .and_then(Value::as_str)
                            .map(one_bounded_line)
                            .filter(|message| !message.is_empty())
                            .or_else(|| error_code.clone())
                            .unwrap_or_else(|| "no detail".to_string());
                        return Err(ThalovantError::AdmissionFailed {
                            error_code,
                            reason: format!(
                                "the hub could not admit the connection: operation {operation_id} ended {status}: {said}"
                            ),
                            status_code: None,
                            problem: None,
                        });
                    }
                    // requested, committed, applied: keep polling.
                    _ => {}
                },
                Err(error) => match error.status_code() {
                    Some(404) => return Ok(()),
                    // The token, not the connection: signing in again fixes
                    // it, so it is the API's own answer, unchanged.
                    Some(401 | 403) => return Err(error),
                    Some(429) => {
                        // A Free plan allows 60 requests a minute, and a wait
                        // must not end over one of them: wait what the API
                        // asks, never less than the poll interval.
                        wait = poll_interval.max(asked.unwrap_or_default());
                        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                        if wait > left {
                            // Waiting it out would only end in the same
                            // timeout, later.
                            return Err(timed_out());
                        }
                    }
                    Some(status) if status >= 500 => {}
                    Some(status) => {
                        return Err(ThalovantError::AdmissionFailed {
                            error_code: None,
                            reason: format!(
                                "the API refused the wait for the connection's admission (HTTP {status})"
                            ),
                            status_code: Some(status),
                            problem: error.api_problem().cloned().map(Box::new),
                        })
                    }
                    // Not an answer from the API -- it is out of reach, or no
                    // request could be made: as it is, never a failed admission.
                    None => return Err(error),
                },
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(timed_out());
            }
            tokio::time::sleep(wait.min(deadline - now)).await;
        }
    }

    pub fn require_runtime_protocol(
        &self,
        result: &BootstrapIdentityResult,
        protocol: HubProtocol,
    ) -> Result<SelectedHubEndpoint> {
        if protocol == HubProtocol::Mqtt && result.identity.mqtt.is_none() {
            return Err(ThalovantError::UnsupportedProtocol(
                "MQTT is enabled, but the API did not return client-scoped MQTT broker credentials"
                    .to_string(),
            ));
        }
        let endpoint = result.identity.endpoint_for(protocol).ok_or_else(|| {
            ThalovantError::UnsupportedProtocol(format!(
                "this hub does not expose a {protocol:?} endpoint for the SDK runtime"
            ))
        })?;
        Ok(SelectedHubEndpoint { protocol, endpoint })
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        headers: Option<HeaderMap>,
        auth: bool,
    ) -> Result<Value> {
        let (status, body, header_wait) = self
            .send_request_full(method, path, body, headers, auth)
            .await?;
        answer_value(status, &body).map_err(|error| error.with_header_wait(header_wait))
    }

    /// [`request`](Self::request), and whether the answer carried the response
    /// header `Idempotency-Replayed: true` (any case; anything else is no).
    async fn request_replayed(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        headers: Option<HeaderMap>,
        auth: bool,
    ) -> Result<(Value, bool)> {
        self.request_flagged(method, path, body, headers, auth, "idempotency-replayed")
            .await
    }

    /// [`request`](Self::request), and whether the answer carried the response
    /// header `flag` (a lowercase name) as `true` (any case; anything else is
    /// no).
    async fn request_flagged(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        headers: Option<HeaderMap>,
        auth: bool,
        flag: &str,
    ) -> Result<(Value, bool)> {
        let response = self.send(method, path, body, headers, auth).await?;
        let status = response.status();
        let header_wait = header_retry_after(response.headers());
        let replayed = response
            .headers()
            .get(flag)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("true"));
        let body = if status.is_success() {
            response.text().await.map_err(unreachable)?
        } else {
            error_body(response).await
        };
        let value =
            answer_value(status, &body).map_err(|error| error.with_header_wait(header_wait))?;
        Ok((value, replayed))
    }

    /// An authenticated GET, and how long a refusal of it asked the caller to
    /// wait: the problem's `retry_after_seconds` (at its top or inside a
    /// `detail` object), else the `Retry-After` header, else
    /// `RateLimit-Reset`. The API's own rate limiter answers a 429 in plain
    /// text with only the `RateLimit-*` headers, so the headers are the only
    /// place that says it.
    async fn get_with_retry_after(&self, path: &str) -> (Result<Value>, Option<Duration>) {
        match self.send_request_with_wait(path).await {
            Err(error) => (Err(error), None),
            Ok((status, body, header_wait)) => {
                let answer = answer_value(status, &body)
                    .map_err(|error| error.with_header_wait(header_wait));
                // The error's own wait; a plain-text answer has no problem to
                // carry the header, so the header is read here as well.
                let wait = answer
                    .as_ref()
                    .err()
                    .and_then(|error| error.retry_after().or(header_wait));
                (answer, wait)
            }
        }
    }

    async fn send_request_with_wait(
        &self,
        path: &str,
    ) -> Result<(reqwest::StatusCode, String, Option<Duration>)> {
        self.send_request_full("GET", path, None, None, true).await
    }

    async fn send_request_full(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        headers: Option<HeaderMap>,
        auth: bool,
    ) -> Result<(reqwest::StatusCode, String, Option<Duration>)> {
        let response = self.send(method, path, body, headers, auth).await?;
        let status = response.status();
        let header_wait = header_retry_after(response.headers());
        let body = if status.is_success() {
            response.text().await.map_err(unreachable)?
        } else {
            error_body(response).await
        };
        Ok((status, body, header_wait))
    }

    /// An authenticated GET whose answer is bytes, not JSON: the body and
    /// its `Content-Type`, or the error a failure status is, read from its
    /// Problem+JSON body like any other. Neither body is read past `max`
    /// bytes: by its `Content-Length` before any of it is read, else as soon
    /// as the bytes read pass `max`. A longer success body is refused with
    /// [`ThalovantError::Api`]; a longer failure body is the
    /// [`ThalovantError::ApiResponse`] its status is, with no problem.
    async fn request_bytes(
        &self,
        path: &str,
        accept: &str,
        max: usize,
    ) -> Result<(Vec<u8>, Option<String>)> {
        let mut headers = HeaderMap::new();
        headers.insert(
            ACCEPT,
            HeaderValue::from_str(accept).map_err(|err| ThalovantError::Api(err.to_string()))?,
        );
        let mut response = self.send("GET", path, None, Some(headers), true).await?;
        let status = response.status();
        if !status.is_success() {
            let header_wait = header_retry_after(response.headers());
            // A body that cannot be read, or is too long, is no body: the
            // status still says what the refusal was.
            let body = read_at_most(&mut response, max)
                .await
                .ok()
                .flatten()
                .unwrap_or_default();
            return Err(
                api_response_error(status, &error_text(&body)).with_header_wait(header_wait)
            );
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let content = read_at_most(&mut response, max)
            .await?
            .ok_or_else(|| ThalovantError::Api(format!("the answer is larger than {max} bytes")))?;
        Ok((content, content_type))
    }

    /// Send one control-plane request and return its response, refusing a
    /// redirect.
    async fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        headers: Option<HeaderMap>,
        auth: bool,
    ) -> Result<reqwest::Response> {
        let url = format!("{}{}", self.api_url, path.trim_start_matches('/'));
        let url = validate_control_request_url(&url, auth || body.is_some())?;
        // Every request, and the token on it, stays on the API's origin
        // (scheme, host, port). A path is appended to the API's address, so
        // it cannot name another today; this keeps it so whatever builds it.
        let home = url::Url::parse(&self.api_url).map(|api| api.origin());
        if home.ok().as_ref() != Some(&url.origin()) {
            return Err(ThalovantError::Api(
                "refusing a request off the Thalovant API's origin".into(),
            ));
        }
        let mut request_headers = HeaderMap::new();
        request_headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        request_headers.insert(
            USER_AGENT,
            HeaderValue::from_str(&self.user_agent)
                .map_err(|err| ThalovantError::Api(err.to_string()))?,
        );
        if body.is_some() {
            request_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }
        if let Some(headers) = headers {
            request_headers.extend(headers);
        }
        if auth {
            let token = self
                .access_token
                .as_ref()
                .ok_or_else(|| ThalovantError::Api("missing access token".to_string()))?;
            request_headers.insert(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {token}"))
                    .map_err(|err| ThalovantError::Api(err.to_string()))?,
            );
        }
        let method = method
            .parse::<reqwest::Method>()
            .map_err(|err| ThalovantError::Api(err.to_string()))?;
        let mut request = self
            .http_client
            .request(method, url)
            .headers(request_headers);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.map_err(unreachable)?;
        let status = response.status();
        if status.is_redirection() {
            return Err(ThalovantError::ApiResponse {
                status_code: status.as_u16(),
                detail: "control-plane redirects are refused; configure the final API URL".into(),
                problem: None,
            });
        }
        Ok(response)
    }
}

/// The body of a failure answer as text: UTF-8 whatever the Content-Type
/// says, since the API sends `application/problem+json` with no charset and
/// every SDK has to read the same body the same way; a leading byte-order
/// mark dropped.
async fn error_body(response: reqwest::Response) -> String {
    error_text(&response.bytes().await.unwrap_or_default())
}

/// A failure body's bytes as the text [`error_body`] reads.
fn error_text(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    text.strip_prefix('\u{feff}').unwrap_or(&text).to_string()
}

/// A response's body, or `None` when it is longer than `max` bytes: refused
/// by its `Content-Length` before any of it is read, else as soon as the
/// bytes read pass `max`.
async fn read_at_most(response: &mut reqwest::Response, max: usize) -> Result<Option<Vec<u8>>> {
    // A length that does not fit a usize is longer than any `max`.
    let announced = usize::try_from(response.content_length().unwrap_or(0)).unwrap_or(usize::MAX);
    if announced > max {
        return Ok(None);
    }
    let mut content = Vec::with_capacity(announced);
    while let Some(chunk) = response.chunk().await.map_err(unreachable)? {
        if content.len() + chunk.len() > max {
            return Ok(None);
        }
        content.extend_from_slice(&chunk);
    }
    Ok(Some(content))
}

/// The error for a request the API never answered: an
/// [`ThalovantError::Api`] that [`ThalovantError::is_api_unreachable`] is
/// true for, with the request URL stripped, since an error chain can carry
/// it. A request that could not even be formed is a plain
/// [`ThalovantError::Api`]: trying again will not help it.
fn unreachable(error: reqwest::Error) -> ThalovantError {
    let builder = error.is_builder();
    let message = error.without_url().to_string();
    if builder {
        ThalovantError::Api(message)
    } else {
        ThalovantError::api_unreachable(message)
    }
}

/// A successful answer's body as JSON (`Null` when empty), or the error an
/// unsuccessful one is.
fn answer_value(status: reqwest::StatusCode, body: &str) -> Result<Value> {
    if !status.is_success() {
        return Err(api_response_error(status, body));
    }
    if body.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str::<Value>(body).map_err(|_| ThalovantError::ApiResponse {
        status_code: status.as_u16(),
        detail: "invalid JSON response".into(),
        problem: None,
    })
}

/// `Retry-After` in whole seconds, else `RateLimit-Reset` (seconds until the
/// window resets). An HTTP-date `Retry-After` is not read.
fn header_retry_after(headers: &HeaderMap) -> Option<Duration> {
    ["retry-after", "ratelimit-reset"]
        .into_iter()
        .find_map(|name| {
            let value = headers.get(name)?.to_str().ok()?.trim();
            (!value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| value.parse::<u64>().ok())
                .flatten()
                .map(Duration::from_secs)
        })
}

fn validate_control_request_url(raw: &str, sensitive: bool) -> Result<url::Url> {
    let url = url::Url::parse(raw)
        .map_err(|_| ThalovantError::Api("invalid control-plane API URL".into()))?;
    if url_has_userinfo(raw) || !url.username().is_empty() || url.password().is_some() {
        return Err(ThalovantError::Api(
            "control-plane API URLs cannot contain credentials".into(),
        ));
    }
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if !matches!(url.scheme(), "https" | "http")
        || (sensitive && url.scheme() != "https" && !loopback)
    {
        return Err(ThalovantError::Api(
            "authenticated control-plane requests and request bodies require HTTPS; HTTP is allowed only on localhost, 127.0.0.1 or [::1] for development".into(),
        ));
    }
    Ok(url)
}

impl Default for ControlPlane {
    fn default() -> Self {
        Self::new(DEFAULT_CONTROL_API_URL, None)
    }
}

impl BootstrapIdentityResult {
    pub fn selected_protocol(&self) -> Option<HubProtocol> {
        self.endpoint.as_ref().map(|endpoint| endpoint.protocol)
    }

    /// The new client's id.
    pub fn client_id(&self) -> Option<&str> {
        self.client
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
    }

    /// The connection type the API recorded for the client
    /// (`spec.connection_type`), such as `home_assistant`.
    pub fn connection_type(&self) -> Option<&str> {
        self.client
            .get("spec")
            .and_then(|spec| spec.get("connection_type"))
            .and_then(Value::as_str)
    }

    /// Whether the API answered from an earlier create with the same
    /// `Idempotency-Key` (a `replay` object in the answer). A replay carries no
    /// credentials, so [`ControlPlane::create_client_identity`] fails with
    /// [`ThalovantError::CredentialsNotReplayed`] instead of returning one:
    /// this is `false` on a result you hold.
    pub fn replayed(&self) -> bool {
        has_replay_marker(&self.client)
    }

    /// What a new link will serve: `devices` (`id`, `name`, `connection_type`,
    /// `active`), `count` and `warning`. Present for a `home_assistant` or
    /// `connector` link: the same account's devices on the same hub, and
    /// nobody else's. `None` for any other kind, and from an API that does not
    /// say.
    pub fn serves(&self) -> Option<&Map<String, Value>> {
        self.client.get("serves").and_then(Value::as_object)
    }

    /// The warning in [`BootstrapIdentityResult::serves`]: this link will
    /// serve none of the account's devices. `None` when there is none.
    pub fn serves_warning(&self) -> Option<&str> {
        self.serves()?
            .get("warning")
            .and_then(Value::as_str)
            .filter(|warning| !warning.is_empty())
    }

    /// The operation that carries the new client to its hub, when the API
    /// returned one; [`ControlPlane::wait_for_admission`] waits for it.
    pub fn operation(&self) -> Option<OperationResource> {
        self.client
            .get("operation")
            .filter(|operation| operation.is_object())
            .and_then(|operation| serde_json::from_value(operation.clone()).ok())
    }

    pub fn as_value(&self, include_secrets: bool) -> Value {
        let mut identity = Map::from_iter([
            (
                "site_id".to_string(),
                Value::String(self.identity.site_id.clone()),
            ),
            (
                "default_master".to_string(),
                Value::String(self.identity.default_master.clone()),
            ),
            (
                "default_port".to_string(),
                Value::from(self.identity.default_port),
            ),
            (
                "default_path".to_string(),
                Value::String(self.identity.default_path.clone()),
            ),
        ]);
        let endpoints = self.identity.data_plane_endpoints.as_map(!include_secrets);
        if !endpoints.is_empty() {
            identity.insert("data_plane_endpoints".to_string(), Value::Object(endpoints));
        }
        if !self.identity.metadata.is_empty() {
            // Metadata is arbitrary caller data that may carry secret-keyed
            // entries; redact them in the non-secret view, keep them otherwise.
            identity.insert(
                "metadata".to_string(),
                Value::Object(if include_secrets {
                    self.identity.metadata.clone()
                } else {
                    crate::redact::redact_map(&self.identity.metadata)
                }),
            );
        }
        if include_secrets {
            identity.insert(
                "access_key".to_string(),
                Value::String(self.identity.access_key.clone()),
            );
            identity.insert(
                "password".to_string(),
                Value::String(self.identity.password.clone()),
            );
        }
        if let Some(mqtt) = self.identity.mqtt.as_ref() {
            identity.insert("mqtt".to_string(), mqtt.as_value(include_secrets));
        }
        // The hub and (especially) client resources carry the credentials minted
        // by `POST /v1/clients` (apiKey/password/cryptoKey). Gate their secret
        // subkeys behind `include_secrets`, exactly like the identity block above.
        let (hub, client) = if include_secrets {
            (self.hub.clone(), self.client.clone())
        } else {
            (
                crate::redact::redact_value(&self.hub),
                crate::redact::redact_value(&self.client),
            )
        };
        json!({
            "identity": identity,
            "hub": hub,
            "client": client,
            "selected_protocol": self.selected_protocol(),
            "selected_endpoint": self.endpoint.as_ref().map(|endpoint| {
                // The endpoint can be written `user:pass@host`; only
                // `include_secrets` keeps that.
                if include_secrets {
                    endpoint.endpoint.clone()
                } else {
                    crate::protocols::redact_endpoint_credentials(&endpoint.endpoint)
                }
            }),
        })
    }
}

/// Build a one-entry header map, failing on a value HTTP cannot carry.
fn single_header(name: &'static str, value: &str) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    headers.insert(
        name,
        HeaderValue::from_str(value).map_err(|err| ThalovantError::Api(err.to_string()))?,
    );
    Ok(headers)
}

/// Build a release-apply body, omitting the options the caller left unset.
fn release_payload(opts: ReleaseOptions) -> Value {
    let mut body = Map::new();
    if let Some(channel) = opts.channel {
        body.insert("channel".to_string(), Value::String(channel));
    }
    if let Some(mode) = opts.mode {
        body.insert("mode".to_string(), Value::String(mode));
    }
    if let Some(version) = opts.version {
        body.insert("version".to_string(), Value::String(version));
    }
    if let Some(images) = opts.images {
        body.insert(
            "images".to_string(),
            Value::Object(
                images
                    .into_iter()
                    .map(|(key, value)| (key, Value::String(value)))
                    .collect(),
            ),
        );
    }
    if let Some(reason) = opts.reason {
        body.insert("reason".to_string(), Value::String(reason));
    }
    Value::Object(body)
}

fn required_device_field(raw: &Map<String, Value>, key: &str) -> Result<String> {
    raw.get(key).and_then(json_string).ok_or_else(|| {
        ThalovantError::Api(format!(
            "device authorization response did not include {key}"
        ))
    })
}

/// Best-effort attempt to open `url` in the local browser. Failure to launch a
/// browser is never fatal; the plain verification prompt already covers it.
fn open_url_in_browser(url: &str) {
    let Some((command, arguments)) = browser_command(url, std::env::consts::OS) else {
        return;
    };
    if let Ok(mut child) = std::process::Command::new(command)
        .args(arguments)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        // Reap a short-lived opener without delaying device authorization.
        let _ = std::thread::Builder::new()
            .name("thalovant-browser".into())
            .spawn(move || {
                let _ = child.wait();
            });
    }
}

fn url_has_userinfo(raw: &str) -> bool {
    raw.split_once("://").is_some_and(|(_, tail)| {
        tail.split(['/', '?', '#'])
            .next()
            .is_some_and(|authority| authority.contains('@'))
    })
}

fn browser_command(raw: &str, os: &str) -> Option<(&'static str, Vec<String>)> {
    if raw
        .chars()
        .any(|character| character.is_control() || character.is_whitespace())
    {
        return None;
    }
    if url_has_userinfo(raw) {
        return None;
    }
    let url = url::Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "https" | "http")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    // Never route an API-provided URI through a shell or accept an executable
    // path/custom scheme as a browser destination.
    Some(match os {
        "windows" => (
            "rundll32.exe",
            vec!["url.dll,FileProtocolHandler".into(), url.to_string()],
        ),
        "macos" => ("open", vec![url.to_string()]),
        _ => ("xdg-open", vec![url.to_string()]),
    })
}

fn new_secret() -> String {
    let mut raw = [0_u8; 32];
    SysRng
        .try_fill_bytes(&mut raw)
        .expect("the operating system random source failed");
    general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

fn clean_site_id(value: &str) -> String {
    let cleaned = value
        .trim()
        .replace('_', "-")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("-");
    if cleaned.is_empty() {
        "thalovant-client".to_string()
    } else {
        cleaned
    }
}

fn default_master(
    hub: &Value,
    endpoints: &HubDataPlaneEndpoints,
    selected: Option<&SelectedHubEndpoint>,
) -> Result<String> {
    if let Some(https) = endpoints.https.as_deref() {
        return Ok(strip_endpoint_path(https));
    }
    if let Some(domain) = hub.get("domain").and_then(json_string) {
        if let Some(endpoint) = endpoint_from_domain(&domain, HubProtocol::Https) {
            return Ok(endpoint);
        }
    }
    if let Some(selected) = selected {
        return Ok(strip_endpoint_path(&selected.endpoint));
    }
    Err(ThalovantError::Api(
        "hub resource does not expose a usable data-plane endpoint".to_string(),
    ))
}

fn strip_endpoint_path(endpoint: &str) -> String {
    let Ok(mut url) = reqwest::Url::parse(endpoint) else {
        return endpoint.trim_end_matches('/').to_string();
    };
    url.set_path("");
    url.set_query(None);
    url.set_fragment(None);
    url.as_str().trim_end_matches('/').to_string()
}

fn normalize_control_api_url(api_url: String) -> String {
    let mut normalized = api_url.trim().trim_end_matches('/').to_string();
    if normalized.is_empty() {
        normalized = DEFAULT_CONTROL_API_URL.to_string();
    }
    if normalized.ends_with("/v1") {
        normalized.truncate(normalized.len() - 3);
    }
    format!("{}/", normalized.trim_end_matches('/'))
}

fn push_query_param(params: &mut Vec<String>, key: &str, value: Option<&str>) {
    if let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) {
        params.push(format!("{}={}", key, urlencoding::encode(value)));
    }
}

/// An `access_token` field, accepted only as a trimmed, non-empty JSON string.
///
/// `json_string` renders a number or an object through `to_string()`, so a
/// malformed response could be stored and reported as success, leaving a
/// bearer token no request can use. Every grant reads the field through here.
fn access_token_value(token: &Value) -> Option<String> {
    token
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// A token response's `token_id`, when it is a non-empty string.
fn token_id_value(token: &Value) -> Option<String> {
    token
        .get("token_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// Whether a create's answer says it is an earlier request's: a `replay`
/// object whose `code` is `idempotent_replay`.
fn has_replay_marker(client: &Value) -> bool {
    client
        .get("replay")
        .and_then(|marker| marker.get("code"))
        .and_then(Value::as_str)
        == Some(connection_problem_code::IDEMPOTENT_REPLAY)
}

/// Whether an object key names a credential a replayed resource must not keep.
fn is_client_secret_key(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .flat_map(char::to_lowercase)
        .collect();
    matches!(
        normalized.as_str(),
        "initialidentify" | "initialidentifytoken"
    ) || crate::redact::is_secret_key(key)
}

/// A copy of a client resource without anything that carries a credential:
/// `initial_identify`, `initial_identify_token`, and `apiKey`, `password` and
/// `cryptoKey` (in any spelling) wherever they appear. Reference keys such as
/// `apiKeyRef` stay: they point at stored secrets and hold none.
fn scrub_client_secrets(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(key, _)| !is_client_secret_key(key))
                .map(|(key, item)| (key.clone(), scrub_client_secrets(item)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(scrub_client_secrets).collect()),
        other => other.clone(),
    }
}

/// A 422 whose problem is about `connection_type`.
///
/// Read from the problem's `detail` and `code`, and from each validation
/// error's `loc` and `msg` (under `errors`, or under `detail` when that is a
/// list) -- never from the rest of the body. A validation error echoes what
/// was sent as `input`, and the request always carries
/// `spec.connection_type`, so a 422 about any other field would otherwise
/// read as "this kind is not supported".
fn refuses_connection_type(error: &ThalovantError) -> bool {
    if error.status_code() != Some(422) {
        return false;
    }
    let mut said: Vec<String> = [error.api_detail(), error.api_code()]
        .into_iter()
        .flatten()
        .map(str::to_string)
        .collect();
    if let Some(problem) = error.api_problem() {
        let entries = ["errors", "detail"]
            .into_iter()
            .filter_map(|key| problem.get(key).and_then(Value::as_array))
            .flatten()
            .filter_map(Value::as_object);
        for entry in entries {
            match entry.get("loc") {
                Some(Value::Array(parts)) => said.push(
                    parts
                        .iter()
                        .map(|part| match part {
                            Value::String(text) => text.clone(),
                            other => other.to_string(),
                        })
                        .collect::<Vec<_>>()
                        .join("."),
                ),
                Some(Value::String(location)) => said.push(location.clone()),
                _ => {}
            }
            if let Some(message) = entry.get("msg").and_then(Value::as_str) {
                said.push(message.to_string());
            }
        }
    }
    said.iter()
        .any(|text| text.contains("connection_type") || text.contains("connectionType"))
}

/// The id at the end of an operation's `links.self`.
fn operation_id_from_link(link: &str) -> Option<&str> {
    let (_, tail) = link.rsplit_once("/v1/operations/")?;
    let id = tail.split(['?', '#']).next().unwrap_or_default();
    Some(id.trim_matches('/')).filter(|id| !id.is_empty())
}

/// Text from the API as one line, whitespace collapsed and cut at 200
/// characters.
fn one_bounded_line(text: &str) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() > 200 {
        format!("{}...", collapsed.chars().take(200).collect::<String>())
    } else {
        collapsed
    }
}

fn json_string(value: &Value) -> Option<String> {
    match value {
        Value::String(raw) => {
            let normalized = raw.trim();
            (!normalized.is_empty()).then(|| normalized.to_string())
        }
        Value::Null => None,
        other => Some(other.to_string().trim_matches('"').to_string()),
    }
}

/// Reduce a raw HTTP response body to a short detail that is safe to embed in an
/// error message. Unstructured bodies are omitted; JSON objects have their
/// secret-keyed fields redacted
/// (the `POST /v1/clients`, `/v1/auth/token`, and `/v1/auth/device/token` routes
/// are *sent* credentials that an error response may echo); whitespace is then
/// collapsed and the result is length-bounded so a large or multi-line body
/// never lands verbatim in `last_error`, logs, or a bug report.
///
/// Every failure now goes through [`api_response_error`], which builds the
/// same line; this is the line alone, for the tests that pin it.
#[cfg(test)]
fn server_error_detail(body: &str) -> String {
    error_display_line(serde_json::from_str::<Value>(body).ok().as_ref())
}

/// The error for a response the API answered with a failure status.
///
/// The body is parsed once. When it is a JSON object it rides on the error
/// whole, as `problem`, where its `code` and its unshortened `detail` are read;
/// the display line is the bounded, redacted one it always was.
fn api_response_error(status: reqwest::StatusCode, body: &str) -> ThalovantError {
    let parsed = serde_json::from_str::<Value>(body).ok();
    let detail = error_display_line(parsed.as_ref());
    let problem = match parsed {
        Some(Value::Object(map)) => Some(Box::new(ApiProblem::from(map))),
        _ => None,
    };
    ThalovantError::ApiResponse {
        status_code: status.as_u16(),
        detail,
        problem,
    }
}

/// `error` without any `input` or `ctx` member in its problem, at any depth,
/// and its display line made again from what is left.
///
/// Every intercom route's error goes through this: an intercom request
/// carries words a person wrote (an announcement's text, a room or a group),
/// and those are the members a validation error repeats them in. The API
/// leaves them out of an intercom 422 already; this keeps an error handler
/// that one day echoes the request from putting them on the caller's error.
/// A failed wait keeps its accepted announcement and has its source cleaned
/// the same way.
fn without_echoes(error: ThalovantError) -> ThalovantError {
    match error {
        ThalovantError::ApiResponse {
            status_code,
            problem: Some(problem),
            ..
        } => {
            let problem = problem.without_echoes();
            ThalovantError::ApiResponse {
                status_code,
                detail: error_display_line(Some(&Value::Object(problem.as_map().clone()))),
                problem: Some(Box::new(problem)),
            }
        }
        ThalovantError::AnnouncementWaitFailed {
            announcement,
            source,
        } => ThalovantError::AnnouncementWaitFailed {
            announcement,
            source: Box::new(without_echoes(*source)),
        },
        other => other,
    }
}

/// `server_error_detail` for a body already parsed (`None` when it was not
/// JSON).
fn error_display_line(parsed: Option<&Value>) -> String {
    let rendered = match parsed {
        // Never an echoed validation input, whatever its key or shape.
        Some(Value::Object(map)) => Value::Object(crate::redact::redact_map(
            &crate::redact::omit_echoed_inputs(map),
        ))
        .to_string(),
        _ => "(server error response omitted)".to_string(),
    };
    let collapsed = rendered.split_whitespace().collect::<Vec<_>>().join(" ");
    const MAX_DETAIL: usize = 200;
    if collapsed.chars().count() > MAX_DETAIL {
        let truncated: String = collapsed.chars().take(MAX_DETAIL).collect();
        format!("{truncated}...")
    } else {
        collapsed
    }
}

/// A caller-supplied client spec with the legacy crypto key removed.
///
/// `opts.spec` is passed straight through into the `POST /v1/clients` body, and
/// the error redaction covers only the secrets minted here -- so a legacy value
/// a caller left in could be echoed back inside an `Api` error. v3 issues no
/// crypto key, so both spellings are dropped.
fn sanitize_caller_spec(spec: &Map<String, Value>) -> Map<String, Value> {
    let mut sanitized = spec.clone();
    sanitized.remove("cryptoKey");
    sanitized.remove("crypto_key");
    sanitized
}

fn validate_config_numbers(value: &Value) -> Result<()> {
    match value {
        Value::Number(number) if number.is_f64() => {
            if number
                .as_f64()
                .is_some_and(|v| !v.is_finite() || v.abs() > 9_007_199_254_740_991.0)
            {
                return Err(ThalovantError::Api(
                    "safe configuration merge refuses floating-point values outside the exact integer range; use native integers or string identifiers".into(),
                ));
            }
        }
        Value::Array(values) => {
            for value in values {
                validate_config_numbers(value)?;
            }
        }
        Value::Object(values) => {
            for value in values.values() {
                validate_config_numbers(value)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn merge_runtime_config(base: &Value, delta: &Value) -> Value {
    match (base.as_object(), delta.as_object()) {
        (Some(base), Some(delta)) => {
            let mut result = base.clone();
            for (key, value) in delta {
                result.insert(
                    key.clone(),
                    base.get(key)
                        .map(|old| merge_runtime_config(old, value))
                        .unwrap_or_else(|| value.clone()),
                );
            }
            Value::Object(result)
        }
        _ => delta.clone(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_a_real_string_is_an_access_token() {
        // json_string renders a number or an object through to_string(), so
        // these used to be stored and reported as a successful sign-in --
        // leaving a bearer token no request can use.
        for body in [
            serde_json::json!({"access_token": 12345}),
            serde_json::json!({"access_token": {"token": "x"}}),
            serde_json::json!({"access_token": ["x"]}),
            serde_json::json!({"access_token": "   "}),
            serde_json::json!({"access_token": ""}),
            serde_json::json!({"access_token": null}),
            serde_json::json!({}),
        ] {
            assert!(super::access_token_value(&body).is_none(), "{body}");
        }
        assert_eq!(
            super::access_token_value(&serde_json::json!({"access_token": "  abc  "})),
            Some("abc".to_string()),
        );
    }

    use super::*;

    #[test]
    fn browser_launch_accepts_only_web_urls_and_never_uses_a_shell() {
        for os in ["windows", "macos", "linux"] {
            for raw in [
                "cmd.exe",
                "--help",
                "file:///tmp/program",
                "javascript:alert(1)",
                "https://user:password@example.invalid",
                "https://@example.invalid",
                "https://",
                "https://example.invalid/\ncommand",
                "https://example.invalid/ bad",
            ] {
                assert!(browser_command(raw, os).is_none());
            }
            let raw = "https://example.invalid/activate?code=abc&other=one;two";
            let (command, args) = browser_command(raw, os).unwrap();
            assert!(!["cmd", "cmd.exe", "sh", "bash", "powershell"].contains(&command));
            assert_eq!(args.last().unwrap(), raw);
            assert_eq!(args.len(), if os == "windows" { 2 } else { 1 });
        }
    }

    #[tokio::test]
    async fn invalid_device_urls_fail_before_prompt_browser_or_poll() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for field in ["verification_uri", "verification_uri_complete"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let mut grant = json!({"device_code":Uuid::new_v4().to_string(),"user_code":"test",
                "verification_uri":"https://example.invalid/activate", "verification_uri_complete":"https://example.invalid/activate?code=test"});
            grant[field] = "file:///tmp/program".into();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buffer = [0; 8192];
                assert!(stream.read(&mut buffer).await.unwrap() > 0);
                let body = grant.to_string();
                stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
                stream.shutdown().await.unwrap();
                assert!(
                    tokio::time::timeout(Duration::from_millis(50), listener.accept())
                        .await
                        .is_err()
                );
            });
            let error = ControlPlane::new(endpoint, None)
                .login_with_browser(DeviceLoginOptions {
                    prompt: Some(Box::new(|_| panic!("invalid URL reached the prompt"))),
                    ..Default::default()
                })
                .await
                .unwrap_err();
            assert!(error
                .to_string()
                .contains("requires HTTP(S) verification URLs"));
            server.await.unwrap();
        }
    }

    #[test]
    fn a_callers_legacy_crypto_key_never_reaches_the_request() {
        let caller = serde_json::json!({
            "cryptoKey": "caller-supplied-SECRET",
            "crypto_key": "caller-supplied-SECRET-2",
            "label": "keep-me",
        });
        let sanitized = sanitize_caller_spec(caller.as_object().unwrap());

        assert!(
            !sanitized.contains_key("cryptoKey"),
            "a caller-supplied cryptoKey would reach /v1/clients"
        );
        assert!(
            !sanitized.contains_key("crypto_key"),
            "a caller-supplied crypto_key would reach /v1/clients"
        );
        assert_eq!(
            sanitized.get("label").and_then(Value::as_str),
            Some("keep-me"),
            "the rest of the caller's spec must survive"
        );
    }
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    #[test]
    fn default_api_url_and_v1_normalization() {
        assert_eq!(
            ControlPlane::default().api_url,
            "https://api.thalovant.com/"
        );
        assert_eq!(
            ControlPlane::new("", None).api_url,
            "https://api.thalovant.com/"
        );
        assert_eq!(
            ControlPlane::new("https://api.thalovant.com/v1", None).api_url,
            "https://api.thalovant.com/"
        );
        assert_eq!(
            ControlPlane::new("https://dash.example.com/api/v1", None).api_url,
            "https://dash.example.com/api/"
        );
    }

    #[test]
    fn user_agents_match_crate_version() {
        let expected = format!("thalovant-rust-sdk/{}", env!("CARGO_PKG_VERSION"));
        assert_eq!(DEFAULT_CONTROL_USER_AGENT, expected);
        assert_eq!(crate::constants::DEFAULT_USER_AGENT, expected);
        assert_eq!(ControlPlane::default().user_agent, expected);
    }

    #[tokio::test]
    async fn control_credentials_require_tls_before_network_io() {
        let secret = Uuid::new_v4().to_string();
        for endpoint in [
            "http://api.example.invalid",
            "http://localhost.example.invalid",
            "http://127.0.0.2",
            "ftp://localhost",
            "https://user:SECRET@example.invalid",
        ] {
            let mut control = ControlPlane::new(endpoint, Some(secret.clone()));
            let error = control
                .login("test@example.invalid", &secret, None)
                .await
                .unwrap_err();
            assert!(!error.to_string().contains("SECRET"));
            assert!(matches!(error, ThalovantError::Api(_)));
            let error = control
                .request("GET", "/v1/me", None, None, true)
                .await
                .unwrap_err();
            assert!(!error.to_string().contains("SECRET"));
            assert!(
                error.to_string().contains("require HTTPS")
                    || error.to_string().contains("cannot contain credentials")
            );
        }
        for endpoint in [
            "http://localhost:1234",
            "http://127.0.0.1:1234",
            "http://[::1]:1234",
            "https://api.example.invalid",
        ] {
            assert!(validate_control_request_url(endpoint, true).is_ok());
        }
        assert!(validate_control_request_url("http://api.example.invalid", false).is_ok());
    }

    #[tokio::test]
    async fn control_redirects_never_forward_credentials_or_login_bodies() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let secret = Uuid::new_v4().to_string();
        for status in [301, 302, 303, 307, 308] {
            for login in [false, true] {
                let receiver = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let source = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let endpoint = format!("http://{}", source.local_addr().unwrap());
                let destination = format!(
                    "http://{}/stolen?secret=SECRET",
                    receiver.local_addr().unwrap()
                );
                let server = tokio::spawn(async move {
                    let (mut stream, _) = source.accept().await.unwrap();
                    let mut buffer = [0; 8192];
                    assert!(stream.read(&mut buffer).await.unwrap() > 0);
                    stream.write_all(format!("HTTP/1.1 {status} Redirect\r\nLocation: {destination}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                    stream.shutdown().await.unwrap();
                });
                let mut control = ControlPlane::new(endpoint, Some(secret.clone()));
                let result = if login {
                    control.login("test@example.invalid", &secret, None).await
                } else {
                    control.request("GET", "/v1/me", None, None, true).await
                };
                let error = result.unwrap_err().to_string();
                assert!(error.contains("redirects are refused"), "{error}");
                assert!(!error.contains("SECRET"));
                server.await.unwrap();
                assert!(
                    tokio::time::timeout(Duration::from_millis(50), receiver.accept())
                        .await
                        .is_err(),
                    "redirect destination was contacted for {status}, login={login}"
                );
            }
        }
    }

    #[tokio::test]
    async fn login_sends_mfa_fields_only_when_provided() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let server = thread::spawn(move || {
            for turn in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept request");
                let request = read_full_request(&mut stream);
                assert!(
                    request.starts_with("POST /v1/auth/token "),
                    "unexpected request: {request}"
                );
                assert!(
                    request.to_ascii_lowercase().contains(&format!(
                        "\r\nuser-agent: thalovant-rust-sdk/{}\r\n",
                        env!("CARGO_PKG_VERSION")
                    )),
                    "login must send the crate user agent: {request}"
                );
                assert!(request.contains(r#""email":"you@example.com""#));
                assert!(request.contains(r#""password":"hunter2""#));
                if turn == 0 {
                    assert!(
                        !request.contains("otp_code") && !request.contains("recovery_code"),
                        "plain login must omit MFA fields: {request}"
                    );
                    assert!(
                        !request.contains("scope"),
                        "plain login must omit scope: {request}"
                    );
                } else {
                    assert!(
                        request.contains(r#""scope":"admin""#),
                        "missing scope: {request}"
                    );
                    assert!(
                        request.contains(r#""otp_code":"123456""#),
                        "missing otp_code: {request}"
                    );
                    assert!(
                        request.contains(r#""recovery_code":"rc-1""#),
                        "missing recovery_code: {request}"
                    );
                }
                let body = r#"{"access_token":"token-1","token_type":"bearer","expires_in":3600}"#;
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .expect("write response");
            }
        });

        let mut control = ControlPlane::new(format!("http://{address}"), None);
        let token = control
            .login("you@example.com", "hunter2", None)
            .await
            .expect("login without MFA");
        assert_eq!(token["access_token"].as_str(), Some("token-1"));
        assert_eq!(control.access_token.as_deref(), Some("token-1"));

        let token = control
            .login_with_options(
                "you@example.com",
                "hunter2",
                LoginOptions {
                    scope: Some("admin".to_string()),
                    otp_code: Some("123456".to_string()),
                    recovery_code: Some("rc-1".to_string()),
                },
            )
            .await
            .expect("login with MFA");
        assert_eq!(token["access_token"].as_str(), Some("token-1"));
        server.join().expect("test server finished");
    }

    const DEVICE_GRANT_BODY: &str = r#"{"device_code":"device-code-1","user_code":"WDJB-MJHT","verification_uri":"https://dash.thalovant.com/activate","verification_uri_complete":"https://dash.thalovant.com/activate?user_code=WDJB-MJHT","expires_in":900,"interval":0}"#;
    const DEVICE_TOKEN_BODY: &str = r#"{"access_token":"device-token","token_type":"bearer","scopes":["hubs:read","clients:write"],"expires_at":"2027-08-13T00:00:00Z","token_id":"token-1"}"#;

    fn write_json_response(stream: &mut std::net::TcpStream, status: &str, body: &str) {
        write!(
            stream,
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .expect("write response");
    }

    /// Serves one device-authorize grant, then the scripted `(status, body)`
    /// responses for each `/v1/auth/device/token` poll.
    fn spawn_device_flow_server(
        listener: TcpListener,
        token_responses: Vec<(&'static str, &'static str)>,
    ) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            for turn in 0..=token_responses.len() {
                let (mut stream, _) = listener.accept().expect("accept request");
                let request = read_full_request(&mut stream);
                assert!(
                    !request.to_ascii_lowercase().contains("\r\nauthorization:"),
                    "device flow requests must not send Authorization: {request}"
                );
                if turn == 0 {
                    assert!(
                        request.starts_with("POST /v1/auth/device/authorize "),
                        "unexpected request: {request}"
                    );
                    write_json_response(&mut stream, "200 OK", DEVICE_GRANT_BODY);
                } else {
                    assert!(
                        request.starts_with("POST /v1/auth/device/token "),
                        "unexpected request: {request}"
                    );
                    assert!(
                        request.contains(r#""device_code":"device-code-1""#),
                        "missing device_code: {request}"
                    );
                    let (status, body) = token_responses[turn - 1];
                    write_json_response(&mut stream, status, body);
                }
            }
        })
    }

    #[tokio::test]
    async fn login_with_browser_polls_until_token_and_stores_it() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let server = thread::spawn(move || {
            for turn in 0..4 {
                let (mut stream, _) = listener.accept().expect("accept request");
                let request = read_full_request(&mut stream);
                assert!(
                    !request.to_ascii_lowercase().contains("\r\nauthorization:"),
                    "device flow requests must not send Authorization: {request}"
                );
                if turn == 0 {
                    assert!(
                        request.starts_with("POST /v1/auth/device/authorize "),
                        "unexpected request: {request}"
                    );
                    assert!(
                        request.contains(r#""scopes":["hubs:read"]"#),
                        "missing scopes: {request}"
                    );
                    assert!(
                        request.contains(r#""client_name":"rust-test""#),
                        "missing client_name: {request}"
                    );
                    write_json_response(&mut stream, "200 OK", DEVICE_GRANT_BODY);
                } else if turn < 3 {
                    assert!(
                        request.starts_with("POST /v1/auth/device/token "),
                        "unexpected request: {request}"
                    );
                    write_json_response(
                        &mut stream,
                        "400 Bad Request",
                        r#"{"error":"authorization_pending"}"#,
                    );
                } else {
                    write_json_response(&mut stream, "200 OK", DEVICE_TOKEN_BODY);
                }
            }
        });

        let mut control = ControlPlane::new(format!("http://{address}"), None);
        let prompts = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured = prompts.clone();
        let token = control
            .login_with_browser(DeviceLoginOptions {
                scopes: vec!["hubs:read".to_string()],
                client_name: Some("rust-test".to_string()),
                open_browser: false,
                prompt: Some(Box::new(move |grant: &DeviceAuthorization| {
                    captured.lock().expect("record prompt").push(grant.clone());
                })),
                ..Default::default()
            })
            .await
            .expect("device login");

        assert_eq!(token["access_token"].as_str(), Some("device-token"));
        assert_eq!(token["token_id"].as_str(), Some("token-1"));
        assert_eq!(control.access_token.as_deref(), Some("device-token"));
        let prompts = prompts.lock().expect("read prompts");
        assert_eq!(prompts.len(), 1);
        assert_eq!(prompts[0].user_code, "WDJB-MJHT");
        assert_eq!(
            prompts[0].verification_uri,
            "https://dash.thalovant.com/activate"
        );
        assert_eq!(
            prompts[0].verification_uri_complete.as_deref(),
            Some("https://dash.thalovant.com/activate?user_code=WDJB-MJHT")
        );
        assert_eq!(prompts[0].raw["expires_in"].as_u64(), Some(900));
        server.join().expect("test server finished");
    }

    #[tokio::test]
    async fn device_poll_slow_down_grows_interval() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let server = thread::spawn(move || {
            let responses = [
                ("400 Bad Request", r#"{"error":"authorization_pending"}"#),
                ("400 Bad Request", r#"{"error":"slow_down"}"#),
                ("400 Bad Request", r#"{"error":"authorization_pending"}"#),
                ("200 OK", DEVICE_TOKEN_BODY),
            ];
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().expect("accept request");
                let request = read_full_request(&mut stream);
                assert!(
                    request.starts_with("POST /v1/auth/device/token "),
                    "unexpected request: {request}"
                );
                write_json_response(&mut stream, status, body);
            }
        });

        let control = ControlPlane::new(format!("http://{address}"), None);
        let sleeps = std::sync::Mutex::new(Vec::new());
        let token = control
            .poll_device_token_with(
                "device-code-1",
                Duration::from_secs(5),
                Duration::from_secs(900),
                |wait| {
                    sleeps.lock().expect("record sleep").push(wait);
                    std::future::ready(())
                },
                || Duration::ZERO,
            )
            .await
            .expect("device token");

        assert_eq!(token["access_token"].as_str(), Some("device-token"));
        assert_eq!(
            *sleeps.lock().expect("read sleeps"),
            vec![
                Duration::from_secs(5),
                Duration::from_secs(10),
                Duration::from_secs(10),
            ]
        );
        server.join().expect("test server finished");
    }

    #[tokio::test]
    async fn login_with_browser_fails_on_access_denied() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let server = spawn_device_flow_server(
            listener,
            vec![("400 Bad Request", r#"{"error":"access_denied"}"#)],
        );

        let mut control = ControlPlane::new(format!("http://{address}"), None);
        let error = control
            .login_with_browser(DeviceLoginOptions {
                open_browser: false,
                prompt: Some(Box::new(|_| {})),
                ..Default::default()
            })
            .await
            .expect_err("denied sign-in must fail");

        assert!(
            matches!(error, ThalovantError::DeviceAuthorizationDenied),
            "unexpected error: {error:?}"
        );
        assert_eq!(control.access_token, None);
        server.join().expect("test server finished");
    }

    #[tokio::test]
    async fn login_with_browser_fails_on_expired_token() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let server = spawn_device_flow_server(
            listener,
            vec![("400 Bad Request", r#"{"error":"expired_token"}"#)],
        );

        let mut control = ControlPlane::new(format!("http://{address}"), None);
        let error = control
            .login_with_browser(DeviceLoginOptions {
                open_browser: false,
                prompt: Some(Box::new(|_| {})),
                ..Default::default()
            })
            .await
            .expect_err("expired sign-in must fail");

        assert!(
            matches!(error, ThalovantError::DeviceAuthorizationExpired),
            "unexpected error: {error:?}"
        );
        assert_eq!(control.access_token, None);
        server.join().expect("test server finished");
    }

    #[tokio::test]
    async fn device_poll_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let server = thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().expect("accept request");
                let request = read_full_request(&mut stream);
                assert!(
                    request.starts_with("POST /v1/auth/device/token "),
                    "unexpected request: {request}"
                );
                write_json_response(
                    &mut stream,
                    "400 Bad Request",
                    r#"{"error":"authorization_pending"}"#,
                );
            }
        });

        let control = ControlPlane::new(format!("http://{address}"), None);
        let now = std::cell::Cell::new(Duration::ZERO);
        let error = control
            .poll_device_token_with(
                "device-code-1",
                Duration::from_secs(5),
                Duration::from_secs(10),
                |wait| {
                    now.set(now.get() + wait);
                    std::future::ready(())
                },
                || now.get(),
            )
            .await
            .expect_err("poll must time out");

        assert!(
            matches!(error, ThalovantError::Timeout(_)),
            "unexpected error: {error:?}"
        );
        assert_eq!(now.get(), Duration::from_secs(10));
        server.join().expect("test server finished");
    }

    #[tokio::test]
    async fn public_hub_discovery_does_not_send_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept request");
                let request = read_full_request(&mut stream);
                assert!(
                    !request.to_ascii_lowercase().contains("\r\nauthorization:"),
                    "public hub requests must not send Authorization"
                );
                let body = if request.starts_with("GET /v1/public/hubs?limit=12 ") {
                    r#"{"data":[{"id":"hub-public","name":"joke-garden","slug":"joke-garden","title":"Joke Garden"}],"meta":{"count":1,"next":null},"links":{"next":null}}"#
                } else if request.starts_with("GET /v1/public/hubs/joke-garden ") {
                    r#"{"id":"hub-public","name":"joke-garden","slug":"joke-garden","title":"Joke Garden"}"#
                } else {
                    panic!("unexpected request: {request}");
                };
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .expect("write response");
            }
        });

        let control = ControlPlane::new(format!("http://{address}"), Some("token".to_string()));
        let page = control
            .list_public_hubs(Some(12), None)
            .await
            .expect("list public hubs");
        let hub = control
            .get_public_hub("joke-garden")
            .await
            .expect("get public hub");

        assert_eq!(page["data"][0]["slug"].as_str(), Some("joke-garden"));
        assert_eq!(hub["title"].as_str(), Some("Joke Garden"));
        server.join().expect("test server finished");
    }

    #[tokio::test]
    async fn gets_typed_durable_operation() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept request");
            let request = read_full_request(&mut stream);
            assert!(request.starts_with("GET /v1/operations/operation-1 "));
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("\r\nauthorization: bearer token\r\n"),
                "operation requests must send Authorization: {request}"
            );
            let body = r#"{"id":"operation-1","kind":"gitops.commit","aggregate_type":"gitops","aggregate_id":null,"status":"committed","details":{"git_commit_created":true},"git_commit_sha":"abc123","error_code":null,"error_message":null,"created_at":"2026-07-11T00:00:00Z","updated_at":"2026-07-11T00:00:01Z","committed_at":"2026-07-11T00:00:01Z","applied_at":null,"ready_at":null,"terminal_at":null,"links":{"self":"/v1/operations/operation-1"}}"#;
            write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .expect("write response");
        });

        let control = ControlPlane::new(format!("http://{address}"), Some("token".to_string()));
        let operation = control
            .get_operation("operation-1")
            .await
            .expect("get operation");

        assert_eq!(operation.status, OperationStatus::Committed);
        assert_eq!(operation.git_commit_sha.as_deref(), Some("abc123"));
        assert_eq!(operation.details["git_commit_created"], Value::Bool(true));
        server.join().expect("test server finished");
    }

    #[tokio::test]
    async fn memory_crud_sends_filters_payloads_and_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let server = thread::spawn(move || {
            for _ in 0..6 {
                let (mut stream, _) = listener.accept().expect("accept request");
                let request = read_full_request(&mut stream);
                assert!(
                    request
                        .to_ascii_lowercase()
                        .contains("\r\nauthorization: bearer token\r\n"),
                    "memory requests must send Authorization: {request}"
                );
                let (status, body) = if request.starts_with("GET /v1/memory?") {
                    for fragment in [
                        "scope=workspace",
                        "kind=preference",
                        "owner_id=owner-1",
                        "hub_id=hub-1",
                        "q=timezone",
                        "include_deleted=true",
                        "include_expired=true",
                        "limit=25",
                        "offset=50",
                    ] {
                        assert!(request.contains(fragment), "missing {fragment}: {request}");
                    }
                    (
                        "200 OK",
                        r#"{"data":[{"id":"memory-1","content":"Use UTC."}],"meta":{"count":1,"next":null},"links":{"next":null}}"#,
                    )
                } else if request.starts_with("GET /v1/memory/summary?owner_id=owner-1 ") {
                    (
                        "200 OK",
                        r#"{"total":1,"by_scope":{"workspace":1},"by_kind":{"preference":1},"expired":0,"deleted":0}"#,
                    )
                } else if request.starts_with("POST /v1/memory ") {
                    assert!(
                        request.contains(r#""content":"Use UTC.""#),
                        "missing create body: {request}"
                    );
                    (
                        "201 Created",
                        r#"{"id":"memory-1","scope":"workspace","kind":"preference","content":"Use UTC."}"#,
                    )
                } else if request.starts_with("GET /v1/memory/memory-1 ") {
                    (
                        "200 OK",
                        r#"{"id":"memory-1","scope":"workspace","kind":"preference","content":"Use UTC."}"#,
                    )
                } else if request.starts_with("PATCH /v1/memory/memory-1 ") {
                    assert!(
                        request.contains(r#""content":"Use America/Toronto.""#),
                        "missing update body: {request}"
                    );
                    (
                        "200 OK",
                        r#"{"id":"memory-1","scope":"workspace","kind":"preference","content":"Use America/Toronto."}"#,
                    )
                } else if request.starts_with("DELETE /v1/memory/memory-1 ") {
                    ("204 No Content", "")
                } else {
                    panic!("unexpected request: {request}");
                };
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .expect("write response");
            }
        });

        let control = ControlPlane::new(format!("http://{address}"), Some("token".to_string()));
        let page = control
            .list_memory_items(MemoryListOptions {
                scope: Some("workspace".to_string()),
                kind: Some("preference".to_string()),
                owner_id: Some("owner-1".to_string()),
                hub_id: Some("hub-1".to_string()),
                query: Some("timezone".to_string()),
                include_deleted: true,
                include_expired: true,
                limit: Some(25),
                offset: Some(50),
            })
            .await
            .expect("list memory");
        let summary = control
            .get_memory_summary(Some("owner-1"))
            .await
            .expect("memory summary");
        let created = control
            .create_memory_item(json!({
                "scope": "workspace",
                "kind": "preference",
                "content": "Use UTC.",
            }))
            .await
            .expect("create memory");
        let item = control
            .get_memory_item("memory-1")
            .await
            .expect("get memory");
        let updated = control
            .update_memory_item(
                "memory-1",
                json!({
                    "content": "Use America/Toronto.",
                    "clear_expires_at": true,
                }),
            )
            .await
            .expect("update memory");
        control
            .delete_memory_item("memory-1")
            .await
            .expect("delete memory");

        assert_eq!(page["data"][0]["id"].as_str(), Some("memory-1"));
        assert_eq!(summary["total"].as_i64(), Some(1));
        assert_eq!(created["id"].as_str(), Some("memory-1"));
        assert_eq!(item["content"].as_str(), Some("Use UTC."));
        assert_eq!(updated["content"].as_str(), Some("Use America/Toronto."));
        server.join().expect("test server finished");
    }

    #[tokio::test]
    async fn analytics_overview_sends_filters() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept request");
            let request = read_full_request(&mut stream);
            assert!(
                request.starts_with("GET /v1/analytics/overview?"),
                "unexpected request: {request}"
            );
            assert!(
                request.contains("\r\nauthorization: Bearer token\r\n")
                    || request.contains("\r\nAuthorization: Bearer token\r\n"),
                "analytics requests must send Authorization"
            );
            for fragment in [
                "range=30d",
                "bucket=1d",
                "owner_id=owner-1",
                "hub_id=hub-1",
                "client_id=client-1",
                "country=CA",
                "message=speak",
                "utterance=hello",
                "intent=DailyDeskIntent",
                "time_start=2026-05-03T20%3A00%3A00Z",
                "time_end=2026-05-03T21%3A00%3A00Z",
                "weekday=6",
                "hour=0",
            ] {
                assert!(request.contains(fragment), "missing {fragment}: {request}");
            }
            let body = r#"{"meta":{"scope":"tenant"},"totals":{"utterances":7}}"#;
            write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .expect("write response");
        });

        let control = ControlPlane::new(format!("http://{address}"), Some("token".to_string()));
        let overview = control
            .get_analytics_overview(AnalyticsOverviewOptions {
                range: Some("30d".to_string()),
                bucket: Some("1d".to_string()),
                owner_id: Some("owner-1".to_string()),
                hub_id: Some("hub-1".to_string()),
                client_id: Some("client-1".to_string()),
                country: Some("CA".to_string()),
                message: Some("speak".to_string()),
                utterance: Some("hello".to_string()),
                intent: Some("DailyDeskIntent".to_string()),
                time_start: Some("2026-05-03T20:00:00Z".to_string()),
                time_end: Some("2026-05-03T21:00:00Z".to_string()),
                weekday: Some(6),
                hour: Some(0),
            })
            .await
            .expect("analytics overview");

        assert_eq!(overview["meta"]["scope"].as_str(), Some("tenant"));
        assert_eq!(overview["totals"]["utterances"].as_i64(), Some(7));
        server.join().expect("test server finished");
    }

    const HUB_BODY: &str = r#"{"id":"hub-1","name":"joke-garden","slug":"joke-garden","runtime_group_id":"rg-1","active":true,"etag":"etag-2"}"#;
    const RUNTIME_GROUP_BODY: &str =
        r#"{"id":"rg-1","name":"kiosks","description":"Lobby kiosks","status":"ready"}"#;
    const RUNTIME_GROUP_CONFIG_BODY: &str = r#"{"runtime_group_id":"rg-1","config":{"lang":"en-us"},"personas":{"default":"assistant"}}"#;
    const DESIRED_SKILL_BODY: &str = r#"{"id":"desired-1","runtime_group_id":"rg-1","skill_id":"skill-weather","source_type":"catalog","active":true}"#;

    fn read_full_request(stream: &mut std::net::TcpStream) -> String {
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut raw = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            let size = stream.read(&mut chunk).expect("read complete request");
            assert!(size > 0, "request closed before its body completed");
            raw.extend_from_slice(&chunk[..size]);
            assert!(
                raw.len() <= 1024 * 1024,
                "test request exceeds fixture limit"
            );
            if let Some(header_end) = raw.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                let head = std::str::from_utf8(&raw[..header_end]).unwrap();
                let body_len = head
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .map(|(_, length)| length.trim().parse::<usize>().unwrap())
                    .unwrap_or(0);
                assert!(
                    body_len <= 1024 * 1024 - header_end - 4,
                    "body exceeds fixture limit"
                );
                if raw.len() >= header_end + 4 + body_len {
                    return String::from_utf8(raw).expect("UTF-8 test request");
                }
            }
        }
    }

    fn request_body(request: &str) -> Value {
        serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap()
    }

    /// Serve `count` requests, answering each from `route` and recording the
    /// raw request text so assertions can run after the server has stopped.
    fn spawn_recording_server(
        listener: TcpListener,
        count: usize,
        route: impl Fn(&str) -> (&'static str, &'static str) + Send + 'static,
    ) -> (
        thread::JoinHandle<()>,
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let handle = thread::spawn(move || {
            for _ in 0..count {
                let (mut stream, _) = listener.accept().expect("accept request");
                let request = read_full_request(&mut stream);
                let (status, body) = route(&request);
                write_json_response(&mut stream, status, body);
                recorded.lock().expect("record request").push(request);
            }
        });
        (handle, requests)
    }

    #[tokio::test]
    async fn config_numbers_reject_floating_overflow_before_io() {
        let api = ControlPlane::new("http://127.0.0.1:1", Some("test".into()));
        for (config, personas) in [
            (json!({"nested": [1e25]}), None),
            (json!({}), Some(json!({"nested": [1e25]}))),
        ] {
            let error = api
                .update_runtime_group_config("x", config, personas)
                .await
                .unwrap_err();
            assert!(
                matches!(error, ThalovantError::Api(ref message) if message.contains("floating-point"))
            );
        }
    }

    #[tokio::test]
    async fn config_numbers_reject_stored_integer_overflow_before_writing() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (server, requests) = spawn_recording_server(listener, 1, |request| {
            assert!(request.starts_with("GET "));
            (
                "200 OK",
                r#"{"config":{"id":18446744073709551617},"revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
            )
        });
        let error = ControlPlane::new(format!("http://{address}"), Some("test".into()))
            .update_runtime_group_config("x", json!({"lang":"fr"}), None)
            .await
            .unwrap_err();
        server.join().unwrap();
        assert!(
            matches!(error, ThalovantError::Api(ref message) if message.contains("floating-point"))
        );
        assert_eq!(requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn config_merge_rereads_after_conflict_and_preserves_concurrent_keys() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let count = AtomicUsize::new(0);
        let (server, requests) = spawn_recording_server(listener, 4, move |request| {
            let index = count.fetch_add(1, Ordering::SeqCst);
            match index {
                0 => (
                    "200 OK",
                    r#"{"config":{"nested":{"original":true}},"revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
                ),
                1 => {
                    assert!(request.starts_with("PUT "));
                    ("412 Precondition Failed", "{}")
                }
                2 => (
                    "200 OK",
                    r#"{"config":{"nested":{"original":true,"concurrent":true}},"revision":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#,
                ),
                _ => ("200 OK", r#"{"ok":true}"#),
            }
        });
        let result = ControlPlane::new(format!("http://{address}"), Some("test".into()))
            .update_runtime_group_config(
                "x",
                json!({"nested":{"caller":true},"array":[1],"native_id":u64::MAX}),
                Some(json!({})),
            )
            .await
            .unwrap();
        assert_eq!(result["ok"], true);
        server.join().unwrap();
        let body = request_body(&recorded(&requests, 3));
        assert_eq!(
            body["config"],
            json!({"nested":{"original":true,"concurrent":true,"caller":true},"array":[1],"native_id":u64::MAX})
        );
        assert_eq!(body["personas"], json!({}));
        assert_eq!(body["expected_revision"], "b".repeat(64));
    }

    #[tokio::test]
    async fn config_merge_fails_closed_and_retries_only_preconditions() {
        for (status, count) in [
            ("400 Bad Request", 2),
            ("401 Unauthorized", 2),
            ("405 Method Not Allowed", 2),
            ("409 Conflict", 2),
            ("412 Precondition Failed", 6),
            ("429 Too Many Requests", 2),
            ("500 Internal Server Error", 2),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let (server, _) = spawn_recording_server(listener, count, move |request| {
                if request.starts_with("GET ") {
                    (
                        "200 OK",
                        r#"{"config":{},"revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
                    )
                } else {
                    assert!(request.starts_with("PUT "));
                    (status, "{}")
                }
            });
            let error = ControlPlane::new(format!("http://{address}"), Some("test".into()))
                .update_runtime_group_config("x", json!({}), None)
                .await
                .unwrap_err();
            assert_eq!(error.status_code().unwrap().to_string(), &status[..3]);
            server.join().unwrap();
        }
        for body in [
            r#"{"config":{}}"#,
            r#"{"config":{},"revision":"bad"}"#,
            r#"{"config":[],"revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let (server, _) = spawn_recording_server(listener, 1, move |request| {
                assert!(request.starts_with("GET "));
                ("200 OK", body)
            });
            assert!(
                ControlPlane::new(format!("http://{address}"), Some("test".into()))
                    .update_runtime_group_config("x", json!({}), None)
                    .await
                    .is_err()
            );
            server.join().unwrap();
        }
    }

    fn recorded(requests: &std::sync::Arc<std::sync::Mutex<Vec<String>>>, index: usize) -> String {
        requests.lock().expect("read requests")[index].clone()
    }

    #[test]
    fn recording_server_waits_for_the_complete_fragmented_body() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (routed, observed) = std::sync::mpsc::channel();
        let (server, requests) = spawn_recording_server(listener, 1, move |_| {
            routed.send(()).unwrap();
            ("200 OK", "{}")
        });
        let mut client = std::net::TcpStream::connect(address).unwrap();
        let body = r#"{"name":"café","active":true}"#;
        let headers = format!(
            "POST /v1/hubs HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        client.write_all(headers.as_bytes()).unwrap();
        let early_route = observed.recv_timeout(Duration::from_millis(100));
        if early_route.is_ok() {
            server.join().unwrap();
            panic!("routing happened before the promised body arrived");
        }
        client.write_all(body.as_bytes()).unwrap();
        observed.recv_timeout(Duration::from_secs(5)).unwrap();
        server.join().unwrap();
        assert!(recorded(&requests, 0).ends_with(body));
    }

    #[tokio::test]
    async fn empty_hub_etags_fail_before_any_request() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let control = ControlPlane::new(format!("http://{address}"), Some("token".into()));
        for etag in ["", " \t "] {
            let updated = tokio::time::timeout(
                Duration::from_millis(100),
                control.update_hub("hub", json!({}), etag),
            )
            .await;
            assert!(
                matches!(updated, Ok(Err(ThalovantError::Api(_)))),
                "update should fail locally: {updated:?}"
            );
            let deleted =
                tokio::time::timeout(Duration::from_millis(100), control.delete_hub("hub", etag))
                    .await;
            assert!(
                matches!(deleted, Ok(Err(ThalovantError::Api(_)))),
                "delete should fail locally: {deleted:?}"
            );
        }
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "must not open a connection"
        );
    }

    #[tokio::test]
    async fn hub_provisioning_sends_paths_bodies_and_conditional_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let (server, requests) = spawn_recording_server(listener, 5, |request| {
            if request.starts_with("POST /v1/hubs ") {
                ("201 Created", HUB_BODY)
            } else if request.starts_with("PATCH /v1/hubs/hub-1 ") {
                ("200 OK", HUB_BODY)
            } else if request.starts_with("DELETE /v1/hubs/hub-1 ") {
                ("204 No Content", "")
            } else if request.starts_with("POST /v1/hubs/hub-1/release ") {
                ("200 OK", HUB_BODY)
            } else {
                panic!("unexpected request: {request}");
            }
        });

        let control = ControlPlane::new(format!("http://{address}"), Some("token".to_string()));
        let created = control
            .create_hub(json!({"name": "joke-garden", "spec": {}}), None)
            .await
            .expect("create hub");
        control
            .create_hub(
                json!({"name": "joke-garden", "spec": {}}),
                Some("caller-key-1".to_string()),
            )
            .await
            .expect("create hub with caller key");
        let updated = control
            .update_hub("hub-1", json!({"active": false}), "etag-1")
            .await
            .expect("update hub");
        control
            .delete_hub("hub-1", "etag-2")
            .await
            .expect("delete hub");
        let released = control
            .release_hub(
                "hub-1",
                ReleaseOptions {
                    channel: Some("stable".to_string()),
                    ..Default::default()
                },
            )
            .await
            .expect("release hub");
        server.join().expect("test server finished");

        assert_eq!(created["id"].as_str(), Some("hub-1"));
        assert_eq!(updated["id"].as_str(), Some("hub-1"));
        assert_eq!(released["id"].as_str(), Some("hub-1"));

        // create_hub generates an Idempotency-Key when the caller omits one.
        let generated = recorded(&requests, 0);
        let lowered = generated.to_ascii_lowercase();
        let key = lowered
            .split("\r\nidempotency-key: ")
            .nth(1)
            .and_then(|rest| rest.split("\r\n").next())
            .unwrap_or_default()
            .to_string();
        assert_eq!(key.len(), 36, "expected a generated UUID key: {generated}");
        assert!(
            generated.contains(r#""name":"joke-garden""#),
            "missing create body: {generated}"
        );
        assert!(
            !lowered.contains("\r\nif-match:"),
            "hub create must not send If-Match: {generated}"
        );

        // A caller-supplied Idempotency-Key is sent verbatim.
        assert!(
            recorded(&requests, 1)
                .to_ascii_lowercase()
                .contains("\r\nidempotency-key: caller-key-1\r\n"),
            "missing caller key: {}",
            recorded(&requests, 1)
        );

        // PATCH and DELETE both carry the required If-Match precondition.
        let update = recorded(&requests, 2);
        assert!(
            update
                .to_ascii_lowercase()
                .contains("\r\nif-match: etag-1\r\n"),
            "hub update must send If-Match: {update}"
        );
        assert!(
            update.contains(r#""active":false"#),
            "missing update body: {update}"
        );
        let delete = recorded(&requests, 3);
        assert!(
            delete
                .to_ascii_lowercase()
                .contains("\r\nif-match: etag-2\r\n"),
            "hub delete must send If-Match: {delete}"
        );

        // The release body carries only the options the caller set.
        let release = recorded(&requests, 4);
        assert!(
            release.ends_with(r#"{"channel":"stable"}"#),
            "release must omit unset options: {release}"
        );
    }

    #[tokio::test]
    async fn hub_rating_and_runtime_capabilities_use_their_own_verbs() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let (server, requests) = spawn_recording_server(listener, 3, |request| {
            if request.starts_with("PUT /v1/hubs/hub-1/rating ")
                || request.starts_with("DELETE /v1/hubs/hub-1/rating ")
            {
                ("200 OK", HUB_BODY)
            } else if request.starts_with("GET /v1/hubs/hub-1/runtime-capabilities ") {
                (
                    "200 OK",
                    r#"{"hub_id":"hub-1","source":"ovos-runtime","skills":[],"intents":[],"counts":{"skills":0,"total_intents":3}}"#,
                )
            } else {
                panic!("unexpected request: {request}");
            }
        });

        let control = ControlPlane::new(format!("http://{address}"), Some("token".to_string()));
        let rated = control
            .set_hub_rating("hub-1", 5)
            .await
            .expect("set rating");
        let cleared = control
            .clear_hub_rating("hub-1")
            .await
            .expect("clear rating");
        let capabilities = control
            .get_hub_runtime_capabilities("hub-1")
            .await
            .expect("runtime capabilities");
        server.join().expect("test server finished");

        assert_eq!(rated["id"].as_str(), Some("hub-1"));
        assert_eq!(cleared["id"].as_str(), Some("hub-1"));
        assert_eq!(capabilities["counts"]["total_intents"].as_i64(), Some(3));
        assert!(
            recorded(&requests, 0).ends_with(r#"{"rating":5}"#),
            "missing rating body: {}",
            recorded(&requests, 0)
        );
        // Rating is not an optimistic-locking route.
        assert!(
            !recorded(&requests, 1)
                .to_ascii_lowercase()
                .contains("\r\nif-match:"),
            "clear rating must not send If-Match"
        );
    }

    #[tokio::test]
    async fn runtime_group_crud_sends_paths_params_and_bodies() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let (server, requests) = spawn_recording_server(listener, 10, |request| {
            if request.starts_with("GET /v1/runtime-groups ")
                || request.starts_with("GET /v1/runtime-groups?")
            {
                ("200 OK", r#"{"data":[{"id":"rg-1","name":"kiosks"}]}"#)
            } else if request.starts_with("GET /v1/runtime-groups/rg-1/config ")
                || request.starts_with("PATCH /v1/runtime-groups/rg-1/config ")
            {
                // Both config routes answer with the same document; the test
                // asserts the verb and body from the recorded request instead.
                ("200 OK", RUNTIME_GROUP_CONFIG_BODY)
            } else if request.starts_with("POST /v1/runtime-groups/rg-1/release ") {
                ("200 OK", RUNTIME_GROUP_BODY)
            } else if request.starts_with("DELETE /v1/runtime-groups/rg-1 ") {
                ("204 No Content", "")
            } else if request.starts_with("GET /v1/runtime-groups/rg-1 ")
                || request.starts_with("PATCH /v1/runtime-groups/rg-1 ")
            {
                ("200 OK", RUNTIME_GROUP_BODY)
            } else if request.starts_with("POST /v1/runtime-groups ") {
                ("201 Created", RUNTIME_GROUP_BODY)
            } else {
                panic!("unexpected request: {request}");
            }
        });

        let control = ControlPlane::new(format!("http://{address}"), Some("token".to_string()));
        let page = control
            .list_runtime_groups(None)
            .await
            .expect("list runtime groups");
        control
            .list_runtime_groups(Some("owner-1"))
            .await
            .expect("list runtime groups for owner");
        let fetched = control
            .get_runtime_group("rg-1")
            .await
            .expect("get runtime group");
        let created = control
            .create_runtime_group(json!({"name": "kiosks", "clone_from_default": true}))
            .await
            .expect("create runtime group");
        let updated = control
            .update_runtime_group(
                "rg-1",
                json!({"name": "kiosks-eu", "spec": {"replicas": 2}}),
            )
            .await
            .expect("update runtime group");
        let config = control
            .get_runtime_group_config("rg-1")
            .await
            .expect("get config");
        control
            .replace_runtime_group_config(
                "rg-1",
                json!({"lang": "en-us"}),
                Some(json!({"default": "assistant"})),
            )
            .await
            .expect("update config with personas");
        control
            .replace_runtime_group_config("rg-1", json!({"lang": "fr-fr"}), None)
            .await
            .expect("update config without personas");
        control
            .release_runtime_group(
                "rg-1",
                ReleaseOptions {
                    channel: Some("beta".to_string()),
                    mode: Some("custom".to_string()),
                    version: Some("1.2.3".to_string()),
                    images: Some(BTreeMap::from([(
                        "core".to_string(),
                        "ghcr.io/thalovant/core:1".to_string(),
                    )])),
                    reason: Some("pin the core image".to_string()),
                },
            )
            .await
            .expect("release runtime group");
        control
            .delete_runtime_group("rg-1")
            .await
            .expect("delete runtime group");
        server.join().expect("test server finished");

        assert_eq!(page["data"][0]["id"].as_str(), Some("rg-1"));
        assert_eq!(fetched["id"].as_str(), Some("rg-1"));
        assert_eq!(created["name"].as_str(), Some("kiosks"));
        assert_eq!(updated["id"].as_str(), Some("rg-1"));
        assert_eq!(config["config"]["lang"].as_str(), Some("en-us"));

        // owner_id is omitted entirely when unset.
        assert!(
            recorded(&requests, 0).starts_with("GET /v1/runtime-groups "),
            "unfiltered list must not send a query string: {}",
            recorded(&requests, 0)
        );
        assert!(
            recorded(&requests, 1).starts_with("GET /v1/runtime-groups?owner_id=owner-1 "),
            "missing owner filter: {}",
            recorded(&requests, 1)
        );

        // Runtime-group writes carry neither If-Match nor an idempotency key.
        for index in [3, 4, 6, 8, 9] {
            let request = recorded(&requests, index).to_ascii_lowercase();
            assert!(
                !request.contains("\r\nif-match:") && !request.contains("\r\nidempotency-key:"),
                "runtime-group writes must send no precondition headers: {request}"
            );
        }

        // personas is sent only when provided; config is always wrapped.
        let with_personas = recorded(&requests, 6);
        assert!(
            with_personas
                .ends_with(r#"{"config":{"lang":"en-us"},"personas":{"default":"assistant"}}"#),
            "unexpected config body: {with_personas}"
        );
        let without_personas = recorded(&requests, 7);
        assert!(
            without_personas.ends_with(r#"{"config":{"lang":"fr-fr"}}"#),
            "personas must be omitted when unset: {without_personas}"
        );

        let release = recorded(&requests, 8);
        for fragment in [
            r#""channel":"beta""#,
            r#""mode":"custom""#,
            r#""version":"1.2.3""#,
            r#""images":{"core":"ghcr.io/thalovant/core:1"}"#,
            r#""reason":"pin the core image""#,
        ] {
            assert!(release.contains(fragment), "missing {fragment}: {release}");
        }
    }

    #[tokio::test]
    async fn runtime_group_skill_install_maps_options_to_the_body() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let (server, requests) = spawn_recording_server(listener, 3, |request| {
            if request.starts_with("POST /v1/runtime-groups/rg-1/skills ") {
                ("200 OK", DESIRED_SKILL_BODY)
            } else if request.starts_with("DELETE /v1/runtime-groups/rg-1/skills/skill-weather ") {
                ("204 No Content", "")
            } else {
                panic!("unexpected request: {request}");
            }
        });

        let control = ControlPlane::new(format!("http://{address}"), Some("token".to_string()));
        let installed = control
            .install_runtime_group_skill("rg-1", "skill-weather", SkillInstallOptions::default())
            .await
            .expect("install skill");
        control
            .install_runtime_group_skill(
                "rg-1",
                "skill-weather",
                SkillInstallOptions {
                    marketplace_skill_id: Some("marketplace-1".to_string()),
                    source_type: "git".to_string(),
                    source_ref: Some("https://github.com/example/skill".to_string()),
                    version_pin: Some("1.4.0".to_string()),
                    active: false,
                },
            )
            .await
            .expect("install git skill");
        control
            .uninstall_runtime_group_skill("rg-1", "skill-weather")
            .await
            .expect("uninstall skill");
        server.join().expect("test server finished");

        assert_eq!(installed["skill_id"].as_str(), Some("skill-weather"));

        // The default install is an active catalog install with no extra keys.
        let default_install = recorded(&requests, 0);
        assert_eq!(
            request_body(&default_install),
            json!({
                "active": true, "skill_id": "skill-weather", "source_type": "catalog"
            })
        );

        let git_install = recorded(&requests, 1);
        for fragment in [
            r#""skill_id":"skill-weather""#,
            r#""source_type":"git""#,
            r#""active":false"#,
            r#""marketplace_skill_id":"marketplace-1""#,
            r#""source_ref":"https://github.com/example/skill""#,
            r#""version_pin":"1.4.0""#,
        ] {
            assert!(
                git_install.contains(fragment),
                "missing {fragment}: {git_install}"
            );
        }
    }

    #[tokio::test]
    async fn skill_discovery_reads_send_optional_params_only_when_set() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let (server, requests) = spawn_recording_server(listener, 7, |request| {
            if request.starts_with("GET /v1/marketplace/skills") {
                (
                    "200 OK",
                    r#"{"data":[{"skill_id":"skill-weather","access_tier":"free","source_type":"catalog"}]}"#,
                )
            } else if request.starts_with("GET /v1/runtime-groups/rg-1/marketplace") {
                (
                    "200 OK",
                    r#"{"runtime_group_id":"rg-1","source":"runtime-group-cache","operator_phase":"Ready","data":[{"skill_id":"skill-weather","installable":true,"active":false}]}"#,
                )
            } else if request.starts_with("GET /v1/runtime-groups/rg-1/inventory") {
                (
                    "200 OK",
                    r#"{"runtime_group_id":"rg-1","source":"ovos-runtime-operator-pending","operator_phase":null,"data":[]}"#,
                )
            } else {
                panic!("unexpected request: {request}");
            }
        });

        let control = ControlPlane::new(format!("http://{address}"), Some("token".to_string()));
        let catalog = control
            .list_marketplace_skills(MarketplaceSkillsOptions::default())
            .await
            .expect("list marketplace skills");
        control
            .list_marketplace_skills(MarketplaceSkillsOptions {
                owner_id: Some("owner-1".to_string()),
                include_inactive: true,
                force_refresh: true,
            })
            .await
            .expect("list marketplace skills with params");
        control
            .list_marketplace_skills(MarketplaceSkillsOptions {
                owner_id: Some("   ".to_string()),
                ..Default::default()
            })
            .await
            .expect("list marketplace skills with a blank owner");
        let view = control
            .list_runtime_group_marketplace("rg-1", false)
            .await
            .expect("group marketplace");
        control
            .list_runtime_group_marketplace("rg-1", true)
            .await
            .expect("group marketplace refreshed");
        let inventory = control
            .list_runtime_group_inventory("rg-1", false)
            .await
            .expect("group inventory");
        control
            .list_runtime_group_inventory("rg-1", true)
            .await
            .expect("group inventory refreshed");
        server.join().expect("test server finished");

        assert_eq!(
            catalog["data"][0]["skill_id"].as_str(),
            Some("skill-weather")
        );
        assert_eq!(view["data"][0]["installable"], Value::Bool(true));
        // Nothing reporting yet is an empty list with a pending source, not an error.
        assert_eq!(
            inventory["source"].as_str(),
            Some("ovos-runtime-operator-pending")
        );
        assert_eq!(inventory["data"].as_array().map(Vec::len), Some(0));

        assert!(
            recorded(&requests, 0).starts_with("GET /v1/marketplace/skills "),
            "defaults must send no query string: {}",
            recorded(&requests, 0)
        );
        let all_params = recorded(&requests, 1);
        for fragment in [
            "owner_id=owner-1",
            "include_inactive=true",
            "force_refresh=true",
        ] {
            assert!(
                all_params.contains(fragment),
                "missing {fragment}: {all_params}"
            );
        }
        assert!(
            recorded(&requests, 2).starts_with("GET /v1/marketplace/skills "),
            "a blank owner_id must be dropped: {}",
            recorded(&requests, 2)
        );
        assert!(
            recorded(&requests, 3).starts_with("GET /v1/runtime-groups/rg-1/marketplace "),
            "unexpected request: {}",
            recorded(&requests, 3)
        );
        assert!(
            recorded(&requests, 4)
                .starts_with("GET /v1/runtime-groups/rg-1/marketplace?refresh_inventory=true "),
            "unexpected request: {}",
            recorded(&requests, 4)
        );
        assert!(
            recorded(&requests, 5).starts_with("GET /v1/runtime-groups/rg-1/inventory "),
            "unexpected request: {}",
            recorded(&requests, 5)
        );
        assert!(
            recorded(&requests, 6)
                .starts_with("GET /v1/runtime-groups/rg-1/inventory?refresh=true "),
            "unexpected request: {}",
            recorded(&requests, 6)
        );
    }

    #[tokio::test]
    async fn get_profile_reads_what_is_inside_data() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let answers = std::sync::Mutex::new(vec![
            // No `data` object: the answer itself is the profile.
            r#"{"id":"user-2","email":"ada@example.com","role":"admin","data":null}"#,
            r#"{"data":{"id":"user-1","email":"zoe@example.com","display_name":"Zoé Bérubé","role":"user","made_up":{"kept":true}}}"#,
        ]);
        let (server, requests) = spawn_recording_server(listener, 2, move |_| {
            let body = answers.lock().expect("answers").pop();
            ("200 OK", body.expect("one answer per request"))
        });

        let control = ControlPlane::new(format!("http://{address}"), Some("token".to_string()));
        let wrapped = control.get_profile().await.expect("wrapped profile");
        let bare = control.get_profile().await.expect("bare profile");
        server.join().expect("test server finished");

        assert_eq!(wrapped.id.as_deref(), Some("user-1"));
        assert_eq!(wrapped.email.as_deref(), Some("zoe@example.com"));
        assert_eq!(wrapped.display_name.as_deref(), Some("Zoé Bérubé"));
        assert_eq!(wrapped.role.as_deref(), Some("user"));
        // A member this SDK does not name is kept as sent.
        assert_eq!(wrapped.extra["made_up"]["kept"], Value::Bool(true));
        assert_eq!(wrapped.extra.len(), 1);

        assert_eq!(bare.id.as_deref(), Some("user-2"));
        assert_eq!(bare.role.as_deref(), Some("admin"));
        assert_eq!(bare.display_name, None);

        for index in 0..2 {
            let request = recorded(&requests, index);
            assert!(
                request.starts_with("GET /v1/users/profile HTTP/1.1\r\n"),
                "unexpected request: {request}"
            );
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("\r\nauthorization: bearer token\r\n"),
                "the profile needs the access token: {request}"
            );
        }
    }

    #[tokio::test]
    async fn list_clients_sends_the_references_query_and_returns_the_answer() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let answer = r#"{"data":[{"id":"client-1"}],"made_up":{"next":"page-2"}}"#;
        let (server, requests) = spawn_recording_server(listener, 3, move |_| ("200 OK", answer));

        let control = ControlPlane::new(format!("http://{address}"), Some("token".to_string()));
        let listed = control
            .list_clients(ClientListOptions::default())
            .await
            .expect("list clients");
        control
            .list_clients(ClientListOptions {
                hub_id: Some("hub 1".to_string()),
                limit: 5,
                cursor: Some("a+b".to_string()),
                owner_id: Some("owner-1".to_string()),
                include_spec: false,
            })
            .await
            .expect("list clients with every option");
        control
            .list_clients(ClientListOptions {
                hub_id: Some("   ".to_string()),
                cursor: Some(String::new()),
                ..Default::default()
            })
            .await
            .expect("list clients with blank options");
        server.join().expect("test server finished");

        // The whole answer, as the API sent it.
        assert_eq!(listed, serde_json::from_str::<Value>(answer).unwrap());
        for (index, target) in [
            "/v1/clients?limit=100",
            "/v1/clients?limit=5&hub_id=hub%201&cursor=a%2Bb&owner_id=owner-1&include_spec=false",
            "/v1/clients?limit=100",
        ]
        .into_iter()
        .enumerate()
        {
            let request = recorded(&requests, index);
            assert!(
                request.starts_with(&format!("GET {target} HTTP/1.1\r\n")),
                "unexpected request: {request}"
            );
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("\r\nauthorization: bearer token\r\n"),
                "listing clients needs the access token: {request}"
            );
        }
    }

    #[tokio::test]
    async fn profile_and_client_reads_are_refused_like_every_other_read() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let (server, _requests) = spawn_recording_server(listener, 2, |request| {
            if request.starts_with("GET /v1/users/profile ") {
                ("401 Unauthorized", r#"{"detail":"Invalid token"}"#)
            } else {
                ("403 Forbidden", r#"{"detail":"Insufficient scopes"}"#)
            }
        });

        let control = ControlPlane::new(format!("http://{address}"), Some("token".to_string()));
        let revoked = control
            .get_profile()
            .await
            .expect_err("a refused token must fail");
        let scopeless = control
            .list_clients(ClientListOptions::default())
            .await
            .expect_err("a missing scope must fail");
        server.join().expect("test server finished");
        for (error, status) in [(revoked, 401), (scopeless, 403)] {
            assert_eq!(error.status_code(), Some(status));
            assert_eq!(error.api_refusal(), Some(ApiRefusal::Auth), "{error:?}");
        }

        // No token: nothing is sent, so nothing has to listen.
        let signed_out = ControlPlane::new("http://127.0.0.1:9", None);
        for error in [
            signed_out.get_profile().await.map(|_| ()),
            signed_out
                .list_clients(ClientListOptions::default())
                .await
                .map(|_| ()),
        ] {
            let error = error.expect_err("no access token");
            assert!(matches!(error, ThalovantError::Api(_)), "{error:?}");
        }
    }

    #[tokio::test]
    async fn provisioning_errors_surface_status_and_body() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let (server, _requests) = spawn_recording_server(listener, 4, |request| {
            if request.starts_with("POST /v1/hubs ") {
                (
                    "402 Payment Required",
                    r#"{"detail":"API access requires a paid plan."}"#,
                )
            } else if request.starts_with("POST /v1/runtime-groups/rg-1/skills ") {
                ("403 Forbidden", r#"{"detail":"Insufficient scopes"}"#)
            } else if request.starts_with("PATCH /v1/hubs/hub-1 ") {
                ("412 Precondition Failed", r#"{"detail":"ETag mismatch"}"#)
            } else if request.starts_with("GET /v1/hubs/hub-1/runtime-capabilities ") {
                (
                    "409 Conflict",
                    r#"{"detail":"Live skills and intents are not available for this hub yet."}"#,
                )
            } else {
                panic!("unexpected request: {request}");
            }
        });

        let control = ControlPlane::new(format!("http://{address}"), Some("token".to_string()));
        let free_plan = control
            .create_hub(json!({"name": "joke-garden", "spec": {}}), None)
            .await
            .expect_err("free-plan create must fail");
        let missing_scope = control
            .install_runtime_group_skill("rg-1", "skill-weather", SkillInstallOptions::default())
            .await
            .expect_err("scopeless install must fail");
        let stale_etag = control
            .update_hub("hub-1", json!({"active": false}), "stale")
            .await
            .expect_err("stale etag must fail");
        let not_connected = control
            .get_hub_runtime_capabilities("hub-1")
            .await
            .expect_err("capabilities without a client must fail");
        server.join().expect("test server finished");

        for (error, status, detail) in [
            (free_plan, "402", "API access requires a paid plan."),
            (missing_scope, "403", "Insufficient scopes"),
            (stale_etag, "412", "ETag mismatch"),
            (not_connected, "409", "Live skills and intents"),
        ] {
            assert_eq!(error.status_code().unwrap().to_string(), status);
            let message = error.to_string();
            assert!(
                message.contains(status) && message.contains(detail),
                "expected HTTP {status} and {detail:?}: {message}"
            );
        }
    }

    fn bootstrap_result_with_secrets() -> BootstrapIdentityResult {
        let identity = Identity::from_value(json!({
            "access_key": "ak-LIVE",
            "password": "pw-LIVE",
            "site_id": "site",
            "default_master": "https://hub.example.com"
        }))
        .unwrap();
        BootstrapIdentityResult {
            identity,
            hub: json!({"id": "hub-1", "spec": {"broker_password": "hub-LIVE-SECRET"}}),
            client: json!({
                "id": "client-1",
                "spec": {"apiKey": "api-LIVE", "password": "cpw-LIVE", "cryptoKey": "ck-LIVE"}
            }),
            endpoint: None,
        }
    }

    #[test]
    fn bootstrap_summary_strips_url_userinfo_unless_secrets_are_requested() {
        let mut result = bootstrap_result_with_secrets();
        result.endpoint = Some(SelectedHubEndpoint {
            protocol: HubProtocol::Wss,
            endpoint: "wss://user:LEAK-ENDPOINT@home.example.com".to_string(),
        });
        result.hub = json!({"id": "hub-1", "data_plane_endpoints": {"wss": "wss://u:LEAK-HUB@home.example.com"}});
        let public = result.as_value(false).to_string();
        assert!(!public.contains("LEAK"), "{public}");
        assert!(public.contains("home.example.com"));
        let secret = result.as_value(true).to_string();
        assert!(
            secret.contains("LEAK-ENDPOINT") && secret.contains("LEAK-HUB"),
            "as_value(true) must keep the real values"
        );
    }

    #[test]
    fn bootstrap_summary_redacts_hub_and_client_secrets_unless_requested() {
        let result = bootstrap_result_with_secrets();

        // Non-secret view keeps structure but redacts every credential subkey.
        let public = result.as_value(false);
        assert_eq!(public["client"]["id"], "client-1");
        assert_eq!(public["client"]["spec"]["apiKey"], "<redacted>");
        assert_eq!(public["client"]["spec"]["password"], "<redacted>");
        assert_eq!(public["client"]["spec"]["cryptoKey"], "<redacted>");
        assert_eq!(public["hub"]["spec"]["broker_password"], "<redacted>");

        // Explicit secret view keeps the real values (persistence path).
        let full = result.as_value(true);
        assert_eq!(full["client"]["spec"]["apiKey"], "api-LIVE");
        assert_eq!(full["client"]["spec"]["password"], "cpw-LIVE");
        assert_eq!(full["client"]["spec"]["cryptoKey"], "ck-LIVE");
        assert_eq!(full["hub"]["spec"]["broker_password"], "hub-LIVE-SECRET");
    }

    #[test]
    fn bootstrap_result_debug_never_leaks_client_credentials() {
        let debug = format!("{:?}", bootstrap_result_with_secrets());
        for secret in [
            "ak-LIVE",
            "pw-LIVE",
            "api-LIVE",
            "cpw-LIVE",
            "ck-LIVE",
            "hub-LIVE-SECRET",
        ] {
            assert!(!debug.contains(secret), "Debug leaked {secret}: {debug}");
        }
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn bootstrap_summary_redacts_metadata_and_initial_identify_key_alias() {
        let identity = Identity::from_value(json!({
            "access_key": "access",
            "password": "secret",
            "site_id": "site",
            "default_master": "https://hub.example.com",
            "metadata": {"owner": "owner-1", "auth_token": "meta-LIVE-SECRET"}
        }))
        .unwrap();
        let result = BootstrapIdentityResult {
            identity,
            hub: json!({"id": "hub-1"}),
            client: json!({
                "id": "client-1",
                "initial_identify": {"key": "ak-LIVE-ALIAS", "password": "pw-LIVE"}
            }),
            endpoint: None,
        };

        // Non-secret view: metadata secrets and the `initial_identify.key` alias
        // (which `Identity::from_value` reads as the access key) are redacted.
        let public = result.as_value(false);
        assert_eq!(public["identity"]["metadata"]["auth_token"], "<redacted>");
        assert_eq!(public["identity"]["metadata"]["owner"], "owner-1");
        assert_eq!(public["client"]["initial_identify"]["key"], "<redacted>");
        assert_eq!(
            public["client"]["initial_identify"]["password"],
            "<redacted>"
        );

        // Explicit secret view keeps the real values (persistence path).
        let full = result.as_value(true);
        assert_eq!(
            full["identity"]["metadata"]["auth_token"],
            "meta-LIVE-SECRET"
        );
        assert_eq!(full["client"]["initial_identify"]["key"], "ak-LIVE-ALIAS");

        // `{:?}` must not leak either secret.
        let debug = format!("{result:?}");
        assert!(
            !debug.contains("meta-LIVE-SECRET"),
            "Debug leaked metadata: {debug}"
        );
        assert!(
            !debug.contains("ak-LIVE-ALIAS"),
            "Debug leaked key alias: {debug}"
        );
    }

    #[test]
    fn login_options_debug_redacts_mfa_codes() {
        let opts = LoginOptions {
            scope: Some("hubs:read".to_string()),
            otp_code: Some("123456".to_string()),
            recovery_code: Some("recovery-LIVE-SECRET".to_string()),
        };
        let debug = format!("{opts:?}");
        assert!(debug.contains("hubs:read"));
        assert!(!debug.contains("123456"), "Debug leaked otp: {debug}");
        assert!(
            !debug.contains("recovery-LIVE-SECRET"),
            "Debug leaked recovery: {debug}"
        );
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn device_authorization_debug_redacts_device_code_and_raw() {
        let auth = DeviceAuthorization::from_value(json!({
            "device_code": "dc-LIVE-SECRET",
            "user_code": "WDJB-MJHT",
            "verification_uri": "https://example.com/device",
            "expires_in": 900,
            "interval": 5
        }))
        .unwrap();
        let debug = format!("{auth:?}");
        assert!(
            !debug.contains("dc-LIVE-SECRET"),
            "Debug leaked code: {debug}"
        );
        // The user code is meant to be shown to the end user.
        assert!(debug.contains("WDJB-MJHT"));
        assert!(debug.contains("<redacted>"));
    }

    #[tokio::test]
    async fn unstructured_error_bodies_do_not_echo_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (server, _) = spawn_recording_server(listener, 4, |request| {
            let body = if request.starts_with("GET /v1/hubs/plain ") {
                "password=RAW-SECRET"
            } else if request.starts_with("GET /v1/hubs/scalar ") {
                r#""RAW-SECRET""#
            } else if request.starts_with("GET /v1/hubs/array ") {
                r#"["RAW-SECRET"]"#
            } else {
                r#"{"detail":"safe diagnostic","password":"RAW-SECRET"}"#
            };
            ("500 Internal Server Error", body)
        });
        let control = ControlPlane::new(format!("http://{address}"), Some("token".into()));
        let mut failures = Vec::new();
        for id in ["plain", "scalar", "array", "object"] {
            failures.push(control.get_hub(id).await.unwrap_err().to_string());
        }
        server.join().unwrap();
        for error in &failures {
            assert!(error.contains("500"));
            assert!(
                !error.contains("RAW-SECRET"),
                "raw credentials reached the returned error"
            );
        }
        assert!(failures[3].contains("safe diagnostic"));
    }

    #[test]
    fn credential_aliases_are_redacted_in_errors_and_debug_without_changing_serialization() {
        let mut result = bootstrap_result_with_secrets();
        let fields = json!({
            "detail": "safe diagnostic",
            "Authorization": "ALIAS-SECRET",
            "client_secret": "ALIAS-SECRET",
            "PRIVATE-KEY": "ALIAS-SECRET",
            "nested": [{"apiSecret": "ALIAS-SECRET", "secret_key": "ALIAS-SECRET"}],
            "credentials": {"custom": "ALIAS-SECRET"}
        });
        result.client = fields.clone();
        result.identity.metadata = fields.as_object().unwrap().clone();
        let detail = server_error_detail(&fields.to_string());
        let debug = format!("{result:?}");
        let public = result.as_value(false).to_string();
        for text in [detail, debug, public] {
            assert!(!text.contains("ALIAS-SECRET"), "credential alias leaked");
            assert!(text.contains("safe diagnostic"));
        }
        assert_eq!(result.as_value(true)["client"], fields);
        assert_eq!(
            serde_json::to_value(&result.identity).unwrap()["metadata"],
            fields
        );
    }

    #[test]
    fn server_error_detail_redacts_secret_keys_and_bounds_length() {
        // Secret keys an error body might echo are redacted; other detail stays.
        let redacted =
            server_error_detail(r#"{"detail":"bad request","password":"pw-LIVE-SECRET"}"#);
        assert!(redacted.contains("bad request"));
        assert!(
            !redacted.contains("pw-LIVE-SECRET"),
            "detail leaked secret: {redacted}"
        );

        // Multi-line / oversized bodies are collapsed to one bounded line.
        let big = format!("line-one\nline-two\n{}", "x".repeat(500));
        let bounded = server_error_detail(&big);
        assert!(!bounded.contains('\n'), "detail kept newlines: {bounded}");
        assert!(
            bounded.chars().count() <= 203,
            "detail not bounded: {bounded}"
        );
    }
}
