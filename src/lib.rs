//! Rust SDK for direct Thalovant HiveMind HTTPS clients and agents.

pub mod chat_apps;
pub mod client;
pub mod constants;
pub mod context;
mod request_helpers;
pub use request_helpers::{
    build_location, request_context, speakable, LocationOptions, RequestContextOptions,
};
pub mod control;
pub mod errors;
pub mod events;
pub mod hive;
pub mod home;
pub mod hubs;
pub mod identity;
pub mod intents;
pub mod intercom;
mod loopback;
mod moves;
pub mod native_auth;
pub mod noise;
pub mod noise_store;
pub mod protocols;
mod question;
mod redact;
mod refusal;
pub mod rich;
pub mod stream;
mod tls;
pub mod transport;
pub mod wire;

pub use chat_apps::{
    Bridge, BridgeAllowance, BridgeAllowedChat, BridgeAvatar, BridgeBot, BridgeChat,
    BridgeChatList, BridgeConnectorRef, BridgeCreate, BridgeCredentials, BridgeHold,
    BridgeHoldReason, BridgeInviteLinks, BridgeListOptions, BridgeNetworkOffer, BridgeNetworks,
    BridgePhase, BridgeSessionScope, BridgeState, BridgeStatus, BridgeStatusReason,
    BridgeStatusSource, BridgeTestResult, BridgeUpdate, ChatAppConnector, ChatAppHelper,
    ChatAppOptions, ChatAppRelease, ChatAppSecretField, ChatAppStatus, ChatAppTargets,
    LocalizedText, SecretValue,
};
pub use client::{
    ActionOptions, AskOptions, Client, CodeOptions, Conversation, ConversationOptions,
    QueryOptions, RequestOptions,
};
pub use constants::*;
pub use context::{build_client_context, ClientContextOptions};
pub use control::{
    AccountProfile, AnalyticsOverviewOptions, ApiToken, BootstrapIdentityOptions,
    BootstrapIdentityResult, BrowserLoginOptions, BrowserOpener, BrowserPrompt, ClientListOptions,
    ControlPlane, DeviceAuthorization, DeviceLoginOptions, DeviceLoginRequest, DevicePrompt,
    HubSkillWaitOptions, InteractiveLoginOptions, LoginMethod, LoginOptions,
    MarketplaceSkillsOptions, MemoryListOptions, OperationResource, OperationStatus,
    ReleaseOptions, SkillInstallOptions, CONNECTION_TYPE_CONNECTOR, CONNECTION_TYPE_HOME_ASSISTANT,
    DEFAULT_ADMISSION_TIMEOUT, DEFAULT_CONTROL_API_URL, DEFAULT_DEVICE_POLL_INTERVAL,
    DEFAULT_OPERATION_POLL_INTERVAL, DEFAULT_SKILL_SOURCE_TYPE, HOME_ASSISTANT_CLIENT_ID,
    HOME_ASSISTANT_SCOPES,
};
pub use errors::{connection_problem_code, ApiProblem, ApiRefusal, Result, ThalovantError};
pub use events::{
    context_with_correlation, event_matches_context, merge_context, new_request_id, new_session_id,
    reply_context, utterance_payload, Context, Data, Event, Reply,
};
// `ERROR_CODES` and `RESPONSE_TYPES` stay in `home`: at the crate root they
// would read as API error codes, which they are not.
pub use home::{
    answer_home_request, answer_home_request_within, answer_home_requests, decode_references,
    home_response, plain_speech, HomeAnswer, HomeRequest, HomeRequestSubscription, Replier,
    DEFAULT_HOME_HANDLER_TIMEOUT, HOME_REQUEST, HOME_REQUEST_TIMEOUT, HOME_RESPONSE,
};
pub use identity::{default_config_path, Identity, MqttBrokerCredentials};
pub use intents::{
    nearest_hub_language, HubFallback, HubIntent, HubIntentCapabilities, HubIntentInventory,
    HubSkillIntents, IntentDefinition, IntentDescribeOptions, IntentInventoryOptions,
    IntentInventorySource, IntentListOptions, IntentRegistration, DEFAULT_INTENT_TIMEOUT,
    DESCRIBE_BATCH, FALLBACK_CAPABILITY, FALLBACK_PROBE_TIMEOUT,
};
pub use intercom::{
    announcement_text, AnnounceOptions, Announcement, AnnouncementList, AnnouncementListOptions,
    AnnouncementStatus, DeliveryStatus, IntercomDelivery, IntercomDnd, IntercomPolicy,
    IntercomPriority, IntercomQuietHours, IntercomRepeat, IntercomSettings, IntercomSpeaker,
    IntercomSpeakerList, IntercomSpeakerUpdate, IntercomTargets, IntercomUnavailableReason,
    DELIVERY_DETAIL_CODES, INTERCOM_READ_SCOPE, INTERCOM_SEND_SCOPE, INTERCOM_URGENT_SCOPE,
    MAX_ANNOUNCEMENT_SPEAKERS, MAX_ANNOUNCEMENT_TEXT, MAX_GROUPS, MAX_GROUP_LENGTH,
    MAX_IDEMPOTENCY_KEY_LENGTH, MAX_REPEAT_INTERVAL_SECONDS, MAX_REPEAT_TIMES, MAX_ROOM_LENGTH,
    MAX_TARGET_NAMES, MAX_TARGET_NAME_LENGTH, MAX_TIMEZONE_LENGTH, MIN_REPEAT_INTERVAL_SECONDS,
};
pub use noise::{
    canonical_json, derive_psk, noise_protocol_name, select_noise_options, NoiseFrame,
    NoiseHandshake, NoiseSession, NOISE_PATTERN_KK, NOISE_PATTERN_XX, NOISE_SUITES, PROTOCOL_V3,
};
pub use noise_store::{
    forget_cached_psk, forget_noise_pin, load_cached_psk, load_noise_pin, load_or_create_noise_key,
    noise_state_dir, pin_hub_key, save_cached_psk, NOISE_KEY_FILENAME, NOISE_PINS_FILENAME,
    NOISE_PSK_FILENAME,
};
pub use protocols::{
    endpoint_from_domain, select_data_plane_endpoint, HubDataPlaneEndpoints, HubProtocol,
    HubProtocolSettings, SelectedHubEndpoint, DEFAULT_PROTOCOL_PREFERENCE,
};
pub use rich::{display_items_from_event_data, rich_media_from_data, strip_ssml, DisplayItem};
pub use stream::{EventPredicate, EventStream, ListenOptions};
pub use transport::{
    close_refuses, close_refuses_after, mqtt_topics_for_identity, HttpTransport, MqttTopicSet,
    MqttTransport, RuntimeTransport, TransportConnectionInfo, TransportConnectionPhase,
    TransportHealth, WssTransport, CLOSE_CODE_GRACE, REFUSAL_CLOSE_CODES, REFUSAL_SETTLE,
};
pub use wire::{decode_hive_binary_frame, encode_hive_binary_frame};

mod language_matching;
pub mod listing;
pub use language_matching::closest_language;
pub use listing::{
    as_sentence, speakable_with_language, IntentExampleOptions, ListingData, ListingLanguage,
    ListingRules, DEFAULT_LISTING,
};

pub mod inventory;
pub use inventory::{
    common_affix, compare_names, friendly_title, humanize, languages_present, strip_affix, Intent,
    Inventory, InventoryCache, Skill,
};
pub mod session;
pub use session::{
    hub_hostname, HandlerId, HubSession, HubSessionEvent, HubSessionPolicy, LinkDecision,
    LinkOutcome, LinkSupervisor, OriginAttempt, OriginPreference, WeakHubSession,
    DEFAULT_REFUSAL_GRACE, DEFAULT_SETTLE_WINDOW,
};
