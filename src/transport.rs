use crate::{
    constants::DEFAULT_USER_AGENT,
    errors::{Result, ThalovantError},
    events::{event_from_bus_payload, Data, Event, ThalovantBinary},
    identity::{Identity, MqttBrokerCredentials},
    noise::{
        build_prologue, canonical_json, derive_psk, noise_protocol_name, select_noise_options,
        NoiseFrame, NoiseHandshake, NoiseSession,
    },
    noise_store::{
        adopt_legacy_key, forget_cached_psk, load_cached_psk, load_noise_pin,
        load_or_create_noise_key, noise_state_dir, pin_hub_key, save_cached_psk,
    },
    protocols::HubProtocol,
    question::Unsent,
    tls::ensure_rustls_provider,
    wire::decode_hive_binary_frame,
};
use base64::{engine::general_purpose, Engine as _};
use futures_util::{SinkExt, StreamExt};
use rumqttc::{
    AsyncClient, Event as MqttEvent, LastWill, MqttOptions, Packet, QoS, TlsConfiguration,
    Transport,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU8, Ordering},
        Arc,
    },
    time::{Duration, SystemTime},
};
use tokio::{
    net::TcpStream,
    sync::{broadcast, oneshot, Mutex, Notify},
    task::JoinHandle,
    time::{sleep, timeout, timeout_at, Instant},
};
use tokio_tungstenite::{
    connect_async, tungstenite::Message as WebSocketMessage, MaybeTlsStream, WebSocketStream,
};
use url::Url;

#[derive(Clone, Debug, Default)]
pub struct TransportHealth {
    pub connected: bool,
    pub handshake_complete: bool,
    pub transport_alive: bool,
    pub last_error: Option<String>,
    pub connection: TransportConnectionInfo,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum TransportConnectionPhase {
    #[default]
    Idle,
    Connecting,
    Handshake,
    Ready,
    Closed,
    Error,
}

#[derive(Clone, Debug)]
pub struct TransportConnectionInfo {
    pub phase: TransportConnectionPhase,
    pub started_at: Option<SystemTime>,
    pub connected_at: Option<SystemTime>,
    pub transport_open_ms: Option<f64>,
    pub socket_open_ms: Option<f64>,
    pub handshake_ms: Option<f64>,
    pub connect_ms: Option<f64>,
    pub last_error: Option<String>,
}

impl Default for TransportConnectionInfo {
    fn default() -> Self {
        Self {
            phase: TransportConnectionPhase::Idle,
            started_at: None,
            connected_at: None,
            transport_open_ms: None,
            socket_open_ms: None,
            handshake_ms: None,
            connect_ms: None,
            last_error: None,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct HiveMessage {
    pub msg_type: String,
    #[serde(default)]
    pub payload: Map<String, Value>,
    /// Set only on a BINARY frame, whose payload is bytes rather than JSON.
    #[serde(skip)]
    pub binary: Option<ThalovantBinary>,
    #[serde(default)]
    pub metadata: Map<String, Value>,
    #[serde(default)]
    pub route: Vec<Value>,
    #[serde(default)]
    pub node: Option<Value>,
    #[serde(default)]
    pub target_site_id: Option<Value>,
    #[serde(default)]
    pub target_pubkey: Option<Value>,
    #[serde(default)]
    pub source_peer: Option<Value>,
}

#[derive(Clone)]
pub enum RuntimeTransport {
    Http(HttpTransport),
    Wss(WssTransport),
    Mqtt(MqttTransport),
}

#[derive(Default)]
struct ConnectionControl {
    active_replies: std::sync::Mutex<std::collections::HashSet<(bool, String)>>,
    /// When each fire-and-forget utterance went out; see
    /// [`RuntimeTransport::utterances_in_flight`].
    untracked_sends: std::sync::Mutex<std::collections::VecDeque<std::time::Instant>>,
    gate: Mutex<()>,
    generation: std::sync::atomic::AtomicU64,
    /// The last time this client was seen to have a ready link, as a number
    /// from `proofs`; 0 when it was not since it was last closed and since a
    /// question last waited a whole window in vain.
    link_proven: std::sync::atomic::AtomicU64,
    /// How many times a ready link was seen.
    proofs: std::sync::atomic::AtomicU64,
    /// How many times the client has been closed; a change ends a question's wait.
    closes: std::sync::atomic::AtomicU64,
    cancelled: AtomicBool,
    active_attempt: AtomicBool,
    retired: Notify,
    /// Woken whenever the link goes down (closed by either side, or failed);
    /// see [`RuntimeTransport::stopped`].
    stopped: Notify,
    /// What a failed handshake said about the credentials, kept typed across
    /// the task that read it: a refusal, or a changed hub key.
    verdict: std::sync::Mutex<Option<HandshakeVerdict>>,
    /// The attempt just made was KK and did not authenticate: the next one,
    /// made at once, uses XX.
    kk_failed: AtomicBool,
    /// This attempt uses XX whatever is pinned.
    force_xx: AtomicBool,
    /// Whether the hub has sent a frame that decrypted under this link's
    /// session keys: then it accepted the credentials, and no close after it
    /// is a refusal ([`close_refuses_after`]). Any frame counts -- JSON,
    /// WIRE-1 binary, a chunk of a larger message, the hub's encrypted HELLO.
    heard: AtomicBool,
    /// Whether this link's handshake completed over XX.
    completed_xx: AtomicBool,
    /// Whether the link's refusal came right as an XX handshake ended, with
    /// nothing from the hub in between: the hub refused this client's own
    /// static key ([`ThalovantError::is_client_key_rejected`]).
    key_rejected: AtomicBool,
    /// Over HTTPS: a request of this link's session was answered 401 or 403
    /// after its handshake completed, before any frame from the hub.
    refused_after_handshake: AtomicBool,
    /// Where this client's key is kept when no folder was named.
    key_folder: std::sync::Mutex<KeyFolder>,
    /// What the hub made of the session last opened; see [`LinkVerdict`].
    link: std::sync::Mutex<Arc<LinkVerdict>>,
}

/// What the hub made of one session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    /// Not known yet: the handshake has not ended, or it ended over XX and
    /// the hub has neither spoken nor kept the link through the refusal
    /// window.
    Pending,
    /// The hub holds the session.
    Accepted,
    /// The hub closed it the way it refuses credentials, before anything
    /// said it held it; `key_rejected` when that was right after XX.
    Refused { key_rejected: bool },
    /// It ended any other way first, or there never was one.
    Ended,
}

/// The hub's verdict on one session, kept for whoever waits on that session.
///
/// The end of an XX handshake is this side having written its last message,
/// which carries its static key: the hub answers that with silence when it
/// accepts and with a close when it refuses. So a session's handshake ending
/// does not say the hub holds it. One of these does:
///
/// - the handshake was KK, whose answer the hub could only write with this
///   client's pinned key and the password;
/// - the hub sent a frame that decrypted under the session's keys;
/// - the link is still open [`REFUSAL_SETTLE`] after the handshake, once the
///   reader has looked at the socket past that time ([`READER_TURNS`]);
/// - the carrier answers every request (HTTPS polling): a session the hub
///   aborted is answered 401, the encrypted HELLO first.
///
/// One per session, never a flag on the transport: a send holds the verdict
/// of the session it wrote on, so a redial or a disconnect that moves the
/// transport on meanwhile changes neither what the send is told nor when it
/// is woken. MQTT has no close to read, so its sessions count as held once
/// their handshake ends, as before.
pub(crate) struct LinkVerdict {
    state: tokio::sync::watch::Sender<Verdict>,
    /// Whether the session's handshake was XX: a refusal of it is then the
    /// hub refusing this client's own key. Kept here because the transport's
    /// own record is reset by the next dial.
    after_xx: AtomicBool,
}

impl Default for LinkVerdict {
    /// No session: nothing for a hub to have confirmed.
    fn default() -> Self {
        Self::starting(Verdict::Ended)
    }
}

impl LinkVerdict {
    fn starting(verdict: Verdict) -> Self {
        Self {
            state: tokio::sync::watch::Sender::new(verdict),
            after_xx: AtomicBool::new(false),
        }
    }

    fn now(&self) -> Verdict {
        *self.state.borrow()
    }

    /// Whether the hub's verdict is still out.
    pub(crate) fn pending(&self) -> bool {
        self.now() == Verdict::Pending
    }

    /// Whether the hub is known to hold the session.
    pub(crate) fn accepted(&self) -> bool {
        self.now() == Verdict::Accepted
    }

    /// Settle a verdict that is still out; one already in stands. A session
    /// the hub held does not become refused by a later close, and a refusal
    /// read from the hub is not undone by the teardown that follows it.
    fn settle(&self, verdict: Verdict) {
        self.state.send_if_modified(|current| {
            let settles = *current == Verdict::Pending;
            if settles {
                *current = verdict;
            }
            settles
        });
    }

    fn accept(&self) {
        self.settle(Verdict::Accepted);
    }

    /// Wait for the verdict to be in.
    async fn settled(&self) -> Verdict {
        let mut state = self.state.subscribe();
        let settled = state
            .wait_for(|verdict| *verdict != Verdict::Pending)
            .await
            .map(|verdict| *verdict);
        // The sender is this verdict's own, so it cannot have gone.
        settled.unwrap_or_else(|_| self.now())
    }
}

/// The key-folder rule for an identity read from a file: see
/// [`RuntimeTransport::use_identity_file`].
#[derive(Clone, Default)]
struct KeyFolder {
    /// The folder tied to the identity file.
    identity_dir: Option<PathBuf>,
    /// The folder a first use copies this identity's key from, when it met
    /// this identity's hub: the SDK's previous default. `None` once a folder
    /// is named.
    adopt_from: Option<PathBuf>,
}

/// What a failed handshake said about the credentials.
enum HandshakeVerdict {
    Refused(String),
    KeyChanged(String),
}

impl ConnectionControl {
    /// Forget what the last link said about itself: a new attempt starts.
    fn reset_link(&self) {
        self.heard.store(false, Ordering::Release);
        self.completed_xx.store(false, Ordering::Release);
        self.key_rejected.store(false, Ordering::Release);
        self.refused_after_handshake.store(false, Ordering::Release);
    }

    /// The verdict of the session last opened.
    fn verdict(&self) -> Arc<LinkVerdict> {
        self.link
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// A new session starts, its verdict out. The one before it is over:
    /// whoever still waits on it is told so, with its refusal if it had one.
    /// Called once the old link is torn down, so what that link said about
    /// itself up to its last moment is forgotten here as well.
    fn begin_session(&self) -> Arc<LinkVerdict> {
        self.reset_link();
        let session = Arc::new(LinkVerdict::starting(Verdict::Pending));
        let previous = std::mem::replace(
            &mut *self
                .link
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            session.clone(),
        );
        previous.settle(Verdict::Ended);
        session
    }

    /// The first bytes of a message are about to go out. The send path holds
    /// the noise channel here, and a session's channel is cleared before the
    /// next session begins, so the session last opened is the one that
    /// carries them: tell the send that waits on its verdict ([`Carrier`]).
    fn write_begins(&self) {
        let _ = CARRIER.try_with(|carrier| {
            let _ = carrier.carried.set(Carried {
                session: self.verdict(),
                closes: self.closes.load(Ordering::Acquire),
            });
        });
    }

    /// A ready link was seen just now.
    fn link_is_proven(&self) {
        let proof = self.proofs.fetch_add(1, Ordering::AcqRel) + 1;
        self.link_proven.store(proof, Ordering::Release);
    }

    /// The link is down: the session last opened is over, and whoever waits
    /// on its verdict or on the link ([`RuntimeTransport::stopped`]) is woken.
    fn link_down(&self) {
        self.verdict().settle(Verdict::Ended);
        self.stopped.notify_waiters();
    }

    fn key_folder(&self) -> KeyFolder {
        self.key_folder
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// A folder was named: no key is copied into it from elsewhere.
    fn named_folder(&self) {
        self.key_folder
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .adopt_from = None;
    }

    /// Keep what a failed receive said: its typed verdict, and whether it
    /// was a KK attempt that did not authenticate.
    fn note_failure(&self, error: &ThalovantError, channel: Option<&NoiseChannel>) {
        let verdict = match error {
            ThalovantError::Connection(message) if error.is_hub_refused() => {
                HandshakeVerdict::Refused(message.clone())
            }
            ThalovantError::Connection(message) if error.is_hub_key_changed() => {
                HandshakeVerdict::KeyChanged(message.clone())
            }
            _ => return,
        };
        *self
            .verdict
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(verdict);
        if channel.is_some_and(|channel| channel.kk_failed) {
            self.kk_failed.store(true, Ordering::Release);
        }
    }

    /// The hub closed with a refusal code during the handshake. After a KK
    /// first message that is what a hub does when it cannot authenticate it:
    /// the password changed, or its own key did. Only XX tells which.
    fn note_refusal_close(&self, code: u16, kk_pending: bool) {
        *self
            .verdict
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(HandshakeVerdict::Refused(
            ThalovantError::hub_refused(format!(
                "the hub closed the link during the handshake (code {code}): it does not accept these credentials, or not yet"
            ))
            .into_connection_message(),
        ));
        if kk_pending {
            self.kk_failed.store(true, Ordering::Release);
        }
    }

    /// The typed error a failed handshake is, or `fallback` when it said
    /// nothing about the credentials.
    fn typed(&self, fallback: ThalovantError) -> ThalovantError {
        match self
            .verdict
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            // Each message is a whole refusal or changed-key message, so the
            // error is the Connection it was when the verdict was kept.
            Some(HandshakeVerdict::Refused(message) | HandshakeVerdict::KeyChanged(message)) => {
                ThalovantError::Connection(message)
            }
            None => fallback,
        }
    }
}

/// RFC 6455 close codes that are the hub refusing the credentials, when they
/// come during the handshake or within [`REFUSAL_SETTLE`] after it. 1005 also
/// stands for a close frame with no status at all, which is what a hub sends
/// for an access key it does not know and after a Noise abort.
pub const REFUSAL_CLOSE_CODES: [u16; 3] = [1000, 1005, 1008];
/// How long after the handshake a refusal code still reads as a refusal.
pub const REFUSAL_SETTLE: Duration = Duration::from_millis(750);
/// How late a transport may learn a close's code for it still to count.
pub const CLOSE_CODE_GRACE: Duration = Duration::from_millis(250);
/// How many times the WebSocket reader looks at the socket again, the
/// runtime's I/O driver turning in between, after [`REFUSAL_SETTLE`] has run
/// out and before it believes a link that is still up. A program that held
/// the runtime, or a starved reader, meets the window's timer and a close the
/// hub sent long before in the same turn; counted in looks, not in time, so
/// that such a hold only delays the count and never lets it pass the reader.
const READER_TURNS: u8 = 3;
/// The longest a send or a health check waits for the hub's verdict on a
/// session, whatever happens: the refusal window, and ten seconds for a
/// reader held up behind a slow write. Reaching it is an error, never
/// acceptance.
const VERDICT_WAIT_LIMIT: Duration = Duration::from_millis(10_750);

/// Whether a close is the hub refusing the credentials rather than a drop.
///
/// `code` is the RFC 6455 close code (1005 for a close frame with no status),
/// `None` when the socket ended without a close frame. `closed_after_handshake`
/// is when the close happened, counted from the end of the handshake, or
/// `None` for a close during it -- any step of it. Its own time decides, not
/// when the transport reported it. `code_late` is how long after the close
/// the transport learnt the code.
///
/// A refusal is one of [`REFUSAL_CLOSE_CODES`], learnt within
/// [`CLOSE_CODE_GRACE`], during the handshake or within [`REFUSAL_SETTLE`]
/// after it. Everything else -- 1001, 1011, 1013, 1006, no close frame, a
/// close after the window, a code learnt too late -- is a drop.
///
/// This is [`close_refuses_after`] for a hub that has sent nothing since the
/// handshake.
pub fn close_refuses(
    code: Option<u16>,
    closed_after_handshake: Option<Duration>,
    code_late: Duration,
) -> bool {
    close_refuses_after(code, closed_after_handshake, code_late, false)
}

/// [`close_refuses`], knowing whether the hub had sent a frame that decrypted
/// under the new session's keys before it closed.
///
/// A hub refuses a client's key before it sends anything: hivemind-core
/// aborts right after reading the handshake's last message. So once a frame
/// from the hub has decrypted -- any frame: JSON, WIRE-1 binary, a chunk of a
/// larger message, the hub's own encrypted HELLO -- the hub accepted the
/// credentials, and a close after it is a drop, as a close after the window
/// is. A decryption that fails is not a frame from the hub.
pub fn close_refuses_after(
    code: Option<u16>,
    closed_after_handshake: Option<Duration>,
    code_late: Duration,
    after_authenticated_frame: bool,
) -> bool {
    let Some(code) = code else {
        return false;
    };
    !after_authenticated_frame
        && REFUSAL_CLOSE_CODES.contains(&code)
        && code_late <= CLOSE_CODE_GRACE
        && closed_after_handshake.is_none_or(|after| after <= REFUSAL_SETTLE)
}

/// Drops what is past the grace window, and any excess beyond the cap.
fn prune_untracked_sends(sends: &mut std::collections::VecDeque<std::time::Instant>) {
    let now = std::time::Instant::now();
    while sends
        .front()
        .is_some_and(|sent| now.duration_since(*sent) > crate::refusal::UNTRACKED_UTTERANCE_GRACE)
    {
        sends.pop_front();
    }
    while sends.len() > 1024 {
        sends.pop_front();
    }
}

/// Retains the shared transport identity without changing public Client literals.
pub(crate) struct ReplyReservation {
    transport: RuntimeTransport,
    key: (bool, String),
}

impl Drop for ReplyReservation {
    fn drop(&mut self) {
        self.transport
            .control()
            .active_replies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.key);
    }
}

impl ConnectionControl {
    async fn lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.gate.lock().await
    }
}

/// A dropped initiating connection retires only its own generation. Callers
/// waiting to join do not own this guard and cannot cancel another attempt.
struct ConnectionAttempt {
    transport: RuntimeTransport,
    generation: u64,
    complete: bool,
}

impl Drop for ConnectionAttempt {
    fn drop(&mut self) {
        self.transport
            .control()
            .active_attempt
            .store(false, Ordering::Release);
        if self.complete {
            return;
        }
        let transport = self.transport.clone();
        let generation = self.generation;
        transport.control().cancelled.store(true, Ordering::Release);
        if let RuntimeTransport::Wss(wss) = &transport {
            wss.state.session_valid.store(false, Ordering::Release);
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let control = transport.control();
                let _guard = control.lock().await;
                if control.generation.load(Ordering::Acquire) != generation {
                    return;
                }
                // Remote cleanup is owned but cannot extend the failed caller's
                // deadline. HTTP retains unacknowledged admission for retry.
                let _ = timeout(transport.cleanup_budget(), transport.disconnect_locked()).await;
            });
        }
    }
}

impl RuntimeTransport {
    /// Records a fire-and-forget utterance: nothing will wait on it, but the
    /// hub may refuse it, and that refusal carries no request id.
    /// Notes a fire-and-forget utterance, pruning as it goes: a client that
    /// only ever sends and never asks would otherwise keep one entry per send
    /// for as long as it lives.
    pub(crate) fn record_untracked_send(&self) {
        let mut sends = self
            .control()
            .untracked_sends
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sends.push_back(std::time::Instant::now());
        prune_untracked_sends(&mut sends);
    }

    pub(crate) fn utterances_in_flight(&self) -> (usize, usize, usize) {
        let control = self.control();
        let active = control
            .active_replies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let queries = active.iter().filter(|(query, _)| *query).count();
        let asks = active.len() - queries;
        drop(active);
        let mut sends = control
            .untracked_sends
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        prune_untracked_sends(&mut sends);
        (asks, queries, sends.len())
    }

    pub(crate) fn reserve_reply(&self, query: bool, id: &str) -> Result<ReplyReservation> {
        let key = (query, id.to_string());
        let mut active = self
            .control()
            .active_replies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !active.insert(key.clone()) {
            return Err(ThalovantError::Runtime(
                "reply correlation ID is already active on this transport".into(),
            ));
        }
        Ok(ReplyReservation {
            transport: self.clone(),
            key,
        })
    }

    pub fn for_protocol(identity: Identity, protocol: HubProtocol) -> Result<Self> {
        match protocol {
            HubProtocol::Https => Ok(Self::Http(HttpTransport::new(identity))),
            HubProtocol::Wss => {
                if identity.endpoint_for(HubProtocol::Wss).is_none() {
                    return Err(ThalovantError::UnsupportedProtocol(
                        "identity does not include a WSS endpoint".to_string(),
                    ));
                }
                Ok(Self::Wss(WssTransport::new(identity)))
            }
            HubProtocol::Mqtt => Ok(Self::Mqtt(MqttTransport::new(identity)?)),
        }
    }

    /// This transport, allowed (`true`) or not (`false`, the default) to dial
    /// a plain `ws://` hub that is not on this machine: see
    /// [`WssTransport::allow_cleartext`].
    ///
    /// Only WSS reads it. The HTTPS and MQTT transports refuse a cleartext
    /// endpoint whatever this says.
    pub fn allow_cleartext(self, allow: bool) -> Self {
        self.set_allow_cleartext(allow);
        self
    }

    /// [`RuntimeTransport::allow_cleartext`] for a transport that is not
    /// owned: every clone shares the setting.
    pub(crate) fn set_allow_cleartext(&self, allow: bool) {
        if let Self::Wss(transport) = self {
            transport
                .state
                .allow_cleartext
                .store(allow, Ordering::Release);
        }
    }

    pub fn identity(&self) -> &Identity {
        match self {
            Self::Http(transport) => transport.identity(),
            Self::Wss(transport) => transport.identity(),
            Self::Mqtt(transport) => transport.identity(),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        match self {
            Self::Http(transport) => transport.subscribe(),
            Self::Wss(transport) => transport.subscribe(),
            Self::Mqtt(transport) => transport.subscribe(),
        }
    }

    pub fn subscribe_hive(&self) -> broadcast::Receiver<HiveMessage> {
        match self {
            Self::Http(transport) => transport.subscribe_hive(),
            Self::Wss(transport) => transport.subscribe_hive(),
            Self::Mqtt(transport) => transport.subscribe_hive(),
        }
    }

    pub async fn connect(&self) -> Result<()> {
        self.connect_with_timeout(Duration::from_secs(20)).await
    }

    /// The last proof of a link this client had, or 0.
    pub(crate) fn link_proven(&self) -> u64 {
        self.control().link_proven.load(Ordering::Acquire)
    }

    /// A wait that began with `proof` ended in vain. A link proven since then
    /// stays proven: an older wait knows nothing about it.
    pub(crate) fn link_not_back_since(&self, proof: u64) {
        let _ = self.control().link_proven.compare_exchange(
            proof,
            0,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    pub(crate) fn closes(&self) -> u64 {
        self.control().closes.load(Ordering::Acquire)
    }

    pub(crate) fn note_close(&self) {
        self.control().closes.fetch_add(1, Ordering::AcqRel);
        self.control().link_proven.store(0, Ordering::Release);
    }

    /// While the guard lives, this link does not finish closing.
    #[cfg(test)]
    pub(crate) async fn hold_open_for_test(&self) -> impl Drop + '_ {
        self.control().lock().await
    }

    fn control(&self) -> &ConnectionControl {
        match self {
            Self::Http(transport) => &transport.state.lifecycle,
            Self::Wss(transport) => &transport.state.lifecycle,
            Self::Mqtt(transport) => &transport.state.lifecycle,
        }
    }

    /// Join an authenticated connection within one deadline. Only the caller
    /// that acquires an unfinished attempt owns its cancellation and cleanup.
    pub async fn connect_with_timeout(&self, duration: Duration) -> Result<()> {
        self.connect_unless_closed(duration, None).await
    }

    /// [`RuntimeTransport::connect_with_timeout`] for a caller that must not
    /// bring a link up once the client was closed: `closes` is how often it
    /// had been when the caller began. Checked while this holds the
    /// connection gate, so a link another caller made after that close is
    /// left alone, and one made here is taken down by the attempt's own
    /// cleanup, which nobody waits for.
    pub(crate) async fn connect_unless_closed(
        &self,
        duration: Duration,
        closes: Option<u64>,
    ) -> Result<()> {
        let closed = || closes.is_some_and(|closes| self.closes() != closes);
        let deadline = Instant::now() + duration;
        let control = self.control();
        let (guard, joining) = match control.gate.try_lock() {
            Ok(guard) => (guard, false),
            Err(_) => {
                let joining = control.active_attempt.load(Ordering::Acquire);
                (
                    timeout_at(deadline, control.lock())
                        .await
                        .map_err(|_| connection_timeout())?,
                    joining,
                )
            }
        };
        let _guard = guard;
        if closed() {
            return Err(client_closed());
        }
        let health = timeout_at(deadline, self.healthcheck())
            .await
            .map_err(|_| connection_timeout())?;
        if health.connected
            && health.handshake_complete
            && !control.cancelled.load(Ordering::Acquire)
        {
            control.link_is_proven();
            return Ok(());
        }
        if joining {
            return Err(ThalovantError::Connection(
                health.last_error.unwrap_or_else(|| {
                    "the shared connection attempt ended before authenticated readiness".into()
                }),
            ));
        }
        let generation = control.generation.fetch_add(1, Ordering::AcqRel) + 1;
        control.cancelled.store(false, Ordering::Release);
        control.active_attempt.store(true, Ordering::Release);
        let mut attempt = ConnectionAttempt {
            transport: self.clone(),
            generation,
            complete: false,
        };
        let retired = control.retired.notified();
        tokio::pin!(retired);
        retired.as_mut().enable();
        let result = timeout_at(deadline, async {
            if control.cancelled.load(Ordering::Acquire) {
                return Err(ThalovantError::Connection("connection was closed during authentication".into()));
            }
            tokio::select! {
            biased;
            _ = &mut retired => Err(ThalovantError::Connection("connection was closed during authentication".into())),
            result = self.connect_kk_then_xx() => result,
            }
        })
        .await
        .unwrap_or_else(|_| Err(connection_timeout()))
        .and_then(|()| if closed() { Err(client_closed()) } else { Ok(()) });
        attempt.complete = result.is_ok();
        if result.is_ok() {
            control.link_is_proven();
        }
        result
    }

    /// One connect: a KK attempt that did not authenticate -- its answer
    /// failed here, or the hub closed on it with a refusal code -- is
    /// followed at once by one XX attempt, whose outcome is the connect's.
    /// Only XX tells a changed password (a refusal) from a changed hub key.
    /// It is not a downgrade: the pin is still checked when XX completes.
    async fn connect_kk_then_xx(&self) -> Result<()> {
        let control = self.control();
        control.kk_failed.store(false, Ordering::Release);
        control.force_xx.store(false, Ordering::Release);
        let first = self.connect_attempt().await;
        if first.is_ok() || !control.kk_failed.swap(false, Ordering::AcqRel) {
            return first;
        }
        control.force_xx.store(true, Ordering::Release);
        let second = self.connect_attempt().await;
        control.force_xx.store(false, Ordering::Release);
        second
    }

    async fn connect_attempt(&self) -> Result<()> {
        *self
            .control()
            .verdict
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        self.control().reset_link();
        match self {
            Self::Http(transport) => transport.connect_locked().await,
            Self::Wss(transport) => transport.connect_locked().await,
            Self::Mqtt(transport) => transport.connect_locked().await,
        }
    }

    fn cleanup_budget(&self) -> Duration {
        if matches!(self, Self::Mqtt(_)) {
            Duration::from_secs(3)
        } else {
            Duration::from_secs(2)
        }
    }

    async fn disconnect_locked(&self) -> Result<()> {
        match self {
            Self::Http(transport) => transport.disconnect_inner().await,
            Self::Wss(transport) => transport.disconnect_inner().await,
            Self::Mqtt(transport) => transport.disconnect_inner().await,
        }
    }

    pub async fn disconnect(&self) -> Result<()> {
        self.control().cancelled.store(true, Ordering::Release);
        self.control().retired.notify_waiters();
        // Before the cleanup, which can take its time: whoever waits on the
        // session's verdict is told now that it is over. A refusal the hub
        // already sent stands.
        self.control().verdict().settle(Verdict::Ended);
        if let Self::Wss(wss) = self {
            wss.state.session_valid.store(false, Ordering::Release);
        }
        let transport = self.clone();
        let generation = self.control().generation.load(Ordering::Acquire);
        // The worker retains cleanup ownership even if this caller stops waiting.
        let worker = tokio::spawn(async move {
            let _guard = transport.control().lock().await;
            if transport.control().generation.load(Ordering::Acquire) != generation {
                return Ok(());
            }
            timeout(transport.cleanup_budget(), transport.disconnect_locked())
                .await
                .map_err(|_| {
                    ThalovantError::Timeout(
                        "transport cleanup timed out; reconnect retries owned cleanup".into(),
                    )
                })?
        });
        timeout(Duration::from_secs(2), worker)
            .await
            .map_err(|_| {
                ThalovantError::Timeout("transport cleanup continues after caller deadline".into())
            })?
            .map_err(|error| {
                ThalovantError::Connection(format!("cleanup worker failed: {error}"))
            })?
    }

    pub async fn healthcheck(&self) -> TransportHealth {
        match self {
            Self::Http(transport) => transport.healthcheck().await,
            Self::Wss(transport) => transport.healthcheck().await,
            Self::Mqtt(transport) => transport.healthcheck().await,
        }
    }

    pub async fn connection_info(&self) -> TransportConnectionInfo {
        self.healthcheck().await.connection
    }

    pub async fn emit_bus(
        &self,
        event_type: &str,
        data: Data,
        context: Map<String, Value>,
    ) -> Result<()> {
        match self {
            Self::Http(transport) => transport.emit_bus(event_type, data, context).await,
            Self::Wss(transport) => transport.emit_bus(event_type, data, context).await,
            Self::Mqtt(transport) => transport.emit_bus(event_type, data, context).await,
        }
    }

    pub async fn send_hive_message(&self, message: HiveMessage, encrypt: bool) -> Result<()> {
        match self {
            Self::Http(transport) => transport.send_hive_message(message, encrypt).await,
            Self::Wss(transport) => transport.send_hive_message(message, encrypt).await,
            Self::Mqtt(transport) => transport.send_hive_message(message, encrypt).await,
        }
    }

    /// Whether the hub's last close of this link read as a refusal of its
    /// credentials; see [`WssTransport::closed_refused`]. Over HTTPS, whether
    /// a request of the link's session was answered 401 or 403 after its
    /// handshake completed and before the hub sent anything, which is how the
    /// hub's listener refuses a session it aborted. Always `false` for MQTT,
    /// whose hubs do not say it at all.
    pub fn closed_refused(&self) -> bool {
        match self {
            Self::Wss(transport) => transport.closed_refused(),
            Self::Http(transport) => transport
                .state
                .lifecycle
                .refused_after_handshake
                .load(Ordering::Acquire),
            Self::Mqtt(_) => false,
        }
    }

    /// Whether that refusal came right as an XX handshake ended, with nothing
    /// from the hub in between: the hub refusing this client's own key.
    pub(crate) fn closed_key_rejected(&self) -> bool {
        self.control().key_rejected.load(Ordering::Acquire)
    }

    /// The error for a hub that refused the link right after its handshake
    /// ([`RuntimeTransport::closed_refused`]): the client's own key refused
    /// when the handshake was XX, else a plain refusal.
    pub(crate) async fn refusal_after_handshake(&self) -> ThalovantError {
        self.refusal(self.closed_key_rejected()).await
    }

    /// The error for a refusal right after a handshake, `key_rejected` when
    /// that handshake was XX. Told rather than read from the transport, for
    /// a session other than its last: the next dial resets that record.
    async fn refusal(&self, key_rejected: bool) -> ThalovantError {
        if !key_rejected {
            return ThalovantError::hub_refused(
                "the hub closed the link right after the handshake: it does not accept these credentials, or not yet",
            );
        }
        let (folder, other) = self.key_folders().await;
        let text = |path: Option<PathBuf>| path.map(|path| path.to_string_lossy().into_owned());
        ThalovantError::client_key_rejected(text(folder).as_deref(), text(other).as_deref())
    }

    /// The hub's verdict on the session last opened, for a send to take hold
    /// of before it writes and ask afterwards ([`RuntimeTransport::held`]).
    pub(crate) fn verdict(&self) -> Arc<LinkVerdict> {
        self.control().verdict()
    }

    /// Return once the hub is known to hold the session `verdict` belongs
    /// to; fail if that session ended first.
    ///
    /// `connect()` returns when this side has finished the handshake, which
    /// after XX is before the hub has judged it. This waits for the hub's
    /// side: not at all when the session is already held (see
    /// [`LinkVerdict`]), else until the hub sends a frame under the session's
    /// keys, the refusal window ([`REFUSAL_SETTLE`] from the end of the
    /// handshake) passes with the link up, or the link closes. A session the
    /// hub closed the way it refuses fails with that refusal
    /// ([`ThalovantError::is_client_key_rejected`] after XX, else
    /// [`ThalovantError::is_hub_refused`]); one that ended any other way, or
    /// whose verdict did not come within [`VERDICT_WAIT_LIMIT`], with a
    /// [`ThalovantError::Connection`]. Running out of time is never
    /// acceptance.
    pub(crate) async fn held(&self, verdict: &LinkVerdict) -> Result<()> {
        match timeout(VERDICT_WAIT_LIMIT, verdict.settled()).await {
            Ok(Verdict::Accepted) => Ok(()),
            Ok(Verdict::Refused { key_rejected }) => Err(self.refusal(key_rejected).await),
            Ok(Verdict::Ended) => Err(ThalovantError::Connection(
                "the link to the hub closed before the hub had confirmed the session".into(),
            )),
            Ok(Verdict::Pending) | Err(_) => Err(ThalovantError::Connection(
                "the hub did not confirm the session in time".into(),
            )),
        }
    }

    /// The folder this client's key is in, and the other folder another
    /// program reading the same identity likely keeps its own key in: the
    /// one tied to the identity file, or else the SDK's default.
    async fn key_folders(&self) -> (Option<PathBuf>, Option<PathBuf>) {
        let named = match self {
            Self::Http(transport) => transport.state.noise_state_dir.lock().await.clone(),
            Self::Wss(transport) => transport.state.noise_state_dir.lock().await.clone(),
            Self::Mqtt(transport) => transport.state.noise_state_dir.lock().await.clone(),
        };
        let default = noise_state_dir().ok();
        let Some(used) = named.or_else(|| default.clone()) else {
            return (None, None);
        };
        let other = [self.control().key_folder().identity_dir, default]
            .into_iter()
            .flatten()
            .find(|candidate| !same_dir(candidate, &used));
        (Some(used), other)
    }

    /// Apply the key-folder rule to a client whose identity was read from
    /// `file`, when no folder was named for it.
    ///
    /// The hub pins one client key per connection, so every program that
    /// uses one identity must present the same key: the key is kept in the
    /// folder the identity file is in (its `noise_key` and `noise_pins.json`
    /// beside it), so every program reading that file shares it. The SDK's
    /// default folder is the config file's own, so
    /// `~/.config/thalovant/identity.json` keeps its key exactly where it
    /// always was. A folder that cannot be written falls back to the
    /// default. The first time the folder is used, when it holds no key, the
    /// key and the hub pins are copied -- never moved -- from the default
    /// folder, if that key has met this identity's hub.
    pub(crate) fn use_identity_file(&self, file: &Path) {
        let Some(IdentityKeyFolder {
            dir,
            keep_here,
            adopt_from,
        }) = identity_key_folder(file, noise_state_dir().ok().as_deref())
        else {
            return;
        };
        *self
            .control()
            .key_folder
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = KeyFolder {
            identity_dir: Some(dir.clone()),
            adopt_from,
        };
        if !keep_here {
            return;
        }
        // A client just built: nothing else holds its lock yet.
        let slot = match self {
            Self::Http(transport) => transport.state.noise_state_dir.try_lock(),
            Self::Wss(transport) => transport.state.noise_state_dir.try_lock(),
            Self::Mqtt(transport) => transport.state.noise_state_dir.try_lock(),
        };
        if let Ok(mut slot) = slot {
            slot.get_or_insert(dir);
        }
    }

    /// Hand `event` to this transport's subscribers as if the hub had sent it.
    #[cfg(test)]
    pub(crate) fn deliver_for_test(&self, event: Event) {
        let _ = match self {
            Self::Http(transport) => transport.state.bus_tx.send(event),
            Self::Wss(transport) => transport.state.bus_tx.send(event),
            Self::Mqtt(transport) => transport.state.bus_tx.send(event),
        };
    }

    /// Close this link as a hub would: with a refusal of the credentials, or
    /// as a drop.
    #[cfg(test)]
    pub(crate) async fn close_for_test(&self, refused: bool) {
        match self {
            Self::Wss(transport) => {
                transport
                    .state
                    .closed_refused
                    .store(refused, Ordering::Release);
                transport.mark_disconnected().await;
            }
            Self::Http(transport) => {
                assert!(!refused, "only a WSS link says it was refused");
                let _ = transport.disconnect_inner().await;
            }
            Self::Mqtt(transport) => {
                assert!(!refused, "only a WSS link says it was refused");
                transport.mark_disconnected().await;
            }
        }
    }

    /// Resolves once the link is not up: closed by either side, or failed.
    ///
    /// Woken by the transport as the link goes down, so a caller hears of a
    /// drop at once rather than at its next probe. A session a failed send
    /// invalidated reads as down without such a wake, so a caller that must
    /// not miss one also looks at its own cadence.
    pub(crate) async fn stopped(&self) {
        let control = self.control();
        loop {
            let woken = control.stopped.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            if matches!(
                self.connection_info().await.phase,
                TransportConnectionPhase::Closed | TransportConnectionPhase::Error
            ) {
                return;
            }
            woken.await;
        }
    }
}

/// The session a message went out on, noted as its first bytes did.
pub(crate) struct Carried {
    /// The hub's verdict on that session.
    pub(crate) session: Arc<LinkVerdict>,
    /// How often the caller had closed the client by then.
    pub(crate) closes: u64,
}

/// What a send and its write tell each other.
#[derive(Default)]
struct Carrier {
    /// Nothing is written at or after this.
    send_by: Option<Instant>,
    /// Which session carried the message. Empty while none did.
    carried: std::sync::OnceLock<Carried>,
    /// Whether the message got the send path or was withdrawn before it did.
    turn: AtomicU8,
}

/// Still in line for the send path.
const WAITING: u8 = 0;
/// The send path is the message's own; it may be written.
const TAKEN: u8 = 1;
/// Taken out of the line: never written.
const WITHDRAWN: u8 = 2;

impl Carrier {
    /// Whether the message may go out, now that it has the send path.
    fn take(&self) -> bool {
        if self.send_by.is_some_and(|by| Instant::now() >= by) {
            self.withdraw();
            return false;
        }
        self.turn
            .compare_exchange(WAITING, TAKEN, Ordering::AcqRel, Ordering::Acquire)
            .map_or_else(|turn| turn == TAKEN, |_| true)
    }

    /// Take the message out of the line; false when it had its turn already.
    fn withdraw(&self) -> bool {
        self.turn
            .compare_exchange(WAITING, WITHDRAWN, Ordering::AcqRel, Ordering::Acquire)
            .map_or_else(|turn| turn == WITHDRAWN, |_| true)
    }
}

/// Withdraws a message its caller stopped waiting for, and notes it.
struct InLine<'a> {
    carrier: &'a Carrier,
    unsent: Option<&'a Unsent>,
}

impl Drop for InLine<'_> {
    fn drop(&mut self) {
        if self.carrier.withdraw() {
            if let Some(unsent) = self.unsent {
                unsent.note();
            }
        }
    }
}

tokio::task_local! {
    /// The carrier of the send this task writes for, when it asked.
    static CARRIER: Arc<Carrier>;
}

/// Run `write`, and say which session its message went out on; `None` when
/// the write never began. A send waits for the send path, and the link can
/// move on to another session before it is free, so the session current
/// before the write need not be the one that carried it. A message still in
/// line for the send path at `send_by`, or when its caller stops waiting, is
/// withdrawn: it is never written, the link is left as it was, and `unsent`
/// says so ([`still_in_time`]).
pub(crate) async fn carried(
    send_by: Option<Instant>,
    unsent: Option<&Unsent>,
    write: impl std::future::Future<Output = Result<()>>,
) -> (Result<()>, Option<Carried>) {
    if let Some(unsent) = unsent {
        unsent.clear();
    }
    let carrier = Arc::new(Carrier {
        send_by,
        ..Default::default()
    });
    let line = InLine {
        carrier: &carrier,
        unsent,
    };
    let write = CARRIER.scope(carrier.clone(), write);
    tokio::pin!(write);
    let outcome = tokio::select! {
        biased;
        outcome = &mut write => outcome,
        () = async {
            match send_by {
                Some(by) => tokio::time::sleep_until(by).await,
                None => std::future::pending().await,
            }
        } => if carrier.withdraw() {
            Err(too_late())
        } else {
            write.await
        },
    };
    if !matches!(outcome, Err(ThalovantError::Timeout(_))) {
        // Not a wait that was too long, whether or not it had its turn.
        carrier.take();
    }
    drop(line);
    // A write its caller stopped waiting for may still hold the other end;
    // what it noted, it noted before this looks.
    let session = carrier.carried.get().map(|carried| Carried {
        session: carried.session.clone(),
        closes: carried.closes,
    });
    (outcome, session)
}

/// Whether the message this task writes for may still go out. Asked once its
/// wait for the send path is over, before the cipher moves on: a message
/// refused here leaves the link as it was.
fn still_in_time() -> Result<()> {
    match CARRIER.try_with(|carrier| carrier.take()) {
        Ok(false) => Err(too_late()),
        _ => Ok(()),
    }
}

fn too_late() -> ThalovantError {
    ThalovantError::Timeout("the message waited too long for its turn and was not sent".into())
}

/// Send one message on a task of its own, and wait for how it went.
///
/// `send` waits for the transport's send path, then -- unless its `done`
/// sender is closed by then, the caller having stopped waiting -- writes the
/// message and reports on `done`. Only that wait may be withdrawn: a caller
/// that stops waiting before the send path is free leaves nothing behind, and
/// nothing is sent late. Once the send path is held the write runs to
/// completion whatever becomes of the caller, because half of a frame breaks
/// the Noise stream for good: a reply the hub's bound withdraws mid-write is
/// finished, and the link stays as it was. The write bounds itself by the
/// physical send timeout ([`WRITE_TIMEOUT`]), and stops when the transport
/// is retired ([`write_unless_retired`]).
async fn send_detached<F>(send: impl FnOnce(oneshot::Sender<Result<()>>) -> F) -> Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let (done, outcome) = oneshot::channel();
    let write = send(done);
    match CARRIER.try_with(Arc::clone) {
        Ok(carrier) => tokio::spawn(CARRIER.scope(carrier, write)),
        Err(_) => tokio::spawn(write),
    };
    outcome.await.unwrap_or_else(|_| {
        Err(ThalovantError::Connection(
            "the send ended before it could say how".into(),
        ))
    })
}

/// How long one message may take to be written once the send path is
/// held: the physical send timeout.
const WRITE_TIMEOUT: Duration = Duration::from_secs(20);

fn write_timed_out() -> ThalovantError {
    ThalovantError::Timeout("Noise message send timed out".into())
}

/// Run `write`, which holds the send path, to its end -- unless the transport
/// is retired first.
///
/// A caller that stops waiting does not stop the write: half a message would
/// spoil a link that is staying up. A `disconnect()` does, because that link
/// is being torn down and a write stalled on a hub that stopped reading would
/// otherwise hold the send path, and with it the disconnect and any
/// reconnect, for the whole [`WRITE_TIMEOUT`]. The write is dropped part way
/// then, and its guard marks the session invalid.
async fn write_unless_retired(
    control: &ConnectionControl,
    write: impl std::future::Future<Output = Result<()>>,
) -> Result<()> {
    let retired = control.retired.notified();
    tokio::pin!(retired);
    retired.as_mut().enable();
    if control.cancelled.load(Ordering::Acquire) {
        return Err(ThalovantError::Connection(
            "transport retired; reconnect required".into(),
        ));
    }
    tokio::select! {
        biased;
        _ = &mut retired => Err(ThalovantError::Connection("transport closed during send".into())),
        result = timeout(WRITE_TIMEOUT, write) => result.unwrap_or_else(|_| Err(write_timed_out())),
    }
}

async fn send_with_deadline(
    control: &ConnectionControl,
    send: impl std::future::Future<Output = Result<()>>,
) -> Result<()> {
    let retired = control.retired.notified();
    tokio::pin!(retired);
    retired.as_mut().enable();
    if control.cancelled.load(Ordering::Acquire) {
        return Err(ThalovantError::Connection(
            "transport retired; reconnect required".into(),
        ));
    }
    timeout(Duration::from_secs(20), async {
        tokio::select! {
            biased;
            _ = &mut retired => Err(ThalovantError::Connection("transport closed during send".into())),
            result = send => result,
        }
    }).await.map_err(|_| ThalovantError::Timeout("Noise message send timed out".into()))?
}

fn client_closed() -> ThalovantError {
    ThalovantError::Connection("the client was closed while it was connecting".into())
}

fn connection_timeout() -> ThalovantError {
    ThalovantError::Timeout("hub connection did not complete before its deadline".into())
}

/// Whether two paths name the same folder.
fn same_dir(left: &Path, right: &Path) -> bool {
    match (left.canonicalize(), right.canonicalize()) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

/// Where the key of an identity read from a file is kept.
#[derive(Debug, PartialEq, Eq)]
struct IdentityKeyFolder {
    /// The folder the identity file is in.
    dir: PathBuf,
    /// Whether the key is kept there: it is not the default folder, and it
    /// can be written.
    keep_here: bool,
    /// Where a first use copies the key from: the default folder.
    adopt_from: Option<PathBuf>,
}

/// The key-folder rule for `file`, given the SDK's `default` folder. `None`
/// when the file has no folder.
fn identity_key_folder(file: &Path, default: Option<&Path>) -> Option<IdentityKeyFolder> {
    let dir = std::path::absolute(file).ok()?.parent()?.to_path_buf();
    if default.is_some_and(|default| same_dir(&dir, default)) {
        // The default already: nothing changes.
        return Some(IdentityKeyFolder {
            dir,
            keep_here: false,
            adopt_from: None,
        });
    }
    let keep_here = writable_dir(&dir);
    Some(IdentityKeyFolder {
        dir,
        keep_here,
        adopt_from: default.filter(|_| keep_here).map(Path::to_path_buf),
    })
}

/// Whether this process can create files in `dir`: it already holds a key,
/// or a probe file can be made there (and is removed at once).
fn writable_dir(dir: &Path) -> bool {
    if dir.join(crate::noise_store::NOISE_KEY_FILENAME).is_file() {
        return true;
    }
    let probe = dir.join(format!(
        ".thalovant-probe-{}",
        uuid::Uuid::new_v4().simple()
    ));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(file) => {
            drop(file);
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

#[derive(Clone)]
pub struct HttpTransport {
    state: Arc<HttpTransportState>,
}

struct HttpTransportState {
    identity: Identity,
    user_agent: String,
    poll_interval: Duration,
    http_client: reqwest::Client,
    bus_tx: broadcast::Sender<Event>,
    hive_tx: broadcast::Sender<HiveMessage>,
    health: Mutex<TransportHealth>,
    poll_task: Mutex<Option<JoinHandle<()>>>,
    admitted: AtomicBool,
    noise: Mutex<Option<NoiseChannel>>,
    noise_state_dir: Mutex<Option<PathBuf>>,
    lifecycle: ConnectionControl,
    poll: Mutex<()>,
}

impl HttpTransport {
    /// The lock a message holds while it is written.
    #[cfg(test)]
    pub(crate) async fn lock_link_for_test(&self) -> impl Drop + '_ {
        self.state.noise.lock().await
    }

    pub fn new(identity: Identity) -> Self {
        Self::with_options(identity, DEFAULT_USER_AGENT, Duration::from_secs(1))
    }

    pub fn with_options(
        identity: Identity,
        user_agent: impl Into<String>,
        poll_interval: Duration,
    ) -> Self {
        ensure_rustls_provider();
        Self::with_options_and_http_client_builder(
            identity,
            user_agent,
            poll_interval,
            reqwest::Client::builder().timeout(Duration::from_secs(20)),
        )
        .expect("valid HTTP client configuration")
    }

    /// Supply custom TLS roots or HTTP settings. Replica cookies are enabled
    /// and redirects refused regardless of the builder's previous settings.
    pub fn with_options_and_http_client_builder(
        identity: Identity,
        user_agent: impl Into<String>,
        poll_interval: Duration,
        builder: reqwest::ClientBuilder,
    ) -> Result<Self> {
        ensure_rustls_provider();
        let http_client = builder
            .cookie_store(true)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| ThalovantError::Connection(err.without_url().to_string()))?;
        let (bus_tx, _) = broadcast::channel(64);
        let (hive_tx, _) = broadcast::channel(64);
        Ok(Self {
            state: Arc::new(HttpTransportState {
                identity,
                user_agent: user_agent.into(),
                poll_interval,
                http_client,
                bus_tx,
                hive_tx,
                health: Mutex::new(TransportHealth::default()),
                poll_task: Mutex::new(None),
                admitted: AtomicBool::new(false),
                noise: Mutex::new(None),
                noise_state_dir: Mutex::new(None),
                lifecycle: ConnectionControl::default(),
                poll: Mutex::new(()),
            }),
        })
    }

    /// Select a persistent directory for the client static key and hub pins.
    pub async fn set_noise_state_dir(&self, dir: Option<PathBuf>) {
        self.state.lifecycle.named_folder();
        *self.state.noise_state_dir.lock().await = dir;
    }

    /// Authenticated hub static key, or `None` outside a working session.
    pub async fn remote_static_key(&self) -> Option<String> {
        self.state
            .noise
            .lock()
            .await
            .as_ref()
            .and_then(NoiseChannel::remote_key)
    }

    pub fn identity(&self) -> &Identity {
        &self.state.identity
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.state.bus_tx.subscribe()
    }

    pub fn subscribe_hive(&self) -> broadcast::Receiver<HiveMessage> {
        self.state.hive_tx.subscribe()
    }

    pub fn base_url(&self) -> String {
        self.state.identity.base_url()
    }

    pub fn authorization(&self) -> String {
        general_purpose::STANDARD.encode(format!(
            "{}:{}",
            self.state.user_agent, self.state.identity.access_key
        ))
    }

    pub async fn connect(&self) -> Result<()> {
        RuntimeTransport::Http(self.clone()).connect().await
    }

    async fn connect_locked(&self) -> Result<()> {
        self.stop_polling().await;
        if self.state.admitted.load(Ordering::Acquire) {
            // /connect does not issue a new offer for a peer still registered
            // locally. Reset only this object's previously admitted session.
            let reset = timeout(
                Duration::from_secs(2),
                self.request(reqwest::Method::POST, "/disconnect", None),
            )
            .await
            .unwrap_or_else(|_| Err(connection_timeout()));
            if let Err(error) = reset {
                self.mark_connection_error(&error).await;
                return Err(error);
            }
            self.state.admitted.store(false, Ordering::Release);
        }
        clear_noise(&self.state.noise).await;
        self.state.lifecycle.begin_session();
        *self.state.health.lock().await = TransportHealth {
            connection: connecting_connection(),
            ..Default::default()
        };
        let result = timeout(Duration::from_secs(20), self.connect_inner())
            .await
            .unwrap_or_else(|_| {
                Err(ThalovantError::Timeout(
                    "HiveMind HTTP Noise handshake timed out".into(),
                ))
            });
        if let Err(error) = &result {
            self.mark_connection_error(error).await;
        }
        result
    }

    async fn connect_inner(&self) -> Result<()> {
        let started = Instant::now();
        require_tls_endpoint(&self.base_url())?;
        if self.state.identity.password.is_empty() {
            return Err(ThalovantError::MissingIdentityField(
                "password: v3 Noise requires the identity password",
            ));
        }
        let dir = self.state.noise_state_dir.lock().await.clone();
        let force_xx = self.state.lifecycle.force_xx.load(Ordering::Acquire);
        let adopt_from = self.state.lifecycle.key_folder().adopt_from;
        *self.state.noise.lock().await = Some(
            NoiseChannel::new(self.state.identity.clone(), dir, force_xx).adopting(adopt_from),
        );
        self.request(reqwest::Method::POST, "/connect", None)
            .await?;
        self.state.admitted.store(true, Ordering::Release);
        let opened = Instant::now();
        {
            let mut health = self.state.health.lock().await;
            health.connected = true;
            health.transport_alive = true;
            health.connection.phase = TransportConnectionPhase::Handshake;
            health.connection.transport_open_ms = Some(elapsed_ms(started, opened));
        }
        while !self.is_handshake_complete().await {
            self.poll_current_session().await?;
            if !self.is_handshake_complete().await {
                sleep(Duration::from_millis(100)).await;
            }
        }
        // Every frame of the handshake was a request the hub answered, the
        // encrypted HELLO last: a session it aborted is answered 401.
        self.state.lifecycle.verdict().accept();
        self.mark_connection_ready(started, opened).await;
        self.start_polling().await;
        Ok(())
    }

    async fn stop_polling(&self) {
        if let Some(task) = self.state.poll_task.lock().await.take() {
            task.abort();
            let _ = task.await;
        }
    }

    pub async fn disconnect(&self) -> Result<()> {
        RuntimeTransport::Http(self.clone()).disconnect().await
    }

    async fn disconnect_inner(&self) -> Result<()> {
        self.stop_polling().await;
        let _poll = self.state.poll.lock().await;
        clear_noise(&self.state.noise).await;
        {
            let mut health = self.state.health.lock().await;
            health.connected = false;
            health.handshake_complete = false;
            health.transport_alive = false;
            health.connection.phase = TransportConnectionPhase::Closed;
        }
        self.state.lifecycle.link_down();
        if !self.state.admitted.load(Ordering::Acquire) {
            return Ok(());
        }
        self.request(reqwest::Method::POST, "/disconnect", None)
            .await?;
        self.state.admitted.store(false, Ordering::Release);
        Ok(())
    }

    pub async fn healthcheck(&self) -> TransportHealth {
        let ready = self
            .state
            .noise
            .lock()
            .await
            .as_ref()
            .is_some_and(NoiseChannel::ready);
        noise_health(
            self.state.health.lock().await.clone(),
            ready,
            self.state.lifecycle.cancelled.load(Ordering::Acquire),
        )
    }

    pub async fn connection_info(&self) -> TransportConnectionInfo {
        self.healthcheck().await.connection
    }

    pub async fn emit_bus(
        &self,
        event_type: &str,
        data: Data,
        context: Map<String, Value>,
    ) -> Result<()> {
        self.send_hive_message(
            HiveMessage {
                binary: None,
                msg_type: "bus".to_string(),
                payload: Map::from_iter([
                    ("type".to_string(), Value::String(event_type.to_string())),
                    ("data".to_string(), Value::Object(data)),
                    ("context".to_string(), Value::Object(context)),
                ]),
                metadata: Map::new(),
                route: vec![],
                node: None,
                target_site_id: None,
                target_pubkey: None,
                source_peer: None,
            },
            true,
        )
        .await
    }

    pub async fn poll_once(&self) -> Result<()> {
        let _lifecycle = self.state.lifecycle.lock().await;
        self.poll_current_session().await
    }

    async fn poll_current_session(&self) -> Result<()> {
        let _poll = self.state.poll.lock().await;
        let result = self.poll_inner().await;
        if let Err(error) = &result {
            let (kk_pending, established) = self
                .state
                .noise
                .lock()
                .await
                .as_ref()
                .map_or((false, false), |channel| {
                    (channel.kk_pending(), channel.session.is_some())
                });
            if error.is_hub_refused() && kk_pending {
                // A request the hub answered 401 or 403 while a KK handshake
                // was under way: the connect follows it with one XX attempt.
                self.state
                    .lifecycle
                    .kk_failed
                    .store(true, Ordering::Release);
            }
            if error.is_hub_refused() && established {
                self.note_refused_after_handshake();
            }
            self.mark_connection_error(error).await;
        }
        result
    }

    async fn poll_inner(&self) -> Result<()> {
        if !self.state.health.lock().await.connected {
            return Ok(());
        }
        let body = self
            .request(reqwest::Method::GET, "/get_messages", None)
            .await?;
        let messages = body
            .get("messages")
            .and_then(Value::as_array)
            .ok_or_else(|| ThalovantError::Connection("malformed HTTP message queue".into()))?;
        for raw in messages {
            self.handle_raw_message(raw.clone()).await?;
        }
        if !self.is_handshake_complete().await {
            return Ok(());
        }
        let body = self
            .request(reqwest::Method::GET, "/get_binary_messages", None)
            .await?;
        let frames = body
            .get("b64_messages")
            .and_then(Value::as_array)
            .ok_or_else(|| ThalovantError::Connection("malformed HTTP binary queue".into()))?;
        for frame in frames {
            let encoded = frame
                .as_str()
                .ok_or_else(|| ThalovantError::Connection("malformed HTTP binary frame".into()))?;
            let raw = general_purpose::STANDARD
                .decode(encoded)
                .map_err(|_| ThalovantError::Connection("malformed HTTP binary frame".into()))?;
            self.receive_frame(&raw, true).await?;
        }
        Ok(())
    }

    async fn start_polling(&self) {
        let mut existing = self.state.poll_task.lock().await;
        if existing.is_some() {
            return;
        }
        let transport = self.clone();
        *existing = Some(tokio::spawn(async move {
            loop {
                sleep(transport.state.poll_interval).await;
                if let Err(error) = transport.poll_once().await {
                    let mut health = transport.state.health.lock().await;
                    health.connected = false;
                    health.transport_alive = false;
                    health.last_error = Some(error.to_string());
                    health.connection.phase = TransportConnectionPhase::Error;
                    health.connection.last_error = Some(error.to_string());
                    drop(health);
                    transport.state.lifecycle.link_down();
                    break;
                }
            }
        }));
    }

    async fn is_handshake_complete(&self) -> bool {
        self.healthcheck().await.handshake_complete
    }

    async fn handle_raw_message(&self, raw: Value) -> Result<()> {
        let bytes = match raw {
            Value::String(raw) => raw.into_bytes(),
            other => serde_json::to_vec(&other)?,
        };
        self.receive_frame(&bytes, false).await
    }

    async fn receive_frame(&self, raw: &[u8], binary: bool) -> Result<()> {
        let mut slot = self.state.noise.lock().await;
        let (message, writes) =
            receive_noise(&self.state.lifecycle, &mut slot, raw.to_vec(), binary).await?;
        let channel = slot
            .as_mut()
            .expect("successful receive restored its channel");
        channel.failed = true;
        for write in writes {
            if let Err(error) = self.write_frame(write).await {
                if error.is_hub_refused()
                    && channel.session.is_some()
                    && self.note_refused_after_handshake()
                {
                    // Refused while the last frames of a handshake this
                    // client completed were going out: the hub's listener
                    // answers the encrypted HELLO 401 once it has aborted on
                    // the key XX just showed it. The same verdict as a close
                    // right after.
                    return Err(RuntimeTransport::Http(self.clone())
                        .refusal_after_handshake()
                        .await);
                }
                return Err(error);
            }
        }
        channel.failed = false;
        let ready = channel.ready();
        drop(slot);
        dispatch_noise_message(&self.state.bus_tx, &self.state.hive_tx, message);
        if ready {
            self.state.health.lock().await.handshake_complete = true;
        }
        Ok(())
    }

    pub async fn send_hive_message(&self, message: HiveMessage, _encrypt: bool) -> Result<()> {
        send_with_deadline(&self.state.lifecycle, self.send_message_inner(message)).await
    }

    async fn send_message_inner(&self, message: HiveMessage) -> Result<()> {
        let transport = self.clone();
        send_detached(move |done| async move {
            let _lifecycle = transport.state.lifecycle.lock().await;
            if done.is_closed() {
                return; // Withdrawn while it waited.
            }
            if let Err(late) = still_in_time() {
                let _ = done.send(Err(late));
                return;
            }
            let result = write_unless_retired(
                &transport.state.lifecycle,
                transport.send_encrypted(message),
            )
            .await;
            if let Err(error) = &result {
                transport.mark_connection_error(error).await;
            }
            let _ = done.send(result);
        })
        .await
    }

    async fn send_encrypted(&self, message: HiveMessage) -> Result<()> {
        let mut slot = self.state.noise.lock().await;
        let channel = slot
            .as_mut()
            .ok_or_else(|| ThalovantError::Connection("HTTP transport is not connected".into()))?;
        let writes = channel.encode(&message)?;
        channel.failed = true;
        self.state.lifecycle.write_begins();
        for write in writes {
            self.write_frame(write).await?;
        }
        channel.failed = false;
        Ok(())
    }

    async fn write_frame(&self, write: NoiseWrite) -> Result<()> {
        let form = if write.binary {
            vec![
                ("message", general_purpose::STANDARD.encode(write.payload)),
                ("binary", "1".into()),
            ]
        } else {
            vec![(
                "message",
                String::from_utf8(write.payload)
                    .map_err(|_| ThalovantError::Connection("invalid handshake JSON".into()))?,
            )]
        };
        self.request(reqwest::Method::POST, "/send_message", Some(&form))
            .await
            .map(|_| ())
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        form: Option<&Vec<(&str, String)>>,
    ) -> Result<Value> {
        timeout(
            Duration::from_secs(20),
            self.request_inner(method, path, form),
        )
        .await
        .map_err(|_| ThalovantError::Timeout("HTTP transport request timed out".into()))?
    }

    async fn request_inner(
        &self,
        method: reqwest::Method,
        path: &str,
        form: Option<&Vec<(&str, String)>>,
    ) -> Result<Value> {
        let mut request = self.state.http_client.request(method, self.endpoint(path));
        if let Some(form) = form {
            request = request.form(form);
        }
        let response = request
            .send()
            .await
            .map_err(|err| ThalovantError::Connection(err.without_url().to_string()))?;
        if matches!(response.status().as_u16(), 401 | 403) {
            // The hub turned the credentials away, as a WebSocket upgrade
            // answered so does; during a KK exchange the connect follows it
            // with XX.
            return Err(ThalovantError::hub_refused(format!(
                "HTTP {path} status {}",
                response.status()
            )));
        }
        if !response.status().is_success() {
            return Err(ThalovantError::Connection(format!(
                "HTTP {path} status {}",
                response.status()
            )));
        }
        let body: Value = response
            .json()
            .await
            .map_err(|_| ThalovantError::Connection(format!("malformed HTTP {path} response")))?;
        let already_disconnected = path == "/disconnect"
            && body.as_object().is_some_and(|object| object.len() == 1)
            && matches!(
                body.get("error").and_then(Value::as_str),
                Some("Already Disconnected" | "Client is not connected")
            );
        if !body.is_object()
            || (path == "/disconnect" && body.get("ok") == Some(&Value::Bool(false)))
            || (body.get("error").is_some() && !already_disconnected)
        {
            return Err(ThalovantError::Runtime(format!(
                "HTTP {path} rejected by the hub"
            )));
        }
        let status = body.get("status").and_then(Value::as_str);
        let acknowledged = match path {
            "/connect" => status == Some("Connected"),
            "/disconnect" => status == Some("Disconnected") || already_disconnected,
            "/send_message" => matches!(status, Some("message sent" | "buffered")),
            _ => true,
        };
        if !acknowledged {
            return Err(ThalovantError::Connection(format!(
                "HTTP {path} was not acknowledged"
            )));
        }
        Ok(body)
    }

    fn endpoint(&self, path: &str) -> String {
        format!(
            "{}{}?authorization={}",
            self.base_url(),
            path,
            urlencoding::encode(&self.authorization())
        )
    }

    async fn mark_connection_ready(&self, started: Instant, opened: Instant) {
        let now = Instant::now();
        let mut health = self.state.health.lock().await;
        health.connection.phase = TransportConnectionPhase::Ready;
        health.connection.connected_at = Some(SystemTime::now());
        health.connection.handshake_ms = Some(elapsed_ms(opened, now));
        health.connection.connect_ms = Some(elapsed_ms(started, now));
        health.connection.last_error = None;
    }

    /// A request of this session was answered 401 or 403 after its
    /// handshake completed: a refusal while the hub has sent nothing that
    /// decrypted, and the client's own key refused when that handshake was
    /// XX. After a frame from the hub, it is the hub's trouble. Says whether
    /// it was a refusal.
    fn note_refused_after_handshake(&self) -> bool {
        let lifecycle = &self.state.lifecycle;
        let refused = !lifecycle.heard.load(Ordering::Acquire);
        lifecycle
            .refused_after_handshake
            .store(refused, Ordering::Release);
        lifecycle.key_rejected.store(
            refused && lifecycle.completed_xx.load(Ordering::Acquire),
            Ordering::Release,
        );
        refused
    }

    async fn mark_connection_error(&self, error: &ThalovantError) {
        clear_noise(&self.state.noise).await;
        let mut health = self.state.health.lock().await;
        health.connected = false;
        health.handshake_complete = false;
        health.transport_alive = false;
        health.last_error = Some(error.to_string());
        health.connection.phase = TransportConnectionPhase::Error;
        health.connection.last_error = Some(error.to_string());
        drop(health);
        self.state.lifecycle.link_down();
    }
}

/// The WebSocket keep-alive: a hub that has said nothing for this long is
/// pinged, and the link is dropped when nothing has come back within half of
/// it. The half counts from the ping, which waits for a message being written.
/// Only whole messages count as heard. A network that goes away without a word (another Wi-Fi, a cable
/// pulled) shows in no other way until something is sent. As in the Python
/// SDK (`WSS_HEARTBEAT_SECONDS`).
const WSS_HEARTBEAT: Duration = Duration::from_secs(20);

type WssReader = futures_util::stream::SplitStream<WebSocketStream<MaybeTlsStream<TcpStream>>>;
type WssWriter =
    futures_util::stream::SplitSink<WebSocketStream<MaybeTlsStream<TcpStream>>, WebSocketMessage>;

#[derive(Clone)]
pub struct WssTransport {
    state: Arc<WssTransportState>,
}

struct WssTransportState {
    lifecycle: ConnectionControl,
    identity: Identity,
    session_valid: AtomicBool,
    /// Whether the hub's last close read as a refusal; see
    /// [`WssTransport::closed_refused`].
    closed_refused: AtomicBool,
    /// When this link's handshake completed: a close's own time is counted
    /// from it ([`close_refuses`]).
    handshake_done: std::sync::Mutex<Option<Instant>>,
    user_agent: String,
    bus_tx: broadcast::Sender<Event>,
    hive_tx: broadcast::Sender<HiveMessage>,
    health: Mutex<TransportHealth>,
    writer: Mutex<Option<WssWriter>>,
    read_task: Mutex<Option<JoinHandle<()>>>,
    handshake_notify: Notify,
    /// [`WSS_HEARTBEAT`]; tests shorten it.
    heartbeat: std::sync::Mutex<Duration>,
    /// Whether a plain `ws://` hub off this machine may be dialled; see
    /// [`WssTransport::allow_cleartext`].
    allow_cleartext: AtomicBool,

    /// Overrides where the static key and the pin file live. `None` uses the
    /// directory holding the SDK config file.
    noise_state_dir: Mutex<Option<PathBuf>>,
    /// Shared handshake, trust and framing state. The writer lock is always
    /// acquired first and held through delivery of every generated frame.
    noise: Mutex<Option<NoiseChannel>>,
    /// Stops the next chunked send after its first frame: entered, resume.
    #[cfg(test)]
    write_pause: std::sync::Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
}

impl WssTransport {
    pub fn new(identity: Identity) -> Self {
        ensure_rustls_provider();
        let (bus_tx, _) = broadcast::channel(64);
        let (hive_tx, _) = broadcast::channel(64);
        Self {
            state: Arc::new(WssTransportState {
                lifecycle: ConnectionControl::default(),
                session_valid: AtomicBool::new(false),
                closed_refused: AtomicBool::new(false),
                handshake_done: std::sync::Mutex::new(None),
                identity,
                user_agent: DEFAULT_USER_AGENT.to_string(),
                bus_tx,
                hive_tx,
                health: Mutex::new(TransportHealth::default()),
                writer: Mutex::new(None),
                read_task: Mutex::new(None),
                handshake_notify: Notify::new(),
                heartbeat: std::sync::Mutex::new(WSS_HEARTBEAT),
                allow_cleartext: AtomicBool::new(false),
                noise_state_dir: Mutex::new(None),
                noise: Mutex::new(None),
                #[cfg(test)]
                write_pause: std::sync::Mutex::new(None),
            }),
        }
    }

    /// This transport, allowed (`true`) or not (`false`, the default) to dial
    /// a plain `ws://` hub that is not on this machine.
    ///
    /// The hub access key travels in the upgrade URL's query, before Noise
    /// starts, so over `ws://` anyone on the path reads it. A `ws://`
    /// endpoint is therefore refused at connect, before anything is sent,
    /// with [`ThalovantError::Connection`], unless its host is loopback:
    /// `localhost`, `127.0.0.0/8` or `::1`, judged by the name as written.
    /// `true` lifts that refusal for a network you trust; it encrypts
    /// nothing. `wss://` is not affected. Clones of a transport share the
    /// setting.
    pub fn allow_cleartext(self, allow: bool) -> Self {
        self.state.allow_cleartext.store(allow, Ordering::Release);
        self
    }

    pub fn identity(&self) -> &Identity {
        &self.state.identity
    }

    /// Put the Noise static key and pin file somewhere other than beside the
    /// SDK config file.
    pub async fn set_noise_state_dir(&self, dir: Option<PathBuf>) {
        self.state.lifecycle.named_folder();
        *self.state.noise_state_dir.lock().await = dir;
    }

    /// The hub's Noise static public key for the current session, hex encoded.
    /// `None` before the handshake completes.
    pub async fn remote_static_key(&self) -> Option<String> {
        let channel = self.state.noise.lock().await;
        if !self.state.session_valid.load(Ordering::Acquire) {
            return None;
        }
        channel.as_ref().and_then(NoiseChannel::remote_key)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.state.bus_tx.subscribe()
    }

    pub fn subscribe_hive(&self) -> broadcast::Receiver<HiveMessage> {
        self.state.hive_tx.subscribe()
    }

    /// Whether the hub's last close of this link read as a refusal of its
    /// credentials rather than a drop, by [`close_refuses`]: 1000, 1005 (a
    /// close frame with no status) or 1008, during the handshake or within
    /// [`REFUSAL_SETTLE`] after it. A hub closes that way for an access key it
    /// does not know -- or not yet: a connection just created is refused
    /// until its hub admits it. An upgrade answered 401 or 403 reads the same
    /// way. Any other close code (1001, 1011, 1013), a socket that simply
    /// dropped, a close after the window, and a close after the hub sent a
    /// frame that decrypted ([`close_refuses_after`]), is the hub's trouble
    /// or the network's, not a verdict on the credentials. Reset by every
    /// connect.
    pub fn closed_refused(&self) -> bool {
        self.state.closed_refused.load(Ordering::Acquire)
    }

    pub async fn connect(&self) -> Result<()> {
        RuntimeTransport::Wss(self.clone()).connect().await
    }

    async fn connect_locked(&self) -> Result<()> {
        // The session before this one is torn down first, its reader with
        // it, so that nothing of it can speak for the new one.
        self.disconnect_inner().await?;
        let session = self.state.lifecycle.begin_session();
        self.state.closed_refused.store(false, Ordering::Release);
        *self
            .state
            .handshake_done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let dir = self.state.noise_state_dir.lock().await.clone();
        let force_xx = self.state.lifecycle.force_xx.load(Ordering::Acquire);
        let adopt_from = self.state.lifecycle.key_folder().adopt_from;
        *self.state.noise.lock().await = Some(
            NoiseChannel::new(self.state.identity.clone(), dir, force_xx).adopting(adopt_from),
        );
        *self.state.health.lock().await = TransportHealth::default();
        let started = Instant::now();
        self.set_connection(connecting_connection()).await;
        let endpoint_value = self
            .state
            .identity
            .endpoint_for(HubProtocol::Wss)
            .ok_or_else(|| {
                ThalovantError::UnsupportedProtocol(
                    "identity does not include a WSS endpoint".to_string(),
                )
            });
        let endpoint_value = match endpoint_value {
            Ok(endpoint_value) => endpoint_value,
            Err(error) => {
                self.mark_error(&error).await;
                return Err(error);
            }
        };
        let endpoint = match authorized_wss_url(
            &endpoint_value,
            &self.authorization(),
            self.state.allow_cleartext.load(Ordering::Acquire),
        ) {
            Ok(endpoint) => endpoint,
            Err(error) => {
                self.mark_error(&error).await;
                return Err(error);
            }
        };
        let stream = connect_async(endpoint).await.map_err(|err| {
            if let tokio_tungstenite::tungstenite::Error::Http(response) = &err {
                let status = response.status().as_u16();
                if matches!(status, 401 | 403) {
                    // The upgrade itself refused: the credentials, not the hub.
                    self.state.closed_refused.store(true, Ordering::Release);
                    return ThalovantError::hub_refused(format!(
                        "the hub refused the WebSocket upgrade (HTTP {status})"
                    ));
                }
            }
            ThalovantError::Connection(err.to_string())
        });
        let (stream, _) = match stream {
            Ok(stream) => stream,
            Err(error) => {
                self.mark_error(&error).await;
                return Err(error);
            }
        };
        let opened = Instant::now();
        let (writer, mut reader) = stream.split();
        *self.state.writer.lock().await = Some(writer);
        {
            let mut health = self.state.health.lock().await;
            health.connected = true;
            health.transport_alive = true;
            health.connection.phase = TransportConnectionPhase::Handshake;
            health.connection.transport_open_ms = Some(elapsed_ms(started, opened));
            health.connection.socket_open_ms = Some(elapsed_ms(started, opened));
        }
        let notified = self.state.handshake_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let transport = self.clone();
        *self.state.read_task.lock().await = Some(tokio::spawn(async move {
            while let Some(message) = transport.next_judged(&mut reader, &session).await {
                match message {
                    Ok(WebSocketMessage::Text(payload)) => {
                        if let Err(error) = transport
                            .handle_socket_message(payload.into_bytes(), false)
                            .await
                        {
                            transport.mark_error(&error).await;
                            break;
                        }
                    }
                    Ok(WebSocketMessage::Binary(payload)) => {
                        if let Err(error) = transport.handle_socket_message(payload, true).await {
                            transport.mark_error(&error).await;
                            break;
                        }
                    }
                    Ok(WebSocketMessage::Close(frame)) => {
                        // Read before the disconnect wakes anyone waiting on
                        // it, so they read the verdict with the close. A
                        // close frame with no status is 1005.
                        let code = frame.as_ref().map_or(1005, |frame| u16::from(frame.code));
                        // The close's own time decides, not when it is read.
                        // While the verdict is out this reader has not yet
                        // found the socket empty past the window
                        // (`next_judged`), so a close read now was on the
                        // socket inside it, however late a held-up runtime
                        // let this task run.
                        let waited = session.pending();
                        let after = transport
                            .state
                            .handshake_done
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .map(|done| done.elapsed())
                            .map(|after| {
                                if waited {
                                    after.min(REFUSAL_SETTLE)
                                } else {
                                    after
                                }
                            });
                        let lifecycle = &transport.state.lifecycle;
                        let refused = close_refuses_after(
                            Some(code),
                            after,
                            Duration::ZERO,
                            lifecycle.heard.load(Ordering::Acquire),
                        );
                        transport
                            .state
                            .closed_refused
                            .store(refused, Ordering::Release);
                        // Right as an XX handshake ended, before the hub said
                        // anything: it refused this client's own key.
                        let key_rejected =
                            refused && after.is_some() && session.after_xx.load(Ordering::Acquire);
                        lifecycle
                            .key_rejected
                            .store(key_rejected, Ordering::Release);
                        if refused {
                            // Kept with the session it ended, before anyone
                            // is woken. One the hub already held (KK, or a
                            // frame from it) stays held.
                            session.settle(Verdict::Refused { key_rejected });
                        }
                        if refused && after.is_none() {
                            let kk_pending = transport
                                .state
                                .noise
                                .lock()
                                .await
                                .as_ref()
                                .is_some_and(NoiseChannel::kk_pending);
                            transport
                                .state
                                .lifecycle
                                .note_refusal_close(code, kk_pending);
                        }
                        transport.mark_disconnected().await;
                        // The close status explains a peer refusal without echoing
                        // arbitrary remote reason text into diagnostics.
                        let detail = match frame {
                            Some(frame) => format!(
                                "WSS peer closed the connection (code {})",
                                u16::from(frame.code)
                            ),
                            None => "WSS peer closed the connection without a status".into(),
                        };
                        let mut health = transport.state.health.lock().await;
                        health.last_error = Some(detail.clone());
                        health.connection.last_error = Some(detail);
                        break;
                    }
                    Ok(_) => {}
                    Err(error) => {
                        let error = ThalovantError::Connection(error.to_string());
                        transport.mark_error(&error).await;
                        break;
                    }
                }
            }
            if transport.state.health.lock().await.connected {
                transport.mark_disconnected().await;
            }
            // However the reader ends, its session is over.
            session.settle(Verdict::Ended);
            // Release a connect() still waiting on the handshake. A hub that
            // refuses one closes the socket, and reporting that as a timeout
            // would hide a wrong password behind the whole wait.
            transport.state.handshake_notify.notify_waiters();
        }));
        if !self.is_handshake_complete().await {
            // The first handshake with a hub runs argon2id at 64 MiB, which
            // costs a few hundred milliseconds on top of the round trips.
            let _ = timeout(Duration::from_secs(20), &mut notified).await;
        }
        if !self.is_handshake_complete().await {
            let cause = self.state.health.lock().await.last_error.clone();
            self.disconnect_inner().await?;
            let error = if self.state.lifecycle.key_rejected.load(Ordering::Acquire) {
                // Closed as the XX handshake ended: said as what it is,
                // whether or not connect() had counted the link yet.
                RuntimeTransport::Wss(self.clone())
                    .refusal_after_handshake()
                    .await
            } else {
                self.state.lifecycle.typed(match cause {
                    Some(reason) => ThalovantError::Connection(format!(
                        "v3 Noise handshake did not complete: {reason}"
                    )),
                    None => ThalovantError::Timeout("HiveMind WSS handshake timed out".to_string()),
                })
            };
            self.mark_error(&error).await;
            return Err(error);
        }
        self.mark_connection_ready(started, opened).await;
        Ok(())
    }

    /// The socket's next message, deciding on the way whether the hub kept
    /// the link through the refusal window.
    ///
    /// The reader decides, not a timer of the waiter's: "still up when the
    /// window ends" is only true once what the socket held has been read. So
    /// the socket is polled first every time, and when the window's timer
    /// has run it is polled [`READER_TURNS`] more times, the task yielding
    /// to the runtime's I/O driver in between, before the session counts as
    /// held. A close that was on the socket in time is read in one of those
    /// looks, and is the refusal it was.
    async fn next_judged(
        &self,
        reader: &mut WssReader,
        session: &LinkVerdict,
    ) -> Option<std::result::Result<WebSocketMessage, tokio_tungstenite::tungstenite::Error>> {
        let window = self
            .state
            .handshake_done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .filter(|_| session.pending())
            .map(|done| done + REFUSAL_SETTLE);
        let next = self.next_heard(reader);
        let Some(window) = window else {
            return next.await;
        };
        tokio::pin!(next);
        let closing = tokio::time::sleep_until(window);
        tokio::pin!(closing);
        let mut looks = READER_TURNS;
        let mut closed = false;
        loop {
            tokio::select! {
                biased;
                message = &mut next => return message,
                () = &mut closing, if !closed => closed = true,
                () = tokio::task::yield_now(), if closed => {
                    looks -= 1;
                    if looks == 0 {
                        session.accept();
                        return next.await;
                    }
                }
            }
        }
    }

    /// The socket's next message. A hub that says nothing for a heartbeat is
    /// pinged; one that then stays silent is lost, which is the error.
    async fn next_heard(
        &self,
        reader: &mut WssReader,
    ) -> Option<std::result::Result<WebSocketMessage, tokio_tungstenite::tungstenite::Error>> {
        let heartbeat = *self
            .state
            .heartbeat
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Ok(message) = timeout(heartbeat, reader.next()).await {
            return message;
        }
        let grace = heartbeat / 2;
        // On a task of its own: a message being written holds the writer, and
        // reading must go on meanwhile. That write bounds itself, and the hub
        // has its whole grace from the moment the ping is out.
        let transport = self.clone();
        let (pinged, ping) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let Ok(mut writer) = timeout(WRITE_TIMEOUT, transport.state.writer.lock()).await else {
                return;
            };
            if let Some(writer) = writer.as_mut() {
                let _ = timeout(grace, writer.send(WebSocketMessage::Ping(Vec::new()))).await;
            }
            let _ = pinged.send(());
        });
        let silent = async {
            let _ = ping.await;
            tokio::time::sleep(grace).await;
        };
        tokio::select! {
            biased;
            message = reader.next() => message,
            () = silent => Some(Err(tokio_tungstenite::tungstenite::Error::Io(
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "the hub stopped answering (no reply to a ping)",
                ),
            ))),
        }
    }

    pub async fn disconnect(&self) -> Result<()> {
        RuntimeTransport::Wss(self.clone()).disconnect().await
    }

    async fn disconnect_inner(&self) -> Result<()> {
        if let Some(task) = self.state.read_task.lock().await.take() {
            task.abort();
            let _ = task.await;
        }
        // Give a graceful close a short budget, then drop the socket even if
        // the peer stops accepting writes.
        if let Some(mut writer) = self.state.writer.lock().await.take() {
            let _ = timeout(
                Duration::from_millis(100),
                writer.send(WebSocketMessage::Close(None)),
            )
            .await;
        }
        self.mark_disconnected().await;
        Ok(())
    }

    pub async fn healthcheck(&self) -> TransportHealth {
        // Keep health inspection independent of a backpressured writer. The
        // send guard and receive/reset paths invalidate this flag atomically.
        noise_health(
            self.state.health.lock().await.clone(),
            self.state.session_valid.load(Ordering::Acquire),
            self.state.lifecycle.cancelled.load(Ordering::Acquire),
        )
    }

    pub async fn connection_info(&self) -> TransportConnectionInfo {
        self.healthcheck().await.connection
    }

    pub async fn emit_bus(
        &self,
        event_type: &str,
        data: Data,
        context: Map<String, Value>,
    ) -> Result<()> {
        self.send_hive_message(
            HiveMessage {
                binary: None,
                msg_type: "bus".to_string(),
                payload: Map::from_iter([
                    ("type".to_string(), Value::String(event_type.to_string())),
                    ("data".to_string(), Value::Object(data)),
                    ("context".to_string(), Value::Object(context)),
                ]),
                metadata: Map::new(),
                route: vec![],
                node: None,
                target_site_id: None,
                target_pubkey: None,
                source_peer: None,
            },
            true,
        )
        .await
    }

    fn authorization(&self) -> String {
        general_purpose::STANDARD.encode(format!(
            "{}:{}",
            self.state.user_agent, self.state.identity.access_key
        ))
    }

    async fn is_handshake_complete(&self) -> bool {
        self.healthcheck().await.handshake_complete
    }

    /// Drive the common Noise handshake and framing policy while retaining
    /// WebSocket writer serialization and cancellation poisoning.
    async fn handle_socket_message(&self, data: Vec<u8>, binary: bool) -> Result<()> {
        let mut writer = self.state.writer.lock().await;
        let mut slot = self.state.noise.lock().await;
        let channel = slot.as_mut().ok_or_else(|| {
            ThalovantError::Connection("HiveMind WSS transport is not connected".into())
        })?;
        if channel.session.is_some() && !self.state.session_valid.load(Ordering::Acquire) {
            return Err(ThalovantError::Connection(
                "Noise session interrupted; reconnect required".into(),
            ));
        }
        let mut guard = NoiseSendGuard {
            valid: &self.state.session_valid,
            committed: false,
        };
        let (message, writes) =
            receive_noise(&self.state.lifecycle, &mut slot, data, binary).await?;
        let channel = slot
            .as_mut()
            .expect("successful receive restored its channel");
        channel.failed = true;
        Self::write_noise_frames(&mut writer, writes).await?;
        channel.failed = false;
        let ready = channel.ready();
        self.state.session_valid.store(ready, Ordering::Release);
        guard.committed = true;
        drop(slot);
        drop(writer);
        dispatch_noise_message(&self.state.bus_tx, &self.state.hive_tx, message);
        if ready {
            let first = {
                let mut done = self
                    .state
                    .handshake_done
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let first = done.is_none();
                done.get_or_insert_with(Instant::now);
                first
            };
            if first && !self.state.lifecycle.completed_xx.load(Ordering::Acquire) {
                // KK: the hub could only write its answer with this client's
                // pinned key and the password, so reading it is the hub's
                // acceptance. After XX its verdict is still to come.
                self.state.lifecycle.verdict().accept();
            }
            let mut health = self.state.health.lock().await;
            health.handshake_complete = true;
            health.transport_alive = true;
            drop(health);
            self.state.handshake_notify.notify_waiters();
        }
        Ok(())
    }

    async fn write_noise_frames(
        writer: &mut Option<WssWriter>,
        writes: Vec<NoiseWrite>,
    ) -> Result<()> {
        let writer = writer.as_mut().ok_or_else(|| {
            ThalovantError::Connection("HiveMind WSS transport is not connected".into())
        })?;
        for write in writes {
            let frame = if write.binary {
                WebSocketMessage::Binary(write.payload)
            } else {
                WebSocketMessage::Text(String::from_utf8(write.payload).map_err(|_| {
                    ThalovantError::Connection("invalid Noise handshake JSON".into())
                })?)
            };
            writer
                .send(frame)
                .await
                .map_err(|error| ThalovantError::Connection(error.to_string()))?;
        }
        Ok(())
    }

    pub async fn send_hive_message(&self, message: HiveMessage, _encrypt: bool) -> Result<()> {
        send_with_deadline(&self.state.lifecycle, self.send_message_inner(message)).await
    }

    async fn send_message_inner(&self, message: HiveMessage) -> Result<()> {
        let transport = self.clone();
        send_detached(move |done| async move {
            // Acquire the writer before cipher advancement. Holding both
            // locks through every chunk preserves counter order and
            // connection ownership.
            let mut writer = transport.state.writer.lock().await;
            if done.is_closed() {
                return; // Withdrawn while it waited.
            }
            if let Err(late) = still_in_time() {
                let _ = done.send(Err(late));
                return;
            }
            let result = write_unless_retired(
                &transport.state.lifecycle,
                transport.write_locked(&mut writer, message),
            )
            .await;
            let _ = done.send(result);
        })
        .await
    }

    /// Encrypt and write one message, holding the writer. Dropped part way,
    /// the session is spoilt ([`NoiseSendGuard`]).
    async fn write_locked(
        &self,
        writer: &mut Option<WssWriter>,
        message: HiveMessage,
    ) -> Result<()> {
        let mut slot = self.state.noise.lock().await;
        let channel = slot.as_mut().ok_or_else(|| {
            ThalovantError::Connection("HiveMind WSS transport is not connected".into())
        })?;
        if !self.state.session_valid.load(Ordering::Acquire) {
            return Err(ThalovantError::Connection(
                "Noise session interrupted; reconnect required".into(),
            ));
        }
        let mut guard = NoiseSendGuard {
            valid: &self.state.session_valid,
            committed: false,
        };
        let writes = channel.encode(&message)?;
        channel.failed = true;
        self.state.lifecycle.write_begins();
        #[cfg(test)]
        let writes = self.write_first_then_pause(writer, writes).await?;
        Self::write_noise_frames(writer, writes).await?;
        channel.failed = false;
        guard.committed = true;
        Ok(())
    }

    /// With a pause set, write the first frame of a chunked message, say so,
    /// and wait to be let go: a write the caller's bound lands in the middle
    /// of.
    #[cfg(test)]
    async fn write_first_then_pause(
        &self,
        writer: &mut Option<WssWriter>,
        mut writes: Vec<NoiseWrite>,
    ) -> Result<Vec<NoiseWrite>> {
        let pause = self
            .state
            .write_pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take_if(|_| writes.len() > 1);
        if let Some((entered, resume)) = pause {
            let rest = writes.split_off(1);
            Self::write_noise_frames(writer, writes).await?;
            entered.notify_one();
            resume.notified().await;
            return Ok(rest);
        }
        Ok(writes)
    }

    async fn reset_noise(&self) {
        self.state.session_valid.store(false, Ordering::Release);
        clear_noise(&self.state.noise).await;
    }

    async fn mark_error(&self, error: &ThalovantError) {
        self.reset_noise().await;
        let mut health = self.state.health.lock().await;
        health.connected = false;
        health.handshake_complete = false;
        health.transport_alive = false;
        health.last_error = Some(error.to_string());
        health.connection.phase = TransportConnectionPhase::Error;
        health.connection.last_error = Some(error.to_string());
        drop(health);
        self.state.lifecycle.link_down();
    }

    async fn mark_disconnected(&self) {
        self.reset_noise().await;
        let mut health = self.state.health.lock().await;
        health.connected = false;
        health.handshake_complete = false;
        health.transport_alive = false;
        health.connection.phase = TransportConnectionPhase::Closed;
        drop(health);
        self.state.lifecycle.link_down();
    }

    async fn set_connection(&self, connection: TransportConnectionInfo) {
        self.state.health.lock().await.connection = connection;
    }

    async fn mark_connection_ready(&self, started: Instant, opened: Instant) {
        let now = Instant::now();
        let mut health = self.state.health.lock().await;
        health.connection.phase = TransportConnectionPhase::Ready;
        health.connection.connected_at = Some(SystemTime::now());
        health.connection.handshake_ms = Some(elapsed_ms(opened, now));
        health.connection.connect_ms = Some(elapsed_ms(started, now));
        health.connection.last_error = None;
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MqttTopicSet {
    pub inbound: String,
    pub outbound: String,
    pub status: String,
}

struct AbortTaskOnDrop(JoinHandle<()>);
impl Drop for AbortTaskOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone)]
pub struct MqttTransport {
    state: Arc<MqttTransportState>,
}

struct MqttTransportState {
    identity: Identity,
    lifecycle: ConnectionControl,
    noise: Mutex<Option<NoiseChannel>>,
    noise_state_dir: Mutex<Option<PathBuf>>,
    tls_config: Mutex<Option<TlsConfiguration>>,
    topics: MqttTopicSet,
    client: Mutex<Option<AsyncClient>>,
    bus_tx: broadcast::Sender<Event>,
    hive_tx: broadcast::Sender<HiveMessage>,
    health: Mutex<TransportHealth>,
    event_task: Mutex<Option<JoinHandle<()>>>,
    incoming_task: Mutex<Option<JoinHandle<()>>>,
    handshake_notify: Notify,
}

impl MqttTransport {
    pub fn new(identity: Identity) -> Result<Self> {
        ensure_rustls_provider();
        let topics = mqtt_topics_for_identity(&identity)?;
        let (bus_tx, _) = broadcast::channel(64);
        let (hive_tx, _) = broadcast::channel(64);
        Ok(Self {
            state: Arc::new(MqttTransportState {
                lifecycle: ConnectionControl::default(),
                noise: Mutex::new(None),
                noise_state_dir: Mutex::new(None),
                tls_config: Mutex::new(None),
                identity,
                topics,
                client: Mutex::new(None),
                bus_tx,
                hive_tx,
                health: Mutex::new(TransportHealth::default()),
                event_task: Mutex::new(None),
                incoming_task: Mutex::new(None),
                handshake_notify: Notify::new(),
            }),
        })
    }

    /// Select a persistent directory for the client static key and hub pins.
    pub async fn set_noise_state_dir(&self, dir: Option<PathBuf>) {
        self.state.lifecycle.named_folder();
        *self.state.noise_state_dir.lock().await = dir;
    }

    /// Configure broker trust roots or a TLS client certificate.
    pub async fn set_tls_configuration(&self, config: Option<TlsConfiguration>) {
        *self.state.tls_config.lock().await = config;
    }

    /// Authenticated hub static key, or `None` outside a working session.
    pub async fn remote_static_key(&self) -> Option<String> {
        self.state
            .noise
            .lock()
            .await
            .as_ref()
            .and_then(NoiseChannel::remote_key)
    }

    pub fn identity(&self) -> &Identity {
        &self.state.identity
    }

    pub fn topics(&self) -> &MqttTopicSet {
        &self.state.topics
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.state.bus_tx.subscribe()
    }

    pub fn subscribe_hive(&self) -> broadcast::Receiver<HiveMessage> {
        self.state.hive_tx.subscribe()
    }

    pub async fn connect(&self) -> Result<()> {
        RuntimeTransport::Mqtt(self.clone()).connect().await
    }

    async fn connect_locked(&self) -> Result<()> {
        self.disconnect_inner().await?;
        self.state.lifecycle.begin_session();
        *self.state.health.lock().await = TransportHealth::default();
        let result = timeout(Duration::from_secs(20), self.connect_inner())
            .await
            .unwrap_or_else(|_| {
                Err(ThalovantError::Timeout(
                    "HiveMind MQTT Noise handshake timed out".into(),
                ))
            });
        if let Err(error) = &result {
            self.disconnect_inner().await?;
            self.mark_error(error).await;
        }
        result
    }

    async fn connect_inner(&self) -> Result<()> {
        if self.state.identity.password.is_empty() {
            return Err(ThalovantError::MissingIdentityField(
                "password: v3 Noise requires the identity password",
            ));
        }
        let dir = self.state.noise_state_dir.lock().await.clone();
        let force_xx = self.state.lifecycle.force_xx.load(Ordering::Acquire);
        let adopt_from = self.state.lifecycle.key_folder().adopt_from;
        *self.state.noise.lock().await = Some(
            NoiseChannel::new(self.state.identity.clone(), dir, force_xx).adopting(adopt_from),
        );
        let started = Instant::now();
        self.set_connection(connecting_connection()).await;
        let credentials = self.state.identity.mqtt.as_ref().ok_or_else(|| {
            ThalovantError::UnsupportedProtocol(
                "identity does not include MQTT broker credentials".to_string(),
            )
        });
        let credentials = match credentials {
            Ok(credentials) => credentials,
            Err(error) => {
                self.mark_error(&error).await;
                return Err(error);
            }
        };
        let mut options = match mqtt_options_for_identity(&self.state.identity) {
            Ok(options) => options,
            Err(error) => {
                self.mark_error(&error).await;
                return Err(error);
            }
        };
        if let Some(config) = self.state.tls_config.lock().await.clone() {
            options.set_transport(Transport::tls_with_config(config));
        }
        // A Noise frame may be 65,535 bytes, plus MQTT topic/header overhead.
        // rumqttc's 10 KiB default otherwise rejects valid encrypted chunks.
        options.set_max_packet_size(128 * 1024, 128 * 1024);
        options.set_keep_alive(Duration::from_secs(60));
        options.set_clean_session(true);
        options.set_credentials(credentials.username.clone(), credentials.password.clone());
        options.set_last_will(LastWill::new(
            self.state.topics.status.clone(),
            "offline",
            QoS::AtLeastOnce,
            true,
        ));
        let (client, mut eventloop) = AsyncClient::new(options, 16);
        *self.state.client.lock().await = Some(client.clone());
        let notified = self.state.handshake_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        // Keep polling the broker while the protocol worker publishes Noise
        // replies. Waiting for a bounded publish queue from inside eventloop.poll
        // would deadlock large concurrent messages or handshake continuations.
        let (incoming_tx, mut incoming_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        let transport = self.clone();
        *self.state.event_task.lock().await = Some(tokio::spawn(async move {
            let error = loop {
                match eventloop.poll().await {
                    Ok(MqttEvent::Incoming(Packet::Publish(publish))) => {
                        if incoming_tx.try_send(publish.payload.to_vec()).is_err() {
                            break ThalovantError::Connection(
                                "MQTT receive queue overflow; reconnect required".into(),
                            );
                        }
                    }
                    Ok(_) => {}
                    Err(error) => break ThalovantError::Connection(error.to_string()),
                }
            };
            // Drop the request receiver before acquiring protocol state so
            // publishers awaiting queue space wake and release their lock.
            drop(eventloop);
            transport.mark_error(&error).await;
            transport.state.handshake_notify.notify_waiters();
        }));
        let transport = self.clone();
        *self.state.incoming_task.lock().await = Some(tokio::spawn(async move {
            while let Some(payload) = incoming_rx.recv().await {
                if let Err(error) = transport.handle_raw_mqtt_payload(payload).await {
                    if let Some(task) = transport.state.event_task.lock().await.take() {
                        task.abort();
                        let _ = task.await;
                    }
                    transport.mark_error(&error).await;
                    transport.state.handshake_notify.notify_waiters();
                    break;
                }
            }
        }));
        if let Err(error) = client
            .subscribe(self.state.topics.outbound.clone(), qos(credentials.qos))
            .await
            .map_err(|err| ThalovantError::Connection(err.to_string()))
        {
            self.mark_error(&error).await;
            return Err(error);
        }
        if let Err(error) = client
            .publish(
                self.state.topics.status.clone(),
                QoS::AtLeastOnce,
                true,
                "online",
            )
            .await
            .map_err(|err| ThalovantError::Connection(err.to_string()))
        {
            self.mark_error(&error).await;
            return Err(error);
        }
        {
            let mut health = self.state.health.lock().await;
            health.connected = true;
            health.transport_alive = true;
            health.connection.phase = TransportConnectionPhase::Handshake;
            health.connection.transport_open_ms = Some(elapsed_ms(started, Instant::now()));
        }
        let opened = Instant::now();
        // The first clear HELLO creates the MQTT peer and requests its offer.
        self.publish_frame(NoiseWrite {
            payload: serde_json::to_vec(&hello_hive_message(
                &self.state.identity,
                "thalovant-rust-mqtt-",
            ))?,
            binary: false,
        })
        .await?;
        if !self.is_handshake_complete().await && self.state.health.lock().await.connected {
            let _ = timeout(Duration::from_secs(20), &mut notified).await;
        }
        if !self.is_handshake_complete().await {
            let cause = self.state.health.lock().await.last_error.clone();
            return Err(self.state.lifecycle.typed(ThalovantError::Connection(
                cause.unwrap_or_else(|| "HiveMind MQTT Noise handshake did not complete".into()),
            )));
        }
        // A broker reports no close of the hub's: nothing more can be known.
        self.state.lifecycle.verdict().accept();
        self.mark_connection_ready(started, opened).await;
        Ok(())
    }

    pub async fn disconnect(&self) -> Result<()> {
        RuntimeTransport::Mqtt(self.clone()).disconnect().await
    }

    async fn disconnect_inner(&self) -> Result<()> {
        // Publish offline while the event loop still drives the connection.
        if let Some(client) = self.state.client.lock().await.take() {
            let _ = timeout(Duration::from_secs(1), async {
                client
                    .publish(
                        self.state.topics.status.clone(),
                        QoS::AtLeastOnce,
                        true,
                        "offline",
                    )
                    .await?;
                client.disconnect().await
            })
            .await;
        }
        if let Some(task) = self.state.event_task.lock().await.take() {
            let mut task = AbortTaskOnDrop(task);
            // AsyncClient::disconnect only queues the packet. Let the event
            // loop flush it and the retained offline status before closing TCP.
            if timeout(Duration::from_secs(1), &mut task.0).await.is_err() {
                task.0.abort();
                let _ = (&mut task.0).await;
            }
        }
        if let Some(task) = self.state.incoming_task.lock().await.take() {
            task.abort();
            let _ = task.await;
        }
        self.mark_disconnected().await;
        Ok(())
    }

    pub async fn healthcheck(&self) -> TransportHealth {
        let ready = self
            .state
            .noise
            .lock()
            .await
            .as_ref()
            .is_some_and(NoiseChannel::ready);
        noise_health(
            self.state.health.lock().await.clone(),
            ready,
            self.state.lifecycle.cancelled.load(Ordering::Acquire),
        )
    }

    pub async fn connection_info(&self) -> TransportConnectionInfo {
        self.healthcheck().await.connection
    }

    pub async fn emit_bus(
        &self,
        event_type: &str,
        data: Data,
        context: Map<String, Value>,
    ) -> Result<()> {
        self.send_hive_message(
            HiveMessage {
                binary: None,
                msg_type: "bus".to_string(),
                payload: Map::from_iter([
                    ("type".to_string(), Value::String(event_type.to_string())),
                    ("data".to_string(), Value::Object(data)),
                    ("context".to_string(), Value::Object(context)),
                ]),
                metadata: Map::new(),
                route: vec![],
                node: None,
                target_site_id: None,
                target_pubkey: None,
                source_peer: None,
            },
            true,
        )
        .await
    }

    async fn is_handshake_complete(&self) -> bool {
        self.healthcheck().await.handshake_complete
    }

    async fn handle_raw_mqtt_payload(&self, raw: Vec<u8>) -> Result<()> {
        let mut slot = self.state.noise.lock().await;
        let channel = slot
            .as_mut()
            .ok_or_else(|| ThalovantError::Connection("MQTT transport is not connected".into()))?;
        let binary = channel.ready();
        let (message, writes) =
            receive_noise(&self.state.lifecycle, &mut slot, raw, binary).await?;
        let channel = slot
            .as_mut()
            .expect("successful receive restored its channel");
        channel.failed = true;
        for write in writes {
            self.publish_frame(write).await?;
        }
        channel.failed = false;
        let ready = channel.ready();
        drop(slot);
        dispatch_noise_message(&self.state.bus_tx, &self.state.hive_tx, message);
        if ready {
            let mut health = self.state.health.lock().await;
            health.handshake_complete = true;
            health.transport_alive = true;
            self.state.handshake_notify.notify_waiters();
        }
        Ok(())
    }

    pub async fn send_hive_message(&self, message: HiveMessage, _encrypt: bool) -> Result<()> {
        send_with_deadline(&self.state.lifecycle, self.send_message_inner(message)).await
    }

    async fn send_message_inner(&self, message: HiveMessage) -> Result<()> {
        let transport = self.clone();
        send_detached(move |done| async move {
            let _lifecycle = transport.state.lifecycle.lock().await;
            if done.is_closed() {
                return; // Withdrawn while it waited.
            }
            if let Err(late) = still_in_time() {
                let _ = done.send(Err(late));
                return;
            }
            let result = write_unless_retired(
                &transport.state.lifecycle,
                transport.send_encrypted(message),
            )
            .await;
            if let Err(error) = &result {
                transport.mark_error(error).await;
            }
            let _ = done.send(result);
        })
        .await
    }

    async fn send_encrypted(&self, message: HiveMessage) -> Result<()> {
        let mut slot = self.state.noise.lock().await;
        let channel = slot
            .as_mut()
            .ok_or_else(|| ThalovantError::Connection("MQTT transport is not connected".into()))?;
        let writes = channel.encode(&message)?;
        channel.failed = true;
        self.state.lifecycle.write_begins();
        for write in writes {
            self.publish_frame(write).await?;
        }
        channel.failed = false;
        Ok(())
    }

    async fn publish_frame(&self, write: NoiseWrite) -> Result<()> {
        let client =
            self.state.client.lock().await.clone().ok_or_else(|| {
                ThalovantError::Connection("MQTT transport is not connected".into())
            })?;
        let publish_qos = self
            .state
            .identity
            .mqtt
            .as_ref()
            .map(|credentials| credentials.qos)
            .unwrap_or(1);
        client
            .publish(
                self.state.topics.inbound.clone(),
                qos(publish_qos),
                false,
                write.payload,
            )
            .await
            .map_err(|err| ThalovantError::Connection(err.to_string()))
    }

    async fn mark_error(&self, error: &ThalovantError) {
        clear_noise(&self.state.noise).await;
        let mut health = self.state.health.lock().await;
        health.connected = false;
        health.handshake_complete = false;
        health.transport_alive = false;
        health.last_error = Some(error.to_string());
        health.connection.phase = TransportConnectionPhase::Error;
        health.connection.last_error = Some(error.to_string());
        drop(health);
        self.state.lifecycle.link_down();
    }

    async fn mark_disconnected(&self) {
        clear_noise(&self.state.noise).await;
        let mut health = self.state.health.lock().await;
        health.connected = false;
        health.handshake_complete = false;
        health.transport_alive = false;
        health.connection.phase = TransportConnectionPhase::Closed;
        drop(health);
        self.state.lifecycle.link_down();
    }

    async fn set_connection(&self, connection: TransportConnectionInfo) {
        self.state.health.lock().await.connection = connection;
    }

    async fn mark_connection_ready(&self, started: Instant, opened: Instant) {
        let now = Instant::now();
        let mut health = self.state.health.lock().await;
        health.connection.phase = TransportConnectionPhase::Ready;
        health.connection.connected_at = Some(SystemTime::now());
        health.connection.handshake_ms = Some(elapsed_ms(opened, now));
        health.connection.connect_ms = Some(elapsed_ms(started, now));
        health.connection.last_error = None;
    }
}

// Cancellation after cipher advancement leaves delivery uncertain. Preserve
// the static identity, but require a new session before any subsequent send.
struct NoiseSendGuard<'a> {
    valid: &'a AtomicBool,
    committed: bool,
}
impl Drop for NoiseSendGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.valid.store(false, Ordering::Release);
        }
    }
}

// Transport-independent v3 negotiation. Callers hold their channel mutex across
// encryption and delivery of all chunks so counter order matches wire order.
// Set failed before an awaited write, and clear it only after every frame was
// delivered: cancellation or an uncertain write must never reuse the session.
struct NoiseChannel {
    identity: Identity,
    state_dir: Option<PathBuf>,
    hello: Option<Map<String, Value>>,
    node_id: String,
    handshake: Option<NoiseHandshake>,
    session: Option<NoiseSession>,
    failed: bool,
    /// Use XX whatever is pinned: the KK attempt before this one failed.
    force_xx: bool,
    /// The pattern this channel's handshake uses, once chosen.
    pattern: Option<String>,
    /// A KK handshake whose answer did not authenticate.
    kk_failed: bool,
    /// A frame from the hub decrypted under this channel's session.
    heard: bool,
    /// Where the first handshake copies this identity's key from, when the
    /// state folder holds none; see [`adopt_legacy_key`].
    adopt_from: Option<PathBuf>,
}

struct NoiseWrite {
    payload: Vec<u8>,
    binary: bool,
}

impl Drop for NoiseChannel {
    fn drop(&mut self) {
        // KK authenticates the first message: a peer may reject a stale PSK by
        // closing before sending any response. An abandoned initial handshake
        // must not keep retrying that provisional credential indefinitely.
        if self.handshake.is_some() && self.session.is_none() {
            let _ = forget_cached_psk(self.state_dir.as_deref(), &self.node_id);
        }
    }
}

// File locking, Argon2 and unfinished-handshake cache eviction must not block
// a Tokio worker. A cancelled receiver leaves the old channel in its blocking
// task; its result is dropped, never installed into a replacement generation.
async fn receive_noise(
    control: &ConnectionControl,
    slot: &mut Option<NoiseChannel>,
    data: Vec<u8>,
    binary: bool,
) -> Result<(Option<HiveMessage>, Vec<NoiseWrite>)> {
    let channel = slot
        .as_mut()
        .ok_or_else(|| ThalovantError::Connection("Noise transport is not connected".into()))?;
    if channel.session.is_some() {
        let result = channel.receive(&data, binary);
        if channel.heard && !control.heard.swap(true, Ordering::AcqRel) {
            // Only a session the hub accepted has these keys on its side.
            control.verdict().accept();
        }
        return result;
    }
    let mut owned = slot.take().expect("checked above");
    let (channel, result) = tokio::task::spawn_blocking(move || {
        let result = owned.receive(&data, binary);
        (owned, result)
    })
    .await
    .map_err(|error| ThalovantError::Connection(format!("Noise worker failed: {error}")))?;
    if let Err(error) = &result {
        // Kept typed for whoever waits on the handshake in another task.
        control.note_failure(error, Some(&channel));
    } else if channel.session.is_some() {
        // The handshake just completed: remember how, for a refusal that
        // follows it.
        let xx = channel.pattern.as_deref() == Some(crate::noise::NOISE_PATTERN_XX);
        control.completed_xx.store(xx, Ordering::Release);
        control.verdict().after_xx.store(xx, Ordering::Release);
    }
    *slot = Some(channel);
    result
}

async fn clear_noise(slot: &Mutex<Option<NoiseChannel>>) {
    let channel = slot.lock().await.take();
    if let Some(channel) = channel {
        // Await when possible, but the worker remains owned if cleanup's
        // caller deadline expires while it waits for another process's lock.
        let _ = tokio::task::spawn_blocking(move || drop(channel)).await;
    }
}

impl NoiseChannel {
    fn new(identity: Identity, state_dir: Option<PathBuf>, force_xx: bool) -> Self {
        Self {
            identity,
            state_dir,
            hello: None,
            node_id: String::new(),
            handshake: None,
            session: None,
            failed: false,
            force_xx,
            pattern: None,
            kk_failed: false,
            heard: false,
            adopt_from: None,
        }
    }

    /// This channel, copying a key into its folder from `from` on first use.
    fn adopting(mut self, from: Option<PathBuf>) -> Self {
        self.adopt_from = from;
        self
    }

    /// A KK handshake is under way and has not finished.
    fn kk_pending(&self) -> bool {
        self.session.is_none()
            && self.handshake.is_some()
            && self.pattern.as_deref() == Some(crate::noise::NOISE_PATTERN_KK)
    }

    fn ready(&self) -> bool {
        self.session.is_some() && !self.failed
    }

    fn remote_key(&self) -> Option<String> {
        self.session
            .as_ref()
            .filter(|_| !self.failed)
            .and_then(|session| session.remote_static_key().map(str::to_string))
    }

    fn encode(&self, message: &HiveMessage) -> Result<Vec<NoiseWrite>> {
        if !self.ready() {
            return Err(ThalovantError::Connection(
                "refusing to send before the v3 Noise session is established".into(),
            ));
        }
        let session = self.session.as_ref().expect("checked above");
        Ok(session
            .encrypt_message(&serde_json::to_vec(message)?, true)?
            .into_iter()
            .map(|payload| NoiseWrite {
                payload,
                binary: true,
            })
            .collect())
    }

    fn receive(
        &mut self,
        data: &[u8],
        binary: bool,
    ) -> Result<(Option<HiveMessage>, Vec<NoiseWrite>)> {
        if self.failed {
            return Err(ThalovantError::Connection(
                "Noise session failed; reconnect required".into(),
            ));
        }
        let result = self.receive_inner(data, binary);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn receive_inner(
        &mut self,
        data: &[u8],
        binary: bool,
    ) -> Result<(Option<HiveMessage>, Vec<NoiseWrite>)> {
        if let Some(session) = &self.session {
            if !binary {
                return Err(ThalovantError::Connection(
                    "plaintext received after Noise negotiation".into(),
                ));
            }
            let frame = session.decrypt_frame(data)?;
            // It decrypted: the hub has spoken under this session's keys,
            // whatever the frame turns out to hold.
            self.heard = true;
            let message = match frame {
                NoiseFrame::Partial => return Ok((None, vec![])),
                NoiseFrame::Message {
                    payload,
                    is_json: true,
                } => serde_json::from_slice(&payload)?,
                NoiseFrame::Message {
                    payload,
                    is_json: false,
                } => decode_hive_binary_frame(&payload)?,
            };
            return Ok((Some(message), vec![]));
        }
        if binary {
            return Err(ThalovantError::Connection(
                "ciphertext arrived before Noise negotiation".into(),
            ));
        }
        let message: HiveMessage = serde_json::from_slice(data)?;
        match message.msg_type.as_str() {
            "hello" => {
                if self.hello.is_some() || self.handshake.is_some() {
                    return Err(ThalovantError::Connection("duplicate Noise HELLO".into()));
                }
                self.node_id = message
                    .payload
                    .get("node_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if self.node_id.is_empty() {
                    return Err(ThalovantError::Connection(
                        "Noise HELLO lacks node_id".into(),
                    ));
                }
                self.hello = Some(message.payload);
                Ok((None, vec![]))
            }
            "shake" | "handshake" => {
                let params = message
                    .payload
                    .get("noise")
                    .and_then(Value::as_object)
                    .ok_or_else(|| {
                        ThalovantError::Connection("the hub did not offer v3 Noise".into())
                    })?;
                let writes = if params.contains_key("msg") {
                    self.continue_handshake(params)?
                } else {
                    self.start(&message.payload, params)?
                };
                Ok((None, writes))
            }
            _ => Err(ThalovantError::Connection(
                "application traffic received before Noise negotiation".into(),
            )),
        }
    }

    fn clear(params: Value) -> Result<NoiseWrite> {
        Ok(NoiseWrite {
            payload: serde_json::to_vec(&HiveMessage {
                msg_type: "shake".into(),
                payload: json!({"noise":params})
                    .as_object()
                    .cloned()
                    .unwrap_or_default(),
                ..Default::default()
            })?,
            binary: false,
        })
    }

    fn start(
        &mut self,
        offer: &Map<String, Value>,
        params: &Map<String, Value>,
    ) -> Result<Vec<NoiseWrite>> {
        if self.node_id.is_empty() || self.handshake.is_some() {
            return Err(ThalovantError::Connection(
                "unexpected Noise capability offer".into(),
            ));
        }
        if self.identity.password.is_empty() {
            return Err(ThalovantError::MissingIdentityField(
                "password: v3 Noise requires the identity password",
            ));
        }
        if let (Some(target), Some(from)) = (self.state_dir.as_deref(), self.adopt_from.take()) {
            // An old folder it cannot read copies nothing. A copy that fails
            // writing fails this connect, leaving no key, so the next one
            // copies again rather than meeting the hub with a key of its own.
            adopt_legacy_key(target, &from, &self.node_id)?;
        }
        let pin = load_noise_pin(self.state_dir.as_deref(), &self.node_id)?;
        // After a failed KK, XX whatever is pinned; the pin is still checked
        // when XX completes.
        let selection_pin = if self.force_xx { None } else { pin.as_deref() };
        let (pattern, suite) = select_noise_options(
            &string_list(params.get("patterns")),
            &string_list(params.get("suites")),
            selection_pin,
        )
        .ok_or_else(|| ThalovantError::Connection("no supported Noise pattern and suite".into()))?;
        let prologue = build_prologue(
            self.hello.as_ref().expect("HELLO checked above"),
            offer,
            &noise_protocol_name(&pattern, &suite),
        );
        let key = load_or_create_noise_key(self.state_dir.as_deref())?;
        let psk = match load_cached_psk(self.state_dir.as_deref(), &self.node_id)? {
            Some(psk) => psk,
            None => {
                let derived = derive_psk(&self.identity.password, &self.node_id)?;
                // Persistence is an optimization; a failed cache write does not
                // prevent an otherwise valid handshake.
                let _ = save_cached_psk(self.state_dir.as_deref(), &self.node_id, &derived);
                derived
            }
        };
        let mut handshake =
            NoiseHandshake::new(&pattern, &suite, &psk, &prologue, &key, pin.as_deref())?;
        let preferences = canonical_json(&json!({"binarize":false,"encodings":[]}));
        let msg = handshake.write_message(preferences.as_bytes())?;
        self.handshake = Some(handshake);
        self.pattern = Some(pattern.clone());
        Ok(vec![Self::clear(
            json!({"pattern":pattern,"suite":suite,"msg":hex::encode(msg)}),
        )?])
    }

    fn continue_handshake(&mut self, params: &Map<String, Value>) -> Result<Vec<NoiseWrite>> {
        let encoded = params
            .get("msg")
            .and_then(Value::as_str)
            .filter(|msg| !msg.is_empty())
            .ok_or_else(|| ThalovantError::Connection("malformed Noise envelope".into()))?;
        let msg = hex::decode(encoded)
            .map_err(|_| ThalovantError::Connection("malformed Noise envelope".into()))?;
        let handshake = self.handshake.as_mut().ok_or_else(|| {
            ThalovantError::Connection("Noise response before negotiation".into())
        })?;
        if handshake.read_message(&msg).is_err() {
            // Cache entries are derived credentials, not trust decisions. A
            // rejected stale PSK can be recomputed on the next connection, but
            // an authenticated hub pin must never be discarded on failure.
            let _ = forget_cached_psk(self.state_dir.as_deref(), &self.node_id);
            self.handshake = None;
            if self.pattern.as_deref() == Some(crate::noise::NOISE_PATTERN_KK) {
                // The password or the hub's key is not what was pinned; the
                // next attempt, made at once, uses XX to tell which.
                self.kk_failed = true;
            }
            // The hub's answer did not authenticate under the key this
            // password derives: the hub turned the credentials away (or the
            // negotiation was tampered with, which retrying will not fix
            // either). A refusal, like the hub closing on an unknown key.
            return Err(ThalovantError::hub_refused(
                "the hub's Noise handshake did not authenticate under this password (wrong password, or a tampered negotiation)",
            ));
        }
        let mut writes = vec![];
        if !handshake.is_finished() {
            writes.push(Self::clear(
                json!({"msg":hex::encode(handshake.write_message(&[])?) }),
            )?);
        }
        let session = self
            .handshake
            .take()
            .expect("checked above")
            .into_session()?;
        let remote = session.remote_static_key().ok_or_else(|| {
            ThalovantError::Connection("Noise peer supplied no static identity".into())
        })?;
        if load_noise_pin(self.state_dir.as_deref(), &self.node_id)?
            .is_some_and(|pinned| !pinned.eq_ignore_ascii_case(remote))
        {
            // Never replaced here: that is the owner's decision.
            return Err(ThalovantError::hub_key_changed(
                "if the hub was not reinstalled or replaced, another machine may be answering at this address. If it was, drop the stale pin with forget_noise_pin and connect again",
            ));
        }
        pin_hub_key(self.state_dir.as_deref(), &self.node_id, remote)?;
        self.session = Some(session);
        writes.extend(self.encode(&hello_hive_message(&self.identity, "thalovant-rust-"))?);
        Ok(writes)
    }
}

fn noise_health(mut health: TransportHealth, ready: bool, cancelled: bool) -> TransportHealth {
    if cancelled {
        health.connected = false;
        health.handshake_complete = false;
        health.transport_alive = false;
        if health.connection.phase != TransportConnectionPhase::Closed {
            health.connection.phase = TransportConnectionPhase::Error;
        }
    }
    health.handshake_complete &= ready;
    if !ready && health.connection.phase == TransportConnectionPhase::Ready {
        health.connected = false;
        health.transport_alive = false;
        health.connection.phase = TransportConnectionPhase::Error;
        health.last_error = Some("Noise session interrupted; reconnect required".into());
        health.connection.last_error = health.last_error.clone();
    }
    health
}

fn dispatch_noise_message(
    bus: &broadcast::Sender<Event>,
    hive: &broadcast::Sender<HiveMessage>,
    message: Option<HiveMessage>,
) {
    if let Some(message) = message {
        match message.msg_type.as_str() {
            "bus" => {
                let raw = serde_json::to_value(&message).ok();
                let _ = bus.send(event_from_bus_payload(&message.payload, raw));
            }
            "query" | "cascade" | "bin" | "broadcast" | "propagate" | "escalate" | "intercom"
            | "rendezvous" => {
                // The five mesh kinds and BINARY used to fall off the end of
                // this match with no arm and no log line: a hub relaying them
                // had nobody listening.
                let _ = hive.send(message);
            }
            _ => {}
        }
    }
}

fn connecting_connection() -> TransportConnectionInfo {
    TransportConnectionInfo {
        phase: TransportConnectionPhase::Connecting,
        started_at: Some(SystemTime::now()),
        ..Default::default()
    }
}

fn elapsed_ms(start: Instant, end: Instant) -> f64 {
    end.saturating_duration_since(start).as_micros() as f64 / 1000.0
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn hello_hive_message(identity: &Identity, prefix: &str) -> HiveMessage {
    HiveMessage {
        binary: None,
        msg_type: "hello".to_string(),
        payload: Map::from_iter([
            (
                "pubkey".to_string(),
                Value::String(identity.public_key.clone().unwrap_or_default()),
            ),
            (
                "session".to_string(),
                json!({"session_id": format!("{}{}", prefix, uuid::Uuid::new_v4().simple())}),
            ),
            (
                "site_id".to_string(),
                Value::String(identity.site_id.clone()),
            ),
        ]),
        metadata: Map::new(),
        route: vec![],
        node: None,
        target_site_id: None,
        target_pubkey: None,
        source_peer: None,
    }
}

/// Whether a `ws://` URL's host is this machine: `localhost`, `127.0.0.0/8`
/// or `::1`. Nothing is resolved, so another name for this machine does not
/// count, and neither does an IPv4-mapped IPv6 address. The URL parser has
/// already turned a short IPv4 spelling (`127.1`) into the address dialled.
fn is_loopback_host(endpoint: &Url) -> bool {
    match endpoint.host() {
        Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    }
}

/// The URL the WebSocket upgrade goes to: `endpoint` with the access key in
/// its `authorization` query member.
///
/// That member is sent before Noise starts, so a `ws://` endpoint is refused
/// unless its host is loopback ([`is_loopback_host`]) or the caller set
/// [`WssTransport::allow_cleartext`]. The refusal names the host only: never
/// the key, the query or anything else of the URL.
fn authorized_wss_url(
    endpoint: &str,
    authorization: &str,
    allow_cleartext: bool,
) -> Result<String> {
    let mut parsed =
        Url::parse(endpoint).map_err(|err| ThalovantError::Connection(err.to_string()))?;
    if parsed.scheme() != "ws" && parsed.scheme() != "wss" {
        return Err(ThalovantError::Connection(
            "WSS endpoint must start with ws:// or wss://".to_string(),
        ));
    }
    if parsed.scheme() == "ws" && !allow_cleartext && !is_loopback_host(&parsed) {
        return Err(ThalovantError::Connection(format!(
            "refusing ws:// to {}: the access key would travel unencrypted; use wss://, or set allow_cleartext(true) if you trust this network",
            parsed.host_str().unwrap_or("an endpoint with no host")
        )));
    }
    let existing = parsed
        .query_pairs()
        .filter(|(key, _)| key != "authorization")
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect::<Vec<_>>();
    parsed.set_query(None);
    {
        let mut query = parsed.query_pairs_mut();
        for (key, value) in existing {
            query.append_pair(&key, &value);
        }
        query.append_pair("authorization", authorization);
    }
    Ok(parsed.to_string())
}

pub fn mqtt_topics_for_identity(identity: &Identity) -> Result<MqttTopicSet> {
    let credentials = identity.mqtt.as_ref().ok_or_else(|| {
        ThalovantError::UnsupportedProtocol(
            "identity does not include MQTT broker credentials".to_string(),
        )
    })?;
    let base = credentials
        .topic_prefix
        .as_deref()
        .map(|value| value.trim().trim_matches('/').trim())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            ThalovantError::Connection("MQTT credentials must include topic_prefix.".to_string())
        })?;
    // Reject MQTT wildcards (`#`/`+`) and ASCII control chars (`< 0x20`, incl.
    // NUL) so a malformed prefix can't smuggle a wildcard subscription or a
    // control byte into the derived topic paths.
    if base
        .chars()
        .any(|character| matches!(character, '#' | '+') || (character as u32) < 0x20)
    {
        return Err(ThalovantError::Connection(
            "MQTT topic_prefix contains characters that are not valid in an MQTT topic."
                .to_string(),
        ));
    }
    Ok(MqttTopicSet {
        inbound: format!("{base}/in"),
        outbound: format!("{base}/out"),
        status: format!("{base}/status"),
    })
}

fn mqtt_options_for_identity(identity: &Identity) -> Result<MqttOptions> {
    let credentials = identity.mqtt.as_ref().ok_or_else(|| {
        ThalovantError::UnsupportedProtocol(
            "identity does not include MQTT broker credentials".to_string(),
        )
    })?;
    let parsed = Url::parse(&credentials.endpoint)
        .map_err(|err| ThalovantError::Connection(err.to_string()))?;
    let host = parsed.host_str().ok_or_else(|| {
        ThalovantError::Connection("MQTT endpoint must include a host".to_string())
    })?;
    let tls_enabled = mqtt_tls_enabled(credentials, parsed.scheme());
    // TLS protects broker credentials; Noise protects the hub session.
    if !tls_enabled {
        return Err(ThalovantError::Connection(
            "refusing to connect to an MQTT broker without TLS. Use an mqtts:// endpoint, or set tls: true on the identity's mqtt block"
                .to_string(),
        ));
    }
    let port = parsed.port().unwrap_or(mqtt_default_port(tls_enabled));
    let mut options = MqttOptions::new(
        format!("thalovant-{}", uuid::Uuid::new_v4().simple()),
        host,
        port,
    );
    if tls_enabled {
        options.set_transport(default_mqtt_tls_transport());
    }
    Ok(options)
}

/// Refuse a hub endpoint that is not https.
fn require_tls_endpoint(endpoint: &str) -> Result<()> {
    let parsed = Url::parse(endpoint).map_err(|_| {
        ThalovantError::Connection(format!(
            "the HTTP transport needs a valid https:// endpoint; got {endpoint}"
        ))
    })?;
    if parsed.scheme() != "https" {
        return Err(ThalovantError::Connection(format!(
            "refusing to use the HTTP transport over {}://. It needs an https:// endpoint: without TLS every message and the access key travel in the clear",
            parsed.scheme()
        )));
    }
    Ok(())
}

fn default_mqtt_tls_transport() -> Transport {
    Transport::tls_with_config(TlsConfiguration::Native)
}

fn mqtt_tls_enabled(credentials: &MqttBrokerCredentials, scheme: &str) -> bool {
    credentials.tls || matches!(scheme, "mqtts" | "ssl")
}

fn mqtt_default_port(tls_enabled: bool) -> u16 {
    if tls_enabled {
        8883
    } else {
        1883
    }
}

fn qos(value: u8) -> QoS {
    if value == 0 {
        QoS::AtMostOnce
    } else {
        QoS::AtLeastOnce
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mqtt_credentials(endpoint: &str, tls: bool) -> MqttBrokerCredentials {
        MqttBrokerCredentials {
            endpoint: endpoint.to_string(),
            username: "access".to_string(),
            password: "broker-password".to_string(),
            topic_prefix: Some("hivemind/hub".to_string()),
            qos: 1,
            tls,
        }
    }

    fn identity_with_topic_prefix(topic_prefix: &str) -> Identity {
        Identity::from_value(serde_json::json!({
            "access_key": "access",
            "password": "secret",
            "site_id": "site",
            "default_master": "https://hub.example.com",
            "mqtt": {
                "endpoint": "mqtts://mqtt.example.com:8883",
                "username": "access",
                "password": "broker-password",
                "topic_prefix": topic_prefix
            }
        }))
        .expect("identity builds")
    }

    #[test]
    fn mqtt_topics_trim_surrounding_whitespace_and_slashes() {
        // Whitespace hugging the slashes must be trimmed, not baked into the
        // derived topics.
        let identity = identity_with_topic_prefix("/ hivemind/hub /");
        let topics = mqtt_topics_for_identity(&identity).expect("valid prefix");

        assert_eq!(topics.inbound, "hivemind/hub/in");
        assert_eq!(topics.outbound, "hivemind/hub/out");
        assert_eq!(topics.status, "hivemind/hub/status");
    }

    #[test]
    fn mqtt_topics_reject_whitespace_only_prefix() {
        // `"/ \t/"` survives the identity parser's outer trim (it is slash-bounded)
        // but is empty once slashes and inner whitespace are stripped.
        let identity = identity_with_topic_prefix("/ \t/");
        let message = mqtt_topics_for_identity(&identity).unwrap_err().to_string();

        assert!(
            message.contains("must include topic_prefix"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn mqtt_topics_reject_wildcard_prefix() {
        for prefix in ["hivemind/hub/#", "hivemind/+/hub"] {
            let identity = identity_with_topic_prefix(prefix);
            let message = mqtt_topics_for_identity(&identity).unwrap_err().to_string();

            assert!(
                message.contains("not valid in an MQTT topic"),
                "prefix {prefix:?} should be rejected, got: {message}"
            );
        }
    }

    #[test]
    fn mqtt_topics_reject_control_char_prefix() {
        for prefix in ["hivemind/hub/\u{0}", "hivemind/\u{1}hub"] {
            let identity = identity_with_topic_prefix(prefix);
            let message = mqtt_topics_for_identity(&identity).unwrap_err().to_string();

            assert!(
                message.contains("not valid in an MQTT topic"),
                "prefix {prefix:?} should be rejected, got: {message}"
            );
        }
    }

    #[test]
    fn mqtt_tls_flag_controls_default_port() {
        let credentials = mqtt_credentials("mqtt://mqtt.example.com", true);

        assert!(mqtt_tls_enabled(&credentials, "mqtt"));
        assert_eq!(mqtt_default_port(true), 8883);
        assert_eq!(mqtt_default_port(false), 1883);
    }

    #[test]
    fn mqtt_tls_uses_the_native_security_backend() {
        assert!(matches!(
            default_mqtt_tls_transport(),
            Transport::Tls(TlsConfiguration::Native)
        ));
    }

    #[tokio::test]
    async fn http_transport_last_error_omits_authorization_url() {
        // `default_master` points at a closed port; the data-plane request URL is
        // `http://127.0.0.1:1/connect?authorization=<base64(user_agent:access_key)>`.
        let identity = Identity::from_value(serde_json::json!({
            "access_key": "access",
            "password": "secret",
            "site_id": "site",
            "default_master": "http://127.0.0.1:1"
        }))
        .unwrap();
        let transport = HttpTransport::new(identity);
        assert!(transport.connect().await.is_err());

        let last_error = transport
            .healthcheck()
            .await
            .last_error
            .expect("a failed connect must record last_error");
        assert!(
            !last_error.contains("authorization"),
            "last_error leaked the authorization query: {last_error}"
        );
        assert!(
            !last_error.contains("127.0.0.1"),
            "last_error leaked the request URL: {last_error}"
        );
    }

    #[test]
    fn transport_health_defaults_to_idle_connection() {
        let health = TransportHealth::default();

        assert_eq!(health.connection.phase, TransportConnectionPhase::Idle);
        assert!(health.connection.connect_ms.is_none());
    }

    /// Pins the one thing standing between an MQTT message and the wire now
    /// that v3 removed the separate payload cipher.
    #[test]
    fn mqtt_options_refuse_a_cleartext_broker() {
        let identity = Identity::from_value(serde_json::json!({
            "access_key": "access",
            "password": "secret",
            "site_id": "site",
            "default_master": "https://hub.example.com",
            "mqtt": {
                "endpoint": "mqtt://broker.example.com:1883",
                "username": "access",
                "password": "broker-secret",
                "topic_prefix": "hubs/hub-1/client-1",
                "tls": false
            }
        }))
        .unwrap();

        let error = mqtt_options_for_identity(&identity)
            .expect_err("connected to a cleartext MQTT broker; every message and the broker password would go out in the clear")
            .to_string();
        assert!(
            error.contains("mqtts://"),
            "the refusal does not tell the caller how to proceed: {error}"
        );
    }

    #[test]
    fn mqtt_options_accept_a_tls_broker() {
        let identity = Identity::from_value(serde_json::json!({
            "access_key": "access",
            "password": "secret",
            "site_id": "site",
            "default_master": "https://hub.example.com",
            "mqtt": {
                "endpoint": "mqtts://broker.example.com:8883",
                "username": "access",
                "password": "broker-secret",
                "topic_prefix": "hubs/hub-1/client-1",
                "tls": true
            }
        }))
        .unwrap();

        assert!(mqtt_options_for_identity(&identity).is_ok());
    }

    /// Pins the one thing standing between an HTTPS-transport message and the
    /// wire now that v3 removed the payload cipher. The access key also travels
    /// in the authorization query.
    #[test]
    fn require_tls_endpoint_refuses_cleartext() {
        let error = require_tls_endpoint("http://hub.example.com")
            .expect_err("accepted a cleartext endpoint; every message and the access key would go out in the clear")
            .to_string();
        assert!(
            error.contains("https://"),
            "the refusal does not tell the caller how to proceed: {error}"
        );

        assert!(require_tls_endpoint("https://hub.example.com").is_ok());
        assert!(require_tls_endpoint("not a url").is_err());
    }

    /// The access key rides in the upgrade URL's query, before Noise starts:
    /// over `ws://` anyone on the path reads it, so only a loopback host is
    /// dialled without the caller's say-so. The refusal names the host and
    /// nothing else of the URL.
    #[test]
    fn a_ws_endpoint_off_this_machine_is_refused() {
        let key = "c3ludGhldGljOmFjY2Vzcy1rZXk";
        for (endpoint, host) in [
            ("ws://hub.example.com:5678", "hub.example.com"),
            ("ws://hub.example.com/hive?room=kitchen", "hub.example.com"),
            ("ws://u:synthetic-pw@hub.example.com", "hub.example.com"),
            ("ws://192.168.1.20:5678", "192.168.1.20"),
            ("ws://10.0.0.7", "10.0.0.7"),
            ("ws://0.0.0.0:5678", "0.0.0.0"),
            ("ws://localhost.example.com", "localhost.example.com"),
            ("ws://hub.localhost", "hub.localhost"),
            ("ws://127.0.0.1.example.com", "127.0.0.1.example.com"),
        ] {
            let error = authorized_wss_url(endpoint, key, false)
                .expect_err("a ws:// hub off this machine was dialled");
            assert!(
                matches!(error, ThalovantError::Connection(_)),
                "{endpoint}: {error:?}"
            );
            assert!(!error.is_hub_refused(), "{endpoint}: {error:?}");
            let message = error.to_string();
            assert!(
                message.starts_with(&format!("connection error: refusing ws:// to {host}: ")),
                "{endpoint}: {message}"
            );
            assert!(
                message.contains("the access key would travel unencrypted; use wss://"),
                "{endpoint}: {message}"
            );
            assert!(
                message.ends_with("or set allow_cleartext(true) if you trust this network"),
                "{endpoint}: {message}"
            );
            for leak in [key, "authorization", "room=kitchen", "synthetic-pw"] {
                assert!(!message.contains(leak), "{endpoint}: {message}");
            }
        }

        // Not this machine either, however the address is written.
        for endpoint in [
            "ws://[fe80::1]:5678",
            "ws://[2001:db8::1]",
            "ws://[::ffff:127.0.0.1]:5678",
            "WS://HUB.EXAMPLE.COM",
        ] {
            assert!(
                authorized_wss_url(endpoint, key, false).is_err(),
                "{endpoint} is not this machine"
            );
        }
    }

    #[test]
    fn a_ws_endpoint_on_this_machine_is_dialled() {
        for endpoint in [
            "ws://localhost:5678",
            "ws://LOCALHOST:5678",
            "ws://127.0.0.1:5678",
            "ws://127.8.9.10",
            "ws://127.1:5678",
            "ws://[::1]:5678",
        ] {
            let url = authorized_wss_url(endpoint, "key", false)
                .unwrap_or_else(|error| panic!("{endpoint}: {error}"));
            assert!(url.starts_with("ws://"), "{endpoint}: {url}");
            assert!(url.ends_with("authorization=key"), "{endpoint}: {url}");
        }
    }

    #[test]
    fn allow_cleartext_lifts_the_refusal_and_wss_never_needed_it() {
        let url = authorized_wss_url("ws://hub.example.com:5678", "key", true)
            .expect("the caller opted in");
        assert!(url.starts_with("ws://hub.example.com:5678/"), "{url}");
        assert!(url.ends_with("authorization=key"), "{url}");

        // `wss://` is as it was, whatever the switch says: the old
        // `authorization` replaced, the rest of the query kept.
        for allow in [false, true] {
            let url = authorized_wss_url(
                "wss://hub.example.com/hive?room=kitchen&authorization=stale",
                "key",
                allow,
            )
            .expect("wss:// needs no opt-in");
            assert!(url.starts_with("wss://hub.example.com/hive?"), "{url}");
            assert!(url.contains("room=kitchen"), "{url}");
            assert!(url.ends_with("authorization=key"), "{url}");
            assert!(!url.contains("stale"), "{url}");
        }

        // The switch is about `ws://` only: another scheme is still refused.
        assert!(authorized_wss_url("http://hub.example.com", "key", true).is_err());
    }
}

#[cfg(test)]
#[path = "transport_noise_tests.rs"]
mod noise_transport_tests;
