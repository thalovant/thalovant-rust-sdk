use crate::question::{not_back_in_time, worth_waiting_for, QuestionWait, Unsent};
use crate::{
    constants::{
        EVENT_INTENT_FAILURE, EVENT_INTENT_UNMATCHED, EVENT_OVOS_UTTERANCE_SPEAK,
        EVENT_POLICY_DENIED, EVENT_QUERY_TIMEOUT, EVENT_RECOGNIZER_LOOP_UTTERANCE, EVENT_SPEAK,
        EVENT_UTTERANCE_HANDLED,
    },
    errors::{Result, ThalovantError},
    events::{
        context_with_correlation, merge_context, new_request_id, new_session_id, utterance_payload,
        Context, Data, Event, Reply,
    },
    identity::Identity,
    intents::{
        self, HubFallback, HubIntentCapabilities, HubIntentInventory, HubLink, IntentDefinition,
        IntentDescribeOptions, IntentInventoryOptions, IntentListOptions, IntentRegistration,
        DEFAULT_INTENT_TIMEOUT,
    },
    protocols::{HubProtocol, DEFAULT_PROTOCOL_PREFERENCE},
    refusal::{failure_error, refusal_belongs_to_ask},
    transport::{
        carried, Carried, HiveMessage, RuntimeTransport, TransportConnectionInfo,
        TransportConnectionPhase, TransportHealth,
    },
};
use serde_json::{Map, Value};
use std::{path::Path, time::Duration};
use tokio::{
    sync::broadcast,
    time::{timeout, timeout_at, Instant},
};

#[derive(Clone)]
pub struct Client {
    pub identity: Identity,
    pub transport: RuntimeTransport,
    /// The conversation each session id is in the middle of.
    ///
    /// A hub keeps nothing for a named session, so what the last turn activated
    /// comes back on `ovos.utterance.handled` and has to be sent again with the
    /// next utterance or it is gone. Bounded, because a long-lived client
    /// handed a fresh session id per turn must not accumulate one entry per
    /// turn for ever; a satellite runs one session for its whole life.
    /// Each entry carries the order it was inserted in, so a full cache evicts
    /// the oldest rather than whichever key `HashMap` iteration happened to
    /// yield -- that could drop the session being asked about right now, and
    /// the next turn would send no carried state at all.
    pub(crate) conversations: std::sync::Arc<std::sync::Mutex<ConversationStore>>,
    /// Monotonic insert counter behind the map above. Shared with every clone
    /// of this client, because the map is.
    pub(crate) conversation_sequence: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

/// How many concurrent conversations one client remembers.
pub(crate) const MAX_REMEMBERED_CONVERSATIONS: usize = 32;

/// How many session ids one conversation answers to. The bound above counts a
/// group once, so without this a hub that re-translates the id every turn
/// could grow a single group without limit.
pub(crate) const MAX_CONVERSATION_ALIASES: usize = 8;

/// One conversation: when it was last touched, every id that reaches it, and
/// the fields carried to the next turn.
pub(crate) type ConversationEntry = (u64, Vec<String>, serde_json::Map<String, serde_json::Value>);

/// Every conversation a client remembers, keyed by each of its aliases.
pub(crate) type ConversationStore = std::collections::HashMap<String, ConversationEntry>;

/// Conversations held, counting a group of aliases once.
fn distinct_conversations(conversations: &ConversationStore) -> usize {
    conversations
        .values()
        .map(|(inserted, _, _)| *inserted)
        .collect::<std::collections::HashSet<_>>()
        .len()
}

/// How long [`Client::connect`] waits for an authenticated link.
pub(crate) const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(6);

impl Client {
    /// Keep the session a hub returned, to send with the next utterance.
    /// Keep one conversation under every session id that reaches it.
    ///
    /// Filed as one entry per id they aged and were evicted separately, so a
    /// caller continuing under the id it sent could lose the carry while one
    /// using the hub's answering id kept it -- and the bound counted names
    /// rather than conversations.
    pub(crate) fn remember_conversation(&self, session_ids: &[&str], context: &Context) {
        let session = context
            .get("session")
            .and_then(serde_json::Value::as_object)
            .cloned()
            .unwrap_or_default();
        let mut kept = serde_json::Map::new();
        for field in crate::events::CONVERSATION_SESSION_FIELDS {
            if let Some(value) = session.get(field) {
                // The reference keeps a field only when it is truthy, so an
                // empty scalar is not carried state. Keeping `response_mode: ""`
                // spent one of the entries the bound allows on a cleared
                // session, and eviction then dropped a session that had state.
                let keep = match value {
                    serde_json::Value::Null => false,
                    serde_json::Value::Bool(flag) => *flag,
                    serde_json::Value::String(text) => !text.is_empty(),
                    serde_json::Value::Number(number) => number.as_f64() != Some(0.0),
                    serde_json::Value::Array(items) => !items.is_empty(),
                    serde_json::Value::Object(fields) => !fields.is_empty(),
                };
                if keep {
                    kept.insert(field.to_string(), value.clone());
                }
            }
        }
        let Ok(mut conversations) = self.conversations.lock() else {
            return;
        };
        let mut keys: Vec<String> = Vec::with_capacity(session_ids.len());
        for id in session_ids {
            if !keys.iter().any(|seen| seen == *id) {
                keys.push((*id).to_string());
            }
        }
        if keys.is_empty() {
            return;
        }
        // Take over every id these already reach rather than dropping them: a
        // turn continued under the hub's id must not forget the id a satellite
        // still uses for the same conversation.
        let mut index = 0;
        while index < keys.len() {
            if let Some((_, group, _)) = conversations.remove(&keys[index]) {
                for sibling in group {
                    conversations.remove(&sibling);
                    if !keys.contains(&sibling) {
                        keys.push(sibling);
                    }
                }
            }
            index += 1;
        }
        // Forgetting is the state, not the absence of one: a turn that ended
        // with nothing active must not leave the old entry to resurrect it.
        if kept.is_empty() {
            for key in &keys {
                conversations.remove(key);
            }
            return;
        }
        // This turn's ids come first and inherited ones after, so the tail is
        // the stalest: a hub answering under a fresh translated id every turn
        // (HIVEMIND-BRIDGE-1 §4) would otherwise grow one group for ever.
        keys.truncate(MAX_CONVERSATION_ALIASES);
        let inserted = self
            .conversation_sequence
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let group: Vec<String> = keys.clone();
        for key in &keys {
            conversations.insert(key.clone(), (inserted, group.clone(), kept.clone()));
        }
        while distinct_conversations(&conversations) > MAX_REMEMBERED_CONVERSATIONS {
            let oldest = conversations
                .values()
                .min_by_key(|(inserted, _, _)| *inserted)
                .map(|(_, group, _)| group.clone());
            let Some(oldest) = oldest else { break };
            for sibling in oldest {
                conversations.remove(&sibling);
            }
        }
    }

    /// Put the last turn's conversation state back into this turn's context.
    pub(crate) fn continue_conversation(
        &self,
        context: Option<&Context>,
        session_id: &str,
    ) -> Option<Context> {
        let previous = {
            let conversations = self.conversations.lock().ok()?;
            conversations
                .get(session_id)
                .map(|(_, _, kept)| kept.clone())?
        };
        let mut next = context.cloned().unwrap_or_default();
        let session = next
            .get("session")
            .and_then(serde_json::Value::as_object)
            .cloned()
            .unwrap_or_default();
        let carried = crate::events::carry_conversation(Some(&previous), &session);
        next.insert("session".to_string(), serde_json::Value::Object(carried));
        Some(next)
    }
}

#[derive(Clone, Debug, Default)]
pub struct RequestOptions {
    pub timeout: Option<Duration>,
    pub lang: Option<String>,
    pub context: Option<Context>,
    pub session_id: Option<String>,
    pub request_id: Option<String>,
}

/// Reply collection controls without changing existing `RequestOptions` literals.
#[derive(Clone, Debug)]
pub struct AskOptions {
    pub request: RequestOptions,
    /// Wait for delayed speech after a handled event or a soft intent miss.
    pub empty_reply_wait: Duration,
    /// Collect adjacent speech fragments after the first answer.
    pub reply_settle: Duration,
}

impl Default for AskOptions {
    fn default() -> Self {
        Self {
            request: RequestOptions::default(),
            empty_reply_wait: Duration::from_secs(5),
            reply_settle: Duration::from_millis(250),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct QueryOptions {
    pub timeout: Option<Duration>,
    pub lang: Option<String>,
    pub context: Option<Context>,
    pub session_id: Option<String>,
    pub request_id: Option<String>,
    pub query_id: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct ActionOptions {
    pub title: Option<String>,
    pub lang: Option<String>,
    pub context: Option<Context>,
    pub session_id: Option<String>,
    pub request_id: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct CodeOptions {
    pub kind: Option<String>,
    pub label: Option<String>,
    pub lang: Option<String>,
    pub context: Option<Context>,
    pub session_id: Option<String>,
    pub request_id: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct ConversationOptions {
    pub session_id: Option<String>,
    pub lang: Option<String>,
    pub context: Option<Context>,
}

#[derive(Clone)]
pub struct Conversation {
    client: Client,
    pub session_id: String,
    pub lang: String,
    pub context: Context,
}

impl Client {
    pub fn new(identity: Identity) -> Self {
        Self {
            transport: RuntimeTransport::Http(crate::transport::HttpTransport::new(
                identity.clone(),
            )),
            identity,
            conversations: Default::default(),
            conversation_sequence: Default::default(),
        }
    }

    pub fn with_protocol(identity: Identity, protocol: HubProtocol) -> Result<Self> {
        let transport = RuntimeTransport::for_protocol(identity.clone(), protocol)?;
        Ok(Self {
            identity,
            transport,
            conversations: Default::default(),
            conversation_sequence: Default::default(),
        })
    }

    pub fn auto(identity: Identity) -> Result<Self> {
        Self::with_protocol(identity.clone(), default_runtime_protocol(&identity)?)
    }

    /// A client for the identity in the JSON file at `path`, over the
    /// protocol it prefers.
    ///
    /// Its Noise key is kept beside the file (`noise_key` and
    /// `noise_pins.json` in the file's folder), so every program that reads
    /// the same identity file presents the same key to the hub, which pins
    /// one key per connection. For `~/.config/thalovant/identity.json` that
    /// is where the key has always been. A folder this process cannot write
    /// falls back to the default one. The first time the folder is used, a
    /// key this identity already used from the default folder is copied into
    /// it -- never moved -- when that key has met this identity's hub, so no
    /// device is locked out by a new key. Setting a folder on the transport
    /// (`set_noise_state_dir`) overrides all of this.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        Self::auto(Identity::from_file(path)?).map(|client| client.keeping_key_beside(path))
    }

    /// A client for the identity in the default config file; its Noise key
    /// is kept beside that file, as [`Client::from_file`] keeps it.
    pub fn from_config(profile: Option<&str>) -> Result<Self> {
        Self::from_config_file(crate::identity::default_config_path()?, profile)
    }

    /// A client for the identity in the config file at `path`; its Noise key
    /// is kept beside that file, as [`Client::from_file`] keeps it.
    pub fn from_config_file(path: impl AsRef<Path>, profile: Option<&str>) -> Result<Self> {
        let path = path.as_ref();
        Self::auto(Identity::from_config_file(path, profile)?)
            .map(|client| client.keeping_key_beside(path))
    }

    /// This client, with its Noise key kept in the folder tied to the
    /// identity file it was read from.
    fn keeping_key_beside(self, file: &Path) -> Self {
        self.transport.use_identity_file(file);
        self
    }

    pub fn from_env() -> Result<Self> {
        Self::auto(Identity::from_env()?)
    }

    /// This client, allowed (`true`) or not (`false`, the default) to reach
    /// a plain `ws://` hub that is not on this machine.
    ///
    /// Over WSS the hub access key travels in the upgrade URL, before Noise
    /// starts, so over `ws://` anyone on the path reads it. A `ws://`
    /// endpoint is therefore refused at [`Client::connect`], before anything
    /// is sent, with [`ThalovantError::Connection`], unless its host is
    /// loopback (`localhost`, `127.0.0.0/8` or `::1`, by the name as
    /// written). `true` lifts that refusal for a network you trust; it
    /// encrypts nothing. `wss://` is not affected, and the HTTPS and MQTT
    /// transports refuse cleartext whatever this says. Clones of a client
    /// share the setting.
    ///
    /// [`HubSession::for_identity`](crate::HubSession::for_identity) makes
    /// its own clients, so it always refuses; to opt in, give
    /// [`HubSession::new`](crate::HubSession::new) a function that connects a
    /// client made with this. [`HubSession::run`](crate::HubSession::run)
    /// reads the refusal as a failed attempt and tries again without end, so
    /// call [`HubSession::connect`](crate::HubSession::connect) first to see
    /// it.
    pub fn allow_cleartext(self, allow: bool) -> Self {
        self.transport.set_allow_cleartext(allow);
        self
    }

    pub async fn connect(&self) -> Result<()> {
        self.connect_with_timeout(DEFAULT_CONNECT_TIMEOUT).await
    }

    pub async fn connect_with_timeout(&self, timeout_duration: Duration) -> Result<()> {
        self.transport.connect_with_timeout(timeout_duration).await
    }

    pub async fn connect_with_info(&self) -> Result<TransportConnectionInfo> {
        self.connect().await?;
        Ok(self.connection_info().await)
    }

    pub async fn connection_info(&self) -> TransportConnectionInfo {
        self.transport.connection_info().await
    }

    pub async fn close(&self) -> Result<()> {
        self.transport.note_close();
        self.transport.disconnect().await
    }

    /// Wait for a link that dropped to come back, within the question's window.
    pub(crate) async fn reach_link(
        &self,
        wait: &mut Option<QuestionWait>,
        closes: u64,
        deadline: Instant,
        cause: ThalovantError,
    ) -> Result<()> {
        let stopped = || self.transport.closes() != closes;
        if !worth_waiting_for(&cause) || stopped() || Instant::now() >= deadline {
            return Err(cause);
        }
        let wait = wait.get_or_insert_with(|| {
            let mut wait = QuestionWait::new(deadline);
            wait.proof = Some(self.transport.link_proven());
            wait
        });
        let mut last = cause;
        loop {
            match wait.pause(stopped).await {
                Err(()) => return Err(last),
                Ok(false) => {
                    if let Some(proof) = wait.proof.filter(|_| wait.whole) {
                        self.transport.link_not_back_since(proof);
                    }
                    return Err(last);
                }
                Ok(true) => {}
            }
            let budget = wait.send_by.saturating_duration_since(Instant::now());
            let attempt = self.transport.connect_unless_closed(budget, Some(closes));
            match timeout_at(wait.send_by, attempt).await {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(error)) if !worth_waiting_for(&error) => return Err(error),
                Ok(Err(error)) if !wait.expired() => last = error,
                _ => {}
            }
        }
    }

    /// The health of the link, never good for a session the hub has not
    /// confirmed.
    ///
    /// `connect()` returns when this side has finished the handshake; after
    /// XX (the first connection with a key, or a key the hub has not pinned)
    /// that is before the hub has judged it, and its refusal comes only as a
    /// close (see [`Client::emit`]). So on a WebSocket link just opened with
    /// XX this waits for the hub to send a frame, to keep the link through
    /// the refusal window ([`REFUSAL_SETTLE`](crate::REFUSAL_SETTLE), 750 ms
    /// counted from the handshake) or to close it. A link opened with KK,
    /// one past the window, one the hub has spoken on, HTTPS polling, MQTT
    /// and a client that is not connected, or still connecting, add no wait.
    /// It does not connect.
    ///
    /// A link the hub refused is reported down, with the refusal as
    /// `last_error` (for a refused client key, the message that names the
    /// key folders). A link that looks up while the hub's verdict on it
    /// could not be had is reported `connected` with `handshake_complete`
    /// false and `last_error` saying it is not confirmed. A link that
    /// dropped any other way reads as it always did.
    pub async fn healthcheck(&self) -> TransportHealth {
        let session = self.transport.verdict();
        let health = self.transport.healthcheck().await;
        if session.pending() && !(health.connected && health.handshake_complete) {
            // Still connecting: the snapshot says so itself, and the hub's
            // verdict is not what it waits for.
            return health;
        }
        let judged = self.transport.held(&session).await;
        // The snapshot first and the verdict after, so a session that
        // replaces the one in the snapshot can only make this say less.
        let mut health = self.transport.healthcheck().await;
        let current = self.transport.verdict();
        match judged {
            Err(refusal)
                if refusal.is_hub_refused() && std::sync::Arc::ptr_eq(&session, &current) =>
            {
                let reason = refusal.to_string();
                health.connected = false;
                health.handshake_complete = false;
                health.transport_alive = false;
                if health.connection.phase != TransportConnectionPhase::Closed {
                    health.connection.phase = TransportConnectionPhase::Error;
                }
                health.connection.last_error = Some(reason.clone());
                health.last_error = Some(reason);
            }
            _ if health.connected && health.handshake_complete && !current.accepted() => {
                // Up on this side, and the hub's side of the handshake is
                // not known: the wait failed, or a redial put a new session
                // under this check.
                let reason = "the hub has not confirmed this session".to_string();
                health.handshake_complete = false;
                health.connection.phase = TransportConnectionPhase::Handshake;
                health.connection.last_error = Some(reason.clone());
                health.last_error = Some(reason);
            }
            _ => {}
        }
        health
    }

    /// Write one fire-and-forget frame, and return once the hub is known to
    /// hold the session it went out on.
    ///
    /// The write itself says which session carried the frame, and that one
    /// is asked: the link can move on to another session while the write
    /// waits for its turn, and again between the write and this looking, so
    /// neither the session current before nor the one current after need be
    /// it. The frame goes out first, so a hub that accepts gets it without
    /// delay, and it is never written a second time. A write that never
    /// began is asked about the session current before it.
    ///
    /// A write that fails for want of a link looks at why the link stopped
    /// before it reports: the close that refuses a session can land between
    /// the handshake and the write, and is the same refusal then. A caller
    /// closing the client meanwhile ends the wait without an error, unless
    /// the hub's refusal was already in.
    pub(crate) async fn publish(
        &self,
        write: impl std::future::Future<Output = Result<()>>,
    ) -> Result<()> {
        let before = Carried {
            session: self.transport.verdict(),
            closes: self.transport.closes(),
        };
        let (written, carrier) = carried(None, None, write).await;
        // A close counts from the start of the send, unless the link has moved
        // on: one that ended an earlier session says nothing about this one.
        let Carried { session, closes } = carrier
            .filter(|carrier| !std::sync::Arc::ptr_eq(&carrier.session, &before.session))
            .unwrap_or(before);
        match written {
            Ok(()) => {}
            Err(error @ ThalovantError::Connection(_))
                if !error.is_hub_refused() && !error.is_hub_key_changed() =>
            {
                return Err(match self.transport.held(&session).await {
                    Err(refusal) if refusal.is_hub_refused() => refusal,
                    _ => error,
                });
            }
            Err(error) => return Err(error),
        }
        match self.transport.held(&session).await {
            // The hub's refusal stands, whoever closes the client meanwhile.
            Err(error) if !error.is_hub_refused() && self.transport.closes() != closes => Ok(()),
            held => held,
        }
    }

    /// Emit a bus event, without waiting for an answer to it.
    ///
    /// Returning `Ok` means two things: the event was written to the link in
    /// full, and the hub holds the session it was written on. The second is
    /// not a given on a link opened a moment ago: after an XX handshake (the
    /// first connection with a key, or a key the hub has not pinned) the
    /// hub's refusal arrives only as a close, after this side is done. So on
    /// a WebSocket whose hub has not answered under the session's keys yet,
    /// this waits for the close or for the 750 ms in which a close is still
    /// a refusal ([`REFUSAL_SETTLE`](crate::REFUSAL_SETTLE), counted from the
    /// end of the handshake). A link past that, one the hub has spoken on,
    /// one opened with KK, and HTTPS polling, where each send is answered,
    /// add no wait.
    ///
    /// Fails with the refusal when the hub refused the link
    /// ([`ThalovantError::is_client_key_rejected`] for this client's key,
    /// [`ThalovantError::is_hub_refused`] for any refusal), and with a
    /// [`ThalovantError::Connection`] when the link ended otherwise before
    /// the hub confirmed the session. The event did not reach the hub's bus
    /// in the first case and may not have in the second. It is never written
    /// a second time.
    ///
    /// What `Ok` cannot say: what the hub did with the event. One it drops
    /// or denies afterwards, a link that dies with the bytes still on the
    /// way, and a refusal later than the window all look like success here;
    /// use [`Client::ask`] when an answer matters. Over MQTT there is no
    /// close to read, and `Ok` only means the event was written. The same
    /// holds when the client is closed while this waits: it returns at once.
    ///
    /// [`Client::reply`], [`Client::send_utterance`], [`Client::send_action`],
    /// [`Client::send_code`], [`Client::propagate`], [`Client::escalate`] and
    /// [`Client::broadcast`] return on the same terms.
    pub async fn emit(&self, event_type: &str, data: Data, context: Context) -> Result<()> {
        if event_type != EVENT_RECOGNIZER_LOOP_UTTERANCE {
            self.connect().await?;
            return self
                .publish(self.transport.emit_bus(
                    event_type,
                    data,
                    self.context_with_identity_metadata(context),
                ))
                .await;
        }
        // A fire-and-forget utterance: nothing will wait on it, but the hub may
        // refuse it, and that refusal carries no request id.
        //
        // Recorded once the connection is up and immediately before the
        // publish. Connecting can wait on a transport and its handshake, and
        // starting the window there would spend the grace on it -- leaving a
        // denial to land after it, where an unrelated ask would take it. A
        // connect that fails publishes nothing, so it records nothing.
        //
        // A publish that errors keeps its record: `emit_bus` over HTTP can
        // fail after `/send_message` already has the frame, and the hub
        // refuses what it holds. A record that need not have been there costs
        // an ask its deadline; a missing one ends a question the hub never
        // refused.
        self.connect().await?;
        self.transport.record_untracked_send();
        self.publish(self.transport.emit_bus(
            event_type,
            data,
            self.context_with_identity_metadata(context),
        ))
        .await
    }

    /// Answer a message the hub sent, back along the route it came.
    ///
    /// Emits `msg_type` with `data` and the reply context built from
    /// `event.context` -- the context exactly as the hub sent it -- by
    /// [`reply_context`](crate::reply_context): a deep copy of the request's
    /// context, keeping its session and request id, with `source` and
    /// `destination` turned round (OVOS-MSG-1 §5.2). A blank `msg_type`
    /// fails with [`ThalovantError::Runtime`] before anything is sent.
    pub async fn reply(&self, event: &Event, msg_type: &str, data: Data) -> Result<()> {
        let msg_type = msg_type.trim();
        if msg_type.is_empty() {
            return Err(ThalovantError::Runtime(
                "a reply needs a non-empty message type".to_string(),
            ));
        }
        self.emit(msg_type, data, crate::events::reply_context(&event.context))
            .await
    }

    fn context_with_identity_metadata(&self, context: Context) -> Context {
        if self.identity.metadata.is_empty() {
            return context;
        }
        let mut next = context;
        let mut metadata = next
            .get("metadata")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for (key, value) in &self.identity.metadata {
            metadata.entry(key.clone()).or_insert_with(|| value.clone());
        }
        next.insert("metadata".to_string(), Value::Object(metadata));
        next
    }

    pub async fn send_utterance(&self, text: &str, opts: RequestOptions) -> Result<()> {
        let prompt = text.trim();
        if prompt.is_empty() {
            return Err(ThalovantError::Runtime(
                "send_utterance requires non-empty text".to_string(),
            ));
        }
        let lang = opts.lang.as_deref().unwrap_or("en-us");
        let request_id = opts.request_id.unwrap_or_else(new_request_id);
        let context = context_with_correlation(
            opts.context.as_ref(),
            opts.session_id.as_deref(),
            Some(&self.identity.site_id),
            Some(lang),
            Some(&request_id),
        );
        self.emit(
            EVENT_RECOGNIZER_LOOP_UTTERANCE,
            utterance_payload(prompt, lang),
            context,
        )
        .await
    }

    pub async fn send_action(&self, payload: &str, opts: ActionOptions) -> Result<()> {
        let prompt = payload.trim();
        if prompt.is_empty() {
            return Err(ThalovantError::Runtime(
                "send_action requires non-empty payload".to_string(),
            ));
        }
        let mut input = Map::new();
        input.insert("kind".to_string(), Value::String("action".to_string()));
        if let Some(title) = opts.title {
            input.insert("title".to_string(), Value::String(title));
        }
        input.insert("payload".to_string(), Value::String(prompt.to_string()));
        let mut extra = Context::new();
        extra.insert("input".to_string(), Value::Object(input));
        self.send_utterance(
            prompt,
            RequestOptions {
                lang: opts.lang,
                context: Some(merge_context(opts.context.as_ref(), Some(&extra))),
                session_id: opts.session_id,
                request_id: opts.request_id,
                timeout: None,
            },
        )
        .await
    }

    pub async fn send_code(&self, value: &str, opts: CodeOptions) -> Result<()> {
        let code = value.trim();
        if code.is_empty() {
            return Err(ThalovantError::Runtime(
                "send_code requires non-empty value".to_string(),
            ));
        }
        let lang = opts.lang.as_deref().unwrap_or("en-us");
        let request_id = opts.request_id.unwrap_or_else(new_request_id);
        let mut input = Map::new();
        input.insert(
            "kind".to_string(),
            Value::String(opts.kind.unwrap_or_else(|| "code".to_string())),
        );
        if let Some(label) = opts.label {
            input.insert("label".to_string(), Value::String(label));
        }
        input.insert("value".to_string(), Value::String(code.to_string()));
        input.insert("exact".to_string(), Value::Bool(true));
        let mut extra = Context::new();
        extra.insert("input".to_string(), Value::Object(input.clone()));
        let context = context_with_correlation(
            Some(&merge_context(opts.context.as_ref(), Some(&extra))),
            opts.session_id.as_deref(),
            Some(&self.identity.site_id),
            Some(lang),
            Some(&request_id),
        );
        let mut data = utterance_payload(code, lang);
        data.insert("input".to_string(), Value::Object(input));
        self.emit(EVENT_RECOGNIZER_LOOP_UTTERANCE, data, context)
            .await
    }

    /// Ask within one deadline covering connection, send, and reply collection.
    pub async fn ask(&self, text: &str, opts: RequestOptions) -> Result<Reply> {
        self.ask_with_options(
            text,
            AskOptions {
                request: opts,
                ..Default::default()
            },
        )
        .await
    }

    /// Configure bounded delayed-speech and fragment collection explicitly.
    pub async fn ask_with_options(&self, text: &str, options: AskOptions) -> Result<Reply> {
        self.ask_with_hints(text, options, crate::RequestContextOptions::default())
            .await
    }

    /// Apply request-level language, pipeline and location hints without mutating caller context.
    pub async fn ask_with_hints(
        &self,
        text: &str,
        options: AskOptions,
        hints: crate::RequestContextOptions,
    ) -> Result<Reply> {
        self.ask_until(text, options, hints, None, None, Unsent::default())
            .await
    }

    /// `wait` is the window a session already opened for this question: what
    /// is left of it is all this layer may spend on the link. `unsent` tells
    /// it of a question that failed only because its turn came too late.
    pub(crate) async fn ask_until(
        &self,
        text: &str,
        mut options: AskOptions,
        hints: crate::RequestContextOptions,
        session_deadline: Option<Instant>,
        mut wait: Option<QuestionWait>,
        unsent: Unsent,
    ) -> Result<Reply> {
        options.request.context = crate::request_context(options.request.context.as_ref(), &hints);
        let prompt = text.trim();
        if prompt.is_empty() {
            return Err(ThalovantError::Runtime(
                "ask requires non-empty text".into(),
            ));
        }
        let deadline = session_deadline
            .or_else(|| {
                Instant::now()
                    .checked_add(options.request.timeout.unwrap_or(Duration::from_secs(12)))
            })
            .ok_or_else(|| ThalovantError::Runtime("ask timeout is too large".into()))?;
        let request_id = options
            .request
            .request_id
            .clone()
            .unwrap_or_else(new_request_id);
        let _reservation = self.transport.reserve_reply(false, &request_id)?;
        // A link that was up and dropped is waited for, briefly: see `question`.
        let closes = self.transport.closes();
        let proven = self.transport.link_proven() != 0;
        let connect_by = wait.as_ref().map_or(deadline, |wait| wait.send_by);
        let connected = timeout_at(
            connect_by,
            self.connect_with_timeout(connect_by.saturating_duration_since(Instant::now())),
        )
        .await
        .map_err(|_| ThalovantError::Timeout("utterance handling timed out".into()))?;
        if let Err(error) = connected {
            if !proven {
                return Err(error);
            }
            self.reach_link(&mut wait, closes, deadline, error).await?;
        }
        if Instant::now() >= deadline {
            unsent.note();
            return Err(ThalovantError::Timeout(
                "utterance handling timed out".into(),
            ));
        }
        let opts = &options.request;
        let lang = opts.lang.as_deref().unwrap_or("en-us");
        let ask_session_id = opts.session_id.clone().unwrap_or_else(new_session_id);
        // A hub keeps nothing between the turns of a named session, so the
        // conversation only survives because this sends it back.
        let carried = self.continue_conversation(opts.context.as_ref(), &ask_session_id);
        let context = context_with_correlation(
            carried.as_ref().or(opts.context.as_ref()),
            Some(&ask_session_id),
            Some(&self.identity.site_id),
            Some(lang),
            Some(&request_id),
        );
        let mut receiver = self.transport.subscribe();
        // The collector owns the remaining deadline so already received speech
        // is returned even when the transport write has not completed.
        let sent_context = context.clone();
        let unsent = &unsent;
        let sending = async move {
            loop {
                if wait
                    .as_ref()
                    .is_some_and(|wait| wait.expired() || self.transport.closes() != closes)
                {
                    unsent.note();
                    return Err(not_back_in_time());
                }
                let send_by = wait.as_ref().map_or(deadline, |wait| wait.send_by);
                let sent = crate::transport::carried(
                    Some(send_by),
                    Some(unsent),
                    self.transport.emit_bus(
                        EVENT_RECOGNIZER_LOOP_UTTERANCE,
                        utterance_payload(prompt, lang),
                        sent_context.clone(),
                    ),
                )
                .await;
                match sent {
                    // In line until its time was up; the link is good.
                    (Err(late), None) if unsent.noted() => {
                        return Err(if Instant::now() >= deadline {
                            late
                        } else {
                            not_back_in_time()
                        });
                    }
                    // Only a send that wrote nothing is tried again. A timeout
                    // may still have a write under way, so it is not.
                    (Err(error @ ThalovantError::Connection(_)), None) => {
                        self.reach_link(&mut wait, closes, deadline, error).await?;
                    }
                    (sent, _) => return sent,
                }
            }
        };
        send_and_collect(
            sending,
            collect_ask_reply(
                &mut receiver,
                &context,
                &request_id,
                deadline,
                &options,
                |event| {
                    // Both ids in one call: the id the request used, which a
                    // satellite reuses, and the one the hub answered with,
                    // which is what `Reply::session_id` hands an ordinary
                    // caller. Filed separately they aged and were evicted
                    // separately, so with the store full the second could
                    // evict the first.
                    let answered_with = event.session_id().filter(|value| {
                        // Trimmed only to test emptiness: a hub answering with
                        // whitespace has told us nothing, but the raw value is
                        // what a caller would send back, so that is the key.
                        !value.trim().is_empty() && *value != ask_session_id
                    });
                    let mut keys: Vec<&str> = vec![&ask_session_id];
                    if let Some(answered_with) = answered_with.as_deref() {
                        keys.push(answered_with);
                    }
                    self.remember_conversation(&keys, &event.context);
                },
                || self.transport.utterances_in_flight(),
            ),
        )
        .await
    }

    pub async fn query(&self, text: &str, opts: QueryOptions) -> Result<Reply> {
        timeout(
            opts.timeout.unwrap_or(Duration::from_secs(12)),
            self.query_inner(text, opts),
        )
        .await
        .map_err(|_| ThalovantError::Timeout("query timed out".into()))?
    }

    async fn query_inner(&self, text: &str, opts: QueryOptions) -> Result<Reply> {
        let prompt = text.trim();
        if prompt.is_empty() {
            return Err(ThalovantError::Runtime(
                "query requires non-empty text".to_string(),
            ));
        }
        let lang = opts.lang.as_deref().unwrap_or("en-us");
        let timeout_duration = opts.timeout.unwrap_or(Duration::from_secs(12));
        let request_id = opts.request_id.unwrap_or_else(new_request_id);
        let query_id = opts.query_id.unwrap_or_else(|| request_id.clone());
        let _reservation = self.transport.reserve_reply(true, &query_id)?;
        self.connect().await?;
        let session_id = opts.session_id.unwrap_or_else(new_session_id);
        let context = context_with_correlation(
            opts.context.as_ref(),
            Some(&session_id),
            Some(&self.identity.site_id),
            Some(lang),
            Some(&request_id),
        );
        let mut receiver = self.transport.subscribe_hive();
        let inner = HiveMessage {
            binary: None,
            msg_type: "bus".to_string(),
            payload: Map::from_iter([
                (
                    "type".to_string(),
                    Value::String(EVENT_RECOGNIZER_LOOP_UTTERANCE.to_string()),
                ),
                (
                    "data".to_string(),
                    Value::Object(utterance_payload(prompt, lang)),
                ),
                ("context".to_string(), Value::Object(context.clone())),
            ]),
            metadata: Map::new(),
            route: vec![],
            node: None,
            target_site_id: None,
            target_pubkey: None,
            source_peer: None,
        };
        send_and_collect(
            self.transport.send_hive_message(
                HiveMessage {
                    binary: None,
                    msg_type: "query".to_string(),
                    payload: hive_message_payload(&inner)?,
                    metadata: Map::from_iter([(
                        "query_id".to_string(),
                        Value::String(query_id.clone()),
                    )]),
                    route: vec![],
                    node: None,
                    target_site_id: None,
                    target_pubkey: None,
                    source_peer: None,
                },
                true,
            ),
            collect_query_reply(
                &mut receiver,
                &query_id,
                session_id,
                request_id,
                timeout_duration,
            ),
        )
        .await
    }

    pub fn conversation(&self, opts: ConversationOptions) -> Conversation {
        Conversation {
            client: self.clone(),
            session_id: opts.session_id.unwrap_or_else(new_session_id),
            lang: opts.lang.unwrap_or_else(|| "en-us".to_string()),
            context: opts.context.unwrap_or_default(),
        }
    }

    /// Everything the hub can be asked, per language, grouped by skill.
    ///
    /// Read from the runtime's intent manifest over this session, so no
    /// control-plane credential is involved. Each intent carries the sentences
    /// a person says to reach it, as the skill wrote them, `{slot}`
    /// placeholders included. `languages` defaults to `en-us` when empty.
    ///
    /// The preferred listing is `ovos.intent.list`; silence or denial may use engine manifests.
    /// `ovos.intent.describe` is needed only when the client has to ask for
    /// the definitions itself: `describe` is on (the default) *and* the
    /// runtime did not attach each row's `definition` to the listing. A
    /// runtime that honours `include_definitions` is never sent a describe,
    /// and `describe: false` never asks for the sentences at all.
    ///
    /// Fails with [`ThalovantError::PolicyDenied`] when the hub refuses the
    /// query and `fallback` is off; with it on (the default), a hub allowed for
    /// only the engines' manifests yields intent names with `source` set to
    /// [`IntentInventorySource::EngineManifests`](crate::IntentInventorySource::EngineManifests).
    /// A hub that answers the listing `ok: false` fails with
    /// [`ThalovantError::Runtime`] carrying the hub's wording: a query that
    /// failed is not an empty hub, and the fallback answers a refusal, not a
    /// failure. A silent listing also uses the fallback when enabled.
    pub async fn intents<I, S>(
        &self,
        languages: I,
        opts: IntentInventoryOptions,
    ) -> Result<HubIntentInventory>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.connect().await?;
        intents::inventory(self, languages, &opts).await
    }

    /// Inventory plus optional fallback handlers and conservative language availability.
    /// The fallback probe adds at most 1.5 seconds after the inventory query.
    pub async fn intents_with_capabilities<I, S>(
        &self,
        languages: I,
        opts: IntentInventoryOptions,
    ) -> Result<HubIntentCapabilities>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.connect().await?;
        intents::inventory_with_capabilities(self, languages, &opts).await
    }

    /// Registered fallback skills, or `None` when permission/support is unknown.
    pub async fn list_fallbacks(
        &self,
        timeout_duration: Option<Duration>,
    ) -> Result<Option<Vec<HubFallback>>> {
        let budget = timeout_duration
            .unwrap_or(intents::FALLBACK_PROBE_TIMEOUT)
            .min(intents::FALLBACK_PROBE_TIMEOUT);
        let deadline = Instant::now() + budget;
        match timeout_at(deadline, async {
            self.connect_with_timeout(budget).await?;
            intents::list_fallbacks(self, deadline.saturating_duration_since(Instant::now())).await
        })
        .await
        {
            Err(_) | Ok(Err(ThalovantError::Timeout(_))) => Ok(None),
            Ok(result) => result,
        }
    }

    /// The hub's intent manifest for one language, one row per registration.
    ///
    /// `lang` defaults to `en-us` when empty. A hub answering `ok: false`
    /// fails with [`ThalovantError::Runtime`] rather than reporting no intents.
    pub async fn list_intents(
        &self,
        lang: &str,
        opts: IntentListOptions,
    ) -> Result<Vec<IntentRegistration>> {
        self.connect().await?;
        intents::list_intents(self, lang_or_default(lang), &opts).await
    }

    /// The registrations behind one intent in one language, sentences included.
    ///
    /// Empty for a registration the hub does not know -- `ok: false` here is a
    /// real answer, not a failure. `lang` defaults to `en-us` when empty.
    pub async fn describe_intent(
        &self,
        skill_id: &str,
        intent_name: &str,
        lang: &str,
        opts: IntentDescribeOptions,
    ) -> Result<Vec<IntentDefinition>> {
        self.connect().await?;
        intents::describe_intent(
            self,
            skill_id,
            intent_name,
            lang_or_default(lang),
            opts.timeout.unwrap_or(DEFAULT_INTENT_TIMEOUT),
        )
        .await
    }
}

async fn collect_query_reply(
    receiver: &mut broadcast::Receiver<HiveMessage>,
    query_id: &str,
    session_id: String,
    request_id: String,
    timeout_duration: Duration,
) -> Result<Reply> {
    let mut events = Vec::new();
    let mut media_budget = crate::events::ReplyMediaBudget::default();
    let mut fragments = Vec::new();
    let mut failure_event = None;
    let mut soft_failure = None;
    timeout(timeout_duration, async {
        loop {
            let message = receiver
                .recv()
                .await
                .map_err(|err| ThalovantError::Runtime(err.to_string()))?;
            if query_id_from_hive_message(&message).as_deref() != Some(query_id) {
                continue;
            }
            let Some(event) = event_from_query_hive_message(&message) else {
                continue;
            };
            if !media_budget.accept(&event) {
                continue;
            }
            if event.name == "hive.query.complete" {
                events.push(event);
                break;
            }
            match event.name.as_str() {
                EVENT_SPEAK | EVENT_OVOS_UTTERANCE_SPEAK => {
                    push_fragment(&mut fragments, &event.text());
                }
                EVENT_INTENT_FAILURE | EVENT_INTENT_UNMATCHED => soft_failure = Some(event.clone()),
                EVENT_POLICY_DENIED | EVENT_QUERY_TIMEOUT => {
                    failure_event = Some(event.clone());
                }
                _ => {}
            }
            events.push(event);
            if failure_event.is_some() {
                break;
            }
        }
        Ok::<(), ThalovantError>(())
    })
    .await
    .map_err(|_| ThalovantError::Timeout("query timed out".to_string()))??;
    if fragments.is_empty() {
        failure_event = failure_event.or(soft_failure);
    }
    if failure_event.is_some() && fragments.is_empty() {
        return Err(ThalovantError::Runtime(
            failure_event
                .as_ref()
                .map(|event| event.name.clone())
                .unwrap_or_default(),
        ));
    }
    if fragments.is_empty() {
        // The loop above ends without an error only on a failure event,
        // returned just now, or on `hive.query.complete`: the hub said this
        // query is over. A deadline returned "query timed out" before here.
        return Err(ThalovantError::no_reply_to_query());
    }
    Ok(Reply {
        dropped_media: media_budget.dropped,
        text: fragments.join(" "),
        utterances: fragments,
        handled: failure_event.is_none(),
        ok: failure_event.is_none(),
        session_id: events
            .iter()
            .filter_map(Event::session_id)
            .find(|id| !id.trim().is_empty())
            .or(Some(session_id)),
        request_id: Some(request_id),
        events,
        failure_event,
    })
}

async fn send_and_collect(
    sending: impl std::future::Future<Output = Result<()>>,
    collecting: impl std::future::Future<Output = Result<Reply>>,
) -> Result<Reply> {
    tokio::pin!(sending, collecting);
    tokio::select! {
        // A ready terminal response wins over a subsequent write error.
        biased;
        result = &mut collecting => result,
        result = &mut sending => {
            result?;
            collecting.await
        }
    }
    // Dropping an unfinished write preserves the transport's cancellation guard:
    // uncertain encrypted delivery poisons only its captured Noise generation.
}

async fn collect_ask_reply(
    receiver: &mut broadcast::Receiver<Event>,
    context: &Context,
    request_id: &str,
    mut deadline: Instant,
    options: &AskOptions,
    // The end of a turn is the one place a hub states what the conversation now
    // is, and it keeps none of it for a named session.
    remember: impl Fn(&Event),
    // Asks, queries and recent fire-and-forget utterances, for a denial the
    // hub could not correlate.
    utterances_in_flight: impl Fn() -> (usize, usize, usize),
) -> Result<Reply> {
    let mut can_wait = options.request.timeout.is_none();
    let mut events = Vec::new();
    let mut media_budget = crate::events::ReplyMediaBudget::default();
    let mut fragments = Vec::new();
    let mut hard_failure = None;
    let mut soft_failure = None;
    let mut empty_deadline = None;
    let mut settle_deadline = None;
    // Whether the hub itself said the turn is over. A deadline that passes
    // ends the collection too, and that is a hub that never answered.
    let mut hub_finished = false;
    loop {
        let wake = settle_deadline
            .or(empty_deadline)
            .unwrap_or(deadline)
            .min(deadline);
        if Instant::now() >= wake {
            break;
        }
        let event = match timeout_at(wake, receiver.recv()).await {
            Err(_) => break,
            Ok(Ok(event)) => event,
            Ok(Err(broadcast::error::RecvError::Lagged(skipped))) => {
                return Err(ThalovantError::Runtime(format!(
                    "reply event buffer overflow: skipped {skipped} events"
                )))
            }
            Ok(Err(broadcast::error::RecvError::Closed)) => {
                return Err(ThalovantError::Connection(
                    "hub session closed while collecting a reply".into(),
                ))
            }
        };
        // A runtime may replace the session ID. The request ID is required:
        // ambient or uncorrelated events must never satisfy a concurrent Ask
        // -- except the one reply the hub cannot correlate. A denial carries
        // no request id, only the type it refused, and dropping it here turned
        // a refusal the hub made at once into a full timeout.
        if event.name == EVENT_POLICY_DENIED {
            let (asks, queries, sends) = utterances_in_flight();
            if !refusal_belongs_to_ask(
                event.request_id().as_deref(),
                request_id,
                event.data.get("denied_type").and_then(Value::as_str),
                asks,
                queries,
                sends,
            ) {
                continue;
            }
        } else if event.request_id().as_deref() != Some(request_id) {
            continue;
        }
        if event.name == "thalovant.runtime.waiting" {
            if can_wait
                && events.is_empty()
                && Instant::now() < deadline
                && event.context.get("thalovant_interim") == Some(&Value::Bool(true))
            {
                can_wait = false;
                deadline += Duration::from_secs(45);
            }
            continue;
        }
        if !media_budget.accept(&event) {
            continue;
        }
        match event.name.as_str() {
            EVENT_SPEAK | EVENT_OVOS_UTTERANCE_SPEAK => {
                push_fragment(&mut fragments, &event.text());
                if !fragments.is_empty() && settle_deadline.is_none() {
                    settle_deadline = Some(
                        Instant::now()
                            .checked_add(options.reply_settle)
                            .unwrap_or(deadline)
                            .min(deadline),
                    );
                }
            }
            EVENT_INTENT_FAILURE | EVENT_INTENT_UNMATCHED => {
                soft_failure = Some(event.clone());
                empty_deadline.get_or_insert_with(|| {
                    Instant::now()
                        .checked_add(options.empty_reply_wait)
                        .unwrap_or(deadline)
                        .min(deadline)
                });
            }
            EVENT_POLICY_DENIED | EVENT_QUERY_TIMEOUT => hard_failure = Some(event.clone()),
            EVENT_UTTERANCE_HANDLED => {
                hub_finished = true;
                remember(&event);
                empty_deadline.get_or_insert_with(|| {
                    Instant::now()
                        .checked_add(options.empty_reply_wait)
                        .unwrap_or(deadline)
                        .min(deadline)
                });
            }
            _ => {}
        }
        events.push(event);
        if hard_failure.is_some() {
            break;
        }
    }
    let failure_event =
        hard_failure.or_else(|| fragments.is_empty().then_some(soft_failure).flatten());
    if fragments.is_empty() {
        return Err(match failure_event {
            // Typed: a refusal, a question the hub has nothing for, and a
            // fault need three different sentences.
            Some(event) => failure_error(&event),
            None if hub_finished => ThalovantError::no_reply_to_ask(),
            None => ThalovantError::Timeout(
                "hub did not finish the utterance before the deadline".into(),
            ),
        });
    }
    Ok(Reply {
        dropped_media: media_budget.dropped,
        text: fragments.join(" "),
        utterances: fragments,
        handled: failure_event.is_none(),
        ok: failure_event.is_none(),
        session_id: events
            .iter()
            .filter_map(Event::session_id)
            .find(|id| !id.trim().is_empty())
            .or_else(|| {
                context
                    .get("session")
                    .and_then(|value| value.get("session_id"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            }),
        request_id: Some(request_id.to_string()),
        events,
        failure_event,
    })
}

fn lang_or_default(lang: &str) -> &str {
    let lang = lang.trim();
    if lang.is_empty() {
        intents::DEFAULT_LANG
    } else {
        lang
    }
}

impl HubLink for Client {
    fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.transport.subscribe()
    }

    async fn emit_bus(&self, event_type: &str, data: Data, context: Context) -> Result<()> {
        self.transport.emit_bus(event_type, data, context).await
    }

    fn site_id(&self) -> Option<String> {
        Some(self.identity.site_id.clone()).filter(|value| !value.is_empty())
    }
}

fn default_runtime_protocol(identity: &Identity) -> Result<HubProtocol> {
    for protocol in DEFAULT_PROTOCOL_PREFERENCE {
        match protocol {
            HubProtocol::Wss => {
                if identity.supports_protocol(HubProtocol::Wss)
                    && identity.endpoint_for(HubProtocol::Wss).is_some()
                {
                    return Ok(HubProtocol::Wss);
                }
            }
            HubProtocol::Https => {
                if identity.supports_protocol(HubProtocol::Https)
                    || identity.endpoint_for(HubProtocol::Https).is_some()
                {
                    return Ok(HubProtocol::Https);
                }
            }
            HubProtocol::Mqtt => {
                if identity.supports_protocol(HubProtocol::Mqtt) && identity.mqtt.is_some() {
                    return Ok(HubProtocol::Mqtt);
                }
            }
        }
    }
    Err(ThalovantError::UnsupportedProtocol(
        "identity does not include a usable WSS, HTTPS, or MQTT endpoint".to_string(),
    ))
}

impl Conversation {
    pub async fn ask(&self, text: &str, mut opts: RequestOptions) -> Result<Reply> {
        opts.session_id = Some(self.session_id.clone());
        if opts.lang.is_none() {
            opts.lang = Some(self.lang.clone());
        }
        opts.context = Some(merge_context(Some(&self.context), opts.context.as_ref()));
        self.client.ask(text, opts).await
    }

    pub async fn query(&self, text: &str, mut opts: QueryOptions) -> Result<Reply> {
        opts.session_id = Some(self.session_id.clone());
        if opts.lang.is_none() {
            opts.lang = Some(self.lang.clone());
        }
        opts.context = Some(merge_context(Some(&self.context), opts.context.as_ref()));
        self.client.query(text, opts).await
    }

    pub async fn send_utterance(&self, text: &str, mut opts: RequestOptions) -> Result<()> {
        opts.session_id = Some(self.session_id.clone());
        if opts.lang.is_none() {
            opts.lang = Some(self.lang.clone());
        }
        opts.context = Some(merge_context(Some(&self.context), opts.context.as_ref()));
        self.client.send_utterance(text, opts).await
    }

    pub async fn send_action(&self, payload: &str, mut opts: ActionOptions) -> Result<()> {
        opts.session_id = Some(self.session_id.clone());
        if opts.lang.is_none() {
            opts.lang = Some(self.lang.clone());
        }
        opts.context = Some(merge_context(Some(&self.context), opts.context.as_ref()));
        self.client.send_action(payload, opts).await
    }

    pub async fn send_code(&self, value: &str, mut opts: CodeOptions) -> Result<()> {
        opts.session_id = Some(self.session_id.clone());
        if opts.lang.is_none() {
            opts.lang = Some(self.lang.clone());
        }
        opts.context = Some(merge_context(Some(&self.context), opts.context.as_ref()));
        self.client.send_code(value, opts).await
    }
}

fn hive_message_payload(message: &HiveMessage) -> Result<Map<String, Value>> {
    match serde_json::to_value(message)? {
        Value::Object(object) => Ok(object),
        _ => Ok(Map::new()),
    }
}

fn query_id_from_hive_message(message: &HiveMessage) -> Option<String> {
    message
        .metadata
        .get("query_id")
        .or_else(|| message.metadata.get("queryId"))
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn event_from_query_hive_message(message: &HiveMessage) -> Option<Event> {
    let (event_type, data, context) = bus_payload_from_hive_payload(&message.payload)?;
    Some(Event::new(
        event_type,
        data,
        context,
        serde_json::to_value(message).ok(),
    ))
}

fn bus_payload_from_hive_payload(payload: &Map<String, Value>) -> Option<(String, Data, Context)> {
    if let Some(event_type) = payload.get("type").and_then(Value::as_str) {
        return Some((
            event_type.to_string(),
            object_value(payload.get("data")),
            object_value(payload.get("context")),
        ));
    }
    payload
        .get("payload")
        .and_then(Value::as_object)
        .and_then(bus_payload_from_hive_payload)
}

fn object_value(value: Option<&Value>) -> Map<String, Value> {
    value
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

fn push_fragment(fragments: &mut Vec<String>, text: &str) {
    let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        return;
    }
    if fragments.last() != Some(&normalized) {
        fragments.push(normalized);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn query_message_extracts_bus_event() {
        let message = HiveMessage {
            binary: None,
            msg_type: "query".to_string(),
            payload: Map::from_iter([
                ("msg_type".to_string(), Value::String("bus".to_string())),
                (
                    "payload".to_string(),
                    json!({
                        "type": EVENT_SPEAK,
                        "data": {"utterance": "direct answer"},
                        "context": {
                            "session": {
                                "session_id": "session-1",
                                "request_id": "request-1"
                            },
                            "request_id": "request-1"
                        }
                    }),
                ),
            ]),
            metadata: Map::from_iter([(
                "query_id".to_string(),
                Value::String("query-1".to_string()),
            )]),
            route: vec![],
            node: None,
            target_site_id: None,
            target_pubkey: None,
            source_peer: None,
        };

        let event = event_from_query_hive_message(&message).expect("query event");

        assert_eq!(
            query_id_from_hive_message(&message).as_deref(),
            Some("query-1")
        );
        assert_eq!(event.name, EVENT_SPEAK);
        assert_eq!(event.text(), "direct answer");
        assert_eq!(event.session_id().as_deref(), Some("session-1"));
        assert_eq!(event.request_id().as_deref(), Some("request-1"));
    }
    fn reply_context(id: &str) -> Context {
        context_with_correlation(None, Some("shared-session"), None, None, Some(id))
    }

    #[tokio::test]
    async fn handled_and_soft_miss_wait_for_late_speech_without_losing_concurrent_replies() {
        let (tx, _) = broadcast::channel(32);
        let mut first = tx.subscribe();
        let mut second = tx.subscribe();
        let options = AskOptions {
            empty_reply_wait: Duration::from_millis(100),
            reply_settle: Duration::from_millis(20),
            ..Default::default()
        };
        let first_context = reply_context("first");
        let second_context = reply_context("second");
        let producer = tokio::spawn(async move {
            tx.send(Event::new(
                EVENT_SPEAK,
                json!({"utterance":"ambient"}).as_object().unwrap().clone(),
                Context::new(),
                None,
            ))
            .unwrap();
            for id in ["first", "second"] {
                for name in [EVENT_INTENT_UNMATCHED, EVENT_UTTERANCE_HANDLED] {
                    tx.send(Event::new(name, Data::new(), reply_context(id), None))
                        .unwrap();
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            for id in ["second", "first"] {
                tx.send(Event::new(
                    EVENT_SPEAK,
                    json!({"utterance":id}).as_object().unwrap().clone(),
                    reply_context(id),
                    None,
                ))
                .unwrap();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        });
        let deadline = Instant::now() + Duration::from_secs(1);
        let (a, b) = tokio::join!(
            collect_ask_reply(
                &mut first,
                &first_context,
                "first",
                deadline,
                &options,
                |_| {},
                || (1, 0, 0)
            ),
            collect_ask_reply(
                &mut second,
                &second_context,
                "second",
                deadline,
                &options,
                |_| {},
                || (1, 0, 0)
            )
        );
        for (reply, expected) in [(a.unwrap(), "first"), (b.unwrap(), "second")] {
            assert_eq!(reply.text, expected);
            assert!(reply.ok);
            assert!(reply.failure_event.is_none());
            assert_eq!(reply.events.len(), 3);
        }
        producer.abort();
    }

    #[tokio::test]
    async fn empty_success_is_timeout_and_hard_failure_is_not_recovered_by_speech() {
        for hard in [false, true] {
            let (tx, mut receiver) = broadcast::channel(8);
            let context = reply_context("test");
            tx.send(Event::new(
                EVENT_UTTERANCE_HANDLED,
                Data::new(),
                context.clone(),
                None,
            ))
            .unwrap();
            if hard {
                tx.send(Event::new(
                    EVENT_SPEAK,
                    json!({"utterance":"partial"}).as_object().unwrap().clone(),
                    context.clone(),
                    None,
                ))
                .unwrap();
                tx.send(Event::new(
                    EVENT_POLICY_DENIED,
                    Data::new(),
                    context.clone(),
                    None,
                ))
                .unwrap();
            }
            let options = AskOptions {
                empty_reply_wait: Duration::from_secs(5),
                ..Default::default()
            };
            let result = collect_ask_reply(
                &mut receiver,
                &context,
                "test",
                Instant::now() + Duration::from_millis(20),
                &options,
                |_| {},
                || (1, 0, 0),
            )
            .await;
            if hard {
                let reply = result.unwrap();
                assert!(!reply.ok);
                assert_eq!(reply.failure_event.unwrap().name, EVENT_POLICY_DENIED);
            } else {
                assert!(matches!(result, Err(ThalovantError::Timeout(_))));
                assert!(result.is_err_and(|error| error.is_no_reply()));
            }
        }
    }

    /// An ask collected to its end after the hub sent `events`, each a name,
    /// its data and the request id it carries.
    async fn ask_after(
        events: &[(&str, Value, &str)],
        empty_reply_wait: Duration,
    ) -> Result<Reply> {
        let (tx, mut rx) = broadcast::channel(16);
        for (name, data, request_id) in events {
            tx.send(Event::new(
                *name,
                data.as_object().unwrap().clone(),
                reply_context(request_id),
                None,
            ))
            .unwrap();
        }
        collect_ask_reply(
            &mut rx,
            &reply_context("own"),
            "own",
            Instant::now() + Duration::from_secs(1),
            &AskOptions {
                empty_reply_wait,
                ..Default::default()
            },
            |_| {},
            || (1, 0, 0),
        )
        .await
    }

    /// A query collected to its end after the hub sent `events`, each a name,
    /// its text and the query id it carries.
    async fn query_after(events: &[(&str, &str, &str)]) -> Result<Reply> {
        let (tx, mut rx) = broadcast::channel(16);
        for (name, text, query_id) in events {
            let mut message = fixture_query_event(name, text);
            message
                .metadata
                .insert("query_id".into(), (*query_id).into());
            tx.send(message).unwrap();
        }
        collect_query_reply(
            &mut rx,
            "fixture",
            "session".into(),
            "request".into(),
            Duration::from_secs(1),
        )
        .await
    }

    #[tokio::test(start_paused = true)]
    async fn with_no_speech_or_failure_an_unfinished_turn_is_a_plain_timeout() {
        let ask = ask_after(
            &[
                (EVENT_SPEAK, json!({"utterance": "  "}), "own"),
                ("ovos.skills.activated", json!({}), "own"),
                // Another request's turn ending says nothing about this one.
                (EVENT_UTTERANCE_HANDLED, json!({}), "other"),
            ],
            Duration::from_millis(100),
        )
        .await;
        let query = query_after(&[
            (EVENT_SPEAK, "  ", "fixture"),
            ("hive.query.complete", "", "other"),
        ])
        .await;
        for result in [ask, query] {
            let error = result.unwrap_err();
            assert!(matches!(error, ThalovantError::Timeout(_)), "{error:?}");
            assert!(error.is_timeout() && !error.is_no_reply(), "{error:?}");
            assert!(!error.to_string().contains("finished"), "{error}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_hub_that_finished_in_silence_is_no_reply_whichever_window_ends_it() {
        // The empty-reply window ends the first, the deadline the second.
        let mut results = Vec::new();
        for empty_reply_wait in [Duration::from_millis(100), Duration::from_secs(5)] {
            results.push(
                ask_after(
                    &[
                        (EVENT_SPEAK, json!({"utterance": ""}), "own"),
                        (EVENT_UTTERANCE_HANDLED, json!({}), "own"),
                    ],
                    empty_reply_wait,
                )
                .await,
            );
        }
        results.push(
            query_after(&[
                (EVENT_SPEAK, "", "fixture"),
                ("hive.query.complete", "", "fixture"),
            ])
            .await,
        );
        for result in results {
            let error = result.unwrap_err();
            assert!(matches!(error, ThalovantError::Timeout(_)), "{error:?}");
            assert!(error.is_timeout() && error.is_no_reply(), "{error:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_intent_failure_is_never_no_reply() {
        let ask = ask_after(
            &[
                (EVENT_INTENT_UNMATCHED, json!({}), "own"),
                (EVENT_UTTERANCE_HANDLED, json!({}), "own"),
            ],
            Duration::from_millis(100),
        )
        .await;
        let query = query_after(&[
            (EVENT_INTENT_UNMATCHED, "", "fixture"),
            ("hive.query.complete", "", "fixture"),
        ])
        .await;
        assert!(matches!(ask, Err(ThalovantError::Unanswered { .. })));
        assert!(matches!(query, Err(ThalovantError::Runtime(_))));
    }

    /// The production shape: refused at once, no request id, numbers nested.
    fn quota_denial() -> Event {
        Event::new(
            EVENT_POLICY_DENIED,
            json!({
                "denied_type": EVENT_RECOGNIZER_LOOP_UTTERANCE,
                "code": "intent_quota_exceeded",
                "reason": "daily intent quota exceeded",
                "data": {"period": "daily", "limit": 50, "used": 50, "reset_after": 36120},
            })
            .as_object()
            .unwrap()
            .clone(),
            json!({"source": "hivemind-core"})
                .as_object()
                .unwrap()
                .clone(),
            None,
        )
    }

    #[tokio::test]
    async fn an_uncorrelated_quota_refusal_ends_the_ask_at_once_with_its_numbers() {
        let (tx, mut receiver) = broadcast::channel(16);
        let context = context_with_correlation(None, None, None, None, Some("req-own"));
        tx.send(quota_denial()).unwrap();
        let started = Instant::now();
        let result = collect_ask_reply(
            &mut receiver,
            &context,
            "req-own",
            Instant::now() + Duration::from_secs(5),
            &AskOptions::default(),
            |_| {},
            || (1, 0, 0),
        )
        .await;
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "it waited out the deadline instead of taking the refusal"
        );
        let Err(ThalovantError::PolicyDenied { quota, .. }) = result else {
            panic!("wanted a refusal, got {result:?}");
        };
        assert_eq!(
            quota.map(|quota| *quota),
            Some(crate::errors::Quota {
                period: "daily".into(),
                limit: 50,
                used: 50,
                reset_after: 36120,
            })
        );
    }

    #[tokio::test]
    async fn an_uncorrelated_denial_is_left_alone_when_it_could_be_another_message() {
        // A second ask, a query, or a fire-and-forget utterance still inside
        // the grace window: either could be the one refused, and ending the
        // wrong one fails a question the hub never refused.
        for counts in [(2, 0, 0), (1, 1, 0), (1, 0, 1)] {
            let (tx, mut receiver) = broadcast::channel(16);
            let context = context_with_correlation(None, None, None, None, Some("req-own"));
            tx.send(quota_denial()).unwrap();
            let result = collect_ask_reply(
                &mut receiver,
                &context,
                "req-own",
                Instant::now() + Duration::from_millis(60),
                &AskOptions::default(),
                |_| {},
                || counts,
            )
            .await;
            assert!(
                matches!(result, Err(ThalovantError::Timeout(_))),
                "{counts:?} took a denial that could be another message's: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_unmatched_intent_is_an_unanswered_question_not_a_failure() {
        let (tx, mut receiver) = broadcast::channel(16);
        let context = context_with_correlation(None, None, None, None, Some("req-own"));
        tx.send(Event::new(
            EVENT_INTENT_UNMATCHED,
            json!({"utterance": "book me a flight to the moon"})
                .as_object()
                .unwrap()
                .clone(),
            context.clone(),
            None,
        ))
        .unwrap();
        let result = collect_ask_reply(
            &mut receiver,
            &context,
            "req-own",
            Instant::now() + Duration::from_millis(80),
            &AskOptions {
                empty_reply_wait: Duration::from_millis(20),
                ..Default::default()
            },
            |_| {},
            || (1, 0, 0),
        )
        .await;
        assert!(
            matches!(result, Err(ThalovantError::Unanswered { .. })),
            "wanted an unanswered question, got {result:?}"
        );
    }

    fn fixture_query_event(name: &str, text: &str) -> HiveMessage {
        HiveMessage {
            msg_type: "cascade".into(),
            metadata: json!({"query_id":"fixture"}).as_object().unwrap().clone(),
            payload: json!({"type":name,"data":{"utterance":text},"context":{}})
                .as_object()
                .unwrap()
                .clone(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn query_reports_the_first_accepted_hub_session_or_requested_fallback() {
        for assigned in [None, Some("assigned-by-hub")] {
            for hard in [false, true] {
                let (tx, mut rx) = broadcast::channel(8);
                let mut foreign = fixture_query_event(EVENT_SPEAK, "foreign");
                foreign
                    .metadata
                    .insert("query_id".into(), "other-query".into());
                foreign.payload.insert(
                    "context".into(),
                    json!({"session":{"session_id":"foreign-session"}}),
                );
                tx.send(foreign).unwrap();
                let mut blank = fixture_query_event(EVENT_SPEAK, "first");
                blank
                    .payload
                    .insert("context".into(), json!({"session":{"session_id":"  "}}));
                tx.send(blank).unwrap();
                let mut accepted = fixture_query_event(EVENT_SPEAK, "second");
                if let Some(id) = assigned {
                    accepted
                        .payload
                        .insert("context".into(), json!({"session":{"session_id":id}}));
                }
                tx.send(accepted).unwrap();
                tx.send(fixture_query_event(
                    if hard {
                        EVENT_POLICY_DENIED
                    } else {
                        "hive.query.complete"
                    },
                    "",
                ))
                .unwrap();
                let reply = collect_query_reply(
                    &mut rx,
                    "fixture",
                    "requested".into(),
                    "request".into(),
                    Duration::from_secs(1),
                )
                .await
                .unwrap();
                assert_eq!(
                    reply.session_id.as_deref(),
                    Some(assigned.unwrap_or("requested"))
                );
                assert_eq!(reply.text, "first second");
                assert_eq!(reply.ok, !hard);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn query_hard_failure_freezes_partial_without_waiting_for_complete() {
        for hard in [EVENT_POLICY_DENIED, EVENT_QUERY_TIMEOUT] {
            for partial in [false, true] {
                let (tx, mut rx) = broadcast::channel(8);
                if partial {
                    tx.send(fixture_query_event(EVENT_SPEAK, "partial"))
                        .unwrap();
                }
                tx.send(fixture_query_event(hard, "denied")).unwrap();
                tx.send(fixture_query_event(EVENT_SPEAK, "too late"))
                    .unwrap();
                let result = timeout(
                    Duration::from_millis(100),
                    collect_query_reply(
                        &mut rx,
                        "fixture",
                        "session".into(),
                        "request".into(),
                        Duration::from_secs(10),
                    ),
                )
                .await
                .expect("hard failures must not wait for complete or timeout");
                if partial {
                    let reply = result.unwrap();
                    assert_eq!(reply.text, "partial");
                    assert!(!reply.ok);
                    assert_eq!(
                        reply
                            .events
                            .iter()
                            .map(|e| e.name.as_str())
                            .collect::<Vec<_>>(),
                        [EVENT_SPEAK, hard]
                    );
                } else {
                    assert!(matches!(result, Err(ThalovantError::Runtime(_))));
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn ask_collects_partial_at_its_deadline_while_the_send_is_stalled() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        struct SendGuard(Arc<AtomicBool>);
        impl Drop for SendGuard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let dropped = Arc::new(AtomicBool::new(false));
        let (tx, mut rx) = broadcast::channel(4);
        let context = context_with_correlation(None, None, None, None, Some("request"));
        let sending = async {
            let _guard = SendGuard(dropped.clone());
            tx.send(Event::new(
                EVENT_SPEAK,
                json!({"utterance":"partial"}).as_object().unwrap().clone(),
                context.clone(),
                None,
            ))
            .unwrap();
            std::future::pending::<Result<()>>().await
        };
        let started = Instant::now();
        let options = AskOptions {
            reply_settle: Duration::from_secs(1),
            ..Default::default()
        };
        let reply = timeout(
            Duration::from_millis(200),
            send_and_collect(
                sending,
                collect_ask_reply(
                    &mut rx,
                    &context,
                    "request",
                    started + Duration::from_millis(100),
                    &options,
                    |_| {},
                    || (1, 0, 0),
                ),
            ),
        )
        .await
        .expect("partial reply must complete independently of its pending write")
        .unwrap();
        assert_eq!(reply.text, "partial");
        assert!(started.elapsed() <= Duration::from_millis(101));
        assert!(
            dropped.load(Ordering::Acquire),
            "returning drops the owned send future and its cancellation guard"
        );
    }

    #[tokio::test]
    async fn ask_reports_broadcast_overflow_instead_of_silently_losing_events() {
        let (tx, mut rx) = broadcast::channel(2);
        let context = context_with_correlation(None, None, None, None, Some("request"));
        for text in ["lost", "second", "third"] {
            tx.send(Event::new(
                EVENT_SPEAK,
                json!({"utterance":text}).as_object().unwrap().clone(),
                context.clone(),
                None,
            ))
            .unwrap();
        }
        let result = collect_ask_reply(
            &mut rx,
            &context,
            "request",
            Instant::now() + Duration::from_millis(10),
            &AskOptions::default(),
            |_| {},
            || (1, 0, 0),
        )
        .await;
        assert!(
            matches!(result, Err(ThalovantError::Runtime(ref message)) if message.contains("overflow")),
            "overflow must be explicit, got {result:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn queue_notice_extends_only_one_implicit_ask() {
        for mode in ["queued", "unmarked", "foreign", "explicit", "repeated"] {
            let (tx, mut rx) = broadcast::channel(8);
            let _keep = tx.clone();
            let context = reply_context("request");
            let mut p = reply_context(if mode == "foreign" {
                "other"
            } else {
                "request"
            });
            p.insert("thalovant_interim".into(), json!(mode != "unmarked"));
            for _ in 0..2 {
                tx.send(Event::new(
                    "thalovant.runtime.waiting",
                    crate::events::Data::new(),
                    p.clone(),
                    None,
                ))
                .unwrap();
            }
            let final_context = context.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(if mode == "repeated" {
                    60
                } else {
                    16
                }))
                .await;
                let _ = tx.send(Event::new(
                    EVENT_SPEAK,
                    json!({"utterance":"final"}).as_object().unwrap().clone(),
                    final_context,
                    None,
                ));
            });
            let mut options = AskOptions::default();
            if mode == "explicit" {
                options.request.timeout = Some(Duration::from_secs(12));
            }
            let result = collect_ask_reply(
                &mut rx,
                &context,
                "request",
                Instant::now() + Duration::from_secs(12),
                &options,
                |_| {},
                || (1, 0, 0),
            )
            .await;
            if mode == "queued" {
                assert_eq!(result.unwrap().text, "final");
            } else {
                assert!(matches!(result, Err(ThalovantError::Timeout(_))));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn hard_reply_finishes_while_the_write_is_stalled_and_ignores_late_speech() {
        for hard in [EVENT_POLICY_DENIED, EVENT_QUERY_TIMEOUT] {
            let (tx, mut rx) = broadcast::channel(8);
            let context = reply_context("request");
            let sending = async {
                for (name, text) in [(EVENT_SPEAK, "partial"), (hard, ""), (EVENT_SPEAK, "late")] {
                    tx.send(Event::new(
                        name,
                        json!({"utterance":text}).as_object().unwrap().clone(),
                        context.clone(),
                        None,
                    ))
                    .unwrap();
                }
                std::future::pending::<Result<()>>().await
            };
            let reply = timeout(
                Duration::from_millis(1),
                send_and_collect(
                    sending,
                    collect_ask_reply(
                        &mut rx,
                        &context,
                        "request",
                        Instant::now() + Duration::from_secs(12),
                        &AskOptions::default(),
                        |_| {},
                        || (1, 0, 0),
                    ),
                ),
            )
            .await
            .expect("hard response cannot wait for the write")
            .unwrap();
            assert_eq!(reply.text, "partial");
            assert_eq!(reply.events.len(), 2);
            assert!(!reply.ok);
            assert_eq!(reply.failure_event.unwrap().name, hard);

            let (tx, mut rx) = broadcast::channel(8);
            let sending = async {
                tx.send(fixture_query_event(EVENT_SPEAK, "partial"))
                    .unwrap();
                tx.send(fixture_query_event(hard, "")).unwrap();
                tx.send(fixture_query_event(EVENT_SPEAK, "late")).unwrap();
                std::future::pending::<Result<()>>().await
            };
            let reply = timeout(
                Duration::from_millis(1),
                send_and_collect(
                    sending,
                    collect_query_reply(
                        &mut rx,
                        "fixture",
                        "session".into(),
                        "request".into(),
                        Duration::from_secs(12),
                    ),
                ),
            )
            .await
            .expect("hard query response cannot wait for the write")
            .unwrap();
            assert_eq!(reply.text, "partial");
            assert_eq!(reply.events.len(), 2);
            assert!(!reply.ok);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_collection_drops_its_write_and_subscription() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        struct Guard(Arc<AtomicBool>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let dropped = Arc::new(AtomicBool::new(false));
        let guard = dropped.clone();
        let (tx, mut rx) = broadcast::channel(4);
        let started = Arc::new(tokio::sync::Notify::new());
        let signal = started.clone();
        let task = tokio::spawn(send_and_collect(
            async move {
                let _guard = Guard(guard);
                signal.notify_one();
                std::future::pending::<Result<()>>().await
            },
            async move {
                collect_ask_reply(
                    &mut rx,
                    &reply_context("request"),
                    "request",
                    Instant::now() + Duration::from_secs(12),
                    &AskOptions::default(),
                    |_| {},
                    || (1, 0, 0),
                )
                .await
            },
        ));
        started.notified().await;
        assert_eq!(tx.receiver_count(), 1);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(dropped.load(Ordering::Acquire));
        assert_eq!(tx.receiver_count(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn ask_first_empty_and_first_speech_windows_never_restart() {
        for speak in [false, true] {
            let (tx, mut rx) = broadcast::channel(8);
            let producer = tokio::spawn(async move {
                let name = if speak {
                    EVENT_SPEAK
                } else {
                    EVENT_UTTERANCE_HANDLED
                };
                tx.send(Event::new(
                    name,
                    json!({"utterance":"first"}).as_object().unwrap().clone(),
                    reply_context("request"),
                    None,
                ))
                .unwrap();
                tokio::time::sleep(Duration::from_millis(80)).await;
                tx.send(Event::new(
                    name,
                    json!({"utterance":"second"}).as_object().unwrap().clone(),
                    reply_context("request"),
                    None,
                ))
                .unwrap();
                std::future::pending::<()>().await;
            });
            let start = Instant::now();
            let result = collect_ask_reply(
                &mut rx,
                &reply_context("request"),
                "request",
                start + Duration::from_secs(12),
                &AskOptions {
                    reply_settle: Duration::from_millis(100),
                    empty_reply_wait: Duration::from_millis(100),
                    ..Default::default()
                },
                |_| {},
                || (1, 0, 0),
            )
            .await;
            assert!(
                start.elapsed() <= Duration::from_millis(101),
                "later events must not restart the first-event window"
            );
            if speak {
                assert_eq!(result.unwrap().text, "first second");
            } else {
                assert!(matches!(result, Err(ThalovantError::Timeout(_))));
            }
            producer.abort();
        }
    }

    #[tokio::test]
    async fn ask_reports_the_hub_session_from_correlated_events() {
        for requested in [None, Some("caller-session")] {
            let context = context_with_correlation(None, requested, None, None, Some("request"));
            let hub_context = context_with_correlation(
                None,
                Some("assigned-by-hub"),
                None,
                None,
                Some("request"),
            );
            let (tx, mut receiver) = broadcast::channel(4);
            tx.send(Event::new(
                EVENT_SPEAK,
                json!({"utterance":"reply"}).as_object().unwrap().clone(),
                hub_context,
                None,
            ))
            .unwrap();
            let reply = collect_ask_reply(
                &mut receiver,
                &context,
                "request",
                Instant::now() + Duration::from_secs(1),
                &AskOptions {
                    reply_settle: Duration::ZERO,
                    ..Default::default()
                },
                |_| {},
                || (1, 0, 0),
            )
            .await
            .unwrap();
            assert_eq!(reply.session_id.as_deref(), Some("assigned-by-hub"));
        }
    }
}

#[cfg(test)]
mod conversation_cache_tests {
    use super::{Client, MAX_CONVERSATION_ALIASES, MAX_REMEMBERED_CONVERSATIONS};
    use crate::identity::Identity;

    fn client() -> Client {
        Client::new(
            Identity::from_value(serde_json::json!({
                "site_id": "test-site",
                "key": "test-access",
                "password": "test-password",
                "default_master": "https://example.invalid",
            }))
            .expect("identity"),
        )
    }

    #[test]
    fn a_fire_and_forget_utterance_counts_as_in_flight_until_the_grace_passes() {
        // The wiring behind the shared correlation rule: nothing waits on a
        // fire-and-forget utterance, so unless it is recorded when it goes out
        // an ask beside it would take a denial that could be the send's.
        let client = client();
        assert_eq!(client.transport.utterances_in_flight(), (0, 0, 0));
        client.transport.record_untracked_send();
        assert_eq!(client.transport.utterances_in_flight(), (0, 0, 1));
    }

    #[test]
    fn both_session_aliases_survive_a_full_conversation_store() {
        // Filed as two entries they aged and were evicted separately, so with
        // the store full the second could evict the first and a caller
        // continuing under the id it sent found no carry.
        let client = client();
        let mut context = serde_json::Map::new();
        context.insert(
            "session".to_string(),
            serde_json::json!({
                "converse_handlers": [{"skill_id": "fart", "activated_at": 1.0}]
            }),
        );
        for index in 0..MAX_REMEMBERED_CONVERSATIONS {
            client.remember_conversation(&[&format!("filler-{index}")], &context);
        }
        client.remember_conversation(&["sat-1", "hub:sat-1"], &context);
        for id in ["sat-1", "hub:sat-1"] {
            assert!(
                client.continue_conversation(None, id).is_some(),
                "{id} lost its carry"
            );
        }
    }

    #[test]
    fn conversation_aliases_are_bounded() {
        // A hub answering under a fresh translated id every turn would
        // otherwise grow one group for ever.
        let client = client();
        let mut context = serde_json::Map::new();
        context.insert(
            "session".to_string(),
            serde_json::json!({
                "converse_handlers": [{"skill_id": "fart", "activated_at": 1.0}]
            }),
        );
        for index in 0..(MAX_CONVERSATION_ALIASES * 3) {
            client.remember_conversation(&["sat-1", &format!("hub-{index}")], &context);
        }
        let conversations = client.conversations.lock().unwrap();
        let (_, group, _) = conversations
            .get("sat-1")
            .expect("the request id must survive");
        assert!(group.len() <= MAX_CONVERSATION_ALIASES, "{}", group.len());
    }

    #[test]
    fn a_full_cache_evicts_the_oldest_not_an_arbitrary_key() {
        // `HashMap::keys().next()` returns whichever key iteration yields, so a
        // full cache could drop the session being asked about right now -- and
        // the next turn would send no carried state at all.
        let client = client();
        let mut context = serde_json::Map::new();
        context.insert(
            "session".to_string(),
            serde_json::json!({
                "converse_handlers": [{"skill_id": "fart", "activated_at": 1.0}]
            }),
        );

        for index in 0..MAX_REMEMBERED_CONVERSATIONS {
            client.remember_conversation(&[&format!("session-{index}")], &context);
        }
        // One more than the cache holds: the first one inserted is the one to go.
        client.remember_conversation(&["session-new"], &context);

        assert!(
            client.continue_conversation(None, "session-0").is_none(),
            "the oldest entry should have been evicted"
        );
        for index in 1..MAX_REMEMBERED_CONVERSATIONS {
            assert!(
                client
                    .continue_conversation(None, &format!("session-{index}"))
                    .is_some(),
                "session-{index} was evicted instead of the oldest"
            );
        }
        assert!(client.continue_conversation(None, "session-new").is_some());
    }
}
