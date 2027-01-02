//! Managed hub connections with explicit host scheduling and no ambiguous replay.
use crate::moves::{Moves, LOOK};
use crate::question::{not_back_in_time, worth_waiting_for, QuestionWait, Unsent};
use crate::transport::TransportConnectionPhase;
use crate::{AskOptions, Client, Context, Data, Event, Identity, Reply, Result, ThalovantError};
use futures_util::future::BoxFuture;
use std::{
    collections::HashMap,
    future::Future,
    panic::AssertUnwindSafe,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex as StateMutex, Weak,
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::{broadcast, Mutex, Notify},
    task::{AbortHandle, JoinHandle},
};

/// How long a new link must stay up before [`HubSession::connect`] counts it.
///
/// A hub that does not know a connection's key -- or does not know it yet --
/// says so only by closing the socket right after the handshake.
pub const DEFAULT_SETTLE_WINDOW: Duration = Duration::from_millis(750);
/// How long a link the computer moved away from, or a reply still going out
/// over it, may hold up the next dial.
const LEAVE: Duration = Duration::from_millis(250);
/// How long [`HubSession::close`] waits for such links to finish closing.
const LEFT_CLOSE: Duration = Duration::from_secs(5);
/// How long [`HubSession::run`] keeps trying through refusals before it gives
/// up. A connection just created is refused until its hub has admitted it --
/// about ninety seconds -- so a refusal is only final once it has lasted this
/// long.
pub const DEFAULT_REFUSAL_GRACE: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Debug)]
pub struct HubSessionPolicy {
    pub retry: Duration,
    pub retry_ceiling: Duration,
    pub probe: Duration,
    pub probe_down: Duration,
}
impl Default for HubSessionPolicy {
    fn default() -> Self {
        Self {
            retry: Duration::from_secs(10),
            retry_ceiling: Duration::from_secs(120),
            probe: Duration::from_secs(60),
            probe_down: Duration::from_secs(5),
        }
    }
}
impl HubSessionPolicy {
    pub fn validate(self) -> Result<Self> {
        if self.retry.is_zero()
            || self.retry_ceiling < self.retry
            || self.probe.is_zero()
            || self.probe_down.is_zero()
            || Instant::now().checked_add(self.retry_ceiling).is_none()
        {
            return Err(ThalovantError::Connection(
                "invalid hub session policy".into(),
            ));
        }
        Ok(self)
    }
    pub fn next_wait(&self, current: Duration) -> Duration {
        current.saturating_mul(2).min(self.retry_ceiling)
    }
}
/// What one attempt to keep a link up came to, for [`LinkSupervisor::after`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LinkOutcome {
    /// The link is up.
    Up,
    /// An established link went down.
    Dropped,
    /// The hub or the network could not be reached.
    Failed,
    /// The hub turned the credentials away ([`ThalovantError::is_hub_refused`]).
    Refused,
    /// The hub's Noise key is not the pinned one
    /// ([`ThalovantError::is_hub_key_changed`]).
    KeyChanged,
    /// The hub refused this client's own Noise key: it pinned another one for
    /// the connection ([`ThalovantError::is_client_key_rejected`]).
    ClientKeyRejected,
}

/// What to do after an outcome; see [`LinkSupervisor::after`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LinkDecision {
    /// The link is up: hold it.
    Hold,
    /// Try again after `wait` (zero: at once).
    Retry {
        /// How long to wait first.
        wait: Duration,
    },
    /// Stop: retrying cannot help. `reason` is [`LinkOutcome::Refused`],
    /// [`LinkOutcome::KeyChanged`] or [`LinkOutcome::ClientKeyRejected`].
    GiveUp {
        /// Why.
        reason: LinkOutcome,
    },
}

/// How a long-lived link is kept up, as a pure function of what happened and
/// when. [`HubSession::run`] asks it after every attempt, and every SDK
/// follows the same rules (`link-keeping-vectors.json`):
///
/// - [`LinkOutcome::Up`]: hold, and start the ladder and the refusal clock
///   afresh;
/// - [`LinkOutcome::Dropped`]: dial again at once;
/// - [`LinkOutcome::Failed`]: wait the ladder's step -- `policy.retry`,
///   doubling to `policy.retry_ceiling` -- and stop counting refusals;
/// - [`LinkOutcome::Refused`]: a new connection is refused until its hub
///   admits it, so wait the ladder's step as for a failure, until refusals
///   have lasted `refusal_grace` since the first of them (inclusive); then
///   give up;
/// - [`LinkOutcome::KeyChanged`]: give up at once;
/// - [`LinkOutcome::ClientKeyRejected`]: give up at once, too: no handshake
///   can change the key the hub pinned.
#[derive(Clone, Debug)]
pub struct LinkSupervisor {
    policy: HubSessionPolicy,
    refusal_grace: Duration,
    wait: Duration,
    refused_since: Option<Duration>,
}

impl LinkSupervisor {
    /// A supervisor with `policy`'s ladder and `refusal_grace`
    /// ([`DEFAULT_REFUSAL_GRACE`]).
    pub fn new(policy: HubSessionPolicy, refusal_grace: Duration) -> Self {
        Self {
            policy,
            refusal_grace,
            wait: policy.retry,
            refused_since: None,
        }
    }

    /// The decision after `outcome`, observed at `now` (time since any fixed
    /// point on a monotonic clock).
    pub fn after(&mut self, outcome: LinkOutcome, now: Duration) -> LinkDecision {
        match outcome {
            LinkOutcome::Up => {
                self.wait = self.policy.retry;
                self.refused_since = None;
                return LinkDecision::Hold;
            }
            LinkOutcome::Dropped => {
                return LinkDecision::Retry {
                    wait: Duration::ZERO,
                }
            }
            LinkOutcome::KeyChanged | LinkOutcome::ClientKeyRejected => {
                return LinkDecision::GiveUp { reason: outcome }
            }
            LinkOutcome::Refused => {
                let since = *self.refused_since.get_or_insert(now);
                if now.saturating_sub(since) >= self.refusal_grace {
                    return LinkDecision::GiveUp {
                        reason: LinkOutcome::Refused,
                    };
                }
            }
            LinkOutcome::Failed => self.refused_since = None,
        }
        let wait = self.wait;
        self.wait = self.policy.next_wait(self.wait);
        LinkDecision::Retry { wait }
    }

    /// The computer moved: the ladder counted failures of another network.
    /// The refusal clock goes on, for a refusal is the hub's own word.
    fn moved(&mut self) {
        self.wait = self.policy.retry;
    }
}

/// A refusal, or a request handled with nothing to say: either one is the hub
/// answering, which proves a live, authenticated session.
fn hub_answered(error: &ThalovantError) -> bool {
    error.is_no_reply()
        || matches!(
            error,
            ThalovantError::Runtime(_) | ThalovantError::PolicyDenied { .. }
        )
}

pub async fn alive(client: &Client) -> bool {
    !matches!(
        client.connection_info().await.phase,
        TransportConnectionPhase::Closed | TransportConnectionPhase::Error
    )
}
/// [`alive`] as far as it can be told at once. Over HTTPS and MQTT the answer
/// waits for a message being written; a link that is only busy is not gone.
async fn alive_now(client: &Client) -> bool {
    tokio::time::timeout(Duration::ZERO, alive(client))
        .await
        .unwrap_or(true)
}
#[derive(Clone, Debug)]
pub enum HubSessionEvent {
    Message(Event),
    Lagged(u64),
    Disconnected,
}
/// A handler registered with [`HubSession::on`] or
/// [`HubSession::on_state_change`]; [`HubSession::off`] removes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HandlerId(u64);
type ConnectFuture = Pin<Box<dyn Future<Output = Result<Client>> + Send>>;
type EventHandler = Arc<dyn Fn(Event) -> BoxFuture<'static, ()> + Send + Sync>;
type StateCallback = Arc<dyn Fn(bool) + Send + Sync>;
/// The tasks one handler still has running, by task number, and whether the
/// handler has been removed.
#[derive(Default)]
struct Tasks {
    /// Set by `off` and `close` under this lock: no task starts after it,
    /// not even one a dispatch copied the handler for just before.
    retired: bool,
    running: HashMap<u64, AbortHandle>,
}
type Running = Arc<StateMutex<Tasks>>;

/// A handler task's entry in its registration's [`Running`] map, removed when
/// the task ends however it ends: finished, panicked, or aborted, even before
/// it first ran. Without it a handler that panics on some events leaves one
/// entry per event behind for as long as it stays registered.
struct RunningEntry {
    running: Running,
    task: u64,
}

impl Drop for RunningEntry {
    fn drop(&mut self) {
        self.running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .running
            .remove(&self.task);
    }
}

/// Start one handler task and record it, unless the handler was removed.
///
/// The check and the record happen under the lock `retire` takes, so a
/// dispatch that copied a handler just before `off` or `close` removed it
/// cannot start a task that outlives them. The lock is also held until the
/// task is recorded, so its entry is only ever removed after it was inserted.
fn start_task(running: &Running, task: u64, work: BoxFuture<'static, ()>) -> bool {
    let mut tasks = running
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if tasks.retired {
        return false;
    }
    let entry = RunningEntry {
        running: running.clone(),
        task,
    };
    let handle = tokio::spawn(async move {
        let _entry = entry;
        work.await;
    });
    tasks.running.insert(task, handle.abort_handle());
    true
}

/// Retire a removed handler: no task of it starts again, and every task it
/// still has running is aborted. The map is drained and its lock released
/// before any abort, so a task's own [`RunningEntry`] can never wait on it.
fn retire(running: &Running) {
    let tasks: Vec<AbortHandle> = {
        let mut tasks = running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tasks.retired = true;
        tasks.running.drain().map(|(_, task)| task).collect()
    };
    for task in tasks {
        task.abort();
    }
}
struct Registration {
    id: u64,
    event_type: String,
    handler: EventHandler,
    running: Running,
}
#[derive(Default)]
struct Handlers {
    next_id: u64,
    next_task: u64,
    events: Vec<Registration>,
    states: Vec<(u64, StateCallback)>,
}
#[derive(Clone, Copy)]
struct Link {
    settle: Duration,
    refusal_grace: Duration,
}
struct Held {
    client: Option<Client>,
    retired: Option<Client>,
    relay: Option<JoinHandle<()>>,
    /// [`Inner::moves_seen`] as the dial of `client` began: a move seen since
    /// has left this link behind.
    dialled_at: usize,
}
struct Events {
    generation: u64,
    sender: Option<broadcast::Sender<HubSessionEvent>>,
}
struct Retry {
    at: Option<Instant>,
    wait: Duration,
}
struct Inner {
    /// The client in `held`, for what must not wait for the operation that
    /// holds it.
    current: StateMutex<Option<Client>>,
    connect: Box<dyn Fn() -> ConnectFuture + Send + Sync>,
    policy: HubSessionPolicy,
    held: Mutex<Held>,
    events: StateMutex<Events>,
    retry: StateMutex<Retry>,
    closed: AtomicBool,
    warming: AtomicBool,
    has_client: AtomicBool,
    /// The session has held a client since a question last waited a whole
    /// window for one in vain.
    link_proven: AtomicBool,
    handlers: StateMutex<Handlers>,
    link: StateMutex<Link>,
    /// Wakes [`HubSession::run`] for [`HubSession::close`] and for a move.
    wake: Notify,
    moves: StateMutex<Moves>,
    /// How many moves of this computer have been seen.
    moves_seen: AtomicUsize,
    /// Links left behind that are still closing.
    leaving: StateMutex<Vec<JoinHandle<()>>>,
    /// Read by a reply while it goes out beside the call that holds `held`;
    /// written, for a moment at most, before its link is let go of.
    replies: tokio::sync::RwLock<()>,
}
impl Inner {
    /// Hand `event` to every handler registered for its type, each on a task
    /// of its own.
    fn dispatch(&self, event: &Event) {
        let matching: Vec<(EventHandler, Running, u64)> = {
            let mut handlers = self.handlers.lock().unwrap();
            let matching: Vec<(EventHandler, Running)> = handlers
                .events
                .iter()
                .filter(|registration| registration.event_type == event.name)
                .map(|registration| (registration.handler.clone(), registration.running.clone()))
                .collect();
            matching
                .into_iter()
                .map(|(handler, running)| {
                    handlers.next_task = handlers.next_task.wrapping_add(1);
                    (handler, running, handlers.next_task)
                })
                .collect()
        };
        for (handler, running, task) in matching {
            // Built before any lock is taken: a handler may remove itself.
            let Ok(work) = std::panic::catch_unwind(AssertUnwindSafe(|| handler(event.clone())))
            else {
                continue;
            };
            start_task(&running, task, work);
        }
    }

    /// Tell every state callback the link came up or went down.
    fn announce(&self, up: bool) {
        let callbacks: Vec<StateCallback> = self
            .handlers
            .lock()
            .unwrap()
            .states
            .iter()
            .map(|(_, callback)| callback.clone())
            .collect();
        for callback in callbacks {
            // A callback that panics must not take the session's state with it.
            let _ = std::panic::catch_unwind(AssertUnwindSafe(|| callback(up)));
        }
    }
}
/// Clone handles share the same client, admission barrier and subscription bus.
/// The factory connects a fresh client and owns cleanup if it fails/cancels.
#[derive(Clone)]
pub struct HubSession {
    inner: Arc<Inner>,
}
/// A session without keeping it open ([`HubSession::downgrade`]): what a
/// handler registered with [`HubSession::on`] keeps of its own session. One
/// that keeps the session itself keeps it, and its link, until
/// [`HubSession::close`].
#[derive(Clone)]
pub struct WeakHubSession(Weak<Inner>);
impl WeakHubSession {
    /// The session, unless every handle to it is gone.
    pub fn upgrade(&self) -> Option<HubSession> {
        self.0.upgrade().map(|inner| HubSession { inner })
    }
}
impl HubSession {
    pub fn new<F, Fut>(connect: F, policy: HubSessionPolicy) -> Result<Self>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Client>> + Send + 'static,
    {
        let policy = policy.validate()?;
        let (sender, _) = broadcast::channel(256);
        Ok(Self {
            inner: Arc::new(Inner {
                current: StateMutex::new(None),
                connect: Box::new(move || Box::pin(connect())),
                policy,
                held: Mutex::new(Held {
                    client: None,
                    retired: None,
                    relay: None,
                    dialled_at: 0,
                }),
                events: StateMutex::new(Events {
                    generation: 0,
                    sender: Some(sender),
                }),
                retry: StateMutex::new(Retry {
                    at: None,
                    wait: policy.retry,
                }),
                closed: AtomicBool::new(false),
                warming: AtomicBool::new(false),
                has_client: AtomicBool::new(false),
                link_proven: AtomicBool::new(false),
                handlers: StateMutex::new(Handlers::default()),
                link: StateMutex::new(Link {
                    settle: DEFAULT_SETTLE_WINDOW,
                    refusal_grace: DEFAULT_REFUSAL_GRACE,
                }),
                wake: Notify::new(),
                moves: StateMutex::new(Moves::new()),
                moves_seen: AtomicUsize::new(0),
                leaving: StateMutex::new(Vec::new()),
                replies: tokio::sync::RwLock::new(()),
            }),
        })
    }
    /// A session whose clients connect with `identity`, over the protocol it
    /// prefers ([`Client::auto`]).
    ///
    /// A hub that closes the link while the connection is being set up, the
    /// way it refuses credentials (see
    /// [`WssTransport::closed_refused`](crate::WssTransport::closed_refused)),
    /// is reported as a refusal ([`ThalovantError::is_hub_refused`]); right
    /// as an XX handshake ended, as the hub refusing this client's own key
    /// ([`ThalovantError::is_client_key_rejected`]).
    ///
    /// A `ws://` hub on another machine is refused
    /// ([`ThalovantError::is_cleartext_refused`]);
    /// [`HubSession::for_identity_with_cleartext`] can allow it.
    pub fn for_identity(identity: Identity, policy: HubSessionPolicy) -> Result<Self> {
        Self::for_identity_with_cleartext(identity, policy, false)
    }
    /// [`HubSession::for_identity`], with [`Client::allow_cleartext`] set to
    /// `allow_cleartext` on every client it makes: `true` lets them dial a
    /// plain `ws://` hub that is not on this machine, where anyone on the
    /// path reads the access key. Only for a network you trust.
    pub fn for_identity_with_cleartext(
        identity: Identity,
        policy: HubSessionPolicy,
        allow_cleartext: bool,
    ) -> Result<Self> {
        Self::new(
            move || {
                let identity = identity.clone();
                async move {
                    let client = Client::auto(identity)?.allow_cleartext(allow_cleartext);
                    connect_for_session(client, crate::client::DEFAULT_CONNECT_TIMEOUT).await
                }
            },
            policy,
        )
    }
    /// This session, counting a new link only once it has stayed up for
    /// `window` ([`DEFAULT_SETTLE_WINDOW`]); zero counts it at once.
    pub fn with_settle_window(self, window: Duration) -> Self {
        self.inner.link.lock().unwrap().settle = window;
        self
    }
    /// This session, with [`HubSession::run`] giving up once refusals have
    /// lasted `grace` ([`DEFAULT_REFUSAL_GRACE`]). Zero is refused.
    pub fn with_refusal_grace(self, grace: Duration) -> Result<Self> {
        if grace.is_zero() {
            return Err(ThalovantError::Connection(
                "the refusal grace must be positive".into(),
            ));
        }
        self.inner.link.lock().unwrap().refusal_grace = grace;
        Ok(self)
    }
    /// How long a new link must stay up before [`HubSession::connect`]
    /// counts it.
    pub fn settle_window(&self) -> Duration {
        self.inner.link.lock().unwrap().settle
    }
    /// How long [`HubSession::run`] keeps trying through refusals.
    pub fn refusal_grace(&self) -> Duration {
        self.inner.link.lock().unwrap().refusal_grace
    }
    /// A handle that does not keep the session open, for its own handlers.
    pub fn downgrade(&self) -> WeakHubSession {
        WeakHubSession(Arc::downgrade(&self.inner))
    }
    /// Call `handler` with every event of `event_type` that arrives, on the
    /// current client and on every one the session builds after it.
    ///
    /// Each event is handled on a task of its own, so a slow handler does not
    /// hold up the next event. [`HubSession::off`] removes the handler and
    /// cancels what it still has running. Fails only when the session is
    /// closed.
    pub fn on<F, Fut>(&self, event_type: &str, handler: F) -> Result<HandlerId>
    where
        F: Fn(Event) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(ThalovantError::Connection("hub session is closed".into()));
        }
        let handler: EventHandler = Arc::new(move |event| Box::pin(handler(event)));
        let mut handlers = self.inner.handlers.lock().unwrap();
        handlers.next_id += 1;
        let id = handlers.next_id;
        handlers.events.push(Registration {
            id,
            event_type: event_type.to_string(),
            handler,
            running: Running::default(),
        });
        Ok(HandlerId(id))
    }
    /// Call `callback` with `true` when the link comes up and `false` when it
    /// goes down. It runs while the session changes state, so keep it quick:
    /// spawn anything that waits.
    pub fn on_state_change<F>(&self, callback: F) -> HandlerId
    where
        F: Fn(bool) + Send + Sync + 'static,
    {
        let mut handlers = self.inner.handlers.lock().unwrap();
        handlers.next_id += 1;
        let id = handlers.next_id;
        handlers.states.push((id, Arc::new(callback)));
        HandlerId(id)
    }
    /// Remove a handler or a state callback. A handler's tasks still running
    /// are cancelled. `false` when it was not registered (any more).
    pub fn off(&self, id: HandlerId) -> bool {
        let mut handlers = self.inner.handlers.lock().unwrap();
        if let Some(index) = handlers
            .events
            .iter()
            .position(|registration| registration.id == id.0)
        {
            let registration = handlers.events.remove(index);
            drop(handlers);
            retire(&registration.running);
            return true;
        }
        let before = handlers.states.len();
        handlers
            .states
            .retain(|(registered, _)| *registered != id.0);
        handlers.states.len() != before
    }
    pub fn held(&self) -> bool {
        self.inner.has_client.load(Ordering::Acquire)
    }
    pub fn retry_at(&self) -> Option<Instant> {
        self.inner.retry.lock().unwrap().at
    }
    pub fn retry_wait(&self) -> Duration {
        self.inner.retry.lock().unwrap().wait
    }
    pub fn probe_delay(&self) -> Duration {
        if self.held() {
            self.inner.policy.probe
        } else {
            self.inner.policy.probe_down
        }
    }
    pub fn subscribe(&self) -> Result<broadcast::Receiver<HubSessionEvent>> {
        self.inner
            .events
            .lock()
            .unwrap()
            .sender
            .as_ref()
            .map(|sender| sender.subscribe())
            .ok_or_else(|| ThalovantError::Connection("hub session is closed".into()))
    }
    async fn cleanup(held: &mut Held) -> Result<()> {
        if let Some(client) = &held.retired {
            client.close().await?;
            held.retired = None
        }
        Ok(())
    }
    async fn drop_client(&self, held: &mut Held) -> Result<()> {
        if let Some(client) = self.let_go(held) {
            held.retired = Some(client)
        }
        Self::cleanup(held).await
    }
    /// Let go of a link the computer moved away from. Its closing handshake
    /// may never be answered, so it holds up the next dial for no longer than
    /// [`LEAVE`] and ends on a task of its own, which [`HubSession::close`]
    /// waits for.
    async fn leave_behind(&self, held: &mut Held) {
        let Some(client) = self.let_go(held) else {
            return;
        };
        let (done, closed) = tokio::sync::oneshot::channel::<()>();
        let closing = tokio::spawn(async move {
            // A cleanup that failed is worth one more try: nobody else holds
            // this client.
            if client.close().await.is_err() {
                let _ = client.close().await;
            }
            let _ = done.send(());
        });
        {
            let mut leaving = self.inner.leaving.lock().unwrap();
            leaving.retain(|closing| !closing.is_finished());
            leaving.push(closing);
        }
        let _ = tokio::time::timeout(LEAVE, closed).await;
    }
    /// Take the held client out of the session, still to be closed.
    fn let_go(&self, held: &mut Held) -> Option<Client> {
        {
            let mut events = self.inner.events.lock().unwrap();
            events.generation = events.generation.wrapping_add(1);
        }
        if let Some(relay) = held.relay.take() {
            relay.abort()
        }
        *self.inner.current.lock().unwrap() = None;
        let client = held.client.take()?;
        if self.inner.has_client.swap(false, Ordering::AcqRel) {
            self.inner.announce(false);
        }
        Some(client)
    }
    /// Look whether the computer has moved, and wake [`HubSession::run`] if
    /// so. Returns how many moves have been seen by now.
    fn look(&self) -> usize {
        let moved = self.inner.moves.lock().unwrap().moved();
        if !moved {
            return self.inner.moves_seen.load(Ordering::Acquire);
        }
        let seen = self.inner.moves_seen.fetch_add(1, Ordering::AcqRel) + 1;
        self.inner.wake.notify_waiters();
        seen
    }
    /// Whether the computer has moved since the held link was dialled.
    fn left_behind(&self, held: &Held) -> bool {
        self.inner.moves_seen.load(Ordering::Acquire) != held.dialled_at
    }
    fn back_off(&self) {
        let mut retry = self.inner.retry.lock().unwrap();
        retry.at = Some(Instant::now() + retry.wait);
        retry.wait = self.inner.policy.next_wait(retry.wait);
    }
    async fn ensure(&self, held: &mut Held) -> Result<Client> {
        self.establish(held, false).await
    }
    /// The held client, or a new one; `settle` holds a new one to the settle
    /// window before counting it.
    async fn establish(&self, held: &mut Held, settle: bool) -> Result<Client> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(ThalovantError::Connection("hub session is closed".into()));
        }
        Self::cleanup(held).await?;
        if let Some(client) = &held.client {
            return Ok(client.clone());
        }
        // From the network of this moment: what is seen from here on is a move
        // away from this link.
        held.dialled_at = self.look();
        // Closing ends an attempt under way instead of waiting for it: the
        // factory owns the cleanup of what it had not finished.
        let connected = tokio::select! {
            biased;
            connected = (self.inner.connect)() => connected,
            () = self.closing() => {
                return Err(ThalovantError::Connection("hub session is closed".into()));
            }
        };
        let client = match connected {
            Ok(client) => client,
            Err(error) => {
                self.back_off();
                return Err(error);
            }
        };
        if self.inner.closed.load(Ordering::Acquire) {
            held.retired = Some(client);
            Self::cleanup(held).await?;
            return Err(ThalovantError::Connection("hub session is closed".into()));
        }
        // Subscribed before the settle window, so what arrives during it is
        // handled once the link counts, not lost.
        let mut receiver = client.transport.subscribe();
        if settle {
            if let Err(error) = settled(&client, self.settle_window()).await {
                held.retired = Some(client);
                let _ = Self::cleanup(held).await;
                self.back_off();
                return Err(error);
            }
            if self.inner.closed.load(Ordering::Acquire) {
                held.retired = Some(client);
                Self::cleanup(held).await?;
                return Err(ThalovantError::Connection("hub session is closed".into()));
            }
        }
        let generation = {
            let mut events = self.inner.events.lock().unwrap();
            events.generation = events.generation.wrapping_add(1);
            events.generation
        };
        let weak = Arc::downgrade(&self.inner);
        held.relay = Some(tokio::spawn(async move {
            loop {
                let received = receiver.recv().await;
                let Some(inner) = weak.upgrade() else { break };
                let events = inner.events.lock().unwrap();
                if events.generation != generation || inner.closed.load(Ordering::Acquire) {
                    break;
                }
                let Some(sender) = events.sender.as_ref() else {
                    break;
                };
                match received {
                    Ok(event) => {
                        let _ = sender.send(HubSessionEvent::Message(event.clone()));
                        drop(events);
                        inner.dispatch(&event);
                    }
                    Err(broadcast::error::RecvError::Lagged(count)) => {
                        let _ = sender.send(HubSessionEvent::Lagged(count));
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        let _ = sender.send(HubSessionEvent::Disconnected);
                        break;
                    }
                }
            }
        }));
        held.client = Some(client.clone());
        *self.inner.current.lock().unwrap() = Some(client.clone());
        self.inner.link_proven.store(true, Ordering::Release);
        {
            let mut retry = self.inner.retry.lock().unwrap();
            retry.at = None;
            retry.wait = self.inner.policy.retry;
        }
        if !self.inner.has_client.swap(true, Ordering::AcqRel) {
            self.inner.announce(true);
        }
        Ok(client)
    }
    /// Start one coalesced off-path attempt; a host may await its result.
    pub fn warm(&self) -> Option<JoinHandle<Result<()>>> {
        if self.inner.closed.load(Ordering::Acquire)
            || self.retry_at().is_some_and(|at| Instant::now() < at)
            || self.inner.warming.swap(true, Ordering::AcqRel)
        {
            return None;
        }
        struct Reset(Arc<Inner>);
        impl Drop for Reset {
            fn drop(&mut self) {
                self.0.warming.store(false, Ordering::Release)
            }
        }
        let reset = Reset(self.inner.clone());
        let session = self.clone();
        Some(tokio::spawn(async move {
            let _reset = reset;
            let mut held = session.inner.held.lock().await;
            session.ensure(&mut held).await.map(|_| ())
        }))
    }
    pub async fn probe(&self) -> Result<()> {
        let Ok(mut held) = self.inner.held.try_lock() else {
            return Ok(());
        };
        if self.inner.closed.load(Ordering::Acquire) {
            return Ok(());
        }
        if let Some(client) = &held.client {
            if !alive(client).await {
                self.drop_client(&mut held).await?
            }
        }
        let needs = held.client.is_none();
        drop(held);
        if needs {
            drop(self.warm());
        }
        Ok(())
    }
    /// Returns once the session is closed.
    async fn closing(&self) {
        loop {
            let wake = self.inner.wake.notified();
            if self.inner.closed.load(Ordering::Acquire) {
                return;
            }
            wake.await;
        }
    }
    /// The held client if its link is up, else a new one.
    async fn refresh(&self, held: &mut Held) -> Result<Client> {
        if let Some(client) = &held.client {
            if !alive(client).await {
                self.drop_client(held).await?
            }
        }
        self.ensure(held).await
    }
    /// `refresh` for an ask, never past its deadline: when the session has had
    /// a link and cannot dial one now, keep trying for the question's window.
    /// The window comes back with the client, for the client to go on with.
    /// The retry ladder counts the whole wait as the one failure it began with.
    async fn ensure_for_question(
        &self,
        held: &mut Held,
        deadline: Instant,
    ) -> Result<(Client, Option<QuestionWait>)> {
        let proven = self.inner.link_proven.load(Ordering::Acquire);
        let error = match tokio::time::timeout_at(deadline.into(), self.refresh(held)).await {
            Ok(Ok(client)) => return Ok((client, None)),
            Ok(Err(error)) => error,
            Err(_) => {
                return Err(ThalovantError::Timeout(
                    "the hub link was not up before the question's time ran out".into(),
                ))
            }
        };
        let closed = || self.inner.closed.load(Ordering::Acquire);
        if !proven || closed() || !worth_waiting_for(&error) {
            return Err(error);
        }
        let ladder = {
            let retry = self.inner.retry.lock().unwrap();
            (retry.at, retry.wait)
        };
        let mut wait = QuestionWait::new(deadline.into());
        let mut last = error;
        let outcome = loop {
            match wait.pause(closed).await {
                Err(()) => break Err(last),
                Ok(false) => {
                    if wait.whole {
                        self.inner.link_proven.store(false, Ordering::Release);
                    }
                    break Err(last);
                }
                Ok(true) => {}
            }
            match tokio::time::timeout_at(wait.send_by, self.ensure(held)).await {
                Ok(Ok(client)) => break Ok(client),
                Ok(Err(error)) if !worth_waiting_for(&error) => break Err(error),
                Ok(Err(error)) if !wait.expired() => last = error,
                _ => {}
            }
        };
        if outcome.is_err() {
            let mut retry = self.inner.retry.lock().unwrap();
            (retry.at, retry.wait) = ladder;
        }
        outcome.map(|client| (client, Some(wait)))
    }
    async fn call<T, F, Fut>(&self, operation: F) -> Result<T>
    where
        F: FnOnce(Client) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        self.call_within(None, |client, _, _| operation(client))
            .await
    }
    /// `question_deadline` is set for an ask, which may wait for its link: it
    /// bounds the wait for the session, the link and the cleanup after a
    /// failure, and `operation` gets what the wait for the link left over.
    /// A failure it notes as [`Unsent`] leaves a link that is up alone.
    async fn call_within<T, F, Fut>(
        &self,
        question_deadline: Option<Instant>,
        operation: F,
    ) -> Result<T>
    where
        F: FnOnce(Client, Option<QuestionWait>, Unsent) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        // A preceding question can be waiting on a recovering runtime.
        // Include admission in the next question's own deadline.
        let mut held = match question_deadline {
            Some(deadline) => tokio::time::timeout_at(deadline.into(), self.inner.held.lock())
                .await
                .map_err(|_| ThalovantError::Timeout("waiting for hub session".into()))?,
            None => self.inner.held.lock().await,
        };
        let (client, wait) = match question_deadline {
            Some(deadline) => self.ensure_for_question(&mut held, deadline).await?,
            None => (self.refresh(&mut held).await?, None),
        };
        if question_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            // Said here, before anything of it is sent: a question that ran
            // out of time while it waited says nothing against the link.
            return Err(ThalovantError::Timeout("waiting for hub session".into()));
        }
        if wait.as_ref().is_some_and(QuestionWait::expired) {
            return Err(not_back_in_time());
        }
        let unsent = Unsent::default();
        let link = client.clone();
        let result = if let Some(deadline) = question_deadline {
            // A queued command belongs to the original peer. Let buffered
            // answers win, but never wait out a grace on a lost link or
            // resend on a fresh one. Other operations retain drain-on-close.
            tokio::select! {
                biased;
                reply = operation(client, wait, unsent.clone()) => reply,
                () = self.closing() => Err(ThalovantError::Connection("hub session is closed".into())),
                _ = async {
                    tokio::time::sleep_until(deadline.into()).await;
                    while alive(&link).await {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                } => Err(ThalovantError::Connection("hub disconnected during recovery".into())),
            }
        } else {
            operation(client, wait, unsent.clone()).await
        };
        if result.as_ref().is_err_and(|error| !hub_answered(error))
            && !(unsent.noted() && alive_now(&link).await)
        {
            let dropping = self.drop_client(&mut held);
            match question_deadline {
                // Started in any case; what is not over in time is finished
                // on a task of its own, and looked at by the next call.
                Some(deadline) => tokio::time::timeout_at(deadline.into(), dropping)
                    .await
                    .unwrap_or(Ok(()))?,
                None => dropping.await?,
            }
        }
        result
    }
    /// Ask over the held link, building one first when there is none. An ask
    /// is never replayed.
    ///
    /// A [`ThalovantError::Runtime`], a refusal and an ask the hub finished
    /// without speaking ([`ThalovantError::is_no_reply`]) leave the link up:
    /// the hub answered. So does a question that was too late to be sent. Any
    /// other failure drops it, and the next call builds another.
    pub async fn ask(&self, text: &str, options: AskOptions) -> Result<Reply> {
        let timeout = options.request.timeout.unwrap_or(Duration::from_secs(12));
        let deadline = Instant::now().checked_add(timeout);
        // Longer than the client itself may need to get its link back for a
        // question not sent yet, or to finish what it has part of: an answer,
        // or a turn the hub ended with nothing said.
        let grace = (crate::question::WINDOW.saturating_add(options.reply_settle))
            .max(options.empty_reply_wait)
            .saturating_add(Duration::from_secs(1));
        self.call_within(deadline, |client, wait, unsent| async move {
            let link = client.clone();
            tokio::select! {
                biased;
                reply = client.ask_until(
                    text,
                    options,
                    crate::RequestContextOptions::default(),
                    deadline.map(Instant::into),
                    wait,
                    unsent,
                ) => reply,
                // The answer comes over the link the question went out on, or
                // not at all. Not asked again: the hub may have heard it.
                () = lost(&link, grace) => Err(ThalovantError::Connection(
                    "the link to the hub was lost before it answered".into(),
                )),
            }
        })
        .await
    }
    pub async fn emit(&self, event_type: &str, data: Data, context: Context) -> Result<()> {
        self.call(|client| async move { client.emit(event_type, data, context).await })
            .await
    }
    /// Answer a message the hub sent, back along the route it came; see
    /// [`Client::reply`].
    ///
    /// Not held up by a question of this session: what the hub asks meanwhile
    /// can be part of the answer.
    pub async fn reply(&self, event: &Event, msg_type: &str, data: Data) -> Result<()> {
        // Before the link is looked up: it is this one that must stay.
        let replying = self.inner.replies.read().await;
        let current = self.inner.current.lock().unwrap().clone();
        if let Some(client) = current {
            if !self.inner.closed.load(Ordering::Acquire) && alive_now(&client).await {
                let result = client.reply(event, msg_type, data).await;
                drop(replying);
                if result.as_ref().is_err_and(|error| !hub_answered(error)) {
                    // A question that holds the session looks after its link.
                    if let Ok(mut held) = self.inner.held.try_lock() {
                        if let Some(held_now) = &held.client {
                            if !alive(held_now).await {
                                self.drop_client(&mut held).await?;
                            }
                        }
                    }
                }
                return result;
            }
        }
        // Not while waiting for the session: `run` holds it as it waits for this.
        drop(replying);
        self.call(|client| async move { client.reply(event, msg_type, data).await })
            .await
    }
    /// Make one attempt: return with a live link, or say why there is none.
    ///
    /// A link already held and alive is kept. A new one counts only once it
    /// has stayed up for the settle window ([`DEFAULT_SETTLE_WINDOW`]): a hub
    /// that closes it before then without a status, or with 1000, 1005 or
    /// 1008, has refused the connection's credentials, which is
    /// a refusal ([`ThalovantError::is_hub_refused`]); any other early close is a
    /// [`ThalovantError::Connection`] drop. A failed attempt moves the retry
    /// ladder on.
    pub async fn connect(&self) -> Result<()> {
        let mut held = self.inner.held.lock().await;
        if let Some(client) = &held.client {
            if alive(client).await {
                return Ok(());
            }
            self.drop_client(&mut held).await?;
        }
        self.establish(&mut held, true).await.map(|_| ())
    }
    /// Stay connected until [`HubSession::close`], by policy.
    ///
    /// Connects with [`HubSession::connect`] and asks a [`LinkSupervisor`]
    /// what to do after every attempt. A held link is watched: a drop is
    /// noticed as it happens (and the link is also looked at every
    /// `policy.probe`), and is dialled again at once. After a failed attempt
    /// it waits out the retry ladder (10 s doubling to 120 s by default).
    ///
    /// When the computer has slept or changed network, also during a dial, a
    /// held link is replaced without waiting for its ping to go unanswered, but
    /// not under a call; and with no link, it dials at once and starts the
    /// ladder afresh. A
    /// hub refusing the credentials is retried the same way until the
    /// refusals have lasted the refusal grace ([`DEFAULT_REFUSAL_GRACE`]): a
    /// new connection is refused until its hub admits it. Then this returns
    /// a refusal ([`ThalovantError::is_hub_refused`]). A hub whose key is not the pinned one
    /// ends it at once ([`ThalovantError::is_hub_key_changed`]): retrying
    /// cannot change that. So does a hub that refuses this client's own key
    /// ([`ThalovantError::is_client_key_rejected`]).
    ///
    /// Returns `Ok(())` once the session is closed. An identity the client
    /// cannot use at all ([`ThalovantError::MissingIdentityField`],
    /// [`ThalovantError::InvalidIdentity`],
    /// [`ThalovantError::UnsupportedProtocol`]) ends it at once with that
    /// error, and so does a `ws://` address this SDK will not dial
    /// ([`ThalovantError::is_cleartext_refused`]), also when a background
    /// [`HubSession::warm`] met it first; everything else is retried.
    pub async fn run(&self) -> Result<()> {
        self.run_watching(Moves::new()).await
    }
    async fn run_watching(&self, moves: Moves) -> Result<()> {
        *self.inner.moves.lock().unwrap() = moves;
        // Beside everything else, so that a sleep during a dial is seen too.
        let watching = async {
            loop {
                tokio::time::sleep(LOOK).await;
                self.look();
            }
        };
        tokio::select! {
            ended = self.keep_up() => ended,
            () = watching => unreachable!("the looks do not end"),
        }
    }
    async fn keep_up(&self) -> Result<()> {
        let origin = tokio::time::Instant::now();
        let mut supervisor = LinkSupervisor::new(self.inner.policy, self.refusal_grace());
        loop {
            // Before anything is looked at: a move or a close from here on
            // ends the waits below.
            let woken = self.inner.wake.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            if self.inner.closed.load(Ordering::Acquire) {
                return Ok(());
            }
            let (client, left_behind) = {
                let held = self.inner.held.lock().await;
                (held.client.clone(), self.left_behind(&held))
            };
            if let Some(client) = client {
                if alive(&client).await {
                    if !left_behind {
                        tokio::select! {
                            _ = client.transport.stopped() => {}
                            _ = tokio::time::sleep(self.inner.policy.probe) => {}
                            _ = &mut woken => {}
                        }
                        // After a sleep every timer is due at once, and this
                        // wait can end before the next look.
                        self.look();
                    }
                    if self.inner.closed.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    // Not under a question, which holds the session: it may
                    // also have replaced the link meanwhile.
                    let mut held = self.inner.held.lock().await;
                    if let Some(current) = &held.client {
                        if self.left_behind(&held) {
                            // A reply is gone in a moment, or its network is:
                            // then it must not hold up what comes next.
                            let _no_reply =
                                tokio::time::timeout(LEAVE, self.inner.replies.write()).await;
                            self.leave_behind(&mut held).await;
                        } else if !alive(current).await {
                            // A cleanup that fails is retried by the next
                            // attempt, which reports it.
                            let _ = self.drop_client(&mut held).await;
                        } else {
                            continue;
                        }
                        // Dialled again at once.
                        supervisor.after(LinkOutcome::Dropped, origin.elapsed());
                    }
                    continue;
                }
            }
            let seen = self.look();
            let decision = match self.connect().await {
                Ok(()) => {
                    supervisor.after(LinkOutcome::Up, origin.elapsed());
                    continue;
                }
                Err(error) if error.is_hub_key_changed() => {
                    supervisor.after(LinkOutcome::KeyChanged, origin.elapsed());
                    return Err(error);
                }
                Err(error) if error.is_client_key_rejected() => {
                    supervisor.after(LinkOutcome::ClientKeyRejected, origin.elapsed());
                    return Err(error);
                }
                Err(error) if error.is_hub_refused() => {
                    match supervisor.after(LinkOutcome::Refused, origin.elapsed()) {
                        LinkDecision::GiveUp { .. } => return Err(error),
                        decision => decision,
                    }
                }
                Err(
                    error @ (ThalovantError::MissingIdentityField(_)
                    | ThalovantError::InvalidIdentity(_)
                    | ThalovantError::UnsupportedProtocol(_)),
                ) => return Err(error),
                // The address, not the network: no supervisor is asked.
                Err(error) if error.is_cleartext_refused() => return Err(error),
                Err(_) => supervisor.after(LinkOutcome::Failed, origin.elapsed()),
            };
            if self.inner.closed.load(Ordering::Acquire) {
                return Ok(());
            }
            let wait = match decision {
                LinkDecision::Retry { wait } => wait,
                _ => Duration::ZERO,
            };
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                // Also by a move during the attempt, which says nothing of here.
                _ = &mut woken => {}
            }
            if self.look() != seen {
                supervisor.moved();
            }
        }
    }
    /// Terminal close retains responsibility for a failed cleanup; retry close.
    ///
    /// Stops [`HubSession::run`] and forgets every handler and state
    /// callback, once they have heard the link go down.
    pub async fn close(&self) -> Result<()> {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.wake.notify_waiters();
        {
            self.inner.events.lock().unwrap().sender = None;
        }
        let mut held = self.inner.held.lock().await;
        let dropped = self.drop_client(&mut held).await;
        drop(held);
        // What a move left behind. Each close is bounded, and so is this.
        let leaving = std::mem::take(&mut *self.inner.leaving.lock().unwrap());
        let _ = tokio::time::timeout(LEFT_CLOSE, async {
            for closing in leaving {
                let _ = closing.await;
            }
        })
        .await;
        // Forget every handler and cancel what they still have running, as
        // `off` does, so a closed session owns no detached task.
        let registrations = {
            let mut handlers = self.inner.handlers.lock().unwrap();
            handlers.states.clear();
            std::mem::take(&mut handlers.events)
        };
        for registration in registrations {
            retire(&registration.running);
        }
        dropped
    }
}
/// Returns once `client`'s link has been down for `grace` without coming back.
///
/// Looked at every quarter of a second rather than waited for: a session that
/// a failed send invalidated is down without anything being woken, and a link
/// that came back starts a new grace when it drops again.
pub(crate) async fn lost(client: &Client, grace: Duration) {
    let mut down: Option<Instant> = None;
    loop {
        if alive(client).await {
            down = None;
        } else if down.get_or_insert_with(Instant::now).elapsed() >= grace {
            return;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}
/// Hold a new link to the settle window: `Ok` once it has stayed up for
/// `window`, or why it did not.
async fn settled(client: &Client, window: Duration) -> Result<()> {
    if window.is_zero() {
        return Ok(());
    }
    if tokio::time::timeout(window, client.transport.stopped())
        .await
        .is_err()
    {
        return Ok(());
    }
    Err(if client.transport.closed_refused() {
        // After XX, with nothing from the hub: its own key refused.
        client.transport.refusal_after_handshake().await
    } else {
        ThalovantError::Connection("the hub closed the link right after the handshake".into())
    })
}

/// Connect `client` for a session: `Ok` with it once connected, else why not,
/// closing it. A hub that closed the link as it was being set up the way it
/// refuses credentials is reported as that refusal.
pub(crate) async fn connect_for_session(client: Client, timeout: Duration) -> Result<Client> {
    match client.connect_with_timeout(timeout).await {
        Ok(()) => Ok(client),
        Err(error) => {
            let refused = client.transport.closed_refused()
                && matches!(error, ThalovantError::Connection(_))
                && !error.is_hub_refused()
                && !error.is_hub_key_changed();
            let error = if refused {
                client.transport.refusal_after_handshake().await
            } else {
                error
            };
            let _ = client.close().await;
            Err(error)
        }
    }
}
pub fn hub_hostname(master: &str) -> String {
    let text = master.trim();
    if text.is_empty() {
        return String::new();
    }
    url::Url::parse(&if text.contains("://") {
        text.to_owned()
    } else {
        format!("wss://{text}")
    })
    .ok()
    .and_then(|u| u.host_str().map(str::to_owned))
    .unwrap_or_default()
}
#[derive(Clone, Debug)]
pub struct OriginAttempt {
    pub address: Option<String>,
    pub host: String,
    pub handshake_timeout: Option<Duration>,
    pub connect_timeout: Duration,
}
/// The builder owns a per-transport origin override and failed-attempt cleanup.
/// URLs and TLS server names must retain the public host; never disable TLS checks.
pub struct OriginPreference {
    pub address: String,
    pub handshake_timeout: Duration,
    pub cooldown: Duration,
    quiet_until: StateMutex<Option<Instant>>,
}
impl OriginPreference {
    pub fn new(address: String) -> Self {
        Self {
            address,
            handshake_timeout: Duration::from_millis(1500),
            cooldown: Duration::from_secs(300),
            quiet_until: StateMutex::new(None),
        }
    }
    pub fn cooling_down(&self) -> bool {
        self.quiet_until
            .lock()
            .unwrap()
            .is_some_and(|until| Instant::now() < until)
    }
    pub async fn connect<T, F, Fut>(&self, options: OriginAttempt, build: F) -> Result<T>
    where
        F: Fn(OriginAttempt) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        if self.handshake_timeout.is_zero()
            || self.cooldown.is_zero()
            || Instant::now().checked_add(self.cooldown).is_none()
        {
            return Err(ThalovantError::Connection(
                "origin budgets must be positive".into(),
            ));
        }
        if !self.address.is_empty() && !options.host.is_empty() && !self.cooling_down() {
            let mut preferred = options.clone();
            preferred.address = Some(self.address.clone());
            preferred.handshake_timeout = Some(self.handshake_timeout);
            match build(preferred).await {
                Ok(client) => {
                    *self.quiet_until.lock().unwrap() = None;
                    return Ok(client);
                }
                Err(_) => {
                    *self.quiet_until.lock().unwrap() = Some(Instant::now() + self.cooldown);
                }
            }
        }
        let mut public = options;
        public.address = None;
        build(public).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Identity;
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::Notify;

    fn client() -> Client {
        Client::new(Identity::from_json(r#"{"access_key":"fixture","password":"password","site_id":"fixture","default_master":"https://hub.example"}"#).unwrap())
    }

    #[tokio::test]
    async fn ambiguous_operation_is_not_replayed_and_next_call_rebuilds() {
        let builds = Arc::new(AtomicUsize::new(0));
        let count = builds.clone();
        let session = HubSession::new(
            move || {
                count.fetch_add(1, Ordering::SeqCst);
                async { Ok(client()) }
            },
            HubSessionPolicy::default(),
        )
        .unwrap();
        let dispatches = AtomicUsize::new(0);
        let result: Result<()> = session
            .call(|_| async {
                dispatches.fetch_add(1, Ordering::SeqCst);
                Err(ThalovantError::Connection("closed after dispatch".into()))
            })
            .await;
        assert!(result.is_err());
        assert_eq!(dispatches.load(Ordering::SeqCst), 1);
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        assert!(!session.held());
        session.call(|_| async { Ok(()) }).await.unwrap();
        assert_eq!(builds.load(Ordering::SeqCst), 2);
        assert!(session.held());
        session.close().await.unwrap();
    }

    /// Over HTTPS and MQTT the state of the link is told only when no message
    /// is being written. A question that was not sent does not wait for that.
    #[tokio::test]
    async fn an_unsent_question_returns_while_its_link_is_busy() {
        let client = client();
        let crate::transport::RuntimeTransport::Http(http) = client.transport.clone() else {
            panic!("an HTTPS client")
        };
        let session = HubSession::new(
            move || {
                let client = client.clone();
                async move { Ok(client) }
            },
            HubSessionPolicy::default(),
        )
        .unwrap();
        session.call(|_| async { Ok(()) }).await.unwrap();
        let asking = session.call_within(None, |_, _, unsent| async move {
            // Another message takes the link while this one is in line.
            let (locked, taken) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let _writing = http.lock_link_for_test().await;
                let _ = locked.send(());
                std::future::pending::<()>().await;
            });
            taken.await.unwrap();
            unsent.note();
            Err::<(), _>(ThalovantError::Timeout("not sent".into()))
        });
        let result = tokio::time::timeout(Duration::from_secs(2), asking)
            .await
            .expect("it waited for the other message");
        assert!(result.unwrap_err().is_timeout());
        assert!(session.held(), "the link is kept");
    }

    #[tokio::test]
    async fn foreground_bypasses_backoff_and_close_is_terminal() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let count = attempts.clone();
        let session = HubSession::new(
            move || {
                let attempt = count.fetch_add(1, Ordering::SeqCst);
                async move {
                    if attempt == 0 {
                        Err(ThalovantError::Connection("offline".into()))
                    } else {
                        Ok(client())
                    }
                }
            },
            HubSessionPolicy::default(),
        )
        .unwrap();
        assert_eq!(session.probe_delay(), Duration::from_secs(5));
        assert!(session.warm().unwrap().await.unwrap().is_err());
        assert!(session.warm().is_none());
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(session.retry_wait(), Duration::from_secs(20));
        session.call(|_| async { Ok(()) }).await.unwrap();
        assert_eq!(session.retry_wait(), Duration::from_secs(10));
        assert_eq!(session.probe_delay(), Duration::from_secs(60));
        let mut events = session.subscribe().unwrap();
        session.close().await.unwrap();
        assert!(matches!(
            events.recv().await,
            Err(broadcast::error::RecvError::Closed)
        ));
        assert!(session.subscribe().is_err());
        assert!(session.warm().is_none());
        assert!(session.call(|_| async { Ok(()) }).await.is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    /// "Stop" ends this way. Dropped, every stop cost a reconnect, and what
    /// the hub sent in between was lost.
    #[tokio::test]
    async fn a_request_handled_with_nothing_to_say_keeps_the_connection() {
        let builds = Arc::new(AtomicUsize::new(0));
        let count = builds.clone();
        let session = HubSession::new(
            move || {
                count.fetch_add(1, Ordering::SeqCst);
                async { Ok(client()) }
            },
            HubSessionPolicy::default(),
        )
        .unwrap();
        for silent in [
            ThalovantError::no_reply_to_ask(),
            ThalovantError::no_reply_to_query(),
        ] {
            let result: Result<()> = session.call(|_| async { Err(silent) }).await;
            assert!(result.is_err_and(|error| error.is_no_reply() && error.is_timeout()));
            assert!(session.held());
        }
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        // Any other timeout is still ambiguous, and still drops the link.
        let result: Result<()> = session
            .call(|_| async { Err(ThalovantError::Timeout("no answer".into())) })
            .await;
        assert!(result.is_err_and(|error| !error.is_no_reply()));
        assert!(!session.held());
        session.close().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn pending_ask_respects_other_callers_deadlines_and_session_close() {
        let session =
            HubSession::new(|| async { Ok(client()) }, HubSessionPolicy::default()).unwrap();
        let entered = Arc::new(Notify::new());
        let admitted = entered.clone();
        let runner = session.clone();
        let task = tokio::spawn(async move {
            runner
                .call_within(
                    Some(Instant::now() + Duration::from_secs(12)),
                    |_, _, _| async move {
                        admitted.notify_one();
                        std::future::pending::<Result<()>>().await
                    },
                )
                .await
        });
        entered.notified().await;
        let mut options = AskOptions::default();
        options.request.timeout = Some(Duration::from_secs(1));
        let limit = tokio::time::timeout(Duration::from_secs(2), session.ask("second", options))
            .await
            .unwrap();
        assert!(matches!(limit, Err(ThalovantError::Timeout(_))));
        tokio::time::timeout(Duration::from_secs(1), session.close())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            task.await.unwrap(),
            Err(ThalovantError::Connection(_))
        ));
    }

    /// A connection attempt that hangs costs a question no more than its own
    /// time, and does not hold up `close`.
    #[tokio::test(start_paused = true)]
    async fn an_attempt_that_hangs_bounds_neither_a_question_nor_close() {
        let session = HubSession::new(
            || async { std::future::pending::<Result<Client>>().await },
            HubSessionPolicy::default(),
        )
        .unwrap();
        let mut options = AskOptions::default();
        options.request.timeout = Some(Duration::from_secs(1));
        let asked = tokio::time::timeout(Duration::from_secs(2), session.ask("first", options))
            .await
            .expect("the question outlived its own time");
        assert!(matches!(asked, Err(ThalovantError::Timeout(_))));

        let warming = session.warm().unwrap();
        while session.inner.held.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }
        tokio::time::timeout(Duration::from_secs(1), session.close())
            .await
            .expect("close waited for the attempt")
            .unwrap();
        assert!(matches!(
            warming.await.unwrap(),
            Err(ThalovantError::Connection(_))
        ));
    }

    /// Out of time as its turn comes: the question fails, the link stays.
    #[tokio::test]
    async fn a_question_out_of_time_before_it_is_sent_keeps_the_link() {
        let session =
            HubSession::new(|| async { Ok(client()) }, HubSessionPolicy::default()).unwrap();
        session.call(|_| async { Ok(()) }).await.unwrap();
        let asked: Result<()> = session
            .call_within(Some(Instant::now()), |_, _, _| async {
                Err(ThalovantError::Timeout("asked too late".into()))
            })
            .await;
        assert!(asked.is_err_and(|error| error.is_timeout()));
        assert!(session.held(), "nothing was sent: the link is as it was");
        session.close().await.unwrap();
    }

    #[tokio::test]
    async fn close_waits_for_admitted_operation_and_policy_error_keeps_connection() {
        let session =
            HubSession::new(|| async { Ok(client()) }, HubSessionPolicy::default()).unwrap();
        let denied: Result<()> = session
            .call(|_| async { Err(ThalovantError::Runtime("denied".into())) })
            .await;
        assert!(denied.is_err());
        assert!(session.held());
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let running = session.clone();
        let admitted = entered.clone();
        let retiring = release.clone();
        let owner = tokio::spawn(async move {
            running
                .call(|_| async move {
                    admitted.notify_one();
                    retiring.notified().await;
                    Ok(())
                })
                .await
        });
        entered.notified().await;
        let closing_session = session.clone();
        let closing = tokio::spawn(async move { closing_session.close().await });
        // This is the admission barrier, not a timing assertion: close cannot
        // acquire it until the operation releases its ownership.
        assert!(session.inner.held.try_lock().is_err());
        assert!(!closing.is_finished());
        release.notify_one();
        owner.await.unwrap().unwrap();
        closing.await.unwrap().unwrap();
        assert!(!session.held());
    }

    #[tokio::test]
    async fn origin_fallback_preserves_host_and_respects_cooldown() {
        let preference = OriginPreference::new("10.0.0.2".into());
        let attempts = StateMutex::new(Vec::new());
        let options = OriginAttempt {
            host: "hub.example".into(),
            address: None,
            connect_timeout: Duration::from_secs(12),
            handshake_timeout: None,
        };
        for _ in 0..2 {
            let result = preference
                .connect(options.clone(), |attempt| {
                    let preferred = attempt.address.is_some();
                    attempts.lock().unwrap().push(attempt);
                    async move {
                        if preferred {
                            Err(ThalovantError::Connection("offline".into()))
                        } else {
                            Ok("public")
                        }
                    }
                })
                .await
                .unwrap();
            assert_eq!(result, "public");
        }
        let attempts = attempts.lock().unwrap();
        assert_eq!(attempts.len(), 3);
        assert!(attempts.iter().all(|a| a.host == "hub.example"));
        assert_eq!(
            attempts[0].handshake_timeout,
            Some(Duration::from_millis(1500))
        );
        assert!(attempts[1].address.is_none());
        assert!(attempts[2].address.is_none());
        assert!(preference.cooling_down());
    }

    fn wss_client() -> Client {
        let identity = Identity::from_value(serde_json::json!({
            "access_key": "fixture", "password": "password", "site_id": "fixture",
            "default_master": "https://hub.example",
            "data_plane_endpoints": {"wss": "wss://hub.example/hivemind"},
        }))
        .unwrap();
        Client::with_protocol(identity, crate::HubProtocol::Wss).unwrap()
    }

    fn ws_identity(endpoint: &str) -> Identity {
        Identity::from_value(serde_json::json!({
            "access_key": "fixture", "password": "password", "site_id": "fixture",
            "default_master": "https://hub.example",
            "data_plane_endpoints": {"wss": endpoint},
        }))
        .unwrap()
    }

    /// A session whose first `up` clients are fine and whose every later one
    /// is refused for its `ws://` address, and how many it built.
    fn refused_address_after(up: usize) -> (HubSession, Arc<AtomicUsize>) {
        let builds = Arc::new(AtomicUsize::new(0));
        let count = builds.clone();
        let factory = move || {
            let build = count.fetch_add(1, Ordering::SeqCst);
            async move {
                if build < up {
                    return Ok(client());
                }
                let client = Client::auto(ws_identity("ws://hub.invalid:5678"))?;
                connect_for_session(client, Duration::from_secs(5)).await
            }
        };
        let session = HubSession::new(factory, HubSessionPolicy::default()).unwrap();
        (session, builds)
    }

    /// The first wait of the retry ladder is 10 s, so an answer within 5 s is
    /// one that did not wait for it.
    async fn at_once<T>(work: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), work)
            .await
            .expect("it waited")
    }

    #[tokio::test]
    async fn run_returns_a_refused_ws_address_at_once() {
        let (session, builds) = refused_address_after(0);
        let error = at_once(session.run()).await.unwrap_err();
        assert!(error.is_cleartext_refused(), "{error:?}");
        assert!(error.is_connection_error());
        assert!(error.to_string().contains("hub.invalid"), "{error}");
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        session.close().await.unwrap();
    }

    #[tokio::test]
    async fn run_reports_a_refused_ws_address_a_warm_already_met() {
        let (session, builds) = refused_address_after(0);
        let warmed = session.warm().unwrap().await.unwrap();
        assert!(warmed.unwrap_err().is_cleartext_refused());
        // The ladder holds the next background attempt back, not `run`.
        assert!(session.warm().is_none());
        let error = at_once(session.run()).await.unwrap_err();
        assert!(error.is_cleartext_refused(), "{error:?}");
        assert_eq!(builds.load(Ordering::SeqCst), 2);
        session.close().await.unwrap();
    }

    /// A session that had a link keeps a question for a link that is gone for
    /// a moment; not for an address that is refused.
    #[tokio::test]
    async fn a_question_does_not_wait_for_a_refused_ws_address() {
        let (session, builds) = refused_address_after(1);
        let dropped: Result<()> = session
            .call(|_| async { Err(ThalovantError::Connection("dropped".into())) })
            .await;
        assert!(dropped.is_err() && !session.held());
        let error = at_once(session.ask("hello", AskOptions::default()))
            .await
            .unwrap_err();
        assert!(error.is_cleartext_refused(), "{error:?}");
        assert_eq!(builds.load(Ordering::SeqCst), 2, "it was dialled again");
        session.close().await.unwrap();
    }

    #[tokio::test]
    async fn a_session_for_an_identity_can_allow_cleartext() {
        // Not loopback by name, and never another machine: nothing leaves,
        // and nothing listens on that port.
        let identity = ws_identity("ws://0.0.0.0:9");
        let policy = HubSessionPolicy::default();
        for session in [
            HubSession::for_identity(identity.clone(), policy).unwrap(),
            HubSession::for_identity_with_cleartext(identity.clone(), policy, false).unwrap(),
        ] {
            let error = session.connect().await.unwrap_err();
            assert!(error.is_cleartext_refused(), "{error:?}");
            session.close().await.unwrap();
        }
        let session = HubSession::for_identity_with_cleartext(identity, policy, true).unwrap();
        // Dialled, so the error is the network's.
        let error = session.connect().await.unwrap_err();
        assert!(!error.is_cleartext_refused(), "{error:?}");
        session.close().await.unwrap();
    }

    fn event(name: &str, n: u64) -> Event {
        Event::new(
            name,
            serde_json::json!({"n": n}).as_object().unwrap().clone(),
            Context::new(),
            None,
        )
    }

    async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
        for _ in 0..2000 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("never happened: {what}");
    }

    /// Every client a session built.
    type Built = Arc<StateMutex<Vec<Client>>>;

    /// A session whose factory keeps every client it builds, closing each as
    /// a hub would -- `Some(refused)` -- 100 ms after the handshake, or not
    /// at all; the last entry of `closes` goes on repeating.
    fn building(closes: Vec<Option<bool>>) -> (HubSession, Built) {
        let built = Built::default();
        let kept = built.clone();
        let factory = move || {
            let mut built = kept.lock().unwrap();
            let close = closes.get(built.len()).or(closes.last()).copied().flatten();
            let client = wss_client();
            if let Some(refused) = close {
                let closing = client.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    closing.transport.close_for_test(refused).await;
                });
            }
            built.push(client.clone());
            std::future::ready(Ok(client))
        };
        let session = HubSession::new(factory, HubSessionPolicy::default()).unwrap();
        (session, built)
    }

    #[tokio::test]
    async fn no_task_starts_for_a_handler_already_removed() {
        // A dispatch that copied the handler just before off() or close()
        // removed it reaches start_task after retire(): nothing may start.
        let running = Running::default();
        let (ran, mut running_tasks) = tokio::sync::mpsc::unbounded_channel::<()>();
        let first = ran.clone();
        assert!(start_task(
            &running,
            1,
            Box::pin(async move {
                let _ = first.send(());
            })
        ));
        running_tasks
            .recv()
            .await
            .expect("a live handler's task runs");
        retire(&running);
        assert!(!start_task(
            &running,
            2,
            Box::pin(async move {
                let _ = ran.send(());
            })
        ));
        assert!(
            running_tasks.recv().await.is_none(),
            "the retired handler's task never ran, and its sender is gone"
        );
        assert!(running.lock().unwrap().running.is_empty());
    }

    #[tokio::test]
    async fn a_handler_that_panics_leaves_nothing_running_and_close_cancels_the_rest() {
        let (session, built) = building(vec![None]);
        let session = session.with_settle_window(Duration::ZERO);
        session
            .on("boom", |_| async move { panic!("a handler that panics") })
            .unwrap();
        let (started, mut starting) = tokio::sync::mpsc::unbounded_channel();
        let (ended, mut ending) = tokio::sync::mpsc::unbounded_channel::<()>();
        session
            .on("slow", move |_| {
                let started = started.clone();
                let ended = ended.clone();
                async move {
                    struct Ends(tokio::sync::mpsc::UnboundedSender<()>);
                    impl Drop for Ends {
                        fn drop(&mut self) {
                            let _ = self.0.send(());
                        }
                    }
                    let _ends = Ends(ended);
                    let _ = started.send(());
                    std::future::pending::<()>().await;
                }
            })
            .unwrap();
        session.connect().await.unwrap();
        let client = built.lock().unwrap()[0].clone();
        for n in 0..5 {
            client.transport.deliver_for_test(event("boom", n));
        }
        let running = |event_type: &str| {
            let handlers = session.inner.handlers.lock().unwrap();
            let registration = handlers
                .events
                .iter()
                .find(|registration| registration.event_type == event_type)
                .expect("registered");
            let count = registration.running.lock().unwrap().running.len();
            count
        };
        eventually("the panicked tasks are forgotten", || running("boom") == 0).await;

        client.transport.deliver_for_test(event("slow", 1));
        starting.recv().await.unwrap();
        assert_eq!(running("slow"), 1);
        session.close().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), ending.recv())
            .await
            .expect("close cancelled the running handler");
    }

    #[tokio::test]
    async fn a_handler_is_bound_onto_every_client_and_off_cancels_it() {
        let (session, built) = building(vec![None]);
        let session = session.with_settle_window(Duration::ZERO);
        let (heard, mut hearing) = tokio::sync::mpsc::unbounded_channel();
        let id = session
            .on("thalovant.home.request", move |event| {
                let heard = heard.clone();
                async move {
                    let _ = heard.send(event.data["n"].as_u64().unwrap());
                }
            })
            .unwrap();
        // Registered before the first client exists.
        session.connect().await.unwrap();
        let first = built.lock().unwrap()[0].clone();
        first.transport.deliver_for_test(event("other", 1));
        first
            .transport
            .deliver_for_test(event("thalovant.home.request", 2));
        assert_eq!(hearing.recv().await, Some(2));

        // The link drops; the next attempt builds another client, and the
        // handler is on it, while the old one is no longer heard.
        first.transport.close_for_test(false).await;
        session.connect().await.unwrap();
        let second = built.lock().unwrap()[1].clone();
        first
            .transport
            .deliver_for_test(event("thalovant.home.request", 3));
        second
            .transport
            .deliver_for_test(event("thalovant.home.request", 4));
        assert_eq!(hearing.recv().await, Some(4));

        // off() cancels what the handler still has running.
        let (started, mut starting) = tokio::sync::mpsc::unbounded_channel();
        let (ended, mut ending) = tokio::sync::mpsc::unbounded_channel::<()>();
        let slow = session
            .on("slow", move |_| {
                let started = started.clone();
                let ended = ended.clone();
                async move {
                    struct Ends(tokio::sync::mpsc::UnboundedSender<()>);
                    impl Drop for Ends {
                        fn drop(&mut self) {
                            let _ = self.0.send(());
                        }
                    }
                    let _ends = Ends(ended);
                    let _ = started.send(());
                    std::future::pending::<()>().await;
                }
            })
            .unwrap();
        second.transport.deliver_for_test(event("slow", 5));
        starting.recv().await.unwrap();
        assert!(session.off(slow));
        tokio::time::timeout(Duration::from_secs(2), ending.recv())
            .await
            .expect("the running handler was cancelled");
        assert!(session.off(id));
        assert!(!session.off(id));
        second
            .transport
            .deliver_for_test(event("thalovant.home.request", 6));
        // Nothing arrives: the channel ends instead, because off() dropped
        // the handler and the sender it held.
        assert!(
            !matches!(
                tokio::time::timeout(Duration::from_millis(100), hearing.recv()).await,
                Ok(Some(_))
            ),
            "a removed handler was still called"
        );
        session.close().await.unwrap();
        assert!(session.on("x", |_| async {}).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn the_settle_window_tells_a_refusal_from_a_drop() {
        for close in [Some(true), Some(false), None] {
            let (session, _) = building(vec![close]);
            let states = Arc::new(StateMutex::new(Vec::new()));
            let seen = states.clone();
            session.on_state_change(move |up| seen.lock().unwrap().push(up));
            let started = tokio::time::Instant::now();
            let result = session.connect().await;
            match close {
                Some(true) => assert!(
                    result.as_ref().is_err_and(ThalovantError::is_hub_refused),
                    "{result:?}"
                ),
                Some(false) => assert!(
                    matches!(result, Err(ThalovantError::Connection(_))),
                    "{result:?}"
                ),
                None => {
                    result.unwrap();
                    assert!(started.elapsed() >= DEFAULT_SETTLE_WINDOW);
                }
            }
            // A link that closed inside the window never counted, and moved
            // the ladder on.
            assert_eq!(session.held(), close.is_none());
            assert_eq!(
                *states.lock().unwrap(),
                vec![true; usize::from(close.is_none())]
            );
            let rung = if close.is_some() { 20 } else { 10 };
            assert_eq!(session.retry_wait(), Duration::from_secs(rung));
            session.close().await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn run_gives_up_once_refusals_outlast_the_grace() {
        // Refused at 0, 10 and 30 s: the third is 30 s after the first.
        let (session, built) = building(vec![Some(true)]);
        let session = session.with_refusal_grace(Duration::from_secs(30)).unwrap();
        let started = tokio::time::Instant::now();
        let error = session.run().await.unwrap_err();
        assert!(error.is_hub_refused(), "{error:?}");
        assert!(error.is_connection_error());
        assert_eq!(built.lock().unwrap().len(), 3);
        assert!(started.elapsed() >= Duration::from_secs(30));
        session.close().await.unwrap();

        // A drop in between is not a refusal, so the count starts again:
        // refused at 0, dropped at 10, refused at 30 and at 70.
        let (session, built) = building(vec![Some(true), Some(false), Some(true)]);
        let session = session.with_refusal_grace(Duration::from_secs(25)).unwrap();
        let started = tokio::time::Instant::now();
        assert!(session
            .run()
            .await
            .is_err_and(|error| error.is_hub_refused()));
        assert_eq!(built.lock().unwrap().len(), 4);
        assert!(started.elapsed() >= Duration::from_secs(70));
        session.close().await.unwrap();
        assert!(
            HubSession::new(|| async { Ok(client()) }, HubSessionPolicy::default())
                .unwrap()
                .with_refusal_grace(Duration::ZERO)
                .is_err()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn run_keeps_the_link_and_close_ends_it() {
        let (session, built) = building(vec![None]);
        let states = Arc::new(StateMutex::new(Vec::new()));
        let seen = states.clone();
        session.on_state_change(move |up| seen.lock().unwrap().push(up));
        let running = tokio::spawn({
            let session = session.clone();
            async move { session.run().await }
        });
        eventually("the link came up", || *states.lock().unwrap() == [true]).await;

        // The link drops: run notices as it happens, not at the next probe a
        // minute later, and builds another.
        let dropped = tokio::time::Instant::now();
        let first = built.lock().unwrap()[0].clone();
        first.transport.close_for_test(false).await;
        eventually("the link came back", || {
            *states.lock().unwrap() == [true, false, true]
        })
        .await;
        assert!(dropped.elapsed() < Duration::from_secs(5));
        assert_eq!(built.lock().unwrap().len(), 2);

        // A held link is left alone at every probe.
        tokio::time::sleep(Duration::from_secs(200)).await;
        assert_eq!(built.lock().unwrap().len(), 2);

        session.close().await.unwrap();
        running.await.unwrap().unwrap();
        assert_eq!(*states.lock().unwrap(), [true, false, true, false]);
    }

    type Place = Arc<StateMutex<crate::moves::Addresses>>;

    /// A computer that moves when the test says so.
    fn moving() -> (Moves, Place) {
        let place: Place = Arc::new(StateMutex::new((None, None)));
        let seen = place.clone();
        let look = move || *seen.lock().unwrap();
        (Moves::looking(look, std::time::SystemTime::now), place)
    }

    fn go_to(place: &Place, address: &str) {
        *place.lock().unwrap() = (Some(address.parse().unwrap()), None);
    }

    #[tokio::test(start_paused = true)]
    async fn run_replaces_a_link_the_computer_moved_away_from() {
        let (session, built) = building(vec![None]);
        let (moves, place) = moving();
        let running = tokio::spawn({
            let session = session.clone();
            async move { session.run_watching(moves).await }
        });
        eventually("the link came up", || session.held()).await;
        let first = built.lock().unwrap()[0].clone();
        assert!(alive(&first).await);

        go_to(&place, "198.51.100.7");
        let moved = tokio::time::Instant::now();
        eventually("a new link came up", || {
            built.lock().unwrap().len() == 2 && session.held()
        })
        .await;
        // Not at the next probe, a minute later.
        assert!(moved.elapsed() < Duration::from_secs(5));
        assert!(!alive(&first).await);

        // Once per move.
        tokio::time::sleep(Duration::from_secs(200)).await;
        assert_eq!(built.lock().unwrap().len(), 2);
        session.close().await.unwrap();
        running.await.unwrap().unwrap();
    }

    /// After a sleep the probe is due together with the look for a sleep: the
    /// one that comes first must not hide the other.
    #[tokio::test(start_paused = true)]
    async fn run_replaces_a_link_the_computer_slept_on() {
        let wall = Arc::new(StateMutex::new(std::time::SystemTime::UNIX_EPOCH));
        let built = Arc::new(AtomicUsize::new(0));
        let count = built.clone();
        let factory = move || {
            count.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(wss_client()))
        };
        // Looks end after 2 and 4 seconds, the probe after 3.
        let policy = HubSessionPolicy {
            probe: Duration::from_secs(3),
            ..Default::default()
        };
        let session = HubSession::new(factory, policy)
            .unwrap()
            .with_settle_window(Duration::ZERO);
        let clock = wall.clone();
        let moves = Moves::looking(|| (None, None), move || *clock.lock().unwrap());
        let running = tokio::spawn({
            let session = session.clone();
            async move { session.run_watching(moves).await }
        });
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert_eq!(built.load(Ordering::SeqCst), 1);
        *wall.lock().unwrap() += Duration::from_secs(3600);
        tokio::time::sleep(Duration::from_millis(1000)).await;
        assert_eq!(built.load(Ordering::SeqCst), 2);
        // Once per sleep.
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(built.load(Ordering::SeqCst), 2);
        session.close().await.unwrap();
        running.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_move_does_not_take_the_link_from_under_a_question() {
        let (session, built) = building(vec![None]);
        let (moves, place) = moving();
        let running = tokio::spawn({
            let session = session.clone();
            async move { session.run_watching(moves).await }
        });
        eventually("the link came up", || session.held()).await;
        let (answer, answered) = tokio::sync::oneshot::channel::<()>();
        let asking = tokio::spawn({
            let session = session.clone();
            async move {
                let wait = |_| async {
                    answered.await.unwrap();
                    Ok(())
                };
                session.call(wait).await
            }
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        go_to(&place, "198.51.100.7");
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(built.lock().unwrap().len(), 1);
        assert!(session.held());

        answer.send(()).unwrap();
        asking.await.unwrap().unwrap();
        eventually("then the link is replaced", || {
            built.lock().unwrap().len() == 2
        })
        .await;
        session.close().await.unwrap();
        running.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_move_does_not_take_the_link_from_under_a_reply() {
        let (session, built) = building(vec![None]);
        let (moves, place) = moving();
        let running = tokio::spawn({
            let session = session.clone();
            async move { session.run_watching(moves).await }
        });
        eventually("the link came up", || session.held()).await;
        // As a reply does while it goes out.
        let replying = session.inner.replies.read().await;
        let waited_for = || session.inner.replies.try_read().is_err();
        go_to(&place, "198.51.100.7");
        eventually("the reply is waited for", waited_for).await;
        tokio::time::sleep(LEAVE / 2).await;
        assert_eq!(built.lock().unwrap().len(), 1);
        assert!(session.held());
        drop(replying);
        eventually("then the link is replaced", || {
            built.lock().unwrap().len() == 2 && session.held()
        })
        .await;

        // One that does not get away holds nothing up.
        let _replying = session.inner.replies.read().await;
        go_to(&place, "203.0.113.9");
        eventually("the reply is waited for", waited_for).await;
        tokio::time::sleep(LEAVE * 2).await;
        assert_eq!(built.lock().unwrap().len(), 3);
        session.close().await.unwrap();
        running.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_reply_keeps_its_link_while_it_goes_out() {
        let (session, _built) = building(vec![None]);
        let session = session.with_settle_window(Duration::ZERO);
        session.connect().await.unwrap();
        let taking = session.inner.replies.write().await;
        let replying = tokio::spawn({
            let session = session.clone();
            async move { session.reply(&event("ask", 1), "answer", Data::new()).await }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!replying.is_finished(), "went out over a link being taken");
        drop(taking);
        // How it ends is not the point: this client has no hub.
        let _ = replying.await.unwrap();
        session.close().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn an_old_link_that_never_closes_does_not_outlive_the_session() {
        let (session, built) = building(vec![None]);
        let session = session.with_settle_window(Duration::ZERO);
        let (moves, place) = moving();
        let running = tokio::spawn({
            let session = session.clone();
            async move { session.run_watching(moves).await }
        });
        eventually("the link came up", || session.held()).await;
        let first = built.lock().unwrap()[0].clone();
        let _stuck = first.transport.hold_open_for_test().await;
        go_to(&place, "198.51.100.7");
        eventually("a new link came up", || {
            built.lock().unwrap().len() == 2 && session.held()
        })
        .await;
        let old = session.inner.leaving.lock().unwrap()[0].abort_handle();
        let asked = tokio::time::Instant::now();
        session.close().await.unwrap();
        assert!(asked.elapsed() < LEFT_CLOSE + Duration::from_secs(1));
        tokio::task::yield_now().await;
        assert!(old.is_finished(), "a task outlived the session");
        running.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_network_is_tried_at_once_and_from_the_first_step() {
        let tries = Arc::new(StateMutex::new(Vec::new()));
        let seen = tries.clone();
        let session = HubSession::new(
            move || {
                seen.lock().unwrap().push(tokio::time::Instant::now());
                async { Err(ThalovantError::Connection("no way out".into())) }
            },
            HubSessionPolicy::default(),
        )
        .unwrap();
        let (moves, place) = moving();
        let running = tokio::spawn({
            let session = session.clone();
            async move { session.run_watching(moves).await }
        });
        // 0, 10, 30, 70, 150 s: the next step is two minutes.
        tokio::time::sleep(Duration::from_secs(160)).await;
        assert_eq!(tries.lock().unwrap().len(), 5);
        go_to(&place, "198.51.100.7");
        let moved = tokio::time::Instant::now();
        tokio::time::sleep(Duration::from_secs(15)).await;
        let after: Vec<u64> = tries.lock().unwrap()[5..]
            .iter()
            .map(|at| at.duration_since(moved).as_secs())
            .collect();
        assert_eq!(after.len(), 2, "{after:?}");
        assert!(after[0] <= 2 && after[1] - after[0] == 10, "{after:?}");
        session.close().await.unwrap();
        running.await.unwrap().unwrap();
    }

    /// When each dial began.
    type Begun = Arc<StateMutex<Vec<tokio::time::Instant>>>;

    /// A session whose dials take `dial` each and end as `works` says (then in
    /// links that stay up), its runner, and when each dial began.
    fn dialling(
        dial: Duration,
        works: impl Fn(usize) -> bool + Send + Sync + 'static,
        moves: Moves,
    ) -> (HubSession, JoinHandle<Result<()>>, Begun) {
        let begun = Arc::new(StateMutex::new(Vec::new()));
        let seen = begun.clone();
        let factory = move || {
            let mut seen = seen.lock().unwrap();
            seen.push(tokio::time::Instant::now());
            let works = works(seen.len());
            async move {
                tokio::time::sleep(dial).await;
                if works {
                    Ok(wss_client())
                } else {
                    Err(ThalovantError::Connection("no way out".into()))
                }
            }
        };
        let session = HubSession::new(factory, HubSessionPolicy::default()).unwrap();
        let running = tokio::spawn({
            let session = session.clone();
            async move { session.run_watching(moves).await }
        });
        (session, running, begun)
    }

    #[tokio::test(start_paused = true)]
    async fn a_sleep_during_a_dial_replaces_the_link_it_brought_up() {
        let wall = Arc::new(StateMutex::new(std::time::SystemTime::UNIX_EPOCH));
        let clock = wall.clone();
        let moves = Moves::looking(|| (None, None), move || *clock.lock().unwrap());
        let (session, running, begun) = dialling(Duration::from_secs(5), |_| true, moves);
        tokio::time::sleep(Duration::from_secs(1)).await;
        *wall.lock().unwrap() += Duration::from_secs(3600);
        tokio::time::sleep(Duration::from_secs(6)).await;
        // Not at the next probe, and not at the end of a ping.
        assert_eq!(begun.lock().unwrap().len(), 2);
        // Once per sleep.
        tokio::time::sleep(Duration::from_secs(200)).await;
        assert_eq!(begun.lock().unwrap().len(), 2);
        assert!(session.held());
        session.close().await.unwrap();
        running.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_long_dial_is_not_a_sleep() {
        let started = tokio::time::Instant::now();
        let clock = move || std::time::SystemTime::UNIX_EPOCH + started.elapsed();
        let moves = Moves::looking(|| (None, None), clock);
        let (session, running, begun) = dialling(Duration::from_secs(50), |_| true, moves);
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert_eq!(begun.lock().unwrap().len(), 1);
        assert!(session.held());
        session.close().await.unwrap();
        running.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_dial_that_fails_after_a_move_is_tried_again_at_once() {
        let (moves, place) = moving();
        let (session, running, begun) = dialling(Duration::from_secs(5), |n| n > 1, moves);
        tokio::time::sleep(Duration::from_secs(3)).await;
        go_to(&place, "198.51.100.7");
        eventually("the link came up", || session.held()).await;
        {
            let begun = begun.lock().unwrap();
            assert_eq!(begun.len(), 2);
            // As the first one ended, not ten seconds later.
            assert_eq!(begun[1].duration_since(begun[0]).as_secs(), 5);
        }
        session.close().await.unwrap();
        running.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_move_just_before_a_dial_does_not_leave_its_link_behind() {
        let (session, built) = building(vec![None]);
        let session = session.with_settle_window(Duration::ZERO);
        let (moves, place) = moving();
        *session.inner.moves.lock().unwrap() = moves;
        let mut held = session.inner.held.lock().await;
        // Nothing has looked since: the dial itself has to.
        go_to(&place, "198.51.100.7");
        session.refresh(&mut held).await.unwrap();
        session.look();
        assert!(!session.left_behind(&held), "dialled after the move");
        go_to(&place, "203.0.113.9");
        session.look();
        assert!(session.left_behind(&held));
        drop(held);
        assert_eq!(built.lock().unwrap().len(), 1);
        session.close().await.unwrap();
    }

    /// A call that finds the link dead brings up another one by itself.
    #[tokio::test(start_paused = true)]
    async fn a_link_another_call_brought_up_is_replaced_for_a_later_move_only() {
        let (session, built) = building(vec![None]);
        let (moves, place) = moving();
        let running = tokio::spawn({
            let session = session.clone();
            async move { session.run_watching(moves).await }
        });
        eventually("the link came up", || session.held()).await;
        let first = built.lock().unwrap()[0].clone();

        // Another network, not looked at yet; the old link dies, and the call
        // gets there first.
        go_to(&place, "198.51.100.7");
        let mut held = session.inner.held.lock().await;
        first.transport.close_for_test(false).await;
        session.refresh(&mut held).await.unwrap();
        drop(held);
        assert_eq!(built.lock().unwrap().len(), 2);
        tokio::time::sleep(Duration::from_secs(200)).await;
        assert_eq!(built.lock().unwrap().len(), 2, "replaced for the old move");

        // The run waits on the first link while the call brings up a second
        // one and the computer moves away from that.
        let second = built.lock().unwrap()[1].clone();
        let mut held = session.inner.held.lock().await;
        second.transport.close_for_test(false).await;
        session.refresh(&mut held).await.unwrap();
        go_to(&place, "203.0.113.9");
        tokio::time::sleep(Duration::from_secs(5)).await;
        drop(held);
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(built.lock().unwrap().len(), 4, "left on the old network");
        session.close().await.unwrap();
        running.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn an_old_link_that_does_not_close_holds_up_the_new_one_for_a_moment_only() {
        let (session, built) = building(vec![None]);
        let session = session.with_settle_window(Duration::ZERO);
        let (moves, place) = moving();
        let running = tokio::spawn({
            let session = session.clone();
            async move { session.run_watching(moves).await }
        });
        eventually("the link came up", || session.held()).await;
        let first = built.lock().unwrap()[0].clone();
        // Its close waits for this.
        let stuck = first.transport.hold_open_for_test().await;
        go_to(&place, "198.51.100.7");
        eventually("it was let go", || !session.held()).await;
        let let_go = tokio::time::Instant::now();
        eventually("a new link came up", || session.held()).await;
        assert!(let_go.elapsed() < Duration::from_millis(300));
        assert_eq!(built.lock().unwrap().len(), 2);

        // Its end is still the session's business.
        let closing = tokio::spawn({
            let session = session.clone();
            async move { session.close().await }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!closing.is_finished());
        drop(stuck);
        closing.await.unwrap().unwrap();
        assert!(session.inner.leaving.lock().unwrap().is_empty());
        running.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_weak_handle_in_a_handler_does_not_keep_the_session() {
        let (session, _built) = building(vec![None]);
        let weak = session.downgrade();
        let kept = weak.clone();
        session
            .on("ask", move |_| {
                let session = kept.upgrade();
                async move { drop(session) }
            })
            .unwrap();
        assert!(weak.upgrade().is_some());
        drop(session);
        assert!(weak.upgrade().is_none());
    }

    /// The hub may need this very reply to answer the question.
    #[tokio::test(start_paused = true)]
    async fn a_reply_does_not_wait_for_the_question_that_holds_the_session() {
        let (session, _built) = building(vec![None]);
        session.connect().await.unwrap();
        let asking = tokio::spawn({
            let session = session.clone();
            async move { session.call(|_| std::future::pending::<Result<()>>()).await }
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        let replied = tokio::time::timeout(
            Duration::from_secs(5),
            session.reply(&event("ask", 1), "ask.response", Data::new()),
        )
        .await;
        // This client has no wire, so the reply itself fails, but at once.
        assert!(replied.is_ok(), "the reply waited for the question");
        assert!(!asking.is_finished());
        assert!(session.held());
        asking.abort();
        let _ = asking.await;
        session.close().await.unwrap();
        let late = event("ask", 2);
        let closed = session.reply(&late, "ask.response", Data::new());
        assert!(closed.await.is_err());
    }

    #[tokio::test]
    async fn an_identity_the_client_cannot_use_ends_run_at_once() {
        let session = HubSession::new(
            || async { Err(ThalovantError::MissingIdentityField("password")) },
            HubSessionPolicy::default(),
        )
        .unwrap();
        assert!(matches!(
            session.run().await,
            Err(ThalovantError::MissingIdentityField(_))
        ));
        session.close().await.unwrap();
    }

    #[test]
    fn policy_rejects_invalid_and_overflowing_budgets() {
        for policy in [
            HubSessionPolicy {
                retry: Duration::ZERO,
                ..Default::default()
            },
            HubSessionPolicy {
                retry_ceiling: Duration::MAX,
                ..Default::default()
            },
            HubSessionPolicy {
                retry_ceiling: Duration::from_secs(1),
                ..Default::default()
            },
        ] {
            assert!(policy.validate().is_err());
        }
        assert_eq!(
            HubSessionPolicy::default().next_wait(Duration::from_secs(80)),
            Duration::from_secs(120)
        );
    }
}
