//! A send that returns means the hub holds the session.
//!
//! After an XX handshake the client's static key travels in the last
//! message, and the hub answers it with silence (accepted) or a close
//! (refused). These tests refuse the way a real network shows it: the fake
//! hub completes the handshake, reads the client's next frames without
//! answering, and only then closes. A hub that closed at once would let the
//! write fail on loopback and hide the hole.
//!
//! The tests in this file's own scope use what was already there before the
//! fix and fail without it; `mod held` asks the session's verdict directly.

use super::*;
use tokio_tungstenite::tungstenite::protocol::{frame::coding::CloseCode, CloseFrame};

/// How the hub ends a link whose handshake it completed.
#[derive(Clone, Copy, Debug)]
enum Ending {
    /// A close frame with this code.
    Code(u16),
    /// A close frame with no status, as hivemind-core sends after a Noise
    /// abort.
    NoStatus,
    /// The socket goes away with no close frame.
    Dropped,
}

/// What the hub does with one connection.
#[derive(Clone, Copy, Debug)]
enum Script {
    /// Complete the handshake, read `reads` of the client's frames without
    /// answering, wait `wait`, then end the link. With `hold`, block the
    /// runtime's thread until that long after the handshake, the close
    /// already on the socket.
    Refuse {
        reads: usize,
        wait: Duration,
        ending: Ending,
        hold: Option<Duration>,
    },
    /// Complete the handshake, then read and say nothing.
    Keep,
    /// Complete the handshake, send one encrypted frame, then read.
    Speak,
    /// Drop the connection before the upgrade.
    Unreachable,
}

/// The refusal a real network shows: the HELLO and the event are read, then
/// the hub closes.
fn refuse(ending: Ending) -> Script {
    Script::Refuse {
        reads: 2,
        wait: Duration::ZERO,
        ending,
        hold: None,
    }
}

/// A loopback hub that serves one connection at a time, each by the next
/// script, and counts the frames the client sent after each handshake.
struct ScriptedHub {
    endpoint: String,
    responder: Arc<std::sync::Mutex<Responder>>,
    frames: Arc<std::sync::atomic::AtomicUsize>,
    server: JoinHandle<()>,
}

impl ScriptedHub {
    /// A hub that only offers XX, so every link leaves the hub's verdict
    /// out, and accepts any client key.
    async fn start(scripts: impl IntoIterator<Item = Script>) -> Self {
        Self::offering(scripts, Some(false)).await
    }

    async fn offering(scripts: impl IntoIterator<Item = Script>, kk: Option<bool>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("ws://{}", listener.local_addr().unwrap());
        let mut hub = Responder::new();
        hub.offer_kk = kk;
        hub.echoes = false;
        let responder = Arc::new(std::sync::Mutex::new(hub));
        let frames = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut scripts: VecDeque<Script> = scripts.into_iter().collect();
        let server = tokio::spawn({
            let (responder, frames) = (responder.clone(), frames.clone());
            async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let script = scripts.pop_front().unwrap_or(Script::Keep);
                    serve_script(stream, &responder, script, &frames).await;
                }
            }
        });
        Self {
            endpoint,
            responder,
            frames,
            server,
        }
    }

    /// How many frames the client has sent after a handshake: its HELLO, and
    /// whatever it wrote since.
    fn frames(&self) -> usize {
        self.frames.load(Ordering::SeqCst)
    }

    /// The bus events the hub has read, by type.
    fn events(&self) -> Vec<String> {
        self.responder
            .lock()
            .unwrap()
            .received
            .iter()
            .map(|message| message.payload["type"].as_str().unwrap_or_default().into())
            .collect()
    }

    /// Wait until the client has sent `count` frames.
    async fn has_read(&self, count: usize) {
        timeout(Duration::from_secs(10), async {
            while self.frames() < count {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the hub reads the client's frames");
    }
}

impl Drop for ScriptedHub {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// Read the client's next frame without answering it. `false` once the link
/// is gone.
async fn read_frame(
    socket: &mut WebSocketStream<TcpStream>,
    responder: &std::sync::Mutex<Responder>,
    frames: &std::sync::atomic::AtomicUsize,
) -> bool {
    loop {
        match socket.next().await {
            Some(Ok(WebSocketMessage::Binary(raw))) => {
                // Decrypted, so the cipher stays in step; a kind the
                // responder does not keep (a hive frame) is read all the same.
                let _ = responder.lock().unwrap().receive(&raw, true);
                frames.fetch_add(1, Ordering::SeqCst);
                return true;
            }
            Some(Ok(WebSocketMessage::Close(_)) | Err(_)) | None => return false,
            Some(Ok(_)) => {}
        }
    }
}

async fn serve_script(
    stream: TcpStream,
    responder: &std::sync::Mutex<Responder>,
    script: Script,
    frames: &std::sync::atomic::AtomicUsize,
) {
    if matches!(script, Script::Unreachable) {
        return;
    }
    let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
        return;
    };
    let offer = responder.lock().unwrap().reset();
    for write in offer {
        let text = String::from_utf8(write.payload).unwrap();
        if socket.send(WebSocketMessage::Text(text)).await.is_err() {
            return;
        }
    }
    while responder.lock().unwrap().session.is_none() {
        let (raw, binary) = match socket.next().await {
            Some(Ok(WebSocketMessage::Text(text))) => (text.into_bytes(), false),
            Some(Ok(WebSocketMessage::Binary(bytes))) => (bytes, true),
            Some(Ok(_)) => continue,
            _ => return,
        };
        let writes = responder.lock().unwrap().receive(&raw, binary).unwrap();
        for write in writes {
            let text = String::from_utf8(write.payload).unwrap();
            if socket.send(WebSocketMessage::Text(text)).await.is_err() {
                return;
            }
        }
    }
    let shook = Instant::now();
    match script {
        Script::Refuse {
            reads,
            wait,
            ending,
            hold,
        } => {
            for _ in 0..reads {
                if !read_frame(&mut socket, responder, frames).await {
                    return;
                }
            }
            tokio::time::sleep(wait).await;
            let close = match ending {
                Ending::Dropped => return,
                Ending::NoStatus => None,
                Ending::Code(code) => Some(CloseFrame {
                    code: CloseCode::from(code),
                    reason: "".into(),
                }),
            };
            let _ = socket.send(WebSocketMessage::Close(close)).await;
            if let Some(hold) = hold {
                // The close is on the client's socket; nothing on this
                // runtime, its reader included, runs until this returns.
                std::thread::sleep((shook + hold).saturating_duration_since(Instant::now()));
            }
        }
        Script::Speak => {
            let frame = responder.lock().unwrap().encrypt(&HiveMessage {
                msg_type: "bus".into(),
                payload: json!({"type": "hub.ready", "data": {}, "context": {}})
                    .as_object()
                    .unwrap()
                    .clone(),
                ..Default::default()
            });
            let _ = socket.send(WebSocketMessage::Binary(frame.payload)).await;
        }
        Script::Keep | Script::Unreachable => {}
    }
    // Read what is still in flight until the client goes: a socket dropped
    // with unread data resets, and a reset can overtake the close. A frame
    // the client wrote twice would be counted here.
    let _ = timeout(Duration::from_secs(30), async {
        while read_frame(&mut socket, responder, frames).await {}
    })
    .await;
}

/// A client for `hub`, keeping its key in `state`, not connected.
async fn client_for(hub: &ScriptedHub, state: &FixtureDir) -> crate::Client {
    let client =
        crate::Client::with_protocol(wss_identity(&hub.endpoint), HubProtocol::Wss).unwrap();
    if let RuntimeTransport::Wss(wss) = &client.transport {
        wss.set_noise_state_dir(Some(state.0.clone())).await;
    }
    client
}

/// A client for `hub`, connected: its handshake is done, the hub's verdict
/// on it still out. The budget is the other WSS fixtures': the first
/// handshake from a folder runs argon2id at 64 MiB.
async fn linked(hub: &ScriptedHub, state: &FixtureDir) -> crate::Client {
    let client = client_for(hub, state).await;
    client
        .connect_with_timeout(Duration::from_secs(20))
        .await
        .unwrap();
    client
}

/// `sent` is the hub refusing this client's own key, naming the folder.
fn assert_key_rejected(sent: &Result<()>, state: &FixtureDir, what: &str) {
    let error = match sent {
        Ok(()) => panic!("{what}: reported as sent on a link the hub refused"),
        Err(error) => error,
    };
    assert!(
        error.is_client_key_rejected() && error.is_hub_refused(),
        "{what}: {error:?}"
    );
    let (folder, _) = error.client_key_folders().expect("names the key folder");
    assert_eq!(folder, state.0.to_string_lossy(), "{what}");
}

/// The error a health snapshot's `last_error` is the text of.
fn error_of(reason: &str) -> ThalovantError {
    ThalovantError::Connection(reason.trim_start_matches("connection error: ").to_string())
}

/// A message the hub sent, for a reply to go back along.
fn question() -> Event {
    Event {
        name: "test.question".into(),
        data: Map::new(),
        context:
            json!({"source": "skill", "destination": ["test"], "session": {"session_id": "s-1"}})
                .as_object()
                .unwrap()
                .clone(),
        raw: None,
    }
}

/// One test per public send: on a link the hub refuses after reading the
/// frame, with 1008 and with no status, the send fails with the rejected
/// key, and the frame was written once.
macro_rules! refused_sends {
    ($($name:ident => |$client:ident| $send:expr;)*) => {$(
        #[tokio::test]
        async fn $name() {
            let endings = [Ending::Code(1008), Ending::NoStatus];
            let hub = ScriptedHub::start(endings.map(refuse)).await;
            let state = FixtureDir::new();
            for ending in endings {
                let what = format!("{} ({ending:?})", stringify!($name));
                let before = hub.frames();
                let $client = linked(&hub, &state).await;
                let sent = timeout(Duration::from_secs(15), $send)
                    .await
                    .expect("the send ends");
                assert_key_rejected(&sent, &state, &what);
                let _ = $client.close().await;
                // The HELLO and the frame: read by the hub, written once.
                assert_eq!(hub.frames() - before, 2, "{what}");
            }
        }
    )*};
}

refused_sends! {
    emit_on_a_link_the_hub_refuses_is_the_refusal =>
        |client| client.emit("test.event", Map::new(), Map::new());
    reply_on_a_link_the_hub_refuses_is_the_refusal =>
        |client| client.reply(&question(), "test.answer", Map::new());
    send_utterance_on_a_link_the_hub_refuses_is_the_refusal =>
        |client| client.send_utterance("turn on the light", crate::RequestOptions::default());
    send_action_on_a_link_the_hub_refuses_is_the_refusal =>
        |client| client.send_action("turn on the light", crate::ActionOptions::default());
    send_code_on_a_link_the_hub_refuses_is_the_refusal =>
        |client| client.send_code("4711", crate::CodeOptions::default());
    propagate_on_a_link_the_hub_refuses_is_the_refusal =>
        |client| client.propagate("test.event", Map::new(), Map::new());
    escalate_on_a_link_the_hub_refuses_is_the_refusal =>
        |client| client.escalate("test.event", Map::new(), Map::new());
    broadcast_on_a_link_the_hub_refuses_is_the_refusal =>
        |client| client.broadcast("test.event", Map::new(), Map::new());
    a_conversations_send_utterance_on_a_link_the_hub_refuses_is_the_refusal =>
        |client| client
            .conversation(crate::ConversationOptions::default())
            .send_utterance("turn on the light", crate::RequestOptions::default());
    a_conversations_send_action_on_a_link_the_hub_refuses_is_the_refusal =>
        |client| client
            .conversation(crate::ConversationOptions::default())
            .send_action("turn on the light", crate::ActionOptions::default());
    a_conversations_send_code_on_a_link_the_hub_refuses_is_the_refusal =>
        |client| client
            .conversation(crate::ConversationOptions::default())
            .send_code("4711", crate::CodeOptions::default());
}

/// A session that counts a new link at once, so that the send is the first
/// thing to wait for the hub.
fn session_for(hub: &ScriptedHub, state: &FixtureDir) -> crate::HubSession {
    let (identity, state) = (wss_identity(&hub.endpoint), state.0.clone());
    crate::HubSession::new(
        move || {
            let (identity, state) = (identity.clone(), state.clone());
            async move { connected_client(identity, state).await }
        },
        crate::HubSessionPolicy::default(),
    )
    .unwrap()
    .with_settle_window(Duration::ZERO)
}

#[tokio::test]
async fn a_hub_sessions_emit_and_reply_on_a_link_the_hub_refuses_are_the_refusal() {
    let endings = [Ending::Code(1008), Ending::NoStatus];
    // Two links per ending, so each of the two sends meets both endings.
    let scripts: Vec<Script> = endings
        .into_iter()
        .flat_map(|ending| [refuse(ending), refuse(ending)])
        .collect();
    let hub = ScriptedHub::start(scripts).await;
    let state = FixtureDir::new();
    for ending in endings {
        let session = session_for(&hub, &state);
        let sent = timeout(
            Duration::from_secs(30),
            session.emit("test.event", Map::new(), Map::new()),
        )
        .await
        .expect("the send ends");
        assert_key_rejected(&sent, &state, &format!("HubSession::emit ({ending:?})"));
        let _ = session.close().await;

        let session = session_for(&hub, &state);
        let sent = timeout(
            Duration::from_secs(30),
            session.reply(&question(), "test.answer", Map::new()),
        )
        .await
        .expect("the send ends");
        assert_key_rejected(&sent, &state, &format!("HubSession::reply ({ending:?})"));
        let _ = session.close().await;
    }
}

/// The close wins the race: the link is already refused when the send
/// starts, so the send dials again, and the hub refuses that link too --
/// during its connect or right after. However it meets the refusal, it is
/// the refusal, never "not connected" and never sent.
#[tokio::test]
async fn a_send_after_the_hub_closed_the_link_is_the_refusal() {
    let at_once = |ending| Script::Refuse {
        reads: 0,
        wait: Duration::ZERO,
        ending,
        hold: None,
    };
    let hub = ScriptedHub::start(
        [
            Ending::Code(1008),
            Ending::NoStatus,
            Ending::Code(1008),
            Ending::NoStatus,
        ]
        .map(at_once),
    )
    .await;
    let state = FixtureDir::new();
    for _ in 0..2 {
        let client = client_for(&hub, &state).await;
        // The first handshake may itself be met by the close.
        match client.connect_with_timeout(Duration::from_secs(20)).await {
            Ok(()) => {
                timeout(Duration::from_secs(5), client.transport.stopped())
                    .await
                    .expect("the close is heard");
            }
            refused => assert_key_rejected(&refused, &state, "connect"),
        }
        let sent = timeout(
            Duration::from_secs(15),
            client.emit("test.event", Map::new(), Map::new()),
        )
        .await
        .expect("the send ends");
        assert_key_rejected(&sent, &state, "emit");
        let _ = client.close().await;
    }
}

/// A close in the window that is not a refusal (1011, or the socket going
/// away) is a drop: a connection error, not a refusal and not sent.
#[tokio::test]
async fn a_drop_before_the_hub_confirmed_is_a_connection_error_not_a_refusal() {
    let endings = [Ending::Code(1011), Ending::Dropped];
    let hub = ScriptedHub::start(endings.map(refuse)).await;
    let state = FixtureDir::new();
    for ending in endings {
        let client = linked(&hub, &state).await;
        let sent = timeout(
            Duration::from_secs(15),
            client.emit("test.event", Map::new(), Map::new()),
        )
        .await
        .expect("the send ends");
        assert!(
            matches!(&sent, Err(error @ ThalovantError::Connection(_)) if !error.is_hub_refused()),
            "{ending:?}: {sent:?}"
        );
        let _ = client.close().await;
    }
}

/// The hub stays silent, which is how it accepts: the first send returns
/// once the link has outlived the refusal window, and the hub has the event,
/// once.
#[tokio::test]
async fn the_first_send_on_a_silent_link_returns_after_the_window_and_the_hub_has_it() {
    let hub = ScriptedHub::start([Script::Keep]).await;
    let state = FixtureDir::new();
    let client = linked(&hub, &state).await;
    let connected = Instant::now();
    client
        .emit("test.event", Map::new(), Map::new())
        .await
        .unwrap();
    // Counted from the handshake, which ended a moment before `connected`.
    let waited = connected.elapsed();
    assert!(
        waited >= REFUSAL_SETTLE - Duration::from_millis(250),
        "returned {waited:?} after the handshake, inside the refusal window"
    );
    assert!(waited < Duration::from_secs(5), "{waited:?}");
    hub.has_read(2).await;
    assert_eq!(hub.events(), ["test.event"]);
    // The link is past the window now: nothing more to wait for.
    client
        .emit("test.again", Map::new(), Map::new())
        .await
        .unwrap();
    hub.has_read(3).await;
    assert_eq!(hub.events(), ["test.event", "test.again"]);
    client.close().await.unwrap();
}

/// A program that holds the runtime -- past the window, or just as it ends
/// -- while the hub's close is already on the socket: the timer and the
/// close are then handled together, and the reader's turn comes last. Still
/// the refusal, not a return.
#[tokio::test]
async fn a_close_on_the_socket_while_the_runtime_is_held_is_still_the_refusal() {
    let holds = [REFUSAL_SETTLE + Duration::from_millis(400), REFUSAL_SETTLE];
    let hub = ScriptedHub::start(holds.map(|hold| Script::Refuse {
        reads: 2,
        wait: Duration::ZERO,
        ending: Ending::Code(1008),
        hold: Some(hold),
    }))
    .await;
    let state = FixtureDir::new();
    for hold in holds {
        let client = linked(&hub, &state).await;
        let sent = timeout(
            Duration::from_secs(15),
            client.emit("test.event", Map::new(), Map::new()),
        )
        .await
        .expect("the send ends");
        assert_key_rejected(&sent, &state, &format!("held {hold:?}"));
        let _ = client.close().await;
    }
}

/// A dial that fails is its own failure; the next link, which the hub
/// refuses, is still the refusal; and a dial that never starts after that is
/// not given the earlier session's refusal.
#[tokio::test]
async fn a_failed_dial_then_a_refused_link_then_no_hub_each_say_what_they_are() {
    let hub = ScriptedHub::start([
        Script::Keep,
        Script::Unreachable,
        refuse(Ending::Code(1008)),
    ])
    .await;
    let state = FixtureDir::new();
    // The folder's first handshake, with the budget it needs; the sends
    // below dial with the default one.
    linked(&hub, &state).await.close().await.unwrap();
    let client = client_for(&hub, &state).await;
    let event = || client.emit("test.event", Map::new(), Map::new());

    let failed = timeout(Duration::from_secs(15), event()).await.unwrap();
    assert!(
        failed.as_ref().is_err_and(|error| !error.is_hub_refused()),
        "{failed:?}"
    );
    let refused = timeout(Duration::from_secs(15), event()).await.unwrap();
    assert_key_rejected(&refused, &state, "the second link");
    let endpoint = hub.endpoint.clone();
    drop(hub);
    // The listener is gone with its task.
    timeout(Duration::from_secs(5), async {
        while TcpStream::connect(endpoint.trim_start_matches("ws://"))
            .await
            .is_ok()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the hub stops listening");
    let unreachable = timeout(Duration::from_secs(15), event()).await.unwrap();
    assert!(
        unreachable
            .as_ref()
            .is_err_and(|error| !error.is_hub_refused()),
        "{unreachable:?}"
    );
}

/// A send caught while it waits for the hub: the client linked, the send
/// under way and its frame read by the hub, all well inside the window. A
/// runner that stalled long enough for the window to be nearly over is tried
/// again on a new link, so that what the test then does lands in the wait.
async fn waiting_send(
    hub: &ScriptedHub,
    state: &FixtureDir,
) -> (crate::Client, JoinHandle<Result<()>>) {
    for _ in 0..8 {
        let before = hub.frames();
        let client = linked(hub, state).await;
        let connected = Instant::now();
        let session = client.transport.verdict();
        let sending = tokio::spawn({
            let client = client.clone();
            async move { client.emit("test.event", Map::new(), Map::new()).await }
        });
        hub.has_read(before + 2).await;
        // The window counts from the handshake, which ended before
        // `connected` was taken: a stall in between can have used it up.
        if session.pending() && connected.elapsed() < REFUSAL_SETTLE / 2 {
            return (client, sending);
        }
        let _ = client.close().await;
        let _ = sending.await;
    }
    panic!("the runner never let a send be caught inside the refusal window");
}

/// A teardown that is not the caller's (`disconnect()` on the transport)
/// while a send waits ends the wait at once, with a connection error: the
/// hub did not confirm anything.
#[tokio::test]
async fn a_teardown_during_the_wait_ends_it_with_a_connection_error() {
    let hub = ScriptedHub::start([]).await;
    let state = FixtureDir::new();
    let (client, sending) = waiting_send(&hub, &state).await;
    let _ = client.transport.disconnect().await;
    let sent = timeout(Duration::from_secs(5), sending)
        .await
        .expect("the wait ends with the teardown")
        .unwrap();
    assert!(
        matches!(&sent, Err(error @ ThalovantError::Connection(_)) if !error.is_hub_refused()),
        "{sent:?}"
    );
}

/// The health check on a link the hub refuses: the hub reads the HELLO,
/// waits 200 ms and closes. Not healthy, and the refusal is the reason.
#[tokio::test]
async fn healthcheck_on_a_link_the_hub_refuses_is_not_healthy_and_says_why() {
    let endings = [Ending::Code(1008), Ending::NoStatus];
    let hub = ScriptedHub::start(endings.map(|ending| Script::Refuse {
        reads: 1,
        wait: Duration::from_millis(200),
        ending,
        hold: None,
    }))
    .await;
    let state = FixtureDir::new();
    for ending in endings {
        let client = linked(&hub, &state).await;
        let health = timeout(Duration::from_secs(15), client.healthcheck())
            .await
            .expect("the check ends");
        assert!(
            !health.connected && !health.handshake_complete && !health.transport_alive,
            "{ending:?}: a refused link read as healthy: {health:?}"
        );
        let refusal = error_of(health.last_error.as_deref().expect("says why"));
        assert!(refusal.is_client_key_rejected(), "{ending:?}: {health:?}");
        assert_eq!(
            refusal.client_key_folders().map(|(folder, _)| folder),
            Some(state.0.to_string_lossy().into_owned())
        );
        assert_eq!(health.connection.last_error, health.last_error);
        assert!(matches!(
            health.connection.phase,
            TransportConnectionPhase::Closed | TransportConnectionPhase::Error
        ));
        let _ = client.close().await;
    }
}

/// The same when the hub closes as the handshake ends: whether the connect
/// or the check meets the close, the link never reads as healthy.
#[tokio::test]
async fn healthcheck_on_a_link_refused_as_the_handshake_ends_is_not_healthy() {
    let hub = ScriptedHub::start([Script::Refuse {
        reads: 0,
        wait: Duration::ZERO,
        ending: Ending::NoStatus,
        hold: None,
    }])
    .await;
    let state = FixtureDir::new();
    let client = client_for(&hub, &state).await;
    let connected = client.connect_with_timeout(Duration::from_secs(20)).await;
    let health = timeout(Duration::from_secs(15), client.healthcheck())
        .await
        .expect("the check ends");
    assert!(
        !health.connected && !health.handshake_complete,
        "{connected:?}: {health:?}"
    );
    match connected {
        Ok(()) => assert!(
            error_of(health.last_error.as_deref().unwrap_or_default()).is_client_key_rejected(),
            "{health:?}"
        ),
        refused => assert_key_rejected(&refused, &state, "connect"),
    }
}

/// A link the hub keeps reads as it always did, once the hub has kept it
/// through the window; a link that dropped reads as a drop, not a refusal;
/// a client that never connected is not waited on. (A check made while a
/// connect is still under way does not wait either:
/// `concurrent_connect_waits_for_authentication_and_joiner_timeout_is_local`.)
#[tokio::test]
async fn healthcheck_on_a_kept_link_a_dropped_one_and_no_link_reads_as_before() {
    let hub = ScriptedHub::start([
        Script::Keep,
        Script::Refuse {
            reads: 1,
            wait: Duration::from_millis(200),
            ending: Ending::Code(1011),
            hold: None,
        },
    ])
    .await;
    let state = FixtureDir::new();

    let idle = client_for(&hub, &state).await;
    let health = timeout(Duration::from_millis(500), idle.healthcheck())
        .await
        .expect("nothing to wait for");
    assert!(!health.connected && health.last_error.is_none());
    assert_eq!(health.connection.phase, TransportConnectionPhase::Idle);

    let client = linked(&hub, &state).await;
    let health = timeout(Duration::from_secs(15), client.healthcheck())
        .await
        .expect("the check ends");
    assert!(
        health.connected && health.handshake_complete && health.transport_alive,
        "{health:?}"
    );
    assert_eq!(health.connection.phase, TransportConnectionPhase::Ready);
    assert!(health.last_error.is_none() && health.connection.last_error.is_none());
    client.close().await.unwrap();

    let client = linked(&hub, &state).await;
    let health = timeout(Duration::from_secs(15), client.healthcheck())
        .await
        .expect("the check ends");
    assert!(
        !health.connected && !health.handshake_complete,
        "{health:?}"
    );
    let reason = health.last_error.expect("says why");
    assert!(
        !error_of(&reason).is_hub_refused(),
        "a drop read as a refusal: {reason}"
    );
    let _ = client.close().await;
}

/// What the session's verdict itself says: the parts of the rule that no
/// public call shows without a clock.
mod held {
    use super::*;

    /// A paired link (KK) and a link the hub has spoken on are held as soon
    /// as that is known: a send on them has nothing to wait for.
    #[tokio::test]
    async fn a_paired_link_and_a_link_the_hub_spoke_on_are_held_at_once() {
        // The first link pins both ways over XX; the second uses KK.
        let hub = ScriptedHub::offering([Script::Keep, Script::Keep], None).await;
        let state = FixtureDir::new();
        linked(&hub, &state).await.close().await.unwrap();
        let paired = linked(&hub, &state).await;
        assert_eq!(
            hub.responder.lock().unwrap().patterns.last().unwrap(),
            "KKpsk0"
        );
        assert!(paired.transport.verdict().accepted(), "KK is the hub's yes");
        paired
            .emit("test.event", Map::new(), Map::new())
            .await
            .unwrap();
        paired.close().await.unwrap();

        let hub = ScriptedHub::start([Script::Speak]).await;
        let state = FixtureDir::new();
        let client = client_for(&hub, &state).await;
        let mut events = client.transport.subscribe();
        client
            .connect_with_timeout(Duration::from_secs(20))
            .await
            .unwrap();
        let heard = timeout(Duration::from_secs(5), events.recv())
            .await
            .expect("the hub speaks")
            .unwrap();
        assert_eq!(heard.name, "hub.ready");
        assert!(client.transport.verdict().accepted(), "the hub spoke");
        client
            .emit("test.event", Map::new(), Map::new())
            .await
            .unwrap();
        client.close().await.unwrap();
    }

    /// HTTPS polling answers every request, the encrypted HELLO last: a
    /// link that connected is held, and nothing waits on it.
    #[tokio::test]
    async fn an_https_link_is_held_once_it_connected() {
        let fixture = HttpFixture::new().await;
        let transport = fixture.transport();
        let dir = FixtureDir::new();
        transport.set_noise_state_dir(Some(dir.0.clone())).await;
        let runtime = RuntimeTransport::Http(transport.clone());
        assert!(!runtime.verdict().accepted(), "no session yet");
        transport.connect().await.unwrap();
        assert!(runtime.verdict().accepted());
        transport.disconnect().await.unwrap();
    }

    /// The caller closing the client while a send waits ends the wait
    /// without an error: the frame was written, and the caller ended it. The
    /// hub confirmed nothing, and the session says so.
    #[tokio::test]
    async fn closing_the_client_during_the_wait_ends_it_without_an_error() {
        let hub = ScriptedHub::start([]).await;
        let state = FixtureDir::new();
        let (client, sending) = waiting_send(&hub, &state).await;
        let session = client.transport.verdict();
        let _ = client.close().await;
        timeout(Duration::from_secs(5), sending)
            .await
            .expect("the wait ends with the close")
            .unwrap()
            .expect("the caller's own close is not an error");
        assert_eq!(
            session.now(),
            Verdict::Ended,
            "ended by the close, not held"
        );
    }

    /// The close that refuses the session lands between the handshake and
    /// the write: the write fails for want of a link, and the reason the
    /// link stopped is what is reported.
    #[tokio::test]
    async fn a_write_that_finds_the_link_gone_reports_why_it_went() {
        let hub = ScriptedHub::start([Script::Refuse {
            reads: 1,
            wait: Duration::ZERO,
            ending: Ending::NoStatus,
            hold: None,
        }])
        .await;
        let state = FixtureDir::new();
        let client = linked(&hub, &state).await;
        timeout(Duration::from_secs(5), client.transport.stopped())
            .await
            .expect("the close is heard");
        // No connect in between: the write meets the closed link.
        let write = client
            .transport
            .emit_bus("test.event", Map::new(), Map::new());
        let sent = client.publish(write).await;
        assert_key_rejected(&sent, &state, "a write on a refused link");
        assert!(hub.events().is_empty());
    }

    /// The write finishes, the refusal is read and the caller closes the
    /// client, all before the send looks: asked about its own session, it
    /// still finds the refusal, and the close does not turn it into a send.
    #[tokio::test]
    async fn a_refusal_read_before_the_send_looks_stands_though_the_caller_closed() {
        let hub = ScriptedHub::start([refuse(Ending::Code(1008))]).await;
        let state = FixtureDir::new();
        let client = linked(&hub, &state).await;
        let sent = client
            .publish(async {
                client
                    .transport
                    .emit_bus("test.event", Map::new(), Map::new())
                    .await?;
                timeout(Duration::from_secs(5), client.transport.stopped())
                    .await
                    .expect("the close is heard");
                let _ = client.close().await;
                Ok(())
            })
            .await;
        assert_key_rejected(
            &sent,
            &state,
            "a send whose caller closed after the refusal",
        );
    }

    /// Two sessions in a row end differently: whoever holds the first one's
    /// verdict is still told the first one's refusal, after the transport
    /// has moved on, and the second one's end is its own.
    #[tokio::test]
    async fn each_session_keeps_its_own_verdict() {
        let hub =
            ScriptedHub::start([refuse(Ending::Code(1008)), refuse(Ending::Code(1011))]).await;
        let state = FixtureDir::new();
        let client = linked(&hub, &state).await;
        let first = client.transport.verdict();
        let write = |name: &'static str| client.transport.emit_bus(name, Map::new(), Map::new());
        write("test.first").await.unwrap();
        timeout(Duration::from_secs(5), client.transport.stopped())
            .await
            .expect("the first close is heard");

        client
            .connect_with_timeout(Duration::from_secs(20))
            .await
            .unwrap();
        let second = client.transport.verdict();
        assert!(!Arc::ptr_eq(&first, &second));
        write("test.second").await.unwrap();
        timeout(Duration::from_secs(5), client.transport.stopped())
            .await
            .expect("the second close is heard");

        assert_key_rejected(
            &client.transport.held(&first).await,
            &state,
            "the first session",
        );
        let dropped = client.transport.held(&second).await;
        assert!(
            matches!(&dropped, Err(error @ ThalovantError::Connection(_)) if !error.is_hub_refused()),
            "{dropped:?}"
        );
        // A verdict that is in stands, whatever is said about it later.
        assert_eq!(first.now(), Verdict::Refused { key_rejected: true });
        first.settle(Verdict::Accepted);
        assert_eq!(first.now(), Verdict::Refused { key_rejected: true });
    }

    /// A send whose write waits while the link goes down and another task
    /// connects again: `first` is the session current when the send started,
    /// the next one carries the frame. Returns what the send said.
    async fn sent_across_a_redial(client: &crate::Client, caller_closes: bool) -> Result<()> {
        let first = client.transport.verdict();
        client
            .publish(async {
                if caller_closes {
                    let _ = client.close().await;
                } else {
                    let _ = client.transport.disconnect().await;
                }
                client
                    .connect_with_timeout(Duration::from_secs(20))
                    .await
                    .unwrap();
                assert!(!Arc::ptr_eq(&first, &client.transport.verdict()));
                client
                    .transport
                    .emit_bus("test.event", Map::new(), Map::new())
                    .await
            })
            .await
    }

    /// The hub held the session the send started on and refuses the one that
    /// carried the frame: the send is refused, not sent.
    #[tokio::test]
    async fn a_send_carried_by_a_refused_session_is_not_sent_though_the_one_before_was_held() {
        for ending in [Ending::Code(1008), Ending::NoStatus] {
            let hub = ScriptedHub::start([Script::Speak, refuse(ending)]).await;
            let state = FixtureDir::new();
            let client = linked(&hub, &state).await;
            let first = client.transport.verdict();
            client.transport.held(&first).await.unwrap();
            let sent = sent_across_a_redial(&client, false).await;
            assert_key_rejected(&sent, &state, "a send the second session carried");
        }
    }

    /// The other way round: the session the send started on ended before the
    /// hub confirmed it, and the hub holds the one that carried the frame.
    #[tokio::test]
    async fn a_send_carried_by_a_held_session_is_sent_though_the_one_before_ended() {
        let hub = ScriptedHub::start([Script::Keep, Script::Speak]).await;
        let state = FixtureDir::new();
        let client = linked(&hub, &state).await;
        sent_across_a_redial(&client, false)
            .await
            .expect("the hub has the frame and holds its session");
        // A HELLO on each link, and the event.
        hub.has_read(3).await;
        assert_eq!(hub.events(), ["test.event"]);
    }

    /// A caller that closed the client before the frame went out did not end
    /// the wait on the session that carried it: a drop there is an error.
    #[tokio::test]
    async fn a_close_before_the_write_does_not_hide_a_drop_after_it() {
        let hub = ScriptedHub::start([Script::Keep, refuse(Ending::Code(1011))]).await;
        let state = FixtureDir::new();
        let client = linked(&hub, &state).await;
        let sent = sent_across_a_redial(&client, true).await;
        assert!(
            matches!(&sent, Err(error @ ThalovantError::Connection(_)) if !error.is_hub_refused()),
            "{sent:?}"
        );
    }
    /// A close by the caller that starts just before the frame goes out, on
    /// the link the send started on, ends the send without an error.
    #[tokio::test]
    async fn a_close_that_starts_before_the_write_on_the_same_link_is_no_error() {
        let hub = ScriptedHub::start([]).await;
        let state = FixtureDir::new();
        let client = linked(&hub, &state).await;
        client
            .publish(async {
                client.transport.note_close();
                client
                    .transport
                    .emit_bus("test.event", Map::new(), Map::new())
                    .await?;
                let _ = client.transport.disconnect().await;
                Ok(())
            })
            .await
            .expect("the caller's own close is not an error");
    }
}
