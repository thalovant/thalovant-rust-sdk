//! Tells when this computer has moved: it slept, or its network changed.
//!
//! A link does not survive either, but no word of that comes through: it looks
//! up until its own ping goes unanswered, half a minute later.
use std::net::{IpAddr, UdpSocket};
use std::time::{Duration, SystemTime};

/// How often to look.
const LOOK: Duration = Duration::from_secs(2);
/// A look that took this long by the clock on the wall was a sleep.
const SLEPT: Duration = Duration::from_secs(20);

/// The addresses this computer goes out from, for IPv4 and IPv6.
pub(crate) type Addresses = (Option<IpAddr>, Option<IpAddr>);

pub(crate) struct Moves {
    here: Addresses,
    /// When the look under way began.
    since: Option<SystemTime>,
    look: Box<dyn Fn() -> Addresses + Send + Sync>,
    clock: Box<dyn Fn() -> SystemTime + Send + Sync>,
}

impl Moves {
    pub(crate) fn new() -> Self {
        Self::looking(own_addresses, SystemTime::now)
    }

    pub(crate) fn looking(
        look: impl Fn() -> Addresses + Send + Sync + 'static,
        clock: impl Fn() -> SystemTime + Send + Sync + 'static,
    ) -> Self {
        Self {
            here: look(),
            since: None,
            look: Box::new(look),
            clock: Box::new(clock),
        }
    }

    /// From here on, a move is one away from the network of this moment.
    pub(crate) fn settle(&mut self) {
        self.here = (self.look)();
        self.since = None;
    }

    /// Returns once the computer has moved. Another network is told by the next
    /// call when this one is cancelled; a sleep by [`Moves::slept_meanwhile`],
    /// to ask right then.
    pub(crate) async fn moved(&mut self) {
        loop {
            let now = (self.look)();
            if now != self.here {
                self.here = now;
                return;
            }
            self.since = Some((self.clock)());
            tokio::time::sleep(LOOK).await;
            if self.slept_meanwhile() {
                self.settle();
                return;
            }
        }
    }

    /// Whether the computer slept during the look a cancelled
    /// [`Moves::moved`] left behind. After a sleep every timer is due at once,
    /// so another one can end the wait first.
    pub(crate) fn slept_meanwhile(&mut self) -> bool {
        // By the clock on the wall: the other one may stop during a sleep.
        self.since.take().is_some_and(|since| {
            (self.clock)()
                .duration_since(since)
                .is_ok_and(|away| away > SLEPT)
        })
    }
}

/// Another address means another network. Nothing is sent: a UDP socket only
/// looks up its way out, towards addresses kept for documentation.
fn own_addresses() -> Addresses {
    let towards = |own: &str, far: &str| {
        let socket = UdpSocket::bind(own).ok()?;
        socket.connect(far).ok()?;
        Some(socket.local_addr().ok()?.ip())
    };
    (
        towards("0.0.0.0:0", "192.0.2.1:9"),
        towards("[::]:0", "[2001:db8::1]:9"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[tokio::test(start_paused = true)]
    async fn another_address_is_a_move_and_is_told_once() {
        let place = Arc::new(Mutex::new((None, None)));
        let seen = place.clone();
        let mut moves = Moves::looking(move || *seen.lock().unwrap(), SystemTime::now);
        let minute = Duration::from_secs(60);
        assert!(tokio::time::timeout(minute, moves.moved()).await.is_err());

        // Between two calls, too: `run` does not listen while it dials.
        *place.lock().unwrap() = (Some("198.51.100.7".parse().unwrap()), None);
        assert!(tokio::time::timeout(LOOK, moves.moved()).await.is_ok());
        assert!(tokio::time::timeout(minute, moves.moved()).await.is_err());

        *place.lock().unwrap() = (None, None);
        moves.settle();
        assert!(tokio::time::timeout(minute, moves.moved()).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_sleep_is_a_move_even_on_the_same_network() {
        let wall = Arc::new(Mutex::new(SystemTime::UNIX_EPOCH));
        let clock = wall.clone();
        let mut moves = Moves::looking(|| (None, None), move || *clock.lock().unwrap());
        let moved = tokio::spawn(async move { moves.moved().await });
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(!moved.is_finished());
        // An hour by the clock on the wall, two seconds by the other one.
        *wall.lock().unwrap() += Duration::from_secs(3600);
        tokio::time::timeout(LOOK, moved).await.unwrap().unwrap();
    }

    #[test]
    fn looking_up_the_way_out_never_fails() {
        assert_eq!(own_addresses(), own_addresses());
    }
}
