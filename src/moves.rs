//! Tells when this computer has moved: it slept, or its network changed.
//!
//! A link does not survive either, but no word of that comes through: it looks
//! up until its own ping goes unanswered, half a minute later.
use std::net::{IpAddr, UdpSocket};
use std::time::{Duration, SystemTime};

/// How often to look.
pub(crate) const LOOK: Duration = Duration::from_secs(2);
/// This long between two looks, by the clock on the wall, was a sleep.
const SLEPT: Duration = Duration::from_secs(20);

/// The addresses this computer goes out from, for IPv4 and IPv6.
pub(crate) type Addresses = (Option<IpAddr>, Option<IpAddr>);

pub(crate) struct Moves {
    here: Addresses,
    /// When it last looked, by the clock on the wall.
    looked_at: SystemTime,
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
            looked_at: clock(),
            look: Box::new(look),
            clock: Box::new(clock),
        }
    }

    /// Look now: whether the computer has moved since the last look. A move is
    /// told once.
    pub(crate) fn moved(&mut self) -> bool {
        let here = (self.look)();
        // By the clock on the wall: the other one may stop during a sleep.
        let now = (self.clock)();
        let slept = now
            .duration_since(self.looked_at)
            .is_ok_and(|away| away > SLEPT);
        let moved = slept || here != self.here;
        self.here = here;
        self.looked_at = now;
        moved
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

    #[test]
    fn another_address_is_a_move_and_is_told_once() {
        let place = Arc::new(Mutex::new((None, None)));
        let seen = place.clone();
        let mut moves = Moves::looking(move || *seen.lock().unwrap(), SystemTime::now);
        assert!(!moves.moved());
        *place.lock().unwrap() = (Some("198.51.100.7".parse().unwrap()), None);
        assert!(moves.moved());
        assert!(!moves.moved());
    }

    #[test]
    fn a_sleep_is_a_move_even_on_the_same_network() {
        let wall = Arc::new(Mutex::new(SystemTime::UNIX_EPOCH + SLEPT));
        let clock = wall.clone();
        let mut moves = Moves::looking(|| (None, None), move || *clock.lock().unwrap());
        *wall.lock().unwrap() += SLEPT;
        assert!(!moves.moved());
        *wall.lock().unwrap() += SLEPT + Duration::from_secs(1);
        assert!(moves.moved());
        assert!(!moves.moved());
        // A clock set back is no sleep.
        *wall.lock().unwrap() -= SLEPT * 2;
        assert!(!moves.moved());
    }

    #[test]
    fn looking_up_the_way_out_never_fails() {
        assert_eq!(own_addresses(), own_addresses());
    }
}
