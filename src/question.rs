//! A question asked while the link is down for a moment (a hub restart, a
//! network roam) waits for the link and is sent then. It is sent at most once:
//! only a send that failed before its first byte is tried again, because the
//! hub runs every copy it receives -- a light switched twice, two timers.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use crate::errors::ThalovantError;

/// How long a question waits for its link, from the first failure. The
/// caller's own deadline shortens it.
pub(crate) const WINDOW: Duration = Duration::from_secs(6);

/// How long before the window ends the last attempt is made, so a link back
/// late in the window is still used.
const LAST_LOOK: Duration = Duration::from_millis(250);

/// The waits between two attempts; the last one repeats.
const PAUSES: [Duration; 5] = [
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_millis(1000),
    Duration::from_millis(1500),
    Duration::from_millis(2000),
];

/// Whether `error` is a link that may come back. A hub that refused the
/// credentials or changed its key will say so again, and an address this SDK
/// will not dial stays refused.
pub(crate) fn worth_waiting_for(error: &ThalovantError) -> bool {
    if error.is_hub_refused()
        || error.is_client_key_rejected()
        || error.is_hub_key_changed()
        || error.is_cleartext_refused()
    {
        return false;
    }
    matches!(
        error,
        ThalovantError::Connection(_) | ThalovantError::Timeout(_)
    )
}

/// The error for a question whose window passed before it could be sent.
pub(crate) fn not_back_in_time() -> ThalovantError {
    ThalovantError::Connection(
        "the link to the hub did not come back in time to send the question".into(),
    )
}

/// Set by the client for the session that gave it a question of which nothing
/// was written because it was still in line for the send path when its time
/// ran out: such a failure says nothing against the link.
#[derive(Clone, Default)]
pub(crate) struct Unsent(Arc<AtomicBool>);

impl Unsent {
    pub(crate) fn note(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Another send of the question begins.
    pub(crate) fn clear(&self) {
        self.0.store(false, Ordering::Release);
    }

    pub(crate) fn noted(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// One question's window for getting its link back.
pub(crate) struct QuestionWait {
    pub(crate) send_by: Instant,
    /// The window was not shortened by the caller's deadline, so running out
    /// of it says the link is really gone.
    pub(crate) whole: bool,
    /// The client's proof of its link when the client opened the window; none
    /// for a window its session opened, before it had this client's link.
    pub(crate) proof: Option<u64>,
    step: usize,
}

impl QuestionWait {
    pub(crate) fn new(deadline: Instant) -> Self {
        let full = Instant::now() + WINDOW;
        Self {
            send_by: full.min(deadline),
            whole: full <= deadline,
            proof: None,
            step: 0,
        }
    }

    /// Whether it is too late to send the question.
    pub(crate) fn expired(&self) -> bool {
        Instant::now() >= self.send_by
    }

    /// Wait before the next attempt. `Ok(false)` when the window has no room
    /// for another one, `Err(())` when `stopped` says to give up.
    pub(crate) async fn pause(&mut self, stopped: impl Fn() -> bool) -> Result<bool, ()> {
        let now = Instant::now();
        let latest = self
            .send_by
            .saturating_duration_since(now)
            .saturating_sub(LAST_LOOK);
        if latest <= Duration::from_millis(10) {
            return Ok(false);
        }
        let resume = now + PAUSES[self.step.min(PAUSES.len() - 1)].min(latest);
        self.step += 1;
        loop {
            if stopped() {
                return Err(());
            }
            let left = resume.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(true);
            }
            tokio::time::sleep(left.min(Duration::from_millis(50))).await;
        }
    }
}
