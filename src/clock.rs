//! The clock that lease, fencing and admission code reads (#1662).
//!
//! Hosts wire [`Clock::system`]. A test or simulation wires a manual clock
//! and advances it, so expiry and takeover need no real waiting. Modules that
//! depend on it deny `clippy::disallowed_methods`, which refuses the raw time
//! reads listed in `clippy.toml`.

#[cfg(any(test, feature = "test-support"))]
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

/// A source of wall-clock and monotonic time. Clones share the same time.
#[derive(Clone, Debug, Default)]
pub struct Clock(Source);

#[derive(Clone, Debug, Default)]
enum Source {
    #[default]
    System,
    #[cfg(any(test, feature = "test-support"))]
    Manual(Arc<Manual>),
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
struct Manual {
    start: Instant,
    start_ms: i64,
    advanced_nanos: AtomicU64,
}

#[cfg(any(test, feature = "test-support"))]
impl Manual {
    fn advanced(&self) -> Duration {
        Duration::from_nanos(self.advanced_nanos.load(Ordering::SeqCst))
    }
}

impl Clock {
    pub fn system() -> Self {
        Self::default()
    }

    /// A clock that starts at `start_ms` and moves only on [`Self::advance`]
    /// or [`Self::sleep`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn manual(start_ms: i64) -> Self {
        Self(Source::Manual(Arc::new(Manual {
            start: Instant::now(),
            start_ms,
            advanced_nanos: AtomicU64::new(0),
        })))
    }

    /// Moves a manual clock, and every clone of it, forward.
    ///
    /// # Panics
    ///
    /// On the system clock, which a test cannot move.
    #[cfg(any(test, feature = "test-support"))]
    #[expect(
        clippy::panic,
        reason = "test support: advancing real time is a test bug"
    )]
    pub fn advance(&self, by: Duration) {
        match &self.0 {
            Source::System => panic!("the system clock cannot be advanced"),
            Source::Manual(manual) => {
                let nanos = u64::try_from(by.as_nanos()).unwrap_or(u64::MAX);
                manual.advanced_nanos.fetch_add(nanos, Ordering::SeqCst);
            }
        }
    }

    /// Wall-clock milliseconds since the Unix epoch.
    pub fn now_millis(&self) -> i64 {
        match &self.0 {
            Source::System => crate::now_millis(),
            #[cfg(any(test, feature = "test-support"))]
            Source::Manual(manual) => manual
                .start_ms
                .saturating_add(i64::try_from(manual.advanced().as_millis()).unwrap_or(i64::MAX)),
        }
    }

    /// Monotonic time. Compare it only with instants of the same clock;
    /// `Instant::elapsed` reads the system clock.
    pub fn instant(&self) -> Instant {
        match &self.0 {
            Source::System => Instant::now(),
            #[cfg(any(test, feature = "test-support"))]
            Source::Manual(manual) => manual.start + manual.advanced(),
        }
    }

    /// Time since `earlier`, an instant of this clock.
    pub fn since(&self, earlier: Instant) -> Duration {
        self.instant().saturating_duration_since(earlier)
    }

    /// Waits on the system clock; advances a manual one without waiting.
    pub fn sleep(&self, duration: Duration) {
        match &self.0 {
            Source::System => std::thread::sleep(duration),
            #[cfg(any(test, feature = "test-support"))]
            Source::Manual(_) => self.advance(duration),
        }
    }
}
