use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Source of current UTC timestamps (Unix seconds), injectable for deterministic tests.
pub trait Clock: Send + Sync {
    /// Current Unix timestamp in seconds.
    fn now_unix(&self) -> i64;
}

/// Production clock backed by [`SystemTime::now`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
    }
}

/// Controllable clock for unit and integration tests.
#[derive(Debug, Clone)]
pub struct MockClock {
    now: Arc<Mutex<i64>>,
}

impl MockClock {
    /// Create a mock clock initialized to the current wall-clock time.
    pub fn now() -> Self {
        Self::from_unix(SystemClock.now_unix())
    }

    /// Create a mock clock initialized to a specific Unix timestamp in seconds.
    pub fn from_unix(ts: i64) -> Self {
        Self {
            now: Arc::new(Mutex::new(ts)),
        }
    }

    /// Advance the clock forward by `delta`.
    pub fn advance(&self, delta: Duration) {
        let mut guard = self.now.lock().expect("mock clock lock poisoned");
        *guard += delta.as_secs() as i64;
    }

    /// Set the clock to an exact Unix timestamp.
    pub fn set(&self, ts: i64) {
        let mut guard = self.now.lock().expect("mock clock lock poisoned");
        *guard = ts;
    }
}

impl Clock for MockClock {
    fn now_unix(&self) -> i64 {
        *self.now.lock().expect("mock clock lock poisoned")
    }
}
