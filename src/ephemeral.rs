//! Short-lived state: pending email codes, WebAuthn ceremonies, step-up grants, DBSC challenges,
//! single-use nonces and the counts behind every attempt limit.
//!
//! It lives in an [`EphemeralStore`]. The default, [`MemoryEphemeral`], keeps it in the process:
//! it is lost on a restart and not seen by other instances. Several instances behind a load
//! balancer share one store instead: [`crate::SqliteStore`] implements it in the application's
//! database, and any shared key-value store (Redis, a SQL table) can, with six operations.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;

use crate::error::Result;

/// Where passgate keeps what lasts minutes: values that expire and are taken once, and hits
/// counted over a sliding window. Keys are namespaced by passgate (`code:…`, `stepup:…`,
/// `fail:pw:…`); values are opaque bytes. Every call gets the current time, so expiry follows
/// the service's [`crate::Clock`].
///
/// An implementation shared by several instances makes `take` and `put_new` atomic (one caller
/// gets the value; one caller keeps the key), as `GETDEL` and `SET NX` are in Redis, or a
/// `DELETE … RETURNING` and an `INSERT … ON CONFLICT` in SQL. `hit` may count a few concurrent
/// hits past `max`; nothing else relies on it being exact.
#[async_trait]
pub trait EphemeralStore: Send + Sync + 'static {
    /// Keep `value` under `key` until `expires_unix`, replacing what was there.
    async fn put(&self, key: &str, value: Vec<u8>, now_unix: i64, expires_unix: i64) -> Result<()>;

    /// Keep `value` under `key` until `expires_unix` only if no live value is there. Returns
    /// whether it was kept.
    async fn put_new(
        &self,
        key: &str,
        value: Vec<u8>,
        now_unix: i64,
        expires_unix: i64,
    ) -> Result<bool>;

    /// Remove the value under `key` and return it, if it has not expired.
    async fn take(&self, key: &str, now_unix: i64) -> Result<Option<Vec<u8>>>;

    /// How many hits `key` had in the last `window_secs` (later than `now_unix - window_secs`).
    async fn hits(&self, key: &str, now_unix: i64, window_secs: i64) -> Result<usize>;

    /// Count a hit for `key` at `now_unix` if it had fewer than `max` in the last `window_secs`.
    /// Returns whether it was counted. Hits older than the window can be forgotten.
    async fn hit(&self, key: &str, now_unix: i64, window_secs: i64, max: usize) -> Result<bool>;

    /// Forget the value and the hits under `key`.
    async fn clear(&self, key: &str) -> Result<()>;

    /// Give back one hit of `key`, the latest: an attempt is counted before its secret is
    /// checked, and a right one is given back. A store without it (the default does nothing)
    /// counts successful sign-ins towards the per-IP limit too.
    async fn unhit(&self, _key: &str) -> Result<()> {
        Ok(())
    }
}

#[async_trait]
impl<T: EphemeralStore + ?Sized> EphemeralStore for std::sync::Arc<T> {
    async fn put(&self, key: &str, value: Vec<u8>, now_unix: i64, expires_unix: i64) -> Result<()> {
        (**self).put(key, value, now_unix, expires_unix).await
    }
    async fn put_new(
        &self,
        key: &str,
        value: Vec<u8>,
        now_unix: i64,
        expires_unix: i64,
    ) -> Result<bool> {
        (**self).put_new(key, value, now_unix, expires_unix).await
    }
    async fn take(&self, key: &str, now_unix: i64) -> Result<Option<Vec<u8>>> {
        (**self).take(key, now_unix).await
    }
    async fn hits(&self, key: &str, now_unix: i64, window_secs: i64) -> Result<usize> {
        (**self).hits(key, now_unix, window_secs).await
    }
    async fn hit(&self, key: &str, now_unix: i64, window_secs: i64, max: usize) -> Result<bool> {
        (**self).hit(key, now_unix, window_secs, max).await
    }
    async fn clear(&self, key: &str) -> Result<()> {
        (**self).clear(key).await
    }
    async fn unhit(&self, key: &str) -> Result<()> {
        (**self).unhit(key).await
    }
}

/// The default [`EphemeralStore`]: in this process, lost on a restart.
#[derive(Default)]
pub struct MemoryEphemeral {
    inner: Mutex<MemoryState>,
}

#[derive(Default)]
struct MemoryState {
    values: HashMap<String, (Vec<u8>, i64)>,
    hits: HashMap<String, Vec<i64>>,
    /// Calls since expired entries were last swept.
    since_sweep: usize,
}

impl MemoryEphemeral {
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, MemoryState> {
        self.inner.lock().expect("ephemeral lock poisoned")
    }
}

impl MemoryState {
    /// Every 1024 writes, drop what has expired (hits older than a day are long past any window).
    fn sweep(&mut self, now_unix: i64) {
        self.since_sweep += 1;
        if self.since_sweep < 1024 {
            return;
        }
        self.since_sweep = 0;
        self.values.retain(|_, (_, exp)| now_unix < *exp);
        self.hits.retain(|_, list| {
            list.retain(|t| now_unix - *t < 86_400);
            !list.is_empty()
        });
    }
}

#[async_trait]
impl EphemeralStore for MemoryEphemeral {
    async fn put(&self, key: &str, value: Vec<u8>, now_unix: i64, expires_unix: i64) -> Result<()> {
        let mut st = self.state();
        st.sweep(now_unix);
        st.values.insert(key.to_string(), (value, expires_unix));
        Ok(())
    }

    async fn put_new(
        &self,
        key: &str,
        value: Vec<u8>,
        now_unix: i64,
        expires_unix: i64,
    ) -> Result<bool> {
        let mut st = self.state();
        st.sweep(now_unix);
        if st.values.get(key).is_some_and(|(_, exp)| now_unix < *exp) {
            return Ok(false);
        }
        st.values.insert(key.to_string(), (value, expires_unix));
        Ok(true)
    }

    async fn take(&self, key: &str, now_unix: i64) -> Result<Option<Vec<u8>>> {
        Ok(self
            .state()
            .values
            .remove(key)
            .filter(|(_, exp)| now_unix < *exp)
            .map(|(value, _)| value))
    }

    async fn hits(&self, key: &str, now_unix: i64, window_secs: i64) -> Result<usize> {
        let st = self.state();
        let cutoff = now_unix - window_secs;
        Ok(st
            .hits
            .get(key)
            .map_or(0, |list| list.iter().filter(|t| **t > cutoff).count()))
    }

    async fn hit(&self, key: &str, now_unix: i64, window_secs: i64, max: usize) -> Result<bool> {
        let mut st = self.state();
        st.sweep(now_unix);
        let cutoff = now_unix - window_secs;
        let list = st.hits.entry(key.to_string()).or_default();
        list.retain(|t| *t > cutoff);
        if list.len() >= max {
            return Ok(false);
        }
        list.push(now_unix);
        Ok(true)
    }

    async fn clear(&self, key: &str) -> Result<()> {
        let mut st = self.state();
        st.values.remove(key);
        st.hits.remove(key);
        Ok(())
    }

    async fn unhit(&self, key: &str) -> Result<()> {
        if let Some(list) = self.state().hits.get_mut(key) {
            list.pop();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn values_expire_and_are_taken_once_hits_slide() {
        let e = MemoryEphemeral::new();
        e.put("a", b"1".to_vec(), 0, 100).await.unwrap();
        assert!(!e.put_new("a", b"2".to_vec(), 50, 100).await.unwrap());
        assert_eq!(e.take("a", 50).await.unwrap(), Some(b"1".to_vec()));
        assert_eq!(e.take("a", 50).await.unwrap(), None);
        e.put("b", b"1".to_vec(), 0, 100).await.unwrap();
        assert_eq!(e.take("b", 100).await.unwrap(), None, "expired");
        assert!(
            e.put_new("b", b"2".to_vec(), 100, 200).await.unwrap(),
            "expired is free"
        );

        assert!(e.hit("h", 10, 60, 2).await.unwrap());
        assert!(e.hit("h", 20, 60, 2).await.unwrap());
        assert!(!e.hit("h", 30, 60, 2).await.unwrap());
        assert_eq!(e.hits("h", 30, 60).await.unwrap(), 2);
        assert_eq!(e.hits("h", 75, 60).await.unwrap(), 1, "the first slid out");
        assert!(e.hit("h", 75, 60, 2).await.unwrap());
        e.clear("h").await.unwrap();
        assert_eq!(e.hits("h", 75, 60).await.unwrap(), 0);
    }
}
