//! Rate limiting with a "token bucket" per key (for example per IP address).
//!
//! Each key owns a bucket that holds at most `capacity` tokens. One call costs
//! one token. Tokens come back slowly, one every `per_token`. A burst of calls
//! is allowed until the bucket is empty; then calls are refused until a token
//! is back. The state lives in memory: it is lost when the server restarts and
//! is not shared between several servers (enough for this project).

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

struct Bucket {
    tokens: f64,
    last_seen: Instant,
}

pub struct RateLimiter<K> {
    capacity: f64,
    per_token: Duration,
    /// Hard limit on the number of keys kept in memory (see `check_at`).
    max_keys: usize,
    buckets: Mutex<HashMap<K, Bucket>>,
}

impl<K: Hash + Eq + Clone> RateLimiter<K> {
    /// `capacity`: burst size. `per_token`: time to get one token back.
    pub fn new(capacity: u32, per_token: Duration, max_keys: usize) -> Self {
        Self {
            capacity: f64::from(capacity),
            per_token,
            max_keys,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// `true` if this call is allowed (and costs one token), `false` if the
    /// key must wait.
    pub fn check(&self, key: &K) -> bool {
        self.check_at(key, Instant::now())
    }

    /// Same as `check` with the time given: tests can move the clock.
    fn check_at(&self, key: &K, now: Instant) -> bool {
        // A panic in another thread must not disable the limiter: take the
        // data back even if the mutex is "poisoned".
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);

        if !buckets.contains_key(key) && buckets.len() >= self.max_keys {
            // Memory protection: an attacker using millions of addresses must
            // not fill the memory. First drop the buckets that are full again
            // (a key with a full bucket is the same as an unknown key).
            buckets.retain(|_, b| self.refilled(b, now) < self.capacity);
            if buckets.len() >= self.max_keys {
                // Still full of active keys: refuse the new key (fail closed).
                return false;
            }
        }

        let bucket = buckets.entry(key.clone()).or_insert(Bucket {
            tokens: self.capacity,
            last_seen: now,
        });
        bucket.tokens = self.refilled(bucket, now);
        bucket.last_seen = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Tokens the bucket would hold at `now`, never more than `capacity`.
    fn refilled(&self, bucket: &Bucket, now: Instant) -> f64 {
        let elapsed = now.saturating_duration_since(bucket.last_seen);
        let gained = elapsed.as_secs_f64() / self.per_token.as_secs_f64();
        (bucket.tokens + gained).min(self.capacity)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    fn limiter(capacity: u32) -> RateLimiter<&'static str> {
        RateLimiter::new(capacity, MINUTE, 100)
    }

    #[test]
    fn allows_a_burst_then_refuses() {
        let l = limiter(3);
        let t = Instant::now();
        assert!(l.check_at(&"a", t));
        assert!(l.check_at(&"a", t));
        assert!(l.check_at(&"a", t));
        assert!(!l.check_at(&"a", t));
    }

    #[test]
    fn check_uses_the_real_clock() {
        let l = limiter(1);
        assert!(l.check(&"a"));
        assert!(!l.check(&"a"));
    }

    #[test]
    fn a_token_comes_back_after_the_delay() {
        let l = limiter(1);
        let t = Instant::now();
        assert!(l.check_at(&"a", t));
        assert!(!l.check_at(&"a", t + MINUTE / 2));
        assert!(l.check_at(&"a", t + MINUTE));
        assert!(!l.check_at(&"a", t + MINUTE));
    }

    #[test]
    fn keys_do_not_share_their_tokens() {
        let l = limiter(1);
        let t = Instant::now();
        assert!(l.check_at(&"a", t));
        assert!(!l.check_at(&"a", t));
        assert!(l.check_at(&"b", t));
    }

    #[test]
    fn a_long_pause_does_not_store_more_than_the_capacity() {
        let l = limiter(2);
        let t = Instant::now();
        assert!(l.check_at(&"a", t));
        let later = t + MINUTE * 1000;
        assert!(l.check_at(&"a", later));
        assert!(l.check_at(&"a", later));
        assert!(!l.check_at(&"a", later));
    }

    #[test]
    fn new_keys_are_refused_when_the_table_is_full_of_active_keys() {
        let l = RateLimiter::new(1, MINUTE, 2);
        let t = Instant::now();
        assert!(l.check_at(&"a", t));
        assert!(l.check_at(&"b", t));
        // "a" and "b" are empty (active): no room for "c".
        assert!(!l.check_at(&"c", t));
        // A known key is still handled normally.
        assert!(!l.check_at(&"a", t));
    }

    #[test]
    fn idle_keys_are_forgotten_to_make_room() {
        let l = RateLimiter::new(1, MINUTE, 2);
        let t = Instant::now();
        assert!(l.check_at(&"a", t));
        assert!(l.check_at(&"b", t));
        // A minute later "a" and "b" are full again, so they can be dropped.
        assert!(l.check_at(&"c", t + MINUTE));
        assert!(l.buckets.lock().unwrap().len() <= 2);
    }
}
