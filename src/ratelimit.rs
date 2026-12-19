//! Global request rate limiter.
//!
//! v5 only throttled the first request of each parameter, so `-rl 50` could
//! easily send ~850 requests/second once the per-character probes were counted.
//! Every request now passes through this limiter.

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Token bucket with reservations: each caller is told exactly when its turn is,
/// so no lock is held while waiting and callers are served in arrival order.
pub struct RateLimiter {
    /// Minimum spacing between two requests.
    interval: Duration,
    /// Up to this many requests may go out back-to-back after an idle period.
    burst: u32,
    /// Start time reserved for the most recently admitted request.
    next_free: Mutex<Instant>,
}

const SLEEP_THRESHOLD: Duration = Duration::from_millis(2);

impl RateLimiter {
    /// `requests_per_second` <= 0 disables limiting.
    pub fn new(requests_per_second: f64) -> Self {
        if !requests_per_second.is_finite() || requests_per_second <= 0.0 {
            return RateLimiter { interval: Duration::ZERO, burst: u32::MAX, next_free: Mutex::new(Instant::now()) };
        }
        // A rate so small that its interval does not fit a Duration is held to one request an hour at the slowest.
        let interval = Duration::from_secs_f64((1.0 / requests_per_second).min(3600.0));
        // Like v5's bucket: capacity equals the rate, so a burst of `rate` goes out at once.
        let burst = requests_per_second.ceil().max(1.0) as u32;
        // The bucket starts full, as v5's did: the first `burst` requests are due immediately.
        let next_free = Instant::now().checked_sub(interval * (burst - 1)).unwrap_or_else(Instant::now);
        RateLimiter { interval, burst, next_free: Mutex::new(next_free) }
    }

    pub fn is_unlimited(&self) -> bool {
        self.interval.is_zero()
    }

    /// Reserves a slot and returns the instant until which the caller must wait.
    fn reserve(&self) -> Option<Instant> {
        if self.interval.is_zero() {
            return None;
        }
        let mut next_free = self.next_free.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        // Allow `burst` requests that are already due; idle time never earns more than that.
        let earliest = (*next_free).max(now.checked_sub(self.interval * self.burst.saturating_sub(1)).unwrap_or(now));
        *next_free = earliest + self.interval;
        Some(earliest)
    }

    /// Waits until this caller's turn. Falls through immediately when unlimited.
    pub async fn acquire(&self) {
        let Some(until) = self.reserve() else { return };
        let now = Instant::now();
        if until <= now {
            return;
        }
        if until - now >= SLEEP_THRESHOLD {
            tokio::time::sleep(until - now).await;
            return;
        }
        // Very short waits: sleeping would round them up to a millisecond and
        // cap the achievable rate at ~1000/s per worker, so yield until due instead.
        let mut yielded = 0u32;
        while Instant::now() < until {
            if yielded < 64 {
                yielded += 1;
                tokio::task::yield_now().await;
            } else {
                std::hint::spin_loop();
            }
        }
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unlimited_is_immediate() {
        let l = RateLimiter::new(0.0);
        assert!(l.is_unlimited());
        let start = Instant::now();
        for _ in 0..1000 {
            l.acquire().await;
        }
        assert!(start.elapsed() < Duration::from_millis(200));
    }

    #[test]
    fn reservations_space_requests_evenly_after_the_burst() {
        let l = RateLimiter::new(100.0); // 10ms interval, burst 100
        let start = Instant::now();
        let mut slots = Vec::new();
        for _ in 0..130 {
            slots.push(l.reserve().expect("limited"));
        }
        // The first 100 are due immediately; the rest are 10ms apart.
        let due_now = slots.iter().filter(|t| **t <= start + Duration::from_millis(1)).count();
        assert_eq!(due_now, 100, "burst capacity");
        let gaps: Vec<Duration> = slots[101..].iter().zip(&slots[100..]).map(|(a, b)| *a - *b).collect();
        assert!(gaps.iter().all(|g| *g == Duration::from_millis(10)), "gaps {gaps:?}");
    }

    #[test]
    fn an_absurd_rate_never_panics() {
        // Too small for its interval to be a Duration: held to one request an hour.
        let slow = RateLimiter::new(1e-300);
        assert_eq!(slow.interval, Duration::from_secs(3600));
        assert_eq!(RateLimiter::new(1e-9).interval, Duration::from_secs(3600));
        assert_eq!(RateLimiter::new(3600.0).interval, Duration::from_secs_f64(1.0 / 3600.0));
        // Too large for its interval to be anything but zero.
        assert_eq!(RateLimiter::new(1e300).interval, Duration::ZERO);
        assert_eq!(RateLimiter::new(f64::NAN).interval, Duration::ZERO);
    }

    #[test]
    fn burst_equals_rate_but_at_least_one() {
        assert_eq!(RateLimiter::new(1.0).burst, 1);
        assert_eq!(RateLimiter::new(0.5).burst, 1);
        assert_eq!(RateLimiter::new(50.0).burst, 50);
        assert_eq!(RateLimiter::new(7.3).burst, 8);
    }

    #[tokio::test]
    async fn steady_state_matches_the_configured_rate() {
        let l = RateLimiter::new(200.0); // 5ms interval
        let start = Instant::now();
        // 200 burst + 100 spaced: expect ~100 * 5ms = 500ms.
        for _ in 0..300 {
            l.acquire().await;
        }
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_millis(470), "too fast: {elapsed:?}");
        assert!(elapsed <= Duration::from_millis(900), "too slow: {elapsed:?}");
    }

    #[tokio::test]
    async fn idle_time_refills_but_never_exceeds_the_burst() {
        let l = RateLimiter::new(50.0);
        for _ in 0..50 {
            l.acquire().await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await; // 10 tokens' worth
        let start = Instant::now();
        for _ in 0..10 {
            l.acquire().await;
        }
        assert!(start.elapsed() < Duration::from_millis(20), "refilled tokens were not available");
        let before = Instant::now();
        l.acquire().await;
        assert!(before.elapsed() >= Duration::from_millis(15), "11th request should wait");
    }
}
