//! 每主体固定窗口限流（内存态，V1 单实例）。
//!
//! - General：每主体每 60s 窗口 `general_per_min` 次（默认 120）；
//! - Issue：每主体每 3600s 窗口 `issue_per_hour` 次（默认 10，D-15 §6）。
//!
//! 固定窗口是 V1 简化实现：窗口边界允许 2× 突发，用于防御性限流足够；
//! 精确配额治理（滑动窗口/分布式）属后续增量。

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateKind {
    General,
    Issue,
}

impl RateKind {
    fn window(self) -> Duration {
        match self {
            RateKind::General => Duration::from_secs(60),
            RateKind::Issue => Duration::from_secs(3600),
        }
    }

    fn limit(self, general_per_min: u32, issue_per_hour: u32) -> u32 {
        match self {
            RateKind::General => general_per_min,
            RateKind::Issue => issue_per_hour,
        }
    }
}

#[derive(Default)]
struct Buckets {
    general: HashMap<String, (Instant, u32)>,
    issue: HashMap<String, (Instant, u32)>,
}

pub struct RateLimiter {
    inner: Mutex<Buckets>,
    general_per_min: u32,
    issue_per_hour: u32,
}

/// `Ok(())` 放行；`Err(retry_after_seconds)` 限流（调用方回 429 + Retry-After）。
pub type RateCheck = Result<(), u64>;

impl RateLimiter {
    pub fn new(general_per_min: u32, issue_per_hour: u32) -> Self {
        Self {
            inner: Mutex::new(Buckets::default()),
            general_per_min,
            issue_per_hour,
        }
    }

    pub fn check(&self, subject: &str, kind: RateKind) -> RateCheck {
        let limit = kind.limit(self.general_per_min, self.issue_per_hour);
        let window = kind.window();
        let now = Instant::now();
        let mut buckets = self.inner.lock().expect("rate limiter mutex poisoned");
        let table = match kind {
            RateKind::General => &mut buckets.general,
            RateKind::Issue => &mut buckets.issue,
        };
        let entry = table.entry(subject.to_owned()).or_insert((now, 0));
        let (window_start, count) = *entry;
        if now.duration_since(window_start) >= window {
            *entry = (now, 1);
            return Ok(());
        }
        if count >= limit {
            let elapsed = now.duration_since(window_start).as_secs();
            let retry_after = window.as_secs().saturating_sub(elapsed).max(1);
            return Err(retry_after);
        }
        entry.1 += 1;
        Ok(())
    }
}
