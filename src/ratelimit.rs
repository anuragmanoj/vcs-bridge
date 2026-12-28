//! Primary and secondary GitHub REST rate-limit governor and deterministic retry scheduler.

use crate::error::{BridgeError, BridgeResult};

/// Minimum GitHub secondary rate-limit spacing between mutating requests (1000 ms).
pub const MIN_MUTATION_SPACING_MS: u64 = 1_000;

/// HTTP method classification for secondary rate-limit spacing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Head,
    Post,
    Patch,
    Put,
    Delete,
}

impl HttpMethod {
    /// Parses an HTTP method string (case-insensitive).
    pub fn parse(raw: &str) -> BridgeResult<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "GET" => Ok(Self::Get),
            "HEAD" => Ok(Self::Head),
            "POST" => Ok(Self::Post),
            "PATCH" => Ok(Self::Patch),
            "PUT" => Ok(Self::Put),
            "DELETE" => Ok(Self::Delete),
            other => Err(BridgeError::InvalidSpec(format!(
                "unsupported HTTP method '{other}'"
            ))),
        }
    }

    /// Returns `true` for mutating methods subject to GitHub secondary rate limits.
    pub fn is_mutation(self) -> bool {
        matches!(self, Self::Post | Self::Patch | Self::Put | Self::Delete)
    }
}

/// Parsed GitHub primary and retry-after rate-limit response headers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RateLimitHeaders {
    pub limit: Option<u32>,
    pub remaining: Option<u32>,
    pub reset_epoch_secs: Option<u64>,
    pub retry_after_secs: Option<u64>,
}

impl RateLimitHeaders {
    /// Extracts `x-ratelimit-limit`, `x-ratelimit-remaining`, `x-ratelimit-reset`,
    /// and `retry-after` from `(name, value)` pairs (case-insensitive names).
    pub fn parse<'a, I>(headers: I) -> Self
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut out = Self::default();
        for (name, value) in headers {
            let trimmed = value.trim();
            match name.trim().to_ascii_lowercase().as_str() {
                "x-ratelimit-limit" => {
                    if let Ok(v) = trimmed.parse::<u32>() {
                        out.limit = Some(v);
                    }
                }
                "x-ratelimit-remaining" => {
                    if let Ok(v) = trimmed.parse::<u32>() {
                        out.remaining = Some(v);
                    }
                }
                "x-ratelimit-reset" => {
                    if let Ok(v) = trimmed.parse::<u64>() {
                        out.reset_epoch_secs = Some(v);
                    }
                }
                "retry-after" => {
                    if let Ok(v) = trimmed.parse::<u64>() {
                        out.retry_after_secs = Some(v);
                    }
                }
                _ => {}
            }
        }
        out
    }
}

/// Configuration for `RateLimitGovernor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitConfig {
    /// Minimum remaining primary quota to preserve before waiting for reset.
    pub reserve_floor: u32,
    /// Minimum milliseconds between mutating requests (clamped to `>= 1000 ms`).
    pub mutation_spacing_ms: u64,
    /// Maximum simultaneous in-flight requests.
    pub max_concurrent: usize,
    /// Base delay for deterministic exponential backoff.
    pub base_backoff_ms: u64,
    /// Ceiling delay for deterministic exponential backoff.
    pub max_backoff_ms: u64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            reserve_floor: 100,
            mutation_spacing_ms: MIN_MUTATION_SPACING_MS,
            max_concurrent: 4,
            base_backoff_ms: 500,
            max_backoff_ms: 60_000,
        }
    }
}

/// Reason a request must wait before dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitReason {
    RetryAfter,
    PrimaryReserveFloor,
    SecondaryMutationSpacing,
    ConcurrencyCap,
}

/// Decision returned by `RateLimitGovernor::plan_request`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleDecision {
    /// Request may proceed immediately (caller must call `finish_request` on completion).
    Proceed,
    /// Request should wait `wait_ms` milliseconds before retrying.
    Wait { wait_ms: u64, reason: WaitReason },
}

/// Stateful GitHub REST rate-limit governor tracking primary quota, secondary
/// mutation spacing, `Retry-After` pauses, and concurrent in-flight slots.
#[derive(Debug, Clone)]
pub struct RateLimitGovernor {
    config: RateLimitConfig,
    primary_limit: Option<u32>,
    primary_remaining: Option<u32>,
    primary_reset_ms: Option<u64>,
    retry_after_until_ms: u64,
    last_mutation_ms: Option<u64>,
    in_flight: usize,
}

impl RateLimitGovernor {
    /// Creates a new governor after validating concurrency and spacing bounds.
    pub fn new(mut config: RateLimitConfig) -> BridgeResult<Self> {
        if config.max_concurrent == 0 {
            return Err(BridgeError::InvalidSpec(
                "max_concurrent must be greater than zero".to_string(),
            ));
        }
        if config.mutation_spacing_ms < MIN_MUTATION_SPACING_MS {
            config.mutation_spacing_ms = MIN_MUTATION_SPACING_MS;
        }
        if config.base_backoff_ms == 0 || config.max_backoff_ms < config.base_backoff_ms {
            return Err(BridgeError::InvalidSpec(
                "invalid backoff bounds: require 0 < base_backoff_ms <= max_backoff_ms".to_string(),
            ));
        }
        Ok(Self {
            config,
            primary_limit: None,
            primary_remaining: None,
            primary_reset_ms: None,
            retry_after_until_ms: 0,
            last_mutation_ms: None,
            in_flight: 0,
        })
    }

    /// Evaluates whether a request of `method` can be dispatched at `now_ms`.
    ///
    /// When `ScheduleDecision::Proceed` is returned, an in-flight slot is reserved
    /// (and mutation timestamp recorded for mutating methods).
    pub fn plan_request(&mut self, method: HttpMethod, now_ms: u64) -> ScheduleDecision {
        if now_ms < self.retry_after_until_ms {
            return ScheduleDecision::Wait {
                wait_ms: self.retry_after_until_ms - now_ms,
                reason: WaitReason::RetryAfter,
            };
        }

        if let (Some(rem), Some(reset_ms)) = (self.primary_remaining, self.primary_reset_ms) {
            if rem <= self.config.reserve_floor && now_ms < reset_ms {
                return ScheduleDecision::Wait {
                    wait_ms: reset_ms - now_ms,
                    reason: WaitReason::PrimaryReserveFloor,
                };
            }
        }

        if method.is_mutation() {
            if let Some(last_ms) = self.last_mutation_ms {
                let earliest = last_ms.saturating_add(self.config.mutation_spacing_ms);
                if now_ms < earliest {
                    return ScheduleDecision::Wait {
                        wait_ms: earliest - now_ms,
                        reason: WaitReason::SecondaryMutationSpacing,
                    };
                }
            }
        }

        if self.in_flight >= self.config.max_concurrent {
            return ScheduleDecision::Wait {
                wait_ms: self.config.base_backoff_ms,
                reason: WaitReason::ConcurrencyCap,
            };
        }

        self.in_flight += 1;
        if let (Some(rem), Some(reset_ms)) = (self.primary_remaining, self.primary_reset_ms) {
            if now_ms < reset_ms {
                self.primary_remaining = Some(rem.saturating_sub(1));
            }
        }
        if method.is_mutation() {
            self.last_mutation_ms = Some(now_ms);
        }
        ScheduleDecision::Proceed
    }

    /// Releases an in-flight request slot.
    pub fn finish_request(&mut self) {
        self.in_flight = self.in_flight.saturating_sub(1);
    }

    /// Updates primary and secondary rate-limit state from response headers.
    ///
    /// Ignores responses from older reset windows and retains the lowest remaining
    /// quota within the same reset window so out-of-order responses cannot restore
    /// exhausted budget.
    pub fn record_response_headers(&mut self, now_ms: u64, headers: RateLimitHeaders) {
        let incoming_reset_ms = headers.reset_epoch_secs.map(|s| s.saturating_mul(1_000));
        let stale_window = matches!(
            (self.primary_reset_ms, incoming_reset_ms),
            (Some(curr), Some(inc)) if inc < curr
        );

        if !stale_window {
            let newer_window = match (self.primary_reset_ms, incoming_reset_ms) {
                (Some(curr), Some(inc)) => inc > curr,
                (None, Some(_)) => true,
                _ => false,
            };

            if let Some(limit) = headers.limit {
                self.primary_limit = Some(limit);
            }
            if let Some(reset_ms) = incoming_reset_ms {
                self.primary_reset_ms = Some(reset_ms);
            }
            if let Some(remaining) = headers.remaining {
                self.primary_remaining = if newer_window {
                    Some(remaining)
                } else {
                    Some(match self.primary_remaining {
                        Some(curr) => curr.min(remaining),
                        None => remaining,
                    })
                };
            }
        }

        if let Some(retry_secs) = headers.retry_after_secs {
            let until = now_ms.saturating_add(retry_secs.saturating_mul(1_000));
            if until > self.retry_after_until_ms {
                self.retry_after_until_ms = until;
            }
        }
    }

    /// Computes deterministic capped exponential backoff with up to 25% deterministic jitter.
    pub fn deterministic_backoff_ms(&self, attempt: u32, seed: u64) -> u64 {
        deterministic_backoff_ms(
            attempt,
            self.config.base_backoff_ms,
            self.config.max_backoff_ms,
            seed,
        )
    }

    /// Returns the number of currently active in-flight requests.
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// Returns the active governor configuration.
    pub fn config(&self) -> RateLimitConfig {
        self.config
    }
}

/// Deterministic capped exponential backoff (`base * 2^attempt`, capped at `max_ms`,
/// plus a deterministic `[0, 25%]` jitter derived from `(seed, attempt)`).
pub fn deterministic_backoff_ms(attempt: u32, base_ms: u64, max_ms: u64, seed: u64) -> u64 {
    let factor = 1u64.checked_shl(attempt).unwrap_or(u64::MAX);
    let exp = base_ms.saturating_mul(factor).min(max_ms);
    let jitter_span = exp / 4;
    if jitter_span == 0 {
        return exp;
    }
    let mut x = seed ^ ((attempt as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    let jitter = x % (jitter_span + 1);
    exp.saturating_add(jitter).min(max_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_case_insensitive_rate_limit_headers() {
        let parsed = RateLimitHeaders::parse([
            ("X-RateLimit-Limit", "5000"),
            ("x-ratelimit-remaining", "42"),
            ("X-RateLimit-Reset", "1800000000"),
            ("Retry-After", "15"),
        ]);
        assert_eq!(parsed.limit, Some(5000));
        assert_eq!(parsed.remaining, Some(42));
        assert_eq!(parsed.reset_epoch_secs, Some(1_800_000_000));
        assert_eq!(parsed.retry_after_secs, Some(15));
    }

    #[test]
    fn enforces_primary_reserve_floor_and_retry_after() {
        let mut gov = RateLimitGovernor::new(RateLimitConfig {
            reserve_floor: 50,
            ..RateLimitConfig::default()
        })
        .unwrap();

        gov.record_response_headers(
            10_000,
            RateLimitHeaders {
                limit: Some(5000),
                remaining: Some(50),
                reset_epoch_secs: Some(25),
                retry_after_secs: None,
            },
        );

        assert_eq!(
            gov.plan_request(HttpMethod::Get, 10_000),
            ScheduleDecision::Wait {
                wait_ms: 15_000,
                reason: WaitReason::PrimaryReserveFloor,
            }
        );

        // Once reset passes, request proceeds.
        assert_eq!(
            gov.plan_request(HttpMethod::Get, 25_000),
            ScheduleDecision::Proceed
        );
        gov.finish_request();

        // Retry-After takes precedence.
        gov.record_response_headers(
            26_000,
            RateLimitHeaders {
                retry_after_secs: Some(30),
                ..RateLimitHeaders::default()
            },
        );
        assert_eq!(
            gov.plan_request(HttpMethod::Get, 27_000),
            ScheduleDecision::Wait {
                wait_ms: 29_000,
                reason: WaitReason::RetryAfter,
            }
        );
    }

    #[test]
    fn enforces_secondary_mutation_spacing_and_concurrency_cap() {
        let mut gov = RateLimitGovernor::new(RateLimitConfig {
            mutation_spacing_ms: 200, // clamped up to >= 1000 ms
            max_concurrent: 2,
            ..RateLimitConfig::default()
        })
        .unwrap();
        assert_eq!(gov.config().mutation_spacing_ms, MIN_MUTATION_SPACING_MS);

        assert_eq!(
            gov.plan_request(HttpMethod::Post, 5_000),
            ScheduleDecision::Proceed
        );
        assert_eq!(
            gov.plan_request(HttpMethod::Patch, 5_400),
            ScheduleDecision::Wait {
                wait_ms: 600,
                reason: WaitReason::SecondaryMutationSpacing,
            }
        );

        // GET is not blocked by mutation spacing.
        assert_eq!(
            gov.plan_request(HttpMethod::Get, 5_400),
            ScheduleDecision::Proceed
        );
        assert_eq!(gov.in_flight(), 2);

        // 3rd concurrent request hits concurrency cap.
        assert_eq!(
            gov.plan_request(HttpMethod::Get, 5_450),
            ScheduleDecision::Wait {
                wait_ms: 500,
                reason: WaitReason::ConcurrencyCap,
            }
        );

        gov.finish_request();
        assert_eq!(
            gov.plan_request(HttpMethod::Delete, 6_000),
            ScheduleDecision::Proceed
        );
    }

    #[test]
    fn deterministic_backoff_is_repeatable_and_bounded() {
        let a1 = deterministic_backoff_ms(0, 500, 10_000, 42);
        let a2 = deterministic_backoff_ms(0, 500, 10_000, 42);
        assert_eq!(a1, a2);
        assert!((500..=625).contains(&a1));

        let capped = deterministic_backoff_ms(20, 500, 10_000, 42);
        assert_eq!(capped, 10_000);
    }

    #[test]
    fn concurrent_admissions_reserve_primary_quota_and_ignore_out_of_order_headers() {
        let mut gov = RateLimitGovernor::new(RateLimitConfig {
            reserve_floor: 100,
            max_concurrent: 4,
            ..RateLimitConfig::default()
        })
        .unwrap();

        gov.record_response_headers(
            1_000,
            RateLimitHeaders {
                limit: Some(5000),
                remaining: Some(101),
                reset_epoch_secs: Some(60),
                retry_after_secs: None,
            },
        );

        // First request consumes the 101st unit; second concurrent request hits reserve floor.
        assert_eq!(
            gov.plan_request(HttpMethod::Get, 1_000),
            ScheduleDecision::Proceed
        );
        assert_eq!(
            gov.plan_request(HttpMethod::Get, 1_000),
            ScheduleDecision::Wait {
                wait_ms: 59_000,
                reason: WaitReason::PrimaryReserveFloor,
            }
        );

        // Out-of-order response from the same window with higher remaining cannot restore quota.
        gov.record_response_headers(
            1_100,
            RateLimitHeaders {
                remaining: Some(150),
                reset_epoch_secs: Some(60),
                ..RateLimitHeaders::default()
            },
        );
        assert_eq!(
            gov.plan_request(HttpMethod::Get, 1_100),
            ScheduleDecision::Wait {
                wait_ms: 58_900,
                reason: WaitReason::PrimaryReserveFloor,
            }
        );

        // Older reset window is ignored completely.
        gov.record_response_headers(
            1_200,
            RateLimitHeaders {
                remaining: Some(4999),
                reset_epoch_secs: Some(30),
                ..RateLimitHeaders::default()
            },
        );
        assert_eq!(
            gov.plan_request(HttpMethod::Get, 1_200),
            ScheduleDecision::Wait {
                wait_ms: 58_800,
                reason: WaitReason::PrimaryReserveFloor,
            }
        );
    }

    #[test]
    fn backoff_scales_past_attempt_30_with_large_ceilings() {
        let big_cap = 1u64 << 40;
        let b31 = deterministic_backoff_ms(31, 1, big_cap, 7);
        assert!(b31 >= (1u64 << 31));
        assert!(b31 <= big_cap);
        assert_eq!(deterministic_backoff_ms(64, 1, big_cap, 7), big_cap);
    }
}
