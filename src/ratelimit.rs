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
