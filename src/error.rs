//! Structured error types for `vcs-bridge`.

use std::fmt;

/// Convenience result alias for `vcs-bridge` operations.
pub type BridgeResult<T> = Result<T, BridgeError>;

/// Errors returned by domain validation, crypto verification, caching, pagination,
/// rate-limit scheduling, JSON parsing, and VCS provider implementations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeError {
    /// Repository identifier is malformed or violates naming constraints.
    InvalidRepoId(String),
    /// Repository owner is rejected by the active fail-closed `OwnerPolicy`.
    OwnerDenied { owner: String, reason: String },
    /// Secret token is empty or contains disallowed control characters.
    InvalidToken(String),
    /// Input specification (issue or PR fields) is invalid.
    InvalidSpec(String),
    /// Webhook signature is missing, malformed, or does not match.
    InvalidSignature(String),
    /// Webhook delivery ID was already processed within the replay window.
    ReplayDetected(String),
    /// RFC 8288 `Link` header is malformed or uses a disallowed scheme.
    InvalidLinkHeader(String),
    /// Pagination link points to a different origin than the authorized API host.
    CrossOriginLink { expected: String, actual: String },
    /// Pagination exceeded the configured maximum page cap.
    PaginationLimitExceeded(usize),
    /// Pagination encountered a previously visited URL.
    PaginationCycleDetected(String),
    /// Request was blocked by primary or secondary rate limits.
    RateLimitExceeded { retry_after_ms: u64 },
    /// JSON input exceeded size/depth bounds or contained syntax errors.
    JsonError(String),
    /// Underlying VCS provider returned an error.
    ProviderError(String),
}

impl fmt::Display for BridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRepoId(msg) => write!(f, "invalid repository id: {msg}"),
            Self::OwnerDenied { owner, reason } => {
                write!(f, "owner '{owner}' denied by policy: {reason}")
            }
            Self::InvalidToken(msg) => write!(f, "invalid secret token: {msg}"),
            Self::InvalidSpec(msg) => write!(f, "invalid specification: {msg}"),
            Self::InvalidSignature(msg) => write!(f, "invalid webhook signature: {msg}"),
            Self::ReplayDetected(id) => write!(f, "duplicate webhook delivery detected: {id}"),
            Self::InvalidLinkHeader(msg) => write!(f, "invalid Link header: {msg}"),
            Self::CrossOriginLink { expected, actual } => {
                write!(
                    f,
                    "cross-origin Link rejected: expected '{expected}', got '{actual}'"
                )
            }
            Self::PaginationLimitExceeded(cap) => {
                write!(f, "pagination exceeded maximum page cap of {cap}")
            }
            Self::PaginationCycleDetected(url) => {
                write!(f, "pagination cycle detected at '{url}'")
            }
            Self::RateLimitExceeded { retry_after_ms } => {
                write!(f, "rate limit exceeded; retry after {retry_after_ms} ms")
            }
            Self::JsonError(msg) => write!(f, "json error: {msg}"),
            Self::ProviderError(msg) => write!(f, "provider error: {msg}"),
        }
    }
}

impl std::error::Error for BridgeError {}
