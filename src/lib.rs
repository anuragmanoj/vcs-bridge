#![forbid(unsafe_code)]
//! Zero-dependency VCS bridge core behind a pluggable `VcsProvider` boundary.

pub mod app;
pub mod crypto;
pub mod error;
pub mod etag;
pub mod json;
pub mod pagination;
pub mod ratelimit;
pub mod types;

/// Current crate API version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::CRATE_VERSION;

    #[test]
    fn crate_version_is_non_empty() {
        assert!(!CRATE_VERSION.is_empty());
    }
}
