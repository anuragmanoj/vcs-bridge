# vcs-bridge

Zero-dependency Rust 2021 (`#![forbid(unsafe_code)]`) core for safe GitHub REST and App operations behind a pluggable `VcsProvider` trait boundary.

## Goals
- Pluggable `VcsProvider` trait with strict domain types, redacted tokens, and fail-closed owner policies.
- Pure-`std` FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, constant-time webhook signature verification, and bounded delivery replay protection.
- Bounded conditional ETag (`If-None-Match` / `304 Not Modified`) caching and origin-locked RFC 8288 `Link` pagination.
- Primary and secondary GitHub REST rate-limit governance with deterministic backoff.
- Zero-dependency JSON CLI, Python stdlib transport adapter, and parity benchmark suite.

## Verification
```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --release
```
