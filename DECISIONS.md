# Architecture Decision Records

## ADR-001: Pluggable `VcsProvider` Trait Boundary
- **Status:** Accepted
- **Date:** 2026-12-28
- **Summary:** Isolate GitHub REST/App specifics behind a transport-agnostic `VcsProvider` trait and explicit domain types (`RepoId`, `IssueSpec`, `PullRequestSpec`).
- **Rationale:** Decoupling domain invariants (scope guards, webhook integrity, conditional caching, rate-limit governance) from HTTP transport allows deterministic offline testing and clean future support for alternate VCS backends.
- **Alternatives Considered:** Coupling directly to a single HTTP client crate or hardcoding GitHub endpoints across callers.

## ADR-002: Zero-Dependency Pure-`std` Rust 2021 with `#![forbid(unsafe_code)]`
- **Status:** Accepted
- **Date:** 2026-12-28
- **Summary:** Implement SHA-256, HMAC-SHA256, constant-time comparison, RFC 8288 `Link` parsing, ETag caching, rate-limit scheduling, and bounded JSON serialization using only the Rust standard library.
- **Rationale:** Eliminates supply-chain risk, guarantees reproducible offline builds, and keeps the core audit surface small and memory-safe.
- **Alternatives Considered:** Pulling in `ring`, `serde_json`, `reqwest`, and `http` crates.

## ADR-003: Fail-Closed Security Defaults
- **Status:** Accepted
- **Date:** 2026-12-28
- **Summary:** Redact tokens in `Debug` and `Display`, enforce fail-closed owner allowlists/denylists, verify webhook HMAC signatures in constant time with bounded replay protection, and reject non-HTTPS or cross-origin pagination links.
- **Rationale:** Prevents accidental credential leakage, unauthorized cross-owner mutations, timing side channels, and SSRF/token-exfiltration via malicious `Link` headers.
- **Alternatives Considered:** Best-effort logging filters or trusting `Link` header URLs verbatim.
