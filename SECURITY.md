# Security Policy

## Core Security Invariants
- **Memory safety:** `#![forbid(unsafe_code)]` is enforced across the entire crate and binary.
- **Credential redaction:** `RedactedToken` always renders as `"[REDACTED]"` in `Debug` and `Display` output.
- **Fail-closed scope:** `OwnerPolicy` denies repositories unless the owner is explicitly allowed and not denied.
- **Webhook integrity:** GitHub webhook signatures (`X-Hub-Signature-256`) are verified using pure-`std` HMAC-SHA256 and constant-time byte comparison, backed by a bounded delivery-ID replay cache.
- **Pagination safety:** RFC 8288 `Link` headers must use `https://` and match the exact expected origin (scheme, host, and port) before following, preventing bearer token leakage to third-party hosts.
- **Bounded parsing:** JSON parsing enforces strict nesting-depth and input-size limits to defend against stack exhaustion and memory amplification.

## Reporting a Vulnerability
Please open a private security advisory on GitHub rather than filing a public issue. Do not include live tokens or private repository data in reports.
