# vcs-bridge

Zero-dependency Rust 2021 (`#![forbid(unsafe_code)]`) core for safe GitHub REST and App operations behind a pluggable `VcsProvider` trait boundary.

## Architecture
- **Domain & Scope Guard (`src/types.rs`, `src/error.rs`):** Validated `RepoId`, `IssueSpec`, `PullRequestSpec`, `RedactedToken` (`"[REDACTED]"` in `Debug`/`Display`), fail-closed `OwnerPolicy` allowlist/denylist, and `ScopedProvider<P: VcsProvider>`.
- **Webhook Crypto (`src/crypto.rs`):** Pure-`std` FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, constant-time `ct_eq`, `verify_github_webhook`, and bounded delivery-ID + digest `ReplayCache` verified against NIST and RFC 4231 vectors.
- **Conditional Caching & Safe Pagination (`src/etag.rs`, `src/pagination.rs`):** Bounded `EtagCache` (`max_entries`, `max_total_bytes`, `If-None-Match`/`If-Modified-Since`, `304 Not Modified` zero-quota hits) and origin-locked HTTPS-only RFC 8288 `Link` parser + cycle-safe `Paginator`.
- **Rate-Limit Governor (`src/ratelimit.rs`):** Primary reserve floor with per-admission quota reservation, out-of-order reset-window guard, `>= 1000 ms` secondary mutation spacing, concurrency cap, and deterministic capped exponential backoff.
- **GitHub App Auth (`src/app.rs`):** Pure-`std` RFC 4648 base64url encoder, strict `JwtClaims` builder (`iat = now - 60s` with checked subtraction, `exp - iat <= 600s`, ASCII-graphic `iss`), least-privilege `AppManifestSpec` JSON generator (HTTPS-only URLs), and bounded expiry-aware `InstallationTokenCache` (120s proactive refresh margin + fail-closed `OwnerPolicy`).
- **CLI & Python Adapter (`src/json.rs`, `src/main.rs`, `python/vcs_bridge.py`):** Bounded depth/size JSON codec, CLI (`verify-webhook`, `parse-link`, `plan-request`, `app-manifest`, `jwt-claims`, `bench`), and pure-stdlib Python transport adapter (`X-GitHub-Api-Version: 2022-11-28`, redirects disabled, ETag `304`, OpenSSL RS256 JWT signer, installation token expiry cache, offline mock transport).

## Parity Benchmark (`benchmarks/bench.py`)
Exact parity verified (`webhook_checksum = a7f2476fdd9eaa63`):

| Workload | Rust CLI (ms) | Python stdlib (ms) | Speedup |
|---|---:|---:|---:|
| 10,000 HMAC-SHA256 webhook verifications | 28.02 | 24.54 | 0.88x |
| 50,000 ETag + Link + rate-limit ops | 50.32 | 572.58 | 11.38x |

Full results: [`benchmarks/results/latest.md`](benchmarks/results/latest.md) and [`benchmarks/results/latest.json`](benchmarks/results/latest.json).

## Roadmap
See [`docs/FUTURE-KALKI-VCS.md`](docs/FUTURE-KALKI-VCS.md) for the long-term (not yet built) local-first Merkle-DAG + Setu P2P VCS direction.

## Verification
```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --release
python3 benchmarks/bench.py --verify
```
