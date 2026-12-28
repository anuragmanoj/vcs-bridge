# Benchmark Results (`vcs-bridge`)

Exact parity verified: **True** (`webhook_checksum = a7f2476fdd9eaa63`).

| Workload | Rust CLI (ms) | Python stdlib (ms) | Speedup | Exact Parity |
|---|---:|---:|---:|:---:|
| 10,000 HMAC-SHA256 webhook verifications | 28.02 | 24.54 | 0.88x | True |
| 50,000 ETag + Link + rate-limit ops | 50.32 | 572.58 | 11.38x | True |
| **Total** | **78.34** | **597.12** | **7.62x** | **True** |

## Verified Counters
- `webhooks_verified`: `10000`
- `etag_304_hits`: `33291`
- `links_parsed`: `50000`
- `rl_proceed`: `45000`
- `rl_wait`: `5000`
