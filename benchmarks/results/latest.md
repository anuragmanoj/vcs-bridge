# Benchmark Results (`vcs-bridge`)

Exact parity verified: **True** (`webhook_checksum = a7f2476fdd9eaa63`).

| Workload | Rust CLI (ms) | Python stdlib (ms) | Speedup | Exact Parity |
|---|---:|---:|---:|:---:|
| 10,000 HMAC-SHA256 webhook verifications | 30.09 | 24.34 | 0.81x | True |
| 50,000 ETag + Link + rate-limit ops | 49.43 | 570.51 | 11.54x | True |
| **Total** | **79.52** | **594.85** | **7.48x** | **True** |

## Verified Counters
- `webhooks_verified`: `10000`
- `etag_304_hits`: `33291`
- `links_parsed`: `50000`
- `rl_proceed`: `50000`
- `rl_wait`: `0`
