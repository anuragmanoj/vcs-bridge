#!/usr/bin/env python3
"""Parity and performance benchmark: Rust CLI vs pure-Python stdlib baseline.

Compares 10,000 GitHub webhook HMAC-SHA256 sign/verify cycles and 50,000
ETag/Link/rate-limit operations, verifying exact computational parity.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import subprocess
import sys
import time
from collections import OrderedDict
from pathlib import Path
from urllib.parse import urlparse


def extract_https_origin(url: str) -> str:
    if not url or any(ord(c) < 0x21 or ord(c) >= 0x7F for c in url):
        raise ValueError("invalid URL characters")
    if not url.startswith("https://"):
        raise ValueError("only https:// permitted")
    parsed = urlparse(url)
    if not parsed.hostname or "@" in parsed.netloc:
        raise ValueError("invalid authority")
    port = parsed.port
    host = parsed.hostname.lower()
    if port is None or port == 443:
        return f"https://{host}"
    return f"https://{host}:{port}"


def parse_link_header_py(header: str, expected_origin: str) -> tuple[str | None, str | None]:
    expected = extract_https_origin(expected_origin)
    next_url: str | None = None
    last_url: str | None = None
    for raw in header.split(","):
        entry = raw.strip()
        if not entry.startswith("<"):
            continue
        end = entry.find(">")
        if end < 0:
            raise ValueError("unclosed <...>")
        url = entry[1:end].strip()
        params = entry[end + 1 :]
        rels: list[str] = []
        for param in params.split(";"):
            p = param.strip()
            if "=" not in p:
                continue
            k, v = p.split("=", 1)
            if k.strip().lower() == "rel":
                v = v.strip().strip('"')
                rels.extend(t.lower() for t in v.split())
        if "next" in rels or "last" in rels:
            actual = extract_https_origin(url)
            if actual != expected:
                raise ValueError(f"cross-origin link: {actual} != {expected}")
            if "next" in rels and next_url is None:
                next_url = url
            if "last" in rels and last_url is None:
                last_url = url
    return next_url, last_url


def run_python_baseline(webhooks: int, ops: int) -> dict[str, object]:
    t0 = time.perf_counter()
    webhooks_verified = 0
    webhook_checksum = 0

    for i in range(webhooks):
        secret = f"bench-secret-{i % 16}".encode("utf-8")
        body = f'{{"event":"push","seq":{i},"repo":"anuragmanoj/vcs-bridge"}}'.encode("utf-8")
        digest = hmac.new(secret, body, hashlib.sha256).digest()
        sig = "sha256=" + digest.hex()
        expected = hmac.new(secret, body, hashlib.sha256).digest()
        provided = bytes.fromhex(sig[7:])
        if hmac.compare_digest(provided, expected):
            webhooks_verified += 1
            webhook_checksum ^= int.from_bytes(expected[:8], "big")
    webhook_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    cache: OrderedDict[str, tuple[str, bytes]] = OrderedDict()
    max_entries = 128
    etag_304_hits = 0
    links_parsed = 0
    rl_proceed = 0
    rl_wait = 0
    last_mutation_ms: int | None = None
    mutation_spacing_ms = 1000

    for i in range(ops):
        page_key = f"/repos/anuragmanoj/vcs-bridge/issues?page={i % 64}"
        if i >= 64 and i % 3 != 0 and page_key in cache:
            cache.move_to_end(page_key)
            etag_304_hits += 1
        else:
            etag = f'W/"v-{i // 64}"'
            body = f'{{"page":{i % 64}}}'.encode("utf-8")
            if page_key in cache:
                cache.pop(page_key)
            while len(cache) >= max_entries:
                cache.popitem(last=False)
            cache[page_key] = (etag, body)

        next_page = (i % 99) + 2
        hdr = (
            f'<https://api.github.com/repos/anuragmanoj/vcs-bridge/issues?page={next_page}>; rel="next", '
            f'<https://api.github.com/repos/anuragmanoj/vcs-bridge/issues?page=100>; rel="last"'
        )
        nxt, lst = parse_link_header_py(hdr, "https://api.github.com")
        if nxt is not None and lst is not None:
            links_parsed += 1

        is_mutation = (i % 5) == 0
        now_ms = 1_000_000 + i * 150
        if is_mutation and last_mutation_ms is not None and now_ms < last_mutation_ms + mutation_spacing_ms:
            rl_wait += 1
        else:
            rl_proceed += 1
            if is_mutation:
                last_mutation_ms = now_ms

    ops_ms = (time.perf_counter() - t1) * 1000.0

    return {
        "webhooks_verified": webhooks_verified,
        "webhook_checksum": f"{webhook_checksum:016x}",
        "webhook_ms": round(webhook_ms, 3),
        "ops_total": ops,
        "etag_304_hits": etag_304_hits,
        "links_parsed": links_parsed,
        "rl_proceed": rl_proceed,
        "rl_wait": rl_wait,
        "ops_ms": round(ops_ms, 3),
    }


def run_rust_cli(repo_root: Path, webhooks: int, ops: int) -> dict[str, object]:
    proc = subprocess.run(
        [
            "cargo",
            "run",
            "--release",
            "--quiet",
            "--",
            "bench",
            "--webhooks",
            str(webhooks),
            "--ops",
            str(ops),
        ],
        cwd=str(repo_root),
        text=True,
        capture_output=True,
        check=True,
    )
    data = json.loads(proc.stdout.strip())
    data["webhook_ms"] = round(float(data["webhook_ms"]), 3)
    data["ops_ms"] = round(float(data["ops_ms"]), 3)
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description="vcs-bridge Rust vs pure-Python parity benchmark")
    parser.add_argument("--webhooks", type=int, default=10_000)
    parser.add_argument("--ops", type=int, default=50_000)
    parser.add_argument("--verify", action="store_true", help="Assert exact parity and exit non-zero on mismatch")
    parser.add_argument("--write-results", action="store_true", help="Save benchmarks/results/latest.{json,md}")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    rust_res = run_rust_cli(repo_root, args.webhooks, args.ops)
    py_res = run_python_baseline(args.webhooks, args.ops)

    webhook_fields = ["webhooks_verified", "webhook_checksum"]
    ops_fields = ["ops_total", "etag_304_hits", "links_parsed", "rl_proceed", "rl_wait"]
    webhook_mismatches = {
        k: {"rust": rust_res[k], "python": py_res[k]}
        for k in webhook_fields
        if rust_res[k] != py_res[k]
    }
    ops_mismatches = {
        k: {"rust": rust_res[k], "python": py_res[k]}
        for k in ops_fields
        if rust_res[k] != py_res[k]
    }
    mismatches = {**webhook_mismatches, **ops_mismatches}
    webhook_parity_ok = len(webhook_mismatches) == 0
    ops_parity_ok = len(ops_mismatches) == 0
    parity_ok = webhook_parity_ok and ops_parity_ok

    rust_total_ms = round(float(rust_res["webhook_ms"]) + float(rust_res["ops_ms"]), 3)
    py_total_ms = round(float(py_res["webhook_ms"]) + float(py_res["ops_ms"]), 3)
    webhook_speedup = round(float(py_res["webhook_ms"]) / max(float(rust_res["webhook_ms"]), 0.001), 2)
    ops_speedup = round(float(py_res["ops_ms"]) / max(float(rust_res["ops_ms"]), 0.001), 2)
    total_speedup = round(py_total_ms / max(rust_total_ms, 0.001), 2)

    report = {
        "webhooks": args.webhooks,
        "ops": args.ops,
        "parity_ok": parity_ok,
        "mismatches": mismatches,
        "rust": rust_res,
        "python": py_res,
        "speedup": {
            "webhook_x": webhook_speedup,
            "ops_x": ops_speedup,
            "total_x": total_speedup,
        },
    }

    if args.write_results:
        out_dir = repo_root / "benchmarks" / "results"
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "latest.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        md = f"""# Benchmark Results (`vcs-bridge`)

Exact parity verified: **{parity_ok}** (`webhook_checksum = {rust_res["webhook_checksum"]}`).

| Workload | Rust CLI (ms) | Python stdlib (ms) | Speedup | Exact Parity |
|---|---:|---:|---:|:---:|
| {args.webhooks:,} HMAC-SHA256 webhook verifications | {rust_res["webhook_ms"]:.2f} | {py_res["webhook_ms"]:.2f} | {webhook_speedup:.2f}x | {webhook_parity_ok} |
| {args.ops:,} ETag + Link + rate-limit ops | {rust_res["ops_ms"]:.2f} | {py_res["ops_ms"]:.2f} | {ops_speedup:.2f}x | {ops_parity_ok} |
| **Total** | **{rust_total_ms:.2f}** | **{py_total_ms:.2f}** | **{total_speedup:.2f}x** | **{parity_ok}** |

## Verified Counters
- `webhooks_verified`: `{rust_res["webhooks_verified"]}`
- `etag_304_hits`: `{rust_res["etag_304_hits"]}`
- `links_parsed`: `{rust_res["links_parsed"]}`
- `rl_proceed`: `{rust_res["rl_proceed"]}`
- `rl_wait`: `{rust_res["rl_wait"]}`
"""
        (out_dir / "latest.md").write_text(md, encoding="utf-8")

    print(json.dumps(report, indent=2))
    if args.verify and not parity_ok:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
