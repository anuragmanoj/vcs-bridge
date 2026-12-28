# Future Roadmap: Local-First Merkle-DAG & Setu P2P VCS

> **Status: Long-term goal — NOT built today.**
> This document records a future architectural direction. Everything shipped in `vcs-bridge` today is strictly the GitHub REST/App best-practices core behind the `VcsProvider` trait.

## What Is Built Today
- A zero-dependency Rust 2021 (`#![forbid(unsafe_code)]`) core (`src/types.rs`, `src/crypto.rs`, `src/etag.rs`, `src/pagination.rs`, `src/ratelimit.rs`, `src/json.rs`).
- A transport-agnostic `VcsProvider` trait with fail-closed `OwnerPolicy` and `RedactedToken`.
- A pure-stdlib Python transport adapter (`python/vcs_bridge.py`) targeting GitHub REST API `2022-11-28`.

## Why `VcsProvider` Exists
Today, software collaboration relies on hosted VCS providers such as GitHub. By isolating all repository, issue, and pull-request operations behind `VcsProvider`, callers depend only on domain invariants (content integrity, scope guards, conditional sync, rate-limit safety) rather than a single hosted vendor's wire format.

## Long-Term Vision (Not Yet Built)
In Kalki's longer-term roadmap, a person's code and review history should live on their own devices first, work offline without an internet connection, and sync directly between their devices or chosen collaborators over Setu (Kalki's private network):

1. **Content-Addressed Merkle-DAG Storage:** Commits, trees, blobs, issues, and review threads stored as cryptographically hashed immutable objects on local devices (using standard reviewed cryptography such as SHA-256 and Ed25519).
2. **Offline-First Branches & Reviews:** Opening an issue, reviewing a patch, or merging a branch works locally on a laptop or phone with the internet off, syncing deterministically when connectivity returns.
3. **Peer-to-Peer Sync over Setu:** Authorized peers exchange missing Merkle-DAG objects directly over encrypted Setu links, without requiring a central server to hold private repositories.
4. **Bridged Interoperability:** `vcs-bridge` can act as a bidirectional adapter between a future local Merkle-DAG `VcsProvider` and public GitHub repositories when a contributor chooses to publish open-source work.

## Honesty Boundary
None of the local-first Merkle-DAG storage engine, Ed25519 patch-signing protocol, or Setu P2P object sync described in the vision section is implemented in this repository. They are documented here solely to keep today's `VcsProvider` boundary clean and extensible.
