//! Bounded conditional ETag / `If-None-Match` cache with `304 Not Modified` handling.

use std::collections::{HashMap, VecDeque};

use crate::error::{BridgeError, BridgeResult};

/// Cached HTTP response body and conditional validators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedResponse {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub body: Vec<u8>,
}

/// Result of feeding an HTTP response through `EtagCache`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheOutcome {
    /// Server returned `304 Not Modified`; cached body reused at zero quota cost.
    NotModifiedHit { body: Vec<u8>, quota_saved: bool },
    /// Fresh response stored in cache.
    Stored { body: Vec<u8> },
    /// Response exceeded cache byte budget or lacked cacheable status/validators.
    Bypassed { body: Vec<u8> },
}

/// Snapshot of cache occupancy and hit-ratio counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EtagCacheStats {
    pub entries: usize,
    pub total_bytes: usize,
    pub hits_304: u64,
    pub misses: u64,
    pub evictions: u64,
}

impl EtagCacheStats {
    /// Returns the fraction of lookups resolved via `304 Not Modified` in `[0.0, 1.0]`.
    pub fn hit_ratio(&self) -> f64 {
        let total = self.hits_304 as f64 + self.misses as f64;
        if total == 0.0 {
            0.0
        } else {
            self.hits_304 as f64 / total
        }
    }
}

/// Bounded LRU-ish (recency-ordered) conditional response cache.
#[derive(Debug, Clone)]
pub struct EtagCache {
    max_entries: usize,
    max_total_bytes: usize,
    total_bytes: usize,
    entries: HashMap<String, CachedResponse>,
    order: VecDeque<String>,
    hits_304: u64,
    misses: u64,
    evictions: u64,
}

impl EtagCache {
    /// Creates a bounded ETag cache enforcing both entry count and total byte caps.
    pub fn new(max_entries: usize, max_total_bytes: usize) -> BridgeResult<Self> {
        if max_entries == 0 || max_total_bytes == 0 {
            return Err(BridgeError::InvalidSpec(
                "EtagCache max_entries and max_total_bytes must be greater than zero".to_string(),
            ));
        }
        Ok(Self {
            max_entries,
            max_total_bytes,
            total_bytes: 0,
            entries: HashMap::new(),
            order: VecDeque::new(),
            hits_304: 0,
            misses: 0,
            evictions: 0,
        })
    }

    /// Builds `If-None-Match` and/or `If-Modified-Since` request headers for `key`.
    pub fn conditional_headers(&self, key: &str) -> Vec<(&'static str, String)> {
        let mut headers = Vec::new();
        if let Some(entry) = self.entries.get(key) {
            if let Some(etag) = &entry.etag {
                headers.push(("If-None-Match", etag.clone()));
            }
            if let Some(lm) = &entry.last_modified {
                headers.push(("If-Modified-Since", lm.clone()));
            }
        }
        headers
    }

    /// Handles a server response, serving cached bodies on `304 Not Modified` or
    /// storing fresh bodies while respecting `max_entries` and `max_total_bytes`.
    pub fn handle_response(
        &mut self,
        key: &str,
        status: u16,
        etag: Option<String>,
        last_modified: Option<String>,
        body: Vec<u8>,
    ) -> BridgeResult<CacheOutcome> {
        if status == 304 {
            if let Some(existing) = self.entries.get_mut(key) {
                if let (Some(curr_etag), Some(resp_etag)) = (&existing.etag, &etag) {
                    if curr_etag != resp_etag {
                        return Err(BridgeError::ProviderError(format!(
                            "stale 304 ETag mismatch for key '{key}'"
                        )));
                    }
                }
                if existing.etag.is_none() {
                    existing.etag = etag;
                }
                if existing.last_modified.is_none() {
                    existing.last_modified = last_modified;
                }
                let cached_body = existing.body.clone();
                self.touch_key(key);
                self.hits_304 += 1;
                return Ok(CacheOutcome::NotModifiedHit {
                    body: cached_body,
                    quota_saved: true,
                });
            }
            return Err(BridgeError::ProviderError(format!(
                "received 304 Not Modified for uncached key '{key}'"
            )));
        }

        self.misses += 1;
        let has_validator = etag.is_some() || last_modified.is_some();
        if status != 200 || !has_validator || body.len() > self.max_total_bytes {
            return Ok(CacheOutcome::Bypassed { body });
        }

        // Remove existing entry for the same key first so accounting stays exact.
        if let Some(prev) = self.entries.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.body.len());
            self.order.retain(|k| k != key);
        }

        while self.entries.len() >= self.max_entries
            || self.total_bytes.saturating_add(body.len()) > self.max_total_bytes
        {
            if !self.evict_oldest() {
                break;
            }
        }

        self.total_bytes += body.len();
        let stored_body = body.clone();
        self.entries.insert(
            key.to_string(),
            CachedResponse {
                etag,
                last_modified,
                body,
            },
        );
        self.order.push_back(key.to_string());
        Ok(CacheOutcome::Stored { body: stored_body })
    }

    /// Returns a read-only reference to a cached entry, if present.
    pub fn get(&self, key: &str) -> Option<&CachedResponse> {
        self.entries.get(key)
    }

    /// Returns current cache occupancy and hit-ratio metrics.
    pub fn stats(&self) -> EtagCacheStats {
        EtagCacheStats {
            entries: self.entries.len(),
            total_bytes: self.total_bytes,
            hits_304: self.hits_304,
            misses: self.misses,
            evictions: self.evictions,
        }
    }

    fn touch_key(&mut self, key: &str) {
        self.order.retain(|k| k != key);
        self.order.push_back(key.to_string());
    }

    fn evict_oldest(&mut self) -> bool {
        if let Some(oldest_key) = self.order.pop_front() {
            if let Some(removed) = self.entries.remove(&oldest_key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.body.len());
                self.evictions += 1;
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etag_cache_builds_conditional_headers_and_handles_304() {
        let mut cache = EtagCache::new(4, 1024).unwrap();
        assert!(cache.conditional_headers("/repos/a/b").is_empty());

        let outcome = cache
            .handle_response(
                "/repos/a/b",
                200,
                Some("W/\"abc123\"".to_string()),
                Some("Wed, 21 Oct 2026 07:28:00 GMT".to_string()),
                b"{\"id\":1}".to_vec(),
            )
            .unwrap();
        assert!(matches!(outcome, CacheOutcome::Stored { .. }));

        let headers = cache.conditional_headers("/repos/a/b");
        assert_eq!(headers.len(), 2);
        assert_eq!(headers[0], ("If-None-Match", "W/\"abc123\"".to_string()));
        assert_eq!(
            headers[1],
            (
                "If-Modified-Since",
                "Wed, 21 Oct 2026 07:28:00 GMT".to_string()
            )
        );

        let hit = cache
            .handle_response("/repos/a/b", 304, None, None, Vec::new())
            .unwrap();
        assert_eq!(
            hit,
            CacheOutcome::NotModifiedHit {
                body: b"{\"id\":1}".to_vec(),
                quota_saved: true,
            }
        );

        let stats = cache.stats();
        assert_eq!(stats.hits_304, 1);
        assert_eq!(stats.misses, 1);
        assert!((stats.hit_ratio() - 0.5).abs() < 1e-9);
    }

    #[test]
    fn etag_cache_enforces_entry_and_byte_bounds() {
        assert!(EtagCache::new(0, 100).is_err());
        assert!(EtagCache::new(10, 0).is_err());

        let mut cache = EtagCache::new(2, 10).unwrap();
        cache
            .handle_response("k1", 200, Some("\"1\"".into()), None, b"12345".to_vec())
            .unwrap();
        cache
            .handle_response("k2", 200, Some("\"2\"".into()), None, b"12345".to_vec())
            .unwrap();
        assert_eq!(cache.stats().total_bytes, 10);

        // Inserting 6 bytes forces eviction of k1 (and k2 if needed) to stay <= 10 bytes.
        cache
            .handle_response("k3", 200, Some("\"3\"".into()), None, b"123456".to_vec())
            .unwrap();
        assert!(cache.stats().total_bytes <= 10);
        assert!(cache.get("k1").is_none());
        assert!(cache.get("k3").is_some());

        // Oversized payload is bypassed without evicting valid entries.
        let bypass = cache
            .handle_response("big", 200, Some("\"b\"".into()), None, vec![0u8; 32])
            .unwrap();
        assert!(matches!(bypass, CacheOutcome::Bypassed { .. }));
        assert!(cache.get("k3").is_some());
    }

    #[test]
    fn etag_cache_bypasses_206_rejects_stale_304_and_avoids_ratio_overflow() {
        let mut cache = EtagCache::new(4, 1024).unwrap();
        cache
            .handle_response(
                "/file",
                200,
                Some("\"v1\"".into()),
                None,
                b"complete-body".to_vec(),
            )
            .unwrap();

        let partial = cache
            .handle_response(
                "/file",
                206,
                Some("\"v2\"".into()),
                None,
                b"partial".to_vec(),
            )
            .unwrap();
        assert!(matches!(partial, CacheOutcome::Bypassed { .. }));

        // Mismatched ETag on 304 is rejected rather than overwriting validators.
        assert!(cache
            .handle_response("/file", 304, Some("\"stale\"".into()), None, Vec::new())
            .is_err());

        // Matching 304 still returns the full 200 body.
        let hit = cache
            .handle_response("/file", 304, Some("\"v1\"".into()), None, Vec::new())
            .unwrap();
        assert_eq!(
            hit,
            CacheOutcome::NotModifiedHit {
                body: b"complete-body".to_vec(),
                quota_saved: true,
            }
        );

        let extreme = EtagCacheStats {
            entries: 1,
            total_bytes: 1,
            hits_304: u64::MAX,
            misses: u64::MAX,
            evictions: 0,
        };
        assert!((extreme.hit_ratio() - 0.5).abs() < 1e-6);
    }
}
