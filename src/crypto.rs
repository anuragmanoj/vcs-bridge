//! Pure-`std` FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, constant-time comparison,
//! GitHub webhook signature verification, and bounded delivery replay cache.

use std::collections::{HashSet, VecDeque};

use crate::error::{BridgeError, BridgeResult};

const INITIAL_STATE: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const ROUND_CONSTANTS: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Streaming FIPS 180-4 SHA-256 hasher implemented using only the Rust standard library.
#[derive(Debug, Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Creates a new SHA-256 hasher initialized with FIPS 180-4 IV constants.
    pub fn new() -> Self {
        Self {
            state: INITIAL_STATE,
            buffer: [0u8; 64],
            buffer_len: 0,
            total_bytes: 0,
        }
    }

    /// Feeds bytes into the hasher.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);

        if self.buffer_len > 0 {
            let need = 64 - self.buffer_len;
            if data.len() < need {
                self.buffer[self.buffer_len..self.buffer_len + data.len()].copy_from_slice(data);
                self.buffer_len += data.len();
                return;
            }
            self.buffer[self.buffer_len..64].copy_from_slice(&data[..need]);
            let block = self.buffer;
            compress(&mut self.state, &block);
            self.buffer_len = 0;
            data = &data[need..];
        }

        let (blocks, remainder) = data.as_chunks::<64>();
        for block in blocks {
            compress(&mut self.state, block);
        }

        if !remainder.is_empty() {
            self.buffer[..remainder.len()].copy_from_slice(remainder);
            self.buffer_len = remainder.len();
        }
    }

    /// Consumes the hasher and returns the 32-byte SHA-256 digest.
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if self.buffer_len > 56 {
            self.buffer[self.buffer_len..64].fill(0);
            let block = self.buffer;
            compress(&mut self.state, &block);
            self.buffer.fill(0);
        } else {
            self.buffer[self.buffer_len..56].fill(0);
        }

        self.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buffer;
        compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (dst, chunk) in w.iter_mut().take(16).zip(block.as_chunks::<4>().0.iter()) {
        *dst = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(ROUND_CONSTANTS[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Computes the FIPS 180-4 SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// Computes RFC 2104 HMAC-SHA256 over `message` using `key`.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        block_key[..32].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// Encodes bytes as lowercase ASCII hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Constant-time equality comparison for equal-length byte slices.
///
/// Returns `false` immediately if lengths differ, and otherwise accumulates XOR
/// differences across all bytes without early return.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_sha256_hex(hex_str: &str) -> BridgeResult<[u8; 32]> {
    let bytes = hex_str.as_bytes();
    if bytes.len() != 64 {
        return Err(BridgeError::InvalidSignature(
            "expected 64 hexadecimal characters after 'sha256='".to_string(),
        ));
    }
    let mut out = [0u8; 32];
    for (dst, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0.iter()) {
        let hi = hex_nibble(pair[0])
            .ok_or_else(|| BridgeError::InvalidSignature("invalid hex character".to_string()))?;
        let lo = hex_nibble(pair[1])
            .ok_or_else(|| BridgeError::InvalidSignature("invalid hex character".to_string()))?;
        *dst = (hi << 4) | lo;
    }
    Ok(out)
}

/// Verifies a GitHub `X-Hub-Signature-256` header (`"sha256=<64 hex>"`) against
/// `secret` and `body` using constant-time digest comparison.
pub fn verify_github_webhook(
    signature_header: &str,
    secret: &[u8],
    body: &[u8],
) -> BridgeResult<()> {
    if secret.is_empty() {
        return Err(BridgeError::InvalidSignature(
            "webhook secret cannot be empty".to_string(),
        ));
    }
    let hex_part = signature_header.strip_prefix("sha256=").ok_or_else(|| {
        BridgeError::InvalidSignature("signature must start with 'sha256='".to_string())
    })?;
    let provided = decode_sha256_hex(hex_part)?;
    let expected = hmac_sha256(secret, body);
    if !ct_eq(&provided, &expected) {
        return Err(BridgeError::InvalidSignature(
            "HMAC-SHA256 digest mismatch".to_string(),
        ));
    }
    Ok(())
}

/// Formats a GitHub `X-Hub-Signature-256` header value for `secret` and `body`.
pub fn sign_github_webhook(secret: &[u8], body: &[u8]) -> BridgeResult<String> {
    if secret.is_empty() {
        return Err(BridgeError::InvalidSignature(
            "webhook secret cannot be empty".to_string(),
        ));
    }
    Ok(format!("sha256={}", hex_encode(&hmac_sha256(secret, body))))
}

/// Bounded FIFO replay cache tracking both delivery IDs and verified HMAC digests.
#[derive(Debug, Clone)]
pub struct ReplayCache {
    max_entries: usize,
    order: VecDeque<(String, Option<[u8; 32]>)>,
    seen_ids: HashSet<String>,
    seen_digests: HashSet<[u8; 32]>,
}

impl ReplayCache {
    /// Creates a replay cache holding at most `max_entries` recent entries.
    pub fn new(max_entries: usize) -> BridgeResult<Self> {
        if max_entries == 0 {
            return Err(BridgeError::InvalidSpec(
                "replay cache capacity must be greater than zero".to_string(),
            ));
        }
        Ok(Self {
            max_entries,
            order: VecDeque::new(),
            seen_ids: HashSet::new(),
            seen_digests: HashSet::new(),
        })
    }

    /// Verifies `delivery_id` has not been seen and records it, evicting the oldest
    /// entry when capacity is reached.
    pub fn check_and_record(&mut self, delivery_id: &str) -> BridgeResult<()> {
        self.check_and_record_inner(delivery_id, None)
    }

    /// Verifies neither `delivery_id` nor `digest` has been seen and records both.
    pub fn check_and_record_with_digest(
        &mut self,
        delivery_id: &str,
        digest: [u8; 32],
    ) -> BridgeResult<()> {
        self.check_and_record_inner(delivery_id, Some(digest))
    }

    fn check_and_record_inner(
        &mut self,
        delivery_id: &str,
        digest: Option<[u8; 32]>,
    ) -> BridgeResult<()> {
        let trimmed = delivery_id.trim();
        if trimmed.is_empty() {
            return Err(BridgeError::InvalidSignature(
                "delivery id cannot be empty".to_string(),
            ));
        }
        if self.seen_ids.contains(trimmed) {
            return Err(BridgeError::ReplayDetected(trimmed.to_string()));
        }
        if let Some(d) = digest {
            if self.seen_digests.contains(&d) {
                return Err(BridgeError::ReplayDetected(format!(
                    "digest:{}",
                    hex_encode(&d[..8])
                )));
            }
        }
        if self.order.len() >= self.max_entries {
            if let Some((evicted_id, evicted_digest)) = self.order.pop_front() {
                self.seen_ids.remove(&evicted_id);
                if let Some(d) = evicted_digest {
                    self.seen_digests.remove(&d);
                }
            }
        }
        let owned = trimmed.to_string();
        self.seen_ids.insert(owned.clone());
        if let Some(d) = digest {
            self.seen_digests.insert(d);
        }
        self.order.push_back((owned, digest));
        Ok(())
    }

    /// Returns the number of tracked entries currently in the cache.
    pub fn len(&self) -> usize {
        self.order.len()
    }

    /// Returns `true` if no entries are cached.
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }
}

/// Verifies a GitHub webhook signature and enforces delivery-ID and digest replay protection.
pub fn verify_github_webhook_with_replay(
    signature_header: &str,
    delivery_id: &str,
    secret: &[u8],
    body: &[u8],
    replay_cache: &mut ReplayCache,
) -> BridgeResult<()> {
    verify_github_webhook(signature_header, secret, body)?;
    let digest = hmac_sha256(secret, body);
    replay_cache.check_and_record_with_digest(delivery_id, digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_sha256_standard_vectors() {
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_encode(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            hex_encode(&sha256(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            )),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
    }

    #[test]
    fn sha256_streaming_matches_one_shot() {
        let payload = b"the quick brown fox jumps over the lazy dog repeatedly for chunking";
        let expected = sha256(payload);
        let mut hasher = Sha256::new();
        for chunk in payload.chunks(7) {
            hasher.update(chunk);
        }
        assert_eq!(hasher.finalize(), expected);
    }

    #[test]
    fn rfc4231_hmac_sha256_test_vectors() {
        // Test Case 1
        let k1 = [0x0bu8; 20];
        assert_eq!(
            hex_encode(&hmac_sha256(&k1, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // Test Case 2
        assert_eq!(
            hex_encode(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // Test Case 3
        let k3 = [0xaau8; 20];
        let d3 = [0xddu8; 50];
        assert_eq!(
            hex_encode(&hmac_sha256(&k3, &d3)),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );

        // Test Case 4
        let k4: Vec<u8> = (0x01u8..=0x19u8).collect();
        let d4 = [0xcdu8; 50];
        assert_eq!(
            hex_encode(&hmac_sha256(&k4, &d4)),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
        );

        // Test Case 6 (key > 64 bytes)
        let k6 = [0xaau8; 131];
        assert_eq!(
            hex_encode(&hmac_sha256(
                &k6,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );

        // Test Case 7 (key > 64 bytes, long message)
        assert_eq!(
            hex_encode(&hmac_sha256(
                &k6,
                b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
            )),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
        );
    }

    #[test]
    fn github_webhook_verification_and_replay_protection() {
        let secret = b"It's a Secret to Everybody";
        let body = b"Hello, World!";
        let expected_sig =
            "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";

        assert_eq!(sign_github_webhook(secret, body).unwrap(), expected_sig);
        assert!(matches!(
            sign_github_webhook(b"", body),
            Err(BridgeError::InvalidSignature(_))
        ));
        assert!(matches!(
            ReplayCache::new(0),
            Err(BridgeError::InvalidSpec(_))
        ));
        assert!(verify_github_webhook(expected_sig, secret, body).is_ok());
        assert!(verify_github_webhook(expected_sig, secret, b"tampered").is_err());
        assert!(verify_github_webhook("sha1=deadbeef", secret, body).is_err());
        assert!(verify_github_webhook("sha256=zzzz", secret, body).is_err());

        let mut cache = ReplayCache::new(2).unwrap();
        assert!(verify_github_webhook_with_replay(
            expected_sig,
            "delivery-1",
            secret,
            body,
            &mut cache
        )
        .is_ok());
        assert!(matches!(
            verify_github_webhook_with_replay(expected_sig, "delivery-1", secret, body, &mut cache),
            Err(BridgeError::ReplayDetected(_))
        ));
        // Replaying the same signed payload with a forged delivery ID is also rejected.
        assert!(matches!(
            verify_github_webhook_with_replay(
                expected_sig,
                "forged-delivery-99",
                secret,
                body,
                &mut cache
            ),
            Err(BridgeError::ReplayDetected(_))
        ));
        assert!(cache.check_and_record("delivery-2").is_ok());
        assert!(cache.check_and_record("delivery-3").is_ok());
        assert_eq!(cache.len(), 2);
        // delivery-1 was evicted when delivery-3 entered
        assert!(cache.check_and_record("delivery-1").is_ok());
    }
}
