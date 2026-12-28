//! GitHub App authentication primitives: RFC 4648 base64url encoding,
//! strict JWT claim validation/encoding, least-privilege manifest generation,
//! and expiry-aware installation token caching.

use std::collections::BTreeMap;

use crate::error::{BridgeError, BridgeResult};
use crate::json::JsonValue;

/// Clock-skew backdate applied to GitHub App JWT `iat` claims (60 seconds).
pub const JWT_CLOCK_SKEW_SECS: u64 = 60;
/// Maximum allowed GitHub App JWT lifetime (`exp - iat <= 600` seconds / 10 minutes).
pub const JWT_MAX_LIFETIME_SECS: u64 = 600;
/// Canonical RS256 JOSE header for GitHub App JWTs.
pub const JWT_RS256_HEADER: &str = r#"{"alg":"RS256","typ":"JWT"}"#;

const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const MAX_ISS_LEN: usize = 128;

/// Encodes `input` using RFC 4648 section 5 base64url without `=` padding.
pub fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, remainder) = input.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(BASE64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(BASE64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        out.push(BASE64URL_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        out.push(BASE64URL_ALPHABET[(n & 0x3F) as usize] as char);
    }
    match remainder {
        [b0] => {
            let n = (u32::from(*b0)) << 16;
            out.push(BASE64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
            out.push(BASE64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        }
        [b0, b1] => {
            let n = (u32::from(*b0) << 16) | (u32::from(*b1) << 8);
            out.push(BASE64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
            out.push(BASE64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
            out.push(BASE64URL_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        }
        _ => {}
    }
    out
}

/// Validated GitHub App JWT claims enforcing strict issuer and lifetime bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtClaims {
    iss: String,
    iat: u64,
    exp: u64,
}

impl JwtClaims {
    /// Constructs validated JWT claims from explicit `iss`, `iat`, and `exp` values.
    pub fn new(iss: impl Into<String>, iat: u64, exp: u64) -> BridgeResult<Self> {
        let iss = iss.into();
        validate_iss(&iss)?;
        if exp <= iat {
            return Err(BridgeError::InvalidSpec(
                "JWT exp must be strictly greater than iat".to_string(),
            ));
        }
        let lifetime = exp - iat;
        if lifetime > JWT_MAX_LIFETIME_SECS {
            return Err(BridgeError::InvalidSpec(format!(
                "JWT lifetime {lifetime}s exceeds GitHub maximum of {JWT_MAX_LIFETIME_SECS}s"
            )));
        }
        if i64::try_from(iat).is_err() || i64::try_from(exp).is_err() {
            return Err(BridgeError::InvalidSpec(
                "JWT timestamps exceed signed 64-bit JSON integer range".to_string(),
            ));
        }
        Ok(Self { iss, iat, exp })
    }

    /// Builds GitHub App JWT claims for `now_epoch_secs`, applying the 60s
    /// clock-skew backdate (`iat = now - 60`) and bounded lifetime (`exp = iat + lifetime_secs`).
    pub fn for_now(
        iss: impl Into<String>,
        now_epoch_secs: u64,
        lifetime_secs: u64,
    ) -> BridgeResult<Self> {
        if lifetime_secs == 0 || lifetime_secs > JWT_MAX_LIFETIME_SECS {
            return Err(BridgeError::InvalidSpec(format!(
                "JWT lifetime must be within 1..={JWT_MAX_LIFETIME_SECS} seconds"
            )));
        }
        let iat = now_epoch_secs
            .checked_sub(JWT_CLOCK_SKEW_SECS)
            .ok_or_else(|| {
                BridgeError::InvalidSpec(
                    "now_epoch_secs underflows 60s JWT clock-skew backdate".to_string(),
                )
            })?;
        let exp = iat.checked_add(lifetime_secs).ok_or_else(|| {
            BridgeError::InvalidSpec("JWT exp calculation overflowed u64".to_string())
        })?;
        Self::new(iss, iat, exp)
    }

    /// App ID or client ID issuer claim.
    pub fn iss(&self) -> &str {
        &self.iss
    }

    /// Issued-at Unix timestamp in seconds.
    pub fn iat(&self) -> u64 {
        self.iat
    }

    /// Expiration Unix timestamp in seconds.
    pub fn exp(&self) -> u64 {
        self.exp
    }

    /// Serializes the claims object to canonical compact JSON.
    pub fn payload_json(&self) -> String {
        let mut map = BTreeMap::new();
        map.insert("exp".to_string(), JsonValue::Int(self.exp as i64));
        map.insert("iat".to_string(), JsonValue::Int(self.iat as i64));
        map.insert("iss".to_string(), JsonValue::Str(self.iss.clone()));
        JsonValue::Object(map).to_json_string()
    }

    /// Returns the RS256 JWS signing input (`base64url(header).base64url(payload)`).
    pub fn signing_input(&self) -> String {
        let header_b64 = base64url_encode(JWT_RS256_HEADER.as_bytes());
        let payload_b64 = base64url_encode(self.payload_json().as_bytes());
        format!("{header_b64}.{payload_b64}")
    }

    /// Combines the RS256 signing input with raw signature bytes into a compact JWS.
    pub fn assemble_jwt(&self, signature: &[u8]) -> BridgeResult<String> {
        if signature.is_empty() {
            return Err(BridgeError::InvalidSignature(
                "JWT signature bytes cannot be empty".to_string(),
            ));
        }
        Ok(format!(
            "{}.{}",
            self.signing_input(),
            base64url_encode(signature)
        ))
    }
}

fn validate_iss(iss: &str) -> BridgeResult<()> {
    if iss.is_empty() || iss.len() > MAX_ISS_LEN {
        return Err(BridgeError::InvalidSpec(
            "JWT iss must be 1..=128 ASCII-graphic characters".to_string(),
        ));
    }
    if !iss.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(BridgeError::InvalidSpec(
            "JWT iss must contain only printable non-whitespace ASCII characters".to_string(),
        ));
    }
    Ok(())
}
