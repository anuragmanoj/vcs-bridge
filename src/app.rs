//! GitHub App authentication primitives: RFC 4648 base64url encoding,
//! strict JWT claim validation/encoding, least-privilege manifest generation,
//! and expiry-aware installation token caching.

use std::collections::BTreeMap;

use crate::error::{BridgeError, BridgeResult};
use crate::json::JsonValue;
use crate::types::{OwnerPolicy, RedactedToken};

/// Default proactive refresh margin before installation token expiry (120 seconds).
pub const DEFAULT_REFRESH_MARGIN_SECS: u64 = 120;
const MAX_APP_NAME_LEN: usize = 34;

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

/// Fine-grained least-privilege GitHub App permission presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionPreset {
    ReadOnlyMetadata,
    IssuesAndPrs,
    CiChecks,
    RepoAutomation,
}

impl PermissionPreset {
    /// Parses a preset identifier from CLI or config input.
    pub fn parse(raw: &str) -> BridgeResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read-only" => Ok(Self::ReadOnlyMetadata),
            "issues-prs" => Ok(Self::IssuesAndPrs),
            "ci-checks" => Ok(Self::CiChecks),
            "repo-automation" => Ok(Self::RepoAutomation),
            other => Err(BridgeError::InvalidSpec(format!(
                "unknown permission preset '{other}'"
            ))),
        }
    }

    /// Returns the fine-grained `default_permissions` map for this preset.
    pub fn permissions(self) -> BTreeMap<String, String> {
        let mut perms = BTreeMap::new();
        perms.insert("metadata".to_string(), "read".to_string());
        match self {
            Self::ReadOnlyMetadata => {}
            Self::IssuesAndPrs => {
                perms.insert("issues".to_string(), "write".to_string());
                perms.insert("pull_requests".to_string(), "write".to_string());
            }
            Self::CiChecks => {
                perms.insert("checks".to_string(), "write".to_string());
                perms.insert("statuses".to_string(), "write".to_string());
            }
            Self::RepoAutomation => {
                perms.insert("contents".to_string(), "write".to_string());
                perms.insert("issues".to_string(), "write".to_string());
                perms.insert("pull_requests".to_string(), "write".to_string());
                perms.insert("checks".to_string(), "write".to_string());
            }
        }
        perms
    }

    /// Returns the minimal webhook event subscriptions matching this preset.
    pub fn default_events(self) -> Vec<&'static str> {
        match self {
            Self::ReadOnlyMetadata => Vec::new(),
            Self::IssuesAndPrs => vec!["issues", "pull_request"],
            Self::CiChecks => vec!["check_run", "status"],
            Self::RepoAutomation => vec!["check_run", "issues", "pull_request", "push"],
        }
    }
}

/// Specification for generating a least-privilege GitHub App manifest JSON document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppManifestSpec {
    pub name: String,
    pub url: String,
    pub hook_url: String,
    pub redirect_url: Option<String>,
    pub public: bool,
    pub preset: PermissionPreset,
}

impl AppManifestSpec {
    /// Validates all manifest fields and returns canonical escaped JSON.
    pub fn to_json_string(&self) -> BridgeResult<String> {
        let trimmed = self.name.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_APP_NAME_LEN {
            return Err(BridgeError::InvalidSpec(
                "app name must be 1..=34 characters".to_string(),
            ));
        }
        if self.name.chars().any(char::is_control) {
            return Err(BridgeError::InvalidSpec(
                "app name cannot contain control characters".to_string(),
            ));
        }
        validate_https_url(&self.url, "url")?;
        validate_https_url(&self.hook_url, "hook_url")?;
        if let Some(ref redirect) = self.redirect_url {
            validate_https_url(redirect, "redirect_url")?;
        }

        let mut hook = BTreeMap::new();
        hook.insert("active".to_string(), JsonValue::Bool(true));
        hook.insert("url".to_string(), JsonValue::Str(self.hook_url.clone()));

        let perms: BTreeMap<String, JsonValue> = self
            .preset
            .permissions()
            .into_iter()
            .map(|(k, v)| (k, JsonValue::Str(v)))
            .collect();
        let events: Vec<JsonValue> = self
            .preset
            .default_events()
            .into_iter()
            .map(|e| JsonValue::Str(e.to_string()))
            .collect();

        let mut root = BTreeMap::new();
        root.insert("default_events".to_string(), JsonValue::Array(events));
        root.insert("default_permissions".to_string(), JsonValue::Object(perms));
        root.insert("hook_attributes".to_string(), JsonValue::Object(hook));
        root.insert("name".to_string(), JsonValue::Str(trimmed.to_string()));
        root.insert("public".to_string(), JsonValue::Bool(self.public));
        if let Some(ref redirect) = self.redirect_url {
            root.insert("redirect_url".to_string(), JsonValue::Str(redirect.clone()));
        }
        root.insert("url".to_string(), JsonValue::Str(self.url.clone()));
        Ok(JsonValue::Object(root).to_json_string())
    }
}

fn validate_https_url(url: &str, field: &str) -> BridgeResult<()> {
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(BridgeError::InvalidSpec(format!(
            "{field} must use https:// scheme"
        )));
    };
    if !url.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(BridgeError::InvalidSpec(format!(
            "{field} contains whitespace or non-ASCII control characters"
        )));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.split(':').next().unwrap_or("");
    if host.is_empty() || authority.contains('@') {
        return Err(BridgeError::InvalidSpec(format!(
            "{field} must have a non-empty host without userinfo"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct CachedInstallationToken {
    owner: String,
    token: RedactedToken,
    expires_at_epoch_secs: u64,
    last_used_seq: u64,
}

/// Bounded, expiry-aware installation token cache guarded by a fail-closed `OwnerPolicy`.
#[derive(Debug, Clone)]
pub struct InstallationTokenCache {
    policy: OwnerPolicy,
    max_entries: usize,
    refresh_margin_secs: u64,
    seq: u64,
    entries: BTreeMap<u64, CachedInstallationToken>,
}

impl InstallationTokenCache {
    /// Creates a cache with an explicit maximum entry cap and proactive refresh margin.
    pub fn new(
        policy: OwnerPolicy,
        max_entries: usize,
        refresh_margin_secs: u64,
    ) -> BridgeResult<Self> {
        if max_entries == 0 {
            return Err(BridgeError::InvalidSpec(
                "installation token cache max_entries must be > 0".to_string(),
            ));
        }
        Ok(Self {
            policy,
            max_entries,
            refresh_margin_secs,
            seq: 0,
            entries: BTreeMap::new(),
        })
    }

    /// Creates a cache using `DEFAULT_REFRESH_MARGIN_SECS` (120 seconds).
    pub fn with_default_margin(policy: OwnerPolicy, max_entries: usize) -> BridgeResult<Self> {
        Self::new(policy, max_entries, DEFAULT_REFRESH_MARGIN_SECS)
    }

    /// Inserts a redacted installation token after enforcing `OwnerPolicy` and expiry bounds.
    pub fn insert(
        &mut self,
        installation_id: u64,
        owner: &str,
        token: RedactedToken,
        expires_at_epoch_secs: u64,
        now_epoch_secs: u64,
    ) -> BridgeResult<()> {
        if installation_id == 0 {
            return Err(BridgeError::InvalidSpec(
                "installation_id must be greater than zero".to_string(),
            ));
        }
        self.check_owner(owner)?;
        if self.is_stale(expires_at_epoch_secs, now_epoch_secs) {
            return Err(BridgeError::InvalidToken(
                "installation token is expired or within proactive refresh margin".to_string(),
            ));
        }
        self.evict_stale(now_epoch_secs);
        if !self.entries.contains_key(&installation_id) && self.entries.len() >= self.max_entries {
            if let Some(lru_id) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used_seq)
                .map(|(&id, _)| id)
            {
                self.entries.remove(&lru_id);
            }
        }
        self.seq = self.seq.saturating_add(1);
        self.entries.insert(
            installation_id,
            CachedInstallationToken {
                owner: owner.trim().to_ascii_lowercase(),
                token,
                expires_at_epoch_secs,
                last_used_seq: self.seq,
            },
        );
        Ok(())
    }

    /// Retrieves a fresh installation token if present and outside the refresh margin.
    /// Evicts stale entries on access and rejects unauthorized or mismatched owners.
    pub fn get(
        &mut self,
        installation_id: u64,
        owner: &str,
        now_epoch_secs: u64,
    ) -> BridgeResult<Option<RedactedToken>> {
        self.check_owner(owner)?;
        let norm = owner.trim().to_ascii_lowercase();
        let stale = match self.entries.get(&installation_id) {
            None => return Ok(None),
            Some(entry) if entry.owner != norm => {
                return Err(BridgeError::OwnerDenied {
                    owner: owner.to_string(),
                    reason: "installation owner mismatch".to_string(),
                });
            }
            Some(entry) => self.is_stale(entry.expires_at_epoch_secs, now_epoch_secs),
        };
        if stale {
            self.entries.remove(&installation_id);
            return Ok(None);
        }
        self.seq = self.seq.saturating_add(1);
        if let Some(entry) = self.entries.get_mut(&installation_id) {
            entry.last_used_seq = self.seq;
            return Ok(Some(entry.token.clone()));
        }
        Ok(None)
    }

    /// Removes all entries that are expired or inside the proactive refresh margin.
    pub fn evict_stale(&mut self, now_epoch_secs: u64) -> usize {
        let margin = self.refresh_margin_secs;
        let before = self.entries.len();
        self.entries
            .retain(|_, e| now_epoch_secs < e.expires_at_epoch_secs.saturating_sub(margin));
        before - self.entries.len()
    }

    /// Number of currently cached installation tokens.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no installation tokens are cached.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Active proactive refresh margin in seconds.
    pub fn refresh_margin_secs(&self) -> u64 {
        self.refresh_margin_secs
    }

    fn is_stale(&self, expires_at_epoch_secs: u64, now_epoch_secs: u64) -> bool {
        now_epoch_secs >= expires_at_epoch_secs.saturating_sub(self.refresh_margin_secs)
    }

    fn check_owner(&self, owner: &str) -> BridgeResult<()> {
        if !self.policy.is_allowed(owner) {
            return Err(BridgeError::OwnerDenied {
                owner: owner.to_string(),
                reason: "not permitted by installation token cache policy".to_string(),
            });
        }
        Ok(())
    }
}
