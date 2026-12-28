//! Domain types, redacted credentials, fail-closed owner policy, and `VcsProvider` trait.

use std::collections::BTreeSet;
use std::fmt;

use crate::error::{BridgeError, BridgeResult};

const MAX_SEGMENT_LEN: usize = 100;

/// Validated `owner/name` repository identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RepoId {
    owner: String,
    name: String,
}

impl RepoId {
    /// Creates a validated repository identifier.
    pub fn new(owner: impl Into<String>, name: impl Into<String>) -> BridgeResult<Self> {
        let owner = owner.into();
        let name = name.into();
        validate_owner(&owner)?;
        validate_repo_name(&name)?;
        Ok(Self { owner, name })
    }

    /// Parses an `owner/name` string into a `RepoId`.
    pub fn parse(slug: &str) -> BridgeResult<Self> {
        let mut parts = slug.split('/');
        let owner = parts
            .next()
            .ok_or_else(|| BridgeError::InvalidRepoId("missing owner".to_string()))?;
        let name = parts
            .next()
            .ok_or_else(|| BridgeError::InvalidRepoId("missing repository name".to_string()))?;
        if parts.next().is_some() {
            return Err(BridgeError::InvalidRepoId(
                "expected single '/' separator".to_string(),
            ));
        }
        Self::new(owner, name)
    }

    /// Repository owner segment.
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Repository name segment.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Normalized lowercase owner key used for policy lookups.
    pub fn owner_normalized(&self) -> String {
        self.owner.to_ascii_lowercase()
    }
}

impl fmt::Display for RepoId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.owner, self.name)
    }
}

fn validate_owner(owner: &str) -> BridgeResult<()> {
    if owner.is_empty() || owner.len() > MAX_SEGMENT_LEN {
        return Err(BridgeError::InvalidRepoId(
            "owner must be 1..=100 ASCII characters".to_string(),
        ));
    }
    if owner.starts_with('-') || owner.ends_with('-') || owner.contains("--") {
        return Err(BridgeError::InvalidRepoId(
            "owner cannot start/end with '-' or contain '--'".to_string(),
        ));
    }
    if !owner.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(BridgeError::InvalidRepoId(
            "owner may only contain ASCII alphanumeric characters and '-'".to_string(),
        ));
    }
    Ok(())
}

fn validate_repo_name(name: &str) -> BridgeResult<()> {
    if name.is_empty() || name.len() > MAX_SEGMENT_LEN {
        return Err(BridgeError::InvalidRepoId(
            "repository name must be 1..=100 ASCII characters".to_string(),
        ));
    }
    if name == "." || name == ".." || name.contains("..") {
        return Err(BridgeError::InvalidRepoId(
            "repository name cannot contain path traversal segments".to_string(),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(BridgeError::InvalidRepoId(
            "repository name contains invalid characters".to_string(),
        ));
    }
    Ok(())
}

/// Wrapper around an API credential that always renders as `"[REDACTED]"` in
/// `Debug` and `Display` output to prevent accidental leakage into logs.
#[derive(Clone)]
pub struct RedactedToken {
    secret: String,
}

/// Alias matching domain terminology for redacted API credentials.
pub type SecretToken = RedactedToken;

impl RedactedToken {
    /// Creates a new redacted token after rejecting empty or header-unsafe values.
    pub fn new(raw: impl Into<String>) -> BridgeResult<Self> {
        let secret = raw.into();
        if secret.trim().is_empty() {
            return Err(BridgeError::InvalidToken("token cannot be empty".to_string()));
        }
        if secret.bytes().any(|b| b < 0x21 || b == 0x7f) {
            return Err(BridgeError::InvalidToken(
                "token cannot contain whitespace or control characters".to_string(),
            ));
        }
        Ok(Self { secret })
    }

    /// Explicitly exposes the raw secret value for outbound authorization headers.
    pub fn expose(&self) -> &str {
        &self.secret
    }

    /// Returns the byte length of the underlying token.
    pub fn len(&self) -> usize {
        self.secret.len()
    }

    /// Returns `true` if the underlying token is empty.
    pub fn is_empty(&self) -> bool {
        self.secret.is_empty()
    }
}

impl fmt::Debug for RedactedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for RedactedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for RedactedToken {
    fn eq(&self, other: &Self) -> bool {
        let a = self.secret.as_bytes();
        let b = other.secret.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }
}

impl Eq for RedactedToken {}

/// Fail-closed owner scope guard.
///
/// An owner is permitted if and only if it is present in `allowlist` AND absent
/// from `denylist`. Denylist entries always take precedence.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnerPolicy {
    allowlist: BTreeSet<String>,
    denylist: BTreeSet<String>,
}

impl OwnerPolicy {
    /// Creates an empty fail-closed policy that denies every owner until allowed.
    pub fn fail_closed() -> Self {
        Self::default()
    }

    /// Creates a policy with an initial allowlist of owners.
    pub fn allow_only<I, S>(owners: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut policy = Self::fail_closed();
        for owner in owners {
            policy.allow(owner.as_ref());
        }
        policy
    }

    /// Adds an owner to the allowlist (case-insensitive).
    pub fn allow(&mut self, owner: &str) -> &mut Self {
        let norm = owner.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            self.allowlist.insert(norm);
        }
        self
    }

    /// Adds an owner to the denylist (case-insensitive), overriding any allowlist entry.
    pub fn deny(&mut self, owner: &str) -> &mut Self {
        let norm = owner.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            self.denylist.insert(norm);
        }
        self
    }

    /// Returns `true` iff `owner` is allowed and not denied.
    pub fn is_allowed(&self, owner: &str) -> bool {
        let norm = owner.trim().to_ascii_lowercase();
        if norm.is_empty() || self.denylist.contains(&norm) {
            return false;
        }
        self.allowlist.contains(&norm)
    }

    /// Validates that a repository belongs to an authorized owner.
    pub fn check_repo(&self, repo: &RepoId) -> BridgeResult<()> {
        let norm = repo.owner_normalized();
        if self.denylist.contains(&norm) {
            return Err(BridgeError::OwnerDenied {
                owner: repo.owner().to_string(),
                reason: "explicitly denylisted".to_string(),
            });
        }
        if !self.allowlist.contains(&norm) {
            return Err(BridgeError::OwnerDenied {
                owner: repo.owner().to_string(),
                reason: "not present in allowlist".to_string(),
            });
        }
        Ok(())
    }
}

/// Specification for creating an issue on a VCS provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueSpec {
    pub title: String,
    pub body: String,
    pub labels: Vec<String>,
}

impl IssueSpec {
    /// Validates required fields before dispatch.
    pub fn validate(&self) -> BridgeResult<()> {
        if self.title.trim().is_empty() {
            return Err(BridgeError::InvalidSpec("issue title cannot be empty".to_string()));
        }
        Ok(())
    }
}

/// Provider-neutral representation of a created or fetched issue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRecord {
    pub number: u64,
    pub title: String,
    pub state: String,
    pub url: String,
}

/// Specification for opening a pull request on a VCS provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequestSpec {
    pub title: String,
    pub body: String,
    pub head: String,
    pub base: String,
    pub draft: bool,
}

impl PullRequestSpec {
    /// Validates required pull request fields.
    pub fn validate(&self) -> BridgeResult<()> {
        if self.title.trim().is_empty() {
            return Err(BridgeError::InvalidSpec("pull request title cannot be empty".to_string()));
        }
        if self.head.trim().is_empty() || self.base.trim().is_empty() {
            return Err(BridgeError::InvalidSpec(
                "pull request head and base branches must be non-empty".to_string(),
            ));
        }
        if self.head == self.base {
            return Err(BridgeError::InvalidSpec(
                "pull request head and base branches must differ".to_string(),
            ));
        }
        Ok(())
    }
}

/// Provider-neutral representation of a pull request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequestRecord {
    pub number: u64,
    pub title: String,
    pub head: String,
    pub base: String,
    pub state: String,
    pub url: String,
}

/// Provider-neutral summary of a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoSummary {
    pub id: RepoId,
    pub default_branch: String,
    pub private: bool,
}

/// Capability flags exposed by a `VcsProvider` implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderCapabilities {
    pub supports_etags: bool,
    pub supports_webhooks: bool,
    pub supports_pull_requests: bool,
}

/// Pluggable backend boundary decoupling domain logic from any specific VCS host.
pub trait VcsProvider {
    /// Short provider identifier (e.g. `"github-rest"` or `"memory-mock"`).
    fn name(&self) -> &'static str;

    /// Declares supported protocol capabilities.
    fn capabilities(&self) -> ProviderCapabilities;

    /// Fetches repository metadata.
    fn get_repo(&self, repo: &RepoId) -> BridgeResult<RepoSummary>;

    /// Creates a new issue in `repo`.
    fn create_issue(&self, repo: &RepoId, spec: &IssueSpec) -> BridgeResult<IssueRecord>;

    /// Opens a new pull request in `repo`.
    fn create_pull_request(
        &self,
        repo: &RepoId,
        spec: &PullRequestSpec,
    ) -> BridgeResult<PullRequestRecord>;
}

/// Decorator enforcing `OwnerPolicy` and spec validation around any `VcsProvider`.
#[derive(Debug, Clone)]
pub struct ScopedProvider<P> {
    inner: P,
    policy: OwnerPolicy,
}

impl<P: VcsProvider> ScopedProvider<P> {
    /// Wraps `inner` with a fail-closed `OwnerPolicy`.
    pub fn new(inner: P, policy: OwnerPolicy) -> Self {
        Self { inner, policy }
    }

    /// Returns a reference to the active policy.
    pub fn policy(&self) -> &OwnerPolicy {
        &self.policy
    }
}

impl<P: VcsProvider> VcsProvider for ScopedProvider<P> {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn capabilities(&self) -> ProviderCapabilities {
        self.inner.capabilities()
    }

    fn get_repo(&self, repo: &RepoId) -> BridgeResult<RepoSummary> {
        self.policy.check_repo(repo)?;
        self.inner.get_repo(repo)
    }

    fn create_issue(&self, repo: &RepoId, spec: &IssueSpec) -> BridgeResult<IssueRecord> {
        self.policy.check_repo(repo)?;
        spec.validate()?;
        self.inner.create_issue(repo, spec)
    }

    fn create_pull_request(
        &self,
        repo: &RepoId,
        spec: &PullRequestSpec,
    ) -> BridgeResult<PullRequestRecord> {
        self.policy.check_repo(repo)?;
        spec.validate()?;
        self.inner.create_pull_request(repo, spec)
    }
}
