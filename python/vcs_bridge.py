"""Pure-stdlib Python transport adapter for vcs-bridge.

Supports GitHub REST API versioning (`X-GitHub-Api-Version: 2022-11-28`),
conditional ETag (`If-None-Match` / `304 Not Modified`) caching, redacted
tokens, fail-closed owner policies, and offline mock transport for testing.
"""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

GITHUB_API_VERSION = "2022-11-28"
DEFAULT_API_ORIGIN = "https://api.github.com"

_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,99}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_JWT_SIGNING_INPUT_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")


class BridgeTransportError(RuntimeError):
    """Raised on policy violations, invalid tokens, or transport failures."""


def _validate_owner_repo(owner: str, repo: str) -> None:
    if not _OWNER_RE.match(owner):
        raise BridgeTransportError(f"invalid repository owner segment: '{owner}'")
    if not _REPO_RE.match(repo) or repo in (".", "..") or ".." in repo:
        raise BridgeTransportError(f"invalid repository name segment: '{repo}'")


class RedactedToken:
    """Credential wrapper that always renders as `[REDACTED]` in logs."""

    def __init__(self, secret: str) -> None:
        if not secret or any(ord(ch) < 0x21 or ord(ch) >= 0x7F for ch in secret):
            raise BridgeTransportError("token must be non-empty printable ASCII")
        self._secret = secret

    def expose(self) -> str:
        return self._secret

    def __str__(self) -> str:
        return "[REDACTED]"

    def __repr__(self) -> str:
        return "[REDACTED]"


class OwnerPolicy:
    """Fail-closed owner allowlist/denylist guard."""

    def __init__(self, allowlist: list[str] | None = None, denylist: list[str] | None = None) -> None:
        self._allow = {o.strip().lower() for o in (allowlist or []) if o.strip()}
        self._deny = {o.strip().lower() for o in (denylist or []) if o.strip()}

    def check_owner(self, owner: str) -> None:
        norm = owner.strip().lower()
        if not norm or norm in self._deny or norm not in self._allow:
            raise BridgeTransportError(f"owner '{owner}' denied by fail-closed policy")


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes


class HttpTransport(Protocol):
    def send(self, method: str, url: str, headers: dict[str, str], body: bytes | None = None) -> HttpResponse: ...


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Blocks automatic HTTP redirects so bearer credentials are never forwarded."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


class UrllibTransport:
    """Standard-library HTTPS transport using `urllib.request` with redirects disabled."""

    def __init__(self, timeout_s: float = 15.0) -> None:
        self._timeout_s = timeout_s
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

    def send(self, method: str, url: str, headers: dict[str, str], body: bytes | None = None) -> HttpResponse:
        if not url.startswith("https://"):
            raise BridgeTransportError("only https:// URLs are permitted")
        req = urllib.request.Request(url=url, data=body, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=self._timeout_s) as resp:
                return HttpResponse(
                    status=resp.status,
                    headers={k.lower(): v for k, v in resp.headers.items()},
                    body=resp.read(),
                )
        except urllib.error.HTTPError as exc:
            return HttpResponse(
                status=exc.code,
                headers={k.lower(): v for k, v in exc.headers.items()},
                body=exc.read() if exc.fp else b"",
            )


@dataclass
class OfflineMockTransport:
    """Deterministic in-memory transport for offline tests and replay."""

    responses: dict[str, list[HttpResponse]] = field(default_factory=dict)
    recorded_requests: list[dict[str, Any]] = field(default_factory=list)

    def send(self, method: str, url: str, headers: dict[str, str], body: bytes | None = None) -> HttpResponse:
        redacted_headers = {
            k: ("[REDACTED]" if k.lower() == "authorization" else v)
            for k, v in headers.items()
        }
        self.recorded_requests.append(
            {"method": method, "url": url, "headers": redacted_headers, "body_len": len(body or b"")}
        )
        queue = self.responses.get(url)
        if not queue:
            return HttpResponse(status=404, headers={}, body=b'{"message":"not found"}')
        return queue.pop(0) if len(queue) > 1 else queue[0]


class GitHubRestClient:
    """Minimal GitHub REST client with ETag 304 caching and redacted request logs."""

    def __init__(
        self,
        token: RedactedToken,
        policy: OwnerPolicy,
        transport: HttpTransport | None = None,
        api_origin: str = DEFAULT_API_ORIGIN,
    ) -> None:
        if not api_origin.startswith("https://"):
            raise BridgeTransportError("api_origin must start with https://")
        self._token = token
        self._policy = policy
        self._transport = transport or UrllibTransport()
        self._origin = api_origin.rstrip("/")
        self._etag_cache: dict[str, tuple[str, bytes]] = {}
        self.hits_304 = 0

    def get_repo_json(self, owner: str, repo: str) -> dict[str, Any]:
        _validate_owner_repo(owner, repo)
        self._policy.check_owner(owner)
        url = f"{self._origin}/repos/{owner}/{repo}"
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self._token.expose()}",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
            "User-Agent": "vcs-bridge/0.2",
        }
        cached = self._etag_cache.get(url)
        if cached:
            headers["If-None-Match"] = cached[0]

        resp = self._transport.send("GET", url, headers)
        if resp.status == 304 and cached:
            self.hits_304 += 1
            return json.loads(cached[1].decode("utf-8"))
        if 300 <= resp.status < 400:
            raise BridgeTransportError(f"redirect status {resp.status} rejected for {owner}/{repo}")
        if resp.status == 200:
            try:
                parsed = json.loads(resp.body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise BridgeTransportError(f"malformed JSON response for {owner}/{repo}") from exc
            etag = resp.headers.get("etag")
            if etag:
                self._etag_cache[url] = (etag, resp.body)
            else:
                self._etag_cache.pop(url, None)
            return parsed
        raise BridgeTransportError(f"unexpected HTTP status {resp.status} for {owner}/{repo}")


def base64url_encode(data: bytes) -> str:
    """RFC 4648 section 5 base64url encoder without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def assemble_jwt(signing_input: str, signer: Callable[[bytes], bytes]) -> str:
    """Signs a validated `header.payload` signing input using an injectable signer."""
    if not _JWT_SIGNING_INPUT_RE.fullmatch(signing_input):
        raise BridgeTransportError("invalid JWT signing input")
    sig = signer(signing_input.encode("ascii"))
    if not sig:
        raise BridgeTransportError("JWT signer returned empty signature")
    return f"{signing_input}.{base64url_encode(sig)}"


def sign_rs256_openssl(
    signing_input: str,
    private_key_pem: bytes,
    openssl_bin: str = "openssl",
    timeout_s: float = 10.0,
) -> str:
    """Signs a GitHub App JWT signing input with RS256 via the system OpenSSL CLI."""
    if not private_key_pem:
        raise BridgeTransportError("private_key_pem must be non-empty")

    def _openssl_sign(payload: bytes) -> bytes:
        fd, key_path = tempfile.mkstemp(prefix="vcs-bridge-key-", suffix=".pem")
        try:
            os.chmod(key_path, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(private_key_pem)
            try:
                proc = subprocess.run(
                    [openssl_bin, "dgst", "-sha256", "-sign", key_path, "-passin", "pass:"],
                    input=payload,
                    capture_output=True,
                    timeout=timeout_s,
                    check=False,
                )
            except (subprocess.TimeoutExpired, OSError) as exc:
                raise BridgeTransportError(f"openssl RS256 signing failed: {exc}") from exc
            if proc.returncode != 0 or not proc.stdout:
                err = proc.stderr.decode("utf-8", errors="replace").strip()
                raise BridgeTransportError(f"openssl RS256 signing failed: {err}")
            return proc.stdout
        finally:
            try:
                os.unlink(key_path)
            except OSError:
                pass

    return assemble_jwt(signing_input, _openssl_sign)


def token_needs_refresh(
    expires_at_epoch_secs: int,
    now_epoch_secs: int,
    refresh_margin_secs: int = 120,
) -> bool:
    """Returns True when an installation token is expired or inside the refresh margin."""
    if refresh_margin_secs < 0:
        raise BridgeTransportError("refresh_margin_secs must be >= 0")
    return now_epoch_secs >= max(0, expires_at_epoch_secs - refresh_margin_secs)


class InstallationTokenCache:
    """Expiry-aware installation token cache guarded by a fail-closed OwnerPolicy."""

    def __init__(
        self,
        policy: OwnerPolicy,
        max_entries: int = 64,
        refresh_margin_secs: int = 120,
    ) -> None:
        if max_entries <= 0:
            raise BridgeTransportError("max_entries must be > 0")
        if refresh_margin_secs < 0:
            raise BridgeTransportError("refresh_margin_secs must be >= 0")
        self._policy = policy
        self._max_entries = max_entries
        self._refresh_margin_secs = refresh_margin_secs
        self._entries: dict[int, tuple[str, RedactedToken, int]] = {}

    def put(
        self,
        installation_id: int,
        owner: str,
        token: RedactedToken,
        expires_at_epoch_secs: int,
        now_epoch_secs: int,
    ) -> None:
        if installation_id <= 0:
            raise BridgeTransportError("installation_id must be > 0")
        self._policy.check_owner(owner)
        if token_needs_refresh(expires_at_epoch_secs, now_epoch_secs, self._refresh_margin_secs):
            raise BridgeTransportError("installation token is expired or within refresh margin")
        self.evict_stale(now_epoch_secs)
        if installation_id not in self._entries and len(self._entries) >= self._max_entries:
            oldest = next(iter(self._entries))
            del self._entries[oldest]
        self._entries[installation_id] = (owner.strip().lower(), token, expires_at_epoch_secs)

    def get(
        self,
        installation_id: int,
        owner: str,
        now_epoch_secs: int,
    ) -> RedactedToken | None:
        self._policy.check_owner(owner)
        entry = self._entries.get(installation_id)
        if entry is None:
            return None
        stored_owner, token, expires_at = entry
        if stored_owner != owner.strip().lower():
            raise BridgeTransportError(f"installation owner mismatch for '{owner}'")
        if token_needs_refresh(expires_at, now_epoch_secs, self._refresh_margin_secs):
            del self._entries[installation_id]
            return None
        return token

    def evict_stale(self, now_epoch_secs: int) -> int:
        stale = [
            inst_id
            for inst_id, (_, _, exp) in self._entries.items()
            if token_needs_refresh(exp, now_epoch_secs, self._refresh_margin_secs)
        ]
        for inst_id in stale:
            del self._entries[inst_id]
        return len(stale)

