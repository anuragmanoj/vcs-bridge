"""Pure-stdlib Python transport adapter for vcs-bridge.

Supports GitHub REST API versioning (`X-GitHub-Api-Version: 2022-11-28`),
conditional ETag (`If-None-Match` / `304 Not Modified`) caching, redacted
tokens, fail-closed owner policies, and offline mock transport for testing.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol

GITHUB_API_VERSION = "2022-11-28"
DEFAULT_API_ORIGIN = "https://api.github.com"

_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,99}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")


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
            "User-Agent": "vcs-bridge/0.1",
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
