"""HTTP transport with guarded, bounded redirect handling.

All outbound behaviour is funnelled through one function - follow() -
so that every redirect hop re-runs the SSRF guard. The per-request
opener is injected (`once` callable), which keeps the whole engine
unit-testable offline: tests plug in a fake opener, the CLI uses
real_once() over urllib.

Bounded by design: per-request timeout, response read cap, redirect
cap and explicit redirect-loop detection. Errors are classified into
stable kinds ('timeout', 'dns', 'refused', 'reset', 'ssl', 'conn',
'proxy', 'too-many-redirects', 'redirect-loop', 'redirect-no-location',
'blocked-scheme', 'blocked-loopback', 'blocked-private', 'blocked-link-local',
'blocked-reserved', 'blocked-host', 'blocked-port', 'blocked-url-malformed').
"""
from __future__ import annotations

from dataclasses import dataclass, field
import socket
import urllib.error
import urllib.parse
import urllib.request

from .guard import ALLOWED_SCHEMES, check_url

USER_AGENT = "rotcheck/1.0 (+https://github.com/sg9215/rotcheck)"

TRANSIENT_KINDS = {"timeout", "refused", "reset", "conn", "proxy"}


class RedirectSignal(Exception):
    """Raised by an opener instead of following a redirect itself."""

    def __init__(self, location, status):
        super().__init__(location)
        self.location = location
        self.status = status


class TransportError(Exception):
    """Raised by an opener when the request could not complete."""

    def __init__(self, kind, detail=""):
        super().__init__(kind)
        self.kind = kind
        self.detail = detail


@dataclass
class FetchConfig:
    timeout: float = 10.0
    max_redirects: int = 5
    max_bytes: int = 2 * 1024 * 1024
    allow_loopback: bool = False
    allow_private: bool = False
    retain_body: bool = False
    resolver: object = None      # injectable getaddrinfo for offline tests


@dataclass
class OnceResult:
    status: int
    content_type: str | None = None
    bytes_read: int = 0
    truncated: bool = False
    body: bytes = b""


@dataclass
class FetchOutcome:
    url: str
    method: str = "HEAD"
    status: int | None = None
    final_url: str | None = None
    chain: list = field(default_factory=list)
    content_type: str | None = None
    bytes_read: int = 0
    truncated: bool = False
    body: bytes = b""
    error: str | None = None
    error_detail: str | None = None
    guard_reason: str | None = None


class _NoFollow(urllib.request.HTTPRedirectHandler):
    """Turn urllib's auto-redirect into a controllable signal."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        location = headers.get("Location")
        raise RedirectSignal(location, code)


_OPENER = urllib.request.build_opener(_NoFollow)


def _redact(url: str) -> str:
    """Drop userinfo credentials from a URL before it is stored anywhere."""
    try:
        parts = urllib.parse.urlsplit(url)
        if parts.username is None and parts.password is None:
            return url
        netloc = parts.hostname or ""
        if parts.port:
            netloc = "%s:%d" % (netloc, parts.port)
        return urllib.parse.urlunsplit(
            (parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    except ValueError:
        return url


def _classify_exception(exc: Exception) -> TransportError:
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return TransportError("timeout", "request timed out")
    if isinstance(exc, urllib.error.HTTPError):
        # HTTP errors are valid responses, not transport errors
        return TransportError("http", str(exc.code))
    if isinstance(exc, urllib.error.URLError):
        reason = getattr(exc, "reason", exc)
        return TransportError(*_classify_oserror(reason))
    if isinstance(exc, socket.gaierror):
        return TransportError("dns", "hostname resolution failed")
    if isinstance(exc, (ConnectionRefusedError,)):
        return TransportError("refused", "connection refused")
    if isinstance(exc, ConnectionResetError):
        return TransportError("reset", "connection reset")
    if isinstance(exc, (ConnectionError, BrokenPipeError)):
        return TransportError("conn", "connection error")
    if isinstance(exc, OSError):
        return TransportError(*_classify_oserror(exc))
    return TransportError("conn", "unexpected transport error")


def _classify_oserror(reason) -> tuple:
    name = type(reason).__name__
    text = str(reason)
    if isinstance(reason, socket.gaierror) or "Name or service not known" in text \
            or "nodename nor servname" in text or "getaddrinfo" in text:
        return ("dns", "hostname resolution failed")
    if isinstance(reason, (socket.timeout, TimeoutError)) or "timed out" in text:
        return ("timeout", "request timed out")
    if "Refused" in text or "refused" in text:
        return ("refused", "connection refused")
    if "reset" in text.lower():
        return ("reset", "connection reset")
    if "SSL" in text or "certificate" in text.lower():
        return ("ssl", "TLS/SSL error")
    if "proxy" in text.lower():
        return ("proxy", "proxy error")
    return ("conn", "%s: %s" % (name, text[:80]))


def real_once(url: str, method: str, cfg: FetchConfig) -> OnceResult:
    """One guarded HTTP request over urllib. Redirects raise."""
    req = urllib.request.Request(
        url, method=method,
        headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    try:
        with _OPENER.open(req, timeout=cfg.timeout) as resp:
            status = resp.status
            ctype = resp.headers.get("Content-Type")
            data = _read_capped(resp, cfg.max_bytes)
            return OnceResult(status, ctype, len(data),
                              len(data) >= cfg.max_bytes, data)
    except urllib.error.HTTPError as e:
        if 300 <= e.code < 400:
            raise RedirectSignal(e.headers.get("Location"), e.code) from e
        ctype = e.headers.get("Content-Type") if e.headers else None
        return OnceResult(e.code, ctype, 0, False)
    except urllib.error.URLError as e:
        # urllib wraps some errors; redirects surface as URLError too
        reason = getattr(e, "reason", None)
        if isinstance(reason, RedirectSignal):
            raise reason
        if isinstance(reason, Exception) and not isinstance(reason, OSError) \
                and not isinstance(reason, socket.gaierror):
            raise reason
        raise _classify_exception(e) from e
    except (RedirectSignal, TransportError):
        raise
    except Exception as e:                                   # noqa: BLE001
        raise _classify_exception(e) from e


def _read_capped(resp, cap: int) -> bytes:
    chunks = []
    total = 0
    while total < cap:
        block = resp.read(min(16384, cap - total))
        if not block:
            break
        chunks.append(block)
        total += len(block)
    return b"".join(chunks)


def follow(start_url: str, method: str, cfg: FetchConfig, once) -> FetchOutcome:
    """Guard-check and follow a URL through bounded redirects.

    `once(url, method, cfg) -> OnceResult` or raises RedirectSignal /
    TransportError. Every hop - including the first - must pass the
    SSRF guard before any byte is sent.
    """
    outcome = FetchOutcome(url=start_url, method=method, chain=[start_url])
    current = start_url
    seen = {start_url}
    hops = 0
    while True:
        guard = check_url(current, cfg.allow_loopback, cfg.allow_private,
                          resolver=cfg.resolver)
        if not guard.ok:
            outcome.chain = outcome.chain or [current]
            if guard.reason == "dns":
                outcome.error = "dns"
            else:
                outcome.error = "blocked-" + (guard.reason or "unknown")
                outcome.guard_reason = guard.reason
            outcome.error_detail = guard.detail
            outcome.final_url = current
            return outcome
        try:
            result = once(current, method, cfg)
        except RedirectSignal as sig:
            hops += 1
            if sig.location is None:
                outcome.error = "redirect-no-location"
                outcome.error_detail = "%d at %s" % (sig.status, current)
                outcome.final_url = current
                return outcome
            nxt = urllib.parse.urljoin(current, sig.location)
            try:
                scheme = urllib.parse.urlsplit(nxt).scheme.lower()
            except ValueError:
                scheme = "?"
            if scheme not in ALLOWED_SCHEMES:
                outcome.error = "blocked-scheme"
                outcome.error_detail = "redirect target scheme %r" % scheme[:20]
                outcome.chain = outcome.chain + [nxt]
                return outcome
            if nxt in seen:
                outcome.error = "redirect-loop"
                outcome.error_detail = "cycle via %s" % _redact(nxt)
                outcome.chain = outcome.chain + [nxt]
                return outcome
            seen.add(nxt)
            outcome.chain = outcome.chain + [nxt]
            current = nxt
            if hops > cfg.max_redirects:
                outcome.error = "too-many-redirects"
                outcome.error_detail = "limit %d" % cfg.max_redirects
                outcome.final_url = current
                return outcome
            continue
        except TransportError as terr:
            outcome.error = terr.kind
            outcome.error_detail = terr.detail[:200]
            outcome.final_url = current
            return outcome
        except Exception as exc:                              # noqa: BLE001
            terr = _classify_exception(exc)
            outcome.error = terr.kind
            outcome.error_detail = terr.detail[:200]
            outcome.final_url = current
            return outcome
        outcome.status = result.status
        outcome.final_url = _redact(current)
        outcome.content_type = result.content_type
        outcome.bytes_read = result.bytes_read
        outcome.truncated = result.truncated
        if cfg.retain_body:
            outcome.body = result.body
        outcome.chain = outcome.chain or [current]
        return outcome


def classify_status(status: int | None) -> str:
    """Map an HTTP status to the transient/ok/dead class."""
    if status is None:
        return "error"
    if 200 <= status < 300:
        return "ok"
    if status in (429, 503):
        return "transient"
    if 400 <= status < 600:
        return "dead"
    return "error"
