"""Dead-link triage via the Internet Archive Wayback Machine.

Given a dead URL, ask the Wayback availability API whether any snapshot
exists. This separates two very different failures:

- snapshot exists  -> the URL rotted; suggest the archived copy;
- no snapshot      -> consistent with a hallucinated URL that never
  existed (research found 3-13% of LLM citation URLs fall in this
  class; see references/verdict-codes.md).

The ONLY outbound destination is the archive.org availability API,
and only when the caller enables triage. Absence of a snapshot is
reported as "consistent with", never as proof.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import urllib.parse

from .fetch import FetchConfig, follow, real_once

AVAILABILITY_URL = "https://archive.org/wayback/available"
_MAX_RESPONSE = 64 * 1024


@dataclass
class TriageResult:
    status: str                     # available | empty | error
    snapshot_url: str | None = None
    timestamp: str | None = None
    error: str | None = None


def availability_api_url(url: str) -> str:
    """Build the availability-API request URL (pure; tested offline)."""
    return "%s?%s" % (AVAILABILITY_URL, urllib.parse.urlencode({"url": url}))


def wayback_lookup(url: str, cfg: FetchConfig, once=None) -> TriageResult:
    """Query the Wayback availability API for one dead URL.

    `once` is injectable for offline tests; defaults to the real
    transport. Single GET, response capped at 64 KiB, guard applies.
    """
    api = availability_api_url(url)
    fetch_cfg = FetchConfig(timeout=cfg.timeout, max_redirects=2,
                            max_bytes=_MAX_RESPONSE,
                            allow_loopback=False, allow_private=False,
                            retain_body=True)
    outcome = follow(api, "GET", fetch_cfg, once or real_once)
    if outcome.error or outcome.status is None:
        return TriageResult("error", error=outcome.error or "no-status")
    if outcome.status != 200:
        return TriageResult("error", error="api-status-%d" % outcome.status)
    return parse_wayback_payload(outcome.body)


def parse_wayback_payload(payload: bytes) -> TriageResult:
    """Parse the availability JSON. Pure function - tested offline."""
    try:
        text = (payload or b"")[:_MAX_RESPONSE].decode("utf-8", "replace")
        data = json.loads(text)
        closest = (data.get("archived_snapshots") or {}).get("closest") or {}
        if closest.get("available") and closest.get("url"):
            snap = str(closest["url"])
            if not snap.startswith(("http://", "https://")):
                return TriageResult("empty")
            return TriageResult("available", snapshot_url=snap,
                                timestamp=closest.get("timestamp"))
        return TriageResult("empty")
    except (ValueError, AttributeError):
        return TriageResult("error", error="bad-json")
