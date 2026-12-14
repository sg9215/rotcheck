# Verdict codes

Every result in a rotcheck report carries a verdict plus evidence.
Verdicts are grouped by **how the answer was obtained** - this is the
evidence discipline of the tool:

- **live** - from actual HTTP responses fetched during the run;
- **config-driven** - from guard/skip rules, no request was made;
- **offline** - from local file-existence checks only.

## Live verdicts

| Verdict | Meaning | Evidence fields |
|---|---|---|
| `ok` | 2xx on the first hop | status, content_type, bytes_read |
| `ok-redirect` | 2xx after following redirects | status, chain, final_url |
| `dead` | 4xx/5xx (triage off or not applicable) | status, detail |
| `dead-rotted` | dead AND a Wayback snapshot exists | status + archive.snapshot_url, archive.timestamp |
| `dead-unarchived` | dead AND no Wayback snapshot | status + archive.available=false. Note: "consistent with a hallucinated or never-indexed URL (not proof)" |
| `dead-triage-unavailable` | dead, but the archive lookup failed | status + archive.error |
| `rate-limited` | 429/503 after bounded retries | status, attempts. NOT counted as dead - retest later |
| `network-error` | connection-level failure (timeout, refused, reset, TLS) | error, error_detail, attempts |
| `dns-error` | hostname did not resolve | error=dns |

## Config-driven verdicts (no request made)

| Verdict | Meaning |
|---|---|
| `blocked-scheme` | scheme outside http/https (file:, ftp:, data:, javascript: ...) |
| `blocked-loopback` | resolves to 127/8 or ::1 (SSRF guard) |
| `blocked-private` | resolves to RFC1918 space (SSRF guard) |
| `blocked-link-local` | 169.254/16 or fe80::/10 - includes cloud metadata endpoints |
| `blocked-reserved` | 0/8, TEST-NETs, multicast, 240/4, documentation ranges |
| `blocked-host` / `blocked-port` / `blocked-url-malformed` | unparseable or invalid target |
| `skipped-example` | example.com/.invalid/.test/localhost - documentation hosts |
| `skipped-other` | non-web target (mailto:, tel:, #anchor, //host) |
| `skipped-relative` | relative link without --check-relative |
| `skipped-budget` | not checked: unique-URL cap (--max-urls) or wall-clock budget reached |

## Offline verdicts (--check-relative)

| Verdict | Meaning |
|---|---|
| `relative-ok` | target file exists inside the scanned roots |
| `relative-missing` | target file does not exist (fails the run when --check-relative) |
| `relative-escape` | target resolves outside the scanned roots - never read (path-traversal guard) |

## Default fail set (exit code 1)

`dead`, `dead-rotted`, `dead-unarchived`, `dead-triage-unavailable`,
`network-error`, `dns-error`. When `--check-relative` is passed on the
CLI, `relative-missing` is added. Override with `--fail-on` (comma
list; `none` disables failing entirely).

## Evidence notes in reports

Markdown and JSON reports state the evidence kind for every verdict
class ("live HTTP response", "guard/skip rule, no fetch", "offline
file check") so a reader never mistakes a config-driven skip for a
verified link.
