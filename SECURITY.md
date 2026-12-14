# Security Policy

## Supported version

Rotcheck 1.0.x.

## Reporting a vulnerability

Open a GitHub issue marked `security` or contact the maintainer
directly. Please include: affected component (extract / guard / fetch /
triage / scanner / report / cli), a minimal reproduction, and expected
vs actual behaviour. Do not include real credentials or live secrets
in reports - use the loopback fixtures.

## Security model in one page

**Data flow.** rotcheck reads local files, extracts URLs, and fetches
them over http/https. Extracted URLs are untrusted data produced by
humans or AI models. File contents are never executed.

**Outbound destinations.** Exactly two classes:
1. the URLs found in the scanned documents (subject to the guard);
2. `https://archive.org/wayback/available` - only for triage of dead
   links when triage is enabled (default). No other destinations, no
   telemetry, no auto-updates.

**SSRF guard (rotcheck/guard.py).**
- Scheme allowlist: http and https only. `file:`, `ftp:`, `gopher:`,
  `ws:`, `data:`, `javascript:` etc. are surfaced as `blocked-scheme`
  and never fetched.
- Every hostname is resolved via `socket.getaddrinfo` and EVERY
  resolved address is classified against explicit network lists:
  loopback (127/8, ::1), private (10/8, 172.16/12, 192.168/16,
  fc00::/7), link-local (169.254/16, fe80::/10), reserved (0/8,
  100.64/10, TEST-NETs, 224/4, 240/4, 2001:db8::/32, ff00::/8 ...).
  This catches decimal (`http://2130706433/`) and hex
  (`http://0x7f000001/`) obfuscation and IPv4-mapped IPv6
  (`::ffff:127.0.0.1`).
- The guard re-runs for every redirect hop inside `fetch.follow`;
  redirect targets outside http/https are blocked; redirect loops are
  detected and capped.
- Bypass flags `--allow-loopback` and `--allow-private` exist for the
  offline demo and tests only and are documented as such.

**Bounded resources.** Per-request timeout (10s default), redirect
cap (5), response read cap (2 MiB), unique-URL cap (500), wall-clock
budget (300 s), bounded retries with backoff. A document with 10,000
hostile URLs yields a bounded run with `skipped-budget` verdicts, not
a hang.

**Filesystem.** Read-only scanning. Files >5 MiB skipped
(`skipped-oversize`), binary files skipped, symlinks skipped.
`--check-relative` verifies existence only (stat, no read) and refuses
targets whose real path leaves the scanned roots (`relative-escape`).

**Output handling.** Untrusted URL text is sanitized before rendering:
control characters and ANSI escapes stripped, markdown code-span
breakers neutralised, table pipes escaped, URLs truncated. URL
credentials are redacted in every renderer (text, markdown, JSON) and
in redirect-chain evidence.

**Secrets.** No credentials are read, required or stored. The test
suite scans the repository for token-shaped strings as a regression
gate.

## Known limitations (disclosed)

- **DNS rebinding window.** rotcheck resolves and validates addresses,
  then urllib performs its own resolution. A pathological resolver
  could serve different addresses to the two lookups. For https
  targets the hostname certificate check makes this practically
  harmless; for http targets the window remains. Eliminating it
  requires a custom pinned transport - tracked as a known trade-off,
  not a hidden flaw.
- **HEAD trust.** As with virtually all link checkers, a HEAD 404 is
  taken at face value (GET fallback only on 405/501).
- **Triage asymmetry.** "No Wayback snapshot" supports, but cannot
  prove, that a URL never existed.
