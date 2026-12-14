# Rotcheck - security model

This document is the full threat model. The short version lives in
SECURITY.md; the code-level detail is in `rotcheck/guard.py` and
`rotcheck/fetch.py` docstrings.

## Trust boundaries

1. **Documents on disk** - may be written by anyone (humans, agents,
   attackers via PRs). Content is data, never instructions: extraction
   never executes, evaluates or imports anything it finds.
2. **Extracted URLs** - untrusted. They decide where requests go, so
   the guard treats every one of them as hostile until proven public.
3. **HTTP responses** - untrusted. Bodies are only read (bounded),
   never parsed as code; headers are reduced to Content-Type evidence.
4. **Reports** - derived from untrusted strings, therefore sanitized
   before rendering (see "Output safety").

## Threats and mitigations

### T1 - SSRF into private networks
Untrusted URL points at 127.0.0.1, 10.x, 169.254.169.254 (cloud
metadata), etc.
**Mitigation:** scheme allowlist; DNS resolution of every target with
per-address classification against explicit network lists; fails
closed; guard re-run on every redirect hop; obfuscated numeric hosts
(decimal/hex) and IPv4-mapped IPv6 are caught by resolution, not
string matching. Redirect targets outside http/https are rejected.

### T2 - DNS rebinding
Resolver returns a public IP for validation, then a private IP for the
actual connection.
**Mitigation:** per-hop re-validation shrinks the window; https
certificate verification makes name/IP mismatch fatal for TLS
targets. **Residual risk:** for http targets a same-connection
rebinding cannot be fully excluded without a pinned custom transport.
Disclosed, not hidden.

### T3 - Redirect abuse
Public URL redirects to internal space, another scheme, or loops
forever.
**Mitigation:** every hop is guard-checked; scheme re-validated; loop
detection + hard redirect cap (default 5); redirect chains recorded as
evidence.

### T4 - Resource exhaustion via hostile documents
A document with 10,000 URLs or a server streaming gigabytes.
**Mitigation:** unique-URL cap, wall-clock budget, per-request
timeout, 2 MiB read cap, bounded retries, oversize/binary/symlink file
skips. Overflow yields `skipped-budget`, never a hang or OOM.

### T5 - Path traversal via relative links
`[x](../../../../etc/passwd)` or symlinked documents.
**Mitigation:** existence-only checks (stat, no read); realpath
containment inside the scanned roots (`relative-escape`); symlinks
never followed during file collection.

### T6 - Credential leakage
A document contains `https://user:pass@host/...`.
**Mitigation:** urllib does not auto-send URL userinfo; every renderer
(text/markdown/JSON) redacts userinfo from URLs, final URLs and
redirect chains before output.

### T7 - Report injection
A URL contains markdown control characters, ANSI escapes, backticks,
pipes or `](...)` sequences designed to break out of code spans or
forge links in the report.
**Mitigation:** extraction requires a balanced `[...](...)` structure
(injection `](url)` without an opening bracket cannot forge a
markdown link); renderer strips control/ANSI characters, neutralises
backticks inside code spans, escapes table pipes, truncates long
strings.

### T8 - Secret leakage through the repository
**Mitigation:** no credentials are read or required; the test suite
includes a repo-wide scan for token-shaped strings
(`test_no_secret_patterns_in_repo`) and a no-eval/no-exec/no-shell
source scan.

### T9 - False success / false alarm
**Mitigation:** rate-limited (429/503) is never reported dead;
triage failures become `dead-triage-unavailable` rather than guesses;
every verdict carries its evidence kind; exit codes are deterministic
functions of the fail set.

## Deliberate scope cuts (v1)

- No anchor validation, no JS rendering, no login flows, no POSTing.
- No content correctness checks - rotcheck is a link gate, not a
  fact-checker.
- Wayback triage is opt-out, never opt-in-by-stealth: it contacts
  exactly one documented endpoint.
