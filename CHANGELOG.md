# Changelog

All notable changes to this project are documented here. The format
follows Keep a Changelog and the project uses semantic versioning.

## [1.0.0] - 2026-12-14

### Added

- Link extraction for Markdown (inline links, images, reference
  definitions, autolinks, bare URLs), HTML (href/src) and plain text,
  with code fences, inline code spans, HTML comments and frontmatter
  deliberately excluded from checking.
- Live verification engine: HEAD-first with GET fallback on 405/501,
  bounded redirects re-guarded at every hop, 2 MiB response read cap,
  per-request timeout, one retry with backoff on transient failures.
- SSRF guard: http/https scheme allowlist; resolution of every target
  with per-address blocking of loopback, private, link-local and
  reserved networks (explicit lists, identical on Python 3.10-3.13);
  decimal/hex IP obfuscation and IPv4-mapped IPv6 caught; explicit
  dev-only bypass flags.
- Rot triage via the Wayback Machine availability API (single
  documented endpoint, opt-out): dead links become `dead-rotted`
  (snapshot suggested) or `dead-unarchived` (consistent with
  hallucination, explicitly not proof); triage failures surface as
  `dead-triage-unavailable`.
- Relative-link verification (`--check-relative`): offline existence
  checks with realpath containment - traversal attempts surface as
  `relative-escape` and are never read.
- Evidence-first reporting in text/markdown/JSON: every verdict states
  its evidence kind (live response, config-driven rule, offline file
  check); credentials redacted; control characters and ANSI escapes
  stripped; markdown-breaking characters neutralised; URL budget
  (`--max-urls`) and wall-clock budget with `skipped-budget` verdicts.
- CLI with deterministic exit codes (0/1/2/3) and validated arguments.
- Offline demo (`python3 -m rotcheck.demo`): self-hosted loopback
  fixture site exercising every verdict class, no external network.
- Offline selfcheck (`python3 -m rotcheck.selfcheck`): 18 engine
  invariants.
- 174 tests including an adversarial security suite: path traversal,
  symlink escapes, scheme smuggling, credential redaction, report
  injection, oversize responses, redirect loops, bounded work,
  repo-wide secret-pattern scan.
- CI workflow: pytest on Python 3.10 and 3.12, selfcheck, demo with
  report artifact.
