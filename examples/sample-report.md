<!-- Sample output, clearly labeled: generated from a SIMULATED scan using rotcheck's scripted test transport (the engine's fake DNS + fake HTTP). The URLs are fictional fixtures; the verdicts, layout and evidence kinds are real rotcheck output. -->

# rotcheck report

Tool version: 1.0.0 · Run: 2026-12-14T07:04:06Z

Every verdict below states its evidence kind: **live** verdicts come from actual HTTP responses fetched this run; **config-driven** verdicts come from guard/skip rules and involve no fetch; **offline** verdicts come from local file-existence checks only.

## Summary

| Verdict | Count | Evidence kind |
|---|---|---|
| dead-rotted | 1 | live response + Wayback Machine snapshot exists |
| network-error | 1 | connection-level failure, evidence in detail |
| ok | 1 | live HTTP response (2xx) |
| ok-redirect | 1 | live after redirect (2xx at final hop) |
| rate-limited | 1 | server returned 429/503 - not classified as dead |
| relative-ok | 1 | offline file-existence check |
| skipped-example | 1 | config-driven skip (documentation host) |

Failing verdicts: dead, dead-rotted, dead-triage-unavailable, dead-unarchived, dns-error, network-error · Failing links: 2 · Files scanned: 2 · Unique URLs: 6

## Links needing attention

- `https://blog.example-project.dev/2023/launch` → **dead-rotted** · HTTP 404 · `HTTP 404 - archive snapshot exists; suggest the archived copy`
  - `examples/site/README.md`:5
  - archived copy: `https://web.archive.org/web/20250101/https://blog.example-project.dev/2023/launch`
- `https://cdn.example-project.dev/busy` → **rate-limited** · HTTP 429 · `HTTP 429 after 2 attempt(s) - retest later`
  - `examples/site/README.md`:7
- `https://old-forum.example-project.dev/index` → **network-error** · `fake transport`
  - `examples/site/README.md`:6
- `./guide.md` → **relative-ok**
  - `examples/site/README.md`:9
