<p align="center">
  <img src="assets/banner.png" alt="Rotcheck" width="880">
</p>

# Rotcheck

**Every link in your docs, verified before a reader clicks it.**

Rotcheck is a link-rot triage tool for AI agents: it scans
Markdown/HTML/text files, verifies that every http(s) link is actually
alive using SSRF-safe fetching, and then answers the question most
checkers skip - *why* is it dead? A dead link with a Wayback Machine
snapshot **rotted** (you get the archived copy as a fix). A dead link
with no snapshot anywhere is **consistent with a hallucinated URL**
(research found 3-13% of LLM citation URLs never existed). Rotcheck
also verifies relative file links offline, skips URLs inside code
blocks, and exits non-zero so CI can gate on it.

[![CI](https://github.com/sg9215/rotcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/sg9215/rotcheck/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org)
[![Dependencies](https://img.shields.io/badge/dependencies-0%20%28stdlib%20only%29-blue)](#install)
[![Tests](https://img.shields.io/badge/tests-174-brightgreen)](tests/)

## The problem

Two documented failure modes meet in every AI-assisted workflow that
produces documents:

1. **Link rot.** The Harvard Perma study found ~50% of links embedded
   in U.S. Supreme Court opinions no longer resolve, and ~75% of links
   in the Harvard Law Review ([Zittrain et al., "Perma" / "The
   Internet Is Rotting"](https://harvardlawreview.org/forum/vol-127/perma-scoping-and-addressing-the-problem-of-link-and-reference-rot-in-legal-citations)).
   READMEs and docs rot the same way.
2. **Hallucinated URLs.** Models invent plausible citations. A 2026
   arXiv study measured 3-13% of LLM citation URLs as hallucinated
   (no Wayback Machine record - likely never existed) and 5-18% as
   non-retrievable ([arXiv:2604.03173](https://arxiv.org/html/2604.03173v1)).
   The same write-ups flag the obvious next problem: an agent fetching
   model-suggested URLs is a textbook SSRF setup.

Existing link checkers (markdown-link-check, mlc, link-patrol) do
"alive or dead" and stop there. None are packaged as agent skills,
none triage dead links into rotted-vs-hallucinated, and none treat
SSRF as a first-class design constraint.

## What it does

| Capability | How |
|---|---|
| Link extraction | Markdown (inline, images, reference definitions, autolinks, bare URLs), HTML (href/src), plain text; fenced code blocks, inline code spans, HTML comments and frontmatter are deliberately ignored |
| Live verification | HEAD-first (GET fallback on 405/501), bounded redirects, response read cap, per-request timeout, one retry with backoff on transient errors |
| Rot triage | Dead links are queried against the Wayback availability API: snapshot → `dead-rotted` with the archived copy suggested; no snapshot → `dead-unarchived` ("consistent with hallucination", never "proof") |
| Relative links offline | `--check-relative` verifies `./guide.md` style targets exist on disk, with a path-traversal guard (`relative-escape`) |
| SSRF guard | Scheme allowlist (http/https only); every hostname is resolved and every resolved IP is checked against loopback/private/link-local/reserved networks; the guard re-runs on **every redirect hop**; catches decimal/hex IP obfuscation and IPv4-mapped IPv6 |
| Evidence-first reports | text/markdown/JSON; every verdict states its evidence kind - live HTTP response, config-driven guard rule, or offline file check; credentials in URLs are redacted everywhere |
| CI gate | Exit 0/1/2/3 semantics; `--check-relative` adds missing files to the fail set; deterministic, sorted output |
| Offline demo | `python3 -m rotcheck.demo` serves a fixture site on 127.0.0.1 (loopback explicitly allowed for the demo) and produces a real report with every verdict class |

## Why it is different

- **Triage, not just detection.** "404" is not an answer. Rotcheck
  separates rotted (fixable: use the snapshot) from never-existed
  (re-source it), based on evidence you can follow.
- **SSRF-safe by construction.** Untrusted URLs are untrusted data.
  The guard fails closed, re-validates every redirect hop, and the
  two bypass flags (`--allow-loopback`, `--allow-private`) are
  documented as dev/test-only.
- **Zero runtime dependencies.** The whole engine is Python stdlib
  (3.10+). Nothing to audit beyond ~2k lines you can read in an
  afternoon.
- **Honest evidence discipline.** Every verdict is labelled by how it
  was obtained. A test that did not run is never reported as a pass,
  and "no archive snapshot" is never reported as "hallucination
  proven".
- **Rate-limited ≠ dead.** 429/503 after bounded retries becomes
  `rate-limited`, so a busy server never fails your CI.

## Architecture

```
documents ──> extract (mask code, parse links, classify targets)
                   │
                   ├─ relative ──> offline existence check (traversal-guarded)
                   ├─ other/file:// ──> skipped / blocked-scheme
                   └─ http(s) ──> guard (resolve+check every IP)
                                      │
                                      └─> follow (bounded redirects,
                                            every hop re-guarded)
                                              │
                        2xx ──> ok            ├─ dead ──> triage (Wayback API)
                        429/503 ──> rate-limited
                        errors ──> network/dns-error
```

Modules: `rotcheck/extract.py` (parsing), `rotcheck/guard.py` (SSRF),
`rotcheck/fetch.py` (transport + redirect policy), `rotcheck/triage.py`
(Wayback), `rotcheck/scanner.py` (orchestration), `rotcheck/report.py`
(rendering/redaction), `rotcheck/cli.py` (args + exit codes),
`rotcheck/selfcheck.py` (18 offline invariants), `rotcheck/demo.py`
(loopback demo).

## Install

```bash
git clone https://github.com/sg9215/rotcheck
cd rotcheck
# no runtime install needed - stdlib only
python3 -m rotcheck --version
```

For development: `pip install -r requirements-dev.txt` (pytest only).

## Usage

```bash
# scan a docs tree, human report
python3 -m rotcheck docs/

# CI gate: fail on dead links AND missing relative targets, write report
python3 -m rotcheck docs/ --check-relative --format markdown \
    --out link-report.md

# machine-readable
python3 -m rotcheck docs/ --format json

# skip archive triage, 8 workers
python3 -m rotcheck docs/ --no-triage --workers 8

# offline self-check and demo (no internet needed)
python3 -m rotcheck.selfcheck
python3 -m rotcheck.demo --out demo-output
```

Exit codes: `0` clean · `1` failing verdicts (default: dead*,
network-error, dns-error; plus relative-missing when
`--check-relative`) · `2` usage error · `3` internal error.

Key flags: `--fail-on` (override the fail set, `none` disables), 
`--timeout`, `--max-redirects`, `--max-bytes`, `--max-urls`, 
`--workers`, `--retry`, `--backoff`, `--budget`, `--no-triage`,
`--no-skip-examples`, `--check-relative`, `--allow-loopback` /
`--allow-private` (DEV/TESTS ONLY). Full reference:
[references/usage.md](references/usage.md).

Example output (text):

```
rotcheck 1.0.0 - 2026-12-14T06:50:48Z
files scanned: 2 | unique urls: 5 | checked: 5
----------------------------------------------------------------
dead                         HTTP 404     http://127.0.0.1:43093/missing.html
rate-limited                 HTTP 429     http://127.0.0.1:43093/busy.html
relative-missing                          ./nope.md
relative-ok                               ./guide.md
ok                           HTTP 200     http://127.0.0.1:43093/ok.html
ok-redirect                  HTTP 200     http://127.0.0.1:43093/old.html
skipped-example                           https://example.com/policy
----------------------------------------------------------------
failing: 2 (fail_on: dead, dead-rotted, dead-triage-unavailable, dead-unarchived, dns-error, network-error, relative-missing)
```

## Configuration

No config file by design - everything is CLI flags with safe defaults
(10s timeout, 5 redirects, 2 MiB read cap, 500 URL cap, 300 s budget,
1 retry, 0.5 s backoff, 4 workers). Budgets exist so a hostile document
full of thousands of URLs produces a bounded, honest run
(`skipped-budget` verdicts) instead of a hang.

## Security model

- **What is contacted:** only URLs found in the scanned documents,
  plus the `archive.org` availability API when triage is enabled
  (default). Nothing else, no telemetry.
- **SSRF guard:** scheme allowlist; DNS resolution with per-address
  blocking (loopback, private, link-local, reserved - explicit
  network lists, identical across Python 3.10-3.13); guard re-run on
  every redirect hop; redirect cycles and schemes re-validated.
- **Output safety:** credentials redacted, control characters/ANSI
  stripped, markdown-breaking characters neutralised, URLs truncated.
- **Filesystem safety:** read-only scanning; oversize (>5 MiB) and
  binary files skipped; symlinks skipped; relative checks refuse to
  leave the scanned roots.
- **Known residual limitations (disclosed, not hidden):** DNS
  rebinding between resolution and connection is mitigated but not
  eliminable without a custom transport (https certificate checks
  make the practical risk low); HEAD 404s are trusted (standard
  checker behaviour); absence of a Wayback snapshot is not proof of
  hallucination. Full model: [references/security-model.md](references/security-model.md)
  and [SECURITY.md](SECURITY.md).

## Testing

174 tests, all offline (fake transport + fake resolver; the only real
sockets are loopback fixtures):

```bash
python3 -m pytest tests/ -q
python3 -m rotcheck.selfcheck     # 18 engine invariants
python3 -m rotcheck.demo          # end-to-end on a self-hosted site
```

The suite includes an adversarial security section: path traversal,
symlink escapes, scheme smuggling, credential redaction, ANSI/markdown
injection via reports, oversize responses, redirect loops, thousand-URL
budget bounds, and a repo-wide secret-pattern scan.

## Known limitations

- No anchor (`#fragment`) validation in v1.
- Relative links are checked against the local filesystem only - not
  resolved against a hosted site's URL space.
- HEAD-then-GET strategy trusts HEAD status codes (a documented,
  industry-standard trade-off).
- JavaScript-rendered pages and login-walled targets are out of scope.
- Wayback triage depends on archive.org availability; when it is
  unreachable the verdict is `dead-triage-unavailable`, never guessed.

## License

MIT - see [LICENSE](LICENSE).

## Contributing

Bug reports and PRs welcome. Please: keep the zero-runtime-dependency
property, add tests for any behaviour change (including adversarial
cases), and never weaken a test to make the suite pass. Run
`python3 -m pytest tests/ -q && python3 -m rotcheck.selfcheck` before
opening a PR.
