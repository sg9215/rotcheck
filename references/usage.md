# Rotcheck - usage reference

Complete flag reference and operational recipes. The SKILL.md contains
the quick command map; this file is the deep reference.

## Invocation

```
python3 -m rotcheck PATH [PATH ...] [OPTIONS]
python3 scripts/rotcheck.py PATH [PATH ...] [OPTIONS]   # equivalent
```

PATH is a file or directory. Directories are walked recursively;
`.git`, `node_modules`, `__pycache__`, `.venv`, `venv`, `dist`,
`build`, `.pytest_cache`, `.mypy_cache` are always skipped; only
`.md`, `.markdown`, `.txt`, `.html`, `.htm` files are scanned; files
over `--max-file-bytes` (5 MiB) and binary/symlinked files are
recorded as skipped, never read.

## All flags

| Flag | Default | Meaning |
|---|---|---|
| `--format text\|markdown\|json` | text | report format |
| `--out FILE` | - | also write the report to FILE (single file) |
| `--fail-on VERDICTS` | dead*,network-error,dns-error | comma-separated fail set; `none` disables failing; explicit lists are used verbatim |
| `--check-relative` | off | verify relative links exist on disk (offline); adds `relative-missing` to the default fail set |
| `--timeout S` | 10 | per-request timeout (1-60) |
| `--max-redirects N` | 5 | redirect cap per URL (0-20) |
| `--max-bytes N` | 2 MiB | response read cap per request (1 KiB - 16 MiB) |
| `--max-urls N` | 500 | unique URL cap per run (1-5000); overflow becomes `skipped-budget` |
| `--max-file-bytes N` | 5 MiB | files above this are skipped unread |
| `--workers N` | 4 | concurrent fetches; 1 gives fully deterministic ordering |
| `--retry N` | 1 | retries for transient failures (0-5) |
| `--backoff S` | 0.5 | sleep between retries (0-30) |
| `--budget S` | 300 | wall-clock budget for the whole run (1-3600) |
| `--no-triage` | off | skip Wayback Machine lookups for dead links |
| `--no-skip-examples` | off | also check example.com/.invalid/.test/localhost |
| `--allow-loopback` | off | DEV/TESTS ONLY: permit fetching 127/8, ::1 |
| `--allow-private` | off | DEV/TESTS ONLY: permit private/link-local ranges |
| `--quiet` | off | report goes to --out only, not stdout |
| `--version` | - | print version and exit |

Validation errors (values outside the documented ranges) exit 2.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | no verdicts in the fail set |
| 1 | at least one failing verdict (see references/verdict-codes.md) |
| 2 | usage/config error (bad flag value, missing path, unwritable --out) |
| 3 | internal error |

## Recipes

### Pre-publish gate for a README

```bash
python3 -m rotcheck README.md docs/ --check-relative \
    --format markdown --out link-report.md
```

Read the "Links needing attention" section top-down: `dead-*` first
(apply the suggested archive copy or fix the URL), then
`network-error`/`dns-error` (maybe transient - rerun), then
`relative-missing` (fix the path). Publish only when the command
exits 0.

### Hallucination audit for agent-written text

Save the agent's report as .md, then:

```bash
python3 -m rotcheck agent-report.md
```

Any `dead-unarchived` verdict (404 + no Wayback record) is a
hallucination candidate - ask the agent to re-source it. Any
`dead-rotted` verdict is real-but-old - prefer the archived copy for
stability.

### Minimal CI step

```yaml
- name: Link gate
  run: |
    python3 -m rotcheck docs/ --check-relative \
      --format markdown --out link-report.md
- uses: actions/upload-artifact@v4
  if: always()
  with:
    name: link-report
    path: link-report.md
```

### Large repositories

Raise the URL cap and budget, keep workers moderate:

```bash
python3 -m rotcheck . --max-urls 3000 --budget 900 --workers 8
```

### Reproducible runs

`--workers 1` produces byte-identical reports across runs given the
same inputs and stable upstream responses (except timestamps and
elapsed time in the JSON header).

## Reading reports

- **JSON** is the contract for tooling: stable keys, sorted results,
  full (redacted) URLs, per-URL archive evidence.
- **Markdown** is PR-ready: summary table with evidence kinds, then
  per-verdict sections with file:line locations.
- **Text** is the console view: one line per verdict.

Every verdict's meaning and evidence fields are documented in
[verdict-codes.md](verdict-codes.md); the guard's behaviour and the
residual-risk disclosures are in [security-model.md](security-model.md).

## What is NOT checked (v1 scope)

- `#fragment` anchors within pages.
- Relative links resolved against a hosted site's URL space (only the
  local filesystem is consulted).
- Page *content* correctness, JS-rendered targets, login-walled
  resources.
- Non-web URIs (mailto:, tel:, irc:, ...) beyond scheme classification.
