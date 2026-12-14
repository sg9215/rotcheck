# Contributing to Rotcheck

Thanks for considering a contribution. Rotcheck is a small, security
focused tool - please keep it that way.

## Ground rules

1. **Zero runtime dependencies.** The engine must stay on the Python
   standard library (3.10+). Dev tooling (pytest) is fine.
2. **Tests for every behaviour change.** New behaviour needs new tests;
   bug fixes need a regression test. Never weaken or delete a test to
   make the suite pass.
3. **Security changes need an adversarial test.** If you touch the
   guard, transport, extraction or reporting, add a case that tries to
   break your change.
4. **No new outbound destinations.** The security model documents
   exactly what rotcheck contacts. Anything new must be opt-in,
   documented, and guarded.
5. **Honest reporting.** Verdicts state their evidence. Never turn a
   skip into a pass or an assumption into a claim.

## Local checks before a PR

```bash
python3 -m pytest tests/ -q          # 174 tests, offline
python3 -m rotcheck.selfcheck        # 18 invariants
python3 -m rotcheck.demo             # end-to-end on loopback
```

All three must pass. CI runs the same suite on Python 3.10 and 3.12.

## Code style

- Standard library only; type hints on public functions; docstrings
  on modules.
- Fail closed and bounded: timeouts, caps, explicit error kinds.
- Deterministic output: sorted results, stable ordering.

## Reporting security issues

See SECURITY.md at the repository root.
