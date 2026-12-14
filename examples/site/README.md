# Demo docs for rotcheck

A tiny fixture tree showing what rotcheck does with each link shape.

- [Fine link](https://example.com/policy) - example host, skipped by default
- [Relative guide](./guide.md) - verified offline with --check-relative
- [Missing relative](./missing.md) - `relative-missing` with --check-relative
- [Prose links are checked](https://checked.example.dev/prose)

```
https://not-checked.example.dev/in-fence
```

- A `https://also-not-checked.example.dev` code span is ignored.
- [Mail](mailto:hi@example.com) - skipped-other
- [File](file:///etc/passwd) - blocked-scheme (guard, never fetched)
