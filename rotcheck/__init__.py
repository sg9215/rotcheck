"""rotcheck - link-rot triage for AI agents.

Scans Markdown/HTML/text files, verifies every http(s) link is alive
with SSRF-safe fetching, classifies dead links as rotted (an archive
snapshot exists) or likely hallucinated (no Wayback record), and can
verify relative file links offline.

Zero runtime dependencies: standard library only.
"""

__version__ = "1.0.0"
