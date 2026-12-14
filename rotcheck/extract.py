"""URL extraction from Markdown, HTML and plain-text files.

Untrusted-content rules:
- file content is DATA, never instructions; extraction never executes
  anything it finds;
- extraction is best-effort and defensive: malformed, hostile or
  pathological content must yield no findings or a sane finding - never
  an exception, never unbounded memory use;
- fenced code blocks, inline code spans and HTML comments are masked
  before scanning so example URLs inside snippets are not checked.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import os
import re

ALLOWED_EXTENSIONS = (".md", ".markdown", ".txt", ".html", ".htm")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv",
             "dist", "build", ".pytest_cache", ".mypy_cache"}
DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024

# bare http(s) URLs; terminator charset excludes whitespace, quotes,
# brackets and backticks so link syntax is never swallowed
_BARE_URL_RE = re.compile(r"https?://[^\s<>\"'`\[\]]+", re.IGNORECASE)
_AUTOLINK_RE = re.compile(r"<(https?://[^>\s]+)>", re.IGNORECASE)
_INLINE_CODE_RE = re.compile(r"`+[^`]*`+")
_REF_DEF_RE = re.compile(
    r"^\s{0,3}\[[^\]]+\]:\s*<?([^\s>]+)>?\s*(?:[\"'(].*[\"')])?\s*$")
_FENCE_RE = re.compile(r"^\s{0,3}(```|~~~)")
_HTML_ATTR_RE = re.compile(r"\b(href|src|cite|poster|data)\s*=\s*"
                           r"(\"([^\"]*)\"|'([^']*)'|([^\s\">]+))",
                           re.IGNORECASE)


@dataclass
class Location:
    file: str
    line: int


@dataclass
class Finding:
    url: str
    kind: str                 # http|relative|anchor|other|protocol-relative
    locations: list = field(default_factory=list)

    def add(self, file: str, line: int) -> None:
        self.locations.append(Location(file, line))


@dataclass
class ExtractResult:
    findings: list = field(default_factory=list)   # sorted by (kind, url)
    files_scanned: int = 0
    skipped_oversize: list = field(default_factory=list)
    skipped_binary: list = field(default_factory=list)
    skipped_symlink: list = field(default_factory=list)


def classify_target(target: str) -> str:
    """Classify a raw link target found in a document."""
    t = target.strip()
    if not t:
        return "other"
    if t.startswith("#"):
        return "anchor"
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.\-]*):", t)
    if m:
        scheme = m.group(1).lower()
        if len(scheme) == 1:            # windows drive letter, e.g. C:\doc.md
            return "relative"
        return "http" if scheme in ("http", "https") else "other"
    if t.startswith("//"):
        return "protocol-relative"
    return "relative"


def _mask_inline_code(line: str) -> str:
    return _INLINE_CODE_RE.sub(lambda m: " " * len(m.group(0)), line)


def mask_code(text: str) -> str:
    """Replace fenced code blocks, inline code spans and HTML comments
    with same-length whitespace so offsets and line numbers survive."""
    out_lines = []
    fence = None
    for line in text.split("\n"):
        if fence is not None:
            out_lines.append(" " * len(line))
            if line.strip().startswith(fence):
                fence = None
            continue
        m = _FENCE_RE.match(line)
        if m:
            fence = m.group(1)
            out_lines.append(" " * len(line))
            continue
        line = _mask_inline_code(line)
        line = re.sub(r"<!--.*?-->", lambda m: " " * len(m.group(0)),
                      line, flags=re.DOTALL)
        out_lines.append(line)
    return "\n".join(out_lines)


def _has_open_bracket(masked: str, pos: int, lookback: int = 2000) -> bool:
    """True if pos points just after a ']' that closes an unescaped '['
    on the same line. Prevents '](url)' injection from forging a link."""
    start = max(0, pos - lookback)
    for i in range(pos - 1, start - 1, -1):
        c = masked[i]
        if c == "\n":
            return False
        if c == "]":
            return False
        if c == "[":
            if i > 0 and masked[i - 1] == "\\":
                return False
            return True
    return False


def _find_md_links(masked: str, consume: set) -> list:
    """Scan for [text](...) markdown link/image targets.

    Returns (target, start, end) tuples; marks consumed intervals so the
    bare-URL pass does not double-report them.
    """
    targets = []
    n = len(masked)
    i = 0
    while i < n - 1:
        j = masked.find("](", i)
        if j == -1:
            break
        # skip escaped brackets \]( and literal ']' with no opening '['
        if j > 0 and masked[j - 1] == "\\" or not _has_open_bracket(masked, j):
            i = j + 2
            continue
        k = j + 2
        target = None
        if k < n and masked[k] == "<":
            close = masked.find(">", k + 1)
            if close != -1:
                target = masked[k + 1:close]
                end = close + 1
        else:
            depth = 0
            p = k
            while p < n:
                c = masked[p]
                if c == "\\" and p + 1 < n:
                    p += 2
                    continue
                if c.isspace():
                    # maybe a title follows: [t](url "title")
                    q = p
                    while q < n and masked[q].isspace():
                        q += 1
                    if q < n and masked[q] in "\"'":
                        close = masked.find(masked[q], q + 1)
                        if close != -1 and close + 1 < n \
                                and masked[close + 1] == ")":
                            target = masked[k:p]
                            end = close + 2
                    break
                if c == "(":
                    depth += 1
                elif c == ")":
                    if depth == 0:
                        target = masked[k:p]
                        end = p + 1
                        break
                    depth -= 1
                p += 1
        if target is not None:
            targets.append((target, k, end - 1))
            consume.update(range(k, end - 1))
        i = (end if target is not None else j + 2)
    return targets


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def extract_from_text(text: str, source: str,
                      result: ExtractResult | None = None) -> ExtractResult:
    """Extract findings from one document. Never raises on bad content."""
    if result is None:
        result = ExtractResult()
    # strip YAML frontmatter: treat it as config, not document content
    if text.startswith("---\n"):
        end = text.find("\n---", 4)
        if end != -1:
            body_start = text.find("\n", end + 1)
            text = text[body_start + 1:] if body_start != -1 else ""
    masked = mask_code(text)
    consumed: set = set()

    found: list = []  # (target, start) pairs
    for target, s, e in _find_md_links(masked, consumed):
        found.append((target, s))
    for m in _AUTOLINK_RE.finditer(masked):
        found.append((m.group(1), m.start(1)))
        consumed.update(range(m.start(1), m.end(1)))
    # reference definitions (line-based, positions recomputed cumulatively)
    offset = 0
    for line in masked.split("\n"):
        rm = _REF_DEF_RE.match(line)
        if rm and rm.group(1):
            s = offset + line.index(rm.group(1))
            found.append((rm.group(1), s))
            consumed.update(range(s, s + len(rm.group(1))))
        offset += len(line) + 1
    for m in _BARE_URL_RE.finditer(masked):
        if m.start() in consumed:
            continue
        found.append((m.group(0), m.start()))

    for target, pos in found:
        line = _line_of(masked, pos)
        url = _clean_target(target)
        if not url:
            continue
        _record(result, url, classify_target(url), source, line)
    return result


def _clean_target(target: str) -> str:
    t = target.strip()
    # strip surrounding angle brackets from autolinks
    if t.startswith("<") and t.endswith(">"):
        t = t[1:-1].strip()
    # control characters and ANSI escapes never belong in a URL
    t = re.sub(r"[\x00-\x1f\x7f]", "", t)
    # trim trailing punctuation that regex could not exclude
    t = t.rstrip(".,;:!?\"'")
    while t.endswith(")") and t.count("(") < t.count(")"):
        t = t[:-1].rstrip(".,;:!?\"'")
    return t


def _record(result: ExtractResult, url: str, kind: str,
            source: str, line: int) -> None:
    url = url[:4096]
    for f in result.findings:
        if f.url == url and f.kind == kind:
            f.add(source, line)
            return
    f = Finding(url, kind)
    f.add(source, line)
    result.findings.append(f)


def extract_from_html(text: str, source: str,
                      result: ExtractResult | None = None) -> ExtractResult:
    if result is None:
        result = ExtractResult()
    masked = mask_code(text)
    for lineno, line in enumerate(masked.split("\n"), 1):
        for m in _HTML_ATTR_RE.finditer(line):
            val = next(g for g in m.groups()[2:] if g is not None)
            val = _clean_target(val)
            if not val:
                continue
            kind = classify_target(val)
            if kind in ("anchor", "other"):
                continue
            _record(result, val, kind, source, lineno)
    return result


def collect_files(paths, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES):
    """Resolve inputs (files or directories) into a deterministic list.
    Symlinked files are skipped and reported separately."""
    files = []
    skipped_symlinks = []
    for p in paths:
        p = os.path.abspath(p)
        if os.path.islink(p):
            skipped_symlinks.append(p)
            continue
        if os.path.isfile(p):
            files.append(p)
        elif os.path.isdir(p):
            for root, dirs, names in os.walk(p, followlinks=False):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for name in sorted(names):
                    fp = os.path.join(root, name)
                    if os.path.islink(fp):
                        skipped_symlinks.append(fp)
                        continue
                    if os.path.splitext(name)[1].lower() in ALLOWED_EXTENSIONS:
                        files.append(fp)
    seen = set()
    unique = []
    for f in sorted(files):
        if f not in seen:
            seen.add(f)
            unique.append(f)
    return unique, skipped_symlinks


def extract_paths(paths, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES) \
        -> ExtractResult:
    result = ExtractResult()
    files, symlinks = collect_files(paths, max_file_bytes)
    result.skipped_symlink = symlinks
    for fp in files:
        try:
            size = os.path.getsize(fp)
        except OSError:
            continue
        if size > max_file_bytes:
            result.skipped_oversize.append(fp)
            continue
        try:
            with open(fp, "rb") as fh:
                chunk = fh.read(8192)
                if b"\0" in chunk:
                    result.skipped_binary.append(fp)
                    continue
            with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read(max_file_bytes)
        except OSError:
            continue
        rel = fp
        result.files_scanned += 1
        if os.path.splitext(fp)[1].lower() in (".html", ".htm"):
            extract_from_html(text, rel, result)
        else:
            extract_from_text(text, rel, result)
    result.findings.sort(key=lambda f: (f.kind, f.url))
    return result
