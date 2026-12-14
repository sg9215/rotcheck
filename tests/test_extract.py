"""Extraction tests: markdown, HTML, plain text, code masking,
punctuation trimming, dedupe, locations, defensive behaviour."""
import os

from rotcheck.extract import (classify_target, extract_from_html,
                              extract_from_text, extract_paths,
                              mask_code)


def extract_urls(text, kind="http"):
    result = extract_from_text(text, "doc.md")
    return [f.url for f in result.findings if f.kind == kind]


def all_findings(text):
    result = extract_from_text(text, "doc.md")
    return {f.url: f.kind for f in result.findings}


def test_inline_link():
    assert extract_urls("[docs](https://docs.example.dev/guide)") == \
        ["https://docs.example.dev/guide"]


def test_image_target():
    assert extract_urls("![logo](https://img.example.dev/logo.png)") == \
        ["https://img.example.dev/logo.png"]


def test_reference_definition():
    assert extract_urls("[repo]: https://git.example.dev/repo\n"
                        "See [repo].") == ["https://git.example.dev/repo"]


def test_reference_definition_angle():
    assert extract_urls("[r]: <https://git.example.dev/r2>") == \
        ["https://git.example.dev/r2"]


def test_autolink():
    assert extract_urls("Visit <https://auto.example.dev/x> today") == \
        ["https://auto.example.dev/x"]


def test_bare_url():
    assert extract_urls("bare https://bare.example.dev/a end") == \
        ["https://bare.example.dev/a"]


def test_bare_url_trailing_period():
    assert extract_urls("see https://bare.example.dev/a.") == \
        ["https://bare.example.dev/a"]


def test_bare_url_trailing_paren():
    text = "(see https://bare.example.dev/a)"
    assert extract_urls(text) == ["https://bare.example.dev/a"]


def test_fenced_code_skipped():
    text = "```\nhttps://inside.example.dev/a\n```"
    assert extract_urls(text) == []


def test_tilde_fence_skipped():
    text = "~~~\nhttps://inside.example.dev/b\n~~~"
    assert extract_urls(text) == []


def test_inline_code_skipped():
    assert extract_urls("run `pip install https://skip.example.dev/x`") == []


def test_html_comment_skipped():
    assert extract_urls("<!-- https://comment.example.dev/x -->") == []


def test_frontmatter_skipped():
    text = "---\ntitle: x\nurl: https://meta.example.dev/y\n---\nbody"
    assert extract_urls(text) == []


def test_unclosed_fence_masks_rest():
    assert extract_urls("```\nhttps://a.example.dev never closed") == []


def test_title_in_link():
    assert extract_urls('[t](https://t.example.dev/a "title")') == \
        ["https://t.example.dev/a"]


def test_nested_parens_in_url():
    assert extract_urls("[t](https://n.example.dev/a(b))") == \
        ["https://n.example.dev/a(b)"]


def test_injection_not_markdown_link():
    # '](url)' without an opening bracket must not parse as a link
    urls = extract_urls("safe ](https://evil.example.dev/x) text")
    # the bare-URL pass still sees it as plain data - that is intended
    assert urls == ["https://evil.example.dev/x"]
    findings = all_findings("safe ](https://evil.example.dev/x) text")
    assert findings == {"https://evil.example.dev/x": "http"}


def test_escaped_bracket_not_link():
    text = r"\[not a link\](https://esc.example.dev/x)"
    assert extract_urls(text) == ["https://esc.example.dev/x"]


def test_link_text_url_also_captured():
    # a URL shown as link text is also a URL the reader sees
    found = all_findings("[https://text.example.dev](https://t.example.dev)")
    assert found == {"https://text.example.dev": "http",
                     "https://t.example.dev": "http"}


def test_anchor_skipped():
    assert all_findings("[jump](#section)") == {"#section": "anchor"}


def test_mailto_other():
    assert all_findings("[mail](mailto:a@b.example.dev)") == \
        {"mailto:a@b.example.dev": "other"}


def test_file_scheme_classified_other():
    assert all_findings("[f](file:///etc/passwd)") == \
        {"file:///etc/passwd": "other"}


def test_protocol_relative():
    assert all_findings("[p](//cdn.example.dev/x)") == \
        {"//cdn.example.dev/x": "protocol-relative"}


def test_windows_drive_relative():
    assert all_findings("[w](C:\\docs\\page.md)") == \
        {"C:\\docs\\page.md": "relative"}


def test_relative_classified():
    assert all_findings("[r](./guide.md)") == {"./guide.md": "relative"}


def test_html_extraction():
    result = extract_from_html(
        '<a href="https://h.example.dev/a">x</a>'
        '<img src="https://h.example.dev/i.png">',
        "page.html")
    urls = {f.url for f in result.findings}
    assert urls == {"https://h.example.dev/a",
                    "https://h.example.dev/i.png"}


def test_html_javascript_href_ignored():
    result = extract_from_html('<a href="javascript:void(0)">x</a>',
                               "page.html")
    assert result.findings == []


def test_dedupe_merges_locations():
    text = "[a](https://d.example.dev/x)\n\nagain [b](https://d.example.dev/x)"
    result = extract_from_text(text, "doc.md")
    assert len(result.findings) == 1
    assert len(result.findings[0].locations) == 2
    assert result.findings[0].locations[0].line == 1
    assert result.findings[0].locations[1].line == 3


def test_line_numbers_correct():
    text = "line1\nline2 [x](https://l.example.dev/a)\nline3"
    result = extract_from_text(text, "doc.md")
    assert result.findings[0].locations[0].line == 2


def test_huge_url_truncated():
    url = "https://huge.example.dev/" + "a" * 10000
    result = extract_from_text("[t](%s)" % url, "doc.md")
    assert len(result.findings[0].url) == 4096


def test_control_chars_no_crash():
    text = "[t](https://c.example.dev/\x01\x02x) \x1b[31mred\x1b[0m"
    result = extract_from_text(text, "doc.md")
    urls = [f.url for f in result.findings]
    assert urls == ["https://c.example.dev/x"]


def test_malformed_no_crash():
    for text in ("[t](https://", "[t](", "](", "[[[[[", "[t](url",
                 "![img](https://u.example.dev/a(b"):
        extract_from_text(text, "doc.md")   # must not raise


def test_extract_paths_skips_binary(tmp_path):
    binary = tmp_path / "blob.md"
    binary.write_bytes(b"https://x.example.dev/a\x00\x01binary")
    result = extract_paths([tmp_path])
    assert result.files_scanned == 0
    assert result.skipped_binary == [str(binary)]


def test_extract_paths_skips_symlink(tmp_path):
    target = tmp_path / "real.md"
    target.write_text("https://in.example.dev/a")
    link = tmp_path / "linked.md"
    os.symlink(str(target), str(link))
    result = extract_paths([tmp_path])
    assert str(link) in result.skipped_symlink
    assert result.files_scanned == 1


def test_extract_paths_walks_dirs_skipping_junk(tmp_path):
    good = tmp_path / "docs" / "page.md"
    good.parent.mkdir()
    good.write_text("[a](https://walk.example.dev/a)")
    junk = tmp_path / "docs" / "__pycache__" / "junk.md"
    junk.parent.mkdir()
    junk.write_text("[a](https://junk.example.dev/a)")
    result = extract_paths([tmp_path])
    urls = [f.url for f in result.findings]
    assert "https://walk.example.dev/a" in urls
    assert "https://junk.example.dev/a" not in urls


def test_mask_code_preserves_length():
    text = "keep https://a.example.dev\n```\nhttps://b.example.dev\n```"
    masked = mask_code(text)
    assert len(masked) == len(text)
    assert "https://b.example.dev" not in masked
    assert "https://a.example.dev" in masked


def test_classify_target_examples():
    assert classify_target("https://a.example.dev") == "http"
    assert classify_target("HTTP://A.EXAMPLE.DEV") == "http"
    assert classify_target("#frag") == "anchor"
    assert classify_target("mailto:x@y") == "other"
    assert classify_target("./local.md") == "relative"
    assert classify_target("/abs/path") == "relative"
    assert classify_target("//host/path") == "protocol-relative"
    assert classify_target("C:\\x.md") == "relative"
    assert classify_target("") == "other"


def test_oversize_file_skipped(tmp_path):
    big = tmp_path / "big.md"
    big.write_text("https://big.example.dev/" + "x" * 100)
    result = extract_paths([tmp_path], max_file_bytes=50)
    assert result.skipped_oversize == [str(big)]
    assert result.files_scanned == 0
