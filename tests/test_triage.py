"""Triage tests: Wayback payload parsing and lookup plumbing."""
import json

from rotcheck.fetch import FetchConfig
from rotcheck.triage import (TriageResult, availability_api_url,
                             parse_wayback_payload, wayback_lookup)


def test_availability_api_url_quoting():
    api = availability_api_url("https://a.example.dev/x?y=1")
    assert api.startswith("https://archive.org/wayback/available?url=")
    assert "a.example.dev" in api


def test_parse_available():
    payload = json.dumps({
        "url": "https://a.example.dev/x",
        "archived_snapshots": {"closest": {
            "available": True,
            "status": "200",
            "url": "https://web.archive.org/web/2025/https://a.example.dev/x",
            "timestamp": "20250102030405"}}}).encode()
    result = parse_wayback_payload(payload)
    assert result.status == "available"
    assert result.snapshot_url.startswith("https://web.archive.org/")
    assert result.timestamp == "20250102030405"


def test_parse_empty():
    assert parse_wayback_payload(b'{"archived_snapshots":{}}').status == \
        "empty"
    assert parse_wayback_payload(b'{}').status == "empty"


def test_parse_unavailable_flag():
    payload = b'{"archived_snapshots":{"closest":{"available":false}}}'
    assert parse_wayback_payload(payload).status == "empty"


def test_parse_bad_json():
    assert parse_wayback_payload(b"not json").status == "error"
    assert parse_wayback_payload(b"").status == "error"


def test_parse_rejects_non_http_snapshot():
    payload = json.dumps({"archived_snapshots": {"closest": {
        "available": True, "url": "javascript:alert(1)"}}}).encode()
    assert parse_wayback_payload(payload).status == "empty"


def test_lookup_available(fake_once, fake_resolver_fx):
    api = availability_api_url("https://a.example.dev/dead")
    transport = fake_once({api: {"status": 200, "body": json.dumps({
        "archived_snapshots": {"closest": {
            "available": True,
            "url": "https://web.archive.org/web/1/x",
            "timestamp": "1"}}}).encode()}})
    result = wayback_lookup("https://a.example.dev/dead",
                            FetchConfig(resolver=fake_resolver_fx),
                            once=transport)
    assert result.status == "available"
    assert transport.calls == [(api, "GET")]


def test_lookup_api_error(fake_once, fake_resolver_fx):
    api = availability_api_url("https://a.example.dev/dead")
    transport = fake_once({api: {"status": 503}})
    result = wayback_lookup("https://a.example.dev/dead",
                            FetchConfig(resolver=fake_resolver_fx),
                            once=transport)
    assert result.status == "error"
    assert result.error == "api-status-503"


def test_lookup_network_error(fake_once, fake_resolver_fx):
    transport = fake_once({})               # nothing planned -> refused
    result = wayback_lookup("https://a.example.dev/dead",
                            FetchConfig(resolver=fake_resolver_fx),
                            once=transport)
    assert result.status == "error"


def test_triage_result_defaults():
    r = TriageResult("empty")
    assert r.snapshot_url is None and r.error is None
