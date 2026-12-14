"""Guard tests: scheme allowlist, private-network blocking (including
obfuscated forms via real numeric resolution), explicit overrides."""
import socket

import pytest

from rotcheck.guard import check_url, classify_ip


@pytest.mark.parametrize("url,reason", [
    ("http://127.0.0.1/x", "loopback"),
    ("http://127.0.0.1:8080/admin", "loopback"),
    ("http://[::1]/x", "loopback"),
    ("http://10.0.0.5/x", "private"),
    ("http://172.16.0.9/x", "private"),
    ("http://192.168.1.1/router", "private"),
    ("http://169.254.169.254/latest/meta-data/", "link-local"),
    ("http://[fe80::1]/x", "link-local"),
    ("http://0.0.0.0/x", "reserved"),
    ("http://100.64.1.1/x", "reserved"),
    ("http://192.0.2.1/x", "reserved"),
    ("http://224.0.0.1/x", "reserved"),
    ("http://[2001:db8::1]/x", "reserved"),
    ("http://[::ffff:127.0.0.1]/x", "loopback"),
    ("http://2130706433/x", "loopback"),        # decimal 127.0.0.1
    ("http://0x7f000001/x", "loopback"),        # hex 127.0.0.1
])
def test_blocked_urls(url, reason):
    result = check_url(url)
    assert not result.ok
    assert result.reason == reason


@pytest.mark.parametrize("url", [
    "ftp://files.example.dev/x",
    "file:///etc/passwd",
    "gopher://old.example.dev/",
    "ws://socket.example.dev/",
    "data:text/html,hello",
    "javascript:alert(1)",
])
def test_scheme_allowlist(url):
    result = check_url(url)
    assert not result.ok
    assert result.reason == "scheme"


def test_https_public_allowed_with_fake_resolver(fake_resolver_fx):
    result = check_url("https://public.example.dev/x",
                       resolver=fake_resolver_fx)
    assert result.ok


def test_allow_loopback_override():
    assert check_url("http://127.0.0.1:8080/x",
                     allow_loopback=True).ok


def test_allow_loopback_does_not_unlock_private():
    result = check_url("http://10.0.0.5/x", allow_loopback=True)
    assert not result.ok
    assert result.reason == "private"


def test_allow_private_override():
    assert check_url("http://10.0.0.5/x", allow_private=True).ok
    assert check_url("http://169.254.169.254/x", allow_private=True).ok


def test_allow_private_does_not_unlock_reserved():
    result = check_url("http://192.0.2.1/x", allow_private=True)
    assert not result.ok


def test_dns_failure_reason():
    def failing_resolver(host, port=None, proto=None):
        raise socket.gaierror(8, "nodename nor servname")
    result = check_url("https://unresolvable.invalid/x",
                       resolver=failing_resolver)
    assert not result.ok
    assert result.reason == "dns"


def test_bad_port():
    result = check_url("http://host.example.dev:99999/x",
                       resolver=lambda *a, **k: [])
    assert not result.ok
    assert result.reason == "port"


def test_empty_host():
    result = check_url("http:///path")
    assert not result.ok
    assert result.reason == "host"


def test_unparseable_url():
    result = check_url("http://[::1")
    assert not result.ok


def test_all_resolved_addresses_checked():
    """If ANY resolved address is private, the URL is blocked
    (DNS rebinding with one public + one private answer)."""
    def dual_resolver(host, port=None, proto=None):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, proto or 6, "",
             ("93.184.216.34", port or 0)),
            (socket.AF_INET, socket.SOCK_STREAM, proto or 6, "",
             ("10.9.9.9", port or 0)),
        ]
    result = check_url("https://rebinding.example.dev/x",
                       resolver=dual_resolver)
    assert not result.ok
    assert result.reason == "private"


def test_classify_ip_categories():
    import ipaddress
    assert classify_ip(ipaddress.ip_address("127.0.0.1")) == "loopback"
    assert classify_ip(ipaddress.ip_address("8.8.8.8")) is None
    assert classify_ip(ipaddress.ip_address("::ffff:10.0.0.1")) == "private"
    assert classify_ip(ipaddress.ip_address("::ffff:8.8.8.8")) is None
