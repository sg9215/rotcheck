"""Transport tests: redirect handling, loop caps, guard-on-redirect,
read caps, error classification, plus real-socket tests against a
loopback server (allow_loopback=True, nothing else contacted)."""
from rotcheck.fetch import (FetchConfig, FetchOutcome, _redact,
                            classify_status, follow, real_once)


def test_status_returned(fake_once, fake_resolver_fx):
    oc = follow("https://a.example.dev/x", "HEAD",
                FetchConfig(resolver=fake_resolver_fx),
                fake_once({"https://a.example.dev/x": {"status": 200}}))
    assert oc.status == 200 and oc.error is None


def test_dead_status_404(fake_once, fake_resolver_fx):
    oc = follow("https://a.example.dev/gone", "HEAD",
                FetchConfig(resolver=fake_resolver_fx),
                fake_once({"https://a.example.dev/gone": {"status": 404}}))
    assert oc.status == 404 and oc.error is None


def test_redirect_chain_records_hops(fake_once, fake_resolver_fx):
    plan = {
        "https://a.example.dev/1": {"redirect": "/2", "status": 302},
        "https://a.example.dev/2": {"redirect": "https://b.example.dev/3",
                                    "status": 301},
        "https://b.example.dev/3": {"status": 204},
    }
    oc = follow("https://a.example.dev/1", "HEAD",
                FetchConfig(resolver=fake_resolver_fx), fake_once(plan))
    assert oc.status == 204
    assert oc.final_url == "https://b.example.dev/3"
    assert oc.chain == ["https://a.example.dev/1",
                        "https://a.example.dev/2",
                        "https://b.example.dev/3"]


def test_redirect_loop_detected(fake_once, fake_resolver_fx):
    plan = {
        "https://a.example.dev/loop": {"redirect": "/b", "status": 302},
        "https://a.example.dev/b": {"redirect": "/loop", "status": 302},
    }
    oc = follow("https://a.example.dev/loop", "HEAD",
                FetchConfig(resolver=fake_resolver_fx), fake_once(plan))
    assert oc.error == "redirect-loop"


def test_too_many_redirects(fake_once, fake_resolver_fx):
    plan = {}
    for i in range(10):
        plan["https://a.example.dev/%d" % i] = {
            "redirect": "/%d" % (i + 1), "status": 302}
    plan["https://a.example.dev/10"] = {"status": 200}
    oc = follow("https://a.example.dev/0", "HEAD",
                FetchConfig(max_redirects=3, resolver=fake_resolver_fx),
                fake_once(plan))
    assert oc.error == "too-many-redirects"


def test_redirect_without_location(fake_once, fake_resolver_fx):
    oc = follow("https://a.example.dev/noloc", "HEAD",
                FetchConfig(resolver=fake_resolver_fx),
                fake_once({"https://a.example.dev/noloc":
                           {"redirect": None, "status": 302}}))
    assert oc.error == "redirect-no-location"


def test_redirect_to_blocked_scheme(fake_once, fake_resolver_fx):
    oc = follow("https://a.example.dev/toftp", "HEAD",
                FetchConfig(resolver=fake_resolver_fx),
                fake_once({"https://a.example.dev/toftp":
                           {"redirect": "ftp://x.example.dev/f",
                            "status": 302}}))
    assert oc.error == "blocked-scheme"


def test_redirect_to_private_blocked(fake_once, fake_resolver_fx):
    oc = follow("https://a.example.dev/topriv", "HEAD",
                FetchConfig(resolver=fake_resolver_fx),
                fake_once({"https://a.example.dev/topriv":
                           {"redirect": "http://10.0.0.1/admin",
                            "status": 302}}))
    assert oc.error == "blocked-private"


def test_initial_private_url_blocked(fake_resolver_fx):
    oc = follow("http://127.0.0.1/x", "HEAD",
                FetchConfig(resolver=fake_resolver_fx),
                lambda *a: (_ for _ in ()).throw(AssertionError("called")))
    assert oc.error == "blocked-loopback"


def test_transport_error_mapped(fake_once, fake_resolver_fx):
    for kind in ("timeout", "refused", "reset", "ssl", "conn"):
        oc = follow("https://a.example.dev/e", "HEAD",
                    FetchConfig(resolver=fake_resolver_fx),
                    fake_once({"https://a.example.dev/e": {"error": kind}}))
        assert oc.error == kind


def test_once_exception_classified(fake_resolver_fx):
    def boom(url, method, cfg):
        raise RuntimeError("unexpected internal")
    oc = follow("https://a.example.dev/x", "HEAD",
                FetchConfig(resolver=fake_resolver_fx), boom)
    assert oc.error is not None
    assert oc.status is None


def test_classify_status_mapping():
    assert classify_status(200) == "ok"
    assert classify_status(204) == "ok"
    assert classify_status(301) == "error"
    assert classify_status(404) == "dead"
    assert classify_status(410) == "dead"
    assert classify_status(429) == "transient"
    assert classify_status(503) == "transient"
    assert classify_status(500) == "dead"
    assert classify_status(None) == "error"


def test_redact_userinfo():
    assert _redact("https://user:secret@example.com/x") == \
        "https://example.com/x"
    assert _redact("https://example.com/x") == "https://example.com/x"
    assert "secret" not in _redact("http://a:b@10.0.0.1:8080/y?z=1")


# --- real-socket tests against the loopback server ---


def test_real_ok(local_server):
    base, routes = local_server
    routes.routes["/ok"] = (200, "hello", None)
    oc = follow(base + "/ok", "HEAD",
                FetchConfig(allow_loopback=True), real_once)
    assert oc.status == 200
    assert oc.content_type == "text/html"


def test_real_dead_404(local_server):
    base, routes = local_server
    oc = follow(base + "/missing", "HEAD",
                FetchConfig(allow_loopback=True), real_once)
    assert oc.status == 404


def test_real_redirect_followed(local_server):
    base, routes = local_server
    routes.routes["/old"] = (302, "", {"Location": "/new"})
    routes.routes["/new"] = (200, "moved", None)
    oc = follow(base + "/old", "HEAD",
                FetchConfig(allow_loopback=True), real_once)
    assert oc.status == 200
    assert oc.final_url == base + "/new"
    assert len(oc.chain) == 2


def test_real_redirect_to_private_blocked(local_server):
    base, routes = local_server
    routes.routes["/evil"] = (302, "", {"Location": "http://10.255.255.1/x"})
    oc = follow(base + "/evil", "HEAD",
                FetchConfig(allow_loopback=True), real_once)
    assert oc.error == "blocked-private"


def test_real_loopback_blocked_without_flag(local_server):
    base, routes = local_server
    routes.routes["/ok"] = (200, "hello", None)
    oc = follow(base + "/ok", "HEAD", FetchConfig(), real_once)
    assert oc.error == "blocked-loopback"
    assert routes.requests == []          # no byte ever sent


def test_real_body_cap(local_server):
    base, routes = local_server
    routes.routes["/big"] = (200, "x" * 10000, None)
    oc = follow(base + "/big", "GET",
                FetchConfig(allow_loopback=True, max_bytes=128,
                            retain_body=True), real_once)
    assert oc.status == 200
    assert oc.bytes_read == 128
    assert oc.truncated is True
    assert len(oc.body) == 128


def test_real_head_then_get_methods(local_server):
    base, routes = local_server
    routes.routes["/page"] = (200, "body", None)
    oc = follow(base + "/page", "HEAD",
                FetchConfig(allow_loopback=True), real_once)
    assert oc.status == 200
    assert ("HEAD", "/page") in routes.requests
    oc2 = follow(base + "/page", "GET",
                 FetchConfig(allow_loopback=True, retain_body=True),
                 real_once)
    assert oc2.body == b"body"


def test_real_connection_refused():
    # port 9 on loopback: nothing listens there (discard port)
    oc = follow("http://127.0.0.1:9/nope", "HEAD",
                FetchConfig(allow_loopback=True, timeout=2), real_once)
    assert oc.error in ("refused", "timeout", "conn")


def test_outcome_defaults():
    oc = FetchOutcome(url="https://x.example.dev/")
    assert oc.status is None and oc.chain == []
