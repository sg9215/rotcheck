"""Offline demo: rotcheck scanning a tiny site it serves itself on
127.0.0.1 (loopback, explicitly allowed for this demo only).

No external network is contacted. The local server provides live HTTP
semantics: an OK page, a 404, a redirect chain and a rate-limited
route, so every verdict in the demo report is backed by a real HTTP
response. The dead links in the demo site are intentional fixtures.

Writes demo-output/rotcheck-demo-report.md when --out is given.
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .report import render_markdown, render_text
from .scanner import ScanConfig, run_scan

SITE = {
    "README.md": """# Demo project docs

- [Working page](http://127.0.0.1:{port}/ok.html)
- [Moved page](http://127.0.0.1:{port}/old.html)
- [Missing page](http://127.0.0.1:{port}/missing.html)
- [Busy page](http://127.0.0.1:{port}/busy.html)
- [Example link](https://example.com/policy) (skipped: example host)
- [Existing relative link](./guide.md) (offline check)
- [Broken relative link](./nope.md) (offline check)
- A bare `https://inside-code.example.dev` in a code span is ignored:

```
https://not-checked.example.dev/in-fence
```

- [Local guide](./guide.md)
""",
    "guide.md": "Guide referenced by README.md.\n",
}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):        # silence per-request logging
        pass

    def do_HEAD(self):
        self._respond("HEAD")

    def do_GET(self):
        self._respond("GET")

    def _respond(self, method):
        path = self.path.split("?")[0]
        if path == "/ok.html":
            self._send(200, "all good")
        elif path == "/old.html":
            self.send_response(302)
            self.send_header("Location", "/ok.html")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/missing.html":
            self._send(404, "not here")
        elif path == "/busy.html":
            self._send(429, "slow down")
        else:
            self._send(404, "no route")

    def _send(self, code, body):
        payload = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command == "GET":
            self.wfile.write(payload)


def build_site(root: str, port: int) -> str:
    for name, template in SITE.items():
        with open(os.path.join(root, name), "w", encoding="utf-8") as fh:
            fh.write(template.format(port=port))
    return root


def run_demo(out_dir: str | None = None) -> int:
    tmp = tempfile.mkdtemp(prefix="rotcheck-demo-site-")
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        site_root = build_site(tmp, port)
        cfg = ScanConfig(
            workers=1, retry=0, backoff=0, timeout=5,
            allow_loopback=True,          # demo fixture: local server only
            triage=False,                 # no external archive calls
            check_relative=True, budget_seconds=60)
        report = run_scan([site_root], cfg)
        md = render_markdown(report)
        text = render_text(report)
        print(text)
        print()
        print("demo notes:")
        print("- the local 127.0.0.1 server is the only network destination")
        print("- dead links in the demo site are intentional fixtures")
        print("- demo exit code is 0 by definition; report shows the verdicts")
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
            out_path = os.path.join(out_dir, "rotcheck-demo-report.md")
            with open(out_path, "w", encoding="utf-8") as fh:
                fh.write(md)
            print("- report written to %s" % out_path)
        return 0
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="rotcheck-demo", description=__doc__)
    parser.add_argument("--out", metavar="DIR", default=None,
                        help="write rotcheck-demo-report.md into DIR")
    args = parser.parse_args()
    return run_demo(args.out)


if __name__ == "__main__":
    sys.exit(main())
