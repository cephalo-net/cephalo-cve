"""cephalo-cve-status: the status page of the CVE tracker of cephalo net.

One process:
  - every REFRESH_INTERVAL seconds: read the `cve` issues and the comments of the `cve-runs` issue
    of INFRA_REPO from the public GitHub API (conditional requests);
  - serves on BIND:PORT (127.0.0.1; the tailnet reaches it through tailscale serve):
    `/` the page, `/fragment.html` its content for the cephalo net site, `/status.json` the data,
    `/healthz` liveness (200 even when GitHub is down).

State in $STATE_DIRECTORY: the last good data and the HTTP cache (ETags), so a restart shows data
at once and its first refresh costs 304s.
"""

import http.server
import json
import os
import sys
import threading
import time
from datetime import datetime, timezone

from . import render, tracker

REPO = os.environ.get("INFRA_REPO", "cephalo-net/infra")
STATE = os.environ.get("STATE_DIRECTORY", os.path.join(os.getcwd(), "state")).split(":")[0]
REFRESH_INTERVAL = int(os.environ.get("REFRESH_INTERVAL", "300"))
TOKEN = os.environ.get("GITHUB_TOKEN") or None

DATA_FILE = os.path.join(STATE, "data.json")
HTTP_CACHE_FILE = os.path.join(STATE, "http-cache.json")


def log(*a):
    print(*a, file=sys.stderr, flush=True)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def load(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


class Store:
    def __init__(self):
        data = load(DATA_FILE, {})
        if data.get("repo") != REPO:
            data = {}
        self.data = {
            "repo": REPO,
            "findings": data.get("findings", []),
            "runs": data.get("runs", []),
            "runs_issue": data.get("runs_issue"),
            "fetched_at": data.get("fetched_at"),
            "error": None,
            "rate_limit": None,
        }
        self.page = render.page(self.data).encode()
        self.lock = threading.Lock()
        cache = load(HTTP_CACHE_FILE, {})
        self.gh = tracker.GitHub(TOKEN, cache if isinstance(cache, dict) else {})

    def refresh(self):
        try:
            fresh = tracker.fetch(self.gh, REPO)
            fresh["fetched_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            new = dict(self.data, **fresh, error=None, rate_limit=self.gh.rate)
            write(DATA_FILE, json.dumps({k: new[k] for k in ("repo", "findings", "runs", "runs_issue", "fetched_at")}))
            write(HTTP_CACHE_FILE, json.dumps(self.gh.cache))
            log(f"{REPO}: {len(new['findings'])} findings, {len(new['runs'])} runs; rate limit {self.gh.rate}")
        except Exception as ex:  # keep serving the last good data
            log("refresh failed:", repr(ex))
            new = dict(self.data, error=str(ex)[:300], rate_limit=self.gh.rate)
        page = render.page(new).encode()
        with self.lock:
            self.data, self.page = new, page

    def run(self):
        while True:
            self.refresh()
            time.sleep(REFRESH_INTERVAL)


store = None


class Handler(http.server.BaseHTTPRequestHandler):
    def send(self, body, ctype, code=200):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/healthz":
            self.send(b"ok\n", "text/plain; charset=utf-8")
        elif path in ("/", "/index.html"):
            with store.lock:
                page = store.page
            self.send(page, "text/html; charset=utf-8")
        elif path == "/fragment.html":  # shown inside the cephalo net site, at /cve
            with store.lock:
                data = store.data
            self.send(render.fragment(data).encode(), "text/html; charset=utf-8")
        elif path == "/status.json":
            with store.lock:
                body = json.dumps(store.data, indent=2).encode()
            self.send(body, "application/json")
        else:
            self.send(b"not found\n", "text/plain; charset=utf-8", 404)

    do_HEAD = do_GET

    def log_message(self, fmt, *args):
        pass


def main():
    global store
    os.makedirs(STATE, exist_ok=True)
    store = Store()
    threading.Thread(target=store.run, daemon=True).start()
    bind = os.environ.get("BIND", "127.0.0.1")
    port = int(os.environ.get("PORT", "8071"))
    log(f"serving on http://{bind}:{port}")
    http.server.ThreadingHTTPServer((bind, port), Handler).serve_forever()


if __name__ == "__main__":
    main()
