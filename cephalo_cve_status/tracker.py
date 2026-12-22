"""Reads the CVE tracker (issues and the runs issue of cephalo-net/infra) from the public GitHub API.

Unauthenticated (60 requests an hour) unless GITHUB_TOKEN is set. Every page is fetched with
If-None-Match, so an unchanged page costs a 304 with no body (without a token it still counts against the limit).
"""

import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.github.com"

FINDING_RE = re.compile(r"<!--\s*cephalo-cve\s+(.*?)-->", re.S)
RUN_RE = re.compile(r"<!--\s*cephalo-cve-run\s+(.*?)-->", re.S)
STATUSES = ("open", "fixing", "triaged", "fixed")


def log(*a):
    print(*a, file=sys.stderr, flush=True)


def parse_blocks(text, pattern, where=""):
    """Every JSON object in `pattern` blocks of `text`; malformed blocks are logged and skipped."""
    out = []
    for m in pattern.finditer(text or ""):
        try:
            obj = json.loads(m.group(1))
        except ValueError as ex:
            log(f"malformed block in {where}: {ex}")
            continue
        if not isinstance(obj, dict):
            log(f"malformed block in {where}: not an object")
            continue
        out.append(obj)
    return out


def parse_finding(issue):
    """The finding of one `cve` issue, with the issue's own facts added, or None."""
    where = issue.get("html_url", "issue")
    blocks = parse_blocks(issue.get("body"), FINDING_RE, where)
    if not blocks:
        log(f"no cephalo-cve block in {where}")
        return None
    f = dict(blocks[-1])
    labels = [(lb.get("name") if isinstance(lb, dict) else lb) for lb in issue.get("labels") or []]
    if f.get("status") not in STATUSES:
        from_label = [lb[4:] for lb in labels if isinstance(lb, str) and lb.startswith("cve:") and lb[4:] in STATUSES]
        f["status"] = from_label[0] if from_label else ("fixed" if issue.get("state") == "closed" else "open")
    f["issue"] = issue.get("html_url")
    f["issue_number"] = issue.get("number")
    f["title"] = issue.get("title")
    f["state"] = issue.get("state")
    return f


def parse_runs(comments):
    runs = []
    for c in comments:
        for r in parse_blocks(c.get("body"), RUN_RE, c.get("html_url", "comment")):
            r["comment"] = c.get("html_url")
            runs.append(r)
    runs.sort(key=lambda r: str(r.get("started") or r.get("run") or ""), reverse=True)
    return runs


class GitHub:
    """GET with ETag revalidation. `cache` maps URL -> {"etag", "body", "next"}; persist it to keep 304s across restarts."""

    def __init__(self, token=None, cache=None):
        self.token = token
        self.cache = cache if cache is not None else {}
        self.rate = None

    def get(self, url):
        hit = self.cache.get(url)
        req = urllib.request.Request(url)
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        req.add_header("User-Agent", "cephalo-cve-status")
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        if hit and hit.get("etag"):
            req.add_header("If-None-Match", hit["etag"])
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                body = json.loads(r.read().decode())
                self._note_rate(r.headers)
                nxt = _next_link(r.headers.get("Link"))
                self.cache[url] = {"etag": r.headers.get("ETag"), "body": body, "next": nxt}
                return body, nxt
        except urllib.error.HTTPError as ex:
            self._note_rate(ex.headers)
            if ex.code == 304 and hit:
                return hit["body"], hit.get("next")
            msg = f"GitHub {ex.code} for {url}"
            if ex.code in (403, 429) and ex.headers.get("X-RateLimit-Remaining") == "0":
                msg += f" (rate limit; resets at {ex.headers.get('X-RateLimit-Reset')})"
            raise RuntimeError(msg) from None

    def _note_rate(self, headers):
        if headers and headers.get("X-RateLimit-Remaining") is not None:
            self.rate = {"remaining": headers.get("X-RateLimit-Remaining"), "limit": headers.get("X-RateLimit-Limit")}

    def get_all(self, url):
        out = []
        while url:
            body, url = self.get(url)
            if not isinstance(body, list):
                raise RuntimeError(f"unexpected GitHub response: {str(body)[:200]}")
            out.extend(body)
        return out


def _next_link(link):
    for part in (link or "").split(","):
        m = re.match(r'\s*<([^>]+)>\s*;\s*rel="next"', part)
        if m:
            return m.group(1)
    return None


def issues_url(repo, label):
    q = urllib.parse.urlencode({"labels": label, "state": "all", "per_page": 100})
    return f"{API}/repos/{repo}/issues?{q}"


def fetch(gh, repo):
    """All findings and runs of `repo`: {"findings": [...], "runs": [...], "runs_issue": url or None}."""
    issues = [i for i in gh.get_all(issues_url(repo, "cve")) if "pull_request" not in i]
    findings = [f for f in (parse_finding(i) for i in issues) if f]
    runs, runs_issue = [], None
    run_issues = [i for i in gh.get_all(issues_url(repo, "cve-runs")) if "pull_request" not in i]
    if run_issues:
        ri = min(run_issues, key=lambda i: i["number"])  # the first one, if someone made two
        runs_issue = ri.get("html_url")
        if ri.get("comments"):
            comments = gh.get_all(f"{API}/repos/{repo}/issues/{ri['number']}/comments?per_page=100")
            runs = parse_runs(comments)
    return {"findings": findings, "runs": runs, "runs_issue": runs_issue}
