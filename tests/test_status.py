"""Block parsing and page rendering, on fixture data (no network)."""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from cephalo_cve_status import render, tracker  # noqa: E402


def finding(**kw):
    f = {
        "id": "vulnix:libssh2:CVE-2026-66032",
        "cve": "CVE-2026-66032",
        "package": "libssh2",
        "version": "1.11.1",
        "score": 8.8,
        "source": "vulnix",
        "repo": "cephalo-net/infra",
        "nodes": ["bigfin", "cuttlefish"],
        "status": "fixing",
        "reason": None,
        "until": None,
        "pr": "https://github.com/cephalo-net/infra/pull/60",
        "session": "https://gist.github.com/x/1",
        "alert": None,
        "run": "20261218T162300Z",
        "first_seen": "2026-12-18T16:23:00Z",
        "last_seen": "2026-12-18T16:23:00Z",
        "fixed_at": None,
        "description": "Out-of-bounds read.",
    }
    f.update(kw)
    return f


def issue(f, number=1, labels=("cve", "cve:fixing"), state="open", body=None):
    if body is None:
        body = "Summary for humans.\n\n<!-- cephalo-cve\n" + json.dumps(f, indent=1) + "\n-->\n"
    return {
        "number": number,
        "html_url": f"https://github.com/cephalo-net/infra/issues/{number}",
        "title": f"{f.get('cve')} in {f.get('package')}",
        "state": state,
        "labels": [{"name": n} for n in labels],
        "body": body,
    }


RUN = {
    "run": "20261218T162300Z",
    "started": "2026-12-18T16:23:00Z",
    "finished": "2026-12-18T17:05:00Z",
    "outcome": "pr",
    "main": "e83d91f",
    "before": 21,
    "after": 13,
    "nixpkgs": "c8885d2 -> d33083e",
    "model": "qwen3.5:9b",
    "agent": "ok",
    "pr": "https://github.com/cephalo-net/infra/pull/60",
    "session": "https://gist.github.com/x/1",
    "notes": ["Dropped override `orc`: nixos-unstable has the same version (0.4.44)."],
}


class ParseTest(unittest.TestCase):
    def test_finding_block(self):
        f = tracker.parse_finding(issue(finding(), number=7))
        self.assertEqual(f["cve"], "CVE-2026-66032")
        self.assertEqual(f["status"], "fixing")
        self.assertEqual(f["issue_number"], 7)
        self.assertEqual(f["issue"], "https://github.com/cephalo-net/infra/issues/7")

    def test_malformed_and_missing_blocks_are_skipped(self):
        with open(os.devnull, "w") as null:
            err, sys.stderr = sys.stderr, null
            try:
                self.assertIsNone(tracker.parse_finding(issue(finding(), body="<!-- cephalo-cve {not json} -->")))
                self.assertIsNone(tracker.parse_finding(issue(finding(), body="no block here")))
                self.assertIsNone(tracker.parse_finding(issue(finding(), body="<!-- cephalo-cve [1, 2] -->")))
            finally:
                sys.stderr = err

    def test_finding_regex_ignores_run_blocks(self):
        body = "<!-- cephalo-cve-run " + json.dumps(RUN) + " -->"
        self.assertEqual(tracker.parse_blocks(body, tracker.FINDING_RE), [])
        self.assertEqual(len(tracker.parse_blocks(body, tracker.RUN_RE)), 1)

    def test_status_falls_back_to_label(self):
        f = finding()
        del f["status"]
        self.assertEqual(tracker.parse_finding(issue(f, labels=("cve", "cve:triaged")))["status"], "triaged")

    def test_runs_newest_first_and_bad_comment_skipped(self):
        older = dict(RUN, run="20261217T100000Z", started="2026-12-17T10:00:00Z")
        comments = [
            {"html_url": "c1", "body": "Run.\n<!-- cephalo-cve-run\n" + json.dumps(older) + "\n-->"},
            {"html_url": "c2", "body": "Someone's chat comment."},
            {"html_url": "c3", "body": "<!-- cephalo-cve-run {broken -->"},
            {"html_url": "c4", "body": "<!-- cephalo-cve-run " + json.dumps(RUN) + " -->"},
        ]
        with open(os.devnull, "w") as null:
            err, sys.stderr = sys.stderr, null
            try:
                runs = tracker.parse_runs(comments)
            finally:
                sys.stderr = err
        self.assertEqual([r["comment"] for r in runs], ["c4", "c1"])

    def test_next_link(self):
        link = '<https://api.github.com/x?page=2>; rel="next", <https://api.github.com/x?page=5>; rel="last"'
        self.assertEqual(tracker._next_link(link), "https://api.github.com/x?page=2")
        self.assertIsNone(tracker._next_link(None))


class FakeGitHub(tracker.GitHub):
    def __init__(self, pages):
        super().__init__()
        self.pages = pages

    def get(self, url):
        return self.pages[url]


class FetchTest(unittest.TestCase):
    def test_fetch_filters_pull_requests_and_paginates(self):
        repo = "cephalo-net/infra"
        u = tracker.issues_url(repo, "cve")
        pr = dict(issue(finding(), number=3), pull_request={})
        runs_issue = dict(issue(finding(), number=9, labels=("cve-runs",), body="runs"), comments=1)
        gh = FakeGitHub(
            {
                u: ([issue(finding(), number=1)], u + "&page=2"),
                u + "&page=2": ([issue(finding(id="b", score=9.8), number=2), pr], None),
                tracker.issues_url(repo, "cve-runs"): ([runs_issue], None),
                f"{tracker.API}/repos/{repo}/issues/9/comments?per_page=100": (
                    [{"html_url": "c", "body": "<!-- cephalo-cve-run " + json.dumps(RUN) + " -->"}],
                    None,
                ),
            }
        )
        data = tracker.fetch(gh, repo)
        self.assertEqual(sorted(f["issue_number"] for f in data["findings"]), [1, 2])
        self.assertEqual(len(data["runs"]), 1)
        self.assertEqual(data["runs_issue"], "https://github.com/cephalo-net/infra/issues/9")


class RenderTest(unittest.TestCase):
    def test_escapes_untrusted_text_and_links(self):
        evil = finding(
            description='<script>alert(1)</script> & "quotes"',
            package="<b>pkg</b>",
            reason="<img src=x onerror=alert(1)>",
            status="triaged",
            until="2027-01-01",
            pr="javascript:alert(1)",
            session='https://example.org/"><script>x</script>',
        )
        run = dict(RUN, notes=["<i>note</i>"], nixpkgs="<x>")
        out = render.page({"findings": [evil], "runs": [run], "error": "<boom>"})
        self.assertNotIn("<script>", out)
        self.assertNotIn("<img", out)
        self.assertNotIn("<b>pkg", out)
        self.assertNotIn("<i>note", out)
        self.assertNotIn("<boom>", out)
        self.assertNotIn("javascript:", out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;quotes&quot;", out)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", out)
        self.assertIn("until 2027-01-01", out)

    def test_order_active_by_score_fixed_separate(self):
        fs = [
            finding(id="a", cve="CVE-2026-1", score=7.5, status="open"),
            finding(id="b", cve="CVE-2026-2", score=9.8, status="fixing"),
            finding(id="c", cve="CVE-2026-3", score=10.0, status="fixed", fixed_at="2026-12-18T00:00:00Z"),
            finding(id="d", cve="CVE-2026-4", score=None, status="triaged"),
            finding(id="e", cve="CVE-2026-5", score=8.1, status="open"),
        ]
        active, harmless, fixed = render.order(fs)
        self.assertEqual([f["id"] for f in active], ["b", "e", "a"])
        self.assertEqual([f["id"] for f in harmless], ["d"])
        self.assertEqual([f["id"] for f in fixed], ["c"])
        out = render.page({"findings": fs})
        positions = [out.index(f"CVE-2026-{n}<") for n in (2, 5, 1, 4)]
        self.assertEqual(positions, sorted(positions))
        details = out.index("<details>")
        self.assertGreater(out.index("CVE-2026-4<"), details)
        self.assertGreater(out.index("CVE-2026-3<"), details)
        self.assertLess(out.index("CVE-2026-1<"), details)

    def test_advisory_links(self):
        self.assertEqual(render.advisory_url("CVE-2026-66032"), "https://nvd.nist.gov/vuln/detail/CVE-2026-66032")
        self.assertEqual(render.advisory_url("GHSA-abcd-1234-wxyz"), "https://github.com/advisories/GHSA-abcd-1234-wxyz")
        self.assertIsNone(render.advisory_url("<x>"))
        f = finding(id="dependabot:lodash:GHSA-abcd-1234-wxyz", cve=None, source="dependabot", nodes=[], repo="cephalo-net/svc")
        self.assertIn('href="https://github.com/advisories/GHSA-abcd-1234-wxyz"', render.finding_row(f))

    def test_counts_and_severity(self):
        fs = [finding(score=9.1, status="open"), finding(score=5, status="triaged"), finding(score=8, status="fixed")]
        by_status, by_sev = render.counts(fs)
        self.assertEqual(by_status, {"open": 1, "fixing": 0, "triaged": 1, "fixed": 1})
        self.assertEqual(by_sev["critical"], 1)
        self.assertEqual(by_sev["medium"], 0)  # closed: does not affect the nodes
        self.assertEqual(by_sev["high"], 0)

    def test_empty(self):
        out = render.page({"findings": [], "runs": [], "fetched_at": "2026-12-18T16:00:00Z"})
        self.assertIn("No runs recorded yet.", out)
        self.assertIn("Closed, fixed (0)", out)
        self.assertIn("refreshed 2026-12-18 16:00 UTC", out)


if __name__ == "__main__":
    unittest.main()
