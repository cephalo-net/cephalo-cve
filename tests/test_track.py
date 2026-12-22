"""The whitelist writer and the triage lookup (no network)."""

import datetime as dt
import json
import os
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "harness"))

import track  # noqa: E402


class Whitelist(unittest.TestCase):
    def write(self, text, decisions, days="30"):
        with tempfile.TemporaryDirectory() as d:
            wl, dec = os.path.join(d, "wl.toml"), os.path.join(d, "dec.json")
            with open(wl, "w") as f:
                f.write(text)
            with open(dec, "w") as f:
                json.dump(decisions, f)
            track.cmd_whitelist(wl, dec, days)
            with open(wl) as f:
                return f.read()

    def test_merge_expire_and_lookup(self):
        soon = (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=5)).isoformat()
        old = (
            "# header\n\n"
            f'["git-2.56.1"]\ncve = ["CVE-1"]\ncomment = "old reason"\nuntil = "{soon}"\n\n'
            '["gone-1"]\ncve = ["CVE-9"]\ncomment = "ended"\nuntil = "2020-01-01"\n'
        )
        out = self.write(old, [
            {"name": "git-2.56.1", "cve": "CVE-2", "decision": "unfixed", "reason": 'has "quotes" \\ and é'},
            {"name": "orc-0.4", "cve": "CVE-3", "decision": "false-positive", "reason": "another product"},
            {"name": "x-1", "cve": "CVE-4", "decision": "override", "reason": "newer in unstable"},
        ])
        self.assertTrue(out.startswith("# header\n"))
        wl = tomllib.loads(out)
        self.assertEqual(set(wl), {"git-2.56.1", "orc-0.4"})
        self.assertEqual(wl["git-2.56.1"]["cve"], ["CVE-1", "CVE-2"])
        self.assertEqual(wl["git-2.56.1"]["until"], soon)  # the earlier review date wins
        reason, until = track.triage_info(wl, {"name": "git-2.56.1", "package": "git", "cve": "CVE-2"})
        self.assertEqual(reason, 'UNFIXED: has "quotes" \\ and é')
        self.assertEqual(until, soon)
        self.assertEqual(track.triage_info(wl, {"name": "a-1", "package": "a", "cve": "CVE-2"}), (None, None))


class Rows(unittest.TestCase):
    def test_two_versions_are_one_finding(self):
        row = {"source": "vulnix", "package": "glibc", "cve": "CVE-1", "name": "glibc-1", "version": "1",
               "nodes": ["bigfin"], "whitelisted": True}
        out = track.merge_rows([row, dict(row, name="glibc-2", version="2", nodes=["nautilus"], whitelisted=False)])
        self.assertEqual(len(out), 1)
        self.assertEqual((out[0]["version"], out[0]["nodes"], out[0]["whitelisted"]), ("1, 2", ["bigfin", "nautilus"], False))


class Body(unittest.TestCase):
    def test_untrusted_text_stays_inside(self):
        d = {"id": "x", "cve": "CVE-1", "package": "p", "source": "vulnix", "status": "open",
             "description": "ends --> here @someone <img src=x>"}
        text = track.body(d)
        self.assertEqual(text.count("-->"), 2)  # the quote and the end of the block
        self.assertNotIn("@someone", text.split("<!--")[0])
        self.assertNotIn("<img", text.split("<!--")[0])
        self.assertEqual(json.loads(track.BLOCK.search(text).group(1)), d)


class Sync(unittest.TestCase):
    def test_new_reopened_and_gone(self):
        saved = []
        old = {"id": "vulnix:a:CVE-1", "cve": "CVE-1", "package": "a", "status": "triaged", "reason": "r",
               "pr": "https://x", "session": "https://y"}
        gone = {"id": "vulnix:b:CVE-2", "cve": "CVE-2", "package": "b", "status": "open"}
        row = {"source": "vulnix", "version": "1", "nodes": ["n"], "score": 9.8, "whitelisted": False}
        with tempfile.TemporaryDirectory() as d:
            rows, wl, out = (os.path.join(d, n) for n in ("rows", "wl", "out"))
            with open(rows, "w") as f:
                json.dump([dict(row, package="a", name="a-1", cve="CVE-1"), dict(row, package="c", name="c-1", cve="CVE-3")], f)
            open(wl, "w").close()
            with mock.patch.multiple(track, ensure_labels=lambda: None, save=lambda n, d, pending=False: saved.append((n, d)),
                                     issues=lambda: {old["id"]: (1, old, "open"), gone["id"]: (2, gone, "open")}):
                track.cmd_sync(rows, wl, "run", out)
            with open(out) as f:
                changes = json.load(f)
        self.assertEqual(changes, {"open": 2, "changes": ["New: CVE-3 in c (9.8)", "Gone: CVE-2 in b"]})
        self.assertEqual([(n, d["status"]) for n, d in saved], [(1, "open"), (None, "open"), (2, "fixed")])
        self.assertIsNone(saved[0][1]["pr"])

    def test_harmless_closes_and_unfixed_stays_open(self):
        calls = []
        harmless, real = ({"id": f"vulnix:{p}:CVE-1", "cve": "CVE-1", "package": p, "source": "vulnix"} for p in "ab")
        track.set_triage(harmless, "Other product.", "2027-01-21")
        track.set_triage(real, "UNFIXED: no patch.", "2027-01-21")
        self.assertEqual((real["status"], real["reason"]), ("open", "No fix yet: no patch."))
        with mock.patch.object(track, "gh", lambda *a, body=None: calls.append(body)):
            track.save(1, harmless)
            track.save(1, harmless, pending=True)
            track.save(2, real)
        self.assertEqual([c["state"] for c in calls], ["closed", "open", "open"])
        self.assertIn("No fix yet: no patch.", calls[2]["body"])


if __name__ == "__main__":
    unittest.main()
