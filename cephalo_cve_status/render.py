"""The status page: one self-contained HTML page. Every value from the tracker is untrusted (NVD text,
issue bodies), so all text goes through e() and every link through href()."""

import html
import re
from datetime import datetime, timezone

SEVERITIES = ("critical", "high", "medium", "low", "unknown")
STATUSES = ("open", "fixing", "triaged", "fixed")
SITE = "http://map.cephalo.nikopoulos.xyz:8070"  # the cephalo net site (cephalo-map); it shows this page at /cve


def e(s):
    return html.escape("" if s is None else str(s), quote=True)


def href(url):
    """An http(s) URL, escaped for an attribute, or None for anything else (javascript:, data:, …)."""
    if isinstance(url, str) and re.match(r"https?://", url, re.I):
        return e(url)
    return None


def link(url, text):
    h = href(url)
    return f'<a href="{h}">{e(text)}</a>' if h else ""


def score_of(f):
    try:
        return float(f.get("score"))
    except (TypeError, ValueError):
        return None


def severity(score):
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def advisory_url(vid):
    vid = str(vid or "")
    if re.fullmatch(r"CVE-\d{4}-\d+", vid, re.I):
        return f"https://nvd.nist.gov/vuln/detail/{vid.upper()}"
    if re.fullmatch(r"GHSA(-[0-9a-z]{4}){3}", vid, re.I):
        return f"https://github.com/advisories/{vid}"
    return None


def vuln_id(f):
    if f.get("cve"):
        return f["cve"]
    parts = str(f.get("id") or "").split(":")
    return parts[-1] if parts else ""


def order(findings):
    """(active, harmless, fixed): the first two by score desc (unknown last), then id; fixed most recent first."""
    active = [f for f in findings if f.get("status") not in ("fixed", "triaged")]
    harmless = [f for f in findings if f.get("status") == "triaged"]
    fixed = [f for f in findings if f.get("status") == "fixed"]
    for rows in (active, harmless):
        rows.sort(key=lambda f: (-(score_of(f) if score_of(f) is not None else -1), str(f.get("id"))))
    fixed.sort(key=lambda f: str(f.get("fixed_at") or f.get("last_seen") or ""), reverse=True)
    return active, harmless, fixed


def counts(findings):
    by_status = {s: 0 for s in STATUSES}
    by_sev = {s: 0 for s in SEVERITIES}
    for f in findings:
        st = f.get("status")
        by_status[st] = by_status.get(st, 0) + 1
        if st not in ("fixed", "triaged"):
            by_sev[severity(score_of(f))] += 1
    return by_status, by_sev


def when(iso):
    """'2026-12-18 16:23' from an ISO time; the raw text otherwise."""
    if not iso:
        return ""
    try:
        t = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        return t.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return str(iso)


def where(f):
    nodes = f.get("nodes")
    if isinstance(nodes, list) and nodes:
        return ", ".join(e(n) for n in nodes)
    repo = f.get("repo")
    if repo:
        return link(f"https://github.com/{repo}", repo) if re.fullmatch(r"[\w.-]+/[\w.-]+", str(repo)) else e(repo)
    return ""


def finding_row(f):
    vid = vuln_id(f)
    sc = score_of(f)
    sev = severity(sc)
    adv = advisory_url(vid)
    idcell = link(adv, vid) if adv else e(vid)
    desc = f.get("description")
    if desc:
        idcell += f'<div class="desc">{e(desc)}</div>'
    pkg = e(f.get("package")) + (f' <span class="muted">{e(f.get("version"))}</span>' if f.get("version") else "")
    st = str(f.get("status") or "open")
    status = f'<span class="badge st-{e(st)}">{e(st)}</span>'
    if st in ("open", "triaged"):
        if f.get("reason"):
            status += f'<div class="small">{e(f["reason"])}</div>'
        if f.get("until"):
            status += f'<div class="small muted">until {e(f["until"])}</div>'
    links = [
        link(f.get("issue"), f"issue #{f['issue_number']}" if f.get("issue_number") else "issue"),
        link(f.get("pr"), "PR"),
        link(f.get("session"), "session"),
        link(f.get("alert"), "alert"),
    ]
    seen = f'<span class="muted">{e(when(f.get("first_seen")))}</span>'
    if f.get("last_seen") and f.get("last_seen") != f.get("first_seen"):
        seen += f'<br><span class="muted">{e(when(f.get("last_seen")))}</span>'
    if st == "fixed" and f.get("fixed_at"):
        seen += f'<br>fixed {e(when(f.get("fixed_at")))}'
    score = f'<span class="sev sev-{sev}">{e(sc if sc is not None else "?")}</span>'
    return (
        f"<tr><td>{idcell}</td><td>{pkg}</td><td>{score}</td><td>{e(f.get('source'))}</td>"
        f"<td>{where(f)}</td><td>{status}</td><td class=\"links\">{' '.join(x for x in links if x)}</td><td class=\"nowrap\">{seen}</td></tr>"
    )


FINDING_HEAD = (
    "<tr><th>Vulnerability</th><th>Package</th><th>Score</th><th>Source</th><th>Nodes / repo</th>"
    "<th>Status</th><th>Links</th><th>First / last seen</th></tr>"
)


def findings_table(rows, empty):
    if not rows:
        return f'<p class="muted">{e(empty)}</p>'
    return f'<table><thead>{FINDING_HEAD}</thead><tbody>{"".join(finding_row(f) for f in rows)}</tbody></table>'


def run_row(r):
    before, after = r.get("before"), r.get("after")
    ba = f"{e(before)} → {e(after)}" if before is not None or after is not None else ""
    notes = r.get("notes") or []
    if not isinstance(notes, list):
        notes = [notes]
    notes_html = "".join(f"<li>{e(n)}</li>" for n in notes)
    outcome = str(r.get("outcome") or "")
    started = link(r.get("comment"), when(r.get("started")) or r.get("run")) or e(when(r.get("started")) or r.get("run"))
    agent = e(r.get("agent"))
    if r.get("model") and r.get("agent") not in (None, "skipped"):
        agent += f' <span class="muted small">{e(r["model"])}</span>'
    return (
        f'<tr><td class="nowrap">{started}</td><td><span class="badge out-{e(outcome)}">{e(outcome)}</span></td>'
        f'<td class="nowrap">{ba}</td><td><code>{e(r.get("nixpkgs"))}</code></td><td>{agent}</td>'
        f'<td>{link(r.get("pr"), "PR")}</td><td>{link(r.get("session"), "session")}</td>'
        f'<td>{"<ul>" + notes_html + "</ul>" if notes_html else ""}</td></tr>'
    )


def runs_table(runs):
    if not runs:
        return '<p class="muted">No runs recorded yet.</p>'
    head = "<tr><th>Started</th><th>Outcome</th><th>Open before → after</th><th>nixpkgs</th><th>Agent</th><th>PR</th><th>Session</th><th>Notes</th></tr>"
    return f'<table><thead>{head}</thead><tbody>{"".join(run_row(r) for r in runs)}</tbody></table>'


def summary(findings):
    by_status, by_sev = counts(findings)
    st = "".join(
        f'<div class="tile"><div class="n">{n}</div><div><span class="badge st-{e(s)}">{e(s)}</span></div></div>'
        for s, n in by_status.items()
    )
    sv = "".join(
        f'<div class="tile"><div class="n">{n}</div><div><span class="sev sev-{s}">{s}</span></div></div>'
        for s, n in by_sev.items()
        if s != "unknown" or n
    )
    return f'<div class="tiles">{st}</div><div class="small muted">Open, by severity:</div><div class="tiles">{sv}</div>'


BASE_CSS = """
:root { --fg:#1d2939; --muted:#667085; --line:#e4e7ec; --bg:#f8fafc; --card:#fff; --accent:#3a74c4; }
@media (prefers-color-scheme: dark) {
  :root { --fg:#e4e7ec; --muted:#98a2b3; --line:#344054; --bg:#0f1520; --card:#182230; --accent:#7aa7e6; }
}
* { box-sizing: border-box; }
body { margin:0; font:14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, sans-serif; color:var(--fg); background:var(--bg); }
header { padding:16px 24px; border-bottom:1px solid var(--line); display:flex; flex-wrap:wrap; gap:8px 24px; align-items:baseline; }
header h1 { font-size:18px; margin:0; }
header nav a { margin-right:16px; }
a { color:var(--accent); text-decoration:none; } a:hover { text-decoration:underline; }
main { padding:16px 24px; max-width:1500px; }
section { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:16px; margin-bottom:16px; overflow-x:auto; }
section h2 { font-size:15px; margin:0 0 10px; }
.status { color:var(--muted); font-size:13px; }
table { border-collapse:collapse; width:100%; font-size:13px; }
th, td { text-align:left; padding:6px 10px; border-bottom:1px solid var(--line); vertical-align:top; }
th { color:var(--muted); font-weight:600; }
code { font:12px ui-monospace, SFMono-Regular, Menlo, monospace; }
.err { color:#b42318; white-space:pre-wrap; }
details summary { cursor:pointer; color:var(--accent); margin:4px 0 8px; }
"""

# What the cephalo net site (cephalo-map) does not have in its own style.
CSS = """
.muted { color:var(--muted); }
.small { font-size:12px; } .nowrap { white-space:nowrap; }
td ul { margin:0; padding-left:16px; }
td.links a { margin-right:8px; white-space:nowrap; }
.desc { color:var(--muted); font-size:12px; max-width:44em; margin-top:2px; }
.tiles { display:flex; flex-wrap:wrap; gap:10px; margin:6px 0 12px; }
.tile { border:1px solid var(--line); border-radius:8px; padding:8px 14px; min-width:96px; text-align:center; }
.tile .n { font-size:22px; font-weight:600; }
.badge, .sev { display:inline-block; font-size:11px; font-weight:600; padding:1px 7px; border-radius:4px; text-transform:uppercase; letter-spacing:.03em; }
.st-open { background:#fbe2e2; color:#9b2c2c; } .st-fixing { background:#e7f0fb; color:#1d4d8f; }
.st-triaged { background:#fef0c7; color:#93370d; } .st-fixed { background:#dcf2e3; color:#1e6b3e; }
.out-clean, .out-pr, .out-scanned { background:#dcf2e3; color:#1e6b3e; } .out-failed { background:#fbe2e2; color:#9b2c2c; }
.out-no-change, .out-waiting { background:#eceff3; color:#475467; }
.sev-critical { background:#7a1a1a; color:#fff; } .sev-high { background:#d92d20; color:#fff; }
.sev-medium { background:#f79009; color:#1d2939; } .sev-low { background:#fde68a; color:#1d2939; }
.sev-unknown { background:#d0d5dd; color:#1d2939; }
@media (prefers-color-scheme: dark) {
  .st-open, .out-failed { background:#55201f; color:#fda29b; } .st-fixing { background:#1d3557; color:#b2ccf2; }
  .st-triaged { background:#4e3510; color:#fedf89; } .st-fixed, .out-clean, .out-pr, .out-scanned { background:#1b3d29; color:#a6e3bc; }
  .out-no-change, .out-waiting { background:#2b3442; color:#d0d5dd; }
}
"""


def fragment(data):
    """The page without its frame, for the cephalo net site. `data`: {"findings", "runs", "runs_issue", "repo", "fetched_at", "error"}."""
    findings = data.get("findings") or []
    runs = data.get("runs") or []
    repo = data.get("repo") or "cephalo-net/infra"
    active, harmless, fixed = order(findings)
    fetched = data.get("fetched_at")
    status = f"Data from GitHub, refreshed {e(when(fetched))} UTC." if fetched else "Not fetched from GitHub yet."
    if data.get("error"):
        status += f'<div class="err">Last fetch failed: {e(data["error"])}</div>'
    issues = f"https://github.com/{repo}/issues?q=label%3Acve"
    links = f'{link(issues, "All CVE issues")} · ' + (f'{link(data.get("runs_issue"), "Run log")} · ' if data.get("runs_issue") else "")
    return f"""<style>{CSS}</style><p class="status">{links}{status}</p>
<section><h2>Summary</h2>{summary(findings)}</section>
<section><h2>Open ({len(active)})</h2>{findings_table(active, "Nothing open: no tracked vulnerability is waiting for a fix.")}</section>
<section><details><summary>Closed, does not affect the nodes ({len(harmless)})</summary>{findings_table(harmless, "None.")}</details></section>
<section><details><summary>Closed, fixed ({len(fixed)})</summary>{findings_table(fixed, "No fixed findings yet.")}</details></section>
<section><h2>Runs ({len(runs)})</h2>{runs_table(runs)}</section>"""


def page(data):
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>cephalo net CVEs</title><style>{BASE_CSS}</style></head>
<body><header><h1><a href="{SITE}/home" style="color:inherit">cephalo net</a></h1>
<nav><a href="{SITE}/home">Home</a><a href="{SITE}/">Map</a><a href="{SITE}/cve">CVEs</a><a href="{SITE}/services">Services</a></nav></header>
<main>{fragment(data)}</main></body></html>"""
