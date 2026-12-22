"""cephalo-cve tracker: keeps one GitHub issue per finding in cephalo-net/infra, the runs log,
and renders agent transcripts. Schema: README.md ("Tracker schema"). Called by harness/cve.sh.

  track.py sync FINDINGS.json WHITELIST.toml RUN [CHANGES.json]  create/update issues, close fixed ones
  track.py mark IDS.json STATUS PR SESSION RUN          set status/pr/session on these ids
  track.py triaged ROWS.json WHITELIST.toml PR SESSION RUN   set the whitelisted rows to triaged
  track.py whitelist FILE DECISIONS.json DAYS           drop ended entries, add the decisions
  track.py run RUN.json                                 add a comment to the runs issue
  track.py transcript STREAM.jsonl OUT.md               agent stream-json -> Markdown

FINDINGS.json rows: {source, package, version, name, cve, score, description, nodes, repo,
whitelisted, alert, pr}. All GitHub access goes through the `gh` CLI (peter's login).
"""

import datetime as dt
import itertools
import json
import os
import re
import subprocess
import sys
import tomllib

REPO = os.environ.get("INFRA_REPO", "cephalo-net/infra")
DRY = bool(os.environ.get("CVE_DRY_RUN"))
STATUSES = ("open", "fixing", "triaged", "fixed")
LABELS = {
    "cve": ("b60205", "Tracked by cephalo-cve"),
    "cve:open": ("d93f0b", "CVE with no fix yet"),
    "cve:fixing": ("fbca04", "CVE with a fix in a pull request"),
    "cve:triaged": ("c5def5", "CVE whitelisted until a date, with a reason"),
    "cve:fixed": ("0e8a16", "CVE gone from main"),
    "cve-runs": ("5319e7", "cephalo-cve run log"),
}
BLOCK = re.compile(r"<!-- cephalo-cve\n(.*?)\n-->", re.S)


def now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(*a):
    print("track:", *a, file=sys.stderr, flush=True)


def gh(*args, body=None):
    """gh api call; returns parsed JSON (or None). In dry-run, writes are only logged."""
    write = body is not None or any(a in ("-X", "--method") for a in args)
    if DRY and write:
        log("dry run:", " ".join(args), json.dumps(body)[:200] if body else "")
        return None
    cmd = ["gh", "api", *args]
    if body is not None:
        cmd += ["--input", "-"]
    out = subprocess.run(cmd, input=json.dumps(body) if body is not None else None,
                         capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(f"gh api {' '.join(args)}: {out.stderr.strip()}")
    return json.loads(out.stdout) if out.stdout.strip() else None


def ensure_labels():
    have = {l["name"] for l in gh(f"repos/{REPO}/labels?per_page=100", "--paginate") or []}
    for name, (color, desc) in LABELS.items():
        if name not in have:
            gh(f"repos/{REPO}/labels", body={"name": name, "color": color, "description": desc})


def issues():
    """Tracked issues by finding id: {id: (number, data, state)}."""
    out = {}
    for i in gh(f"repos/{REPO}/issues?labels=cve&state=all&per_page=100", "--paginate") or []:
        m = BLOCK.search(i.get("body") or "")
        if not m:
            continue
        try:
            d = json.loads(m.group(1))
        except json.JSONDecodeError:
            log(f"#{i['number']}: bad block")
            continue
        out[d["id"]] = (i["number"], d, i["state"])
    return out


def safe(s):
    """Untrusted text (NVD, the model) for Markdown: one line, no HTML, no mentions."""
    s = " ".join(str(s or "").split())
    return s.replace("&", "&amp;").replace("<", "&lt;").replace("@", "@\u200b")


def block(tag, d):
    """The machine-readable block. ">" is escaped, so no value can end the HTML comment."""
    return f"<!-- {tag}\n" + json.dumps(d, indent=1).replace(">", "\\u003e") + "\n-->"


def link(url, text):
    return f"[{text}]({url})" if url else "—"


def body(d):
    if d["cve"].startswith("CVE-"):
        ref = f"https://nvd.nist.gov/vuln/detail/{d['cve']}"
    else:
        ref = f"https://github.com/advisories/{d['cve']}"
    where = ", ".join(d.get("nodes") or []) or d.get("repo", "")
    lines = [
        f"**{d['cve']}** in `{d['package']}` {d.get('version') or ''}, score {d.get('score') or 'n/a'}, "
        f"found by {d['source']}.",
        "",
        "| Status | Where | Pull request | Agent session | Advisory |",
        "| --- | --- | --- | --- | --- |",
        f"| {d['status']} | {where} | {link(d.get('pr'), 'PR')} | {link(d.get('session'), 'transcript')} "
        f"| [{d['cve']}]({ref}){' · ' + link(d.get('alert'), 'alert') if d.get('alert') else ''} |",
        "",
    ]
    if d.get("reason"):
        what = f"Does not affect the nodes (triaged until {d.get('until')}): " if d["status"] == "triaged" else ""
        lines += [what + safe(d["reason"]), ""]
    lines += [
        "> " + safe(d.get("description"))[:600],
        "",
        "Managed by [cephalo-cve](https://github.com/cephalo-net/cephalo-cve); edits to this "
        "issue are overwritten. Status page: http://cve.cephalo.nikopoulos.xyz:8071/",
        "",
        block("cephalo-cve", d),
    ]
    return "\n".join(lines)


def save(number, d, pending=False):
    """Create (number None) or update an issue so it matches d. Fixed and triaged issues are closed;
    pending: the triage is still in a pull request, so the issue stays open until it is on main."""
    labels = ["cve", f"cve:{d['status']}"]
    state = "closed" if d["status"] == "fixed" or (d["status"] == "triaged" and not pending) else "open"
    payload = {"title": f"{d['cve']} in {d['package']}", "body": body(d), "labels": labels}
    if number is None:
        r = gh(f"repos/{REPO}/issues", body=payload)
        log(f"opened {d['id']} {('#' + str(r['number'])) if r else ''}")
        if state == "open" or not r:
            return
        number = r["number"]
    payload["state"] = state
    if state == "closed":
        payload["state_reason"] = "completed" if d["status"] == "fixed" else "not_planned"
    gh(f"repos/{REPO}/issues/{number}", "-X", "PATCH", body=payload)


def as_list(v):
    return v if isinstance(v, list) else [] if v is None else [v]


def triage_info(wl, row):
    """reason and until of the whitelist rule that masks this row's CVE."""
    for key in (row.get("name"), row["package"]):
        rule = wl.get(key) or {}
        if row["cve"] in as_list(rule.get("cve")):
            comments = as_list(rule.get("comment"))
            own = [c.split(": ", 1)[1] for c in comments if c.startswith(row["cve"] + ": ")]
            return " ".join(own or comments), str(rule.get("until") or "")
    return None, None


UNFIXED = "UNFIXED: "


def set_triage(d, reason, until):
    """A whitelisted CVE is triaged, unless its reason says that it is real: then it stays open."""
    if (reason or "").startswith(UNFIXED):
        d.update(status="open", reason="No fix yet: " + reason[len(UNFIXED):], until=until, pr=None)
    else:
        d.update(status="triaged", reason=reason, until=until)


def pr_open(url):
    if not url:
        return False
    m = re.search(r"github\.com/([^/]+/[^/]+)/pull/(\d+)", url)
    if not m:
        return False
    try:
        return gh(f"repos/{m.group(1)}/pulls/{m.group(2)}")["state"] == "open"
    except (RuntimeError, TypeError):
        return False


def finding_id(r):
    # The same npm package can be vulnerable in two service repositories: two findings, two fixes.
    where = r["repo"].split("/")[-1] + "/" if r["source"] == "dependabot" else ""
    return f"{r['source']}:{where}{r['package']}:{r['cve']}"


def merge_rows(rows):
    """One row per finding id: a package can be present in two versions, on one node or on several."""
    out = {}
    for r in rows:
        m = out.setdefault(finding_id(r), dict(r))
        if m["version"] != r["version"] and r["version"] not in m["version"].split(", "):
            m["version"] += ", " + r["version"]
        m["nodes"] = sorted(set(m["nodes"]) | set(r["nodes"]))
        if not r.get("whitelisted"):
            m["whitelisted"] = False
    return list(out.values())


def cmd_sync(findings_path, wl_path, run, changes_path=None):
    with open(findings_path) as f:
        rows = merge_rows(json.load(f))
    with open(wl_path, "rb") as f:
        wl = tomllib.load(f)
    ensure_labels()
    have = issues()
    seen, changes, closed, n_open = set(), [], 0, 0
    t = now()
    for r in rows:
        fid = finding_id(r)
        seen.add(fid)
        number, old, state = have.get(fid, (None, {}, None))
        d = dict(old)
        d.update({
            "id": fid, "cve": r["cve"], "package": r["package"], "version": r.get("version"),
            "score": r.get("score"), "source": r["source"], "repo": r.get("repo", REPO),
            "nodes": r.get("nodes") or [], "alert": r.get("alert"), "run": run,
            "description": (r.get("description") or "")[:1000], "last_seen": t, "fixed_at": None,
        })
        d.setdefault("first_seen", t)
        if r.get("whitelisted"):
            set_triage(d, *triage_info(wl, r))
        elif r.get("pr"):  # Dependabot's own pull request
            d.update(status="fixing", pr=r["pr"], reason=None, until=None)
        elif old.get("status") == "fixing" and pr_open(old.get("pr")):
            pass  # our pull request is still on its way
        else:
            d.update(status="open", reason=None, until=None, pr=None, session=None)
        if number is None or old.get("status") == "fixed":
            changes.append(f"New: {r['cve']} in {r['package']} ({r.get('score') or 'no score'})")
        n_open += d["status"] != "triaged"
        if number is not None and d["status"] == "triaged" and state != "closed":
            closed += 1
        if d != old:
            save(number, d)
    if closed:
        changes.append(f"Closed as not affecting the nodes: {closed}")
    for fid, (number, old, _) in have.items():
        if fid not in seen and old.get("status") != "fixed":
            d = dict(old, status="fixed", fixed_at=t, run=run)
            save(number, d)
            log(f"fixed {fid}")
            changes.append(f"Gone: {old['cve']} in {old['package']}")
    if changes_path:
        with open(changes_path, "w") as f:
            json.dump({"open": n_open, "changes": changes}, f)


def cmd_whitelist(path, decisions_path, days):
    """Rewrite the vulnix whitelist: the header, the entries that have not ended, the new decisions.
    One section per pname-version, one comment per CVE ("<CVE>: <reason>")."""
    with open(path) as f:
        text = f.read()
    today = dt.datetime.now(dt.timezone.utc).date()
    end = (today + dt.timedelta(days=int(days))).isoformat()
    entries = {
        k: {"cve": as_list(v.get("cve")), "comment": as_list(v.get("comment")), "until": str(v.get("until") or end)}
        for k, v in tomllib.loads(text).items()
        if str(v.get("until") or end) > today.isoformat()
    }
    with open(decisions_path) as f:
        decisions = json.load(f)
    for d in decisions:
        if d["decision"] == "override":
            continue
        e = entries.setdefault(d["name"], {"cve": [], "comment": [], "until": end})
        if d["cve"] not in e["cve"]:
            prefix = "UNFIXED: " if d["decision"] == "unfixed" else ""
            e["cve"].append(d["cve"])
            e["comment"].append(f"{d['cve']}: {prefix}{d['reason']}")
    header = itertools.takewhile(lambda line: line.startswith("#"), text.splitlines())
    out = "".join(line + "\n" for line in header)
    for name, e in sorted(entries.items()):
        out += f"\n[{json.dumps(name)}]\n"
        for key in ("cve", "comment"):
            out += f"{key} = [\n" + "".join(f"  {json.dumps(v, ensure_ascii=False)},\n" for v in e[key]) + "]\n"
        out += f"until = {json.dumps(e['until'])}\n"
    with open(path, "w") as f:
        f.write(out)


def cmd_mark(ids_path, status, pr, session, run):
    ids = set(json.load(open(ids_path)))
    have = issues()
    for fid in ids:
        if fid not in have:
            continue
        number, old, _ = have[fid]
        d = dict(old, status=status, pr=pr or old.get("pr"), session=session or old.get("session"), run=run)
        if d != old:
            save(number, d)


def cmd_triaged(rows_path, wl_path, pr, session, run):
    """Set the whitelisted rows to triaged, with the reason and the end date of their entry."""
    with open(rows_path) as f:
        rows = merge_rows(json.load(f))
    with open(wl_path, "rb") as f:
        wl = tomllib.load(f)
    have = issues()
    for r in rows:
        if not r.get("whitelisted") or finding_id(r) not in have:
            continue
        number, old, _ = have[finding_id(r)]
        if old.get("status") == "triaged":
            continue
        d = dict(old, pr=pr or old.get("pr"), session=session or old.get("session"), run=run)
        set_triage(d, *triage_info(wl, r))
        save(number, d, pending=True)


def cmd_run(run_path):
    run = json.load(open(run_path))
    ensure_labels()
    found = gh(f"repos/{REPO}/issues?labels=cve-runs&state=all&per_page=1") or []
    if found:
        number = found[0]["number"]
    else:
        r = gh(f"repos/{REPO}/issues", body={
            "title": "cephalo-cve runs", "labels": ["cve-runs"],
            "body": "One comment per run of [cephalo-cve](https://github.com/cephalo-net/cephalo-cve). "
                    "Status page: http://cve.cephalo.nikopoulos.xyz:8071/"})
        if not r:
            return
        number = r["number"]
    lines = [
        f"**Run {run['run']}**: {run['outcome']}. Open CVEs on main: {run.get('before', '?')}"
        + (f", after the fix: {run['after']}" if run.get("after") is not None else "") + ".",
    ]
    if run.get("nixpkgs"):
        lines.append(f"nixpkgs: {run['nixpkgs']}.")
    if run.get("pr"):
        lines.append(f"Pull request: {run['pr']}")
    if run.get("session"):
        lines.append(f"Agent session ({run.get('model')}, {run.get('agent')}): {run['session']}")
    lines += [f"- {n}" for n in run.get("notes") or []]
    lines.append("\n" + block("cephalo-cve-run", run))
    gh(f"repos/{REPO}/issues/{number}/comments", body={"body": "\n".join(lines)})


def cmd_transcript(src, dst):
    """Claude Code stream-json -> readable Markdown."""
    out = ["# cephalo-cve agent session", ""]
    for line in open(src, errors="replace"):
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        kind = ev.get("type")
        if kind == "system" and ev.get("subtype") == "init":
            out += [f"Model `{ev.get('model')}`, tools: {', '.join(ev.get('tools') or [])}", ""]
        elif kind in ("assistant", "user"):
            for c in (ev.get("message") or {}).get("content") or []:
                if isinstance(c, str):
                    c = {"type": "text", "text": c}
                t = c.get("type")
                if t == "text" and c.get("text", "").strip():
                    who = "Agent" if kind == "assistant" else "Prompt"
                    out += [f"## {who}", "", c["text"].strip(), ""]
                elif t == "tool_use":
                    out += [f"### Tool: {c.get('name')}", "", "```json", json.dumps(c.get("input"), indent=1)[:4000], "```", ""]
                elif t == "tool_result":
                    res = c.get("content")
                    if isinstance(res, list):
                        res = "\n".join(x.get("text", "") for x in res if isinstance(x, dict))
                    out += ["Result:", "", "```", str(res)[:4000], "```", ""]
        elif kind == "result":
            out += ["---", "",
                    f"Result: {ev.get('subtype')}, {ev.get('num_turns')} turns, "
                    f"{round((ev.get('duration_ms') or 0) / 60000, 1)} min.", ""]
    with open(dst, "w") as f:
        f.write("\n".join(out))


def main(argv):
    cmds = {"sync": cmd_sync, "mark": cmd_mark, "triaged": cmd_triaged, "whitelist": cmd_whitelist, "run": cmd_run, "transcript": cmd_transcript}
    if len(argv) < 2 or argv[1] not in cmds:
        print(__doc__, file=sys.stderr)
        return 2
    cmds[argv[1]](*argv[2:])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
