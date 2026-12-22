# cephalo-cve

Scheduled CVE detection for cephalo net, with an optional fix step. Two parts:

- **`cephalo-cve`** (the harness): runs on nautilus as `peter`. A daily timer starts `cephalo-cve run`,
  which scans and posts issues: a script around vulnix, no model and no pull request.
  `cephalo-cve fix` also updates nixpkgs and lets an agent triage the rest. Nothing schedules it.
- **`cephalo-cve-status`** (the status page): a tailnet-only service on nautilus that shows every
  tracked CVE and, if there is one, its pull request and agent session.

The infra repository ([cephalo-net/infra](https://github.com/cephalo-net/infra)) pins this
flake, runs the harness as a user unit, places the status page, and holds the data the harness
acts on: `security/vulnix-whitelist.toml` and `security/overrides.nix`. Design: `docs/cve.md` there.

## Flow

The daily `run` does steps 1, 2 and the comment of step 7. `fix` does all of them.

1. **Scan.** Build every node's system from infra `main` and run
   [vulnix](https://github.com/nix-community/vulnix) on each runtime closure. vulnix matches
   package names and versions against the NIST NVD feeds. Also read the open
   [Dependabot alerts](https://docs.github.com/en/code-security/dependabot) of every service
   repository (infra's service flake inputs): vulnix cannot see npm, Go or Python dependencies
   inside a service.
2. **Track.** Sync one GitHub issue per finding in cephalo-net/infra (schema below). Findings
   that disappeared from `main` close as fixed.
3. **Update.** `nix flake update nixpkgs nixpkgs-unstable`, then scan again. No agent.
4. **Agent.** What is still open goes to Claude Code on an OpenRouter model (`CVE_MODEL`), through the
   tailnet's [openrouter-proxy](http://openrouter.cephalo.nikopoulos.xyz:8090). It reads text from the
   internet (NVD) and its transcript is published as a gist, so it runs in a bubblewrap sandbox: no home
   directory, no credentials, no shell, no web tool. It sees the findings, a copy of infra and the
   nixpkgs source, and writes one file, `decisions.json`. Its instructions:
   [`harness/agent.md`](harness/agent.md).
5. **Check and apply.** The harness, not the agent, edits infra. Decisions about CVEs that are not in the
   scan, or without a reason, are dropped. `false-positive`, `not-applicable` and `unfixed` become
   whitelist entries that end within 30 days. An `override` from nixos-unstable is kept only if unstable
   has a newer version, every node evaluates and the rebuild is small. Then `nix flake check` and a last scan.
6. **Pull request.** Force-push `cve/autofix` in infra and open it with auto-merge. The merge
   queue tries it on the online canaries it changes; it merges only if they pass. If the agent failed, the
   pull request says so and holds only the nixpkgs update; if nothing is fixed or triaged, there is none.
7. **Record.** Update the issues (status `fixing`, PR, session) and add a comment to the runs
   issue.

Dependabot findings are fixed in their own repositories by Dependabot security updates; the
harness only tracks them and links the Dependabot pull request.

## Tracker schema

Everything lives in public GitHub data of `cephalo-net/infra`, so the status page needs no
token.

### One issue per finding

- Labels: `cve` and exactly one of `cve:open`, `cve:fixing`, `cve:triaged`, `cve:fixed`.
- Title: `<CVE id> in <package>` (for example `CVE-2026-66032 in libssh2`).
- State: closed when the status is `fixed`, or `triaged` on `main` (it does not affect the nodes). Open otherwise.
- Body: a human summary, then one machine-readable block:

```html
<!-- cephalo-cve
{"id": "vulnix:libssh2:CVE-2026-66032",
 "cve": "CVE-2026-66032",
 "package": "libssh2",
 "version": "1.11.1",
 "score": 8.8,
 "source": "vulnix",
 "repo": "cephalo-net/infra",
 "nodes": ["bigfin", "cuttlefish", "nautilus"],
 "status": "fixing",
 "reason": null,
 "until": null,
 "pr": "https://github.com/cephalo-net/infra/pull/60",
 "session": "https://gist.github.com/…",
 "alert": null,
 "run": "20261218T162300Z",
 "first_seen": "2026-12-18T16:23:00Z",
 "last_seen": "2026-12-18T16:23:00Z",
 "fixed_at": null,
 "description": "…"}
-->
```

- `id`: `<source>:<package>:<CVE or GHSA id>` (Dependabot: `<repository>/<package>`), stable across versions. `source`: `vulnix` or
  `dependabot`. `repo`: where the fix lands (infra, or the service repository for Dependabot).
- `status`: `open` (no fix yet; `reason` is set if a triage confirmed that), `fixing` (a pull request is open), `triaged` (whitelisted
  until `until`, because of `reason`), `fixed` (gone from `main`).
- `pr`: the pull request that fixes or triages it. `session`: the agent transcript of the run
  that did it. `alert`: the Dependabot alert URL.

### Runs

One issue titled `cephalo-cve runs` with label `cve-runs`. Each run adds a comment ending in:

```html
<!-- cephalo-cve-run
{"run": "20261218T162300Z",
 "started": "2026-12-18T16:23:00Z",
 "finished": "2026-12-18T17:05:00Z",
 "outcome": "pr",
 "main": "e83d91f",
 "before": 21, "after": 13,
 "nixpkgs": "c8885d2 -> d33083e",
 "model": "z-ai/glm-5.3",
 "agent": "ok",
 "pr": "https://github.com/cephalo-net/infra/pull/60",
 "session": "https://gist.github.com/…",
 "notes": ["Dropped override `orc`: nixos-unstable has the same version (0.4.44)."]}
-->
```

`outcome`: `clean` (nothing open), `scanned` (a scan that found open CVEs), `pr` (opened or updated), `no-change`, `waiting` (the
previous pull request is in the merge queue), `failed`. `agent`: `ok`, `failed`, `skipped`
(then `model` is null). `notes` of a scan list what is new and what is gone since the last one.

## Settings (environment of the harness)

| Variable | Default | |
| --- | --- | --- |
| `CVE_MODEL` | `z-ai/glm-5.3` | An OpenRouter model with tool use |
| `CVE_LLM_URL` | `http://127.0.0.1:8090/api` | openrouter-proxy (Anthropic Messages API) |
| `CVE_MIN_SCORE` | 7.0 | Lowest CVSS v3 score that counts; a CVE without a score always counts |
| `CVE_REBUILD_BUDGET` | 150 | Derivations one override may add to the build |
| `CVE_AGENT_TIMEOUT` | 1h | |
| `CVE_DIR` | `~/.local/share/cephalo-cve` | State: the infra checkout, scans, the transcript |
| `CVE_DRY_RUN` | | `1`: no push, issues or gist; a `fix` writes its pull request body to `$CVE_DIR/pr-body.md` |

## Development

`nix flake check` runs shellcheck and the tests. `nix run .#cephalo-cve -- scan <infra checkout>` only scans.
