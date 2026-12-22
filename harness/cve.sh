#!/usr/bin/env bash
# cephalo-cve: find CVEs in what the nodes of cephalo net run and post them as issues. README.md has the
# flow and the tracker schema.
#
#   cephalo-cve [run]                  scan infra main and post the result: no model, no pull request.
#                                      The daily timer on nautilus runs this
#   cephalo-cve scan [-o FILE] [DIR]   only list the CVEs of the infra checkout DIR (default .)
#   cephalo-cve fix                    run, then update nixpkgs, let an agent triage the rest and open a pull
#                                      request. Not scheduled: for later, by hand
#
# CVE_DRY_RUN=1: no push, no issues, no gist; what it would do goes to the log and $CVE_DIR.
#
# The agent of `fix` (Claude Code on an OpenRouter model) reads untrusted text (NVD), so it runs in a
# sandbox without the home directory, credentials or a shell. It only writes decisions.json. This script
# checks each decision, edits the files, and pushes.
set -euo pipefail

REPO=cephalo-net/infra
BRANCH=cve/autofix
STATE="${CVE_DIR:-$HOME/.local/share/cephalo-cve}"
MIN_SCORE="${CVE_MIN_SCORE:-7.0}"           # CVSS v3 base score; CVEs with no score always count
MODEL="${CVE_MODEL:-z-ai/glm-5.3}"          # an OpenRouter model with tool use
LLM_URL="${CVE_LLM_URL:-http://127.0.0.1:8090/api}" # openrouter-proxy, Anthropic Messages API
MAX_UNTIL_DAYS=30                           # a triaged CVE comes back for review after this
REBUILD_BUDGET="${CVE_REBUILD_BUDGET:-150}" # derivations one override may add to the build
HARNESS="${CVE_HARNESS:-$(dirname "$(readlink -f "$0")")}"
export CVE_DRY_RUN="${CVE_DRY_RUN:-}"
# Nix reads the private service repositories with the gh login. The agent's environment is cleared.
NIX_CONFIG="access-tokens = github.com=$(gh auth token)"
export NIX_CONFIG

log() { echo "cephalo-cve: $*" >&2; }
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
track() { python3 "$HARNESS/track.py" "$@"; }
hosts() { nix eval --json "$1#nixosConfigurations" --apply builtins.attrNames | jq -r '.[]'; }
toplevel() { echo "$1#nixosConfigurations.$2.config.system.build.toplevel"; }
# CVEs per package: a package present in two versions counts once.
count_open() { jq 'map(select(.whitelisted | not)) | unique_by([.package, .cve]) | length' "$1"; }

# ---- Scan ----

# Build every node's system and scan each runtime closure. JSON rows, one per package and CVE.
cmd_scan() {
  local out="" dir h p rc tmp
  if [[ "${1:-}" == -o ]]; then out="$2"; shift 2; fi
  dir="$(realpath "${1:-.}")"
  tmp=$(mktemp -d)
  for h in $(hosts "$dir"); do
    log "building $h"
    p=$(nix build --no-link --print-out-paths "$(toplevel "$dir" "$h")")
    log "scanning $h"
    rc=0
    # vulnix exits 2 when it finds something, 1 when everything it found is whitelisted.
    vulnix --json --closure --show-whitelisted -w "$dir/security/vulnix-whitelist.toml" "$p" >"$tmp/$h.raw" || rc=$?
    if ((rc > 2)) || ! jq -e 'type == "array"' "$tmp/$h.raw" >/dev/null; then
      log "vulnix failed on $h ($rc)"
      return 1
    fi
    jq --arg h "$h" 'map(. + {node: $h})' "$tmp/$h.raw" >"$tmp/$h.json"
  done
  jq -s --argjson min "$MIN_SCORE" --arg repo "$REPO" '
    [ add[] | . as $d
      | (((.affected_by // []) | map([., false])) + ((.whitelisted // []) | map([., true])))[]
      | . as [$c, $w]
      | { source: "vulnix", package: $d.pname, version: $d.version, name: $d.name, cve: $c,
          score: ($d.cvssv3_basescore[$c] // null), description: (($d.description[$c] // "") | .[0:1000]),
          node: $d.node, repo: $repo, whitelisted: $w }
      | select(.score == null or .score >= $min) ]
    | group_by([.name, .cve])
    | map(.[0] + { nodes: (map(.node) | unique), whitelisted: all(.whitelisted) } | del(.node))
    | sort_by(-(.score // 10), .name, .cve)' "$tmp"/*.json >"$tmp/rows"
  jq -r --arg min "$MIN_SCORE" '(map(select(.whitelisted | not)) | "\(length) open CVEs (score >= \($min)):",
    (.[] | "  \(.name)  \(.cve)  \(.score // "n/a")  \(.nodes | join(","))")),
    "\(map(select(.whitelisted)) | length) triaged"' "$tmp/rows"
  if [[ -n "$out" ]]; then cp "$tmp/rows" "$out"; fi
  rm -rf "${tmp:?}"
}

# Open high and critical Dependabot alerts of the service repositories (infra's cephalo-net inputs).
# Dependabot opens the fixing pull request in that repository; the harness only tracks it.
dependabot() {
  local repo
  for repo in $(jq -r '.nodes[] | select(.original.owner? == "cephalo-net") | .original.repo' "$1/flake.lock" | sort -u); do
    # shellcheck disable=SC2016 # GraphQL variables
    gh api graphql -f name="$repo" -f query='query($name: String!) {
      repository(owner: "cephalo-net", name: $name) { vulnerabilityAlerts(states: OPEN, first: 100) { nodes {
        number vulnerableRequirements
        securityVulnerability { severity package { name }
          advisory { ghsaId summary cvss { score } identifiers { type value } } }
        dependabotUpdate { pullRequest { url state } } } } } }' |
      jq --arg repo "cephalo-net/$repo" '
        if .data.repository == null then error("no access to \($repo)") else . end
        | .data.repository.vulnerabilityAlerts.nodes[]
        | .securityVulnerability as $v | select($v.severity == "HIGH" or $v.severity == "CRITICAL")
        | { source: "dependabot", package: $v.package.name, name: $v.package.name,
            version: ((.vulnerableRequirements // "") | ltrimstr("= ")),
            cve: ([$v.advisory.identifiers[] | select(.type == "CVE") | .value][0] // $v.advisory.ghsaId),
            score: ($v.advisory.cvss.score | if . == 0 then null else . end),
            description: $v.advisory.summary, nodes: [], repo: $repo, whitelisted: false,
            alert: "https://github.com/\($repo)/security/dependabot/\(.number)",
            pr: (.dependabotUpdate.pullRequest | if .state? == "OPEN" then .url else null end) }'
  done | jq -s 'unique_by([.repo, .package, .cve])'
}

# ---- Agent ----

# Attribute $3 of package $2 in flake input $1, as JSON, or $4.
pkg_attr() {
  if [[ ! "$2" =~ ^[A-Za-z_][A-Za-z0-9_+.-]*$ ]]; then echo "$4"; return; fi
  nix eval --json --impure --expr "
    let p = (builtins.getFlake \"git+file://$PWD\").inputs.$1.legacyPackages.\${builtins.currentSystem}.\"$2\";
    in $3" 2>/dev/null || echo "$4"
}
pkg_version() { pkg_attr "$1" "$2" p.version '""' | jq -r .; }

# findings.json for the agent: the open CVEs with both channels' versions and the patches nixpkgs applies.
agent_findings() {
  local p extra="{}"
  for p in $(jq -r '.[] | select(.whitelisted | not) | .package' "$1" | sort -u); do
    extra=$(jq -c --arg p "$p" --arg s "$(pkg_version nixpkgs "$p")" --arg u "$(pkg_version nixpkgs-unstable "$p")" \
      --argjson patches "$(pkg_attr nixpkgs "$p" 'map (x: baseNameOf (toString x)) (p.patches or [ ])' '[]')" \
      '.[$p] = {stable: $s, unstable: $u, patches: $patches}' <<<"$extra")
  done
  jq --argjson x "$extra" 'map(select(.whitelisted | not)
    | {name, package, cve, score, nodes, description} + $x[.package])' "$1"
}

# Runs the agent on rows file $1. Leaves $STATE/agent/decisions.json; returns non-zero on failure.
run_agent() {
  local box="${STATE:?}/agent" nixpkgs claude binds=() p
  rm -rf "${STATE:?}/agent"
  mkdir -p "$box/home" "$box/infra"
  git archive HEAD | tar -x -C "$box/infra"
  agent_findings "$1" >"$box/findings.json"
  nixpkgs=$(nix eval --raw --impure --expr "(builtins.getFlake \"git+file://$PWD\").inputs.nixpkgs.outPath")
  claude=$(readlink -f "$(command -v claude)")
  # Only Claude Code's own closure and the nixpkgs source: other store paths can hold private sources.
  while IFS= read -r p; do binds+=(--ro-bind "$p" "$p"); done < <(nix-store -qR "$claude")
  # Not --bare: it offers only Read and Edit. The sandbox has no settings, hooks or login to skip anyway.
  log "agent: Claude Code on $MODEL"
  timeout "${CVE_AGENT_TIMEOUT:-1h}" bwrap --unshare-all --share-net --die-with-parent --new-session --clearenv \
    --proc /proc --dev /dev --tmpfs /tmp --ro-bind /etc/passwd /etc/passwd \
    "${binds[@]}" --ro-bind "$nixpkgs" /nixpkgs --bind "$box" /work --chdir /work \
    --setenv HOME /work/home --setenv PATH /nonexistent \
    --setenv ANTHROPIC_BASE_URL "$LLM_URL" --setenv ANTHROPIC_AUTH_TOKEN none \
    --setenv ANTHROPIC_DEFAULT_HAIKU_MODEL "$MODEL" \
    --setenv DISABLE_AUTOUPDATER 1 --setenv CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC 1 \
    "$claude" -p --model "$MODEL" --max-turns 150 --strict-mcp-config \
    --tools Read,Grep,Glob,Write,Edit --allowed-tools Read Grep Glob Write Edit \
    --permission-mode dontAsk --output-format stream-json --verbose \
    <"$HARNESS/agent.md" >"$STATE/agent.jsonl" 2>"$STATE/agent.err" ||
    { log "agent stopped: $(tail -1 "$STATE/agent.err")"; return 1; }
  jq -e 'type == "array" and length > 0' "$box/decisions.json" >/dev/null 2>&1 ||
    { log "the agent wrote no decisions"; return 1; }
}

# ---- Applying decisions ----

# Derivations that would be built over all nodes.
build_count() {
  local h n total=0
  for h in $(hosts .); do
    n=$(nix build --dry-run "$(toplevel . "$h")" 2>&1 |
      sed -nE 's/^these ([0-9]+) derivations will be built:.*/\1/p; s/^this derivation will be built:.*/1/p')
    total=$((total + ${n:-0}))
  done
  echo "$total"
}

evaluates() {
  local h
  for h in $(hosts .); do
    nix eval --raw "$(toplevel . "$h").drvPath" >/dev/null || return 1
  done
}

# Take package $1 (for CVEs $2) from nixos-unstable, if unstable is really newer, every node still
# evaluates and the rebuild is small. A model claims fixes that are not there, so all of it is checked.
try_override() {
  local name="$1" cves="$2" stable unstable base builds
  stable=$(pkg_version nixpkgs "$name")
  unstable=$(pkg_version nixpkgs-unstable "$name")
  if [[ ! "$name" =~ ^[A-Za-z_][A-Za-z0-9_-]*$ || -z "$stable" || -z "$unstable" ]] ||
    [[ "$(nix eval --expr "builtins.compareVersions \"$unstable\" \"$stable\"")" != 1 ]]; then
    notes+=("Rejected override \`$name\`: nixos-unstable has no newer version (${stable:-none}, ${unstable:-none}).")
    return
  fi
  base=$(<security/overrides.nix)
  if grep -qE "^ +$name = " <<<"$base"; then return; fi
  awk -v add="      $name = unstable.$name; # $cves" '/^    }\)$/ { print add } { print }' <<<"$base" >security/overrides.nix
  if evaluates && builds=$(build_count) && ((builds - builds_before <= REBUILD_BUDGET)); then
    builds_before=$builds
    notes+=("Override \`$name\` $stable -> $unstable from nixos-unstable.")
  else
    printf '%s\n' "$base" >security/overrides.nix
    notes+=("Rejected override \`$name\` ($stable -> $unstable): it does not evaluate, or rebuilds more than $REBUILD_BUDGET derivations.")
  fi
}

apply_decisions() {
  local name cves builds_before
  # Keep only well-formed decisions about CVEs that are open in the rows file $1.
  jq --slurpfile f "$1" '
    ($f[0] | map(select(.whitelisted | not) | {key: "\(.name) \(.cve)", value: .package}) | from_entries) as $open
    | map(select(type == "object" and (.reason | type) == "string" and (.reason | length) > 10
        and (.decision | IN("false-positive", "not-applicable", "unfixed", "override"))
        and $open["\(.name) \(.cve)"] != null)
        | {name, cve, decision, package: $open["\(.name) \(.cve)"],
           reason: (.reason | gsub("[[:cntrl:]]+"; " ") | .[0:500])})
    | unique_by([.name, .cve])' "$STATE/agent/decisions.json" >"$STATE/decisions.json"
  log "$(jq length "$STATE/decisions.json") of $(jq length "$STATE/agent/decisions.json") decisions are valid"
  track whitelist security/vulnix-whitelist.toml "$STATE/decisions.json" "$MAX_UNTIL_DAYS"
  builds_before=$(build_count)
  while IFS=$'\t' read -r name cves; do
    try_override "$name" "$cves"
  done < <(jq -r 'map(select(.decision == "override")) | group_by(.package)[]
    | [.[0].package, (map(.cve) | join(", "))] | @tsv' "$STATE/decisions.json")
}

# ---- Run ----

outcome=failed agent=skipped session="" pr_url="" lockmsg="" run="" started="" main_rev="" n_before="" n_after="" notes=()

# On every exit after the first scan: one comment on the runs issue.
record() {
  local rc=$?
  trap - EXIT
  jq -n --arg run "$run" --arg started "$started" --arg finished "$(now)" --arg outcome "$outcome" \
    --arg main "$main_rev" --arg before "$n_before" --arg after "$n_after" --arg nixpkgs "$lockmsg" \
    --arg model "$MODEL" --arg agent "$agent" --arg pr "$pr_url" --arg session "$session" '
    def opt: if . == "" then null else . end;
    { run: $run, started: $started, finished: $finished, outcome: $outcome, main: $main,
      before: ($before | opt | if . then tonumber else . end), after: ($after | opt | if . then tonumber else . end),
      nixpkgs: ($nixpkgs | opt), model: (if $agent == "skipped" then null else $model end), agent: $agent, pr: ($pr | opt), session: ($session | opt),
      notes: $ARGS.positional }' --args "${notes[@]}" >"$STATE/run.json"
  track run "$STATE/run.json" || log "could not record the run"
  log "outcome: $outcome"
  exit "$rc"
}

# Rows of $1 that are open there and, in $2, gone ($3 = gone) or whitelisted ($3 = whitelisted).
# Matched by package, not version: an update that keeps the CVE did not fix it.
resolved() {
  jq --slurpfile after "$2" --arg how "$3" '
    ($after[0] | group_by([.package, .cve])
      | map({key: "\(.[0].package) \(.[0].cve)", value: (if all(.whitelisted) then "whitelisted" else "open" end)})
      | from_entries) as $a
    | map(select(.whitelisted | not) | select(($a["\(.package) \(.cve)"] // "gone") == $how))
    | unique_by([.package, .cve]) | sort_by(-(.score // 10))' "$1"
}

table() {
  jq -r 'if length == 0 then "None." else "| Package | CVE | Score |\n| --- | --- | --- |",
    (.[] | "| `\(.name)` | \(.cve) | \(.score // "n/a") |") end' "$1"
}

cmd_run() {
  local mode="$1" work="${STATE:?}/infra" pr queued title body fixed triaged unfixed line
  mkdir -p "$STATE"
  exec 9>"$STATE/lock"
  flock -n 9 || { log "another run is in progress"; exit 0; }
  run=$(date -u +%Y%m%dT%H%M%SZ) started=$(now)

  if [[ ! -d "$work/.git" ]]; then git clone -q "${CVE_ORIGIN:-https://github.com/$REPO}" "$work"; fi
  cd "$work"
  git fetch -q origin main
  git checkout -q -f -B "$BRANCH" origin/main
  git clean -qfdx
  rm -f "${STATE:?}/agent.jsonl" "${STATE:?}/agent.err" "${STATE:?}/agent.md" "${STATE:?}/decisions.json"

  log "scanning main ($(git rev-parse --short HEAD))"
  cmd_scan -o "$STATE/before.json" .
  dependabot . >"$STATE/dependabot.json"
  jq -s 'add' "$STATE/before.json" "$STATE/dependabot.json" >"$STATE/findings.json"
  main_rev=$(git rev-parse --short HEAD) n_before=$(count_open "$STATE/before.json")
  trap record EXIT
  track sync "$STATE/findings.json" security/vulnix-whitelist.toml "$run" "$STATE/changes.json"
  while IFS= read -r line; do notes+=("$line"); done < <(jq -r '.changes[]' "$STATE/changes.json")

  if [[ "$mode" == run ]]; then
    # Open issues, so real CVEs that are whitelisted for lack of a fix count too.
    n_before=$(jq .open "$STATE/changes.json")
    outcome=scanned
    if ((n_before == 0)); then outcome=clean; fi
    return
  fi
  if ((n_before == 0)); then outcome=clean; return; fi
  pr=$(gh pr list -R "$REPO" --head "$BRANCH" --state open --json number -q '.[0].number // empty')
  if [[ -n "$pr" ]]; then
    pr_url="https://github.com/$REPO/pull/$pr"
    queued=$(gh api graphql -f query="query{repository(owner:\"cephalo-net\",name:\"infra\"){pullRequest(number:$pr){isInMergeQueue}}}" \
      -q .data.repository.pullRequest.isInMergeQueue)
    if [[ "$queued" == true ]]; then outcome=waiting; return; fi
  fi

  # 1. The usual fix: the stable channel carries security patches. No agent.
  nix flake update nixpkgs nixpkgs-unstable 2>&1 | grep -v '^warning' >&2 || true
  if git diff --quiet flake.lock; then
    cp "$STATE/before.json" "$STATE/after.json"
  else
    lockmsg="$(git show origin/main:flake.lock | jq -r '.nodes.nixpkgs.locked.rev[0:7]') -> $(jq -r '.nodes.nixpkgs.locked.rev[0:7]' flake.lock)"
    log "updated nixpkgs $lockmsg; scanning again"
    cmd_scan -o "$STATE/after.json" .
  fi

  # 2. The agent decides about the rest; this script checks and applies its decisions.
  cp "$STATE/after.json" "$STATE/final.json"
  if (($(count_open "$STATE/after.json") > 0)); then
    if run_agent "$STATE/after.json"; then
      agent=ok
      apply_decisions "$STATE/after.json"
    else
      agent=failed
      notes+=("The agent failed; only the nixpkgs update is applied.")
    fi
    if [[ -s "$STATE/agent.jsonl" ]]; then
      track transcript "$STATE/agent.jsonl" "$STATE/agent.md"
      if [[ -z "$CVE_DRY_RUN" ]]; then
        session=$(gh gist create -d "cephalo-cve agent session $run" "$STATE/agent.md" | tail -1) || session=""
      fi
    fi
  fi
  nix fmt -- security/overrides.nix >/dev/null 2>&1 || true
  nix flake check --no-build . >&2
  if ! git diff --quiet HEAD -- security; then cmd_scan -o "$STATE/final.json" .; fi
  n_after=$(count_open "$STATE/final.json")

  resolved "$STATE/before.json" "$STATE/final.json" gone >"$STATE/fixed.json"
  resolved "$STATE/before.json" "$STATE/final.json" whitelisted >"$STATE/triaged.json"
  jq 'map(select(.whitelisted | not))' "$STATE/final.json" >"$STATE/open.json"
  fixed=$(jq length "$STATE/fixed.json") triaged=$(jq length "$STATE/triaged.json")
  if ((fixed + triaged == 0)); then outcome=no-change; return; fi

  # 3. Commit, push, and open (or update) the pull request with auto-merge.
  # Real CVEs without a fix are whitelisted for a while too: count them apart, so nothing looks resolved.
  unfixed=0
  if [[ -s "$STATE/decisions.json" ]]; then
    unfixed=$(jq 'map(select(.decision == "unfixed")) | unique_by([.package, .cve]) | length' "$STATE/decisions.json")
  fi
  title="CVEs: $fixed fixed, $((triaged - unfixed)) not affected, $((unfixed + n_after)) without a fix"
  notes+=("$unfixed triaged CVEs are real and have no fix yet (\`unfixed\` below).")
  body="Opened by [cephalo-cve](https://github.com/cephalo-net/cephalo-cve) (docs/cve.md), run \`$run\`.

${lockmsg:+- nixpkgs $lockmsg
}- CVEs with score >= $MIN_SCORE on all nodes: $n_before not triaged before, $n_after after.
- Agent: $agent (\`$MODEL\`)${session:+, [session]($session)}
$(if ((${#notes[@]})); then printf -- '- %s\n' "${notes[@]}"; fi)

### Fixed

$(table "$STATE/fixed.json")

### Triaged (whitelisted, back for review within $MAX_UNTIL_DAYS days)

$(table "$STATE/triaged.json")

### Still open

$(table "$STATE/open.json")

### Decisions of the agent

$(if [[ -s "$STATE/decisions.json" ]]; then jq -r '.[] | "- `\(.name)` \(.cve), \(.decision): \(.reason | gsub("[<>@`]"; ""))"' "$STATE/decisions.json"; else echo "None."; fi)"
  printf '%s\n' "$body" >"$STATE/pr-body.md"
  if [[ -n "$CVE_DRY_RUN" ]]; then
    log "dry run: would push $BRANCH and open \"$title\""
    git diff --stat >&2
    outcome=dry-run
    return
  fi
  git add -A
  git commit -q -m "$title" -m "Found and resolved by cephalo-cve (docs/cve.md)."
  git push -q -f origin "$BRANCH"
  if [[ -n "$pr" ]]; then
    gh pr edit -R "$REPO" "$pr" --title "$title" --body-file "$STATE/pr-body.md" >/dev/null
    gh pr merge -R "$REPO" --auto --squash "$pr" >/dev/null 2>&1 || true
  else
    pr_url=$(.agents/skills/open-pr/open-pr.sh -R "$REPO" --head "$BRANCH" --title "$title" --body-file "$STATE/pr-body.md" | grep -m1 '^https://')
  fi
  outcome="pr"
  jq 'map("\(.source):\(.package):\(.cve)")' "$STATE/fixed.json" >"$STATE/ids.json"
  track mark "$STATE/ids.json" fixing "$pr_url" "$session" "$run"
  track triaged "$STATE/final.json" security/vulnix-whitelist.toml "$pr_url" "$session" "$run"
  log "$pr_url"
}

case "${1:-run}" in
run | fix) cmd_run "${1:-run}" ;;
scan) shift; cmd_scan "$@" ;;
*) echo "usage: cephalo-cve [run | scan [-o FILE] [DIR] | fix]" >&2; exit 2 ;;
esac
