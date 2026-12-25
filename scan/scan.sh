#!/usr/bin/env bash
# Scheduled scans of every listed repository, run on the machine that holds the clones.
#   scan.sh [--repo <name>] [--stage secrets,trivy] [--file-issues]
#
# Repos: one per line in ~/.config/standards/repos.conf (REPOS_CONF overrides it).
#   <name> <path to a clone>
# Each repo is scanned at origin/main in its own worktree, <clone>/.worktrees/standards-nightly.
# Reports go to ~/.local/state/standards/<name>/.
#
# A finding is known when its fingerprint is in the body of an issue labelled `security`, open or
# closed. --file-issues opens one issue per stage that lists every new finding. Accept a finding
# in the repo's .gitleaks.toml or .trivyignore.yaml, with a reason.
# Exit 1 when a stage has a new finding or did not run.
# shellcheck disable=SC2016,SC2329  # backticks are markdown; the stages are called by name
set -uo pipefail

IMG_GITLEAKS="zricethezav/gitleaks:v8.30.1" # renovate: image
IMG_TRIVY="aquasec/trivy:0.77.0" # renovate: image

CONF="${REPOS_CONF:-$HOME/.config/standards/repos.conf}"
STATE="${SCAN_STATE:-$HOME/.local/state/standards}"
ONLY_REPO="" ONLY_STAGES="" FILE_ISSUES=0

while [ $# -gt 0 ]; do
  case "$1" in
    --repo) ONLY_REPO="$2"; shift 2 ;;
    --stage) ONLY_STAGES="$2"; shift 2 ;;
    --file-issues) FILE_ISSUES=1; shift ;;
    *) sed -n '2,14p' "$0" >&2; exit 2 ;;
  esac
done

drun() { docker run --rm --tmpfs /tmp --user "$(id -u):$(id -g)" "$@"; }

# The first run after a boot can start before the network does.
retry() {
  local try
  for try in 1 2 3 4 5; do
    "$@" && return 0
    [ "$try" = 5 ] || sleep "${RETRY_SECS:-30}"
  done
  return 1
}

refresh_tree() { # <clone> <worktree>
  retry git -C "$1" -c credential.helper='!gh auth git-credential' fetch --quiet origin main || return 1
  if [ -e "$2/.git" ]; then
    git -C "$2" checkout --quiet --force --detach origin/main
  else
    git -C "$1" worktree add --quiet --detach "$2" origin/main
  fi
}

# Each stage writes findings as <rule> TAB <location> TAB <text>.
stage_secrets() { # <clone> <tree> <report dir>
  local config=()
  [ -f "$2/.gitleaks.toml" ] && config=(-c "$2/.gitleaks.toml")
  # Without --log-opts gitleaks reads every ref of the clone, unpushed branches included.
  drun -v "$1:$1:ro" -v "$3:$3" -w "$2" "$IMG_GITLEAKS" git --no-banner --redact --exit-code 0 --log-opts HEAD \
    --report-format json --report-path "$3/secrets.json" "${config[@]}" "$2" >"$3/secrets.log" 2>&1 || return 1
  jq -r '.[] | [.RuleID, .Fingerprint, .Description] | map(gsub("[\t\n]"; " ")) | @tsv' "$3/secrets.json"
}

stage_trivy() { # <clone> <tree> <report dir>
  local ignore=() cache="$HOME/.cache/standards-trivy"
  mkdir -p "$cache"
  [ -f "$2/.trivyignore.yaml" ] && ignore=(--ignorefile /src/.trivyignore.yaml)
  drun -v "$2:/src:ro" -v "$3:/out" -v "$cache:/cache" -e TRIVY_CACHE_DIR=/cache "$IMG_TRIVY" fs --quiet \
    --scanners vuln,secret,misconfig --severity HIGH,CRITICAL --format json --output /out/trivy.json \
    "${ignore[@]}" /src >"$3/trivy.log" 2>&1 || return 1
  jq -r '.Results[]? | .Target as $t
    | (.Vulnerabilities[]? | [.VulnerabilityID, ($t + " " + .PkgName), (.Severity + " " + (.Title // ""))]),
      (.Misconfigurations[]? | [.ID, $t, (.Severity + " " + .Title)]),
      (.Secrets[]? | [.RuleID, $t, (.Severity + " " + .Title)])
    | map(gsub("[\t\n]"; " ")) | @tsv' "$3/trivy.json"
}

report_new() { # <slug> <stage> <findings file> <sha>: 0 nothing new, 3 new findings, 1 error
  local slug="$1" stage="$2" file="$3" sha="$4" known body="$3.issue.md" fp rule location text n=0 seen=" "
  known="$(retry gh issue list -R "$slug" --label security --state all --limit 1000 --json body --jq '.[].body')" || return 1
  printf 'The scheduled scan found new findings in `%s` on `%s`.\n\n' "$stage" "$sha" >"$body"
  while IFS=$'\t' read -r rule location text; do
    fp="$(printf '%s|%s|%s' "$stage" "$rule" "$location" | sha256sum | cut -c1-20)"
    [[ "$known" == *"fp:$fp"* || "$seen" == *" $fp "* ]] && continue
    seen+="$fp "
    n=$((n + 1))
    printf -- '- `%s` at `%s`: %s\n  <!-- fp:%s -->\n' "$rule" "$location" "$text" "$fp" >>"$body"
    echo "    NEW $rule $location"
  done <"$file"
  [ "$n" -gt 0 ] || return 0
  if [ "$FILE_ISSUES" = 1 ]; then
    gh label create security -R "$slug" --force --color d93f0b --description "Scheduled scan findings" >/dev/null &&
      gh issue create -R "$slug" --label security --title "security: $stage found $n new finding(s)" --body-file "$body" || return 1
  fi
  return 3
}

[ -f "$CONF" ] || { echo "scan.sh: no $CONF" >&2; exit 2; }
docker info >/dev/null 2>&1 || { echo "scan.sh: docker is not running" >&2; exit 1; }

failed=0 matched=0 total_start=$SECONDS
while read -r name clone <&3; do
  [[ -z "$name" || "$name" == \#* ]] && continue
  [ -z "$ONLY_REPO" ] || [ "$ONLY_REPO" = "$name" ] || continue
  matched=1
  tree="$clone/.worktrees/standards-nightly" out="$STATE/$name"
  mkdir -p "$out"
  if ! refresh_tree "$clone" "$tree"; then
    echo "$name: ERROR, could not refresh $tree"
    failed=1
    continue
  fi
  sha="$(git -C "$tree" rev-parse --short=12 HEAD)"
  slug="$(git -C "$clone" remote get-url origin | sed -E 's#^.*github\.com[:/]##; s#\.git$##')"
  for stage in secrets trivy; do
    [ -z "$ONLY_STAGES" ] || [[ ",$ONLY_STAGES," == *",$stage,"* ]] || continue
    start=$SECONDS findings="$out/$stage.tsv" result=error
    # A stage that cannot run is a finding once a week, so it does not stay silent.
    "stage_$stage" "$clone" "$tree" "$out" >"$findings" ||
      printf 'stage-error\t%s\tsee the %s log\n' "$(date +%G-W%V)" "$stage" >"$findings"
    count=$(($(wc -l <"$findings"))) # BSD wc pads the count with spaces
    report_new "$slug" "$stage" "$findings" "$sha"
    case $? in
      0) result=pass; [ "$count" = 0 ] || result=known ;;
      3) result=new; failed=1 ;;
      *) failed=1 ;;
    esac
    ! grep -q '^stage-error' "$findings" || { result=error; failed=1; }
    echo "$name $stage: $result, $count finding(s), $((SECONDS - start)) s, $sha"
  done
done 3<"$CONF"

[ "$matched" = 1 ] || { echo "scan.sh: no repo matched" >&2; exit 2; }
echo "total: $((SECONDS - total_start)) s, $([ "$failed" = 0 ] && echo PASS || echo FAIL)"
exit "$failed"
