#!/usr/bin/env bash
# Tests for scan.sh: a real git clone, stubbed docker and gh. Run: bash scan/scan_test.sh
set -uo pipefail

scan="$(cd "$(dirname "$0")" && pwd)/scan.sh"
work="$(mktemp -d)" || exit 1
trap 'rm -rf "$work"' EXIT
export HOME="$work/home" GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
export REPOS_CONF="$work/repos.conf" SCAN_STATE="$work/state" RETRY_SECS=0
failed=0

check() { # <name> <expected> <actual>
  if [ "$2" = "$3" ]; then echo "ok   $1"; else
    failed=1
    printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3"
  fi
}

mkdir -p "$HOME" "$work/bin"
git init -q --bare "$work/origin.git"
git clone -q "$work/origin.git" "$work/clone" 2>/dev/null
git -C "$work/clone" checkout -q -b main
git -C "$work/clone" commit -q --allow-empty -m one
git -C "$work/clone" push -q origin main
echo "demo $work/clone" >"$REPOS_CONF"

# docker writes the report the stage reads; STUB_CVE is the one finding, STUB_FAIL breaks the container.
cat >"$work/bin/docker" <<'STUB'
#!/usr/bin/env bash
[ "$1" = info ] && exit 0
for a in "$@"; do case "$a" in *:/out) out="${a%:/out}" ;; */secrets.json) echo "${STUB_LEAK:-[]}" >"$a" ;; esac; done
[ -n "${out:-}" ] || exit 0
[ -z "${STUB_FAIL:-}" ] || exit 1
if [ -n "${STUB_CVE:-}" ]; then
  echo "{\"Results\":[{\"Target\":\"lock\",\"Vulnerabilities\":[{\"VulnerabilityID\":\"$STUB_CVE\",\"PkgName\":\"p\",\"Severity\":\"HIGH\"}]}]}"
else echo '{}'; fi >"$out/trivy.json"
STUB
cat >"$work/bin/gh" <<'STUB'
#!/usr/bin/env bash
case "$1 $2" in
  "issue list") cat "$GH_ISSUES" ;;
  "issue create") while [ $# -gt 0 ]; do [ "$1" != --body-file ] || cat "$2" >>"$GH_ISSUES"; shift; done ;;
esac
STUB
chmod +x "$work/bin/"*
export PATH="$work/bin:$PATH" GH_ISSUES="$work/issues"
: >"$GH_ISSUES"

run() { bash "$scan" "$@" >"$work/log" 2>&1; echo "$?"; }
line() { grep -oE "^demo (secrets|trivy): [a-z]*, [0-9]* finding" "$work/log"; }

check "a clean repo passes" "0" "$(run)"
check "with a line per stage and a total" "3" "$(grep -cE '^(demo (secrets|trivy): pass|total: .* PASS)' "$work/log")"
export STUB_CVE=CVE-1
check "a new finding fails the run" "1" "$(run --stage trivy)"
check "and is new" "demo trivy: new, 1 finding" "$(line)"
check "and opens no issue by default" "0" "$(($(wc -c <"$GH_ISSUES")))"
run --stage trivy --file-issues >/dev/null
check "--file-issues opens one with its fingerprint" "1" "$(grep -c 'fp:' "$GH_ISSUES")"
check "after which it is known" "0" "$(run --stage trivy --file-issues)"
check "and is not filed again" "1" "$(grep -c 'fp:' "$GH_ISSUES")"
check "a stage that cannot run fails" "1" "$(STUB_FAIL=1 run --stage trivy)"
check "and says error" "demo trivy: error, 1 finding" "$(line)"
export STUB_LEAK='[{"RuleID":"aws-access-token","Fingerprint":"c1:f:aws-access-token:1","Description":"d"}]'
check "a leak fails the run" "1" "$(run --stage secrets --file-issues)"
check "and is new" "demo secrets: new, 1 finding" "$(line)"
check "after which it is known too" "0" "$(run --stage secrets)"
check "an unknown repo is refused" "2" "$(run --repo none)"
exit "$failed"
