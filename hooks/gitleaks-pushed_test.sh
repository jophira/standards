#!/usr/bin/env bash
# Tests for gitleaks-pushed.sh with a stubbed docker. Run: bash hooks/gitleaks-pushed_test.sh
set -uo pipefail

hook="$(cd "$(dirname "$0")" && pwd)/gitleaks-pushed.sh"
work="$(mktemp -d)" || exit 1
trap 'rm -rf "$work"' EXIT
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
failed=0

check() { # <name> <expected> <actual>
  if [ "$2" = "$3" ]; then echo "ok   $1"; else
    failed=1
    printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3"
  fi
}

mkdir -p "$work/bin"
git init -q "$work/repo"
echo a >"$work/repo/a" && git -C "$work/repo" add a && git -C "$work/repo" commit -q -m one
echo b >"$work/repo/a" && git -C "$work/repo" commit -q -am two
git -C "$work/repo" commit -q --allow-empty -m three
printf 'x\0y' >"$work/repo/c.bin" && git -C "$work/repo" add c.bin && git -C "$work/repo" commit -q -m four
git -C "$work/repo" rm -q a && git -C "$work/repo" commit -q -m five
sha() { git -C "$work/repo" rev-parse "$1"; }
one="$(sha HEAD~4)" two="$(sha HEAD~3)" three="$(sha HEAD~2)" four="$(sha HEAD~1)" five="$(sha HEAD)"

# STUB_SCANNED is the count gitleaks reports, STUB_RC its exit code; without safe.directory git scans nothing.
cat >"$work/bin/docker" <<'STUB'
#!/usr/bin/env bash
[ "$1" = info ] && exit 0
n="${STUB_SCANNED:-1}"
[[ "$*" == *"GIT_CONFIG_VALUE_0=$(pwd -P) "* && "$*" == *"GIT_CONFIG_VALUE_1=$(pwd -P) "* ]] || n=0
printf '\033[1m%s commits scanned.\033[0m\n' "$n" >&2
exit "${STUB_RC:-0}"
STUB
chmod +x "$work/bin/docker"
export PATH="$work/bin:$PATH"

run() { # <remote sha> [local sha]
  echo "refs/heads/main ${2:-$two} refs/heads/main $1" >"$work/ranges"
  (cd "$work/repo" && bash "$hook" "$work/ranges" >"$work/log" 2>&1)
  echo "$?"
}

check "a scan that read commits passes" "0" "$(run "$one")"
check "a leak refuses the push" "1" "$(STUB_RC=42 run "$one")"
check "and says it found a secret" "1" "$(grep -c 'found a secret' "$work/log")"
check "a crashed scan refuses the push" "1" "$(STUB_RC=2 run "$one")"
check "and names the docker exit" "1" "$(grep -c 'did not run (docker exit 2)' "$work/log")"
check "0 commits scanned of a non-empty range refuses the push" "1" "$(STUB_SCANNED=0 run "$one")"
check "and says gitleaks did not run" "1" "$(grep -c 'gitleaks did not run (0 commits scanned' "$work/log")"
git -C "$work/repo" config color.diff always
check "with color.diff=always too" "1" "$(STUB_SCANNED=0 run "$one")"
git -C "$work/repo" config --unset color.diff
check "0 commits scanned of an empty range passes" "0" "$(STUB_SCANNED=0 run "$two")"
check "0 commits scanned of an empty commit passes" "0" "$(STUB_SCANNED=0 run "$two" "$three")"
check "0 commits scanned of a binary-only commit passes" "0" "$(STUB_SCANNED=0 run "$three" "$four")"
check "0 commits scanned of a deletion-only commit passes" "0" "$(STUB_SCANNED=0 run "$four" "$five")"
check "10 commits scanned passes" "0" "$(STUB_SCANNED=10 run "$one")"

exit "$failed"
