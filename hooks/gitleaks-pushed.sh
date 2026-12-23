#!/usr/bin/env bash
# Scan the commits being pushed for secrets.
#   gitleaks-pushed.sh <ranges file>
# <ranges file> holds what git gives a pre-push hook on stdin:
#   <local ref> <local sha> <remote ref> <remote sha>
# Exit 0 when clean, 1 on a leak or when a scan did not run. Without docker it warns and exits 0,
# because the scheduled scan covers the same history.
set -euo pipefail

IMG_GITLEAKS="zricethezav/gitleaks:v8.30.1" # renovate: image
LEAK=42 # gitleaks' default 1 is also what a crash returns
ZEROS=0000000000000000000000000000000000000000

ranges="${1:?usage: gitleaks-pushed.sh <ranges file>}"
repo_root="$(git rev-parse --show-toplevel)"

if ! docker info >/dev/null 2>&1; then
  echo "pre-push: WARNING docker is not running, skipping the gitleaks check." >&2
  exit 0
fi

# A linked worktree's .git file holds an absolute path under the common dir, so that directory is
# mounted at its own path.
common="$(cd "$(git rev-parse --path-format=absolute --git-common-dir)/.." && pwd)"
config=()
[ -f "$repo_root/.gitleaks.toml" ] && config=(-c "$repo_root/.gitleaks.toml")

while read -r _ lsha _ rsha; do
  [ -n "${lsha:-}" ] && [ "$lsha" != "$ZEROS" ] || continue
  # A remote sha this clone never fetched cannot start a range.
  if [ "$rsha" != "$ZEROS" ] && git cat-file -e "$rsha^{commit}" 2>/dev/null; then
    range="$rsha..$lsha"
  elif git rev-parse --verify -q origin/main >/dev/null; then
    range="origin/main..$lsha"
  else
    range="$lsha"
  fi
  echo "pre-push: gitleaks $range"
  rc=0
  # As the caller, or git in the container refuses the mount as dubious ownership.
  docker run --rm --user "$(id -u):$(id -g)" -v "$common:$common" -v "$repo_root:$repo_root" -w "$repo_root" \
    "$IMG_GITLEAKS" git --no-banner --exit-code "$LEAK" --redact --log-opts "$range" \
    "${config[@]}" "$repo_root" </dev/null || rc=$?
  case "$rc" in
    0) ;;
    "$LEAK")
      echo "pre-push: gitleaks found a secret in $range, refusing the push." >&2
      echo "  Remove it from history (a later commit does not help). If it is not a secret," >&2
      echo "  allowlist the value in .gitleaks.toml with a reason." >&2
      exit 1
      ;;
    *)
      echo "pre-push: gitleaks did not run (docker exit $rc), refusing the push." >&2
      exit 1
      ;;
  esac
done <"$ranges"
