# standards

Shared configuration that delivers one project baseline across repositories: a push gate, secret
scanning, dependency updates and scheduled vulnerability scans.

**Principle 0: local first, CI the minimum.** A check that can run on a developer's machine runs there
before the push. CI repeats it only where a repository needs a second machine to agree.

## What delivers each baseline item

| Item | Outcome | Delivered by |
|---|---|---|
| B1 | One gate, run twice | the repository's own pre-push hook, which reads its commands from the CI workflow |
| B2 | No secret reaches the remote | `hooks/gitleaks-pushed.sh` on every push, `scan/scan.sh` stage `secrets` over the history of `main` |
| B3 | Dependencies stay current | `default.json`, a Renovate preset |
| B4 | Known vulnerabilities surface on their own | `scan/scan.sh` stage `trivy`, one GitHub issue per stage with new findings |
| B5 | Every check is cheap to trust | path filters and pinned toolchains, in each repository |
| B6 | Deviations are written down | `## Baseline exceptions` in each repository's `AGENTS.md` |

## Adopt it in a repository

1. Clone this repository to `~/workspace/standards`, or set `STANDARDS_HOME` to its path.
2. Add `renovate.json` with `"extends": ["github>jophira/standards"]`, and set `enabledManagers` to what
   the repository's checks build and test. The Renovate GitHub app has to be installed.
3. In the pre-push hook, save stdin to a file and call `"$STANDARDS_HOME/hooks/gitleaks-pushed.sh" <file>`.
   Install the hook with `git config core.hooksPath <dir>`. Without docker the script warns and lets the
   push through, so a hook that must block then checks `docker info` first.
   On Colima a repository outside `$HOME` needs its volume in `mounts:` in `~/.colima/default/colima.yaml`.
   A bare `~` there is saved as `""` and Colima fails with `overlapping mounts not supported`.
4. Add a line to `~/.config/standards/repos.conf`: `<name> <path to a clone>`.

## Scheduled scans

`scan/scan.sh` needs docker, `gh`, `jq` and `git`. It scans `origin/main` of each listed repository and
prints one line per stage and a total. `scan/scan_test.sh` tests it with stubs. Without `--file-issues` it writes nothing to GitHub.

```
systemctl --user link ~/workspace/standards/scan/standards-scan.service
systemctl --user link ~/workspace/standards/scan/standards-scan.timer
systemctl --user enable --now standards-scan.timer
```

A machine that runs other scheduled jobs orders them in a drop-in
(`systemctl --user edit standards-scan.service`, `[Unit]` `After=<unit>`).

Accept a finding in the scanned repository, with a reason: `.gitleaks.toml` for a secret,
`.trivyignore.yaml` for the rest.
