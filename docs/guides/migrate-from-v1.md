# Migrate from v1

<!-- sources: action.yml -->

v1 was a composite action that fetched a hand-written runtime of twelve scanners from
`MagmaMoose/platform` and blocked on every finding. v2 runs MegaLinter instead and blocks only
on net-new findings. The `v1` tag is frozen on the old runtime, so existing pins keep working
until you move.

## What changes

| v1 | v2 |
| --- | --- |
| `security` / `lint` / `enable_sast` toggles, per-tool inputs (`trivy_severity`, ...) | `flavor`, `enable_linters`, `disable_linters`, and a `.mega-linter.yml`. See [Tune which linters run](megalinter.md). |
| `security_fail` / `lint_fail` | `fail_on`, a severity threshold over net-new findings. |
| `strict` | `strict` (a MegaLinter tool error fails the job). |
| Outputs `security_result` / `lint_result` / `scan_skipped` | Outputs `gate_result`, `net_new_count`, `total_count`, `sarif_path`, `mode`, and more. See [Outputs](../action-reference.md#outputs). |
| Blocks on all findings | Blocks only on **net-new** findings. |

Where each v1 scanner went: [Linter coverage](../linter-coverage.md).

## Steps

1. Change `uses: magmamoose/chargate@v1` to `uses: magmamoose/chargate@v2`.
2. Delete the v1-only inputs from the table above. An input v2 doesn't declare produces an
   "Unexpected input" warning and does nothing.
3. Replace `security_fail` / `lint_fail` with one `fail_on` value (`any`, `critical`,
   `high`, `medium`, `low` or `none`).
4. Make sure the job can see the merge-base. The action checks out with `fetch-depth: 0`
   by default. If you check out yourself, use `fetch-depth: 0` and pass `checkout: 'false'`.
5. Add `pull-requests: write` to `permissions` for the PR comments, or set
   `pr_comment: 'false'`.
6. Update any step that read the old outputs.

## Verify

Open a pull request. The `chargate` check runs, the summary comment shows **Mode** `pr`, and
findings that were already on the default branch are counted as pre-existing rather than
blocking.

## Roll back

Pin `@v1` again. It still points at the old runtime.
