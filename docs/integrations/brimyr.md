# Brimyr

<!-- sources: action.yml, src/chargate/sarif/counts.py, src/chargate/cli.py,
     .github/workflows/quality.yml -->

[Brimyr](https://github.com/MagmaMoose/brimyr) is the suite's quality gate: it measures the
test coverage of the lines a pull request changed. Chargate is the security gate. The two
meet in two places:

- **Brimyr runs Chargate.** With `quality: true`, Brimyr runs the Chargate action as a
  nested step with `flavor: quality`, reads the two files Chargate leaves behind, and
  decides pass or fail itself. Chargate reports; Brimyr gates.
- **Brimyr gates Chargate.** Chargate's own pull requests run Brimyr's patch coverage gate
  in `.github/workflows/quality.yml`.

Counterpart page: [Chargate, from Brimyr's side](https://docs.magmamoose.com/brimyr/integrations/chargate/).

## What crosses the boundary

| Direction | What | Exact contract |
| --- | --- | --- |
| Brimyr to Chargate | Action inputs | `checkout: 'false'`, `setup_python: 'false'`, `mode: <Brimyr's mode>`, `flavor: 'quality'`, `standalone_linters: <quality_linters>`, `fail_on: 'none'`, `pr_comment: 'false'`, `upload_github_sarif: 'false'`, `emit_sarif_artifact: 'false'`, plus `base_ref`, `head_ref`, `github_token` |
| Chargate to Brimyr | Counts document | Output `counts_path`, file `chargate-reports/counts.json`, `schema_version` `1` |
| Chargate to Brimyr | Net-new SARIF | Output `filtered_sarif_path`, file `chargate-reports/net-new.sarif` |
| Chargate to Brimyr | Degraded scan | Output `linters_skipped` |
| Chargate to Brimyr | Did the scan finish | The step's `outcome` (`success`, `failure` or `skipped`) |

Brimyr reads the keys `schema_version` and `per_level_net_new` from the counts document and
thresholds on SARIF levels (`quality_fail_on`: `none`, `note`, `warning`, `error`, `any`),
not on severity bands. That's deliberate: quality linters emit a level and no
`security-severity`, so the counts document's `per_severity_*` maps stay empty on a quality
run. Brimyr's `error` matches Chargate's `fail_on: high`. The full key list, invariants and
versioning rules are in [Consuming the output](../consuming-output.md).

## How to wire it

You don't call Chargate yourself. Turn on Brimyr's quality half:

```yaml
- uses: magmamoose/brimyr@v1
  with:
    quality: 'true'
    quality_fail_on: none        # report only; pick a level after a release cycle
    # quality_linters: PYTHON_RUFF,BASH_SHELLCHECK   # replaces Chargate's curated five
```

Brimyr's job needs Docker on the runner, because Chargate runs MegaLinter containers. The
curated set (`GO_GOLANGCI_LINT`, `JAVASCRIPT_ES`, `JAVA_PMD`, `PYTHON_RUFF`,
`TYPESCRIPT_ES`) is Chargate's; see [The quality flavor](../guides/megalinter.md#the-quality-flavor).

To check it works, open a pull request and read Brimyr's summary comment: it carries a
quality section with the net-new count by level.

## When one side is missing or fails

- **The Chargate step fails** (MegaLinter or Docker broke). Brimyr runs it with
  `continue-on-error`, so the coverage half still reports, and the quality half reports
  that the scan didn't complete and exits `2`. It never reads a missing scan as zero
  findings.
- **The SARIF had no runs.** `chargate ci` writes `counts.json` full of zeros and then exits
  `2`. Brimyr checks the step outcome as well as the file, so this is a broken scan on its
  side too.
- **A linter was skipped.** Chargate lists it in `linters_skipped`; Brimyr shows it in its
  summary and doesn't gate on it.
- **`schema_version` isn't one Brimyr knows.** Brimyr fails with exit `2`. Bumping the
  version is a coordinated release of both tools.
- **`quality` is off.** Nothing crosses. Chargate isn't run.

## Two brokers, two identities

Both tools post comments through their own token broker, `broker-chargate.magmamoose.com`
with OIDC audience `chargate` and `broker-brimyr.magmamoose.com` with audience `brimyr`.
The separate audiences stop one tool's runners from minting the other's identity. Their
comments use separate markers (`<!-- chargate:pr-summary -->` and Brimyr's own), so neither
edits the other's.
