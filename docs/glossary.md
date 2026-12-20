# Glossary

<!-- sources: src/chargate/sarif/filter.py, src/chargate/modes.py, src/chargate/gate.py,
     src/chargate/megalinter.py, src/chargate/sarif/counts.py -->

Terms these pages use, in the sense Chargate uses them.

| Term | Meaning |
| --- | --- |
| Baseline | A run on a non-pull-request event (a push to the default branch, a tag, a schedule). Chargate scans the whole repository, ships the full SARIF and blocks nothing. The action's `mode` output is `baseline`. See [Net-new gating](net-new.md). |
| BOM (CycloneDX) | A bill of materials: a machine-readable list of every dependency in the repository. The action generates one with Syft and sends it to Dependency-Track. See [Ship findings](guides/sinks.md#send-the-bom-to-dependency-track). |
| Counts document | `chargate-reports/counts.json`, the versioned JSON summary every run writes: net-new, pre-existing, suppressed and other totals. Other tools gate on it. See [Consuming the output](consuming-output.md). |
| DefectDojo | An open-source tracker for security findings. Chargate imports the full SARIF into it. |
| Dependency-Track | An open-source platform that watches a BOM for known vulnerabilities. |
| Fail-soft, failure-isolated | A step whose failure can't change the gate's verdict. The sinks, the PR comments and the `Chargate[bot]` token exchange all work this way: an error is logged, and the run carries on. |
| `fail_on` | The severity at or above which a net-new finding blocks: `any` (default), `critical`, `high`, `medium`, `low`, or `none` (report only). See [The fail_on threshold](net-new.md#the-fail_on-threshold). |
| Finding | One SARIF result: a rule a linter says the code breaks, usually with a file and a line. |
| Fingerprint | An identifier for a finding that stays the same across runs and tools. Chargate uses the tool's own fingerprint, or one derived from the location and message, to collapse the same finding reported twice. |
| Flavor | A MegaLinter image with a set of linters in it (`security`, `all`, `python`, ...). `quality` is a set Chargate defines itself. See [Tune which linters run](guides/megalinter.md). |
| Gate | The pass or fail decision Chargate makes on a pull request, and the check that carries it. Exit code `0` passes, `1` blocks, `2` means the gate couldn't decide. |
| Merge-base | The most recent commit your branch shares with the branch it merges into. Chargate diffs against it, so changes on the base branch after you branched don't count as yours. |
| MegaLinter | The open-source tool that runs the linters and scanners and writes the SARIF report Chargate reads. [megalinter.io](https://megalinter.io). |
| Net-new | A finding the pull request introduced: its file is in the diff and, at the default `line` precision, its line is one the pull request added or changed. Only net-new findings can block. |
| OIDC token | A short-lived signed token GitHub Actions issues to a job with `id-token: write`, stating which repository and workflow is running. The token broker accepts it in place of a stored secret. |
| Pre-existing | Any finding that isn't net-new. Counted and shipped, never blocking. |
| SARIF | Static Analysis Results Interchange Format, the JSON format (version 2.1.0) linters use to report findings. Chargate reads MegaLinter's merged SARIF. |
| Scan mode | How MegaLinter actually ran: `flavor` (one flavor image), `standalone` (one image per linter, the arm64 path), or `provided` (an existing SARIF was passed in). A `standalone` scan may have skipped linters. See the `scan_mode` [output](action-reference.md#outputs). |
| Sink | A system Chargate ships results to: DefectDojo, Dependency-Track, the GitHub Security tab, or the build artifact. A sink is on when its URL is set. |
| SOPS | A tool that encrypts the values in a YAML or JSON file and leaves the keys readable. Secret scanners flag the encrypted values, so Chargate drops those findings. See [SOPS-encrypted secrets](net-new.md#sops-encrypted-secrets). |
| Standalone mode | Running MegaLinter as one `megalinter-only-<linter>` container per linter instead of one flavor image. Used on arm64 and for the `quality` flavor. |
| Suppressed | A finding the author accepted in the source with the tool's own suppression comment. Counted separately, never blocking. |
| Token broker | The small service that swaps a job's OIDC token for a short-lived `Chargate[bot]` token, so PR comments carry that name. See [Architecture](architecture.md#the-token-broker). |

Terms from the rest of the Magma Moose suite (Brimyr, Diatreme, Ponvara and the others) are
explained on the [Integrations](integrations/index.md) pages.
