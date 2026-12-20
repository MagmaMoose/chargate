# What MegaLinter covers

<!-- sources: .mega-linter.yml, src/chargate/linters.py -->

Chargate v2 replaced a hand-rolled twelve-tool orchestration with MegaLinter. This page
maps the old set onto what runs now: useful when migrating from v1, and when asking
"is *X* still being scanned?"

## The mapping

| Concern | v1 (hand-rolled) | Now (MegaLinter linter key) | Reaches the gate in `flavor: security`? |
| --- | --- | --- | --- |
| SAST / IaC | Trivy, Semgrep, Checkov | `REPOSITORY_TRIVY`, `REPOSITORY_SEMGREP`, `REPOSITORY_CHECKOV` | Yes |
| Dockerfile | Hadolint | `DOCKERFILE_HADOLINT` | Yes |
| Shell | ShellCheck | `BASH_SHELLCHECK` | Yes |
| GitHub Actions | actionlint | `ACTION_ACTIONLINT` | No: not in the `security` flavor, and it emits no SARIF |
| JavaScript | ESLint | `JAVASCRIPT_ES` | No: it's in `flavor: quality` and `all`, not `security` |
| Dependencies / SCA | pip-audit, npm audit, govulncheck | `REPOSITORY_TRIVY`, `REPOSITORY_GRYPE`, `REPOSITORY_OSV_SCANNER` | Trivy and Grype yes; OSV-Scanner runs but emits no SARIF |
| Secrets | TruffleHog | `REPOSITORY_BETTERLEAKS`, `REPOSITORY_SECRETLINT`, `REPOSITORY_KINGFISHER` | Yes (`REPOSITORY_TRUFFLEHOG` also runs, and emits no SARIF) |
| SBOM | (none) | `REPOSITORY_SYFT`, `REPOSITORY_TRIVY_SBOM` | Yes |

The `security` flavor also runs `PYTHON_BANDIT`, `REPOSITORY_DEVSKIM`,
`REPOSITORY_DUSTILOCK`, `KUBERNETES_KUBESCAPE`, `TERRAFORM_TFLINT`,
`CLOUDFORMATION_CFN_LINT` and `ANSIBLE_ANSIBLE_LINT`, all SARIF-emitting. Its six linters
that emit no SARIF are `BASH_EXEC`, `KUBERNETES_HELM`, `KUBERNETES_KUBECONFORM`,
`REPOSITORY_OSV_SCANNER`, `REPOSITORY_TRUFFLEHOG` and `TERRAFORM_TERRAGRUNT`.

Secrets scanning moved to MegaLinter's native set: `betterleaks` is v10's gitleaks
successor, joined by `secretlint` and `kingfisher`.

## Kubernetes, and why only one of them gates

Kubernetes manifests are covered by two linters that behave differently:

- **`KUBERNETES_KUBESCAPE`** emits SARIF, so it is the only K8s linter the net-new gate
  can see. Findings from it gate like any other.
- **`KUBERNETES_KUBECONFORM`** does schema validation and emits **no SARIF**. It cannot
  reach the gate at all; it fails the run only through `strict: true`. See the Kubernetes
  note in `.mega-linter.yml`.

`kube-score` has no MegaLinter descriptor and is not wired in.

This asymmetry matters: **a linter that emits no SARIF cannot gate.** It
can only ever fail the job wholesale via `strict`, or be invisible. When you enable a
linter and its findings never appear in the net-new count, this is usually why.

## Linters that cannot run everywhere

For the `security` flavor, the arm64 fallback covers **all 18** SARIF-emitting linters:
trivy, semgrep, checkov, grype, syft, bandit, betterleaks, kingfisher, secretlint,
devskim, dustilock, kubescape, tflint, hadolint, shellcheck, cfn-lint, ansible-lint,
trivy-sbom.

Each per-linter image is removed as soon as its linter exits, so the Docker daemon holds at
most `jobs` of them at a time rather than all 18 (about 8 GiB on disk). An image that was
already on the daemon before the run, from a pre-pull or a warm cache, is left in place.

Upstream's thirteen amd64-only linters are all style and language tooling (jscpd,
powershell, chktex, …). Those are skipped **by name, never silently**. See
[Security model](security-model.md#what-a-reduced-scan-looks-like).

## Choosing a different set

`flavor` selects the MegaLinter image; `enable_linters` / `disable_linters` tune it.
Chargate also curates a `quality` flavor MegaLinter does not publish. Full detail in
[Tune which linters run](guides/megalinter.md) and the [Action reference](action-reference.md).
