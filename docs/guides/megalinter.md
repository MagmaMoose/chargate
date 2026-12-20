# Tune which linters run

<!-- sources: action.yml, src/chargate/megalinter.py, src/chargate/linters.py, .mega-linter.yml
     -->

Chargate doesn't scan anything itself: it runs [MegaLinter](https://megalinter.io), which
bundles over a hundred linters and scanners, and reads the SARIF report MegaLinter writes.
This page shows how to choose what MegaLinter runs. What each linter covers is in
[Linter coverage](../linter-coverage.md).

## Pick a flavor

A MegaLinter **flavor** is a prebuilt image with a set of linters in it. Set it with the
`flavor` input:

| `flavor` | What runs |
| --- | --- |
| `security` (default) | MegaLinter's security image: secrets, SAST, dependency and IaC scanners. |
| `all` | The full MegaLinter image, every linter. Much slower and much noisier. |
| `python`, `go`, ... | Any other MegaLinter flavor name, passed through. |
| `quality` | Not a MegaLinter flavor. Five quality linters Chargate picks itself. See [below](#the-quality-flavor). |

The action's default is `security`. The CLI's own default (`chargate ci` without
`--flavor`) is `all`.

## Turn single linters on or off

```yaml
- uses: magmamoose/chargate@v2
  with:
    disable_linters: REPOSITORY_DEVSKIM,REPOSITORY_DUSTILOCK
    # enable_linters: PYTHON_BANDIT,REPOSITORY_TRIVY   # only these, everything else off
```

Values are MegaLinter linter keys, comma-separated. `enable_linters` turns every other
linter off.

!!! warning "A linter that emits no SARIF can't block anything"
    The gate only reads the merged SARIF. A linter whose MegaLinter descriptor doesn't set
    `can_output_sarif` (for example `ACTION_ACTIONLINT`, `REPOSITORY_OSV_SCANNER`,
    `KUBERNETES_KUBECONFORM`) never reaches the gate, however cleanly it runs. In
    standalone mode Chargate skips such a linter by name, with a reason saying it emits no
    SARIF and could never reach the gate. Otherwise it can only fail the
    job as a tool error under `strict: 'true'`.

## Configure MegaLinter with .mega-linter.yml

Drop a `.mega-linter.yml` at the repository root to tune linters further (arguments,
include and exclude patterns, per-linter settings). It adds to what Chargate injects.

Chargate always sets `DISABLE_ERRORS`, `SARIF_REPORTER`, `JSON_REPORTER`,
`SARIF_REPORTER_NORMALIZE_LINTERS_OUTPUT` and `REPORT_OUTPUT_FOLDER`, so the verdict is
always Chargate's and MegaLinter never sets the exit code.

!!! danger "Never override REPORT_OUTPUT_FOLDER with a relative path"
    Chargate injects it as an absolute container path, `/tmp/lint/megalinter-reports`.
    MegaLinter uses the value as is and its images declare `WORKDIR /`, so a relative value
    resolves to `/megalinter-reports` inside the container, outside the bind mount, and is
    destroyed by `docker run --rm`. The scan then produces nothing and the gate fails with
    `MegaLinter's SARIF contains no runs`.

## Scan only the changed files

On pull requests the action sets `incremental: 'true'` by default, which asks MegaLinter to
analyse only the files the pull request changed (`VALIDATE_ALL_CODEBASE=false`). It changes
how much is scanned, not the verdict: the net-new decision still uses Chargate's own diff.
Repository-level scanners may still read the whole repository or its history. Push
(baseline) scans are always whole-repository. Set `incremental: 'false'` for a
whole-repository scan on pull requests too.

## The quality flavor

`flavor: quality` isn't a MegaLinter flavor. MegaLinter publishes no `megalinter-quality`
image, so Chargate picks the set itself: five SARIF-emitting quality linters, run as
per-linter `megalinter-only-*` containers.

| Linter | Covers |
| --- | --- |
| `GO_GOLANGCI_LINT` | Go (the meta-linter, so `GO_REVIVE` would be redundant). |
| `JAVASCRIPT_ES` | JavaScript (ESLint). |
| `TYPESCRIPT_ES` | TypeScript (ESLint). |
| `JAVA_PMD` | Java bugs and code smells. |
| `PYTHON_RUFF` | Python (the flake8, isort and pyupgrade families in one container). |

**Five, not a flavor's worth, deliberately.** MegaLinter's quality half over a mature
repository produces hundreds of net-new findings on the first pull request, because
"changed line touched by a formatter-opinionated linter" is a far denser event than
"changed line with a security finding". A gate that goes red with 200 findings on its first
real pull request gets switched off, and then it's decoration. The set starts at five that
earn their noise. `JAVA_CHECKSTYLE` is verified and available through
`standalone_linters`, but isn't in the set: it reports formatting opinion, which is the
densest noise there is.

Every entry is disjoint from the `security` set, so a repository running both never has one
finding block it twice. There's **no .NET entry**: at MegaLinter `v10.0.0` no C# or VB.NET
linter sets `can_output_sarif`, so none of them could reach the gate.

!!! note "It always runs standalone, on every architecture"
    With no flavor image to run, `quality` takes the per-linter path on amd64 too.
    `arch_strategy: flavor` or `fail` therefore can't be honoured, and Chargate raises an
    error naming this reason. `arch_strategy: auto` (the default) is the one this flavor
    supports. Setting `megalinter_image` overrides all of it: an image has been named, so
    Chargate runs it.

Quality linters emit a SARIF `level` and no numeric `security-severity`. `fail_on` still
works on them (see [The fail_on threshold](../net-new.md#the-fail_on-threshold)), but the
counts document's severity maps stay empty. If you want quality findings folded into a
coverage gate, [Brimyr](../integrations/brimyr.md) runs this flavor for you.

## Kubernetes manifests

MegaLinter's `KUBERNETES` descriptor has three linters, and the `security` flavor runs two
of them:

| Linter | What it checks | On the net-new gate? |
| --- | --- | --- |
| `KUBERNETES_KUBESCAPE` | Security posture (misconfiguration, RBAC) | **Yes**, it emits SARIF. |
| `KUBERNETES_KUBECONFORM` | Manifest schema validation | No SARIF; fails the job only under `strict: 'true'`. |

`kube-score` has **no** MegaLinter descriptor, so there's no linter key to enable. Run it as
a standalone [pre-commit hook](https://github.com/zegl/kube-score) if you want it.

Chargate's own `.mega-linter.yml` enables `KUBERNETES_KUBECONFORM` with
`--ignore-missing-schemas` (so CRDs without a published schema aren't false errors) and an
exclude pattern that keeps it off files that aren't standalone manifests. Copy that pattern
if you need it:

- **Kustomize and Flux overlays and patches** are fragments, not whole objects.
  kubeconform validates finished manifests, so render first
  (`kustomize build ./overlay | kubeconform`, or
  [`flux-local`](https://github.com/allenporter/flux-local)) and validate the output. The
  security image ships kubeconform but not kustomize, so rendering runs outside it.
- **SOPS-encrypted secrets** (`*.sops.yaml`, `secret*`) are ciphertext, not valid YAML.
- **Chart templates** (`/templates/`) and CI config (`.github/`) aren't Kubernetes objects.

Tune the pattern for your layout with `KUBERNETES_KUBECONFORM_FILTER_REGEX_EXCLUDE`.

## Pin the MegaLinter version

Images come from `ghcr.io/oxsecurity` at `v10.0.0` by default (the immutable release tag,
not the floating `v10`). Set `megalinter_tag` to another tag, or to a `sha256:` digest to
pin exactly. MegaLinter stopped publishing to Docker Hub at `v9.4.0`, so `docker.io` can't
serve any current version. To use a mirror, see
[Run on self-hosted and arm64 runners](self-hosted-runners.md#use-a-registry-mirror).
