# Caldrith

<!-- sources: .github/workflows/release.yml, .github/workflows/docs.yml,
     .github/workflows/quality.yml, .github/workflows/security.yml, .docs-site/wrangler.toml,
     mkdocs.base.yml, .markdownlint.jsonc -->

[Caldrith](https://github.com/MagmaMoose/caldrith) is a GitHub App that applies repository
settings, rulesets and files from one admin repository to every repository in an
organization. It's how Chargate gets into a repository without anyone copying a workflow by
hand, and how the gate becomes a required check. Chargate can't make itself required:
that's Caldrith's job.

Counterpart page: [Chargate, from Caldrith's side](https://docs.magmamoose.com/caldrith/integrations/chargate/).

## What crosses the boundary

Nothing crosses at runtime. Caldrith writes files and settings; Chargate runs inside them.

| Caldrith provisions | Into | What it means for Chargate |
| --- | --- | --- |
| `.github/workflows/security.yml` (its `files:` list, from the admin repository) | Every managed repository except Chargate | The workflow that runs `magmamoose/chargate@<sha>` on pull requests, and an `sbom` job with `sbom_only` on push. Its job is named `chargate`, which is the check name. |
| A ruleset with a `required_status_checks` rule | Repositories the admin config names | Makes the `chargate` check required on the default branch. |
| `.github/workflows/release.yml`, `quality.yml`, `docs.yml` | Chargate too | Chargate's own release ([Diatreme](diatreme.md)), coverage gate ([Brimyr](brimyr.md)) and docs publishing ([Tremvok](tremvok.md)). |
| `mkdocs.base.yml`, `.markdownlint.jsonc`, `.docs-site/wrangler.toml`, `.docs-site/index.js` | Chargate too | The shared docs theme, lint rules and site Worker for this site. |

Caldrith lands these as a managed pull request (`ci/caldrith/managed-files`) or a direct
commit, and Chargate's history shows them as `chore: provision required workflows
(caldrith)`. A provisioned file carries a header saying where to edit it. Edit it in the
admin repository; a local edit is reconciled away on the next run.

### Chargate's own security.yml is the exception

Chargate's `security.yml` calls the action from the checkout (`uses: ./`) so every pull
request tests the change it contains, and runs on arm64 as well. The admin configuration
lists Chargate in `skip_repos` for that file, so Caldrith leaves it alone. The provisioned
template copies Chargate's `concurrency` block so the two stay in step.

## What the provisioned gate expects from Chargate

The template pins Chargate by commit SHA with a `# vX.Y.Z` comment, and passes:

```yaml
- uses: magmamoose/chargate@<sha> # vX.Y.Z
  with:
    defectdojo_url: ${{ vars.MM_DEFECTDOJO_URL }}
    defectdojo_token: ${{ secrets.MM_DEFECTDOJO_API_KEY }}
    dependency_track_url: ${{ vars.MM_DEPENDENCYTRACK_URL }}
    dependency_track_api_key: ${{ secrets.MM_DEPENDENCYTRACK_API_KEY }}
```

with `permissions` of `contents: read`, `pull-requests: write`, `security-events: write`,
`actions: read` and `id-token: write`. Every one of those names is a contract: rename an
input in `action.yml`, or an org variable, and every repository's gate quietly loses the
feature, because an unknown input only warns and an undefined variable reads as empty.

Dependabot bumps the SHA in the admin repository, and Caldrith rolls the bump out.

## When one side is missing or fails

- **Caldrith doesn't manage a repository.** Nothing installs Chargate there. Add the
  workflow from the [Quickstart](../getting-started/quickstart.md) by hand.
- **The ruleset names a check that never reports.** A required check that doesn't exist
  blocks every merge. The check name is the job name, `chargate`.
- **A provisioned file and Chargate disagree** (an input Chargate removed, say). The gate
  still runs, GitHub logs "Unexpected input", and the feature that input controlled is off.
  Search the run log for that warning after a Chargate release that removes an input.
