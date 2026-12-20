# Ponvara

<!-- sources: action.yml, src/chargate/dependencytrack.py, src/chargate/defectdojo.py -->

[Ponvara](https://github.com/MagmaMoose/ponvara) is a finding bus. It pulls findings from
sources that can't push to DefectDojo themselves (Dependency-Track and GitHub Advanced
Security), reimports them into DefectDojo, and files the serious DefectDojo findings as
GitHub issues. Chargate never calls Ponvara and Ponvara never calls Chargate. They're
connected through the systems Chargate ships to.

Counterpart page: [Chargate, from Ponvara's side](https://docs.magmamoose.com/ponvara/integrations/chargate/).

## The three paths from Chargate to an issue

| Path | Chargate writes | Ponvara reads and writes |
| --- | --- | --- |
| Dependencies | A CycloneDX BOM to Dependency-Track, project `<owner>/<repo>` by default (push and tag events only) | `ponvara sync` exports each Dependency-Track project's findings and reimports them into DefectDojo under a product named after the project (`<owner>/<repo>`), product type `Dependency-Track`, engagement `Dependency Track` |
| Code findings | The full SARIF to DefectDojo, product `<repo>` (the bare repository name) by default, product type `Research and Development`, engagement `ci` | Nothing to sync: it's already in DefectDojo |
| Security tab | The full SARIF to GitHub code scanning (non-PR events only, `upload_github_sarif`) | `ponvara sync-github` imports code scanning, Dependabot and secret scanning into DefectDojo, product `<owner>/<repo>`, engagement `GHAS` |

Then `ponvara push-issues` reads active findings at `High` or worse (its default) from every
DefectDojo product that maps to a repository and files one issue per finding, labelled
`ponvara` (plus `security` by default), with these markers in the body:

```text
<!-- ponvara:finding=<key> -->
<!-- ponvara:dojo-finding=<id> -->
<!-- ponvara:sla=YYYY-MM-DD -->
```

The `sla` marker appears only when the finding has an SLA date in DefectDojo, and
[Nievah](nievah.md) reads it. By default Ponvara keeps at most 5 open `ponvara` issues per
repository and files at most 20 new issues per run.

## The product name matters

Ponvara files an issue into the repository a product maps to. A product named `owner/repo`
maps to that repository directly. Any other name needs an entry in Ponvara's product map
(`ISSUES_PRODUCT_MAP`, `Product name = owner/repo`, one per line or separated by `;`).

Chargate's defaults produce both kinds of name:

- Dependency findings arrive through `ponvara sync` under `<owner>/<repo>`, so they're filed
  without any mapping.
- Chargate's own SARIF import lands under the bare repository name, so its findings are
  filed only if the product map has a line for it:

    ```text
    payments = acme/payments
    ```

    Or set `defectdojo_product: ${{ github.repository }}` on Chargate so the product is
    already `owner/repo`. Do that before the first import, or you'll have two products for
    the same repository.

## When one side is missing or fails

- **No Dependency-Track upload.** A gate that runs on `pull_request` only never uploads a
  BOM, so `ponvara sync` has nothing for that repository. DefectDojo still fills up from the
  SARIF import, which makes this easy to miss. Add the `sbom_only` job
  ([Ship findings](../guides/sinks.md#if-your-gate-runs-on-pull_request-only)).
- **No product map entry.** Ponvara skips the product without an error, and the findings
  stay in DefectDojo only.
- **Ponvara isn't running.** Chargate's sinks are unaffected. Nothing is filed as an issue.
- **A sink outage on Chargate's side.** Chargate logs a warning and keeps its verdict.
  Ponvara sees no new data for that run, and the next successful import catches up.
