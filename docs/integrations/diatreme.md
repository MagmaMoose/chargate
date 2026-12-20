# Diatreme

<!-- sources: .github/workflows/release.yml, action.yml, src/chargate/dependencytrack.py,
     src/chargate/defectdojo.py -->

[Diatreme](https://github.com/MagmaMoose/diatreme) is the suite's release tool: it versions
a repository, tags it, creates the GitHub Release, and for repositories that build a
container image, builds, scans and promotes that image. It touches Chargate in two ways:

- **Diatreme releases Chargate.** Every `vX.Y.Z` tag of Chargate, and so every version you
  can pin, comes from Diatreme.
- **Both ship to the same sinks.** Chargate inventories a repository's **source**
  dependencies; Diatreme inventories the **built image** (base-image packages plus anything
  the Dockerfile added). They land side by side in Dependency-Track and DefectDojo, and
  the `repo:<name>` tag joins them.

Counterpart page: [Chargate, from Diatreme's side](https://docs.magmamoose.com/diatreme/integrations/chargate/).

## Releasing Chargate

Chargate's `.github/workflows/release.yml` (provisioned by [Caldrith](caldrith.md)) calls
Diatreme on every push to `main`:

```yaml
- id: release
  uses: magmamoose/diatreme@<sha> # v2.16.0
  with:
    mode: release
    versioning-tool: gitversion
    environment: prod
    environments: '["prod"]'
```

| What crosses | Contract |
| --- | --- |
| Diatreme to Chargate | A `vX.Y.Z` tag and a GitHub Release, computed by GitVersion from the commit history. |
| Diatreme to Chargate | Step outputs `released`, `tag` and `version`, which the next step uses to move the floating major tag (`v2`) when the release isn't a prerelease. |
| Chargate to Diatreme | An OIDC token (`id-token: write`, audience `diatreme`) that Diatreme's own token broker exchanges for a token that can push the tag. This is Diatreme's broker, not Chargate's. |

A Chargate release tag then triggers `Publish broker artifact`
([Broker deployment](../broker-deployment.md)).

Because Diatreme doesn't write the version back into the code, `chargate version` lags the
tag. See [Contributing](../contributing.md#releases).

## Two inventories, one repository

| | Chargate | Diatreme (`image-scan: 'true'`) |
| --- | --- | --- |
| What it inventories | Declared source dependencies (Syft over the checkout) | The assembled image (Trivy) |
| When | Push and tag events (`sbom_only` or the gate) | The release step, against the promoted tag |
| Dependency-Track project name | `dependency_track_project_name`, default `<owner>/<repo>` | `<image path> (image)` by default |
| Dependency-Track tags | `repo:<name>`, `sbom:source` | `repo:<name>`, `sbom:image` |
| DefectDojo product | `defectdojo_product`, default the repository name | `defectdojo-product-name`; the provisioned release workflow sets the repository name |
| DefectDojo engagement | `defectdojo_engagement`, default `ci` | `Diatreme image scan` by default |

One product per repository, one engagement per kind of scan: that's DefectDojo's own data
model, and the reason the provisioned workflow gives Diatreme the same product name
Chargate uses.

!!! warning "Don't pin the same project name on both"
    If you set `dependency_track_project_name` on Chargate and `dependency-track-project-name`
    on Diatreme to the same value, the two collapse into one project and each upload
    overwrites the other's inventory. Leave both at their defaults.

Diatreme's Dependency-Track and DefectDojo clients send the same requests Chargate's do
(multipart `POST /api/v1/bom` with the BOM as a raw file part, and `reimport-scan` by
default), so a server that accepts one accepts the other.

## When one side is missing or fails

- **No Diatreme image scan.** A repository with an image is in Dependency-Track only as
  its source project, which looks covered while nothing has inventoried what it ships. Set
  `image-scan: 'true'` on the Diatreme release step; it defaults to off.
- **No Chargate BOM.** A repository whose gate runs on `pull_request` only never uploads a
  source BOM. Add the `sbom_only` job ([Ship findings](../guides/sinks.md#if-your-gate-runs-on-pull_request-only)).
- **A Diatreme release fails.** No new Chargate tag, so consumers pinned to a SHA or tag
  keep the version they have. Nothing else changes.
