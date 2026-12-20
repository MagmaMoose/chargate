# Integrations

<!-- sources: action.yml, src/chargate/github_comment.py, src/chargate/cli.py,
     .github/workflows/release.yml, .github/workflows/docs.yml, .github/workflows/quality.yml
     -->

Chargate is one of eight Magma Moose tools, and the suite hub at
[docs.magmamoose.com](https://docs.magmamoose.com/) introduces all of them. Chargate's job in
the suite is the **security gate on pull requests**: it decides whether a pull request adds
a security finding, and it hands every finding on to the systems that track them. Other
tools provision it, read its output, and act on what it reports.

## Where Chargate sits

```mermaid
flowchart LR
    caldrith[Caldrith] -->|"provisions security.yml and the required check"| chargate[Chargate]
    brimyr[Brimyr] -->|"runs the action nested, flavor: quality"| chargate
    chargate -->|"counts.json and net-new.sarif"| brimyr
    chargate -->|"PR comments with chargate:pr-summary and chargate:finding markers"| nievah[Nievah]
    chargate -->|"full SARIF: product = repo name, engagement ci"| dd[(DefectDojo)]
    chargate -->|"source BOM: tags repo:name, sbom:source"| dt[(Dependency-Track)]
    diatreme[Diatreme] -->|"image BOM: tags repo:name, sbom:image"| dt
    diatreme -->|"image findings, same product"| dd
    diatreme -->|"release tag vX.Y.Z and the v2 tag"| chargate
    draventis[Draventis] -->|"DAST findings, engagement DAST - target"| dd
    dt -->|"ponvara sync"| ponvara[Ponvara]
    ponvara -->|"reimport-scan"| dd
    dd -->|"ponvara push-issues"| ponvara
    ponvara -->|"issue: label ponvara, ponvara:sla marker"| nievah
    tremvok[Tremvok] -->|"publishes these docs and capability.json"| hub[(docs.magmamoose.com)]
```

Read it left to right as the life of a finding. [Caldrith](caldrith.md) puts the Chargate
workflow in every repository. On each pull request Chargate gates on net-new findings and
posts comments that [Nievah](nievah.md) reacts to. On every run the full SARIF goes to
DefectDojo, and on push the dependency list (a CycloneDX BOM) goes to Dependency-Track.
[Diatreme](diatreme.md) adds the scan of the built image to the same places, and
[Draventis](draventis.md) adds scans of the running site. [Ponvara](ponvara.md) moves
Dependency-Track findings into DefectDojo and files the serious ones as GitHub issues, which
Nievah works on. [Brimyr](brimyr.md) reuses Chargate's engine for quality findings, and
[Tremvok](tremvok.md) publishes this documentation.

## One page per tool

| Tool | What crosses the boundary | Direct or indirect |
| --- | --- | --- |
| [Brimyr](brimyr.md) | Brimyr runs the Chargate action and reads `counts.json` and `net-new.sarif`. Chargate's own pull requests are gated by Brimyr. | Direct, both ways |
| [Caldrith](caldrith.md) | Caldrith provisions `security.yml`, `release.yml`, `quality.yml`, `docs.yml` and `.docs-site/` into repositories, and can require the `chargate` check. | Direct |
| [Diatreme](diatreme.md) | Diatreme releases Chargate. Both ship to the same DefectDojo product and Dependency-Track server, joined by the `repo:<name>` tag. | Direct and through the sinks |
| [Draventis](draventis.md) | Both write to DefectDojo. Chargate covers code before merge, Draventis the deployed site. | Indirect, through DefectDojo |
| [Nievah](nievah.md) | Nievah reads Chargate's comment markers and starts a security review, and fixes issues Ponvara filed from Chargate's findings. | Direct (comments) and indirect (issues) |
| [Ponvara](ponvara.md) | Ponvara syncs Chargate's Dependency-Track projects into DefectDojo and files GitHub issues from DefectDojo findings. | Indirect, through Dependency-Track and DefectDojo |
| [Tremvok](tremvok.md) | Tremvok builds and publishes this site, the search corpus and `capability.json`. | Direct, through the docs workflow |

Every one of these repositories also runs Chargate as its own security gate, through the
`security.yml` Caldrith provisions.

## Shared names to get right

Several boundaries depend on a name both sides must spell the same way. None of them fails
loudly when it's wrong.

| Name | Where it's set | Who reads it |
| --- | --- | --- |
| `<!-- chargate:pr-summary -->`, `<!-- chargate:finding -->` | `src/chargate/github_comment.py` | Nievah |
| `chargate-reports/counts.json`, `schema_version: 1` | `action.yml`, `src/chargate/sarif/counts.py` | Brimyr |
| `repo:<name>`, `sbom:source` Dependency-Track tags | `action.yml` | Anything grouping a repository's projects; Diatreme uses `sbom:image` |
| DefectDojo product `<repository name>`, engagement `ci` | `action.yml` defaults | Ponvara `push-issues` (through a product map), Diatreme (same product) |
| Org variables `MM_DEFECTDOJO_URL`, `MM_DEPENDENCYTRACK_URL` | The provisioned `security.yml` | Chargate's sink inputs. An undefined variable turns the sink off. |
