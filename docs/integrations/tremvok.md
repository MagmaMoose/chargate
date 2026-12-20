# Tremvok

<!-- sources: .github/workflows/docs.yml, .docs-site/wrangler.toml, .docs-site/index.js,
     mkdocs.yml, capability.json -->

[Tremvok](https://github.com/MagmaMoose/tremvok) is the suite's deploy tool: it opens deploy
pull requests, promotes releases between environments, rolls back with Flagger, and
publishes documentation sites. Chargate uses only the last part: Tremvok builds and
publishes the site you're reading.

Counterpart page: [Chargate, from Tremvok's side](https://docs.magmamoose.com/tremvok/integrations/chargate/).

## What crosses the boundary

Chargate's `.github/workflows/docs.yml` (provisioned by [Caldrith](caldrith.md)) calls the
Tremvok action with `target: cloudflare-docs`:

```yaml
- uses: MagmaMoose/tremvok@<sha> # v2.20.3
  with:
    target: cloudflare-docs
    checkout: 'false'
    mode: auto
    cloudflare-config: .docs-site/wrangler.toml
    cloudflare-docs-host: docs.magmamoose.com
    cloudflare-docs-index-bucket: magmamoose-docs-index
    cloudflare-docs-require-access: 'False'
    pr-comment: 'false'
```

| Chargate provides | Tremvok does with it |
| --- | --- |
| `mkdocs.yml` (inheriting `mkdocs.base.yml`) and `docs/` | Builds the site with `--strict`. |
| `.markdownlint.jsonc` | Runs `markdownlint-cli2` over `docs/**/*.md` and `README.md`. |
| `README.md` | Runs its repository-shape checks (section order, line budget, links). |
| `.docs-site/wrangler.toml` (`name = "docs-chargate"`) | Deploys the built `site/` as a Cloudflare Worker with static assets and no public route. The docs router serves it at `https://docs.magmamoose.com/chargate/` through a service binding named `CHARGATE`. |
| The built pages | Writes the search corpus to `index/chargate.json` in the index bucket, which the docs MCP searches. |
| `capability.json` at the repository root (the action's default `cloudflare-docs-capability-file`) | Validates it against the capability schema on every run, pull requests included, and publishes it to `capability/chargate.json`. An invalid file fails the run. |

On a pull request (`mode: auto`) Tremvok builds and lints but publishes nothing. On a push to
`main` it publishes. The workflow runs only when `docs/`, `mkdocs.yml`, `mkdocs.base.yml`,
`README.md`, `.markdownlint.jsonc`, `.docs-site/` or the workflow itself changed.

## Check a docs change before you push

Run what the `Docs` check runs:

```bash
uvx --with mkdocs-material mkdocs build --strict
npx --yes markdownlint-cli2 --config .markdownlint.jsonc "docs/**/*.md" "README.md"
```

## When one side is missing or fails

- **The build or lint fails.** The `Docs` check goes red on the pull request, and on `main`
  nothing is published: the previous site keeps serving.
- **`capability.json` is invalid.** The run fails, including on a pull request.
- **Tremvok isn't used.** The docs build locally with MkDocs; nothing is published.

Tremvok's own pull requests are gated by Chargate through the `security.yml` Caldrith
provisions, like every other repository in the suite.
