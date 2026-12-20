# Contributing

<!-- sources: pyproject.toml, broker/pyproject.toml, .github/workflows/ci.yml,
     .github/workflows/release.yml, .github/workflows/docs.yml, CONTRIBUTING.md -->

How to work on Chargate itself: set up a checkout, run the checks CI runs, build these
docs, and what happens when your change merges. Process rules (branch names, commit
messages, review) are in
[CONTRIBUTING.md](https://github.com/MagmaMoose/chargate/blob/main/CONTRIBUTING.md).

## Set up a checkout

You need Python 3.11 or later and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/MagmaMoose/chargate.git
cd chargate
uv sync                         # installs the dev group: pytest, pytest-cov, ruff, pyyaml
```

If `uv` isn't on your `PATH`, `python -m uv ...` works after `pip install uv`.

## Run what CI runs

The `CI` workflow runs on every pull request and every push to `main`:

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest -q
```

The token broker under `broker/` is a separate deployable with its own `pyproject.toml`
and virtualenv. It isn't a dependency group of the root project, so `cd` into it:

```bash
cd broker
uv sync --extra dev
uv run ruff check . && uv run ruff format --check .
uv run python scripts/build_lambda_zip.py --out ../dist/chargate-broker.zip \
  --platform x86_64-manylinux_2_28
uv run pytest -q                # tests/test_lambda_package.py reads the zip built above
```

Pull requests also run Chargate on itself (`Security`, on amd64 and arm64), Brimyr's patch
coverage gate (`Quality`), and the Diatreme release check (`Release`).

## Rules the code keeps

- `src/chargate/sarif/` stays pure: no `subprocess`, `os`, network or GitHub Actions imports.
  It's tested with synthetic diff text and SARIF dictionaries. `git.py` is the only
  subprocess boundary. Why: [Architecture](architecture.md#the-design-rule).
- The core CLI has no runtime dependencies (`dependencies = []`). The DefectDojo,
  Dependency-Track and GitHub clients use `urllib`. Broker dependencies stay in
  `broker/pyproject.toml`.
- Tests mirror modules one to one under `tests/` (`test_gate.py` for `gate.py`).
- External GitHub Actions are pinned to a commit SHA with a `# vX.Y.Z` comment.
- Never bypass the git hooks (`--no-verify`). They run Chargate's own checks.

## Build these docs

```bash
uv run --group docs mkdocs serve    # live preview at http://127.0.0.1:8000
uv run --group docs mkdocs build    # render to ./site (gitignored)
```

The `docs` group (`mkdocs-material`) isn't installed by a plain `uv sync`. `mkdocs.yml`
inherits the shared Magma Moose theme from `mkdocs.base.yml`.

The `Docs` workflow builds the site with `--strict` and runs markdownlint with
`.markdownlint.jsonc` on every pull request that touches `docs/`, `mkdocs.yml`,
`mkdocs.base.yml`, `README.md` or `.markdownlint.jsonc`. On `main` it publishes the site to
`https://docs.magmamoose.com/chargate/` through [Tremvok](integrations/tremvok.md). That
workflow, `mkdocs.base.yml` and `.docs-site/` are provisioned by
[Caldrith](integrations/caldrith.md): edit them in the admin repository, not here.

## Releases

Releases are automated. A push to `main` runs the `Release` workflow, which calls
[Diatreme](integrations/diatreme.md) with `versioning-tool: gitversion`. Diatreme computes
the next `vX.Y.Z` from the commit history since the last tag, creates the tag and a GitHub
Release, and the workflow then moves the floating major tag (`v2`) to the new release.
Pushes that only touch Markdown, `docs/` or `mkdocs.yml` don't release.

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org). `feat:`
and `fix:` changes ship; `docs:`, `chore:`, `test:` and similar don't need a release of
their own.

!!! note "The package version isn't the release version"
    `pyproject.toml` and `src/chargate/__init__.py` still say `2.11.2`, and
    `chargate version` prints that, while release tags are far past it. The
    `[tool.semantic_release]` block that used to bump both isn't used by the current
    release workflow. Trust the git tag, not `chargate version`.

A release tag also triggers `Publish broker artifact`, which publishes the broker zip when
anything under `broker/` changed. See [Broker deployment](broker-deployment.md).

What changed in each release: [GitHub Releases](https://github.com/MagmaMoose/chargate/releases).
`CHANGELOG.md` in the repository stops at `v2.11.2` and isn't updated by the current
release workflow.
