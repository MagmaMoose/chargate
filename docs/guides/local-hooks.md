# Run Chargate locally

<!-- sources: .pre-commit-hooks.yaml, src/chargate/local.py, src/chargate/install_hooks.py,
     hooks/github-actions-pin-sha.sh, hooks/enforce-conventional-branch-name.sh -->

The CI gate takes minutes. The local hook catches the most common problems (a committed
secret, a Python lint error) before you even push, in a second or two. It's a first line,
deliberately narrower than CI, and doesn't replace it.

Chargate publishes three [pre-commit](https://pre-commit.com) hooks:

| Hook id | Stage | What it does |
| --- | --- | --- |
| `chargate` | `pre-commit` | Runs `chargate local` on the staged files: `gitleaks protect --staged` for secrets, and `ruff check` on staged Python files. Each tool is skipped if it isn't installed. |
| `actions-pin-sha` | `pre-commit` | Pins every `uses: owner/repo@ref` in workflows, composite actions, `action.yml` and `.github/settings.yml` to a full commit SHA with a `# vX.Y.Z` comment. It rewrites the files, so the first run fails and you commit again. |
| `conventional-branch-name` | `pre-push` | Blocks pushes from branches that don't match `<type>/<description>`. Types: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`. `main`, `master`, `develop`, `dependabot/*` and `renovate/*` are exempt. |

The `chargate` hook is Python (`language: python`, no Docker). The other two are bash
scripts.

## Add the hooks to one repository

1. Install pre-commit (`pipx install pre-commit` or `brew install pre-commit`).
2. Add to `.pre-commit-config.yaml`:

    ```yaml
    repos:
      - repo: https://github.com/MagmaMoose/chargate
        rev: v2.11.81            # a release tag; pin a SHA if you prefer
        hooks:
          - id: chargate
          - id: actions-pin-sha
          - id: conventional-branch-name
    ```

3. Install and run once over everything:

    ```bash
    pre-commit install --hook-type pre-commit --hook-type pre-push
    pre-commit run --all-files
    ```

Verify: stage a file containing a fake AWS key and run `git commit`. With gitleaks
installed, the commit is refused and `chargate local` prints the check that failed.

Undo: remove the entries from `.pre-commit-config.yaml` and run `pre-commit uninstall`.

## Install the hooks for every repository

Instead of adding a config to each repository, install the hooks once, globally:

```bash
brew install calebsargeant/tap/chargate   # brings pre-commit along
chargate install-hooks
```

`install-hooks` writes `pre-commit`, `pre-push` and `commit-msg` dispatchers that point at a
global `~/.pre-commit-config.yaml`, sets `core.hooksPath` (so existing repositories pick
them up immediately) and `init.templateDir` (so new clones do). It installs all three hooks
above.

Chargate's entries live inside a regenerated `>>> chargate-managed >>>` block. Add your own
repos and hooks outside that block and they're kept on every reinstall. It refuses to
overwrite a hand-maintained `~/.pre-commit-config.yaml` unless you pass `--force`.

!!! warning "It repoints your global core.hooksPath"
    If you already have global hooks at another path, they stop running. That's how
    Chargate takes over. The previous path is saved and restored by `uninstall-hooks`.

Verify: `git config --global core.hooksPath` prints the dispatcher directory, and a commit
in any repository runs the `chargate` hook.

Undo: `chargate uninstall-hooks` restores (or unsets) the previous `core.hooksPath` and
`init.templateDir`.

Flags and exit codes: [CLI reference](../cli.md#chargate-install-hooks).

## Run the local check by hand

```bash
chargate local                 # checks the staged files
chargate local path/to/file.py # checks named files
```

It exits `1` when a check reports findings and `0` otherwise, including when every tool is
missing. See [`chargate local`](../cli.md#chargate-local).

!!! note "Local and CI differ on purpose"
    The hook is fast and runs two tools. CI runs MegaLinter's whole security image and the
    net-new gate. A clean commit locally can still fail in CI.
