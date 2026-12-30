# Run on self-hosted and arm64 runners

<!-- sources: action.yml, src/chargate/megalinter.py, src/chargate/linters.py,
     src/chargate/cli.py -->

On a GitHub-hosted `ubuntu-latest` runner the defaults just work. Self-hosted runners,
arm64 machines, containerised runners (ARC, docker-in-docker) and registry mirrors each need
a setting or two. This page covers them in the order people usually hit them.

## Run on arm64

MegaLinter's flavor images (`megalinter-security`, `megalinter`, ...) are published for
`linux/amd64` only. Its per-linter images (`megalinter-only-<linter>`) are multi-arch from
`v10.0.0`. Chargate picks between them with `arch_strategy`:

| `arch_strategy` | On amd64 | On arm64 |
| --- | --- | --- |
| `auto` (default) | The flavor image. | The per-linter images: **standalone mode**. |
| `flavor` | The flavor image. | Fails fast with a message naming the alternatives, instead of `exec format error`. |
| `standalone` | Per-linter images. | Per-linter images. |
| `fail` | The flavor image. | Refuses to run rather than run a reduced scan. |

For the `security` flavor, standalone mode covers all 18 SARIF-emitting linters, so an
arm64 scan sees the same findings an amd64 one does. Linters that have no arm64 image (13
of MegaLinter's linters at `v10.0.0`, all style and language tools) are skipped by name,
never silently. `flavor: all` has no standalone set: on arm64 Chargate raises and names your
choices rather than start over a hundred containers.

Set `docker_platform: linux/amd64` only to force emulation on an arm64 runner that has
`qemu-user-static` and binfmt installed. Setting it tells Chargate you've taken over the
architecture question, so it stops substituting per-linter images.

### Refuse to ship on a reduced scan

A reduced scan that finds nothing looks exactly like a clean repository, so Chargate
announces it: in the job summary, on the pull request, and in the `scan_mode`,
`linters_skipped` and `linters_timed_out` outputs. A release job can refuse it:

```yaml
- uses: magmamoose/chargate@v2
  id: gate
- name: Refuse a release built on a reduced scan
  if: steps.gate.outputs.scan_mode != 'flavor' || steps.gate.outputs.linters_timed_out != ''
  run: |
    echo "reduced scan: ${{ steps.gate.outputs.linters_skipped }}"
    exit 1
```

## Size standalone mode for small runners

Standalone mode starts one container per linter, `jobs` at a time (default `4`). On a small
node (2 CPUs, 4 GiB) four MegaLinter containers fight for memory. Lower it:

```yaml
- uses: magmamoose/chargate@v2
  with:
    jobs: '2'
    linter_timeout: '900'        # seconds per linter; empty keeps MegaLinter's 300
    cache_dir: /home/runner/chargate-cache
    cache_exclude: REPOSITORY_GRYPE   # its database unpacks to 4.2 GB
```

- `linter_timeout` sets MegaLinter's `LINTER_TIMEOUT_SECONDS`. A linter that reaches it is
  killed and reports nothing. In standalone mode Chargate names it in the log, the PR
  summary and the `linters_timed_out` output. A timeout never fails the gate on its own,
  so assert on that output where a scanner's results are required. Flavor mode streams
  its output rather than capturing it, so it can't report timeouts.
- `cache_dir` is a directory on the runner kept between jobs. Each linter container gets a
  subdirectory as its cache, so trivy's and grype's vulnerability databases aren't
  downloaded on every scan. Chargate creates the subdirectories as the user the containers
  run as and mounts them with `--mount`, which fails loudly rather than hand a scanner a
  directory it can't write. The container's `HOME`, which holds the cache, is a tmpfs, so
  tools that write there (semgrep, git) still can.
- `cache_exclude` names linters that don't use `cache_dir`. Their cache stays in the
  container and is gone when they exit. Set it to `REPOSITORY_GRYPE` on a runner with a small
  disk: grype then downloads its 244 MB database on every scan, but the 4.2 GB it unpacks to
  is only on the disk while grype runs. Leave it empty where there is room for it.

Each per-linter image is removed as soon as its linter exits, so the Docker daemon holds at
most `jobs` of them at once. An image that was already on the daemon before the run is left
in place.

## Use a registry mirror

Images come from `ghcr.io/oxsecurity` by default. Point at a mirror or pull-through cache
with `megalinter_registry` (and `megalinter_namespace` if the path differs), or name a full
image with `megalinter_image`, which also bypasses all of Chargate's image naming:

```yaml
- uses: magmamoose/chargate@v2
  with:
    megalinter_registry: registry.example.com
    megalinter_namespace: oxsecurity
```

A mirror isn't a new way for the gate to fail. When the registry isn't `ghcr.io`, Chargate
pulls each image itself first and gives the mirror 300 seconds
(`CHARGATE_MEGALINTER_PULL_TIMEOUT`). If that pull fails for any reason, it logs one
warning and pulls the same image from `ghcr.io/oxsecurity`, and skips the mirror for the
rest of the run. An image already on the daemon is used as is, and `megalinter_image` is
never rewritten. If `ghcr.io` fails too, the error names both failures and the run exits
`2` (in standalone mode only that one linter is lost).

Set `CHARGATE_MEGALINTER_REGISTRY_FALLBACK=false` in the runner or job environment if your
runners must never pull from the public registry. Any value other than `true` or `false`
exits `2`.

### Configure a whole runner fleet at once

Every image setting also reads a `CHARGATE_*` environment variable when the input is empty,
so you can set them once on the runners instead of in every workflow. An explicit input
wins over the variable, which wins over the built-in default.

| Variable | Same as |
| --- | --- |
| `CHARGATE_MEGALINTER_REGISTRY` | `megalinter_registry` |
| `CHARGATE_MEGALINTER_REGISTRY_FALLBACK` | `--megalinter-registry-fallback` (no action input) |
| `CHARGATE_MEGALINTER_PULL_TIMEOUT` | `--megalinter-pull-timeout` (no action input) |
| `CHARGATE_MEGALINTER_NAMESPACE` | `megalinter_namespace` |
| `CHARGATE_MEGALINTER_IMAGE` | `megalinter_image` |
| `CHARGATE_MEGALINTER_TAG` | `megalinter_tag` |
| `CHARGATE_DOCKER_PLATFORM` | `docker_platform` |
| `CHARGATE_ARCH_STRATEGY` | `arch_strategy` |
| `CHARGATE_JOBS` | `jobs` |
| `CHARGATE_LINTER_TIMEOUT` | `linter_timeout` |
| `CHARGATE_CACHE_DIR` | `cache_dir` |
| `CHARGATE_CACHE_EXCLUDE` | `cache_exclude` |

## Containerised runners (ARC, docker-in-docker)

Chargate runs MegaLinter with `docker run -v <workspace>:...`. The host's Docker daemon
resolves that path, not the job container, so:

- **"MegaLinter linted 0 files"**: the workspace path doesn't exist on the daemon's side.
  Mount the runner's work directory through at the identical path, or use a runner with a
  local daemon. The same applies to `cache_dir`.
- **"Permission denied" writing `megalinter-reports/`**: Chargate passes the calling
  process's uid and gid as `MEGALINTER_UID` and `MEGALINTER_GID`, so the report tree isn't
  left owned by root. Where the job user and the workspace owner differ, MegaLinter then
  runs as a user that can't write, and the symptom is an empty scan. Override it on the
  step:

    ```yaml
    - uses: magmamoose/chargate@v2
      env:
        MEGALINTER_UID: '0'
        MEGALINTER_GID: '0'
    ```

## Python on the runner

The action runs `actions/setup-python` (Python `3.12` by default, `python_version` to
change it). `setup-python` publishes `linux/arm64` builds only for the Ubuntu 22.04, 24.04
and 26.04 images, so on other arm64 images it fails with "version not found". Set
`setup_python: 'false'` and provide Python 3.11 or later on the image. Chargate is
standard-library-only Python and needs nothing else.

The broker step that mints `Chargate[bot]` tokens needs `curl` and `jq` on the runner. On a
minimal image without them the comments fall back to `github-actions[bot]`. See
[Post comments as Chargate\[bot\]](pr-comments.md).
