# Quickstart

<!-- sources: action.yml, src/chargate/cli.py, src/chargate/report.py,
     src/chargate/github_comment.py -->

By the end of this page a repository runs Chargate on every pull request, and you've seen it
block a finding the pull request introduced while ignoring the ones that were already there.
It takes one workflow file and one test pull request.

## Before you start

- A GitHub repository you can push branches to and open pull requests on.
- GitHub Actions enabled for that repository. A GitHub-hosted `ubuntu-latest` runner works
  as is. Self-hosted or arm64 runners need a few extra settings, covered in
  [Run on self-hosted and arm64 runners](../guides/self-hosted-runners.md).
- Nothing to install locally. The action installs the `chargate` CLI itself.

## Steps

1. On a new branch, add `.github/workflows/security.yml`:

    ```yaml
    name: Security
    on:
      pull_request:

    concurrency:
      group: ${{ github.workflow }}-${{ github.ref }}
      cancel-in-progress: true

    permissions:
      contents: read           # checkout, the only hard requirement
      pull-requests: write     # the summary and inline comments

    jobs:
      chargate:
        runs-on: ubuntu-latest
        steps:
          - uses: magmamoose/chargate@v2
    ```

    With no `fail_on`, any net-new finding blocks. That's the right setting for this test;
    you can raise the threshold later.

    The `concurrency` block cancels a superseded run, so an old scan can't post comments
    about a commit that's no longer the head of the pull request. The action checks out
    the repository itself with `fetch-depth: 0`, because net-new gating needs the full
    history to find the merge-base. Don't add your own checkout step.

2. Open a pull request with only that file. Wait for the `chargate` check to finish.

    Expected: the check passes, even if the repository already has findings. They're all
    pre-existing, so none of them block. The pull request gets one comment headed
    `Chargate: Security Assurance` with **Mode** `pr`, **Gate** `pass`, and a table like this
    (your counts differ):

    ```text
    | Net-new | Pre-existing | Total in full SARIF |
    | ---     | ---          | ---                 |
    | 0       | 37           | 37                  |
    ```

3. Push a commit to the same branch that adds a finding. Any line a security linter
   objects to will do, for example a Python call to `eval` on input:

    ```python
    import sys
    eval(sys.argv[1])
    ```

    Expected: the check fails. The summary comment is edited in place (not duplicated) to
    show **Gate** `fail` and the finding under **Net-new findings**, and an inline review
    comment appears on the line you added. The job log shows the same verdict:

    ```text
    chargate: BLOCKING 1 net-new finding(s) (fail_on=any):
      - <band> [<rule id>] app.py:2 (added-line)
    ```

    The band and rule ID depend on which linter caught it (several may, and Chargate
    collapses identical reports into one). `added-line` is the reason it counts as net-new:
    the finding sits on a line the pull request added.

4. Remove the line and push again. The check passes and the summary comment updates to
   `pass`. The inline comment from step 3 stays: Chargate replaces its earlier inline
   comments only on a run that has new ones to post, so resolve that thread yourself.

## Verify it worked

- The pull request's checks list a `chargate` job.
- The run's **Summary** page has a `Chargate: Security Assurance` section and a
  `chargate-sarif` artifact holding the full, unfiltered SARIF report.
- The step outputs `gate_result`, `net_new_count` and `total_count` are set. See the
  [action reference](../action-reference.md#outputs).

## Undo it

Delete `.github/workflows/security.yml`. Chargate keeps no state outside the workflow run:
nothing is left behind in the repository, and the comments stay on closed pull requests as
history.

## Next steps

- Make the check required on the default branch. With the Magma Moose suite,
  [Caldrith](../integrations/caldrith.md) does this for you.
- Have comments posted by `Chargate[bot]` instead of `github-actions[bot]`:
  [Post comments as Chargate\[bot\]](../guides/pr-comments.md).
- Send every finding to DefectDojo and your dependency inventory to Dependency-Track:
  [Ship findings to DefectDojo and Dependency-Track](../guides/sinks.md).
- Gate on something other than the defaults: the [action reference](../action-reference.md)
  lists every input.

## If it goes wrong

| Symptom | Where to look |
| --- | --- |
| Check fails with exit `2` before any findings are listed | [Gate exit codes](../troubleshooting.md#gate-exit-codes) |
| The gate blocks on findings the pull request didn't add | [Shallow clone](../troubleshooting.md#the-gate-blocks-on-findings-the-pr-did-not-introduce) |
| `exec /bin/bash: exec format error` | [Self-hosted and arm64 runners](../guides/self-hosted-runners.md) |
| No comment appears | Check `pull-requests: write` in `permissions`, then [PR comments](../guides/pr-comments.md) |
