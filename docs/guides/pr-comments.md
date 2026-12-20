# Post comments as Chargate[bot]

<!-- sources: action.yml, scripts/request-app-token.sh, src/chargate/github_comment.py,
     src/chargate/cli.py, src/chargate/report.py -->

On a pull request Chargate posts its findings the way GitHub Advanced Security does, scoped
to net-new findings only, so it stays quiet. This page shows how to tune those comments and
how to have them posted by `Chargate[bot]` instead of `github-actions[bot]`.

## What gets posted

- **One summary comment**, updated in place on every push. Chargate finds its earlier
  comment by a hidden marker (`<!-- chargate:pr-summary -->`) and edits it, so it never
  duplicates. It lists every net-new finding and marks which ones block.
- **Inline review comments**, one per net-new finding that sits on a changed line, each
  carrying `<!-- chargate:finding -->`. When a run has inline comments to post, Chargate
  first deletes its earlier inline comments, so they don't stack. Findings without a
  precise changed line (project-level results, or a dependency finding on a lockfile) are
  listed in the summary instead.
- When the full SARIF and BOM went to DefectDojo and Dependency-Track, the summary's footer
  links to the imported Test and project. See [Ship findings](sinks.md).

Comments are on by default, appear only on `pull_request` and `pull_request_target`
events, and need `pull-requests: write`. Posting is failure-isolated: a GitHub API error is
logged and never changes the gate's verdict. Other tools read the two markers above, for
example [Nievah](../integrations/nievah.md), so don't strip them in a fork.

## Tune the comments

| Input | Default | Effect |
| --- | --- | --- |
| `pr_comment` | `true` | Post the PR comments. Set `false` to turn them off; then `pull-requests: read` is enough. |
| `pr_comment_mode` | `both` | `summary`, `inline`, or `both`. |
| `pr_comment_max_inline` | `50` | Cap on inline comments per run. The rest stay in the summary, with a note saying how many. |
| `pr_comment_token` | (empty) | A token used only to author the comments. Wins over the broker. |
| `token_broker_url` | `https://broker-chargate.magmamoose.com` | The token broker that mints `Chargate[bot]` tokens. Empty turns it off. |
| `oidc_audience` | `chargate` | The OIDC audience requested for the broker exchange. |

## Comment as Chargate[bot]

By default the comments come from `github-actions[bot]`, the identity of the workflow's
`GITHUB_TOKEN`, which can't be renamed. To have them posted by `Chargate[bot]`, with its own
name and avatar:

1. Install the Chargate GitHub App on your organization or repository.
2. Add `id-token: write` to the workflow's `permissions`:

    ```yaml
    permissions:
      contents: read
      pull-requests: write
      id-token: write          # exchange OIDC for a Chargate[bot] token
    ```

That's all. There are no App keys for you to manage. On a pull request the action runs
`scripts/request-app-token.sh`, which asks GitHub for the run's OIDC token (a signed
statement of which repository and workflow is running) and sends it to the token broker.
The broker checks it and returns a short-lived installation token scoped to your repository
with `pull_requests: write` only. How the broker works and how it's run:
[Architecture](../architecture.md#the-token-broker) and
[Broker deployment](../broker-deployment.md).

### Verify

Push to a pull request and read the summary comment's author. It should be
`Chargate[bot]`. If it's `github-actions[bot]`, the step log has a warning naming the
reason:

```text
::warning::Chargate[bot] token unavailable (<reason>); PR comments fall back to github-actions[bot].
```

Look the reason up in [Troubleshooting](../troubleshooting.md#chargatebot-comments-are-attributed-to-github-actionsbot).

### Undo

Remove `id-token: write`, or set `token_broker_url: ''`. Comments go back to
`github-actions[bot]`. Nothing else changes.

!!! warning "The exchange is fail-soft, so a failure is silent"
    Without `id-token: write`, without the App installed, or with the broker down, the
    comments are still posted, under `github-actions[bot]`, and the job stays green. The
    byline is the only signal.

## Bring your own App instead

If you'd rather not depend on the broker, mint a token from your own GitHub App with
`actions/create-github-app-token` and pass it as `pr_comment_token`. That App needs only
**Pull requests: write**. The token precedence in the action is: `pr_comment_token`, then
the broker's token, then `github_token`.

```yaml
- uses: actions/create-github-app-token@v3
  id: app
  with:
    app-id: ${{ vars.MY_APP_ID }}
    private-key: ${{ secrets.MY_APP_PRIVATE_KEY }}
- uses: magmamoose/chargate@v2
  with:
    pr_comment_token: ${{ steps.app.outputs.token }}
```

## One surface per finding

To avoid reporting the same finding twice, the action uploads the full SARIF to the
GitHub Security tab only on non-PR events. On a pull request the native code-scanning
annotations therefore don't appear, and Chargate's comments are the only place a net-new
finding shows up on the diff. The full SARIF is still always shipped: to the Security tab on
push, as the `chargate-sarif` artifact, and to any configured sink.
