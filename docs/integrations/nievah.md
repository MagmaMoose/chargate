# Nievah

<!-- sources: src/chargate/github_comment.py, src/chargate/report.py, action.yml -->

[Nievah](https://github.com/MagmaMoose/nievah) is the suite's pull request bot: it reviews
pull requests, triages review threads, and implements issues end to end. It works with
Chargate in two ways:

- **Directly, through comments.** When Chargate posts its summary comment on a pull
  request, Nievah sees it and can start a security review that reads Chargate's report. Its
  triage also reads Chargate's inline finding comments.
- **Indirectly, through issues.** Findings Chargate ships to Dependency-Track and DefectDojo
  can come back, via [Ponvara](ponvara.md), as GitHub issues that Nievah picks up and fixes.

Nievah is private. Counterpart page:
[Chargate, from Nievah's side](https://docs.magmamoose.com/nievah/integrations/chargate/).

## What crosses the boundary

| Direction | What | Exact contract |
| --- | --- | --- |
| Chargate to Nievah | "The gate finished" | An issue comment whose body contains `<!-- chargate:pr-summary -->`, authored by a GitHub user of type `Bot`. |
| Chargate to Nievah | One finding on the diff | An inline review comment whose body contains `<!-- chargate:finding -->`, authored by a bot. |
| Nievah to the pull request | Its own security review | A comment carrying `<!-- agent-skills:chargate-security-review -->`. Nievah ignores comments with this marker, so quoting Chargate's marker back doesn't loop. |
| Nievah, reading the repository | Does Chargate run here? | Any workflow line matching `uses: <owner>/chargate@<ref>` in `.github/workflows/`. |

Both markers are constants in `src/chargate/github_comment.py` (`SUMMARY_MARKER`,
`FINDING_MARKER`). Chargate itself depends on them: it finds and edits its earlier summary
by the first, and deletes its earlier inline comments by the second.

The author check is why it doesn't matter whether the comment comes from `Chargate[bot]` or
`github-actions[bot]`: both are bots. A person pasting the marker into a comment triggers
nothing. Nievah's operator can narrow this to named bot logins.

## What Nievah does with it

- **Post-gate security review.** When the operator has turned post-gate reviews on, a
  Chargate summary comment queues a review that reads
  Chargate's findings instead of repeating them. Where no workflow runs Chargate, Nievah
  reviews security on its own.
- **Stale findings aren't work.** Chargate's inline comments describe the one commit it
  scanned. Nievah's triage drops an open thread carrying `<!-- chargate:finding -->` that was
  written against a commit other than the current head. Give the Chargate workflow
  `concurrency: cancel-in-progress` so a superseded run can't post those in the first place.
- **Issues from findings.** An issue Ponvara files carries the `ponvara` label and a
  `<!-- ponvara:sla=YYYY-MM-DD -->` marker. Nievah reads the date from it and escalates a pull
  request that closes such an issue by that deadline.

## How to wire it

Nothing to configure on Chargate's side beyond leaving `pr_comment` on (the default) and
`pr_comment_mode` at `summary` or `both`, so the summary comment exists. With
`pr_comment: 'false'` Nievah never hears that the gate finished.

## When one side is missing or fails

- **No Nievah.** The comments are for people too; nothing changes.
- **No Chargate on the repository.** Nievah's review covers security itself.
- **The comment post fails.** Chargate logs it and keeps its verdict. Nievah gets no signal
  for that run, and the check result is still on the pull request.
