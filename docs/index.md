# Chargate

<!-- sources: action.yml, src/chargate/cli.py, src/chargate/report.py -->

Turn on a security scanner in an existing repository and it reports hundreds of old
findings. Block pull requests on all of them and nobody can merge; ignore them and you miss
the new one a pull request just added. Chargate blocks a pull request only on the findings
that pull request introduced, and still ships every finding to your security tooling.

## Who it's for

Chargate is a GitHub Action for teams that want a security and lint check on every pull
request without first paying down years of existing findings. You reach for it when a
scanner is too noisy to make required, or when you want one check that covers secrets,
dependencies, infrastructure as code, Dockerfiles and shell scripts at once.

[MegaLinter](https://megalinter.io) does the scanning. Chargate decides what blocks:
it compares each finding with the lines your pull request changed, against the
merge-base (the commit your branch split from). A finding on a line you added or changed
is **net-new** and can block. Anything else is **pre-existing** and never blocks.

What it doesn't do: run tests or measure coverage (that's
[Brimyr](integrations/brimyr.md)), scan a built container image or a running site
(that's [Diatreme](integrations/diatreme.md) and [Draventis](integrations/draventis.md)),
fix findings for you, or make itself a required check (that's
[Caldrith](integrations/caldrith.md)). The [glossary](glossary.md) defines every term
these pages use.

## A 60-second example

Add this workflow to a repository:

```yaml
# .github/workflows/security.yml
name: Security
on: [pull_request]

permissions:
  contents: read           # checkout
  pull-requests: write     # PR comments

jobs:
  chargate:
    runs-on: ubuntu-latest
    steps:
      - uses: magmamoose/chargate@v2
```

Open a pull request. The `chargate` job runs MegaLinter's `security` image over the
repository (about 15 minutes on a GitHub-hosted runner), then:

- the check passes or fails on net-new findings only;
- one summary comment appears on the pull request, headed
  `Chargate: Security Assurance`, with a table of net-new, pre-existing and total counts;
- each net-new finding on a changed line gets an inline review comment;
- the job summary repeats the counts, and the full SARIF report is attached to the run as
  the `chargate-sarif` artifact.

Say the repository already had one finding in `app.py`, and your pull request adds a second
one on line 3. The job log reads:

```text
chargate: net-new 1 / 2 total (1 pre-existing, never blocking)
chargate: BLOCKING 1 net-new finding(s) (fail_on=any):
  - high [<rule id>] app.py:3 (added-line)
```

The pre-existing finding is counted and shipped, and it doesn't block. By default any
net-new finding blocks; set `fail_on: high` to block only on high and critical ones.

## Where to go next

- [Quickstart](getting-started/quickstart.md): add the gate, open a pull request, and
  confirm it works, step by step.
- Common tasks: [post comments as `Chargate[bot]`](guides/pr-comments.md),
  [ship findings to DefectDojo and Dependency-Track](guides/sinks.md),
  [tune which linters run](guides/megalinter.md), and
  [run on self-hosted or arm64 runners](guides/self-hosted-runners.md).
- Reference: every [action input and output](action-reference.md), every
  [CLI command](cli.md), and the [output contract](consuming-output.md) other tools read.
- How it works: [net-new gating](net-new.md) and the [architecture](architecture.md).
- [Integrations](integrations/index.md): how Chargate fits with the other Magma Moose tools.

Chargate is Apache 2.0 licensed. The source is at
[MagmaMoose/chargate](https://github.com/MagmaMoose/chargate).
