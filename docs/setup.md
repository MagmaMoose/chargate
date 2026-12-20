# Setup and usage

<!-- sources: action.yml, .pre-commit-hooks.yaml -->

This page used to hold every setup task on one page. Each task now has its own page. The
headings below keep old links working and point to where the content lives now.

## 1. Composite action (recommended)

Add the gate to a repository and see it work:
[Quickstart](getting-started/quickstart.md). Every input and output:
[Action reference](action-reference.md).

## 2. pre-commit hook

The `chargate`, `actions-pin-sha` and `conventional-branch-name` hooks:
[Run Chargate locally](guides/local-hooks.md).

## Global hook install (all repos)

`chargate install-hooks`:
[Run Chargate locally](guides/local-hooks.md#install-the-hooks-for-every-repository).

## PR comments (GHAS-style)

The summary and inline comments, and how to post them as `Chargate[bot]`:
[Post comments as Chargate\[bot\]](guides/pr-comments.md).

## Sinks (DefectDojo & Dependency-Track)

[Ship findings to DefectDojo and Dependency-Track](guides/sinks.md), with
[DefectDojo](guides/sinks.md#send-the-full-sarif-to-defectdojo) and
[Dependency-Track](guides/sinks.md#send-the-bom-to-dependency-track) on the same page.

## MegaLinter configuration

Flavors, enabling and disabling linters, and `.mega-linter.yml`:
[Tune which linters run](guides/megalinter.md). Registry mirrors and arm64:
[Run on self-hosted and arm64 runners](guides/self-hosted-runners.md).

### The quality flavor

[The quality flavor](guides/megalinter.md#the-quality-flavor).

### Kubernetes manifests

[Kubernetes manifests](guides/megalinter.md#kubernetes-manifests).

## Troubleshooting

[Troubleshooting](troubleshooting.md), and the runner-specific problems in
[Run on self-hosted and arm64 runners](guides/self-hosted-runners.md).

## Migrating from v1

[Migrate from v1](guides/migrate-from-v1.md).

## Local development

Setting up a checkout, running the tests and building these docs:
[Contributing](contributing.md).
