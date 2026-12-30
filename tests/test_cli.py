"""End-to-end tests for the CLI (chargate.cli) against a real repository."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from chargate.cli import main
from chargate.gate import EXIT_BLOCKED, EXIT_ERROR, EXIT_OK
from chargate.sarif.counts import COUNTS_SCHEMA_VERSION

pytestmark = pytest.mark.skipif(
    subprocess.run(["git", "--version"], capture_output=True).returncode != 0,
    reason="git is not available",
)


def _run(args: list[str], cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)


def _rev(cwd: Path) -> str:
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=cwd, capture_output=True, text=True, check=True
    ).stdout.strip()


@pytest.fixture
def pr_repo(tmp_path: Path, make_sarif, make_result):
    """A repo whose head adds line 4 to app.py; returns (repo, base, head, sarif_path).

    The SARIF has two pre-existing findings (lines 1-2) and one net-new (line 4).
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    _run(["init", "-q", "-b", "main"], repo)
    _run(["config", "user.email", "t@e.com"], repo)
    _run(["config", "user.name", "T"], repo)
    _run(["config", "commit.gpgsign", "false"], repo)

    (repo / "app.py").write_text("a = 1\nb = 2\nc = 3\n", encoding="utf-8")
    _run(["add", "-A"], repo)
    _run(["commit", "-q", "-m", "base"], repo)
    base = _rev(repo)

    (repo / "app.py").write_text("a = 1\nb = 2\nc = 3\nd = 4\n", encoding="utf-8")
    _run(["add", "-A"], repo)
    _run(["commit", "-q", "-m", "pr"], repo)
    head = _rev(repo)

    sarif = make_sarif(
        [
            make_result("app.py", 1, rule_id="pre-1", level="error"),
            make_result("app.py", 2, rule_id="pre-2", level="error"),
            make_result("app.py", 4, rule_id="net-new", level="error"),
        ]
    )
    sarif_path = tmp_path / "report.sarif"
    sarif_path.write_text(json.dumps(sarif), encoding="utf-8")
    return repo, base, head, sarif_path


def test_filter_sarif_blocks_on_net_new(pr_repo, capsys):
    repo, base, head, sarif_path = pr_repo
    code = main(
        [
            "filter-sarif",
            "--sarif",
            str(sarif_path),
            "--base",
            base,
            "--head",
            head,
            "--repo",
            str(repo),
        ]
    )
    assert code == EXIT_BLOCKED
    err = capsys.readouterr().err
    assert "net-new 1 / 3 total" in err
    assert "net-new" in err  # the rule id of the blocking finding


def test_filter_sarif_writes_filtered_and_counts(pr_repo, tmp_path: Path):
    repo, base, head, sarif_path = pr_repo
    out = tmp_path / "filtered.sarif"
    counts = tmp_path / "counts.json"
    main(
        [
            "filter-sarif",
            "--sarif",
            str(sarif_path),
            "--base",
            base,
            "--head",
            head,
            "--repo",
            str(repo),
            "--out",
            str(out),
            "--counts-json",
            str(counts),
            "--quiet",
        ]
    )
    filtered = json.loads(out.read_text(encoding="utf-8"))
    kept = filtered["runs"][0]["results"]
    assert len(kept) == 1 and kept[0]["ruleId"] == "net-new"

    data = json.loads(counts.read_text(encoding="utf-8"))
    assert data["net_new_count"] == 1
    assert data["total_count"] == 3
    assert data["pre_existing_count"] == 2


def test_counts_json_carries_the_schema_version(pr_repo, tmp_path: Path):
    # The counts document is a public interface across a process boundary — brimyr's
    # quality gate reads it and hard-fails on a version it does not know (brimyr#33).
    # Dropping this key would make every consumer refuse to gate, so it is asserted.
    repo, base, head, sarif_path = pr_repo
    counts = tmp_path / "counts.json"
    main(
        [
            "filter-sarif",
            "--sarif",
            str(sarif_path),
            "--base",
            base,
            "--head",
            head,
            "--repo",
            str(repo),
            "--counts-json",
            str(counts),
            "--quiet",
        ]
    )
    data = json.loads(counts.read_text(encoding="utf-8"))
    assert data["schema_version"] == COUNTS_SCHEMA_VERSION
    # Consumers gate on the per-LEVEL breakdown (quality linters emit no
    # security-severity, so the band map is empty on a quality scan). Every net-new
    # result contributes exactly one level, so these two are the same number twice.
    assert sum(data["per_level_net_new"].values()) == data["net_new_count"]


def test_no_gate_exits_zero_but_still_reports(pr_repo):
    repo, base, head, sarif_path = pr_repo
    code = main(
        [
            "filter-sarif",
            "--sarif",
            str(sarif_path),
            "--base",
            base,
            "--head",
            head,
            "--repo",
            str(repo),
            "--no-gate",
        ]
    )
    assert code == EXIT_OK


def test_fail_on_none_passes(pr_repo):
    repo, base, head, sarif_path = pr_repo
    code = main(
        [
            "filter-sarif",
            "--sarif",
            str(sarif_path),
            "--base",
            base,
            "--head",
            head,
            "--repo",
            str(repo),
            "--fail-on",
            "none",
        ]
    )
    assert code == EXIT_OK


def test_missing_merge_base_returns_error_exit(tmp_path: Path, make_sarif, make_result):
    repo = tmp_path / "repo"
    repo.mkdir()
    _run(["init", "-q", "-b", "main"], repo)
    _run(["config", "user.email", "t@e.com"], repo)
    _run(["config", "user.name", "T"], repo)
    _run(["config", "commit.gpgsign", "false"], repo)
    (repo / "a.py").write_text("a = 1\n", encoding="utf-8")
    _run(["add", "-A"], repo)
    _run(["commit", "-q", "-m", "main"], repo)
    head = _rev(repo)
    _run(["checkout", "-q", "--orphan", "unrelated"], repo)
    (repo / "b.py").write_text("b = 2\n", encoding="utf-8")
    _run(["add", "-A"], repo)
    _run(["commit", "-q", "-m", "orphan"], repo)
    orphan = _rev(repo)

    sarif_path = tmp_path / "r.sarif"
    sarif_path.write_text(json.dumps(make_sarif([make_result("a.py", 1)])), encoding="utf-8")

    code = main(
        [
            "filter-sarif",
            "--sarif",
            str(sarif_path),
            "--base",
            head,
            "--head",
            orphan,
            "--repo",
            str(repo),
        ]
    )
    assert code == EXIT_ERROR


def test_missing_sarif_file_errors(tmp_path: Path):
    with pytest.raises(SystemExit) as exc:
        main(
            [
                "filter-sarif",
                "--sarif",
                str(tmp_path / "nope.sarif"),
                "--base",
                "x",
                "--head",
                "y",
                "--repo",
                str(tmp_path),
            ]
        )
    assert exc.value.code == EXIT_ERROR


def test_version_command(capsys):
    assert main(["version"]) == EXIT_OK
    assert capsys.readouterr().out.strip()


# ── chargate ci (using --sarif to skip the Docker MegaLinter run) ────────────


def test_ci_pr_mode_gates_and_ships_full_sarif(pr_repo, tmp_path: Path):
    repo, base, head, sarif_path = pr_repo
    full_out = tmp_path / "full.sarif"
    filtered_out = tmp_path / "net-new.sarif"
    counts = tmp_path / "counts.json"
    code = main(
        [
            "ci",
            "--mode",
            "pr",
            "--sarif",
            str(sarif_path),
            "--base",
            base,
            "--head",
            head,
            "--repo",
            str(repo),
            "--sarif-out",
            str(full_out),
            "--filtered-out",
            str(filtered_out),
            "--counts-json",
            str(counts),
            "--quiet",
        ]
    )
    assert code == EXIT_BLOCKED
    # Full SARIF shipped with ALL findings; filtered has only the net-new one.
    assert len(json.loads(full_out.read_text())["runs"][0]["results"]) == 3
    assert len(json.loads(filtered_out.read_text())["runs"][0]["results"]) == 1
    assert json.loads(counts.read_text())["net_new_count"] == 1


def test_ci_baseline_mode_never_gates(pr_repo, tmp_path: Path):
    repo, _base, _head, sarif_path = pr_repo
    counts = tmp_path / "counts.json"
    code = main(
        [
            "ci",
            "--mode",
            "baseline",
            "--sarif",
            str(sarif_path),
            "--repo",
            str(repo),
            "--counts-json",
            str(counts),
            "--quiet",
        ]
    )
    assert code == EXIT_OK
    data = json.loads(counts.read_text())
    assert data["net_new_count"] == 0  # baseline gates nothing
    assert data["total_count"] == 3  # but the full picture is still counted


def test_ci_pr_mode_requires_base(pr_repo):
    repo, _base, _head, sarif_path = pr_repo
    code = main(["ci", "--mode", "pr", "--sarif", str(sarif_path), "--repo", str(repo), "--quiet"])
    assert code == EXIT_ERROR


def test_ci_defectdojo_skipped_without_token(pr_repo, capsys, monkeypatch):
    repo, base, head, sarif_path = pr_repo
    monkeypatch.delenv("DEFECTDOJO_TOKEN", raising=False)
    code = main(
        [
            "ci",
            "--mode",
            "pr",
            "--sarif",
            str(sarif_path),
            "--base",
            base,
            "--head",
            head,
            "--repo",
            str(repo),
            "--defectdojo-url",
            "https://dd.example.com",
        ]
    )
    # DD skipped (no token) must NOT change the gate outcome.
    assert code == EXIT_BLOCKED
    assert "skipped (no token" in capsys.readouterr().err


def test_ci_dependency_track_skipped_without_key(pr_repo, capsys, monkeypatch):
    repo, base, head, sarif_path = pr_repo
    monkeypatch.delenv("DEPENDENCYTRACK_API_KEY", raising=False)
    code = main(
        [
            "ci",
            "--mode",
            "pr",
            "--sarif",
            str(sarif_path),
            "--base",
            base,
            "--head",
            head,
            "--repo",
            str(repo),
            "--dependency-track-url",
            "https://dtrack.example.com",
            "--dt-project-name",
            "p",
            "--bom",
            str(sarif_path),  # any existing file; skip happens before reading it
        ]
    )
    # DT skipped (no API key) must NOT change the gate outcome.
    assert code == EXIT_BLOCKED
    assert "skipped (no API key" in capsys.readouterr().err


def test_ci_dependency_track_skipped_without_project(pr_repo, capsys, monkeypatch):
    repo, base, head, sarif_path = pr_repo
    monkeypatch.setenv("DEPENDENCYTRACK_API_KEY", "key")
    code = main(
        ["ci", "--mode", "pr", "--sarif", str(sarif_path), "--base", base, "--head", head,
         "--repo", str(repo), "--dependency-track-url", "https://dtrack.example.com"]
    )  # fmt: skip
    assert code == EXIT_BLOCKED
    assert "need --dt-project-uuid or --dt-project-name" in capsys.readouterr().err


def test_ci_dependency_track_link_only_without_bom(pr_repo, capsys, monkeypatch):
    # No --bom (the PR path): resolve the project link without uploading.
    repo, base, head, sarif_path = pr_repo
    monkeypatch.setenv("DEPENDENCYTRACK_API_KEY", "key")
    monkeypatch.setattr(
        "chargate.dependencytrack.resolve_project_link",
        lambda config, **kw: ("https://dt.example.com/projects/u-1", None),
    )
    code = main(
        ["ci", "--mode", "pr", "--sarif", str(sarif_path), "--base", base, "--head", head,
         "--repo", str(repo), "--dependency-track-url", "https://dt.example.com",
         "--dt-project-name", "org/repo"]
    )  # fmt: skip
    assert code == EXIT_BLOCKED  # link-only never affects the gate
    assert "Dependency-Track: linked" in capsys.readouterr().err


def _ci_pr_comment_args(repo, base, head, sarif_path, *extra: str) -> list[str]:
    return [
        "ci", "--mode", "pr",
        "--sarif", str(sarif_path),
        "--base", base, "--head", head, "--repo", str(repo),
        "--pr-comment", *extra,
    ]  # fmt: skip


def test_ci_pr_comment_skipped_without_token(pr_repo, capsys, monkeypatch):
    repo, base, head, sarif_path = pr_repo
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    code = main(
        _ci_pr_comment_args(repo, base, head, sarif_path, "--pr-number", "7", "--repo-slug", "o/r")
    )
    assert code == EXIT_BLOCKED  # PR-comment skip must NOT change the gate
    assert "skipped (no token" in capsys.readouterr().err


def test_ci_pr_comment_skipped_without_pr_number(pr_repo, capsys, monkeypatch):
    repo, base, head, sarif_path = pr_repo
    monkeypatch.setenv("GITHUB_TOKEN", "tok")
    code = main(_ci_pr_comment_args(repo, base, head, sarif_path, "--repo-slug", "o/r"))
    assert code == EXIT_BLOCKED
    assert "need --pr-number" in capsys.readouterr().err


def test_ci_pr_comment_posts_summary_and_inline(pr_repo, capsys, monkeypatch):
    repo, base, head, sarif_path = pr_repo
    monkeypatch.setenv("GITHUB_TOKEN", "tok")

    captured: dict = {}

    def _fake_post(config, *, summary_body=None, inline_comments=None):
        captured["config"] = config
        captured["summary_body"] = summary_body
        captured["inline_comments"] = inline_comments
        from chargate.github_comment import GitHubCommentResult

        return GitHubCommentResult(ok=True, message="summary created, 1 inline comment(s)")

    monkeypatch.setattr("chargate.github_comment.post_pr_feedback", _fake_post)

    code = main(
        _ci_pr_comment_args(repo, base, head, sarif_path, "--pr-number", "7", "--repo-slug", "o/r")
    )
    assert code == EXIT_BLOCKED  # the one net-new finding still gates
    assert "PR comments: summary created" in capsys.readouterr().err

    # Wiring: slug/pr/head-SHA flowed into the config; the head was resolved to a SHA.
    assert captured["config"].repo_slug == "o/r"
    assert captured["config"].pr_number == 7
    assert captured["config"].commit_id == head
    # The summary lists net-new; the one added line (4) becomes an inline comment.
    from chargate.github_comment import SUMMARY_MARKER

    assert SUMMARY_MARKER in captured["summary_body"]
    assert [c.line for c in captured["inline_comments"]] == [4]
    assert captured["inline_comments"][0].path == "app.py"


def test_ci_pr_comment_not_attempted_in_baseline_mode(pr_repo, capsys, monkeypatch):
    repo, _base, _head, sarif_path = pr_repo
    monkeypatch.setenv("GITHUB_TOKEN", "tok")
    called = {"n": 0}
    monkeypatch.setattr(
        "chargate.github_comment.post_pr_feedback",
        lambda *a, **k: called.__setitem__("n", called["n"] + 1),
    )
    main(["ci", "--mode", "baseline", "--sarif", str(sarif_path), "--repo", str(repo),
          "--pr-comment", "--pr-number", "7", "--repo-slug", "o/r"])  # fmt: skip
    assert called["n"] == 0  # baseline never comments


# ── chargate ci --incremental (MegaLinter whole-repo vs changed-files) ───────


def _capture_ml_config(monkeypatch, sarif_path: Path) -> dict:
    """Stub the Docker MegaLinter run, capturing the config it was handed."""
    from chargate import megalinter as ml

    captured: dict = {}

    def fake_run(config, *, runner=None):
        captured["config"] = config
        return ml.MegaLinterRun(returncode=0, command=("docker",), sarif_path=sarif_path)

    monkeypatch.setattr(ml, "run", fake_run)
    monkeypatch.setattr(ml, "locate_sarif", lambda config: sarif_path)
    return captured


def test_ci_incremental_disables_whole_repo_scan_on_pr(pr_repo, monkeypatch):
    repo, base, head, sarif_path = pr_repo
    captured = _capture_ml_config(monkeypatch, sarif_path)
    main(["ci", "--mode", "pr", "--base", base, "--head", head, "--repo", str(repo),
          "--incremental", "--default-branch", "main", "--quiet"])  # fmt: skip
    assert captured["config"].validate_all_codebase is False
    assert captured["config"].extra_env.get("DEFAULT_BRANCH") == "main"


def test_ci_defaults_to_whole_repo_scan_on_pr(pr_repo, monkeypatch):
    repo, base, head, sarif_path = pr_repo
    captured = _capture_ml_config(monkeypatch, sarif_path)
    main(["ci", "--mode", "pr", "--base", base, "--head", head, "--repo", str(repo),
          "--quiet"])  # fmt: skip
    assert captured["config"].validate_all_codebase is True


def test_ci_incremental_ignored_in_baseline_mode(pr_repo, monkeypatch):
    # Baseline (push) must always scan the whole repo even if --incremental is set.
    repo, _base, _head, sarif_path = pr_repo
    captured = _capture_ml_config(monkeypatch, sarif_path)
    main(["ci", "--mode", "baseline", "--repo", str(repo), "--incremental", "--quiet"])
    assert captured["config"].validate_all_codebase is True


def test_ci_defaults_to_the_ghcr_flavor_image(pr_repo, monkeypatch):
    # The headline fix: Docker Hub is frozen at v9.4.0, so a docker.io default cannot
    # reach any current MegaLinter at all.
    repo, base, head, sarif_path = pr_repo
    captured = _capture_ml_config(monkeypatch, sarif_path)
    main(["ci", "--mode", "pr", "--base", base, "--head", head, "--repo", str(repo),
          "--flavor", "security", "--quiet"])  # fmt: skip
    assert captured["config"].image() == "ghcr.io/oxsecurity/megalinter-security:v10.0.0"


def test_ci_megalinter_image_flag_overrides_everything(pr_repo, monkeypatch):
    repo, base, head, sarif_path = pr_repo
    captured = _capture_ml_config(monkeypatch, sarif_path)
    main(["ci", "--mode", "pr", "--base", base, "--head", head, "--repo", str(repo),
          "--flavor", "security", "--megalinter-registry", "registry.internal",
          "--megalinter-image", "registry.internal/acme/megalinter-custom-flavor:2026.1",
          "--quiet"])  # fmt: skip
    config = captured["config"]
    assert config.image() == "registry.internal/acme/megalinter-custom-flavor:2026.1"


def test_ci_registry_and_tag_fall_back_to_env(pr_repo, monkeypatch):
    # A self-hosted fleet redirects every repo at an internal mirror with two env vars
    # on the runner, without editing any workflow — which only works because the
    # action appends these flags conditionally.
    repo, base, head, sarif_path = pr_repo
    captured = _capture_ml_config(monkeypatch, sarif_path)
    monkeypatch.setenv("CHARGATE_MEGALINTER_REGISTRY", "mirror.internal:5000")
    monkeypatch.setenv("CHARGATE_MEGALINTER_NAMESPACE", "proxy/oxsecurity")
    monkeypatch.setenv("CHARGATE_MEGALINTER_TAG", "v10")
    main(["ci", "--mode", "pr", "--base", base, "--head", head, "--repo", str(repo),
          "--flavor", "security", "--quiet"])  # fmt: skip
    assert captured["config"].image() == (
        "mirror.internal:5000/proxy/oxsecurity/megalinter-security:v10"
    )


def test_ci_explicit_flag_beats_the_env_default(pr_repo, monkeypatch):
    repo, base, head, sarif_path = pr_repo
    captured = _capture_ml_config(monkeypatch, sarif_path)
    monkeypatch.setenv("CHARGATE_MEGALINTER_REGISTRY", "mirror.internal:5000")
    main(["ci", "--mode", "pr", "--base", base, "--head", head, "--repo", str(repo),
          "--megalinter-registry", "ghcr.io", "--quiet"])  # fmt: skip
    assert captured["config"].image().split("/")[0] == "ghcr.io"


def test_ci_cache_exclude_reads_the_env_and_warns_about_a_typo(pr_repo, monkeypatch, capsys):
    repo, base, head, sarif_path = pr_repo
    captured = _capture_ml_config(monkeypatch, sarif_path)
    monkeypatch.setenv("CHARGATE_CACHE_EXCLUDE", "repository_grype, REPOSITORY_GRIPE,")
    main(["ci", "--mode", "pr", "--base", base, "--head", head, "--repo", str(repo),
          "--quiet"])  # fmt: skip
    assert captured["config"].cache_exclude == ("REPOSITORY_GRYPE", "REPOSITORY_GRIPE")
    err = capsys.readouterr().err
    assert "unknown linter: REPOSITORY_GRIPE" in err
    assert "unknown linter: REPOSITORY_GRYPE" not in err


def test_ci_registry_fallback_is_on_by_default(pr_repo, monkeypatch):
    from chargate import megalinter as ml

    repo, base, head, sarif_path = pr_repo
    captured = _capture_ml_config(monkeypatch, sarif_path)
    main(["ci", "--mode", "pr", "--base", base, "--head", head, "--repo", str(repo),
          "--quiet"])  # fmt: skip
    assert captured["config"].registry_fallback is True
    assert captured["config"].pull_timeout == ml.DEFAULT_PULL_TIMEOUT


def test_ci_registry_fallback_and_pull_timeout_fall_back_to_env(pr_repo, monkeypatch):
    # A fleet that must never pull from the public registry opts out on the runner.
    repo, base, head, sarif_path = pr_repo
    captured = _capture_ml_config(monkeypatch, sarif_path)
    monkeypatch.setenv("CHARGATE_MEGALINTER_REGISTRY_FALLBACK", "FALSE")
    monkeypatch.setenv("CHARGATE_MEGALINTER_PULL_TIMEOUT", "60")
    main(["ci", "--mode", "pr", "--base", base, "--head", head, "--repo", str(repo),
          "--quiet"])  # fmt: skip
    assert captured["config"].registry_fallback is False
    assert captured["config"].pull_timeout == 60


def test_ci_rejects_a_registry_fallback_value_it_cannot_read(pr_repo, capsys, monkeypatch):
    # Either guess is wrong for someone: one pulls from a registry the operator forbade,
    # the other blocks CI on a mirror outage. So neither is taken.
    repo, base, head, sarif_path = pr_repo
    captured = _capture_ml_config(monkeypatch, sarif_path)
    monkeypatch.setenv("CHARGATE_MEGALINTER_REGISTRY_FALLBACK", "off-please")
    code = main(["ci", "--mode", "pr", "--base", base, "--head", head, "--repo", str(repo),
                 "--quiet"])  # fmt: skip
    assert code == EXIT_ERROR
    assert "CHARGATE_MEGALINTER_REGISTRY_FALLBACK" in capsys.readouterr().err
    assert "config" not in captured


def test_ci_rejects_a_pull_timeout_below_one_second(pr_repo, capsys, monkeypatch):
    repo, base, head, sarif_path = pr_repo
    captured = _capture_ml_config(monkeypatch, sarif_path)
    code = main(["ci", "--mode", "pr", "--base", base, "--head", head, "--repo", str(repo),
                 "--megalinter-pull-timeout", "0", "--quiet"])  # fmt: skip
    assert code == EXIT_ERROR
    assert "--megalinter-pull-timeout" in capsys.readouterr().err
    assert "config" not in captured


def test_ci_passes_arch_strategy_and_standalone_linters_through(pr_repo, monkeypatch):
    repo, base, head, sarif_path = pr_repo
    captured = _capture_ml_config(monkeypatch, sarif_path)
    main(["ci", "--mode", "pr", "--base", base, "--head", head, "--repo", str(repo),
          "--arch-strategy", "standalone", "--standalone-linter", "PYTHON_BANDIT",
          "--standalone-linter", "REPOSITORY_TRIVY", "--docker-platform", "linux/amd64",
          "--jobs", "2", "--quiet"])  # fmt: skip
    config = captured["config"]
    assert config.strategy == "standalone"
    assert config.standalone_linters == ("PYTHON_BANDIT", "REPOSITORY_TRIVY")
    assert config.platform == "linux/amd64"
    assert config.jobs == 2


def test_ci_arch_guard_reports_a_clean_actionable_error(pr_repo, capsys, monkeypatch):
    # Replaces Docker's `exec /bin/bash: exec format error` with something that names
    # the architecture and every way out.
    repo, base, head, _sarif_path = pr_repo
    from chargate import megalinter as ml

    def boom(config, *, runner=None):
        image = "ghcr.io/oxsecurity/megalinter-security:v10.0.0"
        raise ml.MegaLinterError(ml.ARM64_HELP.format(image=image, arch="arm64"))

    monkeypatch.setattr(ml, "run", boom)
    code = main(["ci", "--mode", "pr", "--base", base, "--head", head, "--repo", str(repo),
                 "--quiet"])  # fmt: skip
    assert code == EXIT_ERROR
    err = capsys.readouterr().err
    assert "arm64" in err
    assert "arch_strategy: standalone" in err


def test_ci_standalone_run_reports_the_reduced_scan(pr_repo, capsys, monkeypatch):
    repo, base, head, sarif_path = pr_repo
    from chargate import megalinter as ml

    def fake_run(config, *, runner=None):
        return ml.MegaLinterRun(
            returncode=0,
            command=("docker",),
            sarif_path=sarif_path,
            strategy="standalone",
            arch="arm64",
            linters_run=("REPOSITORY_TRIVY",),
            linters_skipped=(("COPYPASTE_JSCPD", "upstream image is linux/amd64 only"),),
        )

    monkeypatch.setattr(ml, "run", fake_run)
    monkeypatch.setattr(ml, "locate_sarif", lambda config: sarif_path)
    main(["ci", "--mode", "pr", "--base", base, "--head", head, "--repo", str(repo)])
    err = capsys.readouterr().err
    assert "arm64 runner — ran 1 MegaLinter standalone linter image(s)" in err
    assert "skipped COPYPASTE_JSCPD" in err


@pytest.mark.parametrize("extra_args", [["--strict"], []], ids=["strict", "default"])
def test_ci_empty_sarif_is_reported_as_a_scan_failure(
    pr_repo, capsys, monkeypatch, tmp_path: Path, extra_args
):
    # The shape the relative-REPORT_OUTPUT_FOLDER bug took: a well-formed document that
    # had scanned nothing, so the gate passed everything.
    #
    # It must fail WITHOUT --strict too. strict defaults to false, so gating this on it
    # would leave every consumer of the org-wide required check green on an empty
    # report — the bug itself, reintroduced as the fix for the bug.
    repo, base, head, _sarif_path = pr_repo
    empty = tmp_path / "empty.sarif"
    empty.write_text(json.dumps({"version": "2.1.0", "runs": []}), encoding="utf-8")
    from chargate import megalinter as ml

    monkeypatch.setattr(
        ml,
        "run",
        lambda config, *, runner=None: ml.MegaLinterRun(0, ("docker",), empty),
    )
    monkeypatch.setattr(ml, "locate_sarif", lambda config: empty)
    code = main(["ci", "--mode", "pr", "--base", base, "--head", head, "--repo", str(repo),
                 "--quiet", *extra_args])  # fmt: skip
    assert code == EXIT_ERROR
    assert "contains no runs" in capsys.readouterr().err


def test_ci_megalinter_tool_error_still_only_fails_under_strict(
    pr_repo, capsys, monkeypatch, tmp_path: Path
):
    # The other half of the split: a non-zero MegaLinter exit with a real SARIF is a
    # tool error, and whether that gates stays the caller's call via --strict.
    repo, base, head, sarif_path = pr_repo
    from chargate import megalinter as ml

    monkeypatch.setattr(
        ml,
        "run",
        lambda config, *, runner=None: ml.MegaLinterRun(2, ("docker",), sarif_path),
    )
    monkeypatch.setattr(ml, "locate_sarif", lambda config: sarif_path)
    argv = ["ci", "--mode", "pr", "--base", base, "--head", head, "--repo", str(repo), "--quiet"]
    assert main([*argv, "--strict"]) == EXIT_ERROR
    assert "did not complete cleanly" in capsys.readouterr().err
    assert main(argv) != EXIT_ERROR


def test_local_no_staged_files_passes(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _run(["init", "-q", "-b", "main"], repo)
    _run(["config", "user.email", "t@e.com"], repo)
    _run(["config", "user.name", "T"], repo)
    assert main(["local", "--repo", str(repo), "--quiet"]) == EXIT_OK


# ── SOPS-encrypted secret false positives (end-to-end, reads the working tree) ─

_ENC_VALUE = "ENC[AES256_GCM,data:VoEcCA==,iv:Zf9wZ0k=,tag:J803kKv==,type:str]"


@pytest.fixture
def sops_repo(tmp_path: Path, make_sarif, make_result):
    """A repo whose head adds one SOPS-encrypted secret and one plaintext secret.

    A gitleaks-flavored SARIF flags both added lines (2 and 3); only the plaintext
    one should survive as net-new. Returns (repo, base, head, sarif_path).
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    _run(["init", "-q", "-b", "main"], repo)
    _run(["config", "user.email", "t@e.com"], repo)
    _run(["config", "user.name", "T"], repo)
    _run(["config", "commit.gpgsign", "false"], repo)

    (repo / "secret.yaml").write_text("stringData:\n", encoding="utf-8")
    _run(["add", "-A"], repo)
    _run(["commit", "-q", "-m", "base"], repo)
    base = _rev(repo)

    (repo / "secret.yaml").write_text(
        f"stringData:\n    DB_PASS: {_ENC_VALUE}\n    PLAINTEXT: super-secret-value-123\n",
        encoding="utf-8",
    )
    _run(["add", "-A"], repo)
    _run(["commit", "-q", "-m", "pr"], repo)
    head = _rev(repo)

    sarif = make_sarif(
        [
            make_result("secret.yaml", 2, rule_id="generic-api-key", level="error"),  # encrypted
            make_result("secret.yaml", 3, rule_id="generic-api-key", level="error"),  # plaintext
        ],
        tool_name="gitleaks",
    )
    sarif_path = tmp_path / "report.sarif"
    sarif_path.write_text(json.dumps(sarif), encoding="utf-8")
    return repo, base, head, sarif_path


def test_filter_sarif_ignores_sops_encrypted_secret(sops_repo, tmp_path: Path, capsys):
    repo, base, head, sarif_path = sops_repo
    counts = tmp_path / "counts.json"
    code = main(
        [
            "filter-sarif",
            "--sarif",
            str(sarif_path),
            "--base",
            base,
            "--head",
            head,
            "--repo",
            str(repo),
            "--counts-json",
            str(counts),
        ]
    )
    # The plaintext secret still gates; the encrypted one is dropped as a false positive.
    assert code == EXIT_BLOCKED
    data = json.loads(counts.read_text(encoding="utf-8"))
    assert data["net_new_count"] == 1
    assert data["sops_ignored_count"] == 1
    assert "SOPS-encrypted secret finding(s) ignored" in capsys.readouterr().err


def test_filter_sarif_no_sops_ignore_flag_gates_on_encrypted(sops_repo, tmp_path: Path):
    repo, base, head, sarif_path = sops_repo
    counts = tmp_path / "counts.json"
    code = main(
        [
            "filter-sarif",
            "--sarif",
            str(sarif_path),
            "--base",
            base,
            "--head",
            head,
            "--repo",
            str(repo),
            "--no-sops-ignore",
            "--counts-json",
            str(counts),
            "--quiet",
        ]
    )
    # With the escape hatch, both findings gate and nothing is dropped as SOPS.
    assert code == EXIT_BLOCKED
    data = json.loads(counts.read_text(encoding="utf-8"))
    assert data["net_new_count"] == 2
    assert data["sops_ignored_count"] == 0


def test_build_sops_index_reads_only_secret_finding_files(tmp_path: Path, make_sarif, make_result):
    from chargate.cli import _build_sops_index
    from chargate.sarif.filter import FilterPolicy

    (tmp_path / "secret.yaml").write_text(
        f"a:\n    K: {_ENC_VALUE}\n    P: plaintext\n", encoding="utf-8"
    )
    secret_sarif = make_sarif(
        [make_result("secret.yaml", 2, rule_id="generic-api-key")], tool_name="gitleaks"
    )
    index = _build_sops_index(str(tmp_path), secret_sarif, FilterPolicy())
    assert index.is_encrypted("secret.yaml", 2)  # the ENC line
    assert not index.is_encrypted("secret.yaml", 3)  # the plaintext line

    # A non-secret finding's file is never scanned; and the feature can be turned off.
    lint_sarif = make_sarif(
        [make_result("secret.yaml", 2, rule_id="line-length")], tool_name="yamllint"
    )
    assert not _build_sops_index(str(tmp_path), lint_sarif, FilterPolicy())
    assert not _build_sops_index(
        str(tmp_path), secret_sarif, FilterPolicy(ignore_sops_encrypted=False)
    )


# ── chargate sbom ────────────────────────────────────────────────────────────
# The push-time BOM path standing alone, for consumers whose gate runs on
# pull_request only. Its exit policy is the inverse of the sink-on-a-gate rule and
# that inversion is the point: a MISCONFIGURED sink fails here (the job has no other
# purpose, and quietly succeeding is what hid an org's worth of missing projects),
# while a Dependency-Track OUTAGE stays non-fatal unless --strict.


@pytest.fixture
def bom_file(tmp_path: Path) -> Path:
    path = tmp_path / "sbom.cdx.json"
    path.write_text(
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}),
        encoding="utf-8",
    )
    return path


def _sbom_args(bom: Path, *extra: str) -> list[str]:
    return [
        "sbom",
        "--dependency-track-url", "https://dt.example.com",
        "--dt-project-name", "org/repo",
        "--bom", str(bom),
        *extra,
    ]  # fmt: skip


def _fake_upload(*, ok: bool, message: str, url: str | None = None):
    from chargate.dependencytrack import DependencyTrackResult

    def _upload(_config, _bom_path, **_kw):
        return DependencyTrackResult(
            ok=ok,
            endpoint="https://dt.example.com/api/v1/bom",
            status=200 if ok else 503,
            message=message,
            project_url=url,
        )

    return _upload


def test_sbom_uploads_and_reports_the_project_link(bom_file, capsys, monkeypatch):
    monkeypatch.setenv("DEPENDENCYTRACK_API_KEY", "key")
    monkeypatch.setattr(
        "chargate.dependencytrack.upload_bom",
        _fake_upload(ok=True, message="uploaded", url="https://dt.example.com/projects/u-1"),
    )
    assert main(_sbom_args(bom_file)) == EXIT_OK
    err = capsys.readouterr().err
    assert "Dependency-Track: uploaded" in err
    assert "https://dt.example.com/projects/u-1" in err


@pytest.mark.parametrize(
    ("extra_args", "drop_key", "expected"),
    [
        (["--dependency-track-url", ""], False, "needs --dependency-track-url"),
        (["--dt-project-name", ""], False, "needs --dt-project-uuid or --dt-project-name"),
        ([], True, "needs a Dependency-Track API key. Set the environment"),
    ],
)
def test_sbom_misconfiguration_is_fatal(
    bom_file, capsys, monkeypatch, extra_args, drop_key, expected
):
    # Every one of these is a deterministic, always-broken state. Skipping quietly
    # would make a typo'd variable name indistinguishable from "this sink is off" —
    # the exact failure that emptied Dependency-Track across the org.
    if drop_key:
        monkeypatch.delenv("DEPENDENCYTRACK_API_KEY", raising=False)
    else:
        monkeypatch.setenv("DEPENDENCYTRACK_API_KEY", "key")
    monkeypatch.setattr(
        "chargate.dependencytrack.upload_bom",
        _fake_upload(ok=True, message="uploaded"),
    )
    assert main(_sbom_args(bom_file, *extra_args)) == EXIT_ERROR
    assert expected in capsys.readouterr().err


def test_sbom_missing_bom_file_is_fatal(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("DEPENDENCYTRACK_API_KEY", "key")
    assert main(_sbom_args(tmp_path / "nope.json")) == EXIT_ERROR
    assert "BOM not found" in capsys.readouterr().err


def test_sbom_upload_failure_is_non_blocking_by_default(bom_file, capsys, monkeypatch):
    # A Dependency-Track that is merely down must not turn every repo's CI red.
    monkeypatch.setenv("DEPENDENCYTRACK_API_KEY", "key")
    monkeypatch.setattr(
        "chargate.dependencytrack.upload_bom",
        _fake_upload(ok=False, message="HTTP 503: unavailable"),
    )
    assert main(_sbom_args(bom_file)) == EXIT_OK
    err = capsys.readouterr().err
    assert "::warning::" in err
    assert "HTTP 503" in err


def test_sbom_upload_failure_is_fatal_under_strict(bom_file, capsys, monkeypatch):
    monkeypatch.setenv("DEPENDENCYTRACK_API_KEY", "key")
    monkeypatch.setattr(
        "chargate.dependencytrack.upload_bom",
        _fake_upload(ok=False, message="HTTP 503: unavailable"),
    )
    assert main(_sbom_args(bom_file, "--strict")) == EXIT_ERROR
    assert "HTTP 503" in capsys.readouterr().err


def test_sbom_writes_the_step_summary_and_output(bom_file, tmp_path, monkeypatch):
    summary = tmp_path / "summary.md"
    output = tmp_path / "output.txt"
    monkeypatch.setenv("DEPENDENCYTRACK_API_KEY", "key")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setattr(
        "chargate.dependencytrack.upload_bom",
        _fake_upload(ok=True, message="uploaded", url="https://dt.example.com/projects/u-1"),
    )
    assert main(_sbom_args(bom_file, "--quiet")) == EXIT_OK
    assert "https://dt.example.com/projects/u-1" in summary.read_text(encoding="utf-8")
    assert "dependency_track_url=https://dt.example.com/projects/u-1" in output.read_text(
        encoding="utf-8"
    )


def test_sbom_and_ci_parse_the_dependency_track_flags_identically():
    # Both subcommands address the same project on the same server, so they share one
    # flag definition (_add_dependency_track_args). Round-trip a full DT argv through
    # each and compare: a flag that drifted would point the two paths at different
    # projects for one repo, and the mismatch would only ever show up in production.
    from chargate.cli import build_parser

    dt_argv = [
        "--dependency-track-url", "https://dt.example.com",
        "--dt-api-key-env", "MY_KEY",
        "--bom", "sbom.cdx.json",
        "--dt-project-name", "org/repo",
        "--dt-project-version", "main",
        "--dt-project-uuid", "u-1",
        "--dt-no-auto-create",
        "--dt-parent-name", "org",
        "--dt-parent-version", "v1",
        "--dt-is-latest",
        "--dt-insecure",
    ]  # fmt: skip

    def _dt_namespace(*argv: str) -> dict[str, object]:
        parsed = vars(build_parser().parse_args([*argv, *dt_argv]))
        return {k: v for k, v in parsed.items() if k.startswith(("dt_", "dependency_track", "bom"))}

    assert _dt_namespace("sbom") == _dt_namespace("ci", "--sarif", "x.sarif")


def test_scan_note_names_linters_that_timed_out():
    from chargate import megalinter as ml
    from chargate.cli import _render_scan_note

    run = ml.MegaLinterRun(
        returncode=0,
        command=(),
        sarif_path=Path("x.sarif"),
        strategy="standalone",
        arch="arm64",
        linters_run=("REPOSITORY_GRYPE",),
        linters_timed_out=("REPOSITORY_GRYPE",),
    )
    note = _render_scan_note(run)
    assert note is not None
    assert "Timed out, so they reported nothing: `REPOSITORY_GRYPE`" in note
