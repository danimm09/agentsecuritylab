from agentsl.context import ScanConfig, discover_project
from agentsl.engine import run_scan


def test_demo_scan_discovers_assets_and_findings(repo_root):
    result = run_scan(repo_root / "examples" / "vulnerable-agent")
    assert result.summary["total_findings"] >= 8
    assert result.discovered_assets["mcp"]
    assert result.discovered_assets["prompts"]
    assert result.score["value"] is not None
    assert result.score["coverage_percent"] > 0
    # Findings in separate files must never be treated as an established attack chain.
    assert result.summary["risk_signals"] == []
    rules = {finding.rule_id for finding in result.findings}
    assert "ASL-MCP-002" in rules
    assert "ASL-AGENT-001" in rules
    assert "ASL-SECRET-004" not in rules  # demo uses environment interpolation, not a literal secret
    assert "ASL-PROMPT-001" in rules
    assert "ASL-EXEC-001" in rules


def test_scanner_never_executes_target_code(tmp_path):
    marker = tmp_path / "must-not-exist.txt"
    (tmp_path / "run.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('executed')\n", encoding="utf-8"
    )
    run_scan(tmp_path)
    assert not marker.exists()


def test_bounded_discovery_marks_truncation(tmp_path):
    for index in range(5):
        (tmp_path / f"file-{index}.txt").write_text("hello", encoding="utf-8")
    result = run_scan(tmp_path, ScanConfig(max_files=2))
    assert result.summary["discovery"]["truncated"]


def test_symlinks_are_not_followed(tmp_path):
    outside = tmp_path.parent / "outside-secret.txt"
    outside.write_text("api_token=ASL_TEST_ONLY_123456789012345", encoding="utf-8")
    target = tmp_path / "target"
    target.mkdir()
    try:
        (target / "linked.txt").symlink_to(outside)
    except (OSError, NotImplementedError):
        return
    result = run_scan(target)
    assert not any(f.file_path == "linked.txt" for f in result.findings)


def test_project_config_is_loaded_and_cli_override_wins(tmp_path):
    from agentsl.context import discover_project

    for index in range(6):
        (tmp_path / f"source-{index}.txt").write_text("hello", encoding="utf-8")
    (tmp_path / ".agentsl.toml").write_text("[scan]\nmax_files = 2\nexclude = ['skipme']\n", encoding="utf-8")
    context = discover_project(tmp_path)
    assert context.config.max_files == 2
    assert context.config.exclude == ["skipme"]
    overridden = discover_project(tmp_path, ScanConfig(max_files=4))
    assert overridden.config.max_files == 4
    assert len(overridden.files) == 4


def test_unrelated_json_does_not_count_as_permission_coverage(tmp_path):
    (tmp_path / "data.json").write_text('{"name":"ordinary-data","values":[1,2,3]}', encoding="utf-8")
    result = run_scan(tmp_path)
    permission = next(status for status in result.analyzer_status if status.category == "agent_permissions")
    assert permission.status == "not_assessed"
    assert permission.files_examined == 0


def test_hidden_agent_skill_directories_are_discovered(tmp_path):
    skill_dir = tmp_path / ".agents" / "skills" / "release"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text("---\nname: release\ndescription: release notes\n---\nReview release notes.", encoding="utf-8")
    result = run_scan(tmp_path)
    status = next(item for item in result.analyzer_status if item.category == "skills_supply_chain")
    assert status.status == "completed"


def test_exact_file_limit_is_not_reported_as_truncation(tmp_path):
    (tmp_path / "only.txt").write_text("hello", encoding="utf-8")
    result = run_scan(tmp_path, ScanConfig(max_files=1))
    assert result.summary["discovery"]["files"] == 1
    assert result.summary["discovery"]["truncated"] is False
    assert result.score["assessment_state"] == "complete"


def test_incomplete_discovery_withholds_final_score_and_survives_report_round_trip(tmp_path):
    from agentsl.reporting import load_result, render_markdown, write_reports

    for index in range(3):
        (tmp_path / f"source-{index}.txt").write_text("content", encoding="utf-8")
    result = run_scan(tmp_path, ScanConfig(max_files=1))
    assert result.summary["discovery"]["truncated"] is True
    assert result.score["assessment_state"] == "incomplete"
    assert result.score["value"] is None
    assert result.score["provisional_value"] is not None
    assert "safety limits" in " ".join(result.score["assessment_warnings"])

    report_dir = tmp_path / "report"
    write_reports(result, report_dir, ["json", "html", "md"])
    restored = load_result(report_dir / "agentsl-report.json")
    assert restored.score["assessment_state"] == "incomplete"
    assert restored.score["value"] is None
    assert "Incomplete assessment" in render_markdown(restored)
    html = (report_dir / "agentsl-report.html").read_text(encoding="utf-8")
    assert "do not interpret this as a clean security result" in html


def test_env_local_and_common_hidden_credential_files_are_scanned(tmp_path):
    from agentsl.analyzers.secrets import SecretAnalyzer

    marker = "ASL_ENV_LOCAL_SYNTHETIC_TOKEN_0123456789"
    env_file = tmp_path / ".env.local"
    env_file.write_text(f"API_TOKEN={marker}\n", encoding="utf-8")
    (tmp_path / ".npmrc").write_text("//registry.npmjs.org/:_authToken=ASL_NPM_SYNTHETIC_TOKEN_0123456789\n", encoding="utf-8")

    context = discover_project(tmp_path)
    names = {path.name for path in context.iter_text_files()}
    assert ".env.local" in names
    assert ".npmrc" in names
    findings = SecretAnalyzer().run(context).findings
    assert any(item.file_path == ".env.local" for item in findings)
    assert any(item.file_path == ".npmrc" for item in findings)
    assert marker not in " ".join(item.evidence + item.fingerprint for item in findings)
