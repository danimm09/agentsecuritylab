from agentsl.context import ScanConfig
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
