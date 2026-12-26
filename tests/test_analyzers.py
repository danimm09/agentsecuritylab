from agentsl.analyzers.permissions import PermissionAnalyzer
from agentsl.analyzers.secrets import SecretAnalyzer
from agentsl.context import discover_project


def test_secret_value_is_redacted(tmp_path):
    (tmp_path / "config.txt").write_text('API_TOKEN="ASL_TEST_SECRET_VALUE_1234567890ABCDEF"\n', encoding="utf-8")
    ctx = discover_project(tmp_path)
    findings = SecretAnalyzer().run(ctx).findings
    assert findings
    assert "ASL_TEST_SECRET_VALUE" not in findings[0].evidence


def test_nested_permissions_are_inspected(tmp_path):
    (tmp_path / "agent.json").write_text('{"agent":{"permissions":["*"]}}', encoding="utf-8")
    ctx = discover_project(tmp_path)
    findings = PermissionAnalyzer().run(ctx).findings
    assert any(f.rule_id == "ASL-AGENT-001" for f in findings)


def test_subprocess_shell_true_is_reported(tmp_path):
    (tmp_path / "tool.py").write_text(
        "import subprocess\nsubprocess.run('echo ' + user_input, shell=True)\n", encoding="utf-8"
    )
    from agentsl.analyzers.tool_execution import ToolExecutionAnalyzer

    findings = ToolExecutionAnalyzer().run(discover_project(tmp_path)).findings
    assert any(f.rule_id == "ASL-EXEC-009" for f in findings)


def test_mcp_command_evidence_redacts_inline_credentials(tmp_path):
    from agentsl.analyzers.mcp import MCPAnalyzer

    (tmp_path / "mcp.json").write_text(
        '{"mcpServers":{"x":{"command":"npx demo-mcp-server --api-token=VERY_SECRET_VALUE_123456789"}}}',
        encoding="utf-8",
    )
    findings = MCPAnalyzer().run(discover_project(tmp_path)).findings
    evidence = " ".join(f.evidence for f in findings)
    assert evidence
    assert "VERY_SECRET_VALUE" not in evidence


def test_pyproject_unconstrained_dependency_is_reported(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["requests", "pydantic>=2.0"]\n', encoding="utf-8"
    )
    from agentsl.analyzers.dependencies import DependencyAnalyzer

    findings = DependencyAnalyzer().run(discover_project(tmp_path)).findings
    assert len(findings) == 1
    assert findings[0].rule_id == "ASL-DEP-001"
