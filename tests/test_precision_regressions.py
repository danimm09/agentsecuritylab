import json

from agentsl.analyzers.mcp import MCPAnalyzer
from agentsl.analyzers.tool_execution import ToolExecutionAnalyzer
from agentsl.context import discover_project
from agentsl.engine import run_scan


def test_torch_eval_method_is_not_treated_as_builtin_eval(tmp_path):
    (tmp_path / "model.py").write_text(
        "import torch.nn as nn\nmodel = nn.Linear(2, 2)\nmodel.eval()\n",
        encoding="utf-8",
    )
    findings = ToolExecutionAnalyzer().run(discover_project(tmp_path)).findings
    assert not any(item.rule_id == "ASL-EXEC-001" for item in findings)


def test_builtin_eval_is_still_detected(tmp_path):
    (tmp_path / "agent.py").write_text("result = eval(user_input)\n", encoding="utf-8")
    findings = ToolExecutionAnalyzer().run(discover_project(tmp_path)).findings
    assert any(item.rule_id == "ASL-EXEC-001" for item in findings)


def test_python_subprocess_alias_and_direct_import_are_resolved(tmp_path):
    (tmp_path / "agent.py").write_text(
        "import subprocess as sp\nfrom subprocess import run as launch\n"
        "sp.run(command, shell=True)\nlaunch(command, shell=True)\n",
        encoding="utf-8",
    )
    findings = ToolExecutionAnalyzer().run(discover_project(tmp_path)).findings
    assert sum(item.rule_id == "ASL-EXEC-009" for item in findings) == 2


def test_python_safe_yaml_loader_is_not_flagged(tmp_path):
    (tmp_path / "agent.py").write_text(
        "import yaml\ndata = yaml.load(source, Loader=yaml.SafeLoader)\n",
        encoding="utf-8",
    )
    findings = ToolExecutionAnalyzer().run(discover_project(tmp_path)).findings
    assert not any(item.rule_id == "ASL-EXEC-008" for item in findings)


def test_python_syntax_error_marks_tool_execution_coverage_incomplete(tmp_path):
    (tmp_path / "agent.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
    result = run_scan(tmp_path)
    status = next(item for item in result.analyzer_status if item.name == "tool-execution")
    assert status.status == "error"
    assert result.score["assessment_state"] == "incomplete"


def test_scoped_npm_package_without_version_is_not_mistaken_for_a_pin(tmp_path):
    (tmp_path / "mcp.json").write_text(
        json.dumps({"mcpServers": {"server": {"command": "npx", "args": ["-y", "@acme/agent-server"]}}}),
        encoding="utf-8",
    )
    findings = MCPAnalyzer().run(discover_project(tmp_path)).findings
    assert any(item.rule_id == "ASL-MCP-003" for item in findings)


def test_scoped_npm_package_with_exact_version_is_recognized_as_pinned(tmp_path):
    (tmp_path / "mcp.json").write_text(
        json.dumps({"mcpServers": {"server": {"command": "npx", "args": ["-y", "@acme/agent-server@1.2.3"]}}}),
        encoding="utf-8",
    )
    findings = MCPAnalyzer().run(discover_project(tmp_path)).findings
    assert not any(item.rule_id == "ASL-MCP-003" for item in findings)


def test_generic_json_tools_property_is_not_assumed_to_be_mcp(tmp_path):
    (tmp_path / "business-data.json").write_text(
        json.dumps({"tools": [{"name": "hammer", "description": "inventory item"}]}),
        encoding="utf-8",
    )
    result = run_scan(tmp_path)
    assert not any(item.category == "mcp_security" for item in result.findings)


def test_pem_private_key_file_is_included_in_secret_scan(tmp_path):
    (tmp_path / "private.key").write_text(
        "-----BEGIN PRIVATE KEY-----\nMIIEFAKEKEYMATERIAL1234567890\n-----END PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    result = run_scan(tmp_path)
    assert any(item.rule_id == "ASL-SECRET-001" for item in result.findings)


def test_ssh_private_key_without_extension_is_discovered(tmp_path):
    ssh_dir = tmp_path / ".ssh"
    ssh_dir.mkdir()
    (ssh_dir / "id_ed25519").write_text(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEYMATERIAL123456789012345\n-----END OPENSSH PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    result = run_scan(tmp_path)
    assert any(item.rule_id == "ASL-SECRET-001" for item in result.findings)
