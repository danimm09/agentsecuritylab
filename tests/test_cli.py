import json

from agentsl.cli import main


def test_cli_scan_and_rules(tmp_path, repo_root, capsys):
    code = main(["scan", str(repo_root / "examples" / "vulnerable-agent"), "--output-dir", str(tmp_path), "--format", "json,md"])
    assert code == 0
    assert (tmp_path / "agentsl-report.json").exists()
    assert json.loads((tmp_path / "agentsl-report.json").read_text(encoding="utf-8"))["findings"]
    assert main(["rules"]) == 0
    output = capsys.readouterr().out
    assert "ASL-MCP-001" in output
    assert "ASL-EXEC-009" in output


def test_fail_on_high_returns_nonzero(tmp_path, repo_root):
    code = main(["scan", str(repo_root / "examples" / "vulnerable-agent"), "--output-dir", str(tmp_path), "--format", "json", "--fail-on", "high"])
    assert code == 1
