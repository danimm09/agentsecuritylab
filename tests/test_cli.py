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


def test_cli_incomplete_scan_fails_closed_unless_explicitly_allowed(tmp_path, capsys):
    target = tmp_path / "target"
    target.mkdir()
    (target / "a.txt").write_text("one", encoding="utf-8")
    (target / "b.txt").write_text("two", encoding="utf-8")

    failed = main([
        "scan", str(target), "--max-files", "1", "--output-dir", str(tmp_path / "failed-report"),
        "--format", "json",
    ])
    assert failed == 2
    captured = capsys.readouterr()
    assert "scan is incomplete" in captured.err
    assert (tmp_path / "failed-report" / "agentsl-report.json").is_file()

    allowed = main([
        "scan", str(target), "--max-files", "1", "--allow-incomplete",
        "--output-dir", str(tmp_path / "allowed-report"), "--format", "json",
    ])
    assert allowed == 0
    report = json.loads((tmp_path / "allowed-report" / "agentsl-report.json").read_text(encoding="utf-8"))
    assert report["score"]["assessment_state"] == "incomplete"


def test_cli_refuses_to_create_baseline_from_incomplete_scan(tmp_path, capsys):
    target = tmp_path / "target"
    target.mkdir()
    (target / ".agentsl.toml").write_text("[scan]\nmax_files = 1\n", encoding="utf-8")
    (target / "one.txt").write_text("one", encoding="utf-8")
    (target / "two.txt").write_text("two", encoding="utf-8")
    baseline = tmp_path / "baseline.json"

    code = main([
        "baseline", "create", str(target), "--output", str(baseline),
        "--reason", "test incomplete baseline rejection", "--expires", "2999-12-31",
    ])
    assert code == 2
    assert not baseline.exists()
    assert "incomplete scan" in capsys.readouterr().err
