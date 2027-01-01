import json
import re

import pytest

from agentsl.cli import main
from agentsl.models import Finding, ScanMetadata, ScanResult
from agentsl.policy import PolicyConfig, evaluate_policy, load_policy


def _finding(rule_id="ASL-MCP-014", severity="medium"):
    return Finding(
        rule_id=rule_id,
        title="Test finding",
        description="A test security finding.",
        severity=severity,
        confidence="high",
        category="mcp_security",
        file_path="mcp-tools.json",
        line=3,
        evidence="test evidence",
        impact="test impact",
        remediation="test remediation",
    )


def _result(*, findings=(), coverage=85.0, state="complete", suppressed=()):
    return ScanResult(
        metadata=ScanMetadata(
            target="/tmp/agent-project",
            started_at="2027-01-01T00:00:00+00:00",
            completed_at="2027-01-01T00:00:01+00:00",
            agentsl_version="0.3.0a1",
        ),
        findings=list(findings),
        analyzer_status=[],
        discovered_assets={},
        score={"assessment_state": state, "coverage_percent": coverage},
        summary={},
        suppressed_findings=list(suppressed),
    )


def test_default_policy_requires_a_complete_assessment():
    result = _result(state="incomplete")
    gate = evaluate_policy(result, load_policy())
    assert gate["ok"] is False
    assert {item["code"] for item in gate["violations"]} == {"incomplete_assessment"}


def test_policy_threshold_denied_rules_and_finding_limit():
    result = _result(findings=[
        _finding("ASL-MCP-014", "medium"),
        _finding("ASL-EXEC-009", "high"),
    ])
    policy = PolicyConfig(
        fail_on="high",
        minimum_coverage=80,
        require_complete=True,
        deny_rules=("ASL-MCP-014",),
        max_findings=1,
    )
    gate = evaluate_policy(result, policy)
    assert gate["ok"] is False
    assert {item["code"] for item in gate["violations"]} == {
        "severity_threshold", "denied_rules", "maximum_findings"
    }


def test_policy_rejects_insufficient_coverage():
    result = _result(coverage=62.5)
    gate = evaluate_policy(result, PolicyConfig(minimum_coverage=80))
    assert gate["ok"] is False
    assert gate["violations"][0]["code"] == "minimum_coverage"


def test_suppressed_findings_are_not_counted_as_visible_findings():
    result = _result(
        findings=[],
        suppressed=[{"reason": "reviewed", "expires": "2027-12-31"}],
    )
    gate = evaluate_policy(result, PolicyConfig(max_findings=0))
    assert gate["ok"] is True
    assert gate["assessment"]["visible_findings"] == 0
    assert gate["assessment"]["suppressed_findings"] == 1


def test_policy_loader_accepts_valid_toml_and_normalizes_rule_ids(tmp_path):
    policy_file = tmp_path / "policy.toml"
    policy_file.write_text(
        '[policy]\n'
        'fail_on = "high"\n'
        'minimum_coverage = 82.5\n'
        'require_complete = true\n'
        'deny_rules = ["ASL-MCP-014", "ASL-EXEC-009"]\n'
        'max_findings = 12\n'
        'max_suppressed_findings = 0\n',
        encoding="utf-8",
    )
    policy = load_policy(policy_file)
    assert policy.fail_on == "high"
    assert policy.minimum_coverage == 82.5
    assert policy.require_complete is True
    assert policy.deny_rules == ("ASL-MCP-014", "ASL-EXEC-009")
    assert policy.max_findings == 12
    assert policy.max_suppressed_findings == 0


@pytest.mark.parametrize(
    "contents, message",
    [
        ('[policy]\nfail_on = "urgent"\n', "policy.fail_on"),
        ('[policy]\nminimum_coverage = 101\n', "minimum_coverage"),
        ('[policy]\nrequire_complete = "yes"\n', "require_complete"),
        ('[policy]\ndeny_rules = ["ASL-NOT-REAL-999"]\n', "unknown rule ID"),
        ('[policy]\nmax_findings = -1\n', "max_findings"),
        ('[policy]\nmax_suppressed_findings = -1\n', "max_suppressed_findings"),
        ('[policy]\nunknown_setting = true\n', "Unknown policy setting"),
        ('[scan]\nmax_files = 100\n', re.escape("only a [policy] table")),
    ],
)
def test_policy_loader_rejects_invalid_or_unknown_settings(tmp_path, contents, message):
    policy_file = tmp_path / "policy.toml"
    policy_file.write_text(contents, encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        load_policy(policy_file)


def test_policy_loader_rejects_symlinks(tmp_path):
    source = tmp_path / "source.toml"
    source.write_text("[policy]\n", encoding="utf-8")
    link = tmp_path / "policy.toml"
    try:
        link.symlink_to(source)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is not available on this platform")
    with pytest.raises(ValueError, match="non-symlink"):
        load_policy(link)


def test_cli_gate_writes_machine_readable_policy_result(tmp_path):
    report_path = tmp_path / "report.json"
    output_path = tmp_path / "gate.json"
    policy_path = tmp_path / "policy.toml"
    policy_path.write_text(
        '[policy]\nfail_on = "high"\nminimum_coverage = 80\nrequire_complete = true\n',
        encoding="utf-8",
    )
    report = _result(findings=[_finding("ASL-EXEC-009", "high")])
    report_path.write_text(
        json.dumps(report.to_dict(), ensure_ascii=False),
        encoding="utf-8",
    )
    exit_code = main([
        "gate", str(report_path),
        "--policy", str(policy_path),
        "--output", str(output_path),
    ])
    gate = json.loads(output_path.read_text(encoding="utf-8"))
    assert exit_code == 1
    assert gate["ok"] is False
    assert gate["violations"][0]["code"] == "severity_threshold"


def test_cli_gate_passes_report_that_satisfies_policy(tmp_path):
    report_path = tmp_path / "report.json"
    report = _result()
    report_path.write_text(json.dumps(report.to_dict()), encoding="utf-8")
    exit_code = main(["gate", str(report_path)])
    assert exit_code == 0



def test_unknown_severity_fails_closed_for_any_active_threshold():
    result = _result(findings=[_finding("ASL-MCP-014", "unknown")])
    for threshold in ("critical", "high", "medium", "low"):
        gate = evaluate_policy(result, PolicyConfig(fail_on=threshold))
        assert gate["ok"] is False
        assert gate["violations"][0]["code"] == "severity_threshold"


def test_unknown_severity_is_ignored_only_when_threshold_is_never():
    result = _result(findings=[_finding("ASL-MCP-014", "unknown")])
    gate = evaluate_policy(result, PolicyConfig(fail_on="never"))
    assert gate["ok"] is True



def test_policy_can_reject_suppressed_findings():
    result = _result(suppressed=[
        {"reason": "temporary", "expires": "2027-06-30"}
    ])
    gate = evaluate_policy(result, PolicyConfig(max_suppressed_findings=0))
    assert gate["ok"] is False
    assert gate["violations"][0]["code"] == "maximum_suppressed_findings"


def test_policy_suppressed_finding_limit_allows_configured_count():
    result = _result(suppressed=[
        {"reason": "temporary", "expires": "2027-06-30"}
    ])
    gate = evaluate_policy(result, PolicyConfig(max_suppressed_findings=1))
    assert gate["ok"] is True
