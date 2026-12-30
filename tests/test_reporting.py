import json

import pytest

from agentsl.comparison import compare_results
from agentsl.engine import run_scan
from agentsl.models import Finding, ScanResult
from agentsl.reporting import load_result, render_html, write_reports


def test_all_report_formats_are_written(tmp_path, repo_root):
    result = run_scan(repo_root / "examples" / "vulnerable-agent")
    paths = write_reports(result, tmp_path, ["json", "html", "md", "sarif", "cyclonedx", "spdx"])
    assert len(paths) == 6
    assert all(path.is_file() and path.stat().st_size > 100 for path in paths)
    loaded = load_result(tmp_path / "agentsl-report.json")
    assert len(loaded.findings) == len(result.findings)
    sarif = json.loads((tmp_path / "agentsl-report.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    sbom = json.loads((tmp_path / "agentsl-sbom.cdx.json").read_text(encoding="utf-8"))
    assert sbom["bomFormat"] == "CycloneDX"
    spdx = json.loads((tmp_path / "agentsl-sbom.spdx.json").read_text(encoding="utf-8"))
    assert spdx["spdxVersion"] == "SPDX-2.3"


def test_html_escapes_untrusted_target_and_evidence(tmp_path):
    result = run_scan(tmp_path)
    # Keep hostile input in report metadata rather than a filesystem path:
    # Windows does not permit angle brackets or quotes in path components.
    result.metadata.target = '<script>alert("x")</script>'
    rendered = render_html(result)
    assert '<script>alert("x")</script>' not in rendered
    assert "\\u003cscript\\u003e" in rendered


def test_html_json_script_payload_cannot_break_out(repo_root):
    result = run_scan(repo_root / "examples" / "vulnerable-agent")
    result.findings.append(Finding(
        rule_id="ASL-TEST-XSS", title="</script><img src=x onerror=alert(1)>", description="<svg onload=alert(2)>",
        severity="high", confidence="high", category="test", file_path="x</script>.py", line=1,
        evidence="</script><script>alert(3)</script>", impact="<iframe src=javascript:alert(4)>", remediation="<script>alert(5)</script>",
        fingerprint="xss-test"))
    rendered = render_html(result)
    assert "</script><img" not in rendered
    assert "<script>alert(3)</script>" not in rendered
    assert "\\u003c/script\\u003e" in rendered


def test_report_schema_rejects_malformed_nested_values(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"schema_version": "1.1", "metadata": {"target": []}, "findings": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="metadata.target"):
        load_result(path)


def test_report_schema_rejects_huge_or_invalid_line_values():
    base = {"schema_version": "1.1", "metadata": {"target": "x"}, "findings": [{
        "rule_id": "X", "title": "x", "description": "x", "severity": "high", "confidence": "high",
        "category": "x", "file_path": "x.py", "line": -1, "evidence": "x", "impact": "x", "remediation": "x"}],
        "analyzer_status": [], "discovered_assets": {}, "score": {}, "summary": {}}
    with pytest.raises(ValueError, match="positive integer"):
        ScanResult.from_dict(base)


def test_comparison_detects_no_changes(repo_root):
    target = repo_root / "examples" / "vulnerable-agent"
    old = run_scan(target)
    new = run_scan(target)
    compared = compare_results(old, new)
    assert compared["counts"]["introduced"] == 0
    assert compared["counts"]["resolved"] == 0
    assert compared["counts"]["unchanged"] == len(old.findings)


def test_round_trip_from_dict(repo_root):
    result = run_scan(repo_root / "examples" / "vulnerable-agent")
    restored = ScanResult.from_dict(result.to_dict())
    assert restored.metadata.target == result.metadata.target


def test_markdown_and_html_reports_show_coverage_band(repo_root):
    result = run_scan(repo_root / "examples" / "vulnerable-agent")
    markdown = __import__("agentsl.reporting", fromlist=["render_markdown"]).render_markdown(result)
    html_report = render_html(result)
    assert "Assessment coverage:** 87.0% (broad)" in markdown
    assert "Broad weighted category coverage" in html_report
    assert "conditional on assessed categories" in html_report
