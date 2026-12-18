"""Run the repository's versioned synthetic rule-regression corpus."""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath

from agentsl.engine import run_scan
from agentsl.rules import RULE_BY_ID

MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_CASES = 500


def run_benchmark(manifest_path: Path) -> dict:
    try:
        if not manifest_path.is_file() or manifest_path.stat().st_size > MAX_MANIFEST_BYTES:
            raise ValueError("Benchmark manifest is missing or exceeds 2 MB")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"), parse_constant=_reject_json_constant)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"Could not read benchmark manifest ({type(exc).__name__})") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("cases"), list):
        raise ValueError("Benchmark manifest must contain a cases array")
    if len(manifest["cases"]) > MAX_CASES:
        raise ValueError("Benchmark contains too many cases")
    version, name = manifest.get("version"), manifest.get("name")
    if not isinstance(version, str) or not version or not isinstance(name, str) or not name:
        raise ValueError("Benchmark manifest requires non-empty string version and name")
    base = manifest_path.resolve().parent
    tp = fp = fn = 0
    details = []
    by_rule: dict[str, dict[str, int]] = {}
    analyzer_error_cases: list[str] = []
    seen_ids = set()
    for index, case in enumerate(manifest["cases"]):
        if not isinstance(case, dict) or not isinstance(case.get("target"), str):
            raise ValueError(f"Benchmark case {index} needs a target path")
        case_id = case.get("id", f"case-{index + 1}")
        if not isinstance(case_id, str) or not case_id or case_id in seen_ids:
            raise ValueError(f"Benchmark case {index} has a missing or duplicate id")
        seen_ids.add(case_id)
        target_path = PurePosixPath(case["target"].replace("\\", "/"))
        if target_path.is_absolute() or ".." in target_path.parts:
            raise ValueError(f"Benchmark case {case_id} target must be a safe relative path")
        expected_raw = case.get("expected_rules", [])
        if not isinstance(expected_raw, list) or any(not isinstance(rule, str) or rule not in RULE_BY_ID for rule in expected_raw):
            raise ValueError(f"Benchmark case {case_id} expected_rules must contain known rule IDs")
        if len(set(expected_raw)) != len(expected_raw):
            raise ValueError(f"Benchmark case {case_id} contains duplicate expected rule IDs")
        target = (base / Path(*target_path.parts)).resolve()
        if base not in target.parents or not target.is_dir():
            raise ValueError(f"Benchmark case {case_id} target is missing or escapes the benchmark directory")
        expected = set(expected_raw)
        result = run_scan(target)
        actual = {finding.rule_id for finding in result.findings}
        case_tp, case_fp, case_fn = len(expected & actual), len(actual - expected), len(expected - actual)
        tp += case_tp
        fp += case_fp
        fn += case_fn
        for rule in expected | actual:
            metrics = by_rule.setdefault(rule, {"tp": 0, "fp": 0, "fn": 0})
            if rule in expected and rule in actual:
                metrics["tp"] += 1
            elif rule in actual:
                metrics["fp"] += 1
            else:
                metrics["fn"] += 1
        analyzer_errors = [status.name for status in result.analyzer_status if status.status == "error"]
        if analyzer_errors:
            analyzer_error_cases.append(case_id)
        details.append({
            "id": case_id,
            "expected_rules": sorted(expected),
            "detected_rules": sorted(actual),
            "true_positive": case_tp,
            "false_positive": case_fp,
            "false_negative": case_fn,
            "analyzer_errors": analyzer_errors,
        })
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "ok": not analyzer_error_cases,
        "analyzer_error_cases": analyzer_error_cases,
        "benchmark_version": version,
        "dataset": name,
        "case_count": len(details),
        "micro": {"true_positive": tp, "false_positive": fp, "false_negative": fn,
                  "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4)},
        "by_rule": by_rule,
        "cases": details,
        "limitations": (
            "Synthetic, self-authored regression corpus designed to test known rules and benign counterexamples. "
            "Metrics measure only these fixtures; the corpus is small and curated, is not independently labeled, "
            "and is not an estimate of real-world precision, recall, exploitability or security posture."
        ),
    }


def _reject_json_constant(value: str):
    raise ValueError(f"Invalid JSON constant: {value}")
