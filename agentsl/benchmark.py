"""Run the repository's versioned synthetic rule-regression corpus."""

from __future__ import annotations

import tempfile
from pathlib import Path, PurePosixPath, PureWindowsPath

from agentsl.engine import run_scan
from agentsl.json_utils import strict_json_loads
from agentsl.rules import RULE_BY_ID

MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_CASES = 500


def _validate_generated_files(value, case_id: str) -> list[tuple[str, str]]:
    """Validate ephemeral generated fixture files without executing fixture code."""
    if value is None:
        return []
    if not isinstance(value, list) or not value or len(value) > 100:
        raise ValueError(f"Benchmark case {case_id} generated_files must be a non-empty array of at most 100 files")

    generated = []
    seen_paths = set()
    total_bytes = 0
    for index, item in enumerate(value):
        if not isinstance(item, dict) or set(item) != {"path", "parts"}:
            raise ValueError(f"Benchmark case {case_id} generated_files[{index}] must contain only path and parts")
        relative = item["path"]
        parts = item["parts"]
        if not isinstance(relative, str) or not relative or len(relative) > 240:
            raise ValueError(f"Benchmark case {case_id} generated_files[{index}].path is invalid")
        normalized = relative.replace("\\", "/")
        posix_path = PurePosixPath(normalized)
        windows_path = PureWindowsPath(relative)
        if (
            posix_path.is_absolute()
            or windows_path.is_absolute()
            or windows_path.drive
            or ".." in posix_path.parts
            or not posix_path.parts
            or "\x00" in relative
        ):
            raise ValueError(f"Benchmark case {case_id} generated file path must stay inside its temporary directory")
        if normalized in seen_paths:
            raise ValueError(f"Benchmark case {case_id} contains duplicate generated file paths")
        seen_paths.add(normalized)
        if not isinstance(parts, list) or not parts or len(parts) > 1000 or any(not isinstance(part, str) for part in parts):
            raise ValueError(f"Benchmark case {case_id} generated file parts must be an array of at most 1000 strings")
        text = "".join(parts)
        try:
            encoded_size = len(text.encode("utf-8", errors="strict"))
        except UnicodeEncodeError as exc:
            raise ValueError(
                f"Benchmark case {case_id} generated file parts must be valid UTF-8 text"
            ) from exc
        total_bytes += encoded_size
        if total_bytes > 2 * 1024 * 1024:
            raise ValueError(f"Benchmark case {case_id} generated files exceed the 2 MB limit")
        generated.append((normalized, text))
    return generated


def _run_generated_case(generated_files: list[tuple[str, str]], case_id: str):
    """Scan ephemeral generated text files. Nothing is imported or executed."""
    with tempfile.TemporaryDirectory(prefix="agentsl-benchmark-") as temporary:
        root = Path(temporary).resolve()
        for relative, text in generated_files:
            destination = (root / Path(*PurePosixPath(relative).parts)).resolve()
            if root not in destination.parents:
                raise ValueError(f"Benchmark case {case_id} generated path escaped its temporary directory")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(text, encoding="utf-8", newline="\n")
        return run_scan(root)


def run_benchmark(manifest_path: Path) -> dict:
    try:
        if not manifest_path.is_file() or manifest_path.stat().st_size > MAX_MANIFEST_BYTES:
            raise ValueError("Benchmark manifest is missing or exceeds 2 MB")
        manifest = strict_json_loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"Could not read benchmark manifest ({type(exc).__name__})") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("cases"), list):
        raise ValueError("Benchmark manifest must contain a cases array")
    if not manifest["cases"]:
        raise ValueError("Benchmark must contain at least one case")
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
    incomplete_cases: list[str] = []
    mismatch_cases: list[str] = []
    seen_ids = set()
    for index, case in enumerate(manifest["cases"]):
        if not isinstance(case, dict) or not isinstance(case.get("target"), str):
            raise ValueError(f"Benchmark case {index} needs a target path")
        case_id = case.get("id", f"case-{index + 1}")
        if not isinstance(case_id, str) or not case_id or case_id in seen_ids:
            raise ValueError(f"Benchmark case {index} has a missing or duplicate id")
        seen_ids.add(case_id)

        target_text = case["target"].replace("\\", "/")
        target_path = PurePosixPath(target_text)
        windows_target = PureWindowsPath(case["target"])
        if (
            target_path.is_absolute()
            or windows_target.is_absolute()
            or windows_target.drive
            or ".." in target_path.parts
            or not target_path.parts
        ):
            raise ValueError(f"Benchmark case {case_id} target must be a safe relative path")
        expected_raw = case.get("expected_rules", [])
        if (
            not isinstance(expected_raw, list)
            or any(not isinstance(rule, str) or rule not in RULE_BY_ID for rule in expected_raw)
        ):
            raise ValueError(f"Benchmark case {case_id} expected_rules must contain known rule IDs")
        if len(set(expected_raw)) != len(expected_raw):
            raise ValueError(f"Benchmark case {case_id} contains duplicate expected rule IDs")

        expected_incomplete = case.get("expected_incomplete", False)
        if not isinstance(expected_incomplete, bool):
            raise ValueError(f"Benchmark case {case_id} expected_incomplete must be a boolean")
        expected_errors_raw = case.get("expected_analyzer_errors", [])
        if (
            not isinstance(expected_errors_raw, list)
            or any(not isinstance(item, str) or not item for item in expected_errors_raw)
            or len(set(expected_errors_raw)) != len(expected_errors_raw)
        ):
            raise ValueError(f"Benchmark case {case_id} expected_analyzer_errors must be unique non-empty strings")
        expected_errors = sorted(expected_errors_raw)
        if expected_errors and not expected_incomplete:
            raise ValueError(f"Benchmark case {case_id} expects analyzer errors but not an incomplete assessment")

        target = (base / Path(*target_path.parts)).resolve()
        if base not in target.parents or not target.is_dir():
            raise ValueError(f"Benchmark case {case_id} target is missing or escapes the benchmark directory")
        generated_files = _validate_generated_files(case.get("generated_files"), case_id)

        expected = set(expected_raw)
        result = (
            _run_generated_case(generated_files, case_id)
            if generated_files
            else run_scan(target)
        )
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

        analyzer_errors = sorted(status.name for status in result.analyzer_status if status.status == "error")
        discovery = result.summary.get("discovery", {})
        discovery_truncated = bool(discovery.get("truncated")) if isinstance(discovery, dict) else False
        discovery_errors = bool(result.summary.get("discovery_errors")) or bool(result.summary.get("read_errors"))
        discovery_info = result.summary.get("discovery", {})
        symlinks_skipped = bool(discovery_info.get("symlinks_skipped")) if isinstance(discovery_info, dict) else False
        assessment_incomplete = result.score.get("assessment_state") == "incomplete"
        is_incomplete = bool(
            analyzer_errors or discovery_truncated or discovery_errors or symlinks_skipped or assessment_incomplete
        )
        analyzer_errors_match = analyzer_errors == expected_errors
        incomplete_state_match = is_incomplete == expected_incomplete

        if not analyzer_errors_match:
            analyzer_error_cases.append(case_id)
        if not incomplete_state_match:
            incomplete_cases.append(case_id)
        if case_fp or case_fn:
            mismatch_cases.append(case_id)

        details.append({
            "id": case_id,
            "generated_fixture_files": len(generated_files),
            "expected_rules": sorted(expected),
            "detected_rules": sorted(actual),
            "true_positive": case_tp,
            "false_positive": case_fp,
            "false_negative": case_fn,
            "expected_analyzer_errors": expected_errors,
            "analyzer_errors": analyzer_errors,
            "analyzer_errors_match": analyzer_errors_match,
            "expected_incomplete": expected_incomplete,
            "assessment_incomplete": assessment_incomplete,
            "incomplete": is_incomplete,
            "incomplete_state_match": incomplete_state_match,
            "discovery_truncated": discovery_truncated,
            "discovery_errors": discovery_errors,
            "symlinks_skipped": symlinks_skipped,
            "ok": not (case_fp or case_fn or not analyzer_errors_match or not incomplete_state_match),
        })

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    positive_rules = sorted({
        rule for case in details for rule in case["expected_rules"]
    })
    uncovered_rules = sorted(set(RULE_BY_ID) - set(positive_rules))
    return {
        "ok": not (analyzer_error_cases or incomplete_cases or mismatch_cases),
        "analyzer_error_cases": analyzer_error_cases,
        "incomplete_cases": incomplete_cases,
        "mismatch_cases": mismatch_cases,
        "benchmark_version": version,
        "dataset": name,
        "case_count": len(details),
        "rule_coverage": {
            "registered_rules": len(RULE_BY_ID),
            "rules_with_positive_fixtures": len(positive_rules),
            "rules_without_positive_fixtures": uncovered_rules,
        },
        "micro": {
            "true_positive": tp,
            "false_positive": fp,
            "false_negative": fn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
        },
        "by_rule": by_rule,
        "cases": details,
        "limitations": (
            "Synthetic, self-authored regression corpus designed to test known rules and benign counterexamples. "
            "Metrics measure only these fixtures; the corpus is curated and not independently labeled. "
            "Rules without positive fixtures are listed explicitly. External-data rules such as OSV are validated "
            "separately with mocked integration tests. This is not an estimate of real-world precision, "
            "recall, exploitability or security posture."
        ),
    }
