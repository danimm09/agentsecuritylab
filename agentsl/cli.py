"""Command-line interface for AgentSecurityLab."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from agentsl import __version__
from agentsl.benchmark import run_benchmark
from agentsl.comparison import compare_results
from agentsl.context import ScanConfig
from agentsl.engine import run_scan
from agentsl.io_utils import atomic_write_text
from agentsl.mcp_baseline import create_mcp_baseline, verify_mcp_baseline
from agentsl.policy import evaluate_policy, load_policy
from agentsl.reporting import FORMATS, load_result, render_comparison_markdown, write_reports
from agentsl.rules import RULES
from agentsl.scenarios import list_scenarios
from agentsl.suppressions import write_baseline


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agentsl", description="Local-first security auditing for AI agent and MCP projects.")
    parser.add_argument("--version", action="version", version=f"AgentSecurityLab {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Run a bounded static scan of a local project.")
    scan.add_argument("target", type=Path)
    scan.add_argument("--output-dir", type=Path, default=Path("agentsl-report"))
    scan.add_argument("--format", default="html,json,md,sarif,graph", help="Comma-separated: html,json,md,sarif,graph,cyclonedx,spdx")
    scan.add_argument("--max-files", type=int, default=None)
    scan.add_argument("--max-file-size", type=int, default=None)
    scan.add_argument("--max-total-bytes", type=int, default=None)
    scan.add_argument("--max-depth", type=int, default=None)
    scan.add_argument("--exclude", action="append", default=[])
    scan.add_argument("--include-hidden", action=argparse.BooleanOptionalAction, default=None, help="Include hidden project paths (or use --no-include-hidden to override config).")
    scan.add_argument("--plugins", action="store_true", help="Import installed third-party analyzer plugins (trusted code only).")
    scan.add_argument("--osv", action="store_true", help="Query the public OSV API for exact-version dependencies (network request).")
    scan.add_argument("--baseline", type=Path, help="Apply a reasoned, expiring AgentSecurityLab finding baseline.")
    scan.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "never"], default="never")
    scan.add_argument(
        "--allow-incomplete", action="store_true",
        help="Return success when discovery hits file/depth/byte limits or filesystem entries are unreadable. The report remains marked incomplete.",
    )

    report = sub.add_parser("report", help="Render new formats from an existing validated JSON report.")
    report.add_argument("input", type=Path)
    report.add_argument("--output-dir", type=Path, default=Path("agentsl-report-rendered"))
    report.add_argument("--format", default="html,md,graph")

    compare = sub.add_parser("compare", help="Compare two JSON audit reports using stable finding fingerprints.")
    compare.add_argument("old", type=Path)
    compare.add_argument("new", type=Path)
    compare.add_argument("--output", type=Path, default=Path("agentsl-comparison.md"))
    compare.add_argument("--format", choices=["md", "json"], default="md")

    gate = sub.add_parser("gate", help="Evaluate a validated JSON scan report against a TOML CI policy.")
    gate.add_argument("input", type=Path, help="Existing AgentSecurityLab JSON report.")
    gate.add_argument("--policy", type=Path, help="TOML policy file. Defaults to fail-closed completeness checks only.")
    gate.add_argument("--output", type=Path, help="Optional path for the machine-readable gate result JSON.")

    baseline = sub.add_parser("baseline", help="Create an expiring finding-suppression baseline.")
    baseline_sub = baseline.add_subparsers(dest="baseline_command", required=True)
    baseline_create = baseline_sub.add_parser("create", help="Scan a project and baseline its current findings.")
    baseline_create.add_argument("target", type=Path)
    baseline_create.add_argument("--output", type=Path, default=Path(".agentsl-baseline.json"))
    baseline_create.add_argument("--reason", required=True)
    baseline_create.add_argument("--expires", required=True, help="Expiry date in YYYY-MM-DD format.")

    mcp = sub.add_parser("mcp", help="MCP tool-definition integrity commands.")
    mcp_sub = mcp.add_subparsers(dest="mcp_command", required=True)
    mcp_baseline = mcp_sub.add_parser("baseline", help="Create or verify an exported MCP tool-definition baseline.")
    mcp_baseline_sub = mcp_baseline.add_subparsers(dest="mcp_baseline_command", required=True)
    mcp_create = mcp_baseline_sub.add_parser("create")
    mcp_create.add_argument("target", type=Path)
    mcp_create.add_argument("--output", type=Path, default=Path(".agentsl-mcp-baseline.json"))
    mcp_verify = mcp_baseline_sub.add_parser("verify")
    mcp_verify.add_argument("target", type=Path)
    mcp_verify.add_argument("--baseline", type=Path, required=True)

    benchmark = sub.add_parser("benchmark", help="Evaluate scanner rules against the versioned local regression corpus.")
    benchmark.add_argument("manifest", type=Path, nargs="?", default=Path(__file__).resolve().parent / "data" / "benchmark" / "manifest.json")
    benchmark.add_argument("--output", type=Path)

    sub.add_parser("rules", help="List built-in analyzer rules.")
    sub.add_parser("scenarios", help="List controlled scenario descriptions (does not execute them).")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "scan":
            formats = _parse_formats(args.format)
            for name in ("max_files", "max_file_size", "max_total_bytes", "max_depth"):
                value = getattr(args, name)
                if value is not None and value < 1:
                    raise ValueError(f"--{name.replace('_', '-')} must be a positive integer")
            config = ScanConfig(max_files=args.max_files, max_file_size=args.max_file_size,
                                max_total_bytes=args.max_total_bytes, max_depth=args.max_depth,
                                exclude=args.exclude, include_hidden=args.include_hidden)
            if args.osv:
                print("OSV lookup enabled: package names and exact versions will be sent to api.osv.dev.", file=sys.stderr)
            result = run_scan(args.target, config=config, load_plugins=args.plugins, query_osv=args.osv, baseline=args.baseline)
            written = write_reports(result, args.output_dir, formats)
            score = result.score.get("value")
            assessment_state = result.score.get("assessment_state", "complete")
            if assessment_state == "incomplete":
                provisional = result.score.get("provisional_value")
                score_display = "incomplete" if provisional is None else f"incomplete (provisional {provisional}/100)"
            else:
                score_display = "not assessed" if score is None else f"{score}/100"
            coverage_status = result.score.get("coverage_status", "unknown")
            coverage_display = f"{result.score.get('coverage_percent')}% ({coverage_status} coverage)"
            print(f"AgentSecurityLab {__version__}: {len(result.findings)} finding(s), {len(result.suppressed_findings)} suppressed, score {score_display}, {coverage_display}")
            for path in written:
                print(f"  {path}")
            for status in result.analyzer_status:
                if status.status == "error":
                    print(f"ERROR {status.name}: {status.message}", file=sys.stderr)
            if args.fail_on != "never" and _threshold_reached(result, args.fail_on):
                return 1
            if any(status.status == "error" for status in result.analyzer_status):
                return 2
            discovery = result.summary.get("discovery", {})
            discovery_incomplete = (
                bool(discovery.get("truncated"))
                or bool(discovery.get("read_errors"))
                or bool(discovery.get("symlinks_skipped"))
                or bool(result.summary.get("discovery_errors"))
                or bool(result.summary.get("read_errors"))
                or bool(result.summary.get("derived_diagnostics"))
            )
            if discovery_incomplete and not args.allow_incomplete:
                print(
                    "ERROR scan is incomplete because one or more discovery limits or filesystem errors were encountered; "
                    "review the report or rerun with wider limits. Use --allow-incomplete only when partial coverage is intentional.",
                    file=sys.stderr,
                )
                return 2
            return 0
        if args.command == "report":
            result = load_result(args.input)
            written = write_reports(result, args.output_dir, _parse_formats(args.format))
            for path in written:
                print(path)
            return 0
        if args.command == "compare":
            data = compare_results(load_result(args.old), load_result(args.new))
            args.output.parent.mkdir(parents=True, exist_ok=True)
            content = render_comparison_markdown(data) if args.format == "md" else json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
            atomic_write_text(args.output, content)
            print(args.output)
            return 0
        if args.command == "gate":
            result = load_result(args.input)
            policy = load_policy(args.policy)
            gate_result = evaluate_policy(result, policy)
            content = json.dumps(gate_result, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
            if args.output:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                atomic_write_text(args.output, content)
                print(args.output)
            else:
                print(content)
            return 0 if gate_result["ok"] else 1
        if args.command == "baseline":
            result = run_scan(args.target)
            if result.score.get("assessment_state") == "incomplete":
                raise ValueError("Refusing to create a suppression baseline from an incomplete scan")
            output = write_baseline(result, args.output, args.reason, args.expires)
            print(f"Created {output} with {len(result.findings)} entries. Review suppressions before relying on future scans.")
            return 0
        if args.command == "mcp":
            if args.mcp_baseline_command == "create":
                output = create_mcp_baseline(args.target, args.output)
                print(output)
                return 0
            result = verify_mcp_baseline(args.target, args.baseline)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0 if result["ok"] else 1
        if args.command == "benchmark":
            result = run_benchmark(args.manifest)
            content = json.dumps(result, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
            if args.output:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                atomic_write_text(args.output, content)
                print(args.output)
            else:
                print(content)
            return 0 if result.get("ok", False) else 2
        if args.command == "rules":
            for rule in RULES:
                print(f"{rule['id']:18} {rule['severity'].upper():8} {rule['title']}")
            print(f"\n{len(RULES)} built-in static rules. See docs/analyzers/overview.md for scope and limitations.")
            return 0
        if args.command == "scenarios":
            print(json.dumps(list_scenarios(), indent=2, ensure_ascii=False))
            print("\nScenario descriptions only: no target is executed.")
            return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"agentsl: error: {exc}", file=sys.stderr)
        return 2
    return 0


def _parse_formats(value: str) -> list[str]:
    formats = [part.strip().lower() for part in value.split(",") if part.strip()]
    if not formats or any(part not in FORMATS for part in formats):
        raise ValueError(f"Formats must be a comma-separated subset of: {', '.join(sorted(FORMATS))}")
    return list(dict.fromkeys(formats))


def _threshold_reached(result, threshold: str) -> bool:
    if threshold == "never":
        return False
    levels = ["critical", "high", "medium", "low"]
    threshold_index = levels.index(threshold)
    return any(f.severity in levels[:threshold_index + 1] for f in result.findings)


if __name__ == "__main__":
    raise SystemExit(main())
