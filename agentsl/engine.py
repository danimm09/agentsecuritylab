"""Orchestrate local analyzers and produce a normalized, coverage-aware scan result."""

from __future__ import annotations

from importlib.metadata import entry_points
from pathlib import Path

from agentsl import __version__
from agentsl.analyzers.configuration import ConfigurationAnalyzer
from agentsl.analyzers.dependencies import DependencyAnalyzer, collect_components
from agentsl.analyzers.discovery import discover_assets
from agentsl.analyzers.mcp import MCPAnalyzer
from agentsl.analyzers.memory import MemoryAnalyzer
from agentsl.analyzers.permissions import PermissionAnalyzer
from agentsl.analyzers.prompt_injection import PromptInjectionAnalyzer
from agentsl.analyzers.secrets import SecretAnalyzer
from agentsl.analyzers.skills import SkillAnalyzer
from agentsl.analyzers.tool_execution import ToolExecutionAnalyzer
from agentsl.capabilities import build_capability_graph
from agentsl.context import ScanConfig, discover_project
from agentsl.models import AnalyzerStatus, ScanMetadata, ScanResult, utc_now
from agentsl.risk.correlator import correlate_findings
from agentsl.scoring import calculate_score, summarize
from agentsl.suppressions import apply_suppressions, load_baseline


def run_scan(target: Path, config: ScanConfig | None = None, load_plugins: bool = False,
             query_osv: bool = False, baseline: Path | None = None) -> ScanResult:
    started = utc_now()
    context = discover_project(target, config)
    findings = []
    statuses: list[AnalyzerStatus] = []
    analyzers = [
        MCPAnalyzer(), PermissionAnalyzer(), SecretAnalyzer(), ConfigurationAnalyzer(),
        DependencyAnalyzer(query_osv=query_osv), PromptInjectionAnalyzer(), ToolExecutionAnalyzer(), SkillAnalyzer(), MemoryAnalyzer(),
    ]
    if load_plugins:
        plugin_analyzers, plugin_errors = _load_plugins()
        analyzers.extend(plugin_analyzers)
        for plugin_name, message in plugin_errors:
            statuses.append(AnalyzerStatus(name=plugin_name, category="plugins", status="error", message=message))
    for analyzer in analyzers:
        try:
            output = analyzer.run(context)
            applicable = bool(output.applicable)
            status = "completed" if applicable else "not_assessed"
            statuses.append(AnalyzerStatus(
                name=analyzer.name, category=analyzer.category, status=status,
                files_examined=output.files_examined, findings_count=len(output.findings),
                message=output.message or ("Analyzer completed." if applicable else "No applicable assets found."),
                applicable=applicable, weight=float(getattr(analyzer, "weight", 0.0)),
            ))
            findings.extend(output.findings)
        except Exception as exc:
            statuses.append(AnalyzerStatus(
                name=getattr(analyzer, "name", analyzer.__class__.__name__),
                category=getattr(analyzer, "category", "unknown"), status="error",
                message=f"Analyzer failed ({type(exc).__name__}); details omitted to avoid leaking target data.",
            ))
    findings = _deduplicate(findings)
    config_entries = context.config.suppressions
    baseline_entries = load_baseline(baseline) if baseline else []
    findings, suppressed, expired = apply_suppressions(findings, config_entries, baseline_entries)
    findings.sort(key=lambda f: (_severity_order(f.severity), f.category, f.file_path or "", f.line or 0, f.rule_id))
    score = calculate_score(findings, statuses)
    summary = summarize(findings, statuses)
    summary["risk_signals"] = correlate_findings(findings)
    summary["suppressed_findings"] = len(suppressed)
    summary["expired_suppressions"] = len(expired)
    summary["discovery"] = {"files": len(context.files), "total_bytes": context.total_bytes, "truncated": context.truncated,
                            "limits": {"max_files": context.config.max_files, "max_file_size": context.config.max_file_size,
                                       "max_total_bytes": context.config.max_total_bytes, "max_depth": context.config.max_depth}}
    if context.truncated:
        summary["discovery_warning"] = "A discovery limit was reached; the scan may be incomplete."
    if context.errors:
        summary["discovery_errors"] = context.errors[:50]
    return ScanResult(
        metadata=ScanMetadata(target=str(context.root), started_at=started, completed_at=utc_now(),
                              agentsl_version=__version__, scan_mode="static"),
        findings=findings, analyzer_status=statuses, discovered_assets=discover_assets(context),
        score=score, summary=summary, capability_graph=build_capability_graph(context),
        components=collect_components(context), suppressed_findings=suppressed,
    )


def _load_plugins():
    loaded, errors = [], []
    try:
        candidates = entry_points(group="agentsl.analyzers")
    except TypeError:
        candidates = entry_points().get("agentsl.analyzers", [])
    for entry in candidates:
        try:
            plugin = entry.load()
            instance = plugin() if isinstance(plugin, type) else plugin
            for attr in ("name", "category", "weight", "run"):
                if not hasattr(instance, attr):
                    raise TypeError(f"missing {attr}")
            weight = float(instance.weight)
            if not 0 <= weight <= 100:
                raise ValueError("weight must be 0..100")
            loaded.append(instance)
        except Exception as exc:
            errors.append((f"plugin:{entry.name}", f"Plugin unavailable ({type(exc).__name__}); details omitted."))
    return loaded, errors


def _deduplicate(findings):
    seen, result = set(), []
    for finding in findings:
        key = (finding.rule_id, finding.fingerprint)
        if key not in seen:
            seen.add(key)
            result.append(finding)
    return result


def _severity_order(value):
    return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}.get(value, 6)
