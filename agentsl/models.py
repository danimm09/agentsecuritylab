"""Versioned, validated data models shared by the scanner and report writers."""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

SCHEMA_VERSION = "1.2"
SUPPORTED_SCHEMA_VERSIONS = {"1.0", "1.1", "1.2"}
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
CONFIDENCES = ("high", "medium", "low")
MAX_FINDINGS = 100_000
MAX_STATUSES = 1_000
MAX_TEXT = 20_000


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass(slots=True)
class Finding:
    rule_id: str
    title: str
    description: str
    severity: str
    confidence: str
    category: str
    file_path: str | None
    line: int | None
    evidence: str
    impact: str
    remediation: str
    references: list[str] = field(default_factory=list)
    fingerprint: str = ""
    tags: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            self.severity = "unknown"
        if self.confidence not in CONFIDENCES:
            self.confidence = "low"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AnalyzerStatus:
    name: str
    category: str
    status: str
    files_examined: int = 0
    findings_count: int = 0
    message: str = ""
    applicable: bool = False
    weight: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ScanMetadata:
    target: str
    started_at: str
    completed_at: str
    agentsl_version: str
    scan_mode: str = "static"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ScanResult:
    metadata: ScanMetadata
    findings: list[Finding]
    analyzer_status: list[AnalyzerStatus]
    discovered_assets: dict[str, list[str]]
    score: dict[str, Any]
    summary: dict[str, Any]
    schema_version: str = SCHEMA_VERSION
    capability_graph: dict[str, Any] = field(default_factory=lambda: {"nodes": [], "edges": []})
    components: list[dict[str, Any]] = field(default_factory=list)
    suppressed_findings: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "metadata": self.metadata.to_dict(),
            "summary": self.summary,
            "score": self.score,
            "discovered_assets": self.discovered_assets,
            "capability_graph": self.capability_graph,
            "components": self.components,
            "suppressed_findings": self.suppressed_findings,
            "analyzer_status": [item.to_dict() for item in self.analyzer_status],
            "findings": [item.to_dict() for item in self.findings],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScanResult":
        """Validate untrusted report JSON before it reaches renderers or comparison code."""
        if not isinstance(data, dict):
            raise ValueError("Report JSON root must be an object")
        version = data.get("schema_version", "1.0")
        if not isinstance(version, str) or version not in SUPPORTED_SCHEMA_VERSIONS:
            raise ValueError(f"Unsupported report schema version: {version!r}")
        meta = _mapping(data.get("metadata"), "metadata")
        if "target" not in meta:
            raise ValueError("metadata.target is required")
        metadata = ScanMetadata(
            target=_string(meta.get("target"), "metadata.target"),
            started_at=_string(meta.get("started_at", ""), "metadata.started_at"),
            completed_at=_string(meta.get("completed_at", ""), "metadata.completed_at"),
            agentsl_version=_string(meta.get("agentsl_version", "unknown"), "metadata.agentsl_version"),
            scan_mode=_string(meta.get("scan_mode", "static"), "metadata.scan_mode"),
        )
        raw_findings = _list(data.get("findings", []), "findings", MAX_FINDINGS)
        findings = [Finding(**_validate_finding(item, index)) for index, item in enumerate(raw_findings)]
        raw_statuses = _list(data.get("analyzer_status", []), "analyzer_status", MAX_STATUSES)
        statuses = [AnalyzerStatus(**_validate_status(item, index)) for index, item in enumerate(raw_statuses)]
        assets = _mapping(data.get("discovered_assets", {}), "discovered_assets")
        normalized_assets: dict[str, list[str]] = {}
        for key, value in assets.items():
            normalized_assets[_string(key, "discovered_assets key")] = [
                _string(item, f"discovered_assets.{key}[]") for item in _list(value, f"discovered_assets.{key}", 100_000)
            ]
        score = _validate_score(_mapping(data.get("score", {}), "score"))
        summary = _validate_summary(_mapping(data.get("summary", {}), "summary"))
        graph = _validate_graph(_mapping(data.get("capability_graph", {"nodes": [], "edges": []}), "capability_graph"))
        components = [_validate_component(item, index) for index, item in enumerate(_list(data.get("components", []), "components", 100_000))]
        suppressed = [_validate_suppressed(item, index) for index, item in enumerate(_list(data.get("suppressed_findings", []), "suppressed_findings", MAX_FINDINGS))]
        return cls(
            metadata=metadata,
            findings=findings,
            analyzer_status=statuses,
            discovered_assets=normalized_assets,
            score=dict(score),
            summary=dict(summary),
            schema_version=version,
            capability_graph=graph,
            components=components,
            suppressed_findings=suppressed,
        )


def _mapping(value: Any, label: str) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be an object")
    if len(value) > 10_000:
        raise ValueError(f"{label} contains too many properties")
    return value


def _list(value: Any, label: str, maximum: int) -> list:
    if not isinstance(value, list):
        raise ValueError(f"{label} must be an array")
    if len(value) > maximum:
        raise ValueError(f"{label} exceeds the maximum supported length")
    return value


def _string(value: Any, label: str, *, optional: bool = False) -> str | None:
    if optional and value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    if len(value) > MAX_TEXT:
        raise ValueError(f"{label} exceeds the maximum supported length")
    return value


def _validate_finding(value: Any, index: int) -> dict[str, Any]:
    item = _mapping(value, f"findings[{index}]")
    required = ("rule_id", "title", "description", "severity", "confidence", "category", "evidence", "impact", "remediation")
    result = {key: _string(item.get(key, ""), f"findings[{index}].{key}") for key in required}
    if result["severity"] not in SEVERITIES:
        raise ValueError(f"findings[{index}].severity is invalid")
    if result["confidence"] not in CONFIDENCES:
        raise ValueError(f"findings[{index}].confidence is invalid")
    result["file_path"] = _string(item.get("file_path"), f"findings[{index}].file_path", optional=True)
    line = item.get("line")
    if line is not None and (not isinstance(line, int) or isinstance(line, bool) or line < 1):
        raise ValueError(f"findings[{index}].line must be a positive integer or null")
    result["line"] = line
    result["fingerprint"] = _string(item.get("fingerprint", ""), f"findings[{index}].fingerprint")
    refs = _list(item.get("references", []), f"findings[{index}].references", 100)
    tags = _list(item.get("tags", []), f"findings[{index}].tags", 100)
    result["references"] = [_string(x, "finding reference") for x in refs]
    result["tags"] = [_string(x, "finding tag") for x in tags]
    return result


def _validate_status(value: Any, index: int) -> dict[str, Any]:
    item = _mapping(value, f"analyzer_status[{index}]")
    result = {
        "name": _string(item.get("name", "unknown"), f"analyzer_status[{index}].name"),
        "category": _string(item.get("category", "unknown"), f"analyzer_status[{index}].category"),
        "status": _string(item.get("status", "error"), f"analyzer_status[{index}].status"),
        "message": _string(item.get("message", ""), f"analyzer_status[{index}].message"),
    }
    if result["status"] not in {"completed", "not_assessed", "error", "skipped"}:
        raise ValueError(f"analyzer_status[{index}].status is invalid")
    for key, maximum in (("files_examined", 100_000), ("findings_count", MAX_FINDINGS)):
        number = item.get(key, 0)
        if not isinstance(number, int) or isinstance(number, bool) or not 0 <= number <= maximum:
            raise ValueError(f"analyzer_status[{index}].{key} must be an integer within 0..{maximum}")
        result[key] = number
    applicable = item.get("applicable", result["status"] == "completed")
    if not isinstance(applicable, bool):
        raise ValueError(f"analyzer_status[{index}].applicable must be boolean")
    result["applicable"] = applicable
    weight = item.get("weight", 0.0)
    if (not isinstance(weight, (int, float)) or isinstance(weight, bool)
            or not 0 <= weight <= 100 or (isinstance(weight, float) and not math.isfinite(weight))):
        raise ValueError(f"analyzer_status[{index}].weight must be between 0 and 100")
    result["weight"] = float(weight)
    return result


def _validate_score(item: dict) -> dict:
    value = item.get("value")
    if value is not None and (
        not isinstance(value, (int, float)) or isinstance(value, bool)
        or not 0 <= value <= 100 or (isinstance(value, float) and not math.isfinite(value))
    ):
        raise ValueError("score.value must be null or a number between 0 and 100")
    coverage = item.get("coverage_percent", 0)
    if (
        not isinstance(coverage, (int, float)) or isinstance(coverage, bool)
        or not 0 <= coverage <= 100 or (isinstance(coverage, float) and not math.isfinite(coverage))
    ):
        raise ValueError("score.coverage_percent must be between 0 and 100")
    for key in ("label", "methodology", "coverage_note", "assessment_state", "coverage_status"):
        if key in item:
            _string(item[key], f"score.{key}")
    if item.get("assessment_state", "complete") not in {"complete", "incomplete"}:
        raise ValueError("score.assessment_state must be complete or incomplete")
    if item.get("coverage_status", "broad") not in {"broad", "partial", "limited"}:
        raise ValueError("score.coverage_status must be broad, partial or limited")
    if "provisional_value" in item:
        provisional = item["provisional_value"]
        if (
            provisional is not None
            and (
                not isinstance(provisional, (int, float)) or isinstance(provisional, bool)
                or not 0 <= provisional <= 100
                or (isinstance(provisional, float) and not math.isfinite(provisional))
            )
        ):
            raise ValueError("score.provisional_value must be null or a number between 0 and 100")
    if "assessment_warnings" in item:
        item["assessment_warnings"] = [
            _string(value, "score.assessment_warnings[]")
            for value in _list(item["assessment_warnings"], "score.assessment_warnings", 100)
        ]
    for key in ("assessed_categories", "unassessed_categories"):
        if key in item:
            item[key] = [_string(x, f"score.{key}[]") for x in _list(item[key], f"score.{key}", 100)]
    for key in ("category_scores", "category_weights", "severity_penalties"):
        if key in item:
            mapping = _mapping(item[key], f"score.{key}")
            for name, number in mapping.items():
                if (
                    not isinstance(name, str) or not isinstance(number, (int, float)) or isinstance(number, bool)
                    or not 0 <= number <= 100 or (isinstance(number, float) and not math.isfinite(number))
                ):
                    raise ValueError(f"score.{key} values must be numeric and within 0..100")
    if "category_details" in item:
        details = _mapping(item["category_details"], "score.category_details")
        for cat_key, cat_value in details.items():
            if not isinstance(cat_key, str) or not isinstance(cat_value, dict):
                raise ValueError("score.category_details must map category keys to objects")
            for field_name in ("name", "key", "status", "status_label", "status_explanation", "remediation_hint"):
                if field_name in cat_value:
                    _string(cat_value[field_name], f"score.category_details.{cat_key}.{field_name}")
            if "weight" in cat_value:
                weight = cat_value["weight"]
                if (
                    not isinstance(weight, (int, float)) or isinstance(weight, bool)
                    or not 0 <= weight <= 100
                    or (isinstance(weight, float) and not math.isfinite(weight))
                ):
                    raise ValueError(f"score.category_details.{cat_key}.weight must be between 0 and 100")
                cat_value["weight"] = float(weight)
            if "score" in cat_value and cat_value["score"] is not None:
                s = cat_value["score"]
                if not isinstance(s, (int, float)) or isinstance(s, bool) or not 0 <= s <= 100:
                    raise ValueError(f"score.category_details.{cat_key}.score must be null or 0..100")
            if "finding_count" in cat_value:
                fc = cat_value["finding_count"]
                if not isinstance(fc, int) or isinstance(fc, bool) or fc < 0:
                    raise ValueError(f"score.category_details.{cat_key}.finding_count must be a non-negative integer")
    item["value"] = float(value) if value is not None else None
    item["coverage_percent"] = float(coverage)
    return dict(item)


def _validate_summary(item: dict) -> dict:
    if "severity_counts" in item:
        counts = _mapping(item["severity_counts"], "summary.severity_counts")
        for name, count in counts.items():
            if not isinstance(name, str) or not isinstance(count, int) or isinstance(count, bool) or not 0 <= count <= MAX_FINDINGS:
                raise ValueError("summary.severity_counts must contain bounded non-negative integers")
    if "risk_signals" in item:
        signals = _list(item["risk_signals"], "summary.risk_signals", 100_000)
        for index, signal in enumerate(signals):
            signal = _mapping(signal, f"summary.risk_signals[{index}]")
            for key, value in signal.items():
                if key != "related_fingerprints" and key != "related_rules":
                    if isinstance(value, str):
                        _string(value, f"summary.risk_signals[{index}].{key}")
            for key in ("related_fingerprints", "related_rules"):
                if key in signal:
                    signal[key] = [_string(x, f"risk signal {key}[]") for x in _list(signal[key], f"risk signal {key}", 1000)]
    if "assessment" in item:
        assessment = _mapping(item["assessment"], "summary.assessment")
        if assessment.get("state", "complete") not in {"complete", "incomplete"}:
            raise ValueError("summary.assessment.state must be complete or incomplete")
        if "warnings" in assessment:
            assessment["warnings"] = [
                _string(value, "summary.assessment.warnings[]")
                for value in _list(assessment["warnings"], "summary.assessment.warnings", 100)
            ]
    if "discovery" in item:
        discovery = _mapping(item["discovery"], "summary.discovery")
        for key in ("files", "total_bytes"):
            maximum = 100_000 if key == "files" else 1024 * 1024 * 1024
            if key in discovery and (
                not isinstance(discovery[key], int) or isinstance(discovery[key], bool)
                or not 0 <= discovery[key] <= maximum
            ):
                raise ValueError(f"summary.discovery.{key} must be a bounded non-negative integer")
        if "truncated" in discovery and not isinstance(discovery["truncated"], bool):
            raise ValueError("summary.discovery.truncated must be boolean")
    return dict(item)


def _validate_graph(item: dict) -> dict:
    nodes = _list(item.get("nodes", []), "capability_graph.nodes", 100_000)
    edges = _list(item.get("edges", []), "capability_graph.edges", 200_000)
    normalized_nodes = []
    seen_ids = set()
    for index, value in enumerate(nodes):
        node = _mapping(value, f"capability_graph.nodes[{index}]")
        node_id = _string(node.get("id"), f"capability_graph.nodes[{index}].id")
        if not node_id or node_id in seen_ids:
            raise ValueError(f"capability_graph.nodes[{index}].id must be non-empty and unique")
        seen_ids.add(node_id)
        normalized = {
            "id": node_id,
            "type": _string(node.get("type", "unknown"), f"capability_graph.nodes[{index}].type"),
            "label": _string(node.get("label", ""), f"capability_graph.nodes[{index}].label"),
            "source": _string(node.get("source"), f"capability_graph.nodes[{index}].source", optional=True),
        }
        attributes = _mapping(node.get("attributes", {}), f"capability_graph.nodes[{index}].attributes")
        normalized_attributes = {}
        for key, val in attributes.items():
            key = _string(key, "capability graph attribute key")
            if isinstance(val, str):
                normalized_attributes[key] = _string(val, f"capability graph attribute {key}")
            elif isinstance(val, (bool, int)):
                normalized_attributes[key] = val
            elif isinstance(val, float) and math.isfinite(val):
                normalized_attributes[key] = val
            else:
                raise ValueError(f"capability graph attribute {key} must be a scalar JSON value")
        normalized["attributes"] = normalized_attributes
        normalized_nodes.append(normalized)
    normalized_edges = []
    for index, value in enumerate(edges):
        edge = _mapping(value, f"capability_graph.edges[{index}]")
        normalized_edge = {
            key: _string(edge.get(key), f"capability_graph.edges[{index}].{key}")
            for key in ("source", "target", "relationship")
        }
        if normalized_edge["source"] not in seen_ids or normalized_edge["target"] not in seen_ids:
            raise ValueError(f"capability_graph.edges[{index}] references an unknown node")
        normalized_edges.append(normalized_edge)
    result = {"nodes": normalized_nodes, "edges": normalized_edges}
    if "semantics" in item:
        result["semantics"] = _string(item["semantics"], "capability_graph.semantics")
    return result


def _validate_component(value: Any, index: int) -> dict:
    item = _mapping(value, f"components[{index}]")
    result = {}
    for key, val in item.items():
        if isinstance(val, str):
            result[key] = _string(val, f"components[{index}].{key}")
        elif isinstance(val, bool):
            result[key] = val
        else:
            raise ValueError(f"components[{index}].{key} must be a string or boolean")
    return result


def _validate_suppressed(value: Any, index: int) -> dict:
    item = _mapping(value, f"suppressed_findings[{index}]")
    finding = _validate_finding(item.get("finding"), index)
    reason = _string(item.get("reason"), f"suppressed_findings[{index}].reason")
    expires = _string(item.get("expires"), f"suppressed_findings[{index}].expires", optional=True)
    source = _string(item.get("source", "config"), f"suppressed_findings[{index}].source")
    return {"finding": finding, "reason": reason, "expires": expires, "source": source}
