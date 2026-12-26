"""Safe, portable report writers: JSON, HTML, Markdown, SARIF and SBOM."""

from __future__ import annotations

import html
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from secrets import token_urlsafe
from urllib.parse import quote
from uuid import uuid4

from agentsl import __version__
from agentsl.io_utils import atomic_write_text
from agentsl.json_utils import strict_json_loads
from agentsl.models import ScanResult

FORMATS = {"json", "html", "md", "sarif", "graph", "cyclonedx", "spdx"}
MAX_REPORT_BYTES = 50 * 1024 * 1024


def write_reports(result: ScanResult, output_dir: Path, formats: list[str]) -> list[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for fmt in formats:
        if fmt not in FORMATS:
            raise ValueError(f"Unsupported report format: {fmt}")
        filename = {"cyclonedx": "agentsl-sbom.cdx.json", "spdx": "agentsl-sbom.spdx.json", "graph": "agentsl-capability-graph.json"}.get(fmt, f"agentsl-report.{fmt}")
        path = output_dir / filename
        writers = {
            "json": lambda: _json(result.to_dict()), "html": lambda: render_html(result),
            "md": lambda: render_markdown(result), "sarif": lambda: _json(render_sarif(result)),
            "graph": lambda: _json(render_capability_graph(result)),
            "cyclonedx": lambda: _json(render_cyclonedx(result)), "spdx": lambda: _json(render_spdx(result)),
        }
        atomic_write_text(path, writers[fmt]())
        written.append(path)
    return written


def load_result(path: Path) -> ScanResult:
    if path.stat().st_size > MAX_REPORT_BYTES:
        raise ValueError("Report JSON exceeds the 50 MB safety limit")
    try:
        data = strict_json_loads(path.read_text(encoding="utf-8"), parse_float=_parse_finite_float)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"Report is not valid strict UTF-8 JSON: {exc}") from exc
    return ScanResult.from_dict(data)


def render_markdown(result: ScanResult) -> str:
    score = result.score.get("value")
    assessment_state = result.score.get("assessment_state", "complete")
    if assessment_state == "incomplete":
        provisional = result.score.get("provisional_value")
        score_text = "Incomplete assessment" if provisional is None else f"Incomplete assessment (provisional {_safe_text(provisional)}/100; not a final score)"
    else:
        score_text = "Not assessed" if score is None else f"{_safe_text(score)}/100 ({_safe_text(result.score.get('label', ''))})"
    lines = [
        "# AgentSecurityLab Security Report", "",
        f"- **Target:** `{_md_inline(result.metadata.target)}`",
        f"- **Completed:** {_md_inline(result.metadata.completed_at)}",
        f"- **AgentSecurityLab:** {_md_inline(result.metadata.agentsl_version)}",
        f"- **Score:** {score_text}",
        f"- **Assessment state:** {assessment_state}",
        f"- **Assessment coverage:** {_safe_text(result.score.get('coverage_percent', 0))}% ({_md_inline(result.score.get('coverage_status', 'unknown'))})",
        f"- **Findings:** {len(result.findings)}",
        f"- **Suppressed findings:** {len(result.suppressed_findings)}", "",
        "## Severity summary", "", "| Severity | Count |", "|---|---:|",
    ]
    severity_counts = result.summary.get("severity_counts", {})
    if isinstance(severity_counts, dict):
        for severity, count in severity_counts.items():
            lines.append(f"| {_md_inline(severity.title())} | {_safe_int(count)} |")
    signals = result.summary.get("risk_signals", [])
    lines.extend(["", "## Co-location review signals", ""])
    if not isinstance(signals, list) or not signals:
        lines.append("No co-location review signals were generated.")
    else:
        for signal in signals:
            if not isinstance(signal, dict):
                continue
            lines.extend([
                f"### [{_md_inline(_safe_text(signal.get('severity', 'unknown')).upper())}] {_md_inline(signal.get('title', 'Review signal'))}", "",
                f"- **Signal:** `{_md_inline(signal.get('signal_id', ''))}`",
                f"- **File:** `{_md_inline(signal.get('file_path', ''))}`",
                f"- **Confidence:** {_md_inline(signal.get('confidence', 'low'))}",
                _md_inline(signal.get("rationale", "")), "",
                f"**Recommendation:** {_md_inline(signal.get('recommendation', ''))}", "",
                f"_Note: {_md_inline(signal.get('disclaimer', 'Review signal only.'))}_", "",
            ])
    lines.extend(["## Findings", ""])
    if not result.findings:
        lines.append("No findings were produced by the applicable analyzers. This is not proof that the project is secure.")
    for finding in result.findings:
        location = f"`{_md_inline(finding.file_path)}`" if finding.file_path else "(project-wide)"
        if finding.line:
            location += f":{finding.line}"
        lines.extend([
            f"### [{finding.severity.upper()}] {_md_inline(finding.title)}", "",
            f"- **Rule:** `{_md_inline(finding.rule_id)}`",
            f"- **Category:** `{_md_inline(finding.category)}`",
            f"- **Location:** {location}",
            f"- **Confidence:** {finding.confidence}",
            f"- **Fingerprint:** `{finding.fingerprint}`", "",
            _md_inline(finding.description), "",
            f"**Evidence:** {_md_inline(finding.evidence)}", "",
            f"**Potential impact:** {_md_inline(finding.impact)}", "",
            f"**Recommended remediation:** {_md_inline(finding.remediation)}", "",
        ])
        for reference in finding.references:
            lines.append(f"- Reference: {_md_inline(reference)}")
        if finding.references:
            lines.append("")
    lines.extend(["## Analyzer coverage", "", "| Analyzer | Category | Status | Applicable | Files | Message |", "|---|---|---|---:|---:|---|"])
    for status in result.analyzer_status:
        msg = _md_inline(status.message).replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {_md_inline(status.name)} | {_md_inline(status.category)} | {status.status} | {'yes' if status.applicable else 'no'} | {status.files_examined} | {msg} |")
    graph = result.capability_graph if isinstance(result.capability_graph, dict) else {"nodes": [], "edges": []}
    lines.extend(["", "## Capability inventory", "", f"- Nodes: {len(graph.get('nodes', []))}",
                  f"- Relationships: {len(graph.get('edges', []))}",
                  f"- Semantics: {_md_inline(graph.get('semantics', 'Static inventory only.'))}", ""])
    for node in graph.get("nodes", []):
        if isinstance(node, dict):
            lines.append(f"- **{_md_inline(node.get('type', 'asset'))}** `{_md_inline(node.get('label', 'unnamed'))}` — `{_md_inline(node.get('source') or '')}`")
    if graph.get("edges"):
        lines.extend(["", "### Relationships", ""])
        for edge in graph["edges"]:
            if isinstance(edge, dict):
                lines.append(f"- `{_md_inline(edge.get('source', ''))}` — *{_md_inline(edge.get('relationship', 'related'))}* → `{_md_inline(edge.get('target', ''))}`")
    lines.extend(["", "## Suppressed findings", ""])
    if result.suppressed_findings:
        for item in result.suppressed_findings:
            finding = item.get("finding", {}) if isinstance(item, dict) else {}
            lines.append(f"- `{_md_inline(finding.get('rule_id', 'unknown'))}` `{_md_inline(finding.get('file_path') or '')}` — {_md_inline(item.get('reason', 'No reason provided'))} (expires: {_md_inline(item.get('expires') or 'not set')})")
    else:
        lines.append("None.")
    lines.extend(["", "## Limitations", "", "This report contains static heuristic findings and optional advisory lookups when explicitly enabled. It is not a penetration test, certification, or proof of security. Unassessed categories are not considered safe. Review evidence, references and false positives before acting.", ""])
    return "\n".join(lines)


def render_html(result: ScanResult) -> str:
    """Render a self-contained report. All data is escaped for both HTML and script contexts."""
    data = _safe_script_json(result.to_dict())
    script_nonce = token_urlsafe(18)
    score = result.score.get("value")
    assessment_state = result.score.get("assessment_state", "complete")
    if assessment_state == "incomplete":
        provisional = result.score.get("provisional_value")
        score_label = "Incomplete assessment"
        if provisional is not None:
            score_label += f" · provisional { _safe_text(provisional) }/100"
    else:
        score_label = "Not assessed" if score is None else f"{_safe_text(score)}/100"
    target = html.escape(_safe_text(result.metadata.target), quote=True)
    completed = html.escape(result.metadata.completed_at, quote=True)
    coverage = _bounded_percent(result.score.get("coverage_percent", 0))
    coverage_status = _safe_text(result.score.get("coverage_status", "unknown"))
    risk_signals = result.summary.get("risk_signals", [])
    risk_cards = "".join(
        f'<article class="finding"><h3><span class="sev {html.escape(_severity_class(item.get("severity")), quote=True)}">{html.escape(_safe_text(item.get("severity", "unknown")).upper())}</span> &nbsp;{html.escape(_safe_text(item.get("title", "Review signal")))}</h3>'
        f'<div class="meta">{html.escape(_safe_text(item.get("signal_id", "")))} · {html.escape(_safe_text(item.get("file_path", "")))}</div>'
        f'<p>{html.escape(_safe_text(item.get("rationale", "")))}</p><p><strong>Recommendation:</strong> {html.escape(_safe_text(item.get("recommendation", "")))}</p>'
        f'<p class="meta">{html.escape(_safe_text(item.get("disclaimer", "Review signal only.")))}</p></article>'
        for item in risk_signals if isinstance(item, dict)
    ) if isinstance(risk_signals, list) else ""
    if not risk_cards:
        risk_cards = '<div class="empty">No co-location review signals were generated.</div>'
    statuses = "".join(
        f'<tr><td>{html.escape(s.name)}</td><td>{html.escape(s.category)}</td><td>{html.escape(s.status)}</td><td>{"Yes" if s.applicable else "No"}</td><td>{s.files_examined}</td><td>{html.escape(s.message)}</td></tr>'
        for s in result.analyzer_status
    )
    graph = result.capability_graph if isinstance(result.capability_graph, dict) else {"nodes": [], "edges": []}
    graph_nodes = "".join(
        f'<tr><td>{html.escape(_safe_text(node.get("type", "asset")))}</td><td>{html.escape(_safe_text(node.get("label", "")))}</td><td>{html.escape(_safe_text(node.get("source", "")))}</td></tr>'
        for node in graph.get("nodes", []) if isinstance(node, dict)
    ) or '<tr><td colspan="3">No capability assets were discovered.</td></tr>'
    graph_edges = "".join(
        f'<li><code>{html.escape(_safe_text(edge.get("source", "")))}</code> — {html.escape(_safe_text(edge.get("relationship", "related")))} → <code>{html.escape(_safe_text(edge.get("target", "")))}</code></li>'
        for edge in graph.get("edges", []) if isinstance(edge, dict)
    ) or '<li>No explicit relationships were discovered.</li>'

    # Category detail cards for the score breakdown
    category_details = result.score.get("category_details", {})
    category_cards = ""
    if isinstance(category_details, dict):
        sorted_cats = sorted(
            ((key, value) for key, value in category_details.items() if isinstance(value, dict)),
            key=lambda kv: (
                0 if kv[1].get("status") == "assessed" else 1,
                -_bounded_percent(kv[1].get("weight", 0)),
            ),
        )
        for cat_key, cat_info in sorted_cats:
            if not isinstance(cat_info, dict):
                continue
            status = cat_info.get("status", "unknown")
            cat_score = cat_info.get("score")
            score_display = "—" if cat_score is None else f"{cat_score}/100"
            status_class = "cat-assessed" if status == "assessed" else "cat-not-assessed"
            status_badge = (
                f'<span class="cat-badge {status_class}">{html.escape(_safe_text(cat_info.get("status_label", "Unknown")))}</span>'
            )
            weight = _bounded_percent(cat_info.get("weight", 0))
            finding_count = _safe_int(cat_info.get("finding_count", 0))
            category_cards += f'''
            <div class="category-card">
                <div class="category-header">
                    <div class="category-info">
                        <span class="cat-name">{html.escape(cat_info.get("name", cat_key))}</span>
                        {status_badge}
                    </div>
                    <div class="category-score">{html.escape(score_display)}</div>
                </div>
                <div class="category-bar">
                    <div class="category-bar-fill" style="width: {weight:.1f}%;" data-weight="{weight:.1f}"></div>
                </div>
                <div class="category-meta">
                    <span>Weight: {weight:.1f}</span>
                    <span>Findings: {finding_count}</span>
                    <span>{html.escape(cat_info.get("status_explanation", ""))}</span>
                </div>
                <p class="category-hint">{html.escape(cat_info.get("remediation_hint", ""))}</p>
            </div>'''
    warning_items = result.score.get("assessment_warnings", [])
    warning_html = "".join(
        f"<li>{html.escape(_safe_text(item))}</li>"
        for item in warning_items if isinstance(item, str)
    ) if isinstance(warning_items, list) else ""
    assessment_notice = (
        f'<section class="assessment-warning" role="alert"><strong>Incomplete assessment — do not interpret this as a clean security result.</strong>'
        f'<p>The provisional score is withheld because the scanner could not inspect the full target or complete every analyzer.</p><ul>{warning_html}</ul></section>'
        if assessment_state == "incomplete" else ""
    )
    return f'''<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{script_nonce}'; base-uri 'none'; form-action 'none'; object-src 'none'">
<title>AgentSecurityLab Report</title>
<style>
:root{{color-scheme:dark;--bg:#0b1020;--panel:#131b2f;--line:#26334d;--text:#e7edf8;--muted:#9aabc6;--accent:#67d5f5}}*{{box-sizing:border-box}}body{{margin:0;background:radial-gradient(circle at 20% 0%,#172746,var(--bg) 42%);color:var(--text);font:15px/1.55 Inter,system-ui,Segoe UI,sans-serif}}main{{max-width:1180px;margin:0 auto;padding:36px 22px 70px}}header{{display:flex;justify-content:space-between;align-items:flex-start;gap:20px;margin-bottom:26px}}h1{{font-size:clamp(28px,5vw,42px);margin:0;letter-spacing:-1px}}h2{{font-size:19px;margin:0 0 16px}}p{{color:var(--muted)}}.eyebrow{{color:var(--accent);font-weight:700;letter-spacing:.13em;text-transform:uppercase;font-size:11px}}.panel,.stat{{background:linear-gradient(145deg,#17223a,#10182a);border:1px solid var(--line);border-radius:16px;padding:20px;box-shadow:0 14px 40px #0002}}.stats{{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:13px;margin:22px 0}}.stat strong{{display:block;font-size:29px;letter-spacing:-1px}}.stat span{{color:var(--muted);font-size:12px}}.grid{{display:grid;grid-template-columns:1.15fr .85fr;gap:16px;margin:16px 0}}.bar{{height:9px;background:#28344b;border-radius:20px;overflow:hidden}}.bar>i{{display:block;height:100%;background:linear-gradient(90deg,#43c6ac,#67d5f5)}}.toolbar{{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:14px}}input,select{{background:#0b1427;color:var(--text);border:1px solid var(--line);border-radius:9px;padding:10px 12px}}input{{flex:1;min-width:190px}}table{{width:100%;border-collapse:collapse;font-size:13px}}th,td{{padding:11px 9px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}}th{{color:var(--muted);font-weight:600}}.sev{{font-size:10px;font-weight:800;letter-spacing:.07em;padding:4px 7px;border-radius:20px;background:#34415a}}.critical,.high{{color:#ff8797;background:#492331}}.medium{{color:#ffd18c;background:#48351f}}.low{{color:#92d8ff;background:#17384c}}.info,.unknown{{color:#aab8d2}}.finding{{padding:16px 0;border-bottom:1px solid var(--line)}}.finding:last-child{{border:0}}.finding h3{{margin:0 0 6px;font-size:15px}}.meta{{color:var(--muted);font-size:12px}}.detail{{display:grid;grid-template-columns:130px 1fr;gap:6px;margin-top:12px;font-size:13px}}.detail b{{color:var(--muted)}}.empty{{padding:22px;color:var(--muted);text-align:center}}footer{{color:var(--muted);font-size:12px;margin-top:22px}}.assessment-warning{{margin:16px 0;padding:16px;border:1px solid #8a5a31;background:#3a281c;border-radius:12px;color:#ffe0b3}}.assessment-warning p{{margin:6px 0;color:#f1d2aa}}.assessment-warning ul{{margin:8px 0 0;padding-left:22px}}@media(max-width:760px){{.stats{{grid-template-columns:repeat(2,1fr)}}.grid{{grid-template-columns:1fr}}header{{display:block}}table{{font-size:12px}}}}
</style><style>
/* Category score cards */
.categories-panel{{margin-top:24px}}.category-grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:14px;margin-top:16px}}.category-card{{background:linear-gradient(145deg,#17223a,#10182a);border:1px solid var(--line);border-radius:12px;padding:16px}}.category-header{{display:flex;justify-content:space-between;align-items:baseline;gap:10px;margin-bottom:10px}}.category-info{{display:flex;align-items:center;gap:8px}}.cat-name{{font-weight:600;color:var(--text)}}.cat-badge{{font-size:10px;font-weight:700;padding:2px 8px;border-radius:10px;letter-spacing:.05em}}.cat-assessed{{color:#43c6ac;background:#143327;border:1px solid #2d5a3e}}.cat-not-assessed{{color:#aab8d2;background:#252a3a;border:1px solid #444a5e}}.category-score{{font-size:20px;font-weight:700;color:var(--accent)}}.category-bar{{height:6px;background:#28344b;border-radius:3px;overflow:hidden;margin:8px 0}}.category-bar-fill{{display:block;height:100%;background:linear-gradient(90deg,#43c6ac,#67d5f5);transition:width 0.6s ease}}.category-meta{{display:flex;gap:12px;font-size:11px;color:var(--muted);margin-bottom:8px}}.category-hint{{font-size:12px;color:var(--muted);margin:0;line-height:1.4}}
</style></head><body><main>
<header><div><div class="eyebrow">Local security assessment</div><h1>AgentSecurityLab</h1><p>AI Agent Security. Tested. Measured. Explained.</p></div><div class="meta">Completed<br><strong>{completed}</strong><br><br>Target<br><strong>{target}</strong></div></header>
{assessment_notice}
<section class="stats">
<div class="stat"><span>Agent Security Score</span><strong>{html.escape(score_label)}</strong><span>{html.escape(_safe_text(result.score.get('label', '')))} · conditional on assessed categories</span></div>
<div class="stat"><span>Assessment coverage</span><strong>{coverage:.1f}%</strong><span>{html.escape(coverage_status.title())} weighted category coverage</span></div>
<div class="stat"><span>Total findings</span><strong>{len(result.findings)}</strong><span>Static heuristic results</span></div>
<div class="stat"><span>Suppressed</span><strong>{len(result.suppressed_findings)}</strong><span>Review suppressions and expiry</span></div>
</section>
<section class="panel categories-panel"><h2>Category Assessment Detail</h2><p>Each category shows whether it was assessed (relevant assets found) or not assessed (no applicable assets discovered). <strong>Not assessed does not mean safe.</strong></p><div class="category-grid">{category_cards}</div></section>
<section class="grid"><div class="panel"><h2>Assessment coverage</h2><div class="bar"><i style="width:{coverage:.1f}%"></i></div><p>{html.escape(', '.join(result.score.get('assessed_categories', [])) or 'No categories assessed')}</p><p style="font-size:12px;color:var(--muted);margin-top:8px">{html.escape(', '.join(result.score.get('unassessed_categories', [])) or 'All categories assessed')}</p></div><div class="panel"><h2>Severity distribution</h2><table><tbody>{''.join(f'<tr><td><span class="sev {html.escape(_severity_class(k), quote=True)}">{html.escape(_safe_text(k).upper())}</span></td><td>{_safe_int(v)}</td></tr>' for k, v in (result.summary.get('severity_counts', {}) or {}).items() if isinstance(k, str))}</tbody></table></div></section>
<section class="panel"><h2>Co-location review signals</h2>{risk_cards}</section>
<section class="panel" style="margin-top:16px"><h2>Findings</h2><div class="toolbar"><input id="q" type="search" placeholder="Filter by title, rule, path, evidence…"><select id="severity"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option><option>info</option><option>unknown</option></select></div><div id="findings"></div></section>
<section class="panel" style="margin-top:16px"><h2>Capability inventory</h2><p>{len(graph.get('nodes', []))} nodes · {len(graph.get('edges', []))} relationships. {html.escape(_safe_text(graph.get('semantics', 'Static inventory only.')))}</p><table><thead><tr><th>Type</th><th>Asset</th><th>Source</th></tr></thead><tbody>{graph_nodes}</tbody></table><h3>Relationships</h3><ul>{graph_edges}</ul></section>
<section class="panel" style="margin-top:16px"><h2>Analyzer status</h2><table><thead><tr><th>Analyzer</th><th>Category</th><th>Status</th><th>Applicable</th><th>Files</th><th>Notes</th></tr></thead><tbody>{statuses}</tbody></table></section>
<footer>Generated by AgentSecurityLab {html.escape(result.metadata.agentsl_version)}. Static analysis only; not a certification or proof of security. Review findings and limitations before relying on this report.</footer>
</main><script id="report-data" type="application/json">{data}</script>
<script nonce="{script_nonce}">
'use strict';const report=JSON.parse(document.getElementById('report-data').textContent);const root=document.getElementById('findings');const q=document.getElementById('q');const sev=document.getElementById('severity');
function esc(s){{return String(s??'').replace(/[&<>"']/g,c=>({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));}}
function draw(){{const term=q.value.toLowerCase();const level=sev.value;const rows=report.findings.filter(f=>(!level||f.severity===level)&&[f.title,f.rule_id,f.file_path,f.evidence,f.description].join(' ').toLowerCase().includes(term));if(!rows.length){{root.textContent='No matching findings.';return;}}root.innerHTML=rows.map(f=>`<article class="finding"><h3><span class="sev ${{esc(f.severity)}}">${{esc(f.severity.toUpperCase())}}</span> &nbsp;${{esc(f.title)}}</h3><div class="meta">${{esc(f.rule_id)}} · ${{esc(f.category)}} · ${{esc(f.file_path||'project-wide')}}${{f.line?':'+f.line:''}} · confidence: ${{esc(f.confidence)}}</div><p>${{esc(f.description)}}</p><div class="detail"><b>Evidence</b><span>${{esc(f.evidence)}}</span><b>Impact</b><span>${{esc(f.impact)}}</span><b>Remediation</b><span>${{esc(f.remediation)}}</span></div></article>`).join('');}}
q.addEventListener('input',draw);sev.addEventListener('change',draw);draw();
</script></body></html>'''


def render_capability_graph(result: ScanResult) -> dict:
    graph = result.capability_graph if isinstance(result.capability_graph, dict) else {"nodes": [], "edges": []}
    return {
        "format": "agentsl-capability-graph-v1",
        "generated_by": {"name": "AgentSecurityLab", "version": __version__},
        "target": result.metadata.target,
        "semantics": graph.get("semantics", "Static inventory only; not runtime reachability."),
        "nodes": graph.get("nodes", []),
        "edges": graph.get("edges", []),
    }


def render_sarif(result: ScanResult) -> dict:
    rules = {}
    results = []
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note", "unknown": "warning"}
    for finding in result.findings:
        rules.setdefault(finding.rule_id, {
            "id": finding.rule_id, "name": finding.title,
            "shortDescription": {"text": finding.title}, "fullDescription": {"text": finding.description},
            "defaultConfiguration": {"level": level_map.get(finding.severity, "warning")},
            "help": {"text": finding.remediation},
            "properties": {"category": finding.category, "confidence": finding.confidence, "tags": finding.tags},
        })
        location = {}
        if finding.file_path:
            artifact = {"uri": quote(finding.file_path.replace("\\", "/"), safe="/:._-")}
            region = {"startLine": finding.line} if finding.line else {}
            location = {"physicalLocation": {"artifactLocation": artifact, **({"region": region} if region else {})}}
        results.append({
            "ruleId": finding.rule_id, "level": level_map.get(finding.severity, "warning"),
            "message": {"text": f"{finding.description} Evidence: {finding.evidence} Remediation: {finding.remediation}"},
            "locations": [location] if location else [],
            "partialFingerprints": {"agentSecurityLab/v1": finding.fingerprint},
            "properties": {"severity": finding.severity, "confidence": finding.confidence, "category": finding.category},
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "AgentSecurityLab", "version": __version__,
                             "informationUri": "https://github.com/danimm09/AgentSecurityLab", "rules": list(rules.values())}},
        "invocations": [{"executionSuccessful": not any(s.status == "error" for s in result.analyzer_status)}],
        "results": results,
    }]}


def render_cyclonedx(result: ScanResult) -> dict:
    components = []
    for item in result.components:
        name, version, purl = item.get("name"), item.get("version"), item.get("purl")
        if not all(isinstance(value, str) and value for value in (name, version, purl)):
            continue
        component = {"type": "library", "bom-ref": purl, "name": name, "version": version,
                     "purl": purl, "properties": [{"name": "agentsl:source", "value": str(item.get("source", "unknown"))},
                                                     {"name": "agentsl:direct", "value": str(bool(item.get("direct", True))).lower()}]}
        if item.get("direct", True):
            component["scope"] = "required"
        components.append(component)
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(),
                         "tools": [{"vendor": "AgentSecurityLab", "name": "AgentSecurityLab", "version": __version__}]},
            "components": components}


def render_spdx(result: ScanResult) -> dict:
    packages = []
    relationships = []
    for index, item in enumerate(result.components, start=1):
        name, version, purl = item.get("name"), item.get("version"), item.get("purl")
        if not all(isinstance(value, str) and value for value in (name, version, purl)):
            continue
        spdx_id = f"SPDXRef-Package-{index}"
        packages.append({"name": name, "SPDXID": spdx_id, "versionInfo": version,
                         "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
                         "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl}]})
        relationships.append({"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": spdx_id})
    return {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
            "name": "AgentSecurityLab dependency inventory", "documentNamespace": f"urn:uuid:{uuid4()}",
            "creationInfo": {"creators": ["Tool: AgentSecurityLab-" + __version__], "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
            "packages": packages, "relationships": relationships}


def render_comparison_markdown(data: dict) -> str:
    lines = [
        "# AgentSecurityLab Audit Comparison", "",
        f"- **Old target:** `{_md_inline(data['old_target'])}`",
        f"- **New target:** `{_md_inline(data['new_target'])}`",
        f"- **Score:** {data['old_score']} → {data['new_score']} (delta: {data['score_delta']})", "",
        "## Summary", "", "| Resolved | Introduced | Unchanged |", "|---:|---:|---:|",
        f"| {data['counts']['resolved']} | {data['counts']['introduced']} | {data['counts']['unchanged']} |", "",
    ]
    for key, title in (("introduced", "Introduced"), ("resolved", "Resolved")):
        lines.extend([f"## {title}", ""])
        if not data[key]:
            lines.append("None.")
        else:
            for item in data[key]:
                lines.append(f"- **{item['severity'].upper()}** `{_md_inline(item['rule_id'])}` — {_md_inline(item['title'])} ({_md_inline(item.get('file_path') or 'project-wide')})")
        lines.append("")
    lines.extend([_md_inline(data["note"]), ""])
    return "\n".join(lines)


def _reject_json_constant(value: str):
    raise ValueError(f"Invalid JSON constant: {value}")


def _parse_finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("JSON number is outside the finite numeric range")
    return number


def _json(value: dict) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n"


def _safe_script_json(value: dict) -> str:
    # JSON inside an HTML script element must never contain a literal '<' (not even '</script').
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
            .replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def _safe_text(value) -> str:
    if value is None or isinstance(value, (str, int, float, bool)):
        return str(value if value is not None else "")
    return "[invalid value]"


def _safe_int(value) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _bounded_percent(value) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    if not math.isfinite(number):
        return 0.0
    return max(0.0, min(100.0, number))


def _severity_class(value) -> str:
    return value if value in {"critical", "high", "medium", "low", "info", "unknown"} else "unknown"


def _md_inline(value) -> str:
    """Escape untrusted content as a single safe Markdown inline fragment."""
    text = str(value if value is not None else "").replace("\r", " ").replace("\n", " ")
    # Escape CommonMark punctuation to prevent raw HTML, link, table, and heading injection.
    return re.sub(r"([\\`*_{}\[\]()#+\-.!<>|])", r"\\\1", text)
