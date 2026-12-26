"""Detect selected high-impact execution and deserialization APIs."""

from __future__ import annotations

import ast
import re

from agentsl.analyzers.base import AnalyzerOutput, make_finding
from agentsl.context import ProjectContext

PY_CALLS = {
    "eval": ("ASL-EXEC-001", "Dynamic eval call", "high"),
    "exec": ("ASL-EXEC-002", "Dynamic exec call", "high"),
    "system": ("ASL-EXEC-003", "OS command execution", "high"),
    "popen": ("ASL-EXEC-004", "OS process launch", "high"),
}
JS_PATTERNS = [
    ("ASL-EXEC-005", "JavaScript eval call", re.compile(r"\beval\s*\("), "high"),
    ("ASL-EXEC-006", "Child process execution API", re.compile(r"\b(?:exec|execSync|spawn|spawnSync)\s*\("), "medium"),
    ("ASL-EXEC-007", "VM code execution API", re.compile(r"\bvm\.(?:runIn|runInNewContext|runInThisContext)\w*\s*\("), "high"),
    ("ASL-EXEC-008", "Unsafe deserialization API", re.compile(r"\b(?:pickle\.loads?|yaml\.load)\s*\("), "high"),
]


class ToolExecutionAnalyzer:
    name = "tool-execution"
    category = "tool_execution"
    weight = 12.0

    def run(self, context: ProjectContext) -> AnalyzerOutput:
        output = AnalyzerOutput()
        for path in context.files:
            suffix = path.suffix.lower()
            if suffix not in {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
                continue
            text = context.read_text(path)
            if text is None:
                continue
            output.files_examined += 1
            output.applicable = True
            if suffix == ".py":
                output.findings.extend(self._python_findings(context, path, text))
            else:
                output.findings.extend(self._javascript_findings(context, path, text))
        output.message = "Selected high-impact APIs are flagged; full data-flow and taint analysis is not implemented."
        return output

    def _python_findings(self, context, path, text):
        results = []
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return results
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = node.func.id if isinstance(node.func, ast.Name) else node.func.attr if isinstance(node.func, ast.Attribute) else ""
            full_name = _attribute_name(node.func)
            if name in PY_CALLS:
                rule, title, severity = PY_CALLS[name]
                if name in {"system", "popen"} and not full_name.startswith("os."):
                    continue
                results.append(make_finding(
                    rule_id=rule, title=title, description=f"Python code calls {full_name or name}().",
                    severity=severity, confidence="medium", category=self.category, context=context,
                    path=path, line=getattr(node, "lineno", None), evidence=f"call={full_name or name}()",
                    impact="If arguments include untrusted data, this API may execute code or commands or deserialize unsafe objects.",
                    remediation="Avoid dynamic evaluation and unsafe deserialization. Use fixed command argument arrays, input validation, and safe serialization formats."))
            elif full_name in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_call", "subprocess.check_output"} and any(
                keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) and keyword.value.value is True
                for keyword in node.keywords
            ):
                results.append(make_finding(
                    rule_id="ASL-EXEC-009", title="Subprocess invocation enables shell interpretation",
                    description=f"Python code calls {full_name}(..., shell=True).", severity="high", confidence="high",
                    category=self.category, context=context, path=path, line=getattr(node, "lineno", None), evidence=f"call={full_name}(shell=True)",
                    impact="Shell parsing can turn untrusted arguments into command execution and may enable command injection.",
                    remediation="Avoid shell=True. Pass a fixed executable and argument list, validate inputs, and constrain execution privileges."))
            elif full_name in {"pickle.load", "pickle.loads", "yaml.load"}:
                results.append(make_finding(
                    rule_id="ASL-EXEC-008", title="Unsafe deserialization API",
                    description=f"Python code calls {full_name}().", severity="high", confidence="medium",
                    category=self.category, context=context, path=path, line=getattr(node, "lineno", None), evidence=f"call={full_name}()",
                    impact="Deserializing untrusted data can execute attacker-controlled behavior in some formats and configurations.",
                    remediation="Use safe data formats and safe loader APIs; never deserialize untrusted pickle data."))
        return results

    def _javascript_findings(self, context, path, text):
        results = []
        for line_no, line in enumerate(text.splitlines(), 1):
            for rule, title, pattern, severity in JS_PATTERNS:
                if pattern.search(line):
                    results.append(make_finding(
                        rule_id=rule, title=title, description="A JavaScript/TypeScript source line uses a high-impact execution or deserialization API.",
                        severity=severity, confidence="low", category=self.category, context=context,
                        path=path, line=line_no, evidence=f"API pattern={title}",
                        impact="The API may be dangerous when supplied with untrusted input or insufficiently constrained data.",
                        remediation="Avoid evaluating untrusted strings, validate inputs, and prefer safer APIs."))
        return results


def _attribute_name(node) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))
