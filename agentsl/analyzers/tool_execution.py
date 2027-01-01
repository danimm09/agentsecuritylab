"""Detect selected high-impact execution and deserialization APIs.

The Python checks resolve only statically visible imports. They deliberately prefer
missing a questionable call over treating every object method named eval or exec
as Python's built-in evaluator.
"""

from __future__ import annotations

import ast
import re

from agentsl.analyzers.base import AnalyzerOutput, make_finding
from agentsl.context import ProjectContext

PY_CALLS = {
    "builtins.eval": ("ASL-EXEC-001", "Dynamic eval call", "high"),
    "builtins.exec": ("ASL-EXEC-002", "Dynamic exec call", "high"),
    "os.system": ("ASL-EXEC-003", "OS command execution", "high"),
    "os.popen": ("ASL-EXEC-004", "OS process launch", "high"),
}
SUBPROCESS_CALLS = {
    "subprocess.run", "subprocess.Popen", "subprocess.call",
    "subprocess.check_call", "subprocess.check_output",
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
            source = context.read_text(path)
            if source is None:
                continue
            output.files_examined += 1
            output.applicable = True
            if suffix == ".py":
                try:
                    output.findings.extend(self._python_findings(context, path, source))
                except SyntaxError as exc:
                    line = f" at line {exc.lineno}" if exc.lineno else ""
                    output.errors.append(
                        f"{context.relative(path)}: Python syntax could not be parsed{line}; "
                        "tool-execution coverage for this file is incomplete."
                    )
            else:
                output.findings.extend(self._javascript_findings(context, path, source))
        output.message = (
            "Python calls are resolved from statically visible imports and builtins; "
            "JavaScript/TypeScript checks remain lexical. Full data-flow and taint analysis is not implemented."
        )
        return output

    def _python_findings(self, context, path, source):
        results = []
        tree = ast.parse(source, filename=context.relative(path))
        module_aliases, imported_names = _import_aliases(tree)
        safe_loader_names = _safe_yaml_loader_names(tree, module_aliases, imported_names)
        parents = {
            child: parent
            for parent in ast.walk(tree)
            for child in ast.iter_child_nodes(parent)
        }

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue

            scope_chain = _enclosing_scopes(node, parents)
            local_bindings, visible_modules, visible_imports = _symbols_for_scopes(scope_chain)
            resolved = _resolve_call_name(node.func, visible_modules, visible_imports)
            builtin_name = None
            if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
                imported_builtin = visible_imports.get(node.func.id)
                if imported_builtin in {"builtins.eval", "builtins.exec"}:
                    builtin_name = imported_builtin
                elif (
                    node.func.id not in local_bindings
                    and node.func.id not in visible_imports
                    and node.func.id not in visible_modules
                ):
                    builtin_name = f"builtins.{node.func.id}"
            elif resolved in {"builtins.eval", "builtins.exec"}:
                builtin_name = resolved

            rule_key = builtin_name or resolved
            if rule_key in PY_CALLS:
                rule, title, severity = PY_CALLS[rule_key]
                results.append(make_finding(
                    rule_id=rule, title=title,
                    description=f"Python code calls {rule_key}().",
                    severity=severity, confidence="high" if rule_key.startswith("builtins.") else "medium",
                    category=self.category, context=context, path=path,
                    line=getattr(node, "lineno", None), evidence=f"call={rule_key}()",
                    impact="This API can execute code or commands. Risk depends on whether untrusted input can reach its arguments.",
                    remediation="Avoid dynamic evaluation and command execution where possible. Use fixed command argument arrays, validate inputs, and constrain execution privileges.",
                ))
            elif resolved in SUBPROCESS_CALLS and _shell_true(node):
                results.append(make_finding(
                    rule_id="ASL-EXEC-009", title="Subprocess invocation enables shell interpretation",
                    description=f"Python code calls {resolved}(..., shell=True).",
                    severity="high", confidence="high", category=self.category, context=context,
                    path=path, line=getattr(node, "lineno", None), evidence=f"call={resolved}(shell=True)",
                    impact="Shell parsing can turn untrusted arguments into command execution and may enable command injection.",
                    remediation="Avoid shell=True. Pass a fixed executable and argument list, validate inputs, and constrain execution privileges.",
                ))
            elif resolved in {"pickle.load", "pickle.loads", "yaml.load", "yaml.load_all"}:
                if resolved.startswith("yaml.") and _uses_safe_yaml_loader(
                    node, safe_loader_names, module_aliases, imported_names
                ):
                    continue
                results.append(make_finding(
                    rule_id="ASL-EXEC-008", title="Unsafe deserialization API",
                    description=f"Python code calls {resolved}().",
                    severity="high", confidence="medium", category=self.category, context=context,
                    path=path, line=getattr(node, "lineno", None), evidence=f"call={resolved}()",
                    impact="Deserializing untrusted data can execute attacker-controlled behavior in some formats and configurations.",
                    remediation="Use safe data formats and safe loader APIs; never deserialize untrusted pickle data.",
                ))
        return results

    def _javascript_findings(self, context, path, source):
        results = []
        for line_no, line in enumerate(source.splitlines(), 1):
            for rule, title, pattern, severity in JS_PATTERNS:
                if pattern.search(line):
                    results.append(make_finding(
                        rule_id=rule, title=title,
                        description="A JavaScript/TypeScript source line uses a high-impact execution or deserialization API.",
                        severity=severity, confidence="low", category=self.category, context=context,
                        path=path, line=line_no, evidence=f"API pattern={title}",
                        impact="The API may be dangerous when supplied with untrusted input or insufficiently constrained data.",
                        remediation="Avoid evaluating untrusted strings, validate inputs, and prefer safer APIs.",
                    ))
        return results


def _import_aliases(tree):
    module_aliases = {}
    imported_names = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound_name = alias.asname or alias.name.split(".", 1)[0]
                imported_module = alias.name if alias.asname else alias.name.split(".", 1)[0]
                module_aliases[bound_name] = imported_module
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                imported_names[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return module_aliases, imported_names


_FUNCTION_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_SCOPE_TYPES = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef,
                ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _enclosing_scopes(node, parents):
    """Return lexical scopes from inner to outer, excluding class scopes inside methods."""
    scopes = []
    inside_function = False
    current = parents.get(node)
    while current is not None:
        if isinstance(current, _FUNCTION_SCOPES):
            scopes.append(current)
            inside_function = True
        elif isinstance(current, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            first_iter = current.generators[0].iter if current.generators else None
            if first_iter is None or not _is_within_scope_part(node, first_iter, current, parents):
                scopes.append(current)
        elif isinstance(current, ast.ClassDef):
            if not inside_function:
                scopes.append(current)
        elif isinstance(current, ast.Module):
            scopes.append(current)
            break
        current = parents.get(current)
    return scopes


def _is_within_scope_part(node, ancestor, boundary, parents):
    """Check whether node is nested under ancestor before reaching boundary."""
    current = node
    while current is not None and current is not boundary:
        if current is ancestor:
            return True
        current = parents.get(current)
    return False


def _symbols_for_scopes(scopes):
    """Merge visible names/imports while preserving inner-scope shadowing."""
    bound_names = set()
    module_aliases = {}
    imported_names = {}
    for scope in scopes:
        local_bound, local_modules, local_imports = _scope_symbols(scope)
        for name in local_bound:
            if name not in bound_names and name not in imported_names and name not in module_aliases:
                bound_names.add(name)
        for name, value in local_modules.items():
            if name not in bound_names and name not in imported_names and name not in module_aliases:
                module_aliases[name] = value
        for name, value in local_imports.items():
            if name not in bound_names and name not in imported_names and name not in module_aliases:
                imported_names[name] = value
    return bound_names, module_aliases, imported_names


def _scope_symbols(scope):
    """Collect direct local bindings and imports without leaking nested scopes."""
    bound = set()
    module_aliases = {}
    imported_names = {}
    global_names = set()
    nonlocal_names = set()

    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        arguments = (
            scope.args.posonlyargs + scope.args.args + scope.args.kwonlyargs
            + ([scope.args.vararg] if scope.args.vararg else [])
            + ([scope.args.kwarg] if scope.args.kwarg else [])
        )
        bound.update(argument.arg for argument in arguments)
        body = [scope.body] if isinstance(scope, ast.Lambda) else scope.body
    elif isinstance(scope, (ast.ClassDef, ast.Module)):
        body = scope.body
    elif isinstance(scope, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
        body = list(scope.generators)
        body.extend([scope.key, scope.value] if isinstance(scope, ast.DictComp) else [scope.elt])
    else:
        return bound, module_aliases, imported_names

    ordinary_bindings = set(bound)

    def visit(node):
        if isinstance(node, _SCOPE_TYPES) and node is not scope:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                ordinary_bindings.add(node.name)
            return
        if isinstance(node, ast.Global):
            global_names.update(node.names)
            return
        if isinstance(node, ast.Nonlocal):
            nonlocal_names.update(node.names)
            return
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            ordinary_bindings.add(node.id)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.asname or alias.name.split(".", 1)[0]
                imported_module = alias.name if alias.asname else alias.name.split(".", 1)[0]
                module_aliases[name] = imported_module
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                if alias.name == "*":
                    # Star imports can shadow builtins, but cannot be resolved safely.
                    continue
                name = alias.asname or alias.name
                imported_names[name] = f"{node.module}.{alias.name}"
        elif isinstance(node, ast.ExceptHandler) and node.name:
            ordinary_bindings.add(node.name)
        for child in ast.iter_child_nodes(node):
            visit(child)

    for item in body:
        visit(item)

    # Ordinary assignments/parameters override same-scope imports. Import aliases
    # remain separately available for exact API resolution.
    bound = ordinary_bindings
    bound.difference_update(global_names | nonlocal_names)
    for name in global_names | nonlocal_names:
        module_aliases.pop(name, None)
        imported_names.pop(name, None)
    return bound, module_aliases, imported_names


def _resolve_call_name(func, module_aliases, imported_names):
    if isinstance(func, ast.Name):
        return imported_names.get(func.id, "")
    if not isinstance(func, ast.Attribute):
        return ""
    parts = []
    current = func
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if not isinstance(current, ast.Name):
        return ""
    normalized_root = module_aliases.get(current.id)
    if normalized_root:
        return ".".join([normalized_root, *reversed(parts)])
    return ""


def _shell_true(node):
    return any(
        keyword.arg == "shell"
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is True
        for keyword in node.keywords
    )


def _expression_name(node, module_aliases, imported_names):
    if isinstance(node, ast.Name):
        return imported_names.get(node.id, module_aliases.get(node.id, node.id))
    if not isinstance(node, ast.Attribute):
        return ""
    parts = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if not isinstance(current, ast.Name):
        return ""
    root = imported_names.get(current.id, module_aliases.get(current.id, current.id))
    return ".".join([root, *reversed(parts)])


def _safe_yaml_loader_names(tree, module_aliases, imported_names):
    """Recognize local loader subclasses rooted in PyYAML's SafeLoader."""
    safe_names = set()
    classes = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.ClassDef)
    ]
    pending = {
        node.name: [
            _expression_name(base, module_aliases, imported_names)
            for base in node.bases
        ]
        for node in classes
    }
    safe_bases = {"yaml.SafeLoader", "yaml.CSafeLoader"}
    changed = True
    while changed:
        changed = False
        for class_name, bases in pending.items():
            if class_name not in safe_names and any(
                base in safe_bases or base in safe_names for base in bases
            ):
                safe_names.add(class_name)
                changed = True
    return safe_names


def _uses_safe_yaml_loader(node, safe_loader_names, module_aliases, imported_names):
    for keyword in node.keywords:
        if keyword.arg != "Loader":
            continue
        loader_name = _expression_name(keyword.value, module_aliases, imported_names)
        if loader_name in {"yaml.SafeLoader", "yaml.CSafeLoader"} or loader_name in safe_loader_names:
            return True
    return False
