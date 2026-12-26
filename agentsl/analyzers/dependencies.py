"""Local dependency manifest analysis and optional, explicit OSV lookups."""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from agentsl.analyzers.base import AnalyzerOutput, make_finding
from agentsl.context import ProjectContext
from agentsl.json_utils import strict_json_loads

VERSION_OPERATOR = re.compile(r"(?:===|==|!=|~=|>=|<=|>|<)\s*\d")
NAME_VERSION = re.compile(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^]]+\])?\s*(.*)$")
MANIFESTS = {
    "requirements.txt", "pyproject.toml", "pipfile", "pipfile.lock", "package.json",
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "poetry.lock", "uv.lock",
}
COMPONENT_MANIFESTS = MANIFESTS
MAX_OSV_COMPONENTS = 1_000


@dataclass(frozen=True, slots=True)
class Component:
    name: str
    version: str
    ecosystem: str
    source: str
    direct: bool = True

    def to_dict(self):
        purl_type = "pypi" if self.ecosystem == "PyPI" else "npm"
        encoded_name = quote(self.name, safe="/-._~")
        encoded_version = quote(self.version, safe="-._~")
        return {"name": self.name, "version": self.version, "ecosystem": self.ecosystem,
                "source": self.source, "direct": self.direct,
                "purl": f"pkg:{purl_type}/{encoded_name}@{encoded_version}"}


class DependencyAnalyzer:
    name = "dependencies"
    category = "dependencies"
    weight = 10.0

    def __init__(self, query_osv: bool = False):
        self.query_osv = query_osv

    def run(self, context: ProjectContext) -> AnalyzerOutput:
        output = AnalyzerOutput()
        manifests = [p for p in context.files if p.name.lower() in MANIFESTS]
        for path in manifests:
            text = context.read_text(path)
            if text is None:
                continue
            output.files_examined += 1
            output.applicable = True
            name = path.name.lower()
            if name == "requirements.txt":
                self._requirements(context, path, text, output)
            elif name in {"pyproject.toml", "pipfile"}:
                self._toml_manifest(context, path, text, output, pipfile=name == "pipfile")
            elif name == "pipfile.lock":
                self._pipfile_lock(context, path, text, output)
            elif name == "package.json":
                self._package_json(context, path, text, output)
            elif name == "pnpm-lock.yaml":
                if _yaml_parser_available() and _parse_yaml_documents(text) is None:
                    _append_manifest_error(output.errors, context, path, "Invalid or ambiguous YAML structure")
                elif not _is_supported_pnpm_lock(text):
                    _append_manifest_error(output.errors, context, path, "Unsupported pnpm lockfile layout")
            elif name == "yarn.lock":
                if text.strip() and not (_is_supported_yarn_lock(text) or _parse_yarn_lock(text, context.relative(path))):
                    _append_manifest_error(output.errors, context, path, "Unsupported Yarn lockfile layout")
        components = collect_components(context, errors=output.errors)
        if self.query_osv:
            try:
                advisories, queried = query_osv(components)
                for component, advisory in advisories:
                    vuln_id = str(advisory.get("id", "OSV-UNKNOWN"))
                    severity = _osv_severity(advisory)
                    output.findings.append(make_finding(
                        rule_id="ASL-DEP-003", title=f"Known vulnerability reported for {component.name}@{component.version}",
                        description=f"OSV reports {vuln_id} for this exact package version. Verify affected ranges and reachability before remediation.",
                        severity=severity, confidence="high", category=self.category, context=context,
                        path=(context.root / component.source), line=None,
                        evidence=f"package={component.ecosystem}/{component.name}@{component.version}; advisory={vuln_id}; source=OSV",
                        impact="A known vulnerable dependency may expose the application to the weakness described by the advisory.",
                        remediation="Review the advisory's affected ranges and upgrade to a fixed compatible version; retest the application.",
                        references=[f"https://osv.dev/vulnerability/{vuln_id}"], tags=["dependency", "osv"],
                        identity=f"{component.ecosystem}:{component.name}:{component.version}:{vuln_id}"))
                output.message = f"Inspected manifests locally; optional OSV lookup queried {queried} exact-version components at {datetime.now(timezone.utc).isoformat()} UTC. OSV is not a malware scanner."
            except (OSError, ValueError, URLError, TimeoutError) as exc:
                output.message = f"Local manifests inspected; OSV lookup failed ({type(exc).__name__}). No online advisory conclusion is available."
                output.errors.append(f"Optional OSV lookup failed ({type(exc).__name__}); advisory coverage is incomplete.")
        else:
            output.message = "Local dependency declarations inspected. No vulnerability database was queried; this analyzer does not claim packages are vulnerability-free."
        return output

    def _requirements(self, context, path, text, output, _visited=None, _depth=0):
        """Inspect requirements files, including bounded local -r/-c includes."""
        if _visited is None:
            _visited = set()
        resolved_path = path.resolve()
        if resolved_path in _visited:
            _append_manifest_error(output.errors, context, path, "requirements include cycle detected")
            return
        if _depth > 20:
            _append_manifest_error(output.errors, context, path, "requirements include depth exceeded 20")
            return
        _visited.add(resolved_path)
        discovered = {item.resolve(): item for item in context.files}

        for line_no, line in _logical_requirement_lines(text):
            item = _strip_requirement_comment(line)
            if not item:
                continue
            include = re.match(r"^(?:-r|--requirement|-c|--constraint)(?:\s+|=)(.+)$", item)
            if include:
                include_value = include.group(1).strip().strip('"\'')
                include_path = Path(include_value)
                if include_path.is_absolute():
                    _append_manifest_error(output.errors, context, path, "absolute requirements include was not followed")
                    continue
                candidate = (path.parent / include_path).resolve()
                if candidate != context.root and context.root not in candidate.parents:
                    _append_manifest_error(output.errors, context, path, "requirements include escapes the scan root")
                    continue
                included_path = discovered.get(candidate)
                if included_path is None:
                    _append_manifest_error(output.errors, context, path, "included requirements file was not discovered")
                    continue
                included_text = context.read_text(included_path)
                if included_text is None:
                    _append_manifest_error(output.errors, context, included_path, "included requirements file could not be read")
                    continue
                self._requirements(context, included_path, included_text, output, _visited, _depth + 1)
                continue

            normalized = item.removeprefix("-e ").removeprefix("--editable ").strip()
            if normalized.startswith(("git+", "https://", "http://", "file:")) or " @ git+" in normalized.lower() or " @ https://" in normalized.lower():
                commit_pinned = bool(re.search(r"@[0-9a-f]{40}(?:#|$)", normalized, re.I))
                hash_pinned = "#sha256=" in normalized.lower()
                if not commit_pinned and not hash_pinned:
                    package_match = NAME_VERSION.match(normalized)
                    package_name = package_match.group(1) if package_match else "unknown"
                    output.findings.append(make_finding(
                        rule_id="ASL-DEP-004", title="Dependency uses a mutable or unverifiable source reference",
                        description=f"Dependency '{package_name}' is installed from a direct URL or VCS source without a visible immutable commit or artifact hash.",
                        severity="medium", confidence="medium", category=self.category, context=context, path=path, line=line_no,
                        evidence="Direct URL/VCS dependency without a visible immutable reference.",
                        impact="A remote source may change independently of the manifest and introduce supply-chain drift.",
                        remediation="Pin a full immutable commit and verify an artifact hash; prefer an integrity-checked lockfile."))
                continue
            if item.startswith(("-", "--")):
                continue
            match = NAME_VERSION.match(normalized)
            if not match:
                continue
            if not VERSION_OPERATOR.search(match.group(2)):
                output.findings.append(make_finding(
                    rule_id="ASL-DEP-001", title="Python dependency is not version-constrained",
                    description="A requirement does not specify a version constraint.", severity="low", confidence="high",
                    category=self.category, context=context, path=path, line=line_no, evidence=f"dependency={match.group(1)}",
                    impact="Unconstrained resolution can change between builds and complicate incident reproduction.",
                    remediation="Use a reviewed lockfile or explicit version constraints."))
        _visited.remove(resolved_path)


    def _pipfile_lock(self, context, path, text, output):
        try:
            data = strict_json_loads(text)
        except ValueError as exc:
            _append_manifest_error(output.errors, context, path, exc.__class__.__name__)
            return
        if not isinstance(data, dict):
            _append_manifest_error(output.errors, context, path, "JSON root must be an object")
            return
        for section in ("default", "develop"):
            packages = data.get(section, {})
            if not isinstance(packages, dict):
                continue
            for package, declaration in packages.items():
                if not isinstance(declaration, dict):
                    continue
                version = declaration.get("version")
                if not isinstance(version, str) or not re.fullmatch(r"==[0-9A-Za-z][0-9A-Za-z.+!_-]*", version):
                    output.findings.append(make_finding(
                        rule_id="ASL-DEP-001", title="Pipfile.lock dependency has no exact version pin",
                        description=f"Locked dependency '{package}' has no recognized exact version pin.",
                        severity="low", confidence="medium", category=self.category, context=context, path=path,
                        line=_line_for(text, package), evidence=f"dependency={package}; exact version not recognized",
                        impact="A lock entry without an exact version reduces reproducibility and weakens advisory matching.",
                        remediation="Regenerate and review a complete lockfile with exact dependency versions."))
                git = declaration.get("git")
                ref = declaration.get("ref")
                if isinstance(git, str) and (not isinstance(ref, str) or not re.fullmatch(r"[0-9a-f]{40}", ref, re.I)):
                    output.findings.append(make_finding(
                        rule_id="ASL-DEP-004", title="Pipfile.lock Git dependency is not pinned to a full commit",
                        description=f"Locked dependency '{package}' references Git without a full immutable commit.",
                        severity="medium", confidence="high", category=self.category, context=context, path=path,
                        line=_line_for(text, package), evidence=f"VCS dependency={package}; mutable ref",
                        impact="The referenced source may change without a manifest change.",
                        remediation="Pin the Git dependency to a full commit hash and verify its provenance."))

    def _toml_manifest(self, context, path, text, output, pipfile: bool):
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            _append_manifest_error(output.errors, context, path, exc.__class__.__name__)
            return
        if pipfile:
            for section in ("packages", "dev-packages"):
                packages = data.get(section, {})
                if not isinstance(packages, dict):
                    continue
                for package, version in packages.items():
                    candidate = version.get("version") if isinstance(version, dict) else version
                    if isinstance(version, dict) and version.get("git") and not re.fullmatch(r"[0-9a-f]{40}", str(version.get("ref", "")), re.I):
                        output.findings.append(make_finding(
                            rule_id="ASL-DEP-004", title="Pipfile VCS dependency is not pinned to an immutable commit",
                            description=f"Dependency '{package}' references a Git repository without a full commit hash.", severity="medium", confidence="high",
                            category=self.category, context=context, path=path, line=_line_for(text, package), evidence=f"VCS dependency={package}; branch/tag pin may move",
                            impact="The referenced source may change without a manifest change.",
                            remediation="Pin the ref to a full commit hash and review the exact source."))
                    if candidate in {None, "*"}:
                        output.findings.append(make_finding(
                            rule_id="ASL-DEP-001", title="Pipfile dependency is not version-constrained",
                            description=f"Dependency '{package}' in [{section}] has no explicit version constraint.", severity="low", confidence="high",
                            category=self.category, context=context, path=path, line=_line_for(text, package), evidence=f"dependency={package}",
                            impact="Unconstrained resolution can change between builds and complicate incident reproduction.",
                            remediation="Use a reviewed lockfile or explicit version constraints."))
            return
        project = data.get("project", {})
        if not isinstance(project, dict) or not project:
            poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data.get("tool", {}), dict) else {}
            poetry_dependencies = poetry.get("dependencies", {}) if isinstance(poetry, dict) else {}
            if isinstance(poetry_dependencies, dict):
                for package, declaration in poetry_dependencies.items():
                    if package.lower() == "python":
                        continue
                    version = declaration.get("version") if isinstance(declaration, dict) else declaration
                    git = declaration.get("git") if isinstance(declaration, dict) else None
                    ref = declaration.get("rev") if isinstance(declaration, dict) else None
                    if isinstance(git, str) and (not isinstance(ref, str) or not re.fullmatch(r"[0-9a-f]{40}", ref, re.I)):
                        output.findings.append(make_finding(
                            rule_id="ASL-DEP-004", title="Poetry VCS dependency is not pinned to an immutable commit",
                            description=f"Dependency '{package}' references Git without a full immutable commit.", severity="medium", confidence="high",
                            category=self.category, context=context, path=path, line=_line_for(text, package), evidence=f"VCS dependency={package}; mutable ref",
                            impact="The referenced source may change without a manifest change.",
                            remediation="Pin the source to a full commit hash and verify its provenance."))
                    elif version in {None, "*"}:
                        output.findings.append(make_finding(
                            rule_id="ASL-DEP-001", title="Poetry dependency is not version-constrained",
                            description=f"Dependency '{package}' has no explicit version constraint.", severity="low", confidence="high",
                            category=self.category, context=context, path=path, line=_line_for(text, package), evidence=f"dependency={package}",
                            impact="Unconstrained resolution can change between builds and complicate incident reproduction.",
                            remediation="Use a reviewed lockfile or explicit version constraint."))
            return
        dependencies = list(project.get("dependencies", []) or [])
        optional = project.get("optional-dependencies", {}) if isinstance(project, dict) else {}
        if isinstance(optional, dict):
            for group in optional.values():
                if isinstance(group, list):
                    dependencies.extend(group)
        dependency_groups = data.get("dependency-groups", {})
        if isinstance(dependency_groups, dict):
            for group in dependency_groups.values():
                if isinstance(group, list):
                    dependencies.extend(item for item in group if isinstance(item, str))
        for declaration in dependencies:
            if not isinstance(declaration, str):
                continue
            match = NAME_VERSION.match(declaration)
            if " @ https://" in declaration.lower() or " @ git+" in declaration.lower():
                if not re.search(r"@[0-9a-f]{40}(?:#|$)", declaration, re.I) and "#sha256=" not in declaration:
                    output.findings.append(make_finding(
                        rule_id="ASL-DEP-004", title="Dependency uses a mutable or unverifiable source reference",
                        description=f"Project dependency '{match.group(1) if match else 'unknown'}' uses a direct source without a visible immutable commit or artifact hash.",
                        severity="medium", confidence="medium", category=self.category, context=context, path=path,
                        line=_line_for(text, match.group(1) if match else declaration), evidence="Direct URL/VCS dependency without a visible immutable reference.",
                        impact="A remote source may change independently of the manifest and introduce supply-chain drift.",
                        remediation="Pin a full immutable commit and verify an artifact hash; prefer an integrity-checked lockfile."))
                continue
            if match and not VERSION_OPERATOR.search(match.group(2)):
                output.findings.append(make_finding(
                    rule_id="ASL-DEP-001", title="Python dependency is not version-constrained",
                    description=f"Project dependency '{match.group(1)}' has no explicit version constraint.", severity="low", confidence="high",
                    category=self.category, context=context, path=path, line=_line_for(text, match.group(1)), evidence=f"dependency={match.group(1)}",
                    impact="Unconstrained resolution can change between builds and complicate incident reproduction.",
                    remediation="Use a reviewed lockfile or explicit version constraints."))

    def _package_json(self, context, path, text, output):
        try:
            data = strict_json_loads(text)
        except ValueError as exc:
            _append_manifest_error(output.errors, context, path, exc.__class__.__name__)
            return
        if not isinstance(data, dict):
            _append_manifest_error(output.errors, context, path, "JSON root must be an object")
            return
        for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            packages = data.get(section, {}) or {}
            if not isinstance(packages, dict):
                continue
            for package, version in packages.items():
                if isinstance(version, str) and (version.startswith(("git+", "github:", "https://", "http://")) or version.startswith("git://")):
                    if not re.search(r"#[0-9a-f]{40}$", version, re.I):
                        output.findings.append(make_finding(
                            rule_id="ASL-DEP-004", title="Node dependency uses a mutable or unverifiable source reference",
                            description=f"Dependency '{package}' uses a Git or URL reference without a visible immutable commit.", severity="medium", confidence="medium",
                            category=self.category, context=context, path=path, line=_line_for(text, package), evidence=f"dependency={package}; source type=URL/VCS",
                            impact="A remote source may change independently of the manifest.",
                            remediation="Pin an immutable commit and verify package provenance."))
                elif isinstance(version, str) and version in {"*", "latest", "x"}:
                    output.findings.append(make_finding(
                        rule_id="ASL-DEP-002", title="Node dependency uses a fully floating version",
                        description=f"Dependency '{package}' uses a fully floating version selector.", severity="medium", confidence="high",
                        category=self.category, context=context, path=path, line=_line_for(text, package), evidence=f"{package}: {version}",
                        impact="Installations may resolve to different package contents over time.",
                        remediation="Use an intentional version range and commit a lockfile; review updates deliberately."))



def _strip_requirement_comment(line: str) -> str:
    """Remove pip comments without destroying URL fragments such as #sha256=... ."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return ""
    return re.split(r"\s+#", stripped, maxsplit=1)[0].strip()

def _yaml_parser_available() -> bool:
    try:
        import yaml  # noqa: F401
    except ImportError:
        return False
    return True

def _parse_yaml_documents(text: str):
    # Share the configuration analyzer's bounded SafeLoader and duplicate-key policy.
    from agentsl.analyzers.configuration import _parse_yaml_documents as parse_documents

    return parse_documents(text)


def _logical_requirement_lines(text: str):
    """Join pip-style backslash continuations while retaining the first line number."""
    buffer = ""
    start_line = 1
    for number, line in enumerate(text.splitlines(), 1):
        if not buffer:
            start_line = number
        current = line.rstrip()
        if current.endswith("\\"):
            buffer += current[:-1] + " "
            continue
        yield start_line, buffer + current
        buffer = ""
    if buffer:
        yield start_line, buffer


def _expanded_requirement_items(context: ProjectContext, path: Path, text: str,
                                visited: set[Path] | None = None, depth: int = 0):
    """Yield requirement entries from bounded, discovered local include files."""
    if visited is None:
        visited = set()
    resolved = path.resolve()
    if resolved in visited or depth > 20:
        return
    visited.add(resolved)
    discovered = {item.resolve(): item for item in context.files}
    for _line_no, line in _logical_requirement_lines(text):
        item = _strip_requirement_comment(line)
        if not item:
            continue
        include = re.match(r"^(?:-r|--requirement|-c|--constraint)(?:\s+|=)(.+)$", item)
        if include:
            include_value = include.group(1).strip().strip("\"'")
            include_path = Path(include_value)
            if include_path.is_absolute():
                continue
            candidate = (path.parent / include_path).resolve()
            if candidate != context.root and context.root not in candidate.parents:
                continue
            included = discovered.get(candidate)
            if included is None:
                continue
            included_text = context.read_text(included)
            if included_text is not None:
                yield from _expanded_requirement_items(context, included, included_text, visited, depth + 1)
            continue
        normalized = item.removeprefix("-e ").removeprefix("--editable ").strip()
        if not normalized.startswith(("-", "--", "git+", "https://", "http://", "file:")):
            yield path, normalized
    visited.remove(resolved)


def collect_components(context: ProjectContext, errors: list[str] | None = None) -> list[dict]:
    """Return the bounded local component inventory for supported package managers.

    Parsed results are cached on the per-scan context because the dependency
    analyzer and report builder both need the same inventory.
    """
    cached = context.derived_cache.get("components")
    if cached is not None:
        return [dict(item) for item in cached]

    found: dict[tuple[str, str, str], Component] = {}
    for path in context.files:
        name = path.name.lower()
        if name not in COMPONENT_MANIFESTS:
            continue
        text = context.read_text(path)
        if text is None:
            continue
        try:
            if name == "requirements.txt":
                for requirement_path, item in _expanded_requirement_items(context, path, text):
                    match = NAME_VERSION.match(item)
                    if match:
                        exact = re.search(r"===?\s*([A-Za-z0-9_.+-]+)", match.group(2))
                        if exact:
                            comp = Component(match.group(1).lower().replace("_", "-"), exact.group(1), "PyPI", context.relative(requirement_path))
                            found[(comp.ecosystem, comp.name, comp.version)] = comp
            elif name == "pipfile.lock":
                data = strict_json_loads(text)
                if not isinstance(data, dict):
                    raise ValueError("JSON root must be an object")
                for section in ("default", "develop"):
                    packages = data.get(section, {})
                    if not isinstance(packages, dict):
                        continue
                    for package, declaration in packages.items():
                        if not isinstance(declaration, dict):
                            continue
                        version = declaration.get("version")
                        if isinstance(version, str) and re.fullmatch(r"==[0-9A-Za-z][0-9A-Za-z.+!_-]*", version):
                            comp = Component(package, version[2:], "PyPI", context.relative(path))
                            found[(comp.ecosystem, comp.name, comp.version)] = comp
            elif name in {"pyproject.toml", "pipfile", "poetry.lock", "uv.lock"}:
                data = tomllib.loads(text)
                if name in {"poetry.lock", "uv.lock"}:
                    packages = data.get("package", [])
                    if isinstance(packages, list):
                        for package in packages:
                            if isinstance(package, dict) and package.get("name") and package.get("version"):
                                comp = Component(str(package["name"]), str(package["version"]), "PyPI", context.relative(path), False)
                                found[(comp.ecosystem, comp.name, comp.version)] = comp
                elif name == "pipfile":
                    for section in ("packages", "dev-packages"):
                        packages = data.get(section, {})
                        if not isinstance(packages, dict):
                            continue
                        for pkg, val in packages.items():
                            version = val.get("version") if isinstance(val, dict) else val
                            if isinstance(version, str):
                                exact = re.fullmatch(r"==([A-Za-z0-9_.+-]+)", version)
                                if exact:
                                    comp = Component(pkg, exact.group(1), "PyPI", context.relative(path))
                                    found[(comp.ecosystem, comp.name, comp.version)] = comp
                else:
                    project = data.get("project", {})
                    deps = project.get("dependencies", []) if isinstance(project, dict) else []
                    deps = list(deps) if isinstance(deps, list) else []
                    optional = project.get("optional-dependencies", {}) if isinstance(project, dict) else {}
                    if isinstance(optional, dict):
                        for group in optional.values():
                            if isinstance(group, list):
                                deps.extend(group)
                    dependency_groups = data.get("dependency-groups", {})
                    if isinstance(dependency_groups, dict):
                        for group in dependency_groups.values():
                            if isinstance(group, list):
                                deps.extend(item for item in group if isinstance(item, str))
                    for dep in deps:
                        if isinstance(dep, str):
                            match = NAME_VERSION.match(dep)
                            exact = re.search(r"===?\s*([A-Za-z0-9_.+-]+)", dep)
                            if match and exact:
                                comp = Component(match.group(1).lower().replace("_", "-"), exact.group(1), "PyPI", context.relative(path))
                                found[(comp.ecosystem, comp.name, comp.version)] = comp
                    if not deps:
                        poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data.get("tool", {}), dict) else {}
                        poetry_deps = poetry.get("dependencies", {}) if isinstance(poetry, dict) else {}
                        if isinstance(poetry_deps, dict):
                            for pkg, declaration in poetry_deps.items():
                                if pkg.lower() == "python":
                                    continue
                                version = declaration.get("version") if isinstance(declaration, dict) else declaration
                                if isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+(?:[.-][A-Za-z0-9]+)*", version):
                                    comp = Component(pkg.lower().replace("_", "-"), version, "PyPI", context.relative(path))
                                    found[(comp.ecosystem, comp.name, comp.version)] = comp
            elif name == "package.json":
                data = strict_json_loads(text)
                if not isinstance(data, dict):
                    raise ValueError("JSON root must be an object")
                for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                    packages = data.get(section, {}) or {}
                    if not isinstance(packages, dict):
                        continue
                    for pkg, version in packages.items():
                        if isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", version):
                            comp = Component(pkg, version, "npm", context.relative(path))
                            found[(comp.ecosystem, comp.name, comp.version)] = comp
            elif name == "package-lock.json":
                data = strict_json_loads(text)
                if not isinstance(data, dict):
                    raise ValueError("JSON root must be an object")
                packages = data.get("packages", {})
                if isinstance(packages, dict) and packages:
                    for package_path, info in packages.items():
                        if not package_path or not package_path.startswith("node_modules/") or not isinstance(info, dict):
                            continue
                        pkg = package_path.rsplit("node_modules/", 1)[-1]
                        if info.get("version"):
                            direct = package_path.count("node_modules/") == 1
                            comp = Component(pkg, str(info["version"]), "npm", context.relative(path), direct)
                            found[(comp.ecosystem, comp.name, comp.version)] = comp
                else:
                    def walk_legacy(dependencies, direct=True):
                        if not isinstance(dependencies, dict):
                            return
                        for pkg, info in dependencies.items():
                            if not isinstance(info, dict):
                                continue
                            version = info.get("version")
                            if isinstance(version, str):
                                comp = Component(pkg, version, "npm", context.relative(path), direct)
                                found[(comp.ecosystem, comp.name, comp.version)] = comp
                            walk_legacy(info.get("dependencies", {}), False)
                    walk_legacy(data.get("dependencies", {}), True)
            elif name == "pnpm-lock.yaml":
                for comp in _parse_pnpm_lock(text, context.relative(path)):
                    found[(comp.ecosystem, comp.name, comp.version)] = comp
            elif name == "yarn.lock":
                for comp in _parse_yarn_lock(text, context.relative(path)):
                    found[(comp.ecosystem, comp.name, comp.version)] = comp
            elif name == "bun.lock":
                for comp in _parse_bun_lock(text, context.relative(path)):
                    found[(comp.ecosystem, comp.name, comp.version)] = comp
        except (ValueError, TypeError, KeyError, json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
            _append_manifest_error(errors, context, path, exc.__class__.__name__)
            continue

    components = [component.to_dict() for _, component in sorted(found.items())]
    context.derived_cache["components"] = [dict(item) for item in components]
    return components


def _append_manifest_error(errors: list[str] | None, context: ProjectContext, path, reason: str) -> None:
    if errors is None:
        return
    message = f"Could not fully parse dependency manifest {context.relative(path)} ({reason})."
    if message not in errors:
        errors.append(message)


def _parse_yarn_lock(text: str, source: str) -> list[Component]:
    """Parse package/version pairs from Yarn classic and Berry lockfile blocks."""
    components: dict[tuple[str, str], Component] = {}
    descriptor = None
    version = None

    def flush() -> None:
        nonlocal descriptor, version
        if not descriptor or not version:
            descriptor, version = None, None
            return
        for raw in re.findall(r'"[^"\\n]+"|\'[^\'\\n]+\'|[^,]+', descriptor):
            entry = raw.strip().strip('"\'')
            match = re.match(r"^(@[^/]+/[^@]+|[^@]+)@", entry)
            if not match:
                continue
            name = match.group(1)
            component = Component(name, version, "npm", source, False)
            components[(component.name, component.version)] = component
        descriptor, version = None, None

    for line in text.splitlines():
        if line and not line[0].isspace() and line.rstrip().endswith(":"):
            flush()
            descriptor = line.rstrip()[:-1]
            continue
        if descriptor is not None:
            match = re.match(r"^\s+version\s+(?:[: ]\s*)?[\"']?([^\"'\s]+)", line)
            if not match:
                match = re.match(r"^\s+version:\s*[\"']?([^\"'\s]+)", line)
            if match:
                version = match.group(1)
    flush()
    return list(components.values())


def _is_supported_yarn_lock(text: str) -> bool:
    return bool(re.search(r"(?m)^# yarn lockfile v\d+\s*$", text) or re.search(r"(?m)^__metadata:\s*$", text))


def _is_supported_pnpm_lock(text: str) -> bool:
    return bool(re.search(r"(?m)^lockfileVersion:\s*['\"]?\d", text)
                or re.search(r"(?m)^packages:\s*(?:\{\s*\})?\s*$", text)
                or re.search(r"(?m)^importers:\s*(?:\{\s*\})?\s*$", text))


def _parse_bun_lock(text: str, source: str) -> list[Component]:
    """Extract exact package versions from Bun's JSON-text lockfile format."""
    data = strict_json_loads(text)
    if not isinstance(data, dict) or not isinstance(data.get("packages"), dict):
        raise ValueError("Unsupported Bun lockfile structure")
    if data.get("lockfileVersion") not in {1, 0, "1", "0", None}:
        raise ValueError("Unsupported Bun lockfile version")
    components: dict[tuple[str, str], Component] = {}
    for descriptor in data["packages"]:
        if not isinstance(descriptor, str):
            continue
        package = _bun_package_key(descriptor)
        if not package:
            continue
        name, version = package
        component = Component(name, version, "npm", source, False)
        components[(name, version)] = component
    return list(components.values())


def _bun_package_key(value: str) -> tuple[str, str] | None:
    key = value.strip()
    if key.startswith(("http://", "https://", "git+")) or "#" in key:
        return None
    if key.startswith("@"):
        separator = key.rfind("@")
        if separator <= key.find("/"):
            return None
    else:
        separator = key.rfind("@")
    if separator <= 0 or separator == len(key) - 1:
        return None
    name = key[:separator]
    version = key[separator + 1:].removeprefix("npm:").split("(", 1)[0]
    if not _looks_exact_version(version):
        return None
    return name, version


def _parse_pnpm_lock(text: str, source: str) -> list[Component]:
    """Extract package records from common pnpm v5-v9 YAML lockfile layouts.

    This deliberately parses only package identifiers from the `packages`
    section. It does not attempt to implement YAML or infer runtime reachability.
    """
    components: dict[tuple[str, str], Component] = {}
    in_packages = False
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith((" ", "\t")):
            in_packages = line.strip() == "packages:"
            continue
        if not in_packages or not line.startswith("  ") or line.startswith("   "):
            continue
        match = re.match(r"^  (?:'([^']+)'|\"([^\"]+)\"|([^:#][^:]*)):\s*(?:#.*)?$", line)
        if not match:
            continue
        key = next(value for value in match.groups() if value is not None).strip()
        parsed = _pnpm_package_key(key)
        if not parsed:
            continue
        name, version = parsed
        component = Component(name, version, "npm", source, False)
        components[(component.name, component.version)] = component
    return list(components.values())


def _pnpm_package_key(value: str) -> tuple[str, str] | None:
    key = value.strip().split("(", 1)[0]
    if key.startswith("/"):
        parts = key.lstrip("/").split("/")
        if len(parts) >= 2 and _looks_exact_version(parts[-1]):
            return "/".join(parts[:-1]), parts[-1]
        key = key.lstrip("/")
    if "@" not in key:
        return None
    name, version = key.rsplit("@", 1)
    version = version.removeprefix("npm:")
    if not name or not _looks_exact_version(version):
        return None
    return name, version


def query_osv(components: list[dict], timeout: float = 8.0, total_timeout: float = 30.0) -> tuple[list[tuple[Component, dict]], int]:
    """Query OSV only for exact versions; network use is explicitly opt-in at the CLI.

    The upstream response must map one-to-one to requests. A partial response is
    an error rather than an implicit clean result. The request count is bounded.
    """
    exact = [Component(c["name"], c["version"], c["ecosystem"], c["source"], c.get("direct", True))
             for c in components if c.get("version") and c.get("ecosystem") in {"PyPI", "npm"}
             and _looks_exact_version(c["version"])]
    if len(exact) > MAX_OSV_COMPONENTS:
        raise ValueError(
            f"OSV lookup is limited to {MAX_OSV_COMPONENTS} exact-version components per scan; "
            "reduce the dependency set or run the lookup in smaller project scopes."
        )
    if not exact:
        return [], 0

    findings: list[tuple[Component, dict]] = []
    batch_size = 100
    started = monotonic()
    for offset in range(0, len(exact), batch_size):
        remaining = total_timeout - (monotonic() - started)
        if remaining <= 0:
            raise TimeoutError("OSV lookup exceeded the total time budget")
        batch = exact[offset:offset + batch_size]
        queries = [{"package": {"name": item.name, "ecosystem": item.ecosystem}, "version": item.version}
                   for item in batch]
        body = json.dumps({"queries": queries}).encode("utf-8")
        request = Request(
            "https://api.osv.dev/v1/querybatch", data=body,
            headers={"Content-Type": "application/json", "User-Agent": "AgentSecurityLab/0.3"}, method="POST",
        )
        with urlopen(request, timeout=min(timeout, remaining)) as response:
            if response.status != 200:
                raise OSError(f"OSV returned HTTP {response.status}")
            raw = response.read(10 * 1024 * 1024 + 1)
        if len(raw) > 10 * 1024 * 1024:
            raise ValueError("OSV response exceeded 10 MB")
        data = strict_json_loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("OSV response root was not an object")
        results = data.get("results")
        if not isinstance(results, list) or len(results) != len(batch):
            raise ValueError("OSV response did not contain one result per queried component")
        for component, result in zip(batch, results, strict=True):
            if not isinstance(result, dict):
                raise ValueError("OSV returned an invalid result entry")
            advisories = result.get("vulns", []) or []
            if not isinstance(advisories, list):
                raise ValueError("OSV returned an invalid vulnerabilities list")
            for advisory in advisories:
                if isinstance(advisory, dict):
                    findings.append((component, advisory))
    return findings, len(exact)


def _osv_severity(advisory: dict) -> str:
    severity_values = []
    for key in ("severity",):
        values = advisory.get(key, []) or []
        if isinstance(values, list):
            for item in values:
                if isinstance(item, dict):
                    score = item.get("score")
                    try:
                        numeric = float(score)
                    except (TypeError, ValueError):
                        numeric = None
                    if numeric is not None:
                        severity_values.append(_score_to_severity(numeric))
    for parent in (advisory.get("database_specific", {}), advisory.get("ecosystem_specific", {})):
        if isinstance(parent, dict):
            raw = parent.get("severity") or parent.get("database_severity")
            if isinstance(raw, str):
                normalized = raw.strip().lower()
                mapped = {"critical": "critical", "high": "high", "moderate": "medium", "medium": "medium", "low": "low"}.get(normalized)
                if mapped:
                    severity_values.append(mapped)
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
    return max(severity_values, key=lambda value: order.get(value, 0), default="unknown")


def _score_to_severity(score: float) -> str:
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score > 0:
        return "low"
    return "unknown"


def _looks_exact_version(value: str) -> bool:
    return bool(re.fullmatch(r"[0-9][0-9A-Za-z.+!_-]*", value)) and not value.endswith((".", "-", "+")) and "*" not in value


def _line_for(text: str, package: str) -> int | None:
    for i, line in enumerate(text.splitlines(), 1):
        if package in line:
            return i
    return None
