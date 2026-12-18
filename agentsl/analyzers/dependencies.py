"""Local dependency manifest analysis and optional, explicit OSV lookups."""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from agentsl.analyzers.base import AnalyzerOutput, make_finding
from agentsl.context import ProjectContext

VERSION_OPERATOR = re.compile(r"(?:===|==|!=|~=|>=|<=|>|<)\s*\d")
NAME_VERSION = re.compile(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^]]+\])?\s*(.*)$")
MANIFESTS = {"requirements.txt", "pyproject.toml", "pipfile", "pipfile.lock", "package.json", "package-lock.json", "poetry.lock", "uv.lock"}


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
        components = collect_components(context)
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
        else:
            output.message = "Local dependency declarations inspected. No vulnerability database was queried; this analyzer does not claim packages are vulnerability-free."
        return output

    def _requirements(self, context, path, text, output):
        for line_no, line in enumerate(text.splitlines(), 1):
            item = line.split("#", 1)[0].strip()
            if not item:
                continue
            if item.startswith(("git+", "https://", "http://", "file:", "-e git+", "-e https://")):
                if not re.search(r"@[0-9a-f]{40}(?:#|$)", item, re.I) and "#sha256=" not in item:
                    output.findings.append(make_finding(
                        rule_id="ASL-DEP-004", title="Dependency uses a mutable or unverifiable source reference",
                        description="A dependency is installed from a direct URL or VCS source without a visible immutable commit or artifact hash.",
                        severity="medium", confidence="medium", category=self.category, context=context, path=path, line=line_no,
                        evidence="Direct URL/VCS dependency without a visible immutable reference.",
                        impact="A remote source may change independently of the manifest and introduce supply-chain drift.",
                        remediation="Pin a full immutable commit and verify an artifact hash; prefer an integrity-checked lockfile."))
                continue
            if item.startswith(("-", "--")):
                continue
            match = NAME_VERSION.match(item)
            if not match:
                continue
            if not VERSION_OPERATOR.search(match.group(2)):
                output.findings.append(make_finding(
                    rule_id="ASL-DEP-001", title="Python dependency is not version-constrained",
                    description="A requirement does not specify a version constraint.", severity="low", confidence="high",
                    category=self.category, context=context, path=path, line=line_no, evidence=f"dependency={match.group(1)}",
                    impact="Unconstrained resolution can change between builds and complicate incident reproduction.",
                    remediation="Use a reviewed lockfile or explicit version constraints."))

    def _pipfile_lock(self, context, path, text, output):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return
        if not isinstance(data, dict):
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
        except tomllib.TOMLDecodeError:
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
            data = json.loads(text)
        except json.JSONDecodeError:
            return
        if not isinstance(data, dict):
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


def collect_components(context: ProjectContext) -> list[dict]:
    found: dict[tuple[str, str, str], Component] = {}
    for path in context.files:
        text = context.read_text(path)
        if text is None:
            continue
        name = path.name.lower()
        try:
            if name == "requirements.txt":
                for line in text.splitlines():
                    item = line.split("#", 1)[0].strip()
                    match = NAME_VERSION.match(item)
                    if match:
                        exact = re.search(r"===?\s*([A-Za-z0-9_.+-]+)", match.group(2))
                        if exact:
                            comp = Component(match.group(1).lower().replace("_", "-"), exact.group(1), "PyPI", context.relative(path))
                            found[(comp.ecosystem, comp.name, comp.version)] = comp
            elif name == "pipfile.lock":
                data = json.loads(text)
                for section in ("default", "develop"):
                    for pkg, val in data.get(section, {}).items():
                        if not isinstance(val, dict):
                            continue
                        version = val.get("version")
                        if isinstance(version, str) and re.fullmatch(r"==[0-9A-Za-z][0-9A-Za-z.+!_-]*", version):
                            comp = Component(pkg, version[2:], "PyPI", context.relative(path))
                            found[(comp.ecosystem, comp.name, comp.version)] = comp
            elif name in {"pyproject.toml", "pipfile", "poetry.lock", "uv.lock"}:
                data = tomllib.loads(text)
                if name in {"poetry.lock", "uv.lock"}:
                    for package in data.get("package", []):
                        if isinstance(package, dict) and package.get("name") and package.get("version"):
                            comp = Component(str(package["name"]), str(package["version"]), "PyPI", context.relative(path), False)
                            found[(comp.ecosystem, comp.name, comp.version)] = comp
                elif name == "pipfile":
                    for section in ("packages", "dev-packages"):
                        for pkg, val in data.get(section, {}).items():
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
                data = json.loads(text)
                for section in ("dependencies", "devDependencies", "optionalDependencies"):
                    for pkg, version in (data.get(section, {}) or {}).items():
                        if isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", version):
                            comp = Component(pkg, version, "npm", context.relative(path))
                            found[(comp.ecosystem, comp.name, comp.version)] = comp
            elif name == "package-lock.json":
                data = json.loads(text)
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
        except (ValueError, TypeError, KeyError, tomllib.TOMLDecodeError):
            continue
    return [component.to_dict() for _, component in sorted(found.items())]


def query_osv(components: list[dict], timeout: float = 8.0) -> tuple[list[tuple[Component, dict]], int]:
    """Query OSV only for exact versions; network use is explicitly opt-in at the CLI."""
    exact = [Component(c["name"], c["version"], c["ecosystem"], c["source"], c.get("direct", True))
             for c in components if c.get("version") and c.get("ecosystem") in {"PyPI", "npm"}
             and _looks_exact_version(c["version"])]
    exact = exact[:1000]
    if not exact:
        return [], 0
    queries = [{"package": {"name": item.name, "ecosystem": item.ecosystem}, "version": item.version} for item in exact]
    body = json.dumps({"queries": queries}).encode("utf-8")
    request = Request("https://api.osv.dev/v1/querybatch", data=body, headers={"Content-Type": "application/json", "User-Agent": "AgentSecurityLab/0.2"}, method="POST")
    with urlopen(request, timeout=timeout) as response:
        if response.status != 200:
            raise OSError(f"OSV returned HTTP {response.status}")
        raw = response.read(10 * 1024 * 1024 + 1)
    if len(raw) > 10 * 1024 * 1024:
        raise ValueError("OSV response exceeded 10 MB")
    data = json.loads(raw.decode("utf-8"))
    results = data.get("results", [])
    if not isinstance(results, list):
        raise ValueError("OSV response had an invalid result shape")
    findings = []
    for component, result in zip(exact, results):
        if not isinstance(result, dict):
            continue
        for advisory in result.get("vulns", []) or []:
            if isinstance(advisory, dict):
                findings.append((component, advisory))
    return findings, len(queries)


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
