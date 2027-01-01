"""Static checks for Docker, Compose and Kubernetes security configuration."""

from __future__ import annotations

import re

from agentsl.analyzers.base import AnalyzerOutput, make_finding
from agentsl.context import ProjectContext

CONTAINER_NAMES = {"dockerfile", "containerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
SENSITIVE_HOST_PATHS = ("/var/run/docker.sock", "/etc", "/var/lib/kubelet", "/proc", "/sys")

def _docker_from_reference(line: str) -> str | None:
    parts = re.split(r"\s+", line.strip())
    if not parts or parts[0].lower() != "from":
        return None
    index = 1
    while index < len(parts) and parts[index].startswith("--"):
        index += 1
    return parts[index] if index < len(parts) else None


def _docker_image_is_unpinned(reference: str) -> bool:
    image = reference.strip().strip("\"'").lower()
    if not image or image == "scratch":
        return False
    if "@sha256:" in image:
        return False
    # A registry port belongs to a path component, not to the image tag.
    last_component = image.rsplit("/", 1)[-1]
    if ":" not in last_component:
        return True
    tag = last_component.rsplit(":", 1)[-1]
    return not tag or tag == "latest"



class ConfigurationAnalyzer:
    name = "configuration-security"
    category = "configuration_security"
    weight = 8.0

    def run(self, context: ProjectContext) -> AnalyzerOutput:
        output = AnalyzerOutput()
        for path in context.iter_text_files():
            name = path.name.lower()
            is_container = name in CONTAINER_NAMES
            is_yaml = path.suffix.lower() in {".yaml", ".yml"}
            if not is_container and not is_yaml:
                continue
            text = context.read_text(path)
            if text is None:
                continue
            lines = text.splitlines()
            yaml_docs = _parse_yaml_documents(text) if is_yaml else None
            looks_like_kubernetes = (
                is_yaml
                and bool(re.search(r"(?m)^\s*apiVersion\s*:", text))
                and bool(re.search(r"(?m)^\s*kind\s*:", text))
            )
            yaml_parser_available = _yaml_parser_available() if is_yaml else False
            yaml_parse_failed = bool(is_yaml and yaml_parser_available and yaml_docs is None)
            is_kubernetes = (
                _contains_kubernetes_resource(yaml_docs)
                if yaml_docs is not None
                else looks_like_kubernetes
            )
            if not is_container and not is_kubernetes:
                continue
            output.files_examined += 1
            output.applicable = True
            if yaml_parse_failed:
                output.errors.append(
                    f"{context.relative(path)}: YAML could not be parsed safely; structured checks may be incomplete. "
                    "Check syntax, duplicate mapping keys, and alias depth."
                )
            if name in {"dockerfile", "containerfile"}:
                self._dockerfile(context, path, lines, output)
            if name.startswith(("docker-compose", "compose.")):
                if yaml_docs is not None:
                    self._compose_structured(context, path, yaml_docs, output)
                else:
                    self._compose(context, path, lines, text, output)
            if is_kubernetes:
                if yaml_docs is not None:
                    self._kubernetes_structured(context, path, yaml_docs, output)
                else:
                    self._kubernetes(context, path, lines, output)
        output.message = (
            "Reviewed Dockerfile and selected Compose/Kubernetes controls. YAML is parsed with PyYAML safe loading "
            "when the optional yaml extra is installed; otherwise bounded line-level heuristics are used."
        )
        return output

    def _dockerfile(self, context, path, lines, output):
        for line_no, line in enumerate(lines, 1):
            stripped = line.strip()
            lowered = stripped.lower()
            if lowered.startswith("from "):
                image_reference = _docker_from_reference(stripped)
                if image_reference and _docker_image_is_unpinned(image_reference):
                    output.findings.append(make_finding(
                        rule_id="ASL-CONFIG-001", title="Container base image is not pinned",
                        description="The Docker base image uses latest or omits an explicit tag/digest.",
                        severity="medium", confidence="high", category=self.category, context=context,
                        path=path, line=line_no, evidence="Unpinned FROM image reference",
                        impact="Builds may change unexpectedly as upstream images are updated.",
                        remediation="Pin a reviewed version and preferably an immutable digest.",
                    ))
            if lowered in {"user root", "user 0", "user 0:0"}:
                output.findings.append(make_finding(
                    rule_id="ASL-CONFIG-002", title="Container explicitly runs as root",
                    description="The Dockerfile selects the root user.", severity="medium", confidence="high",
                    category=self.category, context=context, path=path, line=line_no, evidence="USER root",
                    impact="A compromised process may have elevated privileges inside the container.",
                    remediation="Create and use a dedicated non-root user.",
                ))
            if lowered.startswith("add ") and not lowered.startswith("add --chown="):
                output.findings.append(make_finding(
                    rule_id="ASL-CONFIG-003", title="Docker ADD instruction requires review",
                    description="ADD has additional extraction and remote-source semantics compared with COPY.",
                    severity="low", confidence="low", category=self.category, context=context, path=path,
                    line=line_no, evidence="ADD instruction present",
                    impact="Unexpected file extraction or remote retrieval can broaden build-time behavior.",
                    remediation="Prefer COPY for local files; pin and verify remote artifacts.",
                ))

    def _compose_structured(self, context, path, documents, output):
        for document in documents:
            if not isinstance(document, dict):
                continue
            services = document.get("services")
            if not isinstance(services, dict):
                continue
            for service_name, service in services.items():
                if not isinstance(service, dict):
                    continue
                prefix = f"service={str(service_name)[:100]}"
                if service.get("privileged") is True:
                    output.findings.append(make_finding(
                        rule_id="ASL-CONFIG-004", title="Container configured as privileged",
                        description="A Compose service enables privileged mode.", severity="high", confidence="high",
                        category=self.category, context=context, path=path, line=None, evidence=f"{prefix}; privileged=true",
                        impact="Privileged containers can bypass important isolation boundaries.",
                        remediation="Remove privileged mode and grant only narrowly scoped capabilities and devices."))
                cap_add = service.get("cap_add", [])
                cap_values = [cap_add] if isinstance(cap_add, str) else cap_add if isinstance(cap_add, list) else []
                if any(isinstance(value, str) and value.upper() == "ALL" for value in cap_values):
                    self._all_caps(context, path, None, output)
                if isinstance(service.get("network_mode"), str) and service["network_mode"].lower() == "host":
                    output.findings.append(make_finding(
                        rule_id="ASL-CONFIG-005", title="Container shares host network namespace",
                        description="A Compose service uses host networking.", severity="medium", confidence="high",
                        category=self.category, context=context, path=path, line=None, evidence=f"{prefix}; network_mode=host",
                        impact="The container has a broader network position than an isolated bridge network.",
                        remediation="Use an isolated network and explicitly publish required ports."))
                volumes = service.get("volumes", [])
                volume_values = []
                if isinstance(volumes, list):
                    for volume in volumes:
                        if isinstance(volume, str):
                            volume_values.append(volume.lower())
                        elif isinstance(volume, dict):
                            volume_values.extend(str(volume.get(key, "")).lower() for key in ("source", "target"))
                if any("/var/run/docker.sock" in value or r"\\.\pipe\docker_engine" in value for value in volume_values):
                    output.findings.append(make_finding(
                        rule_id="ASL-CONFIG-007", title="Container mounts the Docker daemon socket",
                        description="A Compose volume appears to expose the host Docker daemon socket to a container.",
                        severity="high", confidence="high", category=self.category, context=context, path=path, line=None,
                        evidence=f"{prefix}; Docker daemon socket mount detected",
                        impact="Access to the daemon socket can allow control over containers and potentially the host.",
                        remediation="Avoid mounting the Docker socket. Use a narrowly scoped remote API or dedicated build service if required."))
                security_opt = service.get("security_opt", [])
                security_values = [security_opt] if isinstance(security_opt, str) else security_opt if isinstance(security_opt, list) else []
                if any(isinstance(value, str) and "unconfined" in value.lower() for value in security_values):
                    self._unconfined(context, path, None, output)

    def _kubernetes_structured(self, context, path, documents, output):
        for document in documents:
            if not isinstance(document, dict) or not document.get("apiVersion") or not document.get("kind"):
                continue
            pod_spec = _kubernetes_pod_spec(document)
            if not isinstance(pod_spec, dict):
                continue
            resource = f"{str(document.get('kind'))[:40]}"
            if pod_spec.get("hostNetwork") is True:
                self._k8s_finding(context, path, None, output, "ASL-CONFIG-012", "Kubernetes pod uses host networking",
                                  "The pod shares the node network namespace.", "Host networking expands network access and can expose node-level services.",
                                  "Use the pod network unless host networking is strictly required and reviewed.", f"{resource}; hostNetwork=true", "medium")
            pod_security = pod_spec.get("securityContext")
            security_contexts = [pod_security] if isinstance(pod_security, dict) else []
            for field in ("containers", "initContainers", "ephemeralContainers"):
                containers = pod_spec.get(field)
                if isinstance(containers, list):
                    for container in containers:
                        if isinstance(container, dict) and isinstance(container.get("securityContext"), dict):
                            security_contexts.append(container["securityContext"])
            for security in security_contexts:
                if security.get("privileged") is True:
                    self._k8s_finding(context, path, None, output, "ASL-CONFIG-009", "Kubernetes container is privileged",
                                      "A container securityContext enables privileged mode.", "A privileged container weakens workload isolation.",
                                      "Disable privileged mode and grant only the narrow capabilities required.", f"{resource}; securityContext.privileged=true", "high")
                if security.get("allowPrivilegeEscalation") is True:
                    self._k8s_finding(context, path, None, output, "ASL-CONFIG-010", "Kubernetes privilege escalation is allowed",
                                      "A container permits privilege escalation.", "A compromised process may gain additional privileges inside the container.",
                                      "Set allowPrivilegeEscalation to false unless a documented exception is required.", f"{resource}; allowPrivilegeEscalation=true", "medium")
                if security.get("runAsUser") == 0 or security.get("runAsNonRoot") is False:
                    self._k8s_finding(context, path, None, output, "ASL-CONFIG-011", "Kubernetes workload may run as root",
                                      "The pod or container securityContext explicitly selects UID 0 or allows root execution.",
                                      "Root execution can increase the impact of container compromise.",
                                      "Use a dedicated non-root UID and set runAsNonRoot: true where compatible.", f"{resource}; root execution setting", "medium")
                seccomp = security.get("seccompProfile")
                if isinstance(seccomp, dict) and str(seccomp.get("type", "")).lower() == "unconfined":
                    self._k8s_finding(context, path, None, output, "ASL-CONFIG-014", "Kubernetes seccomp profile is unconfined",
                                      "A seccomp profile is set to Unconfined.", "Disabling syscall filtering removes a useful defense-in-depth boundary.",
                                      "Use RuntimeDefault or a reviewed restrictive Localhost profile.", f"{resource}; seccompProfile.type=Unconfined", "high")
            volumes = pod_spec.get("volumes")
            if isinstance(volumes, list):
                for volume in volumes:
                    host_path = volume.get("hostPath") if isinstance(volume, dict) else None
                    host_value = host_path.get("path") if isinstance(host_path, dict) else None
                    if isinstance(host_value, str) and _is_sensitive_host_path(host_value):
                        self._k8s_finding(context, path, None, output, "ASL-CONFIG-013", "Kubernetes workload mounts a sensitive host path",
                                          "A hostPath volume references a sensitive host filesystem location.",
                                          "Host filesystem mounts can expose node files or control interfaces to a workload.",
                                          "Avoid hostPath; use narrowly scoped persistent volumes or dedicated interfaces.",
                                          "Sensitive hostPath value detected", "high")

    def _compose(self, context, path, lines, text, output):
        cap_add_indent: int | None = None
        secopt_indent: int | None = None
        for line_no, line in enumerate(lines, 1):
            stripped = line.strip()
            indent = len(line) - len(line.lstrip())
            lowered = stripped.lower()
            if not stripped or stripped.startswith("#"):
                continue
            if cap_add_indent is not None and indent <= cap_add_indent and not lowered.startswith("cap_add:"):
                cap_add_indent = None
            if secopt_indent is not None and indent <= secopt_indent and not lowered.startswith("security_opt:"):
                secopt_indent = None
            if re.search(r"(?i)^privileged\s*:\s*true\b", stripped):
                output.findings.append(make_finding(
                    rule_id="ASL-CONFIG-004", title="Container configured as privileged",
                    description="A Compose service enables privileged mode.", severity="high", confidence="high",
                    category=self.category, context=context, path=path, line=line_no, evidence="privileged: true",
                    impact="Privileged containers can bypass important isolation boundaries.", remediation="Remove privileged mode and grant only narrowly scoped capabilities and devices."))
            if lowered.startswith("cap_add:"):
                cap_add_indent = indent
                if re.search(r"(?i)cap_add\s*:\s*\[?\s*all\b", stripped):
                    self._all_caps(context, path, line_no, output)
            elif cap_add_indent is not None and indent > cap_add_indent and re.match(r"(?i)^-\s*all\s*$", stripped):
                self._all_caps(context, path, line_no, output)
            if re.search(r"(?i)^network_mode\s*:\s*host\b", stripped):
                output.findings.append(make_finding(
                    rule_id="ASL-CONFIG-005", title="Container shares host network namespace",
                    description="A Compose service uses host networking.", severity="medium", confidence="high",
                    category=self.category, context=context, path=path, line=line_no, evidence="network_mode: host",
                    impact="The container has a broader network position than an isolated bridge network.", remediation="Use an isolated network and explicitly publish required ports."))
            if "/var/run/docker.sock" in lowered or "\\\\.\\pipe\\docker_engine" in lowered:
                output.findings.append(make_finding(
                    rule_id="ASL-CONFIG-007", title="Container mounts the Docker daemon socket",
                    description="A Compose volume appears to expose the host Docker daemon socket to a container.", severity="high", confidence="high",
                    category=self.category, context=context, path=path, line=line_no, evidence="Docker daemon socket mount detected",
                    impact="Access to the daemon socket can allow control over containers and potentially the host.", remediation="Avoid mounting the Docker socket. Use a narrowly scoped remote API or dedicated build service if required."))
            if lowered.startswith("security_opt:"):
                secopt_indent = indent
                if "unconfined" in lowered:
                    self._unconfined(context, path, line_no, output)
            elif secopt_indent is not None and indent > secopt_indent and "unconfined" in lowered:
                self._unconfined(context, path, line_no, output)

    def _all_caps(self, context, path, line_no, output):
        output.findings.append(make_finding(
            rule_id="ASL-CONFIG-006", title="Container may receive all Linux capabilities",
            description="A Compose configuration appears to add the ALL capability set.", severity="high", confidence="high",
            category=self.category, context=context, path=path, line=line_no, evidence="cap_add includes ALL",
            impact="Excessive Linux capabilities can weaken container isolation.", remediation="Drop all capabilities by default and add only the exact capabilities required."))

    def _unconfined(self, context, path, line_no, output):
        output.findings.append(make_finding(
            rule_id="ASL-CONFIG-008", title="Container security profile is disabled or unconfined",
            description="A Compose security option appears to disable a default confinement profile.", severity="high", confidence="medium",
            category=self.category, context=context, path=path, line=line_no, evidence="Unconfined security profile option detected",
            impact="Disabling seccomp or AppArmor protections can weaken container isolation.", remediation="Use the platform default or a reviewed, restrictive security profile."))

    def _kubernetes(self, context, path, lines, output):
        security_context_indent: int | None = None
        host_path_indent: int | None = None
        seccomp_indent: int | None = None
        for line_no, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(line.lstrip())
            if re.match(r"(?i)^securityContext\s*:", stripped):
                security_context_indent = indent
            elif security_context_indent is not None and indent <= security_context_indent:
                security_context_indent = None
            if re.match(r"(?i)^hostPath\s*:", stripped):
                host_path_indent = indent
            elif host_path_indent is not None and indent <= host_path_indent:
                host_path_indent = None
            if re.match(r"(?i)^seccompProfile\s*:", stripped):
                seccomp_indent = indent
            elif seccomp_indent is not None and indent <= seccomp_indent:
                seccomp_indent = None

            in_security_context = security_context_indent is not None and indent > security_context_indent
            if in_security_context and re.search(r"(?i)^privileged\s*:\s*true\b", stripped):
                self._k8s_finding(context, path, line_no, output, "ASL-CONFIG-009", "Kubernetes container is privileged",
                                  "A container securityContext enables privileged mode.", "A privileged container weakens workload isolation.",
                                  "Disable privileged mode and grant only the narrow capabilities required.", "securityContext.privileged: true", "high")
            if in_security_context and re.search(r"(?i)^allowPrivilegeEscalation\s*:\s*true\b", stripped):
                self._k8s_finding(context, path, line_no, output, "ASL-CONFIG-010", "Kubernetes privilege escalation is allowed",
                                  "A container permits privilege escalation.", "A compromised process may gain additional privileges inside the container.",
                                  "Set allowPrivilegeEscalation to false unless a documented exception is required.", "allowPrivilegeEscalation: true", "medium")
            if in_security_context and (re.search(r"(?i)^runAsUser\s*:\s*0\b", stripped) or re.search(r"(?i)^runAsNonRoot\s*:\s*false\b", stripped)):
                self._k8s_finding(context, path, line_no, output, "ASL-CONFIG-011", "Kubernetes workload may run as root",
                                  "The pod or container securityContext explicitly selects UID 0 or allows root execution.",
                                  "Root execution can increase the impact of container compromise.",
                                  "Use a dedicated non-root UID and set runAsNonRoot: true where compatible.", stripped, "medium")
            if re.search(r"(?i)^hostNetwork\s*:\s*true\b", stripped):
                self._k8s_finding(context, path, line_no, output, "ASL-CONFIG-012", "Kubernetes pod uses host networking",
                                  "The pod shares the node network namespace.", "Host networking expands network access and can expose node-level services.",
                                  "Use the pod network unless host networking is strictly required and reviewed.", "hostNetwork: true", "medium")
            path_match = re.match(r"(?i)^path\s*:\s*['\"]?([^'\"\s#]+)", stripped)
            if host_path_indent is not None and indent > host_path_indent and path_match:
                host_value = path_match.group(1).rstrip("'")
                if _is_sensitive_host_path(host_value):
                    self._k8s_finding(context, path, line_no, output, "ASL-CONFIG-013", "Kubernetes workload mounts a sensitive host path",
                                      "A hostPath volume references a sensitive host filesystem location.",
                                      "Host filesystem mounts can expose node files or control interfaces to a workload.",
                                      "Avoid hostPath; use narrowly scoped persistent volumes or dedicated interfaces.", "Sensitive hostPath value detected", "high")
            if seccomp_indent is not None and indent > seccomp_indent and re.search(r"(?i)^type\s*:\s*unconfined\b", stripped):
                self._k8s_finding(context, path, line_no, output, "ASL-CONFIG-014", "Kubernetes seccomp profile is unconfined",
                                  "A seccomp profile is set to Unconfined.", "Disabling syscall filtering removes a useful defense-in-depth boundary.",
                                  "Use RuntimeDefault or a reviewed restrictive Localhost profile.", "seccompProfile.type: Unconfined", "high")

    def _k8s_finding(self, context, path, line_no, output, rule_id, title, description, impact, remediation, evidence, severity):
        output.findings.append(make_finding(
            rule_id=rule_id, title=title, description=description, severity=severity, confidence="medium",
            category=self.category, context=context, path=path, line=line_no, evidence=evidence,
            impact=impact, remediation=remediation, tags=["kubernetes", "container-security"]))


def _is_sensitive_host_path(value: str) -> bool:
    normalized = value.rstrip("/") or "/"
    if normalized == "/":
        return True
    return any(normalized == sensitive or normalized.startswith(sensitive.rstrip("/") + "/")
               for sensitive in SENSITIVE_HOST_PATHS)


def _yaml_parser_available() -> bool:
    try:
        import yaml  # noqa: F401
    except ImportError:
        return False
    return True


def _parse_yaml_documents(text: str):
    """Use PyYAML's SafeLoader with an alias budget; return None if unavailable/invalid."""
    try:
        import yaml
        from yaml.events import AliasEvent
    except ImportError:
        return None

    class BoundedSafeLoader(yaml.SafeLoader):
        alias_limit = 100

        def __init__(self, stream):
            super().__init__(stream)
            self.alias_count = 0

        def compose_node(self, parent, index):
            if self.check_event(AliasEvent):
                self.alias_count += 1
                if self.alias_count > self.alias_limit:
                    raise yaml.YAMLError("YAML alias limit exceeded")
            return super().compose_node(parent, index)

        def construct_mapping(self, node, deep=False):
            # SafeLoader otherwise silently accepts duplicate keys (last value wins),
            # which can hide an earlier privileged/unsafe setting during review.
            if not isinstance(node, yaml.MappingNode):
                raise yaml.constructor.ConstructorError(None, None, "expected a mapping node", node.start_mark)
            self.flatten_mapping(node)
            mapping = {}
            for key_node, value_node in node.value:
                key = self.construct_object(key_node, deep=deep)
                try:
                    duplicate = key in mapping
                except TypeError as exc:
                    raise yaml.constructor.ConstructorError(
                        "while constructing a mapping", node.start_mark,
                        "found an unhashable key", key_node.start_mark,
                    ) from exc
                if duplicate:
                    raise yaml.constructor.ConstructorError(
                        "while constructing a mapping", node.start_mark,
                        f"found duplicate key {key!r}", key_node.start_mark,
                    )
                mapping[key] = self.construct_object(value_node, deep=deep)
            return mapping

    try:
        return list(yaml.load_all(text, Loader=BoundedSafeLoader))
    except (yaml.YAMLError, RecursionError, ValueError):
        return None


def _kubernetes_pod_spec(document):
    """Extract the PodSpec from supported Kubernetes workload resource shapes."""
    spec = document.get("spec")
    if not isinstance(spec, dict):
        return None

    kind = str(document.get("kind", "")).lower()
    if kind == "cronjob":
        job_template = spec.get("jobTemplate")
        job_spec = job_template.get("spec") if isinstance(job_template, dict) else None
        template = job_spec.get("template") if isinstance(job_spec, dict) else None
    elif kind in {"deployment", "daemonset", "statefulset", "replicaset", "replicationcontroller", "job"}:
        template = spec.get("template")
    else:
        template = spec.get("template")

    if isinstance(template, dict):
        pod_spec = template.get("spec")
        return pod_spec if isinstance(pod_spec, dict) else None
    if kind in {"pod", "podtemplate"}:
        return spec
    return None


def _contains_kubernetes_resource(documents) -> bool:
    if documents is None:
        return False
    return any(isinstance(doc, dict) and bool(doc.get("apiVersion")) and bool(doc.get("kind")) for doc in documents)
