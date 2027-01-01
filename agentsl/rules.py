"""Structured metadata for built-in detection rules and supporting references."""

OWASP_AGENTIC = "https://genai.owasp.org/top-10-for-agentic-applications-2026/"
OWASP_MCP = "https://owasp.org/www-project-mcp-top-10/"
OWASP_MCP_CHEATSHEET = "https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html"
MCP_TOOLS_SPEC = "https://modelcontextprotocol.io/specification/2026-07-28/server/tools"

_RAW = [
    ("ASL-MCP-001", "low", "Invalid MCP configuration JSON", "MCP"),
    ("ASL-MCP-002", "high", "MCP server launches a shell command", "MCP"),
    ("ASL-MCP-003", "medium", "MCP runner may resolve an unpinned package", "MCP"),
    ("ASL-MCP-004", "medium", "MCP endpoint uses unencrypted HTTP", "MCP"),
    ("ASL-MCP-005", "high", "Credential-like value embedded in MCP configuration", "MCP"),
    ("ASL-MCP-006", "medium", "MCP tool metadata contains instruction-like text", "MCP03 Tool Poisoning"),
    ("ASL-MCP-007", "low", "MCP tool input schema is unusually permissive", "MCP input validation"),
    ("ASL-MCP-008", "medium", "Duplicate MCP tool name in exported definitions", "MCP tool shadowing"),
    ("ASL-MCP-009", "low", "MCP tool name is reused across exported inventories", "MCP tool shadowing"),
    ("ASL-MCP-010", "medium", "MCP tool has no valid input schema", "MCP input validation"),
    ("ASL-MCP-011", "medium", "MCP tool input schema has an invalid structure", "MCP input validation"),
    ("ASL-MCP-012", "high", "MCP tool performs destructive operations", "MCP destructive operations"),
    ("ASL-MCP-013", "high", "MCP tool declares excessive permissions", "MCP excessive permissions"),
    ("ASL-MCP-014", "medium", "MCP tool metadata contains hidden Unicode formatting controls", "MCP03 Tool Poisoning"),
    ("ASL-AGENT-001", "high", "Wildcard or unrestricted permission declaration", "ASI03 Identity and Privilege Abuse"),
    ("ASL-AGENT-002", "medium", "Sensitive filesystem capability declared", "ASI03 Identity and Privilege Abuse"),
    ("ASL-AGENT-003", "medium", "Sensitive shell capability declared", "ASI02 Tool Misuse and Exploitation"),
    ("ASL-AGENT-004", "medium", "Sensitive network capability declared", "ASI03 Identity and Privilege Abuse"),
    ("ASL-SECRET-001", "critical", "Private key material", "Secret exposure"),
    ("ASL-SECRET-002", "high", "AWS access key pattern", "Secret exposure"),
    ("ASL-SECRET-003", "high", "GitHub token pattern", "Secret exposure"),
    ("ASL-SECRET-004", "high", "Generic credential assignment", "Secret exposure"),
    ("ASL-SECRET-005", "medium", "JWT-like token", "Secret exposure"),
    ("ASL-SECRET-006", "high", "OpenAI-style API key pattern", "Secret exposure"),
    ("ASL-SECRET-007", "high", "Google API key pattern", "Secret exposure"),
    ("ASL-SECRET-008", "high", "Slack token pattern", "Secret exposure"),
    ("ASL-SECRET-009", "critical", "Stripe live secret key pattern", "Secret exposure"),
    ("ASL-SECRET-010", "high", "GitLab personal access token pattern", "Secret exposure"),
    ("ASL-SECRET-011", "high", "npm access token pattern", "Secret exposure"),
    ("ASL-SECRET-012", "high", "PyPI API token pattern", "Secret exposure"),
    ("ASL-SECRET-013", "high", "Anthropic API key pattern", "Secret exposure"),
    ("ASL-SECRET-014", "high", "Bearer token pattern", "Secret exposure"),
    ("ASL-SECRET-015", "high", "Credential embedded in URL", "Secret exposure"),
    ("ASL-CONFIG-001", "medium", "Container base image is not pinned", "Supply chain"),
    ("ASL-CONFIG-002", "medium", "Container explicitly runs as root", "Least privilege"),
    ("ASL-CONFIG-003", "low", "Docker ADD instruction requires review", "Build security"),
    ("ASL-CONFIG-004", "high", "Container configured as privileged", "Isolation"),
    ("ASL-CONFIG-005", "medium", "Container shares host network namespace", "Isolation"),
    ("ASL-CONFIG-006", "high", "Container may receive all Linux capabilities", "Least privilege"),
    ("ASL-CONFIG-007", "high", "Container mounts the Docker daemon socket", "Container escape / host control"),
    ("ASL-CONFIG-008", "high", "Container security profile is disabled or unconfined", "Container isolation"),
    ("ASL-CONFIG-009", "high", "Kubernetes container is privileged", "Kubernetes workload isolation"),
    ("ASL-CONFIG-010", "medium", "Kubernetes privilege escalation is allowed", "Kubernetes least privilege"),
    ("ASL-CONFIG-011", "medium", "Kubernetes workload may run as root", "Kubernetes least privilege"),
    ("ASL-CONFIG-012", "medium", "Kubernetes pod uses host networking", "Kubernetes network isolation"),
    ("ASL-CONFIG-013", "high", "Kubernetes workload mounts a sensitive host path", "Kubernetes host isolation"),
    ("ASL-CONFIG-014", "high", "Kubernetes seccomp profile is unconfined", "Kubernetes workload isolation"),
    ("ASL-DEP-001", "low", "Dependency is not version-constrained", "Supply chain"),
    ("ASL-DEP-002", "medium", "Node dependency uses a fully floating version", "Supply chain"),
    ("ASL-DEP-003", "unknown", "Known vulnerability reported by OSV for an exact package version", "Supply chain"),
    ("ASL-DEP-004", "medium", "Dependency uses a mutable or unverifiable source reference", "Supply chain"),
    ("ASL-PROMPT-001", "low", "Injection-like instruction string found", "ASI01 Agent Goal Hijack"),
    ("ASL-EXEC-001", "high", "Dynamic eval call", "ASI05 Unexpected Code Execution"),
    ("ASL-EXEC-002", "high", "Dynamic exec call", "ASI05 Unexpected Code Execution"),
    ("ASL-EXEC-003", "high", "OS command execution", "ASI05 Unexpected Code Execution"),
    ("ASL-EXEC-004", "high", "OS process launch", "ASI05 Unexpected Code Execution"),
    ("ASL-EXEC-005", "high", "JavaScript eval call", "ASI05 Unexpected Code Execution"),
    ("ASL-EXEC-006", "medium", "Child process execution API", "ASI05 Unexpected Code Execution"),
    ("ASL-EXEC-007", "high", "VM code execution API", "ASI05 Unexpected Code Execution"),
    ("ASL-EXEC-008", "high", "Unsafe deserialization API", "ASI05 Unexpected Code Execution"),
    ("ASL-EXEC-009", "high", "Subprocess invocation enables shell interpretation", "ASI05 Unexpected Code Execution"),
    ("ASL-SKILL-001", "info", "Agent Skill metadata is incomplete", "Agent Skills governance"),
    ("ASL-SKILL-002", "medium", "Agent Skill instructs remote code or package execution", "ASI04 Agentic Supply Chain"),
    ("ASL-MEMORY-001", "low", "Persistent agent memory has no visible trust or retention controls", "ASI06 Memory and Context Poisoning"),
]

def _references_for(rule_id: str) -> list[str]:
    if rule_id.startswith("ASL-MCP"):
        return [OWASP_MCP, OWASP_MCP_CHEATSHEET, MCP_TOOLS_SPEC]
    if rule_id.startswith(("ASL-AGENT", "ASL-PROMPT", "ASL-EXEC", "ASL-SKILL", "ASL-MEMORY", "ASL-DEP")):
        return [OWASP_AGENTIC]
    return ["https://owasp.org/www-project-top-ten/"]


RULES = [
    {"id": rule_id, "severity": severity, "title": title, "mapping": mapping,
     "category": rule_id.split("-")[1].lower(), "references": _references_for(rule_id)}
    for rule_id, severity, title, mapping in _RAW
]

RULE_BY_ID = {item["id"]: item for item in RULES}
