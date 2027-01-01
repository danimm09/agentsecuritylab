"""Review Agent Skills assets and their local supply-chain instructions."""

from __future__ import annotations

import re

from agentsl.analyzers.base import AnalyzerOutput, make_finding
from agentsl.context import ProjectContext

REMOTE_EXEC = re.compile(
    r"(?i)(?:\b(?:curl|wget)\s+[^\n|]+\|\s*(?:sh|bash)\b|"
    r"\b(?:pip|npm|pnpm|uv)\s+install\s+(?:https?://|git\+|github:)|"
    r"\bgit\s+clone\s+https?://)"
)
SUPPORTED_SKILL_ASSETS = {".md", ".markdown", ".json", ".toml", ".yaml", ".yml", ".py", ".js", ".ts", ".sh", ".bash"}


class SkillAnalyzer:
    name = "agent-skills"
    category = "skills_supply_chain"
    weight = 8.0

    def run(self, context: ProjectContext) -> AnalyzerOutput:
        output = AnalyzerOutput()
        skill_roots = set()
        for path in context.files:
            rel_parts = context.relative(path).lower().split("/")
            if path.name.lower() == "skill.md":
                skill_roots.add(path.parent)
            elif "skills" in rel_parts and path.suffix.lower() in SUPPORTED_SKILL_ASSETS:
                root = _skill_root(path)
                if root:
                    skill_roots.add(root)

        for root in sorted(skill_roots):
            skill_file = next((path for path in context.files if path.parent == root and path.name.lower() == "skill.md"), None)
            if skill_file is None:
                continue
            skill_text = context.read_text(skill_file)
            if skill_text is None:
                continue
            output.files_examined += 1
            output.applicable = True
            frontmatter = _frontmatter(skill_text)
            if not frontmatter or not re.search(r"(?m)^name\s*:", frontmatter) or not re.search(r"(?m)^description\s*:", frontmatter):
                output.findings.append(make_finding(
                    rule_id="ASL-SKILL-001", title="Agent Skill metadata is incomplete",
                    description="The SKILL.md frontmatter does not visibly define both name and description fields.",
                    severity="info", confidence="high", category=self.category, context=context, path=skill_file,
                    line=1, evidence="Expected YAML frontmatter with name and description fields.",
                    impact="Incomplete metadata can make skills harder to identify, review and govern consistently.",
                    remediation="Add a concise name and description to the skill frontmatter; document its trust assumptions."))

            if root == context.root:
                # A root-level SKILL.md must not claim ownership of the entire project.
                # Only standard skill asset directories are considered its supporting files.
                assets = [skill_file]
                for asset in context.files:
                    if asset == skill_file or root not in asset.parents:
                        continue
                    relative_parts = asset.relative_to(root).parts
                    if relative_parts and relative_parts[0].lower() in {"scripts", "references", "assets"}:
                        assets.append(asset)
            else:
                assets = [path for path in context.files if path == skill_file or root in path.parents]
            for asset in assets:
                if asset == skill_file or asset.suffix.lower() in SUPPORTED_SKILL_ASSETS:
                    asset_text = context.read_text(asset)
                    if asset_text is None:
                        continue
                    if asset != skill_file:
                        output.files_examined += 1
                    for line_no, line in enumerate(asset_text.splitlines(), 1):
                        if REMOTE_EXEC.search(line):
                            output.findings.append(make_finding(
                                rule_id="ASL-SKILL-002", title="Agent Skill instructs remote code or package execution",
                                description="A skill instruction or supporting asset contains a command pattern that downloads or installs code from a remote source.",
                                severity="medium", confidence="medium", category=self.category, context=context, path=asset,
                                line=line_no, evidence="Remote download/install execution pattern detected; command omitted.",
                                impact="A skill may cause an agent or operator to introduce unreviewed code or execute mutable remote content.",
                                remediation="Pin and verify artifacts, inspect scripts before execution, and avoid piping remote downloads directly to a shell.",
                                tags=["agent-skills", "supply-chain"]))
        output.message = "Reviewed discovered Agent Skills markdown and supporting assets; skill scripts are read only and never executed."
        return output


def _frontmatter(text: str) -> str:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return ""
    for index in range(1, min(len(lines), 200)):
        if lines[index].strip() == "---":
            return "\n".join(lines[1:index])
    return ""


def _skill_root(path):
    parts = path.parts
    for index, part in enumerate(parts):
        if part.lower() == "skills" and index + 1 < len(parts):
            from pathlib import Path
            return Path(*parts[:index + 2])
    return None
