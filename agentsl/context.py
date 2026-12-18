"""Bounded, non-executing project discovery and file access."""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Iterator

DEFAULT_EXCLUDES = {
    ".git", ".hg", ".svn", ".venv", "venv", "__pycache__", "node_modules",
    "dist", "build", ".next", ".turbo", "coverage", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", ".tox", "site-packages",
}
TEXT_SUFFIXES = {
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".json", ".jsonc",
    ".toml", ".yaml", ".yml", ".ini", ".cfg", ".conf", ".env", ".md", ".txt",
    ".sh", ".bash", ".zsh", ".dockerfile", ".xml", ".properties", ".lock", ".sql",
}
VISIBLE_HIDDEN_DIRS = {".agents", ".claude", ".cursor", ".github", ".vscode"}
VISIBLE_HIDDEN_FILES = {".env", ".env.example", ".mcp.json"}
SPECIAL_NAMES = {
    "Dockerfile", "Containerfile", ".env", ".env.example", "requirements.txt", "Pipfile",
    "poetry.lock", "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
    "SKILL.md", "AGENTS.md", "CLAUDE.md",
}
MAX_CONFIG_BYTES = 64 * 1024
MAX_DIRECTORY_ENTRIES = 50_000
MAX_DISCOVERED_DIRECTORIES = 100_000
MAX_EXCLUDE_PATTERNS = 200
MAX_SUPPRESSIONS = 5_000


@dataclass(slots=True)
class ScanConfig:
    max_files: int | None = None
    max_file_size: int | None = None
    max_total_bytes: int | None = None
    max_depth: int | None = None
    exclude: list[str] = field(default_factory=list)
    include_hidden: bool | None = None
    follow_symlinks: bool = False
    suppressions: list[dict] = field(default_factory=list)


@dataclass(slots=True)
class ProjectContext:
    root: Path
    config: ScanConfig
    files: list[Path]
    truncated: bool = False
    errors: list[str] = field(default_factory=list)
    total_bytes: int = 0

    def relative(self, path: Path) -> str:
        try:
            return path.relative_to(self.root).as_posix()
        except ValueError:
            return path.as_posix()

    def read_text(self, path: Path) -> str | None:
        try:
            if path.is_symlink() or not path.is_file():
                return None
            stat = path.stat(follow_symlinks=False)
            if stat.st_size > int(self.config.max_file_size or 0):
                return None
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(path, flags)
            try:
                with os.fdopen(fd, "rb", closefd=False) as handle:
                    raw = handle.read(int(self.config.max_file_size or 0) + 1)
            finally:
                os.close(fd)
            if len(raw) > int(self.config.max_file_size or 0) or b"\x00" in raw[:4096]:
                return None
            return raw.decode("utf-8", errors="replace")
        except (OSError, ValueError):
            return None

    def iter_text_files(self) -> Iterator[Path]:
        for path in self.files:
            if path.suffix.lower() in TEXT_SUFFIXES or path.name in SPECIAL_NAMES:
                yield path


def _load_toml_config(root: Path) -> dict:
    candidate = root / ".agentsl.toml"
    if not candidate.is_file() or candidate.is_symlink():
        return {}
    try:
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(candidate, flags)
        try:
            stat = os.fstat(fd)
            if stat.st_size > MAX_CONFIG_BYTES:
                raise ValueError(".agentsl.toml exceeds the 64 KB configuration limit")
            import tomllib
            with os.fdopen(fd, "rb", closefd=False) as handle:
                data = tomllib.load(handle)
        finally:
            os.close(fd)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, ImportError) as exc:
        raise ValueError(f"Could not parse .agentsl.toml: {type(exc).__name__}") from exc


def discover_project(target: Path, overrides: ScanConfig | None = None) -> ProjectContext:
    root = target.expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Target must be an existing directory: {target}")
    supplied = overrides or ScanConfig()
    if supplied.follow_symlinks:
        raise ValueError("Following symlinks is intentionally unsupported; scan their resolved target explicitly instead")

    raw = _load_toml_config(root)
    raw_cfg = raw.get("scan", {})
    if not isinstance(raw_cfg, dict):
        raise ValueError(".agentsl.toml [scan] must be a table")
    raw_excludes = raw_cfg.get("exclude", [])
    if not isinstance(raw_excludes, list) or len(raw_excludes) > MAX_EXCLUDE_PATTERNS or any(not isinstance(x, str) for x in raw_excludes):
        raise ValueError(".agentsl.toml scan.exclude must be an array of at most 200 strings")
    if any(not x or len(x) > 240 or Path(x).is_absolute() or ".." in Path(x).parts for x in raw_excludes):
        raise ValueError("Exclude patterns must be non-empty relative paths without '..'")
    if len(supplied.exclude) > MAX_EXCLUDE_PATTERNS or any(not isinstance(x, str) or not x or len(x) > 240 or Path(x).is_absolute() or ".." in Path(x).parts for x in supplied.exclude):
        raise ValueError("Exclude patterns must be non-empty relative paths without '..' (maximum 200)")
    include_hidden_config = raw_cfg.get("include_hidden", False)
    if not isinstance(include_hidden_config, bool):
        raise ValueError(".agentsl.toml scan.include_hidden must be a boolean")

    raw_suppressions = raw.get("suppressions", [])
    if not isinstance(raw_suppressions, list) or len(raw_suppressions) > MAX_SUPPRESSIONS:
        raise ValueError(".agentsl.toml suppressions must be an array with at most 5000 entries")
    suppressions = [_validate_suppression(item, index) for index, item in enumerate(raw_suppressions)]
    cfg = ScanConfig(
        max_files=_positive_int(supplied.max_files if supplied.max_files is not None else raw_cfg.get("max_files"), 10_000, 100_000),
        max_file_size=_positive_int(supplied.max_file_size if supplied.max_file_size is not None else raw_cfg.get("max_file_size"), 2 * 1024 * 1024, 20 * 1024 * 1024),
        max_total_bytes=_positive_int(supplied.max_total_bytes if supplied.max_total_bytes is not None else raw_cfg.get("max_total_bytes"), 50 * 1024 * 1024, 1024 * 1024 * 1024),
        max_depth=_positive_int(supplied.max_depth if supplied.max_depth is not None else raw_cfg.get("max_depth"), 30, 200),
        exclude=list(dict.fromkeys([*raw_excludes, *supplied.exclude])),
        include_hidden=supplied.include_hidden if supplied.include_hidden is not None else include_hidden_config,
        follow_symlinks=False,
        suppressions=suppressions,
    )
    excludes = DEFAULT_EXCLUDES | set(cfg.exclude)
    files: list[Path] = []
    errors: list[str] = []
    truncated = False
    total_bytes = 0
    stack: list[tuple[Path, int]] = [(root, 0)]
    visited_directories: set[tuple[int, int]] = set()
    while stack:
        if len(visited_directories) >= MAX_DISCOVERED_DIRECTORIES:
            truncated = True
            break
        current, depth = stack.pop()
        try:
            current_stat = current.stat(follow_symlinks=False)
            identity = (current_stat.st_dev, current_stat.st_ino)
            if identity in visited_directories:
                continue
            visited_directories.add(identity)
            with os.scandir(current) as iterator:
                entries = []
                for index, item in enumerate(iterator):
                    if index >= MAX_DIRECTORY_ENTRIES:
                        truncated = True
                        break
                    entries.append(item)
                entries.sort(key=lambda entry: entry.name.casefold())
        except OSError:
            errors.append(f"Could not read directory {current.relative_to(root).as_posix() or '.'}")
            continue
        for entry in entries:
            name = entry.name
            if entry.is_symlink():
                continue
            rel_path = (Path(entry.path).relative_to(root)).as_posix()
            if _is_excluded(name, rel_path, excludes):
                continue
            if entry.is_dir(follow_symlinks=False):
                if not cfg.include_hidden and name.startswith(".") and name not in VISIBLE_HIDDEN_DIRS:
                    continue
                if depth >= int(cfg.max_depth):
                    truncated = True
                    continue
                child = Path(entry.path)
                resolved = child.resolve()
                if resolved != root and root not in resolved.parents:
                    errors.append(f"Skipped path outside scan root: {name[:120]}")
                    continue
                stack.append((child, depth + 1))
                continue
            if not entry.is_file(follow_symlinks=False):
                continue
            if not cfg.include_hidden and name.startswith(".") and name not in VISIBLE_HIDDEN_FILES:
                continue
            try:
                size = entry.stat(follow_symlinks=False).st_size
            except OSError:
                errors.append(f"Could not stat {rel_path[:160]}")
                continue
            if size > int(cfg.max_file_size) or total_bytes + size > int(cfg.max_total_bytes):
                truncated = True
                continue
            if len(files) >= int(cfg.max_files):
                truncated = True
                break
            total_bytes += size
            files.append(Path(entry.path))
        if len(files) >= int(cfg.max_files):
            truncated = True
            break
    return ProjectContext(root=root, config=cfg, files=sorted(files), truncated=truncated, errors=errors, total_bytes=total_bytes)


def _is_excluded(name: str, relative: str, patterns: set[str]) -> bool:
    for pattern in patterns:
        if name == pattern or fnmatch.fnmatchcase(relative, pattern):
            return True
    return False


def _validate_suppression(item: object, index: int) -> dict:
    if not isinstance(item, dict):
        raise ValueError(f"Suppression {index} must be a TOML table")
    rule_id, fingerprint = item.get("rule_id"), item.get("fingerprint")
    if not (isinstance(rule_id, str) and rule_id.strip()) and not (isinstance(fingerprint, str) and fingerprint.strip()):
        raise ValueError(f"Suppression {index} requires rule_id or fingerprint")
    reason = item.get("reason")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
        raise ValueError(f"Suppression {index} requires a reason of 1..1000 characters")
    path = item.get("path")
    if path is not None and (not isinstance(path, str) or len(path) > 500 or Path(path).is_absolute() or ".." in Path(path).parts):
        raise ValueError(f"Suppression {index} path must be a relative path")
    expires = item.get("expires")
    if expires is None or not isinstance(expires, str):
        raise ValueError(f"Suppression {index} requires an expires date in YYYY-MM-DD format")
    try:
        date.fromisoformat(expires)
    except ValueError as exc:
        raise ValueError(f"Suppression {index} has an invalid expiry date") from exc
    return {"rule_id": rule_id, "fingerprint": fingerprint, "path": path, "reason": reason.strip(), "expires": expires}


def _positive_int(value: object, default: int, maximum: int) -> int:
    if value is None:
        return default
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError(f"Scan limits must be positive integers (maximum {maximum})")
    return min(value, maximum)
