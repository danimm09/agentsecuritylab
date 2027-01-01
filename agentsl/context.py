"""Bounded, non-executing project discovery and file access."""

from __future__ import annotations

import fnmatch
import os
import stat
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
    ".pem", ".key", ".crt", ".cer",
}
VISIBLE_HIDDEN_DIRS = {
    ".agents", ".claude", ".codex", ".cursor", ".gemini", ".github", ".ssh",
    ".opencode", ".roo", ".continue", ".aider", ".windsurf", ".vscode",
}
VISIBLE_HIDDEN_FILES = {
    ".env", ".env.example", ".envrc", ".mcp.json", ".npmrc", ".pypirc", ".netrc", ".git-credentials",
    ".cursorrules", ".windsurfrules", ".aider.conf.yml",
}
SPECIAL_NAMES = {
    "Dockerfile", "Containerfile", ".env", ".env.example", ".envrc", ".npmrc", ".pypirc", ".netrc",
    ".git-credentials", "requirements.txt", "Pipfile",
    "poetry.lock", "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
    "SKILL.md", "AGENTS.md", "CLAUDE.md", "GEMINI.md", "CODEX.md",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    "pnpm-lock.yaml", "yarn.lock", "bun.lock",
}
MAX_CONFIG_BYTES = 64 * 1024
MAX_DIRECTORY_ENTRIES = 50_000
MAX_DISCOVERED_DIRECTORIES = 100_000
MAX_EXCLUDE_PATTERNS = 200
MAX_SUPPRESSIONS = 5_000
MAX_TEXT_CACHE_BYTES = 32 * 1024 * 1024
MAX_DIAGNOSTIC_PATHS = 100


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
    skipped_symlink_count: int = 0
    skipped_symlink_paths: list[str] = field(default_factory=list)
    read_error_count: int = 0
    read_error_paths: list[str] = field(default_factory=list)
    read_diagnostics: list[str] = field(default_factory=list)
    binary_files_skipped: int = 0
    files_read: int = 0
    bytes_read: int = 0
    text_cache: dict[Path, str | None] = field(default_factory=dict, repr=False)
    text_cache_bytes: int = 0
    derived_cache: dict[str, object] = field(default_factory=dict, repr=False)

    def relative(self, path: Path) -> str:
        try:
            return path.relative_to(self.root).as_posix()
        except ValueError:
            return path.as_posix()

    def _record_read_error(self, path: Path, reason: str) -> None:
        relative = self.relative(path)[:240]
        if relative not in self.read_error_paths:
            self.read_error_count += 1
            if len(self.read_error_paths) < MAX_DIAGNOSTIC_PATHS:
                self.read_error_paths.append(relative)
                self.read_diagnostics.append(f"{relative}: {reason}")
        self.truncated = True

    def read_text(self, path: Path) -> str | None:
        """Read a discovered UTF-8 text file once, without following symlinks.

        Read failures are retained as scan diagnostics: silently ignoring an
        unreadable source file could otherwise make a partial scan look clean.
        A bounded per-scan cache avoids repeatedly opening the same files for
        each analyzer without allowing large repositories to exhaust memory.
        """
        if path in self.text_cache:
            return self.text_cache[path]

        max_file_size = int(self.config.max_file_size or 0)
        cache_text = True
        encoded_size = 0
        try:
            if path.is_symlink():
                self._record_read_error(path, "symlink changed after discovery")
                result = None
            else:
                before = path.stat(follow_symlinks=False)
                if not stat.S_ISREG(before.st_mode):
                    result = None
                elif before.st_size > max_file_size:
                    self._record_read_error(path, "file grew beyond the configured size limit")
                    result = None
                else:
                    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
                    fd = os.open(path, flags)
                    try:
                        opened = os.fstat(fd)
                        if not stat.S_ISREG(opened.st_mode):
                            self._record_read_error(path, "opened entry is not a regular file")
                            result = None
                        elif (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
                            self._record_read_error(path, "file changed between discovery and open")
                            result = None
                        elif opened.st_size > max_file_size:
                            self._record_read_error(path, "file grew beyond the configured size limit")
                            result = None
                        else:
                            with os.fdopen(fd, "rb", closefd=False) as handle:
                                raw = handle.read(max_file_size + 1)
                            if len(raw) > max_file_size:
                                self._record_read_error(path, "file exceeded the configured size limit while reading")
                                result = None
                            elif b"\x00" in raw[:4096]:
                                self.binary_files_skipped += 1
                                if path.suffix.lower() in TEXT_SUFFIXES or path.name in SPECIAL_NAMES:
                                    self._record_read_error(path, "text-like file contains binary NUL bytes")
                                result = None
                            else:
                                try:
                                    result = raw.decode("utf-8", errors="strict").replace("\r\n", "\n").replace("\r", "\n")
                                except UnicodeDecodeError:
                                    self._record_read_error(path, "text file is not valid UTF-8")
                                    result = None
                                else:
                                    self.files_read += 1
                                    self.bytes_read += len(raw)
                                    encoded_size = len(raw)
                                    if self.text_cache_bytes + encoded_size <= MAX_TEXT_CACHE_BYTES:
                                        self.text_cache_bytes += encoded_size
                                    else:
                                        cache_text = False
                    finally:
                        os.close(fd)
        except (OSError, ValueError):
            self._record_read_error(path, "file could not be read safely")
            result = None

        # Cache both successful text and skipped results to prevent repeated
        # I/O and duplicate diagnostics across independent analyzers.
        if (result is None or cache_text) and len(self.text_cache) < 100_000:
            self.text_cache[path] = result
        return result

    def iter_text_files(self) -> Iterator[Path]:
        for path in self.files:
            if (
                path.suffix.lower() in TEXT_SUFFIXES
                or path.name in SPECIAL_NAMES
                or path.name.startswith(".env.")
            ):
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
    skipped_symlink_count = 0
    skipped_symlink_paths: list[str] = []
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
            rel_path = (Path(entry.path).relative_to(root)).as_posix()
            if _is_excluded(name, rel_path, excludes):
                continue
            if entry.is_symlink():
                skipped_symlink_count += 1
                if len(skipped_symlink_paths) < MAX_DIAGNOSTIC_PATHS:
                    skipped_symlink_paths.append(rel_path[:240])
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
            visible_hidden_file = name in VISIBLE_HIDDEN_FILES or name.startswith(".env.")
            if not cfg.include_hidden and name.startswith(".") and not visible_hidden_file:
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
        # Do not mark an exact-limit project as truncated until an additional
        # eligible file is actually encountered. This keeps --max-files useful
        # without producing false incomplete-scan warnings on small projects.
    return ProjectContext(
        root=root, config=cfg, files=sorted(files), truncated=truncated, errors=errors,
        total_bytes=total_bytes, skipped_symlink_count=skipped_symlink_count,
        skipped_symlink_paths=skipped_symlink_paths,
    )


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
