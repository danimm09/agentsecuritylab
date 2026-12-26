"""Copy the repository regression corpus into the installable Python package."""

from __future__ import annotations

import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "benchmarks"
DESTINATION = ROOT / "agentsl" / "data" / "benchmark"


def main() -> int:
    if not (SOURCE / "manifest.json").is_file() or not (SOURCE / "corpus").is_dir():
        raise SystemExit("Expected benchmarks/manifest.json and benchmarks/corpus/")
    if DESTINATION.exists():
        shutil.rmtree(DESTINATION)
    shutil.copytree(
        SOURCE,
        DESTINATION,
        ignore=shutil.ignore_patterns("__pycache__", "*.py[cod]", ".DS_Store"),
    )
    print(f"Synchronized benchmark corpus: {SOURCE} -> {DESTINATION}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
