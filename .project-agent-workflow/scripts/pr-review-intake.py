#!/usr/bin/env python3
"""Read PR review input without granting repair or publication authority."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys

sys.dont_write_bytecode = True


def main() -> int:
    base = Path(__file__).resolve().parent
    directory = base if base.parent.name == ".project-agent-workflow" else base / "project_workflow"
    path = directory / "pr_review_intake.py"
    if directory.is_symlink() or path.is_symlink() or not path.is_file():
        raise SystemExit("PR review intake refused: managed implementation is unavailable")
    spec = importlib.util.spec_from_file_location("project_pr_review_intake", path)
    if spec is None or spec.loader is None:
        raise SystemExit("PR review intake refused: module loader is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.main(script_dir=base)


if __name__ == "__main__":
    sys.exit(main())
