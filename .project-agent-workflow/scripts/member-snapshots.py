#!/bin/sh
""":"
exec /usr/bin/python3 -I -S -B "$0" "$@"
":"""
"""Inspect or materialize per-member fixed inputs and candidate data in either workflow layout."""

import importlib.util
from pathlib import Path
import sys


def main() -> int:
    base = Path(__file__).resolve().parent
    paths = (base / "project_workflow/member_snapshots.py", base / "member_snapshots.py")
    found = [path for path in paths if path.is_file() and not path.is_symlink()]
    if len(found) != 1:
        raise SystemExit("member snapshot refused: missing or ambiguous distribution")
    spec = importlib.util.spec_from_file_location("member_snapshots", found[0])
    if spec is None or spec.loader is None:
        raise SystemExit("member snapshot refused: module loader unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.main()


if __name__ == "__main__":
    sys.exit(main())
