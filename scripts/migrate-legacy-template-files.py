#!/usr/bin/env python3
"""Compatibility bridge to Copier-managed workflow."""

from __future__ import annotations

import os
import sys
from pathlib import Path


managed = Path(__file__).resolve().parents[1] / ".project-agent-workflow/scripts/migrate-legacy-template-files.py"
os.execv(sys.executable, [sys.executable, str(managed), *sys.argv[1:]])
