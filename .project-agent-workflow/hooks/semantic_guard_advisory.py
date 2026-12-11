#!/usr/bin/env python3
"""Restore and report active referent contracts without blocking the turn."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any


MAX_SHOWN = 5


def repo_root() -> Path:
    result = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if result.returncode == 0 and result.stdout.strip():
        return Path(result.stdout.strip())
    return Path.cwd()


def load_payload() -> dict[str, Any]:
    try:
        value = json.loads(sys.stdin.read() or "{}")
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}


def active_contracts(root: Path) -> list[tuple[Path, str, str]]:
    contract_root = root / ".agent-artifacts/referent-contracts"
    if not contract_root.is_dir():
        return []
    active: list[tuple[Path, str, str]] = []
    for path in sorted(contract_root.glob("**/contract.json")):
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            active.append((path, "invalid", "unknown"))
            continue
        if isinstance(value, dict) and value.get("active") is True:
            active.append((path, str(value.get("state", "unknown")), str(value.get("mode", "unknown"))))
    return active


def current_work_message(root: Path) -> str:
    controller = ".project-agent-workflow/scripts/plan-execution-state.py"
    if not (root / controller).is_file():
        controller = "scripts/plan-execution-state.py"
    read_command = f"python3 {controller} current-work"
    if not (root / controller).is_file():
        if not (root / "docs/agent/delegation-policy.json").is_file():
            return ""
        return "Current-work restoration held: controller is missing. No execution authority was restored."
    try:
        result = subprocess.run(
            [sys.executable, str(root / controller), "current-work"], cwd=root,
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
            timeout=10,
        )
        if result.returncode != 0:
            return ("Current-work restoration held; missing, stale or contradictory evidence grants no authority.\n"
                    + result.stderr.strip()[:1000] + f"\nRead: {read_command}")
        value = json.loads(result.stdout)
        if value == {}:
            return ""
        if not isinstance(value, dict) or value.get("authority") != "advisory_only":
            raise ValueError("unexpected current-work authority")
        work = value.get("current_work") or {}
        review = work.get("review") or {}
        failure = work.get("failure") or {}
        failed_commands = [command for command in failure.get("evidence", {}).get("commands", [])
                           if command.get("exit_status") != 0]
        summary = {"authority": value["authority"], "next_action": value.get("next_action"),
                   "plan": value.get("plan"), "source_head": value.get("source_head"),
                   "controller_adoption": value.get("controller_adoption"),
                   "safety": value.get("safety"), "observed_consumption": value.get("observed_consumption"),
                   "unknown_historical_consumption": value.get("unknown_historical_consumption"),
                   "review_evidence": value.get("review_evidence"),
                   "current_work": {"hold": work.get("hold"), "open_review": work.get("open_review"),
                       "open_correction": work.get("open_correction"), "diagnosis": work.get("diagnosis"),
                       "classification": work.get("classification"),
                       "interrupted_correction": work.get("interrupted_correction"),
                       "failure": {"event_digest": failure.get("event_digest"), "failed_commands": failed_commands},
                       "review": {"event_digest": review.get("event_digest"),
                           "finding_severities": review.get("evidence", {}).get("finding_severities", []),
                           "manifest_reference": review.get("evidence", {}).get("manifest_reference")},
                       "assessment": work.get("assessment"),
                       "formal_reviews": work.get("formal_reviews"), "corrections_started": work.get("corrections_started")}}
        # Critical unresolved work is never sliced behind optional captures or requirements.
        critical = json.dumps(summary, ensure_ascii=False)
        details = {key: value[key] for key in ("policy", "acceptance", "write_scope", "remaining_tasks", "retained_obligations", "historical_references") if key in value}
        optional = json.dumps(details, ensure_ascii=False)
        suffix = "" if len(optional) <= 16000 else "\nRequirements/details shortened; read the full projection before acting."
        return ("Current-work advisory; recheck effect-facing gates before acting.\n"
                + critical + "\n" + optional[:16000] + suffix + f"\nRead: {read_command}")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return f"Current-work restoration held; no authority restored. Read: {read_command}"


def main() -> int:
    payload = load_payload()
    if payload.get("stop_hook_active"):
        print("{}")
        return 0
    root = repo_root()
    messages = []
    current = current_work_message(root)
    if current:
        messages.append(current)
    checker = ".project-agent-workflow/scripts/referent-contract.py"
    if not (root / checker).is_file():
        checker = "scripts/referent-contract.py"
    referent_reported = False
    if (root / checker).is_file():
        result = subprocess.run(
            [sys.executable, str(root / checker), "pending"], cwd=root,
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        if result.returncode == 0:
            referent_reported = True
            if result.stdout.strip():
                messages.append(result.stdout.strip())
    if not referent_reported:
        active = active_contracts(root)
        if active:
            lines = [
                "Referent-first advisory: reread and complete active semantic contracts before relying on labels or compressed context."
            ]
            for path, state, mode in active[:MAX_SHOWN]:
                relative = path.relative_to(root)
                lines.append(f"- {relative} (state: {state}, mode: {mode})")
                lines.append(f"  Check: python3 {checker} check {relative}")
            if len(active) > MAX_SHOWN:
                lines.append(f"- {len(active) - MAX_SHOWN} additional active contract(s) not shown")
            messages.append("\n".join(lines))
    json.dump({"continue": True, "systemMessage": "\n\n".join(messages)} if messages else {}, sys.stdout)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
