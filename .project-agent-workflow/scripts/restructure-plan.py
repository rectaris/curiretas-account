#!/usr/bin/env python3
"""Atomically replace one stopped active plan without changing its requirements."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import stat
from contextlib import ExitStack, chdir, contextmanager
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any
from types import ModuleType

sys.dont_write_bytecode = True


ROOT = Path.cwd()
ACTIVE_INDEX = ROOT / "docs/plan/plan.md"
REPLANNED_INDEX = ROOT / "docs/plan/replanned.md"
LOCK = ROOT / ".agent-artifacts/plan-lifecycle.lock"
MAX_SPEC_BYTES = 1_048_576
MAX_REPAIR_JOURNAL_BYTES = 64 * 1024 * 1024
MAX_PLANS = 8
ACTIVE_PLAN_STATUSES = {"in_progress", "ready_to_archive", "deferred", "replan_required"}
REQUIRED_PLAN_FIELDS = {
    "status", "task_types", "review_class", "human_design_required", "human_approval_status",
    "write_scope", "context_files", "required_specs", "validation", "acceptance",
    "checked_summary_ja",
}
REASON_CODES = {
    "scope_drift",
    "spec_drift",
    "security_boundary_drift",
    "multiple_independent_invariants",
    "post_authoritative_design_change",
    "candidate_correction_budget_exhausted",
    "parent_remediation_budget_exhausted",
}
SOURCE_KINDS = {"contract_successor", "direct_active"}
DIRECT_ACTIVE_LINEAGE_FIELDS = (
    "replan_source",
    "replan_sources",
    "replan_contract",
    "inherited_acceptance_digests",
    "successor_plans",
    "integration_source_ids",
)
SCHEMA_THREE_SOURCE_FIELDS = {
    "id",
    "path",
    "head",
    "original_plan_digest",
    "original_content",
    "stopped_plan_digest",
    "stopped_content",
    "acceptance",
    "acceptance_digests",
    "acceptance_text_by_digest",
    "reason_codes",
    "archive_path",
}
SCHEMA_THREE_CONTRACT_SOURCE_FIELDS = {
    "source_contract_path",
    "source_contract_digest",
}
RECONSTRUCTION_SCHEMA_VERSIONS = {1, 3, 4}
OWNER_CONTINUATION_SCHEMA_VERSIONS = {4}
DIRTY_PROMOTION_SCHEMA_VERSIONS = {4}
OWNER_CONTINUATION_AUTHORIZATION_MAX_BYTES = 400
ADMISSION_FIELDS = (
    "plan_purpose",
    "feasibility_evidence",
    "completion_conditions",
    "completion_witness_map",
)
PLAN_PURPOSE_VALUES = {"implementation"}
FEASIBILITY_EVIDENCE_KINDS = {
    "reproduced_defect",
    "existing_mechanism",
    "bounded_prototype",
    "mechanical_transformation",
}
MAX_FEASIBILITY_EVIDENCE = 8
MAX_COMPLETION_CONDITIONS = 8
FEASIBILITY_EVIDENCE_MAX_BYTES = 400
COMPLETION_CONDITION_MAX_BYTES = 400
ADMISSION_PLACEHOLDER_VALUES = {
    "-",
    "?",
    "n/a",
    "na",
    "none",
    "pending",
    "placeholder",
    "t.b.d.",
    "tbd",
    "todo",
    "unknown",
    "xxx",
}
ADMISSION_LIFECYCLE_PREFIXES = (
    "docs/plan/",
    ".agent-logs/",
    ".agent-artifacts/",
)
PLAN_PATH_RE = re.compile(r"docs/plan/active/([0-9]{3})-([a-z0-9][a-z0-9-]*)\.md")
ARCHIVE_PATH_RE = re.compile(
    r"docs/plan/replanned/[0-9]{4}/[0-9]{2}/(?:01-15|16-31)/([0-9]{3}-[a-z0-9][a-z0-9-]*\.md)"
)
REPLANNED_REFERENCE_RE = re.compile(
    r"docs/plan/replanned/[0-9]{4}/[0-9]{2}/(?:01-15|16-31)/"
    r"[0-9]{3}-[a-z0-9][a-z0-9-]*\.md"
)
CONTRACT_PATH_RE = re.compile(r"docs/plan/replanned/contracts/[0-9]{3}-[a-z0-9][a-z0-9-]*\.json")
COMPANION_PATH = "docs/plan/replanned/baselines/live-validation-successors-v1.json"
REBIND_BASELINE_PATH = "docs/plan/replanned/baselines/live-successor-rebinds-v1.json"
PRE_BOUNDARY_PATH = (
    "docs/plan/replanned/baselines/pre-boundary-lifecycle-reconciliations-v1.json"
)
PRE_BOUNDARY_CONTRACT_SOURCE_PATH = (
    "docs/plan/replanned/baselines/pre-boundary-contract-sources-v1.json"
)
COMPANION_PLAN_PATH = "docs/plan/active/190-migrate-live-plan-contracts.md"
SHA_RE = re.compile(r"sha256:[0-9a-f]{64}")
CHECKED_PATH_RE = re.compile(
    r"docs/plan/checked/[0-9]{4}/[0-9]{2}/(?:01-15|16-31)/"
    r"([0-9]{3})-([a-z0-9][a-z0-9-]*)\.md"
)
SHELVED_PATH_RE = re.compile(
    r"docs/plan/shelved/([0-9]{3})-([a-z0-9][a-z0-9-]*)\.md"
)
LIVE_PLAN_PATH_RE = re.compile(
    r"docs/plan/(?:active|backlog|shelved)/([0-9]{3})-([a-z0-9][a-z0-9-]*)\.md"
)
JOURNAL_SCHEMA_VERSION = 3
SUPPORTED_JOURNAL_SCHEMA_VERSIONS = {2, 3}
IDENTITY_KEYS = {"device", "inode", "mode", "link_count", "digest"}
REPLACEMENT_IDENTITY_KEYS = {"temporary", "restored"}
JOURNAL_PHASES = {
    "prepared",
    "temps_prepared",
    "applying",
    "rolling_back",
    "commit_point",
    "replaying",
    "verifying",
    "complete",
    "rolled_back",
}
JOURNAL_TRANSITIONS = {
    "prepared": {"temps_prepared", "rolling_back"},
    "temps_prepared": {"applying", "rolling_back"},
    "applying": {"applying", "commit_point", "rolling_back"},
    "rolling_back": {"rolling_back", "rolled_back"},
    "commit_point": {"replaying", "verifying"},
    "replaying": {"replaying", "verifying"},
    "verifying": {"verifying", "complete"},
    "complete": set(),
    "rolled_back": set(),
}
REPAIR_OPERATIONS = {
    "bind_independent_repair": "independent_repair_deferral",
    "activate_checked_repair": "checked_repair_activation",
}
REPAIR_REBIND_KINDS = frozenset(REPAIR_OPERATIONS.values())
REBIND_KINDS = {
    "rebind", "activation", "reservation", "lineage_rebind",
    "standing_authorization_adoption",
    "stopped_standing_authorization_adoption",
} | REPAIR_REBIND_KINDS
RESERVATION_FIELDS = {
    "write_scope",
    "preservation_scope",
}
REBIND_FIELDS = {
    "completion_deferred_reason",
    "context_files",
    "focused_validation",
    "validation",
    "validation_witness_map",
    "predecessor_plans",
    "integration_gates",
}
ACTIVATION_FIELDS = {
    "status",
    "completion_deferred_reason",
    "context_files",
    "predecessor_plans",
    "integration_gates",
    "preservation_scope",
}
LINEAGE_REBIND_FIELDS = {
    "context_files",
    "predecessor_plans",
    "integration_gates",
}
VALIDATION_REPLACEMENT_FIELDS = {
    "focused_validation",
    "validation",
    "validation_witness_map",
}
SEMANTIC_VALIDATION_PATH_REBINDINGS = frozenset(
    {
        (
            "scripts/project_workflow/copier_fixture.py",
            "scripts/project_workflow/copier_fixture_validator.py",
        ),
        (
            "tests/test-copier-fixture.py",
            "tests/test-copier-fixture-validator.py",
        ),
    }
)
REBIND_PROTECTED_FIELDS = {
    "status",
    "primary_invariant",
    "acceptance",
    "write_scope",
    "preservation_scope",
    "task_types",
    "required_specs",
    "implementation_risk",
    "implementation_ambiguity",
    "standing_continuation_authorization",
    "review_class",
    "human_design_required",
    "human_approval_status",
    "replan_source",
    "replan_sources",
    "replan_contract",
    "successor_plans",
    "inherited_acceptance_digests",
    "integration_source_ids",
    "reserved_plan_ids",
    "reserved_by",
    "checked_summary_ja",
}
PATH_TOKEN_CHARACTERS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/-"
)
PLAN_ID_RE = re.compile(r"[0-9]{3}")
PLAN_FILE_BASES = (
    "docs/plan/active",
    "docs/plan/backlog",
    "docs/plan/checked",
    "docs/plan/replanned",
    "docs/plan/shelved",
)
ACTIVE_REFERENCE_RE = re.compile(
    r"docs/plan/active/[0-9]{3}-[a-z0-9][a-z0-9-]*\.md"
)


class RestructureError(ValueError):
    pass


class SimulatedCrash(BaseException):
    pass


def sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_digest(value: Any) -> str:
    return sha256(
        json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    )


def exact_object(value: Any, keys: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise RestructureError(f"{label} must contain exactly: {', '.join(sorted(keys))}")
    return value


def normalized_path(value: Any, pattern: re.Pattern[str], label: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise RestructureError(f"invalid {label}: {value!r}")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise RestructureError(f"non-normalized {label}: {value!r}")
    return value


def reject_symlink_ancestors(relative: str, *, include_target: bool) -> None:
    current = ROOT
    parts = PurePosixPath(relative).parts
    limit = len(parts) if include_target else len(parts) - 1
    for part in parts[:limit]:
        current /= part
        if current.is_symlink():
            raise RestructureError(f"symlink path component is not allowed: {current.relative_to(ROOT)}")


def git_result(*args: str, input: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    """Run metadata probes with explicit Git read restrictions."""
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith("GIT_") or key in {"GIT_EXEC_PATH", "GIT_SSL_CAINFO"}}
    environment.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
                       GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")
    if args and args[0] == "diff":
        args = ("diff", "--no-ext-diff", "--no-textconv", *args[1:])
    return subprocess.run(
        ["git", "-c", "core.fsmonitor=false", *args], cwd=ROOT, check=False,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment, input=input,
    )


def git_filters_are_absent(paths: bytes) -> bool:
    """Refuse effective worktree or index filters without executing their drivers."""
    if not paths:
        return True
    wanted = paths.split(b"\0")
    if wanted.pop() != b"":
        return False
    # Git renders absence and literal driver names identically for these values.
    ambiguous = git_result("config", "--get-regexp", r"^filter\.(|unset|unspecified)\.(clean|process)$")
    if ambiguous.returncode != 1:
        return False
    for options in ((), ("--cached",)):
        result = git_result("check-attr", "-z", *options, "--stdin", "filter", input=paths)
        if result.returncode != 0:
            return False
        fields = result.stdout.split(b"\0")
        if len(fields) != 3 * len(wanted) + 1 or fields[-1] != b"":
            return False
        for index, path in enumerate(wanted):
            if (fields[3 * index] != path or fields[3 * index + 1] != b"filter"
                    or fields[3 * index + 2] not in {b"", b"unspecified", b"unset"}):
                return False
    return True


def run_git(*args: str) -> bytes:
    completed = git_result(*args)
    if completed.returncode != 0:
        raise RestructureError(completed.stderr.decode("utf-8", "replace").strip() or "git failed")
    return completed.stdout


def current_head() -> str:
    repository_root = run_git("rev-parse", "--show-toplevel").decode().strip()
    if Path(repository_root).resolve() != ROOT.resolve():
        raise RestructureError("run plan restructuring from the repository root")
    value = run_git("rev-parse", "HEAD").decode().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", value):
        raise RestructureError("git HEAD is not a full object id")
    return value


def git_local_path(relative: str) -> Path:
    raw = run_git("rev-parse", "--git-path", relative).decode("utf-8").strip()
    if not raw:
        raise RestructureError("Git returned an empty local path")
    path = Path(raw)
    return path if path.is_absolute() else ROOT / path


def reject_filesystem_symlinks(path: Path, *, include_target: bool) -> None:
    absolute = path.absolute()
    parts = absolute.parts
    current = Path(parts[0])
    limit = len(parts) if include_target else len(parts) - 1
    for part in parts[1:limit]:
        current /= part
        if current.is_symlink():
            raise RestructureError(f"symlink path component is not allowed: {current}")


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def ensure_directories(path: Path) -> list[Path]:
    missing: list[Path] = []
    current = path
    while not current.exists():
        missing.append(current)
        current = current.parent
    if not current.is_dir() or current.is_symlink():
        raise RestructureError(f"parent path is not a safe directory: {current}")
    for directory in reversed(missing):
        directory.mkdir(mode=0o755)
        fsync_directory(directory.parent)
    return missing


def read_regular_file(
    path: Path, label: str, *, mode_0600: bool = False, max_bytes: int | None = None,
) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise RestructureError(f"{label} must be one unlinked regular file")
        mode = stat.S_IMODE(metadata.st_mode)
        if mode_0600 and mode != 0o600:
            raise RestructureError(f"{label} must have mode 0600")
        if not mode_0600 and mode & 0o002:
            raise RestructureError(f"{label} has an unsafe writable mode")
        if max_bytes is not None and metadata.st_size > max_bytes:
            raise RestructureError(f"{label} exceeds its {max_bytes}-byte bound")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, 65_536 if max_bytes is None else min(65_536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise RestructureError(f"{label} exceeds its {max_bytes}-byte bound")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def file_snapshot(relative: str) -> tuple[str | None, int | None]:
    reject_symlink_ancestors(relative, include_target=True)
    path = ROOT / relative
    if not path.exists():
        if path.is_symlink():
            raise RestructureError(f"symlink target is not allowed: {relative}")
        reject_symlink_ancestors(relative, include_target=False)
        return None, None
    data = read_regular_file(path, relative)
    return data.decode("utf-8"), stat.S_IMODE(path.stat().st_mode)


def atomic_replace_text(path: Path, text: str, mode: int) -> None:
    ensure_directories(path.parent)
    reject_filesystem_symlinks(path, include_target=False)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        fsync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def committed_file_bytes(relative: str) -> bytes | None:
    result = git_result("cat-file", "-e", f"HEAD:{relative}")
    if result.returncode != 0:
        return None
    return run_git("show", f"HEAD:{relative}")


def historical_contract_snapshot(
    rows: list[tuple[str, str, str]],
) -> list[dict[str, Any]]:
    index_relative = "docs/plan/replanned.md"
    index_path = ROOT / index_relative
    if not index_path.is_file():
        # An intentionally absent index (batch D3-B8) snapshots as empty
        # history, but committed replanned history must never vanish
        # silently: if HEAD still carries non-empty rows, refuse.
        if rows:
            raise RestructureError(
                "replanned plan index is missing but verification carries rows"
            )
        committed_absent = committed_file_bytes(index_relative)
        if committed_absent is not None:
            try:
                committed_rows_absent = replanned_rows(
                    committed_absent.decode("utf-8")
                )
            except UnicodeDecodeError as exc:
                raise RestructureError(
                    "committed replanned plan index is not UTF-8"
                ) from exc
            if committed_rows_absent:
                raise RestructureError(
                    "replanned plan index rewrites committed history"
                )
        return []
    index_data = read_regular_file(index_path, index_relative)
    try:
        index_text = index_data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RestructureError("replanned plan index is not UTF-8") from exc
    if replanned_rows(index_text) != rows:
        raise RestructureError("replanned plan index rows changed during verification")
    if index_text != render_replanned(rows):
        raise RestructureError("replanned plan index bytes are not canonical")
    committed_index = committed_file_bytes("docs/plan/replanned.md")
    if committed_index is not None:
        try:
            committed_rows = replanned_rows(committed_index.decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise RestructureError(
                "committed replanned plan index is not UTF-8"
            ) from exc
        if (
            committed_index.decode("utf-8") != render_replanned(committed_rows)
            or rows[:len(committed_rows)] != committed_rows
            or not index_data.startswith(committed_index)
        ):
            raise RestructureError(
                "replanned plan index rewrites committed history"
            )
    paths = sorted(
        {
            index_relative,
            *{
                path
                for _, archive_path, contract_path in rows
                for path in (archive_path, contract_path)
            },
        }
    )
    snapshot: list[dict[str, Any]] = []
    for relative in paths:
        path = ROOT / relative
        data = read_regular_file(path, relative)
        metadata = os.lstat(path)
        committed = committed_file_bytes(relative)
        if (
            relative != index_relative
            and committed is not None
            and committed != data
        ):
            raise RestructureError(
                f"historical contract or archive differs from committed bytes: {relative}"
            )
        snapshot.append(
            {
                "path": relative,
                "content_digest": sha256(data),
                "committed_digest": (
                    sha256(committed) if committed is not None else None
                ),
                "mode": stat.S_IMODE(metadata.st_mode),
                "device": metadata.st_dev,
                "inode": metadata.st_ino,
                "link_count": metadata.st_nlink,
            }
        )
    return snapshot


def require_historical_contract_snapshot(
    expected: list[dict[str, Any]],
    *,
    mutable_paths: set[str] | None = None,
) -> None:
    current_rows = (
        replanned_rows(REPLANNED_INDEX.read_text(encoding="utf-8"))
        if REPLANNED_INDEX.is_file()
        else []
    )
    current = {
        entry["path"]: entry
        for entry in historical_contract_snapshot(current_rows)
    }
    mutable = mutable_paths or set()
    for entry in expected:
        actual = current.get(entry["path"])
        if actual is None:
            raise RestructureError(
                "historical contract, archive, or index disappeared during execution"
            )
        if entry["path"] in mutable:
            stable_fields = {
                "path",
                "committed_digest",
                "mode",
                "device",
                "link_count",
            }
            if any(actual[field] != entry[field] for field in stable_fields):
                raise RestructureError(
                    "historical mutable index identity changed during execution"
                )
        elif actual != entry:
            raise RestructureError(
                "historical contract, archive, or index changed during execution"
            )


def parse_manifest(text: str) -> dict[str, str | list[str]]:
    values: dict[str, str | list[str]] = {}
    current: str | None = None
    seen: set[str] = set()
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.startswith("## "):
            break
        if not line.strip():
            continue
        if ":" in line and not line.startswith(" "):
            key, rest = line.split(":", 1)
            key = key.strip()
            if key in seen:
                raise RestructureError(f"duplicate manifest field: {key}")
            seen.add(key)
            rest = rest.strip()
            values[key] = rest if rest else []
            current = None if rest else key
            continue
        if current and line.lstrip().startswith("- "):
            item = line.lstrip()[2:].strip()
            assert isinstance(values[current], list)
            values[current].append(item)
    return values


def scalar(values: dict[str, str | list[str]], key: str) -> str:
    value = values.get(key, "")
    return value if isinstance(value, str) else ""


def items(values: dict[str, str | list[str]], key: str) -> list[str]:
    value = values.get(key, [])
    return value if isinstance(value, list) else []


CLOSED_ARCHIVE_STATUS_VALUES = {"checked", "completed", "ready_to_archive"} - ACTIVE_PLAN_STATUSES
CHECKED_ARCHIVE_PREFIX = "docs/plan/checked/"
ARCHIVE_MANIFEST_SECTION_RE = re.compile(r"^## Manifest$(.*?)(?=^## |\Z)", re.MULTILINE | re.DOTALL)
ARCHIVE_BULLET_STATUS_RE = re.compile(r"^- `status`: `([^`]*)`", re.MULTILINE)
ARCHIVE_STATUS_LINE_RE = re.compile(r"^status:", re.MULTILINE)


def archived_closed_status(text: str, archive_path: str) -> str:
    """Return the status one already archived record states, including old vintages.

    Three vintages state the same fact in different shapes. A current record
    declares a manifest field, an older record declares the same field as a
    manifest bullet under its own heading, and the earliest record declares
    nothing and states its completion only through its location under the
    checked archive. Reading only the first shape reports the other two as stale.

    A record that declares a status anywhere keeps it, blank included, so
    declaring a field and leaving it empty stays a defect rather than an old
    vintage. An empty file and a record outside the checked archive are never
    read as closed.
    """

    values = parse_manifest(text)
    status = scalar(values, "status").strip()
    if status:
        return status
    if "status" in values:
        return ""
    section = ARCHIVE_MANIFEST_SECTION_RE.search(text)
    if section is not None:
        bullet = ARCHIVE_BULLET_STATUS_RE.search(section.group(1))
        if bullet is not None:
            return bullet.group(1).strip()
    if (
        archive_path.startswith(CHECKED_ARCHIVE_PREFIX)
        and text.strip()
        and ARCHIVE_STATUS_LINE_RE.search(text) is None
    ):
        return "checked"
    return ""


def archive_is_closed(text: str, archive_path: str) -> bool:
    """Report whether one already archived record declares a completed run."""

    return archived_closed_status(text, archive_path) in CLOSED_ARCHIVE_STATUS_VALUES


def admission_placeholder(text: str) -> bool:
    stripped = text.strip()
    if not stripped:
        return True
    return stripped.lower().strip(" .") in ADMISSION_PLACEHOLDER_VALUES


def bounded_admission_text(value: Any, maximum_bytes: int) -> bool:
    return (
        isinstance(value, str)
        and value == value.strip()
        and not admission_placeholder(value)
        and len(value.encode("utf-8")) <= maximum_bytes
        and all(ord(char) >= 0x20 for char in value)
    )


def validate_owner_continuation_authorization(value: Any) -> str:
    """Require a bounded quotation of the owner instruction to continue implementation."""

    if not bounded_admission_text(value, OWNER_CONTINUATION_AUTHORIZATION_MAX_BYTES):
        raise RestructureError(
            "owner_continuation_authorization must quote a bounded non-placeholder "
            "owner instruction to continue implementation"
        )
    return value


def validate_light_created_plan_admission(
    manifest: dict[str, str | list[str]], label: str
) -> None:
    """Require the reduced admission contract of a light Tier 1 plan.

    A light plan replaces the omitted feasibility and completion-witness
    fields with its light-boundary declaration, so this consumer checks the
    reduced set itself instead of requiring the fields the plan intentionally
    omits: Tier 1, a bounded primary invariant, exactly one acceptance item,
    declared focused commands, a product-changing write scope, and none of
    the omitted fields or integration gates.
    """

    tier = scalar(manifest, "implementation_tier")
    if tier and tier != "1":
        raise RestructureError(f"{label} a light Tier 1 plan requires implementation_tier: 1")
    if not bounded_admission_text(scalar(manifest, "primary_invariant"), 400):
        raise RestructureError(
            f"{label} a light Tier 1 plan requires a bounded primary_invariant"
        )
    for field in (
        "feasibility_evidence",
        "completion_conditions",
        "completion_witness_map",
        "validation_witness_map",
    ):
        if items(manifest, field):
            raise RestructureError(f"{label} a light Tier 1 plan omits {field}")
    if scalar(manifest, "validation_witness_schema"):
        raise RestructureError(f"{label} a light Tier 1 plan omits validation_witness_schema")
    if scalar(manifest, "validation_witness_unassigned") or items(
        manifest, "validation_witness_unassigned"
    ):
        raise RestructureError(
            f"{label} a light Tier 1 plan cannot leave its verification unassigned"
        )
    if items(manifest, "integration_gates"):
        raise RestructureError(
            f"{label} a light Tier 1 plan declares no integration gates; "
            "integration work follows the full admission contract"
        )
    acceptance = items(manifest, "acceptance")
    if len(acceptance) != 1:
        raise RestructureError(
            f"{label} a light Tier 1 plan requires exactly one acceptance item, "
            f"not {len(acceptance)}; a plan that needs several acceptance items is Tier 2"
        )
    if not items(manifest, "focused_validation"):
        raise RestructureError(
            f"{label} a light Tier 1 plan declares focused_validation commands"
        )
    if not [
        path
        for path in items(manifest, "write_scope")
        if not admission_placeholder(path)
        and not path.startswith(ADMISSION_LIFECYCLE_PREFIXES)
    ]:
        raise RestructureError(
            f"{label} is a plan-lifecycle-only successor; a numbered plan must own at "
            "least one write path outside plan-lifecycle records"
        )

def validate_created_plan_admission(
    manifest: dict[str, str | list[str]], label: str
) -> None:
    """Reject a created plan that is not an executable implementation authorization."""

    if scalar(manifest, "plan_purpose") not in PLAN_PURPOSE_VALUES:
        raise RestructureError(f"{label} must declare plan_purpose: implementation")
    if scalar(manifest, "light_tier_1") == "true":
        validate_light_created_plan_admission(manifest, label)
        return
    evidence_items = items(manifest, "feasibility_evidence")
    conditions = items(manifest, "completion_conditions")
    raw_map = items(manifest, "completion_witness_map")
    focused = items(manifest, "focused_validation")
    write_scope = items(manifest, "write_scope")
    if (
        not evidence_items
        or len(evidence_items) > MAX_FEASIBILITY_EVIDENCE
        or len(evidence_items) != len(set(evidence_items))
    ):
        raise RestructureError(
            f"{label} feasibility_evidence must be a bounded unique non-empty list"
        )
    for index, raw in enumerate(evidence_items, start=1):
        try:
            record = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RestructureError(
                f"{label} feasibility_evidence entry {index} is not valid JSON"
            ) from exc
        if (
            not isinstance(record, dict)
            or set(record) != {"kind", "evidence"}
            or record["kind"] not in FEASIBILITY_EVIDENCE_KINDS
            or not bounded_admission_text(record["evidence"], FEASIBILITY_EVIDENCE_MAX_BYTES)
        ):
            raise RestructureError(
                f"{label} feasibility_evidence entry {index} is not bounded admission evidence"
            )
    if (
        not conditions
        or len(conditions) > MAX_COMPLETION_CONDITIONS
        or len(conditions) != len(set(conditions))
        or any(
            not bounded_admission_text(condition, COMPLETION_CONDITION_MAX_BYTES)
            for condition in conditions
        )
    ):
        raise RestructureError(
            f"{label} completion_conditions must be bounded unique non-placeholder predicates"
        )
    mapped: list[str] = []
    for index, raw in enumerate(raw_map, start=1):
        try:
            record = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RestructureError(
                f"{label} completion_witness_map entry {index} is not valid JSON"
            ) from exc
        if (
            not isinstance(record, dict)
            or set(record) != {"condition_sha256", "witness"}
            or not all(isinstance(value, str) for value in record.values())
            or not record["witness"]
            or record["witness"] != record["witness"].strip()
            or record["witness"] not in focused
        ):
            raise RestructureError(
                f"{label} completion_witness_map entry {index} must bind a declared "
                "focused_validation witness"
            )
        mapped.append(record["condition_sha256"])
    if mapped != [sha256(condition.encode("utf-8")) for condition in conditions]:
        raise RestructureError(
            f"{label} completion_witness_map must cover completion_conditions "
            "exactly once and in source order"
        )
    if not [
        path
        for path in write_scope
        if not admission_placeholder(path)
        and not path.startswith(ADMISSION_LIFECYCLE_PREFIXES)
    ]:
        raise RestructureError(
            f"{label} is a plan-lifecycle-only successor; a numbered plan must own at "
            "least one write path outside plan-lifecycle records"
        )


def acceptance_records(text: str) -> list[dict[str, str]]:
    accepted = items(parse_manifest(text), "acceptance")
    if not accepted or len(accepted) != len(set(accepted)):
        raise RestructureError("source acceptance must be non-empty and unique")
    return [{"text": item, "digest": sha256(item.encode("utf-8"))} for item in accepted]


def dirty_product_paths() -> list[str]:
    raw = run_git("status", "--porcelain=v1", "-z", "--untracked-files=all")
    records = raw.split(b"\0")
    found: set[str] = set()
    index = 0
    while index < len(records):
        record = records[index]
        index += 1
        if not record:
            continue
        if len(record) < 4 or record[2:3] != b" ":
            raise RestructureError("could not parse git status")
        status = record[:2]
        paths = [record[3:]]
        if b"R" in status or b"C" in status:
            if index >= len(records) or not records[index]:
                raise RestructureError("could not parse renamed git status entry")
            paths.append(records[index])
            index += 1
        for raw_path in paths:
            path = raw_path.decode("utf-8", "strict")
            if path.startswith("docs/plan/") or path.startswith(".agent-artifacts/"):
                continue
            found.add(path)
    return sorted(found)


def dirty_product_snapshot(paths: list[str]) -> list[dict[str, Any]]:
    if paths != sorted(set(paths)):
        raise RestructureError("dirty product snapshot paths must be unique and ordered")
    snapshot: list[dict[str, Any]] = []
    for relative in paths:
        status_bytes = run_git(
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--",
            relative,
        )
        index_bytes = run_git("ls-files", "--stage", "-z", "--", relative)
        path = ROOT / relative
        try:
            metadata = os.lstat(path)
        except FileNotFoundError:
            file_state: dict[str, Any] = {"kind": "missing"}
        else:
            common = {
                "mode": stat.S_IMODE(metadata.st_mode),
                "device": metadata.st_dev,
                "inode": metadata.st_ino,
                "link_count": metadata.st_nlink,
                "size": metadata.st_size,
                "mtime_ns": metadata.st_mtime_ns,
                "ctime_ns": metadata.st_ctime_ns,
            }
            if stat.S_ISLNK(metadata.st_mode):
                file_state = {
                    **common,
                    "kind": "symlink",
                    "target_digest": sha256(
                        os.readlink(path).encode("utf-8", "surrogateescape")
                    ),
                }
            elif stat.S_ISREG(metadata.st_mode):
                descriptor = os.open(
                    path,
                    os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                )
                try:
                    opened = os.fstat(descriptor)
                    chunks: list[bytes] = []
                    while True:
                        chunk = os.read(descriptor, 65_536)
                        if not chunk:
                            break
                        chunks.append(chunk)
                    finished = os.fstat(descriptor)
                finally:
                    os.close(descriptor)
                identity = (
                    opened.st_dev,
                    opened.st_ino,
                    opened.st_mode,
                    opened.st_nlink,
                    opened.st_size,
                    opened.st_mtime_ns,
                    opened.st_ctime_ns,
                )
                if identity != (
                    finished.st_dev,
                    finished.st_ino,
                    finished.st_mode,
                    finished.st_nlink,
                    finished.st_size,
                    finished.st_mtime_ns,
                    finished.st_ctime_ns,
                ):
                    raise RestructureError(
                        f"dirty product path changed while reading: {relative}"
                    )
                file_state = {
                    **common,
                    "kind": "regular",
                    "content_digest": sha256(b"".join(chunks)),
                }
            else:
                raise RestructureError(
                    f"dirty product path has unsupported type: {relative}"
                )
        snapshot.append(
            {
                "path": relative,
                "status_digest": sha256(status_bytes),
                "index_digest": sha256(index_bytes),
                "file": file_state,
            }
        )
    return snapshot


def scope_covers(scope: list[str], path: str) -> bool:
    for entry in scope:
        if entry.endswith("/") and path.startswith(entry):
            return True
        if path == entry:
            return True
    return False


def preservation_scope(manifest: dict[str, str | list[str]], label: str, *, required: bool) -> list[str]:
    if "preservation_scope" not in manifest:
        if required:
            raise RestructureError(f"{label} requires preservation_scope")
        return []
    scope = items(manifest, "preservation_scope")
    if scope == ["none"]:
        return []
    if not scope or "none" in scope or len(scope) != len(set(scope)):
        raise RestructureError(
            f"{label} preservation_scope must be none or unique normalized exact paths"
        )
    for entry in scope:
        path = PurePosixPath(entry)
        if (
            not entry
            or entry.startswith("/")
            or entry.endswith("/")
            or "\\" in entry
            or any(part in {"", ".", ".."} for part in path.parts)
        ):
            raise RestructureError(
                f"{label} preservation_scope must be none or unique normalized exact paths"
            )
    return scope


def reject_preservation_write_overlap(
    preservation_paths: list[str],
    write_scopes: list[list[str]],
    label: str,
) -> None:
    overlaps = sorted(
        path
        for path in preservation_paths
        if any(scope_covers(scope, path) for scope in write_scopes)
    )
    if overlaps:
        raise RestructureError(
            f"{label} preservation_scope overlaps write_scope: {', '.join(overlaps)}"
        )


def validate_promoted_dirty_paths(
    value: Any,
    *,
    actual_dirty: list[str],
    created_entries: list[dict[str, Any]],
    label: str,
) -> list[str]:
    if (
        not isinstance(value, list)
        or not value
        or value != sorted(set(value))
        or any(not isinstance(path, str) for path in value)
    ):
        raise RestructureError(f"{label} must be a non-empty sorted unique path list")
    unknown = sorted(set(value) - set(actual_dirty))
    if unknown:
        raise RestructureError(
            f"{label} contains paths outside dirty_product_paths: {', '.join(unknown)}"
        )
    if value != actual_dirty:
        raise RestructureError(
            f"{label} must promote the complete dirty_product_paths set"
        )
    owner_paths: set[str] = set()
    for path in value:
        normalized = preservation_scope(
            {"preservation_scope": [path]},
            label,
            required=True,
        )
        if normalized != [path]:
            raise RestructureError(f"{label} contains an invalid path")
        owners = [
            entry["path"]
            for entry in created_entries
            if scope_covers(items(entry["manifest"], "write_scope"), path)
        ]
        if len(owners) != 1:
            raise RestructureError(
                f"{label} path must be owned by exactly one created write_scope: {path}"
            )
        owner_paths.add(owners[0])
    if len(owner_paths) != 1:
        raise RestructureError(
            f"{label} must transfer every dirty path to one created successor"
        )
    owner = next(
        entry for entry in created_entries if entry["path"] in owner_paths
    )
    if scalar(owner["manifest"], "implementation_mode") != "parent_direct":
        raise RestructureError(
            f"{label} successor must declare implementation_mode: parent_direct"
        )
    return value


def validate_dirty_product_path_list(value: Any, label: str) -> list[str]:
    if (
        not isinstance(value, list)
        or value != sorted(set(value))
        or any(not isinstance(path, str) for path in value)
    ):
        raise RestructureError(f"{label} must be a sorted unique path list")
    for path in value:
        if preservation_scope(
            {"preservation_scope": [path]},
            label,
            required=True,
        ) != [path]:
            raise RestructureError(f"{label} contains an invalid path")
    return value


def load_worktree_guard_module() -> ModuleType:
    for candidate in (
        Path(".project-agent-workflow/scripts/worktree_guard.py"),
        Path("scripts/project_workflow/worktree_guard.py"),
    ):
        if not candidate.is_file():
            continue
        guard = sys.modules.get("worktree_guard")
        if guard is not None:
            return guard
        spec = importlib.util.spec_from_file_location("worktree_guard", candidate)
        if spec is None or spec.loader is None:
            continue
        guard = importlib.util.module_from_spec(spec)
        sys.modules["worktree_guard"] = guard
        spec.loader.exec_module(guard)
        return guard
    raise RestructureError("could not locate worktree_guard.py")


def validate_successor_id_reservations(
    value: Any,
    *,
    created_entries: list[dict[str, Any]],
    verify_live: bool,
    label: str,
) -> list[dict[str, str]]:
    if not isinstance(value, list) or len(value) != len(created_entries):
        raise RestructureError(f"{label} must bind every created plan exactly once")
    expected = {(entry["id"], entry["path"]) for entry in created_entries}
    observed: set[tuple[str, str]] = set()
    records: list[dict[str, str]] = []
    guard = load_worktree_guard_module() if verify_live else None
    for index, raw in enumerate(value):
        record = exact_object(
            raw,
            {"id", "path", "input_digest"},
            f"{label}[{index}]",
        )
        plan_id = record["id"]
        path = record["path"]
        input_digest = record["input_digest"]
        if (
            not isinstance(plan_id, str)
            or not re.fullmatch(r"[0-9]{3}", plan_id)
            or not isinstance(path, str)
            or not isinstance(input_digest, str)
            or not SHA_RE.fullmatch(input_digest)
        ):
            raise RestructureError(f"{label}[{index}] is invalid")
        identity = (plan_id, path)
        if identity in observed:
            raise RestructureError(f"{label} contains a duplicate created plan")
        observed.add(identity)
        records.append(
            {"id": plan_id, "path": path, "input_digest": input_digest}
        )
        if guard is not None:
            try:
                guard.require_plan_id_reservation(
                    ROOT,
                    input_digest=input_digest,
                    plan_id=plan_id,
                    relative_path=path,
                )
            except Exception as error:
                raise RestructureError(str(error)) from error
    if observed != expected:
        raise RestructureError(f"{label} differs from the created plan identities")
    return records


def mark_successor_id_reservations(records: list[dict[str, str]]) -> None:
    if not records:
        return
    guard = load_worktree_guard_module()
    try:
        guard.claim_plan_id_reservations(
            ROOT,
            reservations=records,
        )
    except Exception as error:
        raise RestructureError(str(error)) from error


def release_successor_id_reservations(records: list[dict[str, str]]) -> None:
    if not records:
        return
    guard = load_worktree_guard_module()
    try:
        guard.release_plan_id_reservations(
            ROOT,
            reservations=records,
        )
    except Exception as error:
        raise RestructureError(str(error)) from error


def routing_contract(spec_index: Path) -> tuple[set[str], dict[str, set[str]]]:
    default_reads: set[str] = set()
    routes: dict[str, set[str]] = {}
    section = ""
    current = ""
    in_required = False
    for line in spec_index.read_text(encoding="utf-8").splitlines():
        if line == "default_reads:":
            section = "default"
            current = ""
            in_required = False
            continue
        if line == "task_types:":
            section = "routes"
            current = ""
            in_required = False
            continue
        if section == "default":
            match = re.fullmatch(r"  - (.+)", line)
            if match:
                default_reads.add(match.group(1))
            continue
        match = re.fullmatch(r"  ([a-z][a-z0-9_]*):", line)
        if match:
            current = match.group(1)
            routes[current] = set()
            in_required = False
            continue
        if current and line == "    required:":
            in_required = True
            continue
        if current and line.startswith("    ") and not line.startswith("      - "):
            in_required = False
        if current and in_required:
            required = re.fullmatch(r"      - (.+)", line)
            if required:
                routes[current].add(required.group(1))
    return default_reads, routes


def validation_command_module() -> Any:
    execution = globals().get("_REPAIR_API")
    if execution is not None:
        return execution.necessity_published_module(
            Path(execution.__file__).with_name("plan_validation_commands.py"), "restructure_plan_validation",
        )
    command_module_path = Path(__file__).with_name("plan_validation_commands.py")
    if not command_module_path.is_file():
        raise RestructureError("missing plan validation command policy")
    module_spec = importlib.util.spec_from_file_location(
        "restructure_plan_validation",
        command_module_path,
    )
    if module_spec is None or module_spec.loader is None:
        raise RestructureError("could not load plan validation command policy")
    module = importlib.util.module_from_spec(module_spec)
    sys.modules[module_spec.name] = module
    module_spec.loader.exec_module(module)
    return module


def validate_current_plan_rules(manifest: dict[str, str | list[str]], label: str) -> None:
    task_types = items(manifest, "task_types")
    required_specs = items(manifest, "required_specs")
    context_files = items(manifest, "context_files")
    write_scope = items(manifest, "write_scope")
    preserved = preservation_scope(manifest, label, required=False)
    if len(task_types) != len(set(task_types)) or not task_types:
        raise RestructureError(f"{label} task_types must be non-empty and unique")
    spec_candidates = (
        ROOT / ".project-agent-workflow/docs/agent/spec-index.yaml",
        ROOT / "docs/agent/spec-index.yaml",
    )
    spec_index = next((path for path in spec_candidates if path.is_file()), None)
    if spec_index is None:
        raise RestructureError("missing plan routing spec index")
    default_reads, routes = routing_contract(spec_index)
    unknown = sorted(set(task_types) - set(routes))
    if unknown:
        raise RestructureError(f"{label} has unknown task_types: {', '.join(unknown)}")
    expected_specs = set(default_reads)
    for task_type in task_types:
        expected_specs.update(routes[task_type])
    # Preserved manifests written before the D-4 specification split
    # declare SPEC_PLAN_WORKFLOW.md; that name is a permanent alias of
    # SPEC_PRESERVED_PLANS.md for route checking, so a successor
    # manifest bound by a historical contract satisfies the renamed
    # route entry by its old name.
    declared_specs = {
        spec.replace("SPEC_PLAN_WORKFLOW.md", "SPEC_PRESERVED_PLANS.md")
        for spec in required_specs
    }
    missing_specs = sorted(expected_specs - declared_specs)
    if missing_specs:
        raise RestructureError(f"{label} required_specs is missing: {', '.join(missing_specs)}")
    overlap = sorted((set(write_scope) - {"none"}) & (set(context_files) - {"none"}))
    if overlap:
        raise RestructureError(f"{label} write_scope overlaps context_files: {', '.join(overlap)}")
    reject_preservation_write_overlap(preserved, [write_scope], label)
    module = validation_command_module()
    for command in [
        *items(manifest, "focused_validation"),
        *items(manifest, "validation"),
    ]:
        try:
            module.parse_validation_command(command)
        except Exception as exc:
            raise RestructureError(f"{label} validation command is invalid: {exc}") from exc


def validation_projection(
    manifest: dict[str, str | list[str]],
    label: str,
    *,
    require_witness: bool,
    enforce_witness_semantics: bool = True,
) -> dict[str, Any]:
    commands = items(manifest, "validation")
    if not commands or len(commands) != len(set(commands)):
        raise RestructureError(f"{label} validation commands must be non-empty and unique")
    schema = scalar(manifest, "validation_witness_schema")
    raw_map = items(manifest, "validation_witness_map")
    if require_witness and schema != "1":
        raise RestructureError(f"{label} requires validation_witness_schema: 1")
    if require_witness and not raw_map:
        raise RestructureError(f"{label} requires validation_witness_map")
    if schema not in {"", "1"}:
        raise RestructureError(f"{label} has unsupported validation_witness_schema")
    records: list[dict[str, str]] = []
    for index, raw in enumerate(raw_map, start=1):
        try:
            record = json.loads(raw)
        except (TypeError, json.JSONDecodeError) as exc:
            raise RestructureError(
                f"{label} validation_witness_map entry {index} is invalid"
            ) from exc
        if not isinstance(record, dict) or not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in record.items()
        ):
            raise RestructureError(
                f"{label} validation_witness_map entry {index} is invalid"
            )
        stage = record.get("stage")
        expected_keys = {"acceptance_sha256", "stage", "witness"}
        if stage == "authoritative":
            expected_keys.add("authoritative_only_reason")
        if set(record) != expected_keys or stage not in {
            "static",
            "focused",
            "authoritative",
        }:
            raise RestructureError(
                f"{label} validation_witness_map entry {index} is invalid"
            )
        witness = record["witness"]
        if enforce_witness_semantics and stage == "static":
            if witness != "resolved-context-files":
                raise RestructureError(
                    f"{label} validation_witness_map entry {index} has unknown static witness"
                )
        elif enforce_witness_semantics and stage == "focused":
            if witness not in items(manifest, "focused_validation"):
                raise RestructureError(
                    f"{label} validation_witness_map entry {index} focused witness is not declared"
                )
        elif enforce_witness_semantics and stage == "authoritative":
            if witness not in commands or witness in items(manifest, "focused_validation"):
                raise RestructureError(
                    f"{label} validation_witness_map entry {index} authoritative witness is invalid"
                )
            reason = record["authoritative_only_reason"]
            if (
                not reason
                or reason != reason.strip()
                or len(reason.encode("utf-8")) > 512
                or any(ord(char) < 0x20 for char in reason)
            ):
                raise RestructureError(
                    f"{label} validation_witness_map entry {index} authoritative-only reason is invalid"
                )
        records.append(record)
    acceptance_digests = [
        sha256(value.encode("utf-8")) for value in items(manifest, "acceptance")
    ]
    if raw_map and [record["acceptance_sha256"] for record in records] != acceptance_digests:
        raise RestructureError(
            f"{label} validation_witness_map must cover acceptance in source order"
        )
    return {
        "authoritative_validation": commands,
        "authoritative_validation_digest": canonical_digest(commands),
        "validation_witness_schema": int(schema) if schema else None,
        "validation_witness_map_digest": canonical_digest(records),
    }


def validate_projection(
    projection: dict[str, Any],
    manifest: dict[str, str | list[str]],
    label: str,
) -> None:
    expected = validation_projection(
        manifest,
        label,
        require_witness=projection["validation_witness_schema"] == 1,
    )
    if projection != expected:
        raise RestructureError(f"{label} validation projection mismatch")


# --- active plan index grammar: keep byte-identical across enforcing commands ---
ACTIVE_INDEX_TITLE = "# Active Plan"
ACTIVE_INDEX_EMPTY_BODY = "No active development items."
ACTIVE_INDEX_HEADER = "id\tpath\tstatus"
ACTIVE_INDEX_STATUSES = ("in_progress", "ready_to_archive", "deferred", "replan_required")
ACTIVE_INDEX_ID_RE = re.compile(r"[0-9]{3}")
ACTIVE_INDEX_ROW_PATH_RE = re.compile(r"docs/plan/active/([0-9]{3})-[a-z0-9][a-z0-9-]*\.md")
ACTIVE_INDEX_NOT_ADOPTED = (
    "docs/plan/plan.md does not open with the active plan index title, so it has not "
    "adopted the index format. This is not a first-line defect: the whole document must "
    'be the title "# Active Plan", one blank line, and then either the single line '
    '"No active development items." or the tab header "id\\tpath\\tstatus" followed by '
    "one tab-separated row per active plan. Nothing else may remain. Adopting the format "
    "therefore discards whatever this document holds now, so when that content is owned "
    "by the project rather than the template, confirm the change with its owner instead "
    "of rewriting the document to satisfy this check."
)


class ActiveIndexError(ValueError):
    """Raised when the active plan index is not one accepted representation."""


def read_active_index(path: Path) -> str:
    """Read one active plan index without newline translation."""

    try:
        return path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ActiveIndexError(f"active plan index is not UTF-8 text: {exc}") from exc


def parse_active_index(text: str) -> list[tuple[str, str, str]]:
    """Return the rows of one exact accepted active plan index document.

    The empty representation is the title, one blank line, and the empty
    marker. The populated representation is the title, one blank line, the
    actual-tab header, and one or more actual-tab rows. Every other nonempty
    document is rejected whole instead of being partially parsed.

    Whether the document opens with the title is decided before the
    document-wide newline rules, because a document that never adopted this
    format must be named as such rather than reported for a stray line ending
    it was never expected to carry.
    """

    if text.split("\n", 1)[0].rstrip("\r") != ACTIVE_INDEX_TITLE:
        raise ActiveIndexError(ACTIVE_INDEX_NOT_ADOPTED)
    if "\r" in text or not text.endswith("\n") or text.endswith("\n\n"):
        raise ActiveIndexError("active plan index must end with exactly one trailing newline")
    lines = text.split("\n")[:-1]
    if lines[:2] != [ACTIVE_INDEX_TITLE, ""]:
        raise ActiveIndexError("active plan index must start with its title and one blank line")
    body = lines[2:]
    if not body:
        raise ActiveIndexError("active plan index must hold the empty marker or the header")
    if body[0] == ACTIVE_INDEX_EMPTY_BODY:
        if len(body) > 1:
            raise ActiveIndexError("empty active plan index must hold no other content")
        return []
    if body[0] != ACTIVE_INDEX_HEADER:
        raise ActiveIndexError(f"active plan index needs the exact tab header: {body[0]!r}")
    if len(body) == 1:
        raise ActiveIndexError("active plan index header must be followed by at least one row")
    rows: list[tuple[str, str, str]] = []
    for line in body[1:]:
        columns = line.split("\t")
        if len(columns) != 3:
            raise ActiveIndexError(f"active plan index row needs three tab columns: {line!r}")
        plan_id, path, status = columns
        if ACTIVE_INDEX_ID_RE.fullmatch(plan_id) is None:
            raise ActiveIndexError(f"active plan index row needs a three-digit id: {line!r}")
        match = ACTIVE_INDEX_ROW_PATH_RE.fullmatch(path)
        if match is None:
            raise ActiveIndexError(f"active plan index row needs a normalized path: {line!r}")
        if match.group(1) != plan_id:
            raise ActiveIndexError(f"active plan index row id does not match its file: {line!r}")
        if status not in ACTIVE_INDEX_STATUSES:
            raise ActiveIndexError(f"active plan index row status is not allowed: {line!r}")
        if any(plan_id == row[0] for row in rows):
            raise ActiveIndexError(f"duplicate active plan index id: {plan_id}")
        if any(path == row[1] for row in rows):
            raise ActiveIndexError(f"duplicate active plan index path: {path}")
        rows.append((plan_id, path, status))
    return rows


def render_active_index(rows: list[tuple[str, str, str]]) -> str:
    """Serialize fully parsed rows as the single canonical representation."""

    if rows:
        body = "\n".join("\t".join(row) for row in rows)
        text = f"{ACTIVE_INDEX_TITLE}\n\n{ACTIVE_INDEX_HEADER}\n{body}\n"
    else:
        text = f"{ACTIVE_INDEX_TITLE}\n\n{ACTIVE_INDEX_EMPTY_BODY}\n"
    if parse_active_index(text) != rows:
        raise ActiveIndexError("canonical active plan index serialization failed")
    return text
# --- end active plan index grammar ---


def active_rows(text: str) -> list[tuple[str, str, str]]:
    try:
        return parse_active_index(text)
    except ActiveIndexError as exc:
        raise RestructureError(str(exc)) from exc


def render_active(rows: list[tuple[str, str, str]]) -> str:
    try:
        return render_active_index(rows)
    except ActiveIndexError as exc:
        raise RestructureError(str(exc)) from exc


def replanned_rows(text: str) -> list[tuple[str, str, str]]:
    rows: list[tuple[str, str, str]] = []
    for line in text.splitlines():
        if re.match(r"^[0-9]{3}\t", line):
            parts = line.split("\t")
            if len(parts) != 3:
                raise RestructureError(f"malformed replanned index row: {line}")
            rows.append((parts[0], parts[1], parts[2]))
    return rows


def checked_rows(*, source_head: str | None = None) -> list[tuple[str, str]]:
    if source_head is None:
        index = ROOT / "docs/plan/checked.md"
        if not index.is_file():
            return []
        text = index.read_text(encoding="utf-8")
    else:
        published = repair_published_file(source_head, "docs/plan/checked.md", optional=True)
        if published is None:
            return []
        text = published[1].decode("utf-8")
    rows: list[tuple[str, str]] = []
    for line in text.splitlines():
        if not re.match(r"^[0-9]{3}\t", line):
            continue
        parts = line.split("\t")
        if len(parts) != 2:
            raise RestructureError(f"malformed checked index row: {line}")
        rows.append((parts[0], parts[1]))
    return rows


def predecessor_paths(manifest: dict[str, str | list[str]], label: str) -> list[str]:
    predecessors = items(manifest, "predecessor_plans")
    if predecessors == ["[]"]:
        return []
    if len(predecessors) != len(set(predecessors)):
        raise RestructureError(f"{label} predecessor_plans must not contain duplicates")
    for predecessor in predecessors:
        path = PurePosixPath(predecessor)
        if (
            not predecessor
            or path.is_absolute()
            or any(part in {"", ".", ".."} for part in path.parts)
            or not (
                PLAN_PATH_RE.fullmatch(predecessor)
                or CHECKED_PATH_RE.fullmatch(predecessor)
                or SHELVED_PATH_RE.fullmatch(predecessor)
            )
        ):
            raise RestructureError(f"{label} has invalid predecessor path: {predecessor!r}")
    return predecessors


def matching_checked_paths(
    plan_id: str,
    basename: str,
    rows: list[tuple[str, str]],
) -> list[str]:
    related = [
        path for indexed_id, path in rows
        if indexed_id == plan_id or Path(path).name == basename
    ]
    exact = [
        path for indexed_id, path in rows
        if indexed_id == plan_id and Path(path).name == basename
    ]
    if related and len(exact) != len(related):
        raise RestructureError(f"predecessor identity mismatch for plan {plan_id}")
    return exact


def validate_active_predecessors(
    records: dict[str, tuple[str, dict[str, str | list[str]]]],
) -> None:
    checked = checked_rows()
    graph: dict[str, list[str]] = {path: [] for path in records}
    for path, (status, manifest) in records.items():
        unresolved: list[str] = []
        for predecessor in predecessor_paths(manifest, path):
            active_match = PLAN_PATH_RE.fullmatch(predecessor)
            if active_match is not None:
                if predecessor in records:
                    graph[path].append(predecessor)
                    unresolved.append(predecessor)
                    continue
                exact_checked = matching_checked_paths(
                    active_match.group(1), Path(predecessor).name, checked
                )
                if not exact_checked:
                    raise RestructureError(f"{path} predecessor is missing: {predecessor}")
                unresolved.append(predecessor)
                continue
            shelved_match = SHELVED_PATH_RE.fullmatch(predecessor)
            if shelved_match is not None:
                shelved_file = ROOT / predecessor
                if not shelved_file.is_file():
                    raise RestructureError(
                        f"{path} shelved predecessor is missing: {predecessor}"
                    )
                if scalar(
                    parse_manifest(shelved_file.read_text(encoding="utf-8")),
                    "status",
                ) != "shelved":
                    raise RestructureError(
                        f"{path} predecessor is not shelved: {predecessor}"
                    )
                continue
            checked_match = CHECKED_PATH_RE.fullmatch(predecessor)
            assert checked_match is not None
            exact_checked = matching_checked_paths(
                checked_match.group(1), Path(predecessor).name, checked
            )
            if exact_checked != [predecessor]:
                raise RestructureError(
                    f"{path} checked predecessor is missing or stale: {predecessor}"
                )
            checked_file = ROOT / predecessor
            if not checked_file.is_file():
                raise RestructureError(f"{path} checked predecessor is missing: {predecessor}")
            if not archive_is_closed(
                checked_file.read_text(encoding="utf-8"), predecessor
            ):
                raise RestructureError(f"{path} predecessor is not checked: {predecessor}")
        if unresolved and status != "deferred":
            raise RestructureError(
                f"{path} must remain deferred until active predecessors are replaced "
                "with exact checked archive paths"
            )

    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(path: str) -> None:
        if path in visiting:
            raise RestructureError(f"active predecessor cycle detected at: {path}")
        if path in visited:
            return
        visiting.add(path)
        for predecessor in graph[path]:
            visit(predecessor)
        visiting.remove(path)
        visited.add(path)

    for path in graph:
        visit(path)


def render_replanned(rows: list[tuple[str, str, str]]) -> str:
    header = "# Replanned Plan Index\n\nid\tpath\tcontract\n"
    if not rows:
        return header
    body = "\n".join("\t".join(row) for row in rows)
    return f"{header}{body}\n"


def checked_paths_for_successor(plan_id: str, expected_path: str) -> list[str]:
    index = ROOT / "docs/plan/checked.md"
    if not index.is_file():
        return []
    paths: list[str] = []
    for line in index.read_text(encoding="utf-8").splitlines():
        if not re.match(r"^[0-9]{3}\t", line):
            continue
        parts = line.split("\t")
        if len(parts) != 2:
            raise RestructureError(f"malformed checked index row for {plan_id}")
        indexed_id, path = parts
        filename_matches = Path(path).name == Path(expected_path).name
        if indexed_id != plan_id and not filename_matches:
            continue
        if indexed_id != plan_id or not filename_matches:
            raise RestructureError(f"checked successor index identity mismatch for {plan_id}")
        if not re.fullmatch(r"docs/plan/checked/(?:[0-9]{4}/[0-9]{2}/(?:01-15|16-31)/)?" + re.escape(plan_id) + r"-[a-z0-9][a-z0-9-]*\.md", path):
            raise RestructureError(f"invalid checked successor path for {plan_id}: {path}")
        paths.append(path)
    return paths


def active_records_for_successor(plan_id: str, expected_path: str) -> list[tuple[str, str, str]]:
    if not ACTIVE_INDEX.is_file():
        return []
    related = [
        row
        for row in active_rows(read_active_index(ACTIVE_INDEX))
        if row[0] == plan_id or row[1] == expected_path
    ]
    if len(related) > 1:
        raise RestructureError(f"successor has duplicate active index records: {expected_path}")
    if related and related[0][:2] != (plan_id, expected_path):
        raise RestructureError(f"successor active index identity mismatch: {expected_path}")
    return related


def replanned_records_for_id(plan_id: str, expected_path: str) -> list[tuple[str, str]]:
    if not REPLANNED_INDEX.is_file():
        return []
    records: list[tuple[str, str]] = []
    for indexed_id, archive_path, contract_path in replanned_rows(
        REPLANNED_INDEX.read_text(encoding="utf-8")
    ):
        expected_name = Path(expected_path).name
        archive_matches = Path(archive_path).name == expected_name
        if indexed_id != plan_id and not archive_matches:
            continue
        if indexed_id != plan_id or not archive_matches:
            raise RestructureError(
                f"replanned successor index identity mismatch for {expected_path}"
            )
        normalized_path(
            archive_path,
            ARCHIVE_PATH_RE,
            f"replanned successor archive path for {plan_id}",
        )
        normalized_path(
            contract_path,
            CONTRACT_PATH_RE,
            f"replanned successor contract path for {plan_id}",
        )
        records.append((archive_path, contract_path))
    return records


def deferred_paths_for_successor(
    plan_id: str, expected_path: str, location: str
) -> list[str]:
    """Resolve one successor inside a location that holds unstarted plans.

    ``docs/plan/backlog`` and ``docs/plan/shelved`` both hold a successor that
    has not started. They differ in what the owner decided, not in how a
    contract resolves them, so one reader serves both and a plan resolving in
    two locations stays rejected.
    """

    directory = ROOT / location
    if not directory.is_dir():
        return []
    expected_name = Path(expected_path).name
    paths: list[str] = []
    for entry in sorted(directory.iterdir()):
        if not entry.is_file():
            continue
        name = entry.name
        if not re.fullmatch(r"[0-9]{3}-[a-z0-9][a-z0-9-]*\.md", name):
            continue
        indexed_id = name[:3]
        filename_matches = name == expected_name
        if indexed_id != plan_id and not filename_matches:
            continue
        if indexed_id != plan_id or not filename_matches:
            raise RestructureError(
                f"{Path(location).name} successor identity mismatch for {plan_id}"
            )
        paths.append(f"{location}/{name}")
    return paths


def backlog_paths_for_successor(plan_id: str, expected_path: str) -> list[str]:
    return deferred_paths_for_successor(plan_id, expected_path, "docs/plan/backlog")


def shelved_paths_for_successor(plan_id: str, expected_path: str) -> list[str]:
    return deferred_paths_for_successor(plan_id, expected_path, "docs/plan/shelved")


def validate_replanned_successor(
    plan_id: str,
    expected_path: str,
    expected_digests: list[str],
    expected_acceptance: list[str],
    expected_preservation: list[str] | None,
    expected_projection: dict[str, Any] | None,
    registered_sources: dict[str, str] | None = None,
) -> dict[str, str]:
    records = replanned_records_for_id(plan_id, expected_path)
    if len(records) != 1:
        raise RestructureError(
            f"successor has missing or ambiguous replanned record: {expected_path}"
        )
    archive_path, contract_path = records[0]
    reject_symlink_ancestors(archive_path, include_target=True)
    reject_symlink_ancestors(contract_path, include_target=True)
    archive_file = ROOT / archive_path
    contract_file = ROOT / contract_path
    if not archive_file.is_file() or not contract_file.is_file():
        raise RestructureError(
            f"missing replanned successor archive or contract: {expected_path}"
        )
    try:
        contract = json.loads(contract_file.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RestructureError(
            f"invalid replanned successor contract: {expected_path}"
        ) from exc
    nested_schema_version = (
        contract.get("schema_version") if isinstance(contract, dict) else None
    )
    if nested_schema_version in {3, 4}:
        nested_fields = {
            "schema_version",
            "created_at",
            "contract_path",
            "source_head",
            "sources",
            "dirty_product_paths",
            "successors",
            "prerequisite_plans",
            "rebind_record_digests",
        }
        if nested_schema_version in OWNER_CONTINUATION_SCHEMA_VERSIONS:
            nested_fields = nested_fields | {"owner_continuation_authorization"}
        nested_promotion_fields = {
            "promoted_dirty_paths",
            "successor_id_reservations",
        } & set(contract)
        if nested_promotion_fields:
            if nested_promotion_fields != {
                "promoted_dirty_paths",
                "successor_id_reservations",
            }:
                raise RestructureError(
                    f"replanned schema-{nested_schema_version} successor contract "
                    f"{plan_id} has an incomplete dirty-path promotion record"
                )
            nested_fields |= nested_promotion_fields
        exact_object(
            contract,
            nested_fields,
            f"replanned schema-{nested_schema_version} successor contract {plan_id}",
        )
        if nested_promotion_fields:
            nested_created: list[dict[str, Any]] = []
            for raw_entry in [
                *contract["successors"],
                *contract["prerequisite_plans"],
            ]:
                if (
                    not isinstance(raw_entry, dict)
                    or not isinstance(raw_entry.get("id"), str)
                    or not isinstance(raw_entry.get("path"), str)
                    or not isinstance(raw_entry.get("content"), str)
                ):
                    raise RestructureError(
                        f"replanned schema-{nested_schema_version} successor contract "
                        f"{plan_id} has an invalid created plan"
                    )
                nested_created.append(
                    {
                        "id": raw_entry["id"],
                        "path": raw_entry["path"],
                        "manifest": parse_manifest(raw_entry["content"]),
                    }
                )
            nested_dirty = validate_dirty_product_path_list(
                contract["dirty_product_paths"],
                f"replanned schema-{nested_schema_version} dirty_product_paths",
            )
            nested_promoted = validate_promoted_dirty_paths(
                contract["promoted_dirty_paths"],
                actual_dirty=nested_dirty,
                created_entries=nested_created,
                label=(
                    f"replanned schema-{nested_schema_version} "
                    "promoted_dirty_paths"
                ),
            )
            nested_preserved = [
                path
                for entry in nested_created
                for path in preservation_scope(
                    entry["manifest"],
                    f"replanned schema-{nested_schema_version} plan {entry['path']}",
                    required=True,
                )
            ]
            if (
                len(nested_preserved) != len(set(nested_preserved))
                or sorted(nested_preserved)
                != sorted(set(nested_dirty) - set(nested_promoted))
            ):
                raise RestructureError(
                    f"replanned schema-{nested_schema_version} successor contract "
                    f"{plan_id} has an invalid preservation mapping"
                )
            reject_preservation_write_overlap(
                nested_preserved,
                [
                    items(entry["manifest"], "write_scope")
                    for entry in nested_created
                ],
                f"replanned schema-{nested_schema_version} successor contract {plan_id}",
            )
            validate_successor_id_reservations(
                contract["successor_id_reservations"],
                created_entries=nested_created,
                verify_live=False,
                label=(
                    f"replanned schema-{nested_schema_version} "
                    "successor_id_reservations"
                ),
            )
        if contract["contract_path"] != contract_path:
            raise RestructureError(
                f"replanned successor contract identity mismatch: {expected_path}"
            )
        matching_sources = [
            source
            for source in contract["sources"]
            if isinstance(source, dict) and source.get("path") == expected_path
        ]
        if len(matching_sources) != 1:
            raise RestructureError(
                f"replanned schema-3 source is missing: {expected_path}"
            )
        source = matching_sources[0]
        if (
            source.get("archive_path") != archive_path
            or source.get("acceptance_digests") != expected_digests
            or not isinstance(source.get("original_content"), str)
        ):
            raise RestructureError(
                f"replanned schema-3 source identity mismatch: {expected_path}"
            )
        source_manifest = parse_manifest(source["original_content"])
        stopped_content = source.get("stopped_content")
        if not isinstance(stopped_content, str):
            raise RestructureError(
                f"replanned schema-3 stopped source is missing: {expected_path}"
            )
        stopped_manifest = parse_manifest(stopped_content)
        validate_canonical_stopped_manifest(
            stopped_manifest,
            f"replanned schema-3 stopped source {plan_id}",
            expected_reason_codes=source.get("reason_codes"),
        )
        if (
            items(source_manifest, "inherited_acceptance_digests")
            != expected_digests
            or items(source_manifest, "acceptance") != expected_acceptance
            or items(stopped_manifest, "inherited_acceptance_digests")
            != expected_digests
            or items(stopped_manifest, "acceptance") != expected_acceptance
        ):
            raise RestructureError(
                f"replanned schema-3 source acceptance drift: {expected_path}"
            )
        if expected_preservation is not None and preservation_scope(
            source_manifest,
            f"replanned schema-3 source {plan_id}",
            required=True,
        ) != expected_preservation:
            raise RestructureError(
                f"replanned schema-3 source preservation_scope mismatch: {expected_path}"
            )
        if expected_projection is not None:
            validate_projection(
                expected_projection,
                source_manifest,
                f"replanned schema-3 source {plan_id}",
            )
        archive_manifest = parse_manifest(
            archive_file.read_text(encoding="utf-8")
        )
        if (
            scalar(archive_manifest, "status") != "replanned"
            or expected_path not in items(archive_manifest, "replan_sources")
            or scalar(archive_manifest, "replan_contract") != contract_path
            or items(archive_manifest, "inherited_acceptance_digests")
            != expected_digests
            or items(archive_manifest, "acceptance") != expected_acceptance
        ):
            raise RestructureError(
                f"replanned schema-3 archive lineage mismatch: {expected_path}"
            )
        return {
            "original_content": source["original_content"],
            "stopped_content": stopped_content,
            "effective_status": "replan_required",
        }
    exact_object(
        contract,
        {
            "schema_version",
            "created_at",
            "contract_path",
            "source",
            "reason_codes",
            "dirty_product_paths",
            "archive_path",
            "successors",
        },
        f"replanned successor contract {plan_id}",
    )
    if contract["schema_version"] not in {1, 2} or contract["contract_path"] != contract_path:
        raise RestructureError(
            f"replanned successor contract identity mismatch: {expected_path}"
        )
    if contract["archive_path"] != archive_path:
        raise RestructureError(
            f"replanned successor contract archive mismatch: {expected_path}"
        )
    source = exact_object(
        contract["source"],
        {"path", "head", "plan_digest", "acceptance", "content"},
        f"replanned successor source {plan_id}",
    )
    if source["path"] != expected_path:
        raise RestructureError(
            f"replanned successor source path mismatch: {expected_path}"
        )
    if (
        not isinstance(source["content"], str)
        or sha256(source["content"].encode()) != source["plan_digest"]
    ):
        raise RestructureError(
            f"replanned successor source digest mismatch: {expected_path}"
        )
    if acceptance_records(source["content"]) != source["acceptance"]:
        raise RestructureError(
            f"replanned successor source acceptance mismatch: {expected_path}"
        )
    source_manifest = parse_manifest(source["content"])
    reconciled_status = pre_boundary_contract_source_status(
        registered_sources or {}, contract_path, source_manifest
    )
    if reconciled_status is None:
        validate_canonical_stopped_manifest(
            source_manifest,
            f"replanned successor source {plan_id}",
            expected_reason_codes=contract["reason_codes"],
        )
    else:
        validate_reason_codes(
            contract["reason_codes"],
            f"replanned successor source {plan_id} contract reason_codes",
        )
    if items(source_manifest, "inherited_acceptance_digests") != expected_digests:
        raise RestructureError(
            f"replanned successor source lineage mismatch: {expected_path}"
        )
    if items(source_manifest, "acceptance") != expected_acceptance:
        raise RestructureError(
            f"replanned successor source acceptance drift: {expected_path}"
        )
    if expected_preservation is not None and preservation_scope(
        source_manifest, f"replanned successor source {plan_id}", required=True
    ) != expected_preservation:
        raise RestructureError(
            f"replanned successor source preservation_scope mismatch: {expected_path}"
        )
    if expected_projection is not None:
        validate_projection(
            expected_projection,
            source_manifest,
            f"replanned successor source {plan_id}",
        )
    archive_manifest = parse_manifest(archive_file.read_text(encoding="utf-8"))
    if scalar(archive_manifest, "status") != "replanned":
        raise RestructureError(
            f"replanned successor archive status mismatch: {expected_path}"
        )
    if scalar(archive_manifest, "replan_source") != expected_path:
        raise RestructureError(
            f"replanned successor archive lineage mismatch: {expected_path}"
        )
    if scalar(archive_manifest, "replan_contract") != contract_path:
        raise RestructureError(
            f"replanned successor archive contract mismatch: {expected_path}"
        )
    if items(archive_manifest, "inherited_acceptance_digests") != expected_digests:
        raise RestructureError(
            f"replanned successor archive digest mapping mismatch: {expected_path}"
        )
    if items(archive_manifest, "acceptance") != expected_acceptance:
        raise RestructureError(
            f"replanned successor archive acceptance mismatch: {expected_path}"
        )
    if expected_preservation is not None and preservation_scope(
        archive_manifest, f"replanned successor archive {plan_id}", required=True
    ) != expected_preservation:
        raise RestructureError(
            f"replanned successor archive preservation_scope mismatch: {expected_path}"
        )
    return {
        "original_content": source["content"],
        "stopped_content": source["content"],
        "effective_status": reconciled_status or "replan_required",
    }


def validate_plan_entry(
    entry: Any,
    *,
    label: str,
    source_path: str,
    contract_path: str,
    all_plan_paths: list[str],
    source_digests: set[str],
    source_ordered_digests: list[str],
    source_text_by_digest: dict[str, str],
) -> dict[str, Any]:
    obj = exact_object(entry, {"id", "path", "content", "acceptance_digests"}, label)
    plan_id = obj["id"]
    path = normalized_path(obj["path"], PLAN_PATH_RE, f"{label}.path")
    match = PLAN_PATH_RE.fullmatch(path)
    assert match
    if not isinstance(plan_id, str) or plan_id != match.group(1):
        raise RestructureError(f"{label}.id does not match its filename")
    content = obj["content"]
    digests = obj["acceptance_digests"]
    if not isinstance(content, str) or not content.endswith("\n") or len(content.encode()) > 262_144:
        raise RestructureError(f"{label}.content must be bounded UTF-8 text ending in newline")
    if not isinstance(digests, list) or not digests or len(digests) != len(set(digests)):
        raise RestructureError(f"{label}.acceptance_digests must be a non-empty unique list")
    if any(not isinstance(value, str) or value not in source_digests for value in digests):
        raise RestructureError(f"{label}.acceptance_digests contains an unknown source acceptance")
    if digests != [value for value in source_ordered_digests if value in set(digests)]:
        raise RestructureError(f"{label}.acceptance_digests must preserve source order")
    manifest = parse_manifest(content)
    missing_fields = sorted(
        key for key in REQUIRED_PLAN_FIELDS
        if key not in manifest or manifest[key] in ("", [])
    )
    if missing_fields:
        raise RestructureError(f"{label} missing required manifest fields: {', '.join(missing_fields)}")
    status = scalar(manifest, "status")
    if status not in {"in_progress", "deferred"}:
        raise RestructureError(f"{label} must start in status: in_progress or deferred")
    if status == "deferred" and not scalar(manifest, "completion_deferred_reason").strip():
        raise RestructureError(f"{label} deferred plan requires completion_deferred_reason")
    predecessor_paths(manifest, label)
    if scalar(manifest, "replan_source") != source_path:
        raise RestructureError(f"{label} replan_source mismatch")
    if scalar(manifest, "replan_contract") != contract_path:
        raise RestructureError(f"{label} replan_contract mismatch")
    if not scalar(manifest, "primary_invariant").strip():
        raise RestructureError(f"{label} requires primary_invariant")
    if items(manifest, "successor_plans") != all_plan_paths:
        raise RestructureError(f"{label} successor_plans must list every created plan in order")
    if items(manifest, "inherited_acceptance_digests") != digests:
        raise RestructureError(f"{label} inherited_acceptance_digests mismatch")
    if not items(manifest, "integration_gates"):
        raise RestructureError(f"{label} requires integration_gates")
    scope = items(manifest, "write_scope")
    if not scope:
        raise RestructureError(f"{label} requires write_scope")
    if len(scope) != len(set(scope)) or any(
        not entry or entry.startswith("/") or "\\" in entry or ".." in PurePosixPath(entry).parts
        for entry in scope
    ):
        raise RestructureError(f"{label} write_scope must contain unique normalized relative paths")
    if not items(manifest, "acceptance") or len(items(manifest, "acceptance")) != len(
        set(items(manifest, "acceptance"))
    ):
        raise RestructureError(f"{label} acceptance must be non-empty and unique")
    if scalar(manifest, "review_class") not in {"A", "B", "C"}:
        raise RestructureError(f"{label} review_class is invalid")
    if scalar(manifest, "human_design_required") not in {"yes", "no"}:
        raise RestructureError(f"{label} human_design_required is invalid")
    if scalar(manifest, "human_approval_status") not in {"not_required", "pending", "approved"}:
        raise RestructureError(f"{label} human_approval_status is invalid")
    if scalar(manifest, "review_class") == "C" and scalar(manifest, "human_approval_status") != "approved":
        raise RestructureError(f"{label} class C in-progress plan requires approval")
    if scalar(manifest, "human_design_required") == "yes" and scalar(manifest, "review_class") != "C":
        raise RestructureError(f"{label} human design work requires class C")
    expected_acceptance = [source_text_by_digest[mapped_digest] for mapped_digest in digests]
    if items(manifest, "acceptance") != expected_acceptance:
        raise RestructureError(
            f"{label} acceptance must exactly equal mapped source text in source order"
        )
    validate_current_plan_rules(manifest, label)
    projection = validation_projection(
        manifest,
        label,
        require_witness=status == "in_progress",
    )
    preserved = preservation_scope(manifest, label, required=True)
    return {
        **obj,
        "manifest": manifest,
        "preservation_scope": preserved,
        "content_digest": sha256(content.encode("utf-8")),
        "validation_projection": projection,
    }


def manifest_field_ranges(text: str) -> list[tuple[str, int, int]]:
    starts: list[tuple[str, int]] = []
    offset = 0
    for raw in text.splitlines(keepends=True):
        line = raw.rstrip()
        if line.startswith("## "):
            break
        if ":" in line and not line.startswith(" "):
            starts.append((line.split(":", 1)[0].strip(), offset))
        offset += len(raw)
    return [
        (key, start, starts[index + 1][1] if index + 1 < len(starts) else offset)
        for index, (key, start) in enumerate(starts)
    ]


def manifest_body_offset(text: str) -> int:
    offset = 0
    for raw in text.splitlines(keepends=True):
        if raw.rstrip().startswith("## "):
            return offset
        offset += len(raw)
    return len(text)


def project_lifecycle_fields(text: str, fields: set[str]) -> str:
    body_offset = manifest_body_offset(text)
    kept: list[str] = []
    current: str | None = None
    for raw in text[:body_offset].splitlines(keepends=True):
        line = raw.rstrip()
        if not line.strip():
            kept.append(raw)
            continue
        if ":" in line and not line.startswith(" "):
            key, rest = line.split(":", 1)
            key = key.strip()
            current = None if rest.strip() else key
            if key not in fields:
                kept.append(raw)
            continue
        if current and line.lstrip().startswith("- "):
            if current not in fields:
                kept.append(raw)
            continue
        kept.append(raw)
    return "".join(kept) + text[body_offset:]


def remove_manifest_fields(prefix: str, fields: set[str]) -> str:
    ranges: list[tuple[int, int]] = []
    for key, start, end in manifest_field_ranges(prefix):
        if key in fields:
            ranges.append((start, end))
    if not ranges:
        return prefix
    chunks: list[str] = []
    cursor = 0
    for start, end in ranges:
        chunks.append(prefix[cursor:start])
        cursor = end
    chunks.append(prefix[cursor:])
    return "".join(chunks)


def insert_manifest_block(prefix: str, before_field: str, lines: list[str]) -> str:
    matches = [
        start
        for key, start, _ in manifest_field_ranges(prefix)
        if key == before_field
    ]
    if len(matches) != 1:
        raise RestructureError(f"manifest must contain exactly one {before_field} field")
    return prefix[:matches[0]] + "\n".join(lines) + "\n" + prefix[matches[0]:]


def derive_stopped_source_content(text: str, reason_codes: list[str]) -> str:
    body_offset = manifest_body_offset(text)
    prefix = text[:body_offset]
    body = text[body_offset:]
    manifest = parse_manifest(text)
    status = scalar(manifest, "status")
    if status == "replan_required":
        validate_canonical_stopped_manifest(
            manifest,
            "stopped source",
            expected_reason_codes=reason_codes,
        )
        return text
    validate_reason_codes(reason_codes, "stopped source reason codes")
    if status not in {"in_progress", "deferred"}:
        raise RestructureError("dependent source must be active, deferred, or replan_required")
    status_ranges = [
        (start, end)
        for key, start, end in manifest_field_ranges(prefix)
        if key == "status"
    ]
    if len(status_ranges) != 1:
        raise RestructureError("dependent source must have exactly one status field")
    start, end = status_ranges[0]
    first_line = prefix[start:end].splitlines(keepends=True)[0]
    prefix = prefix[:start] + "status: replan_required\n" + prefix[start + len(first_line):]
    prefix = project_lifecycle_fields(
        prefix,
        {"completion_deferred_reason", "replan_reason_codes"},
    )
    prefix = insert_manifest_block(
        prefix,
        "checked_summary_ja",
        [
            "replan_reason_codes:",
            *[f"  - {reason}" for reason in reason_codes],
        ],
    )
    stopped = prefix + body
    before = parse_manifest(text)
    after = parse_manifest(stopped)
    allowed = {"status", "completion_deferred_reason", "replan_reason_codes"}
    for field in set(before) | set(after):
        if field not in allowed and before.get(field) != after.get(field):
            raise RestructureError(
                f"dependent source stopping changed protected field: {field}"
            )
    if text[body_offset:] != stopped[manifest_body_offset(stopped):]:
        raise RestructureError("dependent source stopping changed plan body bytes")
    lifecycle = {"status", "completion_deferred_reason", "replan_reason_codes"}
    if project_lifecycle_fields(text, lifecycle) != project_lifecycle_fields(
        stopped, lifecycle
    ):
        raise RestructureError("dependent source stopping changed protected bytes")
    return stopped


def build_multi_archive(
    stopped_text: str,
    *,
    source_paths: list[str],
    contract_path: str,
    plan_paths: list[str],
    acceptance_digests: list[str],
) -> str:
    body_offset = manifest_body_offset(stopped_text)
    manifest_prefix = stopped_text[:body_offset]
    body_suffix = stopped_text[body_offset:]
    status_ranges = [
        (start, end)
        for key, start, end in manifest_field_ranges(manifest_prefix)
        if key == "status"
    ]
    if len(status_ranges) != 1:
        raise RestructureError("source plan must have exactly one status field")
    status_start, status_end = status_ranges[0]
    status_line = manifest_prefix[status_start:status_end].splitlines(keepends=True)[0]
    updated = (
        manifest_prefix[:status_start]
        + "status: replanned\n"
        + manifest_prefix[status_start + len(status_line):]
    )
    updated = remove_manifest_fields(
        updated,
        {
            "completion_deferred_reason",
            "replan_reason_codes",
            "primary_invariant",
            "replan_source",
            "replan_sources",
            "replan_contract",
            "integration_gates",
            "successor_plans",
            "inherited_acceptance_digests",
            "integration_source_ids",
        },
    )
    block = [
        "primary_invariant: preserve the complete coupled source acceptance baseline",
        "replan_sources:",
        *[f"  - {path}" for path in source_paths],
        f"replan_contract: {contract_path}",
        "integration_gates:",
        "  - combined successors must satisfy every mapped source acceptance item",
        "successor_plans:",
        *[f"  - {path}" for path in plan_paths],
        "inherited_acceptance_digests:",
        *[f"  - {value}" for value in acceptance_digests],
    ]
    return insert_manifest_block(
        updated,
        "checked_summary_ja",
        block,
    ) + body_suffix


def witness_records(
    manifest: dict[str, str | list[str]],
    label: str,
) -> list[dict[str, str]]:
    validation_projection(
        manifest,
        label,
        require_witness=scalar(manifest, "validation_witness_schema") == "1",
        enforce_witness_semantics=False,
    )
    return [json.loads(raw) for raw in items(manifest, "validation_witness_map")]


def projection_digest(projection: dict[str, Any]) -> str:
    return canonical_digest(projection)


def ordered_subsequence(expected: list[str], actual: list[str]) -> bool:
    cursor = 0
    for value in actual:
        if cursor < len(expected) and value == expected[cursor]:
            cursor += 1
    return cursor == len(expected)


def replacement_changes(
    replacements: list[dict[str, Any]],
    field: str,
) -> list[tuple[str, str]]:
    return [
        (replacement["old"], replacement["new"])
        for replacement in replacements
        if replacement["scope"] == "manifest" and replacement["field"] == field
    ]


def transform_values(
    values: list[str],
    replacements: list[dict[str, Any]],
    field: str,
) -> list[str]:
    transformed = list(values)
    for old, new in replacement_changes(replacements, field):
        transformed = [value.replace(old, new) for value in transformed]
    return transformed


def validation_path_changes(
    replacements: list[dict[str, Any]],
    field: str,
    label: str,
) -> list[tuple[str, str]]:
    changes = replacement_changes(replacements, field)
    for old, new in changes:
        old_path = PurePosixPath(old)
        new_path = PurePosixPath(new)
        if (
            not old
            or not new
            or old_path.is_absolute()
            or new_path.is_absolute()
            or "/" not in old
            or "/" not in new
            or any(part in {"", ".", ".."} for part in old_path.parts)
            or any(part in {"", ".", ".."} for part in new_path.parts)
            or any(char not in PATH_TOKEN_CHARACTERS for char in old)
            or any(char not in PATH_TOKEN_CHARACTERS for char in new)
            or old_path.suffix != new_path.suffix
            or (old, new) not in SEMANTIC_VALIDATION_PATH_REBINDINGS
        ):
            raise RestructureError(
                f"{label} {field} replacements must be semantic-preserving path substitutions"
            )
    return changes


def validate_command_substitutions(
    before_commands: list[str],
    after_commands: list[str],
    changes: list[tuple[str, str]],
    label: str,
) -> None:
    expected = list(before_commands)
    for old, new in changes:
        expected = [command.replace(old, new) for command in expected]
    if not ordered_subsequence(expected, after_commands):
        raise RestructureError(f"{label} weakens or removes validation commands")
    module = validation_command_module()
    for original, transformed in zip(before_commands, expected, strict=True):
        try:
            original_argv = module.parse_validation_command(original).argv
            transformed_argv = module.parse_validation_command(transformed).argv
        except Exception as exc:
            raise RestructureError(
                f"{label} contains an invalid validation command transition: {exc}"
            ) from exc
        if len(original_argv) != len(transformed_argv):
            raise RestructureError(
                f"{label} validation substitution changes command structure"
            )
        for original_arg, transformed_arg in zip(
            original_argv,
            transformed_argv,
            strict=True,
        ):
            expected_arg = original_arg
            for old, new in changes:
                expected_arg = expected_arg.replace(old, new)
            if transformed_arg != expected_arg:
                raise RestructureError(
                    f"{label} validation substitution changes command structure"
                )


def validate_validation_transition(
    before: dict[str, str | list[str]],
    after: dict[str, str | list[str]],
    replacements: list[dict[str, Any]],
    *,
    activation: bool,
    label: str,
) -> dict[str, Any]:
    before_projection = validation_projection(
        before,
        f"{label} original",
        require_witness=scalar(before, "validation_witness_schema") == "1",
        enforce_witness_semantics=False,
    )
    after_projection = validation_projection(
        after,
        f"{label} updated",
        require_witness=scalar(after, "validation_witness_schema") == "1",
    )
    if activation:
        if before_projection != after_projection:
            raise RestructureError(f"{label} activation must preserve validation authority")
        return after_projection
    for field in ("focused_validation", "validation"):
        validate_command_substitutions(
            items(before, field),
            items(after, field),
            validation_path_changes(replacements, field, label),
            f"{label} {field}",
        )
    before_witnesses = witness_records(before, f"{label} original")
    after_witnesses = witness_records(after, f"{label} updated")
    if len(before_witnesses) != len(after_witnesses):
        raise RestructureError(f"{label} validation witness coverage drift")
    witness_changes = validation_path_changes(
        replacements,
        "validation_witness_map",
        label,
    )
    for original, updated in zip(before_witnesses, after_witnesses, strict=True):
        expected = dict(original)
        for old, new in witness_changes:
            expected = json.loads(
                json.dumps(expected, sort_keys=True, separators=(",", ":")).replace(
                    old,
                    new,
                )
            )
        if updated != expected:
            raise RestructureError(f"{label} validation witness drift")
    return after_projection


def bounded_occurrences(text: str, old: str, label: str) -> list[int]:
    positions: list[int] = []
    start = 0
    while True:
        index = text.find(old, start)
        if index < 0:
            break
        before = text[index - 1] if index else ""
        after_index = index + len(old)
        after = text[after_index] if after_index < len(text) else ""
        if (
            old
            and old[0] in PATH_TOKEN_CHARACTERS
            and before in PATH_TOKEN_CHARACTERS
        ) or (
            old
            and old[-1] in PATH_TOKEN_CHARACTERS
            and after in PATH_TOKEN_CHARACTERS
        ):
            raise RestructureError(f"{label} would replace a substring of a larger token")
        positions.append(index)
        start = index + len(old)
    return positions


def apply_exact_replacements(
    original: str,
    replacements: list[dict[str, Any]],
    *,
    kind: str,
    label: str,
) -> str:
    text = original
    if kind == "activation":
        allowed_fields = ACTIVATION_FIELDS
    elif kind == "reservation":
        allowed_fields = RESERVATION_FIELDS
    elif kind == "lineage_rebind":
        allowed_fields = LINEAGE_REBIND_FIELDS
    else:
        allowed_fields = REBIND_FIELDS
    seen: set[tuple[str, str, str, str, int]] = set()
    for index, raw in enumerate(replacements, start=1):
        replacement = exact_object(
            raw,
            {"scope", "field", "old", "new", "count"},
            f"{label} replacement {index}",
        )
        scope = replacement["scope"]
        field = replacement["field"]
        old = replacement["old"]
        new = replacement["new"]
        count = replacement["count"]
        if scope not in {"manifest", "body"}:
            raise RestructureError(f"{label} replacement {index} has invalid scope")
        if not isinstance(field, str) or (
            scope == "body" and field != "body"
        ) or (
            scope == "manifest" and field not in allowed_fields
        ):
            raise RestructureError(f"{label} replacement {index} targets an unauthorized field")
        if (
            not isinstance(old, str)
            or not old
            or not isinstance(new, str)
            or not isinstance(count, int)
            or isinstance(count, bool)
            or count < 1
            or count > 100
        ):
            raise RestructureError(f"{label} replacement {index} is invalid")
        identity = (scope, field, old, new, count)
        if identity in seen:
            raise RestructureError(f"{label} replacement map contains duplicates")
        seen.add(identity)
        if scope == "body":
            start = manifest_body_offset(text)
            segment = text[start:]
            positions = bounded_occurrences(segment, old, f"{label} replacement {index}")
            if len(positions) != count:
                raise RestructureError(
                    f"{label} replacement {index} expected {count} occurrences, found {len(positions)}"
                )
            text = text[:start] + segment.replace(old, new)
            continue
        ranges = [
            (start, end)
            for key, start, end in manifest_field_ranges(text)
            if key == field
        ]
        if len(ranges) != 1:
            raise RestructureError(
                f"{label} replacement {index} requires exactly one {field} field"
            )
        start, end = ranges[0]
        segment = text[start:end]
        positions = bounded_occurrences(segment, old, f"{label} replacement {index}")
        if len(positions) != count:
            raise RestructureError(
                f"{label} replacement {index} expected {count} occurrences, found {len(positions)}"
            )
        text = text[:start] + segment.replace(old, new) + text[end:]
    return text


def build_archive(
    source_text: str,
    *,
    source_path: str,
    contract_path: str,
    plan_paths: list[str],
    acceptance_digests: list[str],
) -> str:
    body_offset = manifest_body_offset(source_text)
    manifest_prefix = source_text[:body_offset]
    body_suffix = source_text[body_offset:]
    status_ranges = [
        (start, end)
        for key, start, end in manifest_field_ranges(manifest_prefix)
        if key == "status"
    ]
    if len(status_ranges) != 1:
        raise RestructureError("source plan must have exactly one status: replan_required field")
    status_start, status_end = status_ranges[0]
    status_line = manifest_prefix[status_start:status_end].splitlines(keepends=True)[0]
    status_line_end = status_start + len(status_line)
    updated = manifest_prefix[:status_start] + "status: replanned\n" + manifest_prefix[status_line_end:]
    updated = remove_manifest_fields(
        updated,
        {
            "primary_invariant",
            "replan_source",
            "replan_contract",
            "integration_gates",
            "successor_plans",
            "inherited_acceptance_digests",
        },
    )
    summary_ranges = [
        (start, end)
        for key, start, end in manifest_field_ranges(updated)
        if key == "checked_summary_ja"
    ]
    if len(summary_ranges) != 1:
        raise RestructureError("source plan lacks checked_summary_ja")
    summary_start = summary_ranges[0][0]
    block = [
        "primary_invariant: preserve the complete source acceptance baseline",
        f"replan_source: {source_path}",
        f"replan_contract: {contract_path}",
        "integration_gates:",
        "  - combined successors must satisfy every source acceptance item",
        "successor_plans:",
        *[f"  - {path}" for path in plan_paths],
        "inherited_acceptance_digests:",
        *[f"  - {digest}" for digest in acceptance_digests],
    ]
    return (
        updated[:summary_start]
        + "\n".join(block)
        + "\n"
        + updated[summary_start:]
        + body_suffix
    )


def validate_created_manifest(
    content: Any,
    label: str,
    *,
    require_preservation: bool,
) -> dict[str, Any]:
    if (
        not isinstance(content, str)
        or not content.endswith("\n")
        or len(content.encode("utf-8")) > 262_144
    ):
        raise RestructureError(
            f"{label}.content must be bounded UTF-8 text ending in newline"
        )
    manifest = parse_manifest(content)
    missing_fields = sorted(
        key
        for key in REQUIRED_PLAN_FIELDS
        if key not in manifest or manifest[key] in ("", [])
    )
    if missing_fields:
        raise RestructureError(
            f"{label} missing required manifest fields: {', '.join(missing_fields)}"
        )
    status = scalar(manifest, "status")
    if status not in {"in_progress", "deferred"}:
        raise RestructureError(f"{label} must start in status: in_progress or deferred")
    if status == "deferred" and not scalar(
        manifest, "completion_deferred_reason"
    ).strip():
        raise RestructureError(
            f"{label} deferred plan requires completion_deferred_reason"
        )
    predecessor_paths(manifest, label)
    if not scalar(manifest, "primary_invariant").strip():
        raise RestructureError(f"{label} requires primary_invariant")
    scope = items(manifest, "write_scope")
    if not scope:
        raise RestructureError(f"{label} requires write_scope")
    if len(scope) != len(set(scope)) or any(
        not entry
        or entry.startswith("/")
        or "\\" in entry
        or ".." in PurePosixPath(entry).parts
        for entry in scope
    ):
        raise RestructureError(
            f"{label} write_scope must contain unique normalized relative paths"
        )
    accepted = items(manifest, "acceptance")
    if not accepted or len(accepted) != len(set(accepted)):
        raise RestructureError(f"{label} acceptance must be non-empty and unique")
    if scalar(manifest, "review_class") not in {"A", "B", "C"}:
        raise RestructureError(f"{label} review_class is invalid")
    if scalar(manifest, "human_design_required") not in {"yes", "no"}:
        raise RestructureError(f"{label} human_design_required is invalid")
    if scalar(manifest, "human_approval_status") not in {
        "not_required",
        "pending",
        "approved",
    }:
        raise RestructureError(f"{label} human_approval_status is invalid")
    if (
        scalar(manifest, "review_class") == "C"
        and scalar(manifest, "human_approval_status") != "approved"
    ):
        raise RestructureError(f"{label} class C in-progress plan requires approval")
    if (
        scalar(manifest, "human_design_required") == "yes"
        and scalar(manifest, "review_class") != "C"
    ):
        raise RestructureError(f"{label} human design work requires class C")
    validate_current_plan_rules(manifest, label)
    projection = validation_projection(
        manifest,
        label,
        require_witness=status == "in_progress",
    )
    preserved = preservation_scope(
        manifest,
        label,
        required=require_preservation,
    )
    return {
        "content": content,
        "manifest": manifest,
        "preservation_scope": preserved,
        "content_digest": sha256(content.encode("utf-8")),
        "validation_projection": projection,
    }


def ordered_unique_acceptance(
    mappings: list[dict[str, Any]],
    source_by_id: dict[str, dict[str, Any]],
    source_ids: list[str],
) -> tuple[list[str], list[str]]:
    digests: list[str] = []
    texts: list[str] = []
    seen: set[str] = set()
    mapping_by_source = {
        mapping["source_id"]: mapping["acceptance_digests"]
        for mapping in mappings
    }
    for source_id in source_ids:
        source = source_by_id[source_id]
        selected = set(mapping_by_source.get(source_id, []))
        for digest_value in source["acceptance_digests"]:
            if digest_value in selected and digest_value not in seen:
                seen.add(digest_value)
                digests.append(digest_value)
                texts.append(source["acceptance_text_by_digest"][digest_value])
    return digests, texts


def validate_schema_three_successor(
    entry: Any,
    *,
    label: str,
    contract_path: str,
    source_infos: list[dict[str, Any]],
    all_plan_paths: list[str],
) -> dict[str, Any]:
    obj = exact_object(
        entry,
        {
            "id",
            "path",
            "content",
            "acceptance_mappings",
            "integration_source_ids",
        },
        label,
    )
    plan_id = obj["id"]
    path = normalized_path(obj["path"], PLAN_PATH_RE, f"{label}.path")
    match = PLAN_PATH_RE.fullmatch(path)
    assert match
    if not isinstance(plan_id, str) or plan_id != match.group(1):
        raise RestructureError(f"{label}.id does not match its filename")
    source_ids = [source["id"] for source in source_infos]
    source_by_id = {source["id"]: source for source in source_infos}
    raw_mappings = obj["acceptance_mappings"]
    if not isinstance(raw_mappings, list) or not raw_mappings:
        raise RestructureError(f"{label}.acceptance_mappings must be non-empty")
    mappings: list[dict[str, Any]] = []
    for index, raw_mapping in enumerate(raw_mappings, start=1):
        mapping = exact_object(
            raw_mapping,
            {"source_id", "acceptance_digests"},
            f"{label}.acceptance_mappings[{index}]",
        )
        source_id = mapping["source_id"]
        digests = mapping["acceptance_digests"]
        if source_id not in source_by_id:
            raise RestructureError(f"{label} maps an unknown source id")
        source = source_by_id[source_id]
        if (
            not isinstance(digests, list)
            or not digests
            or len(digests) != len(set(digests))
            or any(value not in source["acceptance_text_by_digest"] for value in digests)
        ):
            raise RestructureError(f"{label} has an invalid source acceptance mapping")
        if digests != [
            value
            for value in source["acceptance_digests"]
            if value in set(digests)
        ]:
            raise RestructureError(
                f"{label} source acceptance mapping must preserve source order"
            )
        mappings.append(
            {
                "source_id": source_id,
                "acceptance_digests": digests,
            }
        )
    mapped_ids = [mapping["source_id"] for mapping in mappings]
    if (
        len(mapped_ids) != len(set(mapped_ids))
        or mapped_ids != [value for value in source_ids if value in set(mapped_ids)]
    ):
        raise RestructureError(f"{label} source mappings must be unique and ordered")
    integration_source_ids = obj["integration_source_ids"]
    if (
        not isinstance(integration_source_ids, list)
        or len(integration_source_ids) != len(set(integration_source_ids))
        or any(value not in mapped_ids for value in integration_source_ids)
        or integration_source_ids
        != [value for value in source_ids if value in set(integration_source_ids)]
    ):
        raise RestructureError(f"{label}.integration_source_ids is invalid")
    common = validate_created_manifest(
        obj["content"],
        label,
        require_preservation=True,
    )
    manifest = common["manifest"]
    source_paths = [source["path"] for source in source_infos]
    if items(manifest, "replan_sources") != source_paths:
        raise RestructureError(f"{label} replan_sources mismatch")
    if scalar(manifest, "replan_source"):
        raise RestructureError(f"{label} must not use singular replan_source")
    if scalar(manifest, "replan_contract") != contract_path:
        raise RestructureError(f"{label} replan_contract mismatch")
    if items(manifest, "successor_plans") != all_plan_paths:
        raise RestructureError(
            f"{label} successor_plans must list every mapped successor in order"
        )
    expected_digests, expected_acceptance = ordered_unique_acceptance(
        mappings,
        source_by_id,
        source_ids,
    )
    if items(manifest, "inherited_acceptance_digests") != expected_digests:
        raise RestructureError(f"{label} inherited_acceptance_digests mismatch")
    if items(manifest, "acceptance") != expected_acceptance:
        raise RestructureError(
            f"{label} acceptance must exactly equal mapped source text"
        )
    if items(manifest, "integration_source_ids") != integration_source_ids:
        raise RestructureError(f"{label} integration_source_ids mismatch")
    if not items(manifest, "integration_gates"):
        raise RestructureError(f"{label} requires integration_gates")
    return {
        **obj,
        **common,
        "acceptance_mappings": mappings,
        "integration_source_ids": integration_source_ids,
        "acceptance_digests": expected_digests,
    }


def live_evidence_obligation(
    manifest: dict[str, str | list[str]],
    label: str,
) -> tuple[str, str] | None:
    """Return the declared live-evidence obligation, or None when none is declared."""

    contract = scalar(manifest, "live_evidence_contract").strip()
    acceptance = scalar(manifest, "live_evidence_acceptance_sha256").strip()
    if not contract and not acceptance:
        return None
    if not contract:
        raise RestructureError(
            f"{label} declares live_evidence_acceptance_sha256 without live_evidence_contract"
        )
    if not acceptance:
        raise RestructureError(
            f"{label} declares live_evidence_contract without live_evidence_acceptance_sha256"
        )
    if not SHA_RE.fullmatch(acceptance):
        raise RestructureError(
            f"{label} live_evidence_acceptance_sha256 must be sha256:<64 lowercase hex>"
        )
    return contract, acceptance


def validate_live_evidence_carry(
    sources: list[tuple[str, dict[str, str | list[str]]]],
    successors: list[tuple[str, dict[str, str | list[str]]]],
) -> None:
    """Refuse a restructuring that releases or invents a live-evidence obligation."""

    declared: dict[tuple[str, str], str] = {}
    for label, manifest in sources:
        obligation = live_evidence_obligation(manifest, label)
        if obligation is not None:
            declared.setdefault(obligation, label)
    carried: dict[tuple[str, str], str] = {}
    for label, manifest in successors:
        obligation = live_evidence_obligation(manifest, label)
        if obligation is not None:
            carried.setdefault(obligation, label)
    for obligation, label in declared.items():
        if obligation not in carried:
            contract, acceptance = obligation
            raise RestructureError(
                f"{label} declares live_evidence_contract {contract} with "
                f"live_evidence_acceptance_sha256 {acceptance}, but no successor plan "
                "carries that obligation"
            )
    for obligation, label in carried.items():
        if obligation not in declared:
            contract, acceptance = obligation
            raise RestructureError(
                f"{label} declares live_evidence_contract {contract} with "
                f"live_evidence_acceptance_sha256 {acceptance}, which no source plan holds"
            )


def validate_schema_three_integration_coverage(
    successors: list[dict[str, Any]],
    source_infos: list[dict[str, Any]],
) -> None:
    source_by_id = {source["id"]: source for source in source_infos}
    integration_counts = {source_id: 0 for source_id in source_by_id}
    mapped = {source_id: set() for source_id in source_by_id}
    for successor in successors:
        mapping_by_source = {
            mapping["source_id"]: mapping["acceptance_digests"]
            for mapping in successor["acceptance_mappings"]
        }
        for source_id, acceptance_digests in mapping_by_source.items():
            mapped[source_id].update(acceptance_digests)
        for source_id in successor["integration_source_ids"]:
            integration_counts[source_id] += 1
            if (
                mapping_by_source[source_id]
                != source_by_id[source_id]["acceptance_digests"]
            ):
                raise RestructureError(
                    "integration successor does not map every acceptance "
                    f"for source {source_id}"
                )
    for source_id, source in source_by_id.items():
        if mapped[source_id] != set(source["acceptance_digests"]):
            raise RestructureError(
                f"source {source_id} acceptance mapping is incomplete"
            )
        if integration_counts[source_id] != 1:
            raise RestructureError(
                f"source {source_id} must have exactly one integration successor"
            )


def validate_prerequisite_plan(entry: Any, label: str) -> dict[str, Any]:
    obj = exact_object(entry, {"id", "path", "content", "authorization"}, label)
    path = normalized_path(obj["path"], PLAN_PATH_RE, f"{label}.path")
    match = PLAN_PATH_RE.fullmatch(path)
    assert match
    if obj["id"] != match.group(1):
        raise RestructureError(f"{label}.id does not match its filename")
    if obj["authorization"] != "parent_owned_prerequisite":
        raise RestructureError(f"{label} lacks parent-owned prerequisite authorization")
    common = validate_created_manifest(
        obj["content"],
        label,
        require_preservation=True,
    )
    manifest = common["manifest"]
    forbidden = {
        "replan_source",
        "replan_sources",
        "replan_contract",
        "successor_plans",
        "inherited_acceptance_digests",
        "integration_source_ids",
    }
    if any(field in manifest for field in forbidden):
        raise RestructureError(f"{label} must not inherit source lineage")
    return {**obj, **common}


def manifest_identity_values(
    manifest: dict[str, str | list[str]],
) -> dict[str, str | list[str] | None]:
    return {
        field: manifest.get(field)
        for field in REBIND_PROTECTED_FIELDS
    }


def git_path_is_clean(product_path: str) -> bool:
    if not git_filters_are_absent(os.fsencode(product_path) + b"\0"):
        return False
    for args in (
        ("diff", "--quiet", "--", product_path),
        ("diff", "--cached", "--quiet", "--", product_path),
    ):
        completed = git_result(*args)
        if completed.returncode != 0:
            return False
    return True


def checked_commit_produced_path(checked_path: str, product_path: str) -> bool:
    commit = run_git("log", "-1", "--format=%H", "--", checked_path).decode().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        return False
    try:
        archived = run_git("show", f"{commit}:{checked_path}")
        current = read_regular_file(ROOT / checked_path, checked_path)
        produced = run_git("show", f"{commit}:{product_path}")
    except RestructureError:
        return False
    manifest = parse_manifest(archived.decode("utf-8"))
    if (
        archived != current
        or not archive_is_closed(archived.decode("utf-8"), checked_path)
        or not scope_covers(items(manifest, "write_scope"), product_path)
        or not git_path_is_clean(product_path)
    ):
        return False
    try:
        current_product = read_regular_file(ROOT / product_path, product_path)
    except RestructureError:
        return False
    if current_product != produced:
        return False
    parents = run_git("rev-list", "--parents", "-n", "1", commit).decode().split()
    if len(parents) > 1:
        parent = parents[1]
        prior = git_result("show", f"{parent}:{product_path}")
        if prior.returncode == 0 and prior.stdout == produced:
            return False
    return True


def resolve_active_references(
    values: list[str],
    pairs: dict[str, str],
    label: str,
) -> list[str]:
    resolved: list[str] = []
    for value in values:
        for active_path in dict.fromkeys(ACTIVE_REFERENCE_RE.findall(value)):
            checked_path = pairs.get(active_path)
            if checked_path is None:
                raise RestructureError(
                    f"{label} lacks the same-ID checked archive for {active_path}"
                )
            value = value.replace(active_path, checked_path)
        resolved.append(value)
    return resolved


def validate_activation_promotion(
    before: dict[str, str | list[str]],
    after: dict[str, str | list[str]],
    promoted_path: str | None,
    label: str,
) -> None:
    before_preservation = preservation_scope(before, f"{label} original", required=True)
    after_preservation = preservation_scope(after, f"{label} updated", required=True)
    before_context = resolve_active_references(
        items(before, "context_files"),
        activation_checked_pairs(),
        label,
    )
    after_context = items(after, "context_files")
    if promoted_path is None:
        if (
            before_preservation != after_preservation
            or before_context != after_context
        ):
            raise RestructureError(
                f"{label} activation changes preservation or context without promotion"
            )
        return
    path = PurePosixPath(promoted_path)
    if (
        not promoted_path
        or path.is_absolute()
        or any(part in {"", ".", ".."} for part in path.parts)
    ):
        raise RestructureError(f"{label} promotion path is invalid")
    if before_preservation.count(promoted_path) != 1 or promoted_path in after_preservation:
        raise RestructureError(f"{label} promotion must remove one preserved path")
    if after_preservation != [
        value for value in before_preservation if value != promoted_path
    ]:
        raise RestructureError(f"{label} promotion changes unrelated preservation entries")
    if promoted_path in before_context or after_context != [
        *before_context,
        promoted_path,
    ]:
        raise RestructureError(f"{label} promotion must append one context path")
    if scope_covers(items(after, "write_scope"), promoted_path):
        raise RestructureError(f"{label} promotion path remains writable")
    checked_predecessors = [
        value
        for value in predecessor_paths(after, label)
        if CHECKED_PATH_RE.fullmatch(value)
    ]
    producers = [
        predecessor
        for predecessor in checked_predecessors
        if checked_commit_produced_path(predecessor, promoted_path)
    ]
    if len(producers) != 1:
        raise RestructureError(
            f"{label} promotion path lacks one exact checked producer"
        )


def read_json_object(path: Path, label: str) -> tuple[dict[str, Any], bytes]:
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise RestructureError(f"{label} must be a regular file")
        data = os.read(descriptor, MAX_SPEC_BYTES + 1)
    finally:
        os.close(descriptor)
    if len(data) > MAX_SPEC_BYTES:
        raise RestructureError(f"{label} exceeds one MiB")
    try:
        value = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RestructureError(f"invalid {label}: {exc}") from exc
    if not isinstance(value, dict):
        raise RestructureError(f"{label} must be a JSON object")
    return value, data


def repair_json_object(raw: bytes, label: str) -> dict[str, Any]:
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def constant(_value):
        raise ValueError("non-finite JSON value")

    try:
        value = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise RestructureError(f"invalid {label}: {exc}") from exc
    if not isinstance(value, dict):
        raise RestructureError(f"{label} must be a JSON object")
    return value


def repair_input_snapshot(
    path: Path, label: str, *, max_bytes: int = MAX_SPEC_BYTES, private: bool = False,
) -> dict[str, Any]:
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_size > max_bytes
                or private and (before.st_uid != os.getuid() or before.st_nlink != 1
                                or stat.S_IMODE(before.st_mode) != 0o600)):
            raise RestructureError(f"{label} is not a bounded regular input with its required ownership")
        chunks, total = [], 0
        while True:
            chunk = os.read(descriptor, min(65_536, max_bytes - total + 1))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise RestructureError(f"{label} exceeds its {max_bytes}-byte bound")
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    current = path.stat(follow_symlinks=False)
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_size", "st_mtime_ns", "st_ctime_ns")
    stamp = tuple(getattr(before, field) for field in fields)
    if (stamp != tuple(getattr(after, field) for field in fields)
            or stamp != tuple(getattr(current, field) for field in fields) or total != before.st_size):
        raise RestructureError(f"{label} changed while being read")
    raw = b"".join(chunks)
    return {"value": repair_json_object(raw, label), "raw": raw, "stamp": stamp,
            "identity": {"device": before.st_dev, "inode": before.st_ino,
                         "mode": stat.S_IMODE(before.st_mode), "link_count": before.st_nlink,
                         "digest": sha256(raw)}}


def require_repair_input_snapshot(
    path: Path, expected: dict[str, Any], label: str, *,
    max_bytes: int = MAX_SPEC_BYTES, private: bool = False,
) -> None:
    observed = repair_input_snapshot(path, label, max_bytes=max_bytes, private=private)
    if any(observed[key] != expected[key] for key in ("raw", "identity", "stamp")):
        raise RestructureError(f"{label} changed after startup selection")


def repair_actor_record() -> tuple[Path, dict[str, Any]]:
    """Select published code from outside-checkout custody, not candidate methods."""
    root = ROOT.resolve()
    common = Path(run_git("rev-parse", "--path-format=absolute", "--git-common-dir").decode().strip()).resolve()
    directory = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".local/state/project-agent-workflow/parent-worktrees"
    reject_filesystem_symlinks(directory, include_target=True)
    if not directory.is_dir():
        raise RestructureError("repair metadata issuance requires existing outside-checkout actor custody")
    metadata = directory.stat()
    if metadata.st_uid != os.getuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
        raise RestructureError("repair actor custody directory is not private and owned")
    entries = sorted(path for path in directory.iterdir()
                     if path.name.endswith(".json") and not path.name.endswith(".journal.json"))
    if len(entries) > 512:
        raise RestructureError("repair actor custody live-record bound exceeded")
    found = []
    for path in entries:
        try:
            record = repair_input_snapshot(path, "repair actor custody", max_bytes=65_536, private=True)["value"]
        except (OSError, RestructureError):
            continue
        if record.get("worktree_path") != str(root):
            continue
        identity = record.get("repository_identity")
        task = record.get("task")
        source_ref = record.get("source_ref")
        unsigned = {key: value for key, value in record.items() if key != "content_digest"}
        encoded = json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        if (record.get("schema_version") != 2 or record.get("content_digest") != sha256(encoded)
                or not isinstance(identity, dict) or identity.get("common_git_dir") != str(common)
                or identity.get("common_git_dir_device") != common.stat().st_dev
                or identity.get("common_git_dir_inode") != common.stat().st_ino
                or not isinstance(task, dict) or task.get("kind") not in {"plan", "direct"}
                or not isinstance(source_ref, str) or not source_ref.startswith("refs/heads/")
                or git_result("check-ref-format", source_ref).returncode):
            raise RestructureError("repair actor custody is malformed or belongs to another source")
        found.append((path, record))
    if len(found) != 1:
        raise RestructureError("repair actor custody is absent or ambiguous")
    return found[0]


def repair_published_file(commit: str, relative: str, *, optional: bool = False) -> tuple[bytes, bytes] | None:
    rows = [row for row in run_git("ls-tree", "-z", commit, "--", relative).split(b"\0") if row]
    if not rows and optional:
        return None
    if (len(rows) != 1 or rows[0].split(b" ", 1)[0] not in {b"100644", b"100755"}
            or rows[0].split(b"\t", 1)[-1] != relative.encode()):
        raise RestructureError("repair executable dependency is not an exact published regular file")
    return rows[0].split(b" ", 1)[0], run_git("show", f"{commit}:{relative}")


@contextmanager
def repair_controller(control_worktree: Any = None):
    """Authenticate executable custody separately from the repository data it reads."""
    global _REPAIR_API
    previous_api = globals().get("_REPAIR_API")
    with chdir(ROOT):
        record_path, record = repair_actor_record()
        published = run_git("rev-parse", "--verify", record["source_ref"] + "^{commit}").decode().strip()
        _mode, policy_raw = repair_published_file(published, "docs/agent/delegation-policy.json")
        policy = repair_json_object(policy_raw, "published repair policy")
        pin = policy.get("controller_adoption_commit")
        if (policy.get("policy_version") != "necessity-1" or not isinstance(pin, str)
                or not re.fullmatch(r"[0-9a-f]{40}", pin)):
            raise RestructureError("repair metadata needs an actually published adopted prospective controller")
        actor = ROOT.resolve()
        if control_worktree is None:
            control_root = actor
        elif (isinstance(control_worktree, str) and Path(control_worktree).is_absolute()
              and str(Path(control_worktree)) == os.path.normpath(control_worktree)):
            control_root = Path(control_worktree)
        else:
            raise RestructureError("retained repair control selection must be explicit and canonical")
        reject_filesystem_symlinks(control_root, include_target=True)
        common = run_git("rev-parse", "--path-format=absolute", "--git-common-dir").strip()
        selected_common = run_git("-C", str(control_root), "rev-parse", "--path-format=absolute", "--git-common-dir").strip()
        registered = run_git("worktree", "list", "--porcelain", "-z").split(b"\0")
        if common != selected_common or b"worktree " + os.fsencode(control_root) not in registered:
            raise RestructureError("repair executable control is not the registered same-repository checkout")
        relative = next((candidate for candidate in (
            ".project-agent-workflow/scripts/plan-execution-state.py", "scripts/plan-execution-state.py",
        ) if repair_published_file(pin, candidate, optional=True) is not None), None)
        if relative is None:
            raise RestructureError("published repair controller is unavailable")
        mode, code = repair_published_file(pin, relative)
        script = control_root / relative
        reject_filesystem_symlinks(script, include_target=True)
        if (read_regular_file(script, "physical repair controller", max_bytes=MAX_REPAIR_JOURNAL_BYTES) != code
                or bool(script.stat().st_mode & 0o111) != (mode == b"100755")):
            raise RestructureError("physical repair controller differs from its published adoption")
        # Stage D-2 (#136): executing the adopted wrapper immediately loads
        # the adjacent extracted core, so authenticate the physical core
        # against the same adoption pin before the wrapper bytes run. A
        # pin that predates the extraction publishes no core and needs none.
        core_entry = repair_published_file(
            pin, str(PurePosixPath(relative).with_name("execution-state-core.py")), optional=True)
        if core_entry is not None:
            core_mode, core_code = core_entry
            core_script = script.with_name("execution-state-core.py")
            reject_filesystem_symlinks(core_script, include_target=True)
            if (read_regular_file(core_script, "physical execution state core",
                                  max_bytes=MAX_REPAIR_JOURNAL_BYTES) != core_code
                    or bool(core_script.stat().st_mode & 0o111) != (core_mode == b"100755")):
                raise RestructureError("physical execution state core differs from its published adoption")
        name = "restructure_repair_controller_" + sha256(os.fsencode(script))[7:23]
        api = ModuleType(name)
        api.__file__ = str(script)
        sys.modules[name] = api
        exec(compile(code, str(script), "exec"), api.__dict__)
        previous_guard = sys.modules.get("worktree_guard")
        try:
            with chdir(control_root):
                selected = api.necessity_policy("docs/agent/delegation-policy.json", api.current_head(control_root), adopted=True)
                if selected["digest"] != sha256(policy_raw):
                    raise RestructureError("retained control policy differs from the actor's published source")
                api.necessity_verify_control(selected)
            current = api.necessity_policy("docs/agent/delegation-policy.json", api.current_head(actor), adopted=True)
            if current["digest"] != sha256(policy_raw):
                raise RestructureError("actor policy differs from its outside-custody published source")
            if control_root != actor:
                # The entrypoint is already trusted by its caller. The candidate repair helper
                # is not executed: C loads its adopted Git bytes. Freeze every other reachable
                # local dependency before the published guard can call an adjacent loader.
                entrypoint = Path(__file__).absolute()
                try:
                    entrypoint.relative_to(actor)
                except ValueError as exc:
                    raise RestructureError("retained control needs this actor's trusted entrypoint") from exc
                dependencies = api.necessity_control_paths(actor)
                unevaluated_helper = next(actor / relative for relative, physical in dependencies
                                          if physical.name == "repair_validation.py")
                for dependency_relative, _physical in dependencies:
                    dependency = actor / dependency_relative
                    if dependency in {entrypoint, unevaluated_helper}:
                        continue
                    expected_mode, expected_code = repair_published_file(pin, dependency_relative)
                    reject_filesystem_symlinks(dependency, include_target=True)
                    if (read_regular_file(dependency, "actor repair dependency", max_bytes=MAX_REPAIR_JOURNAL_BYTES) != expected_code
                            or bool(dependency.stat().st_mode & 0o111) != (expected_mode == b"100755")):
                        raise RestructureError("actor dependency differs from its adopted executable closure")
            _REPAIR_API = api
            guard_path = next(path for _relative, path in api.necessity_control_paths(actor)
                              if path.name == "worktree_guard.py")
            guard = api.necessity_published_module(guard_path, "worktree_guard")
            try:
                binding = guard.find_binding(actor)
                if binding is None or binding.record_path != record_path or binding.record != record:
                    raise RestructureError("published repair guard does not reproduce exact actor custody")
                guard.require_task_worktree(actor, action="recording this repair prerequisite metadata")
            except guard.WorktreeError as exc:
                raise RestructureError(str(exc)) from exc
            with ExitStack() as locks:
                yield {"api": api, "guard": guard, "locks": locks,
                       "actor_record_digest": api.canonical_digest(record),
                       "policy": current, "control_root": control_root,
                       "published_source": published, "record_path": record_path, "record": record}
        except api.StateError as exc:
            raise RestructureError("canonical repair evidence: " + str(exc)) from exc
        finally:
            _REPAIR_API = previous_api
            if previous_guard is None:
                sys.modules.pop("worktree_guard", None)
            else:
                sys.modules["worktree_guard"] = previous_guard


def read_spec(path: Path) -> dict[str, Any]:
    return read_json_object(path, "restructure specification")[0]


def repair_metadata_content(original: str, predecessor: str, *, checked: bool, reason: str = "") -> str:
    filtered = project_lifecycle_fields(original, {"status", "completion_deferred_reason", "predecessor_plans"})
    offset = manifest_body_offset(filtered)
    block = ["status: " + ("in_progress" if checked else "deferred")]
    if not checked:
        if (not isinstance(reason, str) or not reason.strip() or len(reason.encode()) > 400
                or len(reason.splitlines()) != 1 or any(ord(char) < 32 for char in reason)):
            raise RestructureError("repair deferral needs one bounded truthful reason")
        block.append("completion_deferred_reason: " + reason)
    predecessors = items(parse_manifest(original), "predecessor_plans")
    if checked:
        if not predecessors:
            raise RestructureError("checked repair projection has no classified prerequisite to replace")
        predecessors = predecessors[:-1]
    block += ["predecessor_plans:", *("  - " + path for path in [*predecessors, predecessor])]
    return insert_manifest_block(filtered[:offset], "primary_invariant", block) + filtered[offset:]


def repair_source_evidence(api: ModuleType, source: dict[str, Any], source_path: Path,
                           source_digest: str, snapshot: dict[str, Any], repair_path: str) -> dict[str, Any]:
    helper = api.necessity_repair_validation()
    classification = helper.classification(api, source)
    commands, focused, correction = helper.effective(api, source)
    helper.check_authoritative(api, commands)
    work = source["current_work"]
    return {
        "schema_version": 8, "state": "repair_required", "source_head": source["source_head"],
        "source_plan_digest": source["plan_digest"], "source_genesis_digest": source["genesis_digest"],
        "source_event_chain_digest": source["event_chain_digest"],
        "source_state_file_digest": helper.hash_file(api, source_path),
        "source_canonical_evidence_digest": source_digest,
        "source_primary_invariant_digest": source["primary_invariant_digest"],
        "source_policy_digest": source["execution_policy"]["digest"],
        "failure_digest": work["failure"]["event_digest"],
        "failure_target_digest": work["failure"]["target_digest"],
        "diagnosis_digest": work["diagnosis"]["event_digest"],
        "review_receipt_digest": work["diagnosis"]["evidence"]["review_receipt_digest"],
        "classification_digest": classification["event_digest"],
        "source_candidate_digest": snapshot["candidate_digest"],
        "source_index_digest": snapshot["index_digest"],
        "source_custody_digest": snapshot["custody_digest"],
        "source_snapshot_digest": api.canonical_digest(snapshot),
        "repair_plan_path": repair_path,
        "repair_write_scope": classification["evidence"]["repair_write_scope"],
        "declared_validation": classification["evidence"]["repair_validation"],
        "effective_validation": commands, "effective_focused_validation": focused,
        "correction_digest": None if correction is None else correction["digest"],
        "observation_counts": {key: work[key] for key in sorted(api.NECESSITY_COUNTERS)},
        "prior_cumulative_known": None if source["prior_execution"] is None else source["prior_execution"]["cumulative_known"],
        "unknown_historical_consumption": source["execution_policy"]["value"]["unknown_historical_consumption"],
    }


def validate_repair_evidence(value: Any, label: str) -> dict[str, Any]:
    fields = {
        "schema_version", "state", "source_head", "source_plan_digest", "source_genesis_digest",
        "source_event_chain_digest", "source_state_file_digest", "source_canonical_evidence_digest",
        "source_primary_invariant_digest", "source_policy_digest", "failure_digest", "failure_target_digest",
        "diagnosis_digest", "review_receipt_digest", "classification_digest", "source_candidate_digest",
        "source_index_digest", "source_custody_digest", "source_snapshot_digest", "repair_plan_path",
        "repair_write_scope", "declared_validation", "effective_validation", "effective_focused_validation",
        "correction_digest", "observation_counts", "prior_cumulative_known", "unknown_historical_consumption",
    }
    evidence = exact_object(value, fields, label)
    if (type(evidence["schema_version"]) is not int or evidence["schema_version"] != 8
            or evidence["state"] != "repair_required"
            or not isinstance(evidence["source_head"], str) or not re.fullmatch(r"[0-9a-f]{40}", evidence["source_head"])
            or type(evidence["unknown_historical_consumption"]) is not bool):
        raise RestructureError(f"{label} has an invalid canonical-source identity")
    for key, item in evidence.items():
        if key.endswith("_digest") and not (item is None and key in {"correction_digest", "source_custody_digest"}):
            if not isinstance(item, str) or not SHA_RE.fullmatch(item):
                raise RestructureError(f"{label} has an invalid {key}")
    normalized_path(evidence["repair_plan_path"], PLAN_PATH_RE, label)
    scope = evidence["repair_write_scope"]
    if (not isinstance(scope, list) or not 1 <= len(scope) <= 64 or len(set(scope)) != len(scope)
            or any(not isinstance(path, str) or not path or Path(path).is_absolute()
                   or str(Path(path)) != path or ".." in Path(path).parts for path in scope)):
        raise RestructureError(f"{label} has an invalid exact repair scope")
    for key in ("declared_validation", "effective_validation", "effective_focused_validation"):
        commands = evidence[key]
        if key == "effective_focused_validation" and commands is None:
            continue
        if (not isinstance(commands, list) or not 1 <= len(commands) <= 32
                or any(not isinstance(command, str) or not command or len(command.encode()) > 400 for command in commands)
                or len(set(commands)) != len(commands)):
            raise RestructureError(f"{label} has an invalid {key}")
    if evidence["correction_digest"] is None and (
        evidence["declared_validation"] != evidence["effective_validation"]
        or evidence["effective_focused_validation"] is not None
    ):
        raise RestructureError(f"{label} changes validation roles without genuine correction provenance")
    counters = {"review_requests", "formal_reviews", "corrections_started", "corrections_completed",
                "diagnosis_attempts", "reconstructions"}
    for key in ("observation_counts", "prior_cumulative_known"):
        counts = evidence[key]
        if key == "prior_cumulative_known" and counts is None:
            continue
        if (not isinstance(counts, dict) or set(counts) != counters
                or any(type(count) is not int or count < 0 for count in counts.values())):
            raise RestructureError(f"{label} changes retained observation shape")
    return evidence


def pending_repair_record(records: list[dict[str, Any]], plan_path: str) -> dict[str, Any] | None:
    pending = None
    for record in records:
        if record["plan_path"] != plan_path:
            continue
        if record["kind"] == "independent_repair_deferral":
            if pending is not None:
                raise RestructureError("repair deferral duplicates an unresolved documentary prerequisite")
            pending = record
        elif record["kind"] == "checked_repair_activation":
            if pending is None or record["deferral_record_digest"] != pending["record_digest"]:
                raise RestructureError("checked repair activation has no exact deferral leaf")
            pending = None
    return pending


def validate_repair_metadata_record(record: dict[str, Any], prior_records: list[dict[str, Any]], label: str) -> None:
    """Check durable document provenance, never live source permission."""
    evidence = validate_repair_evidence(record["repair_evidence"], label)
    if (record["replacements"] != [] or record["promoted_preservation_path"] is not None
            or not isinstance(record["metadata_head"], str)
            or not re.fullmatch(r"[0-9a-f]{40}", record["metadata_head"])
            or not isinstance(record["repair_plan_digest"], str) or not SHA_RE.fullmatch(record["repair_plan_digest"])
            or git_result("merge-base", "--is-ancestor", evidence["source_head"], record["metadata_head"]).returncode
            or git_result("merge-base", "--is-ancestor", record["metadata_head"], current_head()).returncode):
        raise RestructureError(f"{label} changes documentary source/projection identity")
    original_source = committed_plan_bytes(evidence["source_head"], record["plan_path"], label)
    if sha256(original_source.encode()) != evidence["source_plan_digest"]:
        raise RestructureError(f"{label} canonical source plan digest mismatch")
    before, after = parse_manifest(record["original_content"]), parse_manifest(record["updated_content"])
    checked = record["kind"] == "checked_repair_activation"
    pending = pending_repair_record(prior_records, record["plan_path"])
    if not checked:
        if pending is not None or record["deferral_record_digest"] is not None or record["accepted_repair"] is not None:
            raise RestructureError(f"{label} duplicates or fabricates checked repair")
        validate_lifecycle_evolution(original_source, record["original_content"], label)
        if scalar(before, "status") != "in_progress":
            raise RestructureError(f"{label} deferral requires the started source")
        predecessor = evidence["repair_plan_path"]
    else:
        if (pending is None or record["deferral_record_digest"] != pending["record_digest"]
                or evidence != pending["repair_evidence"] or scalar(before, "status") != "deferred"
                or record["original_content"] != pending["updated_content"]):
            raise RestructureError(f"{label} checked activation changes its frozen deferral")
        accepted = exact_object(record["accepted_repair"], {
            "genesis_digest", "event_chain_digest", "canonical_evidence_digest", "state_file_digest",
            "source_head", "plan_digest", "accepted_commit", "candidate_digest", "review_receipt_digest",
            "focused_event_digest", "authoritative_event_digest", "checked_path", "checked_digest",
            "checked_index_digest", "correction_digest",
        }, label + " accepted repair")
        for key, item in accepted.items():
            if key.endswith("_digest") and not (key == "correction_digest" and item is None):
                if not isinstance(item, str) or not SHA_RE.fullmatch(item):
                    raise RestructureError(f"{label} invalid accepted {key}")
        for key in ("source_head", "accepted_commit"):
            if not isinstance(accepted[key], str) or not re.fullmatch(r"[0-9a-f]{40}", accepted[key]):
                raise RestructureError(f"{label} invalid accepted {key}")
        predecessor = normalized_path(accepted["checked_path"], CHECKED_PATH_RE, label)
        if (PurePosixPath(predecessor).name != PurePosixPath(evidence["repair_plan_path"]).name
                or accepted["correction_digest"] != evidence["correction_digest"]
                or git_result("merge-base", "--is-ancestor", accepted["accepted_commit"], record["metadata_head"]).returncode):
            raise RestructureError(f"{label} accepted repair identity mismatch")
        archive = committed_plan_bytes(record["metadata_head"], predecessor, label)
        index = run_git("show", f"{record['metadata_head']}:docs/plan/checked.md")
        if sha256(archive.encode()) != accepted["checked_digest"] or sha256(index) != accepted["checked_index_digest"]:
            raise RestructureError(f"{label} checked repair publication mismatch")
        admitted = committed_plan_bytes(accepted["source_head"], evidence["repair_plan_path"], label)
        admitted_manifest = parse_manifest(admitted)
        if (sha256(admitted.encode()) != accepted["plan_digest"]
                or record["repair_plan_digest"] != accepted["plan_digest"]
                or items(admitted_manifest, "write_scope") != evidence["repair_write_scope"]
                or items(admitted_manifest, "validation") != evidence["effective_validation"]
                or evidence["effective_focused_validation"] is not None
                and items(admitted_manifest, "focused_validation") != evidence["effective_focused_validation"]):
            raise RestructureError(f"{label} admitted repair declaration mismatch")
        validate_lifecycle_evolution(admitted, archive, label + " checked repair")
    expected_predecessors = items(parse_manifest(original_source), "predecessor_plans") + [predecessor]
    if (items(after, "predecessor_plans") != expected_predecessors
            or record["updated_content"] != repair_metadata_content(
                record["original_content"], predecessor, checked=checked,
                reason="" if checked else scalar(after, "completion_deferred_reason"))):
        raise RestructureError(f"{label} repair metadata reproduction mismatch")
    validate_current_plan_rules(after, label)


def repair_operation_spec(spec: dict[str, Any]) -> dict[str, Any]:
    exact_object(spec, {"schema_version", "operation", "source_head", "repair"}, "repair metadata specification")
    if spec["operation"] not in REPAIR_OPERATIONS or spec["schema_version"] != 3 or type(spec["schema_version"]) is not int:
        raise RestructureError("repair metadata requires its schema-3 operation")
    fields = {"plan_path", "source_execution_state", "source_worktree", "repair_plan_path", "control_worktree"}
    fields.add("completion_deferred_reason" if spec["operation"] == "bind_independent_repair" else "repair_execution_state")
    return exact_object(spec["repair"], fields, "repair metadata input")


def validate_repair_metadata_spec(spec: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
    raw = repair_operation_spec(spec)
    if context is None:
        with repair_controller(raw["control_worktree"]) as selected:
            return validate_repair_metadata_spec(spec, selected)
    if spec["source_head"] != current_head():
        raise RestructureError("repair metadata source HEAD mismatch")
    api, guard, locks = context["api"], context["guard"], context["locks"]
    plan_path = normalized_path(raw["plan_path"], PLAN_PATH_RE, "repair source")
    repair_path = normalized_path(raw["repair_plan_path"], PLAN_PATH_RE, "repair prerequisite")
    if plan_path == repair_path:
        raise RestructureError("independent repair must have its own plan")
    source_path = api.necessity_private_destination(raw["source_execution_state"], "repair source state")
    index_path = api.necessity_index(ROOT)
    for path in (index_path, source_path):
        lock = locks.enter_context(api.necessity_read_lock(path))
        fcntl.flock(lock.fileno(), fcntl.LOCK_SH)
    source, source_digest = api.read_state_with_digest(source_path, require_canonical=True)
    helper = api.necessity_repair_validation()
    helper.classification(api, source)
    current_policy = context["policy"]
    helper.historical_policy(api, source, current_policy)
    if source["plan_path"] != plan_path:
        raise RestructureError("repair source ledger selects another plan")
    if context["control_root"] != ROOT.resolve() and context["control_root"] != Path(raw["source_worktree"]):
        raise RestructureError("retained installation control is not the original source checkout")
    snapshot = api.necessity_independent_snapshot(source, raw["source_worktree"])
    scoped = api.git_output(Path(raw["source_worktree"]), "diff", "--binary", "--full-index",
                            source["source_head"], "--", *api.plan_write_scope(source))
    if api.digest(scoped) != source["current_work"]["failure"]["target_digest"]:
        raise RestructureError("repair source candidate no longer contains its classified failed target")
    evidence = repair_source_evidence(api, source, source_path, source_digest, snapshot, repair_path)
    repository = verify_repository_contracts()
    live = repository["live_successors"].get(plan_path)
    if live is None or live["role"] != "successor" or live["lifecycle"] != "active":
        raise RestructureError("repair metadata requires its live versioned successor")
    original = read_regular_file(ROOT / plan_path, "repair source plan", max_bytes=MAX_SPEC_BYTES).decode()
    pointer = api.necessity_pointer(ROOT)
    checked = spec["operation"] == "activate_checked_repair"
    accepted = None
    deferral = pending_repair_record(repository["rebind_records"], plan_path)
    if not checked:
        if pointer["state_path"] != str(source_path) or pointer["genesis_digest"] != source["genesis_digest"]:
            raise RestructureError("repair source is not the current classified execution")
        repair_text = read_regular_file(ROOT / repair_path, "independent repair plan", max_bytes=MAX_SPEC_BYTES).decode()
        repair_manifest = parse_manifest(repair_text)
        if (scalar(repair_manifest, "status") != "deferred"
                or items(repair_manifest, "write_scope") != evidence["repair_write_scope"]
                or items(repair_manifest, "validation") != evidence["effective_validation"]
                or evidence["effective_focused_validation"] is not None
                and items(repair_manifest, "focused_validation") != evidence["effective_focused_validation"]):
            raise RestructureError("repair proposal changes its classified scope, validation or non-runnable status")
        predecessor = repair_path
    else:
        if deferral is None or evidence != deferral["repair_evidence"]:
            raise RestructureError("checked activation lacks the unchanged classified deferral")
        repair_state_path = api.necessity_private_destination(raw["repair_execution_state"], "accepted repair state")
        if repair_state_path == source_path:
            raise RestructureError("accepted repair cannot replace its source state")
        lock = locks.enter_context(api.necessity_read_lock(repair_state_path))
        fcntl.flock(lock.fileno(), fcntl.LOCK_SH)
        repair, repair_digest = api.read_state_with_digest(repair_state_path, require_canonical=True)
        if (pointer["state_path"] != str(repair_state_path) or pointer["genesis_digest"] != repair["genesis_digest"]
                or repair["state"] != "accepted" or repair["plan_path"] != repair_path):
            raise RestructureError("checked activation needs the exact actually accepted independent repair")
        try:
            ancestors = [repair, *api.necessity_prior_states(repair)]
            transition, archive, checked_index = api.necessity_checked_repair(source, ancestors, repair=repair)
        except api.StateError as exc:
            raise RestructureError(str(exc)) from exc
        predecessor = transition["checked_repair"]
        correction = transition.get("repair_validation_correction")
        accepted = {
            "genesis_digest": repair["genesis_digest"], "event_chain_digest": repair["event_chain_digest"],
            "canonical_evidence_digest": repair_digest, "state_file_digest": helper.hash_file(api, repair_state_path),
            "source_head": repair["source_head"], "plan_digest": repair["plan_digest"],
            "accepted_commit": repair["accepted_source_head"], "candidate_digest": repair["accepted_candidate_digest"],
            "review_receipt_digest": repair["current_work"]["review"]["evidence"]["receipt_digest"],
            "focused_event_digest": repair["current_work"]["focused"]["event_digest"],
            "authoritative_event_digest": repair["current_work"]["authoritative"]["event_digest"],
            "checked_path": predecessor, "checked_digest": api.digest(archive),
            "checked_index_digest": api.digest(checked_index),
            "correction_digest": None if correction is None else correction["digest"],
        }
        repair_text = api.git_output(ROOT, "show", f"{repair['source_head']}:{repair_path}").decode()
    updated = repair_metadata_content(original, predecessor, checked=checked,
                                      reason="" if checked else raw["completion_deferred_reason"])
    contract_path = live["contract_path"]
    projection = repository["effective_projections"][plan_path]
    transaction = canonical_digest({"source_head": spec["source_head"], "specification": spec})
    record = {
        "kind": REPAIR_OPERATIONS[spec["operation"]], "transaction_id": transaction,
        "owning_contract_path": contract_path, "owning_contract_digest": repository["contract_digests"][contract_path],
        "plan_path": plan_path, "original_content_digest": sha256(original.encode()), "original_content": original,
        "prior_effective_projection_digest": projection_digest(projection),
        "updated_content_digest": sha256(updated.encode()), "updated_content": updated,
        "replacements": [], "promoted_preservation_path": None, "resulting_validation_projection": projection,
        "metadata_head": spec["source_head"], "repair_evidence": evidence,
        "repair_plan_digest": sha256(repair_text.encode()),
        "deferral_record_digest": None if not checked else deferral["record_digest"], "accepted_repair": accepted,
    }
    record["record_digest"] = canonical_digest(record)
    validate_repair_metadata_record(record, repository["rebind_records"], "new repair metadata")
    active_text, rows, records_by_path = current_active_records()
    records_by_path[plan_path] = ("in_progress" if checked else "deferred", parse_manifest(updated))
    validate_active_predecessors(records_by_path)
    rows = [(plan_id, path, ("in_progress" if checked else "deferred") if path == plan_path else status)
            for plan_id, path, status in rows]
    expected_dirty = dirty_product_paths()
    replanned = REPLANNED_INDEX.read_text(encoding="utf-8") if REPLANNED_INDEX.exists() else "# Replanned Plan Index\n\nid\tpath\tcontract\n"

    def recheck():
        current_source, digest_now = api.read_state_with_digest(source_path, require_canonical=True)
        if (digest_now != source_digest or api.necessity_independent_snapshot(current_source, raw["source_worktree"]) != snapshot
                or repair_source_evidence(api, current_source, source_path, digest_now, snapshot, repair_path) != evidence
                or api.necessity_pointer(ROOT) != pointer):
            raise RestructureError("canonical repair source changed before metadata effects")
        binding = guard.find_binding(ROOT)
        if binding is None or binding.record != context["record"] or binding.record_path != context["record_path"]:
            raise RestructureError("repair actor custody changed before metadata effects")
        published_now = run_git("rev-parse", "--verify", context["record"]["source_ref"] + "^{commit}").decode().strip()
        if sha256(repair_published_file(published_now, "docs/agent/delegation-policy.json")[1]) != context["policy"]["digest"]:
            raise RestructureError("published repair policy changed before metadata effects")
        with chdir(context["control_root"]):
            selected = api.necessity_policy("docs/agent/delegation-policy.json", api.current_head(context["control_root"]), adopted=True)
            api.necessity_verify_control(selected)
        if checked:
            current_repair, digest_now = api.read_state_with_digest(repair_state_path, require_canonical=True)
            if digest_now != repair_digest or helper.hash_file(api, repair_state_path) != accepted["state_file_digest"]:
                raise RestructureError("accepted repair evidence changed before metadata effects")

    return {
        "operation": "rebind", "transaction_id": transaction, "source_head": spec["source_head"],
        "active_text": active_text, "active_new": render_active(rows),
        "replanned_text": replanned, "replanned_new": replanned, "replanned_existed": REPLANNED_INDEX.exists(),
        "source_files": [], "destinations": [], "updated_files": [(plan_path, original, updated)],
        "baseline_new": json.dumps({"schema_version": 1, "records": [*repository["rebind_records"], record]},
                                   ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        "baseline_original": repository["rebind_baseline_content"],
        "expected_dirty_product_paths": expected_dirty, "expected_dirty_product_snapshot": dirty_product_snapshot(expected_dirty),
        "result_path": REBIND_BASELINE_PATH, "rebind_record_digests": [record["record_digest"]],
        "_repair_recheck": recheck,
    }


def validate_single_source_spec(spec: dict[str, Any]) -> dict[str, Any]:
    exact_object(
        spec,
        {
            "schema_version",
            "source",
            "reason_codes",
            "dirty_product_paths",
            "contract_path",
            "archive_path",
            "successors",
            "integration",
        },
        "specification",
    )
    if spec["schema_version"] != 1 or isinstance(spec["schema_version"], bool):
        raise RestructureError("schema_version must be 1")
    source = exact_object(
        spec["source"], {"path", "head", "plan_digest", "acceptance"}, "source"
    )
    source_path = normalized_path(source["path"], PLAN_PATH_RE, "source.path")
    source_match = PLAN_PATH_RE.fullmatch(source_path)
    assert source_match
    source_id = source_match.group(1)
    source_file = ROOT / source_path
    reject_symlink_ancestors(source_path, include_target=True)
    if not source_file.is_file():
        raise RestructureError(f"missing source plan: {source_path}")
    source_bytes = source_file.read_bytes()
    source_text = source_bytes.decode("utf-8")
    manifest = parse_manifest(source_text)
    if scalar(manifest, "status") != "replan_required":
        raise RestructureError("source plan must be status: replan_required")
    if source["head"] != current_head():
        raise RestructureError("source HEAD mismatch")
    if not isinstance(source["head"], str) or not re.fullmatch(r"[0-9a-f]{40}", source["head"]):
        raise RestructureError("source HEAD must be a full object id")
    if not isinstance(source["plan_digest"], str) or not SHA_RE.fullmatch(source["plan_digest"]):
        raise RestructureError("source plan_digest must be sha256:<64 lowercase hex>")
    if source["plan_digest"] != sha256(source_bytes):
        raise RestructureError("source plan digest mismatch")
    expected_acceptance = acceptance_records(source_text)
    if source["acceptance"] != expected_acceptance:
        raise RestructureError("source acceptance text or digest mismatch")
    reason_codes = spec["reason_codes"]
    if (
        not isinstance(reason_codes, list)
        or not reason_codes
        or len(reason_codes) != len(set(reason_codes))
        or any(not isinstance(value, str) or value not in REASON_CODES for value in reason_codes)
    ):
        raise RestructureError("reason_codes must be a non-empty unique bounded list")
    if items(manifest, "replan_reason_codes") != reason_codes:
        raise RestructureError("source replan_reason_codes mismatch")
    validate_canonical_stopped_manifest(
        manifest,
        "source plan",
        expected_reason_codes=reason_codes,
    )
    contract_path = normalized_path(spec["contract_path"], CONTRACT_PATH_RE, "contract_path")
    archive_path = normalized_path(spec["archive_path"], ARCHIVE_PATH_RE, "archive_path")
    archive_match = ARCHIVE_PATH_RE.fullmatch(archive_path)
    assert archive_match
    if archive_match.group(1) != Path(source_path).name:
        raise RestructureError("archive filename must match the source filename")
    today = datetime.now().date()
    expected_half = "01-15" if today.day <= 15 else "16-31"
    expected_prefix = f"docs/plan/replanned/{today.year:04d}/{today.month:02d}/{expected_half}/"
    if not archive_path.startswith(expected_prefix):
        raise RestructureError("archive_path must use the current date partition")
    successors = spec["successors"]
    if not isinstance(successors, list) or not successors or len(successors) > MAX_PLANS - 1:
        raise RestructureError("successors must contain between one and seven plans")
    raw_entries = [*successors, spec["integration"]]
    raw_paths = [
        normalized_path(exact_object(entry, {"id", "path", "content", "acceptance_digests"}, "plan")["path"], PLAN_PATH_RE, "plan.path")
        for entry in raw_entries
    ]
    if len(raw_paths) != len(set(raw_paths)):
        raise RestructureError("created plan paths must be unique")
    ordered_digests = [record["digest"] for record in expected_acceptance]
    source_digests = set(ordered_digests)
    source_text_by_digest = {record["digest"]: record["text"] for record in expected_acceptance}
    entries = [
        validate_plan_entry(
            entry,
            label="integration" if index == len(raw_entries) - 1 else f"successors[{index}]",
            source_path=source_path,
            contract_path=contract_path,
            all_plan_paths=raw_paths,
            source_digests=source_digests,
            source_ordered_digests=ordered_digests,
            source_text_by_digest=source_text_by_digest,
        )
        for index, entry in enumerate(raw_entries)
    ]
    ids = [entry["id"] for entry in entries]
    if len(ids) != len(set(ids)) or source_id in ids:
        raise RestructureError("created plan ids must be unique and differ from the source id")
    integration = entries[-1]
    if integration["acceptance_digests"] != ordered_digests:
        raise RestructureError("integration must inherit every acceptance digest in source order")
    if items(integration["manifest"], "acceptance") != [record["text"] for record in expected_acceptance]:
        raise RestructureError("integration must copy every source acceptance item exactly")
    mapped = {digest for entry in entries for digest in entry["acceptance_digests"]}
    if mapped != source_digests:
        raise RestructureError("every source acceptance digest must be mapped")
    validate_live_evidence_carry(
        [(source_path, manifest)],
        [(entry["path"], entry["manifest"]) for entry in entries],
    )
    actual_dirty = dirty_product_paths()
    declared_dirty = spec["dirty_product_paths"]
    if not isinstance(declared_dirty, list) or declared_dirty != actual_dirty:
        raise RestructureError("dirty_product_paths must exactly match current Git status")
    successor_scopes = [items(entry["manifest"], "write_scope") for entry in entries]
    preserved_paths = [
        path for entry in entries for path in entry["preservation_scope"]
    ]
    if len(preserved_paths) != len(set(preserved_paths)):
        raise RestructureError("preservation_scope paths must be assigned exactly once")
    if sorted(preserved_paths) != actual_dirty:
        raise RestructureError(
            "successor preservation_scope must exactly match dirty_product_paths"
        )
    reject_preservation_write_overlap(
        preserved_paths, successor_scopes, "successor plans"
    )
    active_text = read_active_index(ACTIVE_INDEX)
    rows = active_rows(active_text)
    if rows.count((source_id, source_path, "replan_required")) != 1:
        raise RestructureError("active index does not exactly map the stopped source plan")
    active_records: dict[str, tuple[str, dict[str, str | list[str]]]] = {}
    for row_id, row_path, row_status in rows:
        if row_id == source_id:
            continue
        row_match = PLAN_PATH_RE.fullmatch(row_path)
        if row_match is None or row_match.group(1) != row_id:
            raise RestructureError(f"active plan identity mismatch: {row_path}")
        active_file = ROOT / row_path
        if not active_file.is_file():
            raise RestructureError(f"missing active plan: {row_path}")
        active_manifest = parse_manifest(active_file.read_text(encoding="utf-8"))
        if scalar(active_manifest, "status") != row_status:
            raise RestructureError(f"active plan status mismatch: {row_path}")
        active_records[row_path] = (row_status, active_manifest)
    active_records.update(
        {
            entry["path"]: (scalar(entry["manifest"], "status"), entry["manifest"])
            for entry in entries
        }
    )
    validate_active_predecessors(active_records)
    replanned_text = (
        REPLANNED_INDEX.read_text(encoding="utf-8")
        if REPLANNED_INDEX.exists()
        else "# Replanned Plan Index\n\nid\tpath\tcontract\n"
    )
    prior_replanned = replanned_rows(replanned_text)
    destinations = [contract_path, archive_path, *raw_paths]
    for destination in destinations:
        reject_symlink_ancestors(destination, include_target=False)
        if (ROOT / destination).exists() or (ROOT / destination).is_symlink():
            raise RestructureError(f"destination already exists: {destination}")
    known_ids: set[str] = set()
    for base in (ROOT / base_path for base_path in PLAN_FILE_BASES):
        if base.exists():
            for path in base.glob("**/[0-9][0-9][0-9]-*.md"):
                if path != source_file:
                    known_ids.add(path.name[:3])
    if known_ids & set(ids):
        raise RestructureError("a created plan id already exists")
    validate_created_plan_id_reservations(
        [(entry["id"], entry["path"], entry["manifest"]) for entry in entries]
    )
    if any(row[0] in ids or row[1] in raw_paths for row in rows):
        raise RestructureError("active index conflicts with a created plan")
    if any(row[0] == source_id or row[1] == archive_path or row[2] == contract_path for row in prior_replanned):
        raise RestructureError("replanned index conflicts with the source transition")
    archive_text = build_archive(
        source_text,
        source_path=source_path,
        contract_path=contract_path,
        plan_paths=raw_paths,
        acceptance_digests=ordered_digests,
    )
    contract = {
        "schema_version": 2,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "contract_path": contract_path,
        "source": {**source, "content": source_text},
        "reason_codes": reason_codes,
        "dirty_product_paths": actual_dirty,
        "archive_path": archive_path,
        "successors": [
            {
                "id": entry["id"],
                "path": entry["path"],
                "content_digest": entry["content_digest"],
                "content": entry["content"],
                "acceptance_digests": entry["acceptance_digests"],
                "integration": index == len(entries) - 1,
                **entry["validation_projection"],
            }
            for index, entry in enumerate(entries)
        ],
    }
    new_rows = [row for row in rows if row[0] != source_id]
    new_rows.extend(
        (entry["id"], entry["path"], scalar(entry["manifest"], "status"))
        for entry in entries
    )
    new_replanned = [*prior_replanned, (source_id, archive_path, contract_path)]
    return {
        "source_file": source_file,
        "source_text": source_text,
        "active_text": active_text,
        "replanned_text": replanned_text,
        "replanned_existed": REPLANNED_INDEX.exists(),
        "archived_plans": {
            str(source_file.relative_to(ROOT)): archive_path,
        },
        "destinations": [
            (contract_path, json.dumps(contract, ensure_ascii=False, sort_keys=True, indent=2) + "\n"),
            (archive_path, archive_text),
            *[(entry["path"], entry["content"]) for entry in entries],
        ],
        "active_new": render_active(new_rows),
        "replanned_new": render_replanned(new_replanned),
        "contract_path": contract_path,
        "expected_dirty_product_paths": actual_dirty,
        "expected_dirty_product_snapshot": dirty_product_snapshot(actual_dirty),
    }


def validate_reason_codes(value: Any, label: str) -> list[str]:
    if (
        not isinstance(value, list)
        or not value
        or len(value) != len(set(value))
        or any(
            not isinstance(reason, str) or reason not in REASON_CODES
            for reason in value
        )
    ):
        raise RestructureError(f"{label} must be a non-empty unique bounded list")
    return value


def validate_canonical_stopped_manifest(
    manifest: dict[str, str | list[str]],
    label: str,
    *,
    expected_reason_codes: Any = None,
) -> list[str]:
    if scalar(manifest, "status") != "replan_required":
        raise RestructureError(f"{label} must already be canonically stopped")
    if "completion_deferred_reason" in manifest:
        raise RestructureError(
            f"{label} carries stale completion_deferred_reason"
        )
    reasons = validate_reason_codes(
        manifest.get("replan_reason_codes"),
        f"{label} replan_reason_codes",
    )
    if expected_reason_codes is not None:
        validate_reason_codes(expected_reason_codes, f"{label} contract reason_codes")
        if reasons != expected_reason_codes:
            raise RestructureError(
                f"{label} reason codes do not match the canonical source manifest"
            )
    return reasons


def source_dependency_reaches(
    source_path: str,
    earlier_sources: set[str],
    manifests: dict[str, dict[str, str | list[str]]],
) -> bool:
    pending = list(predecessor_paths(manifests[source_path], source_path))
    visited: set[str] = set()
    while pending:
        path = pending.pop()
        if path in earlier_sources:
            return True
        if path in visited or path not in manifests:
            continue
        visited.add(path)
        pending.extend(predecessor_paths(manifests[path], path))
    return False


def validate_direct_active_source(
    *,
    label: str,
    path: str,
    plan_id: str,
    manifest: dict[str, str | list[str]],
    rows: list[tuple[str, str, str]],
    repository_state: dict[str, Any],
) -> None:
    if (
        len([row for row in rows if row[1] == path]) != 1
        or len([row for row in rows if row[0] == plan_id]) != 1
    ):
        raise RestructureError(f"{label} must appear exactly once in the active index")
    if path in repository_state["live_successors"]:
        raise RestructureError(
            f"{label} is already claimed by a verified durable contract"
        )
    if (
        checked_paths_for_successor(plan_id, path)
        or backlog_paths_for_successor(plan_id, path)
        or shelved_paths_for_successor(plan_id, path)
        or replanned_records_for_id(plan_id, path)
    ):
        raise RestructureError(f"{label} resolves to more than one lifecycle location")
    claimed = [
        field for field in DIRECT_ACTIVE_LINEAGE_FIELDS if field in manifest
    ]
    if claimed:
        raise RestructureError(
            f"{label} carries replan lineage field: {claimed[0]}"
        )


def current_active_records() -> tuple[
    str,
    list[tuple[str, str, str]],
    dict[str, tuple[str, dict[str, str | list[str]]]],
]:
    active_text = read_active_index(ACTIVE_INDEX)
    rows = active_rows(active_text)
    records: dict[str, tuple[str, dict[str, str | list[str]]]] = {}
    for plan_id, path, status in rows:
        match = PLAN_PATH_RE.fullmatch(path)
        if match is None or match.group(1) != plan_id:
            raise RestructureError(f"active plan identity mismatch: {path}")
        target = ROOT / path
        if not target.is_file():
            raise RestructureError(f"missing active plan: {path}")
        manifest = parse_manifest(target.read_text(encoding="utf-8"))
        if scalar(manifest, "status") != status:
            raise RestructureError(f"active plan status mismatch: {path}")
        records[path] = (status, manifest)
    return active_text, rows, records


def reference_is_authorized(value: str, authorized_references: set[str]) -> bool:
    return value in authorized_references or any(
        reference.endswith("/") and value.startswith(reference)
        for reference in authorized_references
    )


def reference_token_is_authorized(
    value: str,
    authorized_references: set[str],
) -> bool:
    if reference_is_authorized(value, authorized_references):
        return True
    plan_ids = {
        match.group(1)
        for reference in authorized_references
        for match in [
            PLAN_PATH_RE.fullmatch(reference)
            or CHECKED_PATH_RE.fullmatch(reference)
            or ARCHIVE_PATH_RE.fullmatch(reference)
        ]
        if match is not None
    }
    match = re.fullmatch(r"Plan ([0-9]{3})", value)
    return match is not None and match.group(1) in plan_ids


def exact_reference_tokens(
    value: str,
    *,
    list_field: bool,
    label: str,
) -> list[str]:
    if list_field and "\n" in value:
        tokens: list[str] = []
        for line in value.splitlines():
            if not line:
                continue
            match = re.fullmatch(r"\s*-\s+(\S+)\s*", line)
            if match is None:
                raise RestructureError(
                    f"{label} must contain only exact list-item references"
                )
            tokens.append(match.group(1))
        if tokens:
            return tokens
    if re.fullmatch(r"Plan [0-9]{3}", value):
        return [value]
    path = PurePosixPath(value)
    if (
        value
        and "/" in value
        and not path.is_absolute()
        and not any(part in {"", ".", ".."} for part in path.parts)
        and all(char in PATH_TOKEN_CHARACTERS for char in value)
    ):
        return [value]
    raise RestructureError(f"{label} must replace exact reference tokens only")


def validate_rebind_reference_transition(
    before: dict[str, str | list[str]],
    after: dict[str, str | list[str]],
    replacements: list[dict[str, Any]],
    authorized_old_references: set[str],
    authorized_new_references: set[str],
    label: str,
) -> None:
    for field in ("predecessor_plans", "context_files"):
        before_values = set(items(before, field))
        for value in items(after, field):
            if value not in before_values and not reference_is_authorized(
                value,
                authorized_new_references,
            ):
                raise RestructureError(
                    f"{label} adds an unauthorized {field} reference: {value}"
                )
    for index, replacement in enumerate(replacements, start=1):
        field = replacement["field"]
        list_field = field in {"predecessor_plans", "context_files"}
        old_tokens = exact_reference_tokens(
            replacement["old"],
            list_field=list_field,
            label=f"{label} replacement {index} original",
        )
        new_tokens = exact_reference_tokens(
            replacement["new"],
            list_field=list_field,
            label=f"{label} replacement {index} updated",
        )
        if any(
            not reference_token_is_authorized(
                token,
                authorized_old_references,
            )
            for token in old_tokens
        ) or any(
            not reference_token_is_authorized(
                token,
                authorized_new_references,
            )
            for token in new_tokens
        ):
            raise RestructureError(
                f"{label} replacement {index} is outside the transaction-owned reference map"
            )


def activation_checked_pairs(*, strict: bool = True, source_head: str | None = None) -> dict[str, str]:
    """Map each activated plan's former active path to its checked archive.

    The strict form is the activation rule: every indexed archive must exist and
    be closed. Lineage resolution asks a weaker question, whether one particular
    reference resolves, and a repository finalizing some unrelated plan is
    legitimately holding that plan's archive open. Reading the index leniently
    there drops the open row instead of failing, so an unrelated finalization
    cannot freeze verification, and a reference whose own archive is still open
    simply does not resolve.
    """

    pairs: dict[str, str] = {}
    for plan_id, checked_path in checked_rows(source_head=source_head):
        match = CHECKED_PATH_RE.fullmatch(checked_path)
        if match is None or match.group(1) != plan_id:
            continue
        active_path = f"docs/plan/active/{Path(checked_path).name}"
        if active_path in pairs and pairs[active_path] != checked_path:
            raise RestructureError(
                f"activation reference has multiple checked archives: {active_path}"
            )
        if source_head is None:
            target = ROOT / checked_path
            text = target.read_text(encoding="utf-8") if target.is_file() else None
        else:
            published = repair_published_file(source_head, checked_path, optional=True)
            text = None if published is None else published[1].decode("utf-8")
        if text is None or not archive_is_closed(text, checked_path):
            if not strict:
                continue
            raise RestructureError(
                f"activation checked archive is missing or stale: {checked_path}"
            )
        pairs[active_path] = checked_path
    return pairs


def shelved_reference_pairs() -> dict[str, str]:
    """Map each shelved plan's former active path to where that plan now lives.

    Shelving moves a plan the owner decided not to run, and a live plan that
    still names its former active path can no longer resolve that reference,
    because a shelved plan has no checked archive to activate against. Without
    this map, shelving one plan would strand every plan referring to it, which
    would make shelving a way to stop unrelated work rather than to record a
    decision.
    """

    directory = ROOT / "docs/plan/shelved"
    if not directory.is_dir():
        return {}
    pairs: dict[str, str] = {}
    for entry in sorted(directory.iterdir()):
        shelved_path = str(entry.relative_to(ROOT))
        if SHELVED_PATH_RE.fullmatch(shelved_path) is None:
            continue
        reject_symlink_ancestors(shelved_path, include_target=True)
        if scalar(
            parse_manifest(read_regular_file(entry, shelved_path).decode("utf-8")),
            "status",
        ) != "shelved":
            raise RestructureError(f"shelved reference is not shelved: {shelved_path}")
        pairs[f"docs/plan/active/{entry.name}"] = shelved_path
    return pairs


def contract_integration_successor(
    contract: dict[str, Any], source_id: str, ordered: list[str]
) -> list[str]:
    """Name the one successor that carries a source's whole acceptance list.

    A reconstruction splits one source across several successors, so the set of
    successors alone cannot say which plan carries that source's work forward.
    Exactly one successor inherits every acceptance item of a source, and only
    that plan can stand for the source in a later reference. Schema 3 and later
    mark it with integration_source_ids. Earlier contracts place it last, which
    is the same entry validate_plan_entry required to inherit the whole ordered
    acceptance list, so reading position there reads a recorded fact rather than
    guessing one.
    """

    successors = contract["successors"]
    marked = [
        successor["path"]
        for successor in successors
        if isinstance(successor, dict)
        and isinstance(successor.get("path"), str)
        and isinstance(successor.get("integration_source_ids"), list)
        and source_id in successor["integration_source_ids"]
    ]
    if marked:
        return marked
    if any(
        isinstance(successor, dict)
        and isinstance(successor.get("integration_source_ids"), list)
        for successor in successors
    ):
        return []
    return ordered[-1:]


def replan_lineage_resolution() -> tuple[dict[str, set[str]], dict[str, str]]:
    """Resolve each replanned source's former active path to checked successors.

    A plan that names a predecessor which was later replanned can never be
    activated, because activation resolves an active path only to the checked
    archive carrying the same plan id and a replanned source has no checked
    archive. The replan contract records which successors replaced that source,
    so a reference may move to one of those successors once it is checked.

    A successor may itself be replanned, which leaves the source's work in a plan
    no single contract names. Following each generation's integration successor
    walks that chain to the one checked plan that still carries the source's whole
    acceptance list, so a multi-generation reconstruction strands nothing. The walk
    reports why it stopped instead of resolving, because a chain that is ambiguous,
    unfinished or cyclic must refuse for a reason the reader can act on rather than
    look like a source that was never replanned at all.

    Each resolution is keyed by the source's former active path and by its archive
    path, because a plan may name either one and both point at the generation whose
    work moved on.
    """

    checked = activation_checked_pairs(strict=False)
    pairs: dict[str, set[str]] = {}
    integration: dict[str, str] = {}
    ambiguous: set[str] = set()
    archive_for_source: dict[str, str] = {}
    if not REPLANNED_INDEX.is_file():
        return pairs, {}
    for source_id, archive_path, contract_path in replanned_rows(
        REPLANNED_INDEX.read_text(encoding="utf-8")
    ):
        source_active = f"docs/plan/active/{Path(archive_path).name}"
        archive_for_source[source_active] = archive_path
        try:
            contract = json.loads(
                read_regular_file(ROOT / contract_path, contract_path)
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RestructureError(
                f"invalid durable contract for lineage rebinding: {contract_path}"
            ) from exc
        successors = contract.get("successors")
        if not isinstance(successors, list):
            raise RestructureError(
                f"contract has no successor list: {contract_path}"
            )
        ordered: list[str] = []
        for successor in successors:
            if not isinstance(successor, dict):
                continue
            successor_path = successor.get("path")
            if not isinstance(successor_path, str):
                continue
            ordered.append(successor_path)
            checked_path = checked.get(successor_path)
            if checked_path is not None:
                pairs.setdefault(source_active, set()).add(checked_path)
        marked = contract_integration_successor(contract, source_id, ordered)
        if len(marked) == 1:
            integration[source_active] = marked[0]
        else:
            ambiguous.add(source_active)

    def walk(source: str) -> tuple[str | None, str]:
        seen: set[str] = set()
        node = source
        while True:
            if node in seen:
                return None, "cyclic"
            seen.add(node)
            if node in ambiguous:
                return None, "ambiguous"
            successor = integration.get(node)
            if successor is None:
                return None, "unfinished"
            archive = checked.get(successor)
            if archive is not None:
                return archive, "resolved"
            node = successor

    blocked: dict[str, str] = {}
    for source_active in sorted(set(integration) | ambiguous):
        leaf, reason = walk(source_active)
        if leaf is not None:
            pairs.setdefault(source_active, set()).add(leaf)
        elif source_active not in pairs:
            blocked[source_active] = reason
    for source_active, archive_path in archive_for_source.items():
        if source_active in pairs:
            pairs[archive_path] = set(pairs[source_active])
        elif source_active in blocked:
            blocked[archive_path] = blocked[source_active]
    return pairs, blocked


def replan_lineage_pairs() -> dict[str, set[str]]:
    """Map each replanned source's former active path to its checked successors.

    Archive keys stay out of this view, because it answers the narrower question
    of where a former active path went, which is the contract its callers rely on.
    """

    pairs, _ = replan_lineage_resolution()
    return {
        source: targets
        for source, targets in pairs.items()
        if source.startswith("docs/plan/active/")
    }


def restate_checked_reference(
    text: str, reference: str, archive: str
) -> str | None:
    """Restate every whole-token occurrence of one former active path.

    ``str.replace`` is boundary blind, so a longer path token that merely contains
    the reference, such as one carrying a ``.bak`` suffix or a leading directory
    segment, would be rewritten into a path that names no plan. Report that text as
    unadmitted instead of restating part of it. Trailing sentence punctuation is not
    part of the token, so a reference written at the end of a sentence still moves.
    """

    parts: list[str] = []
    index = 0
    while True:
        found = text.find(reference, index)
        if found < 0:
            break
        end = found + len(reference)
        preceding = text[found - 1 : found] if found else ""
        following = text[end : end + 2]
        if preceding and preceding in PATH_TOKEN_CHARACTERS:
            return None
        if following[:1] and (
            following[0] in PATH_TOKEN_CHARACTERS - {"."}
            or (following[0] == "." and following[1:2].isalnum())
        ):
            return None
        parts.append(text[index:found])
        parts.append(archive)
        index = end
    parts.append(text[index:])
    return "".join(parts)


def validate_lineage_reference_transition(
    before: dict[str, str | list[str]],
    after: dict[str, str | list[str]],
    replacements: list[dict[str, Any]],
    label: str,
) -> None:
    """Admit only a reference this repository can still resolve, restated exactly.

    Four replacement classes are admitted. A reference naming a replanned source
    moves to one checked successor the consuming contract records, because the
    source itself has no checked archive. A reference naming the archive of a
    replanned plan moves to the same successor, because that archive is a stopped
    plan whose accepted decisions and validation record were carried forward, so a
    later implementer reading it as context would read the abandoned generation.
    A reference naming a plan that was archived as checked moves to that archive,
    which is the same resolution the activation route performs and which a backlog
    successor cannot reach through an activation record, because backlog deferral
    removes the stopped reason that record requires. A reference naming a shelved
    plan moves to where that plan now lives, because a shelved plan has no checked
    archive and stranding every referring plan would turn shelving into a way to
    stop unrelated work. Everything else rejects, and no class may change plan
    identity or status.
    """

    pairs, blocked = replan_lineage_resolution()
    checked_pairs = activation_checked_pairs()
    shelved_pairs = shelved_reference_pairs()
    id_pairs = {
        (Path(source).name[:3], Path(target).name[:3])
        for source, targets in pairs.items()
        for target in targets
    }
    for index, replacement in enumerate(replacements, start=1):
        old = replacement["old"]
        new = replacement["new"]
        references = list(dict.fromkeys(ACTIVE_REFERENCE_RE.findall(old)))
        if not references:
            references = list(dict.fromkeys(REPLANNED_REFERENCE_RE.findall(old)))
        if references:
            if len(references) != 1:
                raise RestructureError(
                    f"{label} replacement {index} must name exactly one unresolvable reference"
                )
            reference = references[0]
            candidates = pairs.get(reference)
            archive = checked_pairs.get(reference)
            shelved = shelved_pairs.get(reference)
            if (
                archive is not None or shelved is not None
            ) and (ROOT / reference).exists():
                raise RestructureError(
                    f"{label} replacement {index} names a path that still resolves"
                )
            if shelved is not None and (candidates or archive is not None):
                raise RestructureError(
                    f"{label} replacement {index} names both a shelved plan and another resolution"
                )
            if candidates and archive is not None:
                raise RestructureError(
                    f"{label} replacement {index} names both a replanned source and a checked archive"
                )
            if shelved is not None:
                expected = restate_checked_reference(old, reference, shelved)
                if expected is None:
                    raise RestructureError(
                        f"{label} replacement {index} extends that reference into a longer path token"
                    )
                if new != expected:
                    raise RestructureError(
                        f"{label} replacement {index} does not restate that reference as its shelved plan"
                    )
                continue
            if archive is not None:
                expected = restate_checked_reference(old, reference, archive)
                if expected is None:
                    raise RestructureError(
                        f"{label} replacement {index} extends that reference into a longer path token"
                    )
                if new != expected:
                    raise RestructureError(
                        f"{label} replacement {index} does not restate that reference as its checked archive"
                    )
                continue
            if not candidates:
                reason = blocked.get(reference)
                if reason is not None:
                    raise RestructureError(
                        f"{label} replacement {index} names a replanned source whose"
                        f" reconstruction chain is {reason}"
                    )
                raise RestructureError(
                    f"{label} replacement {index} names no checked archive, no shelved plan, and no replanned source with a checked successor"
                )
            expected = {
                old.replace(reference, candidate) for candidate in candidates
            }
            if new not in expected:
                raise RestructureError(
                    f"{label} replacement {index} does not resolve to a checked successor of that source"
                )
            continue
        admitted = {
            old.replace(source_id, successor_id)
            for source_id, successor_id in id_pairs
            if source_id != successor_id and source_id in old
        }
        if old in admitted or new not in admitted:
            raise RestructureError(
                f"{label} replacement {index} does not restate one replanned source as a checked successor"
            )
    if any(
        before.get(field) != after.get(field)
        for field in REBIND_PROTECTED_FIELDS | {"completion_deferred_reason"}
    ):
        raise RestructureError(
            f"{label} lineage rebinding changes protected plan identity"
        )
    if scalar(after, "status") not in {"deferred", "backlog", "shelved"}:
        raise RestructureError(
            f"{label} lineage rebinding requires an unstarted plan"
        )


def validate_activation_reference_transition(
    after: dict[str, str | list[str]],
    after_content: str,
    replacements: list[dict[str, Any]],
    promoted_path: str | None,
    label: str,
) -> None:
    pairs = activation_checked_pairs()
    for index, replacement in enumerate(replacements, start=1):
        field = replacement["field"]
        if field in {
            "status",
            "completion_deferred_reason",
            "preservation_scope",
        }:
            continue
        old = replacement["old"]
        new = replacement["new"]
        active_references = list(dict.fromkeys(ACTIVE_REFERENCE_RE.findall(old)))
        if not active_references:
            if (
                field == "context_files"
                and promoted_path is not None
                and promoted_path in new
            ):
                continue
            raise RestructureError(
                f"{label} replacement {index} is not an exact active-to-checked transition"
            )
        expected = old
        for active_path in active_references:
            checked_path = pairs.get(active_path)
            if checked_path is None:
                raise RestructureError(
                    f"{label} replacement {index} lacks the same-ID checked archive"
                )
            expected = expected.replace(active_path, checked_path)
        if new != expected:
            raise RestructureError(
                f"{label} replacement {index} changes more than exact checked references"
            )
    unresolved = [
        value
        for field in ("predecessor_plans", "context_files", "integration_gates")
        for value in items(after, field)
        if ACTIVE_REFERENCE_RE.search(value)
    ]
    unresolved.extend(
        ACTIVE_REFERENCE_RE.findall(
            after_content[manifest_body_offset(after_content):]
        )
    )
    if unresolved:
        raise RestructureError(
            f"{label} activation leaves active plan references unresolved"
        )


def validate_rebinding_specs(
    raw_rebindings: Any,
    *,
    repository_state: dict[str, Any],
    transaction_id: str,
    authorized_old_references: set[str],
    authorized_new_references: set[str],
    allowed_kinds: set[str],
) -> tuple[
    list[dict[str, Any]],
    list[tuple[str, str, str]],
    dict[str, str],
]:
    if not isinstance(raw_rebindings, list):
        raise RestructureError("rebindings must be a list")
    existing_records = repository_state["rebind_records"]
    effective_projections = repository_state["effective_projections"]
    live_successors = repository_state["live_successors"]
    updated_files: list[tuple[str, str, str]] = []
    updated_statuses: dict[str, str] = {}
    records: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    for index, raw in enumerate(raw_rebindings, start=1):
        spec = exact_object(
            raw,
            {
                "kind",
                "plan_path",
                "owning_contract_path",
                "original_content_digest",
                "prior_effective_projection_digest",
                "updated_content_digest",
                "replacements",
                "promoted_preservation_path",
            },
            f"rebindings[{index}]",
        )
        kind = spec["kind"]
        if kind not in REBIND_KINDS or kind not in allowed_kinds:
            raise RestructureError(
                f"rebindings[{index}] kind is not permitted for this operation"
            )
        plan_path = normalized_path(
            spec["plan_path"],
            LIVE_PLAN_PATH_RE if kind == "lineage_rebind" else PLAN_PATH_RE,
            f"rebindings[{index}].plan_path",
        )
        if plan_path in seen_paths:
            raise RestructureError("one transaction may rebind each live plan once")
        seen_paths.add(plan_path)
        live = live_successors.get(plan_path)
        allowed_lifecycles = (
            {"active", "backlog", "shelved"}
            if kind == "lineage_rebind"
            else {"active"}
        )
        if live is None or live["lifecycle"] not in allowed_lifecycles:
            raise RestructureError(
                f"rebindings[{index}] must target one exact unstarted contract successor"
                if kind == "lineage_rebind"
                else f"rebindings[{index}] must target one exact active contract successor"
            )
        if spec["owning_contract_path"] != live["contract_path"]:
            raise RestructureError(
                f"rebindings[{index}] owning contract mismatch"
            )
        if (
            not isinstance(spec["original_content_digest"], str)
            or not SHA_RE.fullmatch(spec["original_content_digest"])
            or not isinstance(spec["prior_effective_projection_digest"], str)
            or not SHA_RE.fullmatch(spec["prior_effective_projection_digest"])
            or not isinstance(spec["updated_content_digest"], str)
            or not SHA_RE.fullmatch(spec["updated_content_digest"])
        ):
            raise RestructureError(f"rebindings[{index}] has an invalid digest")
        live_path = live.get("live_path") or plan_path
        target = ROOT / live_path
        live_content = read_regular_file(target, live_path).decode("utf-8")
        if kind == "lineage_rebind":
            chain = [
                existing
                for existing in existing_records
                if existing["plan_path"] == plan_path
            ]
            original_content = (
                chain[-1]["updated_content"] if chain else live_content
            )
            if not chain and not live["enforce_projection_semantics"]:
                committed_live = committed_file_bytes(live_path)
                if (
                    committed_live is None
                    or committed_live != live_content.encode("utf-8")
                ):
                    raise RestructureError(
                        f"rebindings[{index}] legacy lineage baseline is not committed"
                    )
            if original_content != live_content:
                validate_lifecycle_evolution(
                    original_content,
                    live_content,
                    f"rebindings[{index}] live lineage state",
                )
        else:
            original_content = live_content
        if sha256(original_content.encode("utf-8")) != spec["original_content_digest"]:
            raise RestructureError(
                f"rebindings[{index}] original content is stale"
            )
        prior_projection = effective_projections.get(plan_path)
        if prior_projection is None or projection_digest(prior_projection) != spec[
            "prior_effective_projection_digest"
        ]:
            raise RestructureError(
                f"rebindings[{index}] prior validation projection is stale"
            )
        if not isinstance(spec["replacements"], list) or not spec["replacements"]:
            raise RestructureError(
                f"rebindings[{index}] requires an exact replacement map"
            )
        updated_content = apply_exact_replacements(
            original_content,
            spec["replacements"],
            kind=kind,
            label=f"rebindings[{index}]",
        )
        if sha256(updated_content.encode("utf-8")) != spec["updated_content_digest"]:
            raise RestructureError(
                f"rebindings[{index}] updated content digest mismatch"
            )
        if kind == "lineage_rebind" and original_content != live_content:
            updated_live_content = apply_exact_replacements(
                live_content,
                spec["replacements"],
                kind=kind,
                label=f"rebindings[{index}] live",
            )
            validate_lifecycle_evolution(
                updated_content,
                updated_live_content,
                f"rebindings[{index}] updated live lineage state",
            )
        else:
            updated_live_content = updated_content
        before = parse_manifest(original_content)
        after = parse_manifest(updated_content)
        if kind == "rebind":
            validate_rebind_reference_transition(
                before,
                after,
                spec["replacements"],
                authorized_old_references,
                authorized_new_references,
                f"rebindings[{index}]",
            )
            if manifest_identity_values(before) != manifest_identity_values(after):
                raise RestructureError(
                    f"rebindings[{index}] changes protected plan identity"
                )
            if spec["promoted_preservation_path"] is not None:
                raise RestructureError(
                    f"rebindings[{index}] initial rebind cannot promote preservation"
                )
        elif kind == "lineage_rebind":
            if spec["promoted_preservation_path"] is not None:
                raise RestructureError(
                    f"rebindings[{index}] lineage rebinding cannot promote preservation"
                )
            validate_lineage_reference_transition(
                before,
                after,
                spec["replacements"],
                f"rebindings[{index}]",
            )
        else:
            protected = REBIND_PROTECTED_FIELDS - {"status", "preservation_scope"}
            if any(before.get(field) != after.get(field) for field in protected):
                raise RestructureError(
                    f"rebindings[{index}] activation changes protected plan identity"
                )
            if (
                scalar(before, "status") != "deferred"
                or scalar(after, "status") != "in_progress"
                or not scalar(before, "completion_deferred_reason").strip()
                or scalar(after, "completion_deferred_reason")
            ):
                raise RestructureError(
                    f"rebindings[{index}] activation must resolve one deferred plan"
                )
            validate_activation_reference_transition(
                after,
                updated_content,
                spec["replacements"],
                spec["promoted_preservation_path"],
                f"rebindings[{index}]",
            )
            validate_activation_promotion(
                before,
                after,
                spec["promoted_preservation_path"],
                f"rebindings[{index}]",
            )
        validate_current_plan_rules(after, f"rebindings[{index}] updated plan")
        resulting_projection = validate_validation_transition(
            before,
            after,
            spec["replacements"],
            activation=kind != "rebind",
            label=f"rebindings[{index}]",
        )
        record = {
            "kind": kind,
            "transaction_id": transaction_id,
            "owning_contract_path": live["contract_path"],
            "owning_contract_digest": live["contract_digest"],
            "plan_path": plan_path,
            "original_content_digest": spec["original_content_digest"],
            "original_content": original_content,
            "prior_effective_projection_digest": spec[
                "prior_effective_projection_digest"
            ],
            "updated_content_digest": spec["updated_content_digest"],
            "updated_content": updated_content,
            "replacements": spec["replacements"],
            "promoted_preservation_path": spec["promoted_preservation_path"],
            "resulting_validation_projection": resulting_projection,
            "record_digest": "",
        }
        record["record_digest"] = canonical_digest(
            {key: value for key, value in record.items() if key != "record_digest"}
        )
        records.append(record)
        updated_files.append((live_path, live_content, updated_live_content))
        updated_statuses[plan_path] = scalar(
            parse_manifest(updated_live_content), "status"
        )
        effective_projections[plan_path] = resulting_projection
    all_records = [*existing_records, *records]
    committed = committed_file_bytes(REBIND_BASELINE_PATH)
    if committed is not None:
        try:
            committed_records = json.loads(committed)["records"]
        except (KeyError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RestructureError("committed rebind baseline is invalid") from exc
        if all_records[:len(committed_records)] != committed_records:
            raise RestructureError("rebind baseline is not append-only")
    return records, updated_files, updated_statuses


def reference_path_token(value: str) -> bool:
    path = PurePosixPath(value)
    return (
        bool(value)
        and "/" in value
        and not path.is_absolute()
        and not any(part in {"", ".", ".."} for part in path.parts)
        and all(char in PATH_TOKEN_CHARACTERS for char in value)
    )


def manifest_reference_values(
    manifest: dict[str, str | list[str]],
) -> set[str]:
    values: set[str] = set()
    for field in (
        "replan_source",
        "replan_contract",
    ):
        value = scalar(manifest, field)
        if reference_path_token(value):
            values.add(value)
    for field in (
        "replan_sources",
        "successor_plans",
        "predecessor_plans",
        "write_scope",
    ):
        values.update(
            value for value in items(manifest, field)
            if value != "none" and reference_path_token(value)
        )
    return values


def contract_reference_values(contract_path: str) -> set[str]:
    target = ROOT / contract_path
    try:
        contract = json.loads(read_regular_file(target, contract_path))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RestructureError(
            f"invalid source ownership contract: {contract_path}"
        ) from exc
    references: set[str] = {contract_path}

    def collect(value: Any) -> None:
        if isinstance(value, dict):
            content = value.get("content")
            if isinstance(content, str) and re.search(
                r"^status:",
                content,
                flags=re.MULTILINE,
            ):
                references.update(
                    manifest_reference_values(parse_manifest(content))
                )
            for key, item in value.items():
                if key != "content":
                    collect(item)
        elif isinstance(value, list):
            for item in value:
                collect(item)
        elif isinstance(value, str) and reference_path_token(value):
            references.add(value)

    collect(contract)
    return references


def collect_pending_reservations(raw_reservations: Any) -> dict[str, str]:
    """Name the exact plan paths and commits this transaction is about to record.

    The authorizing commit is already in history, so repository verification would
    otherwise reject the very change the transaction records. The exemption is
    bound to these exact paths and replaces the compared baseline with that
    commit's own bytes, so every later lifecycle byte stays under the original
    comparison.
    """
    if not isinstance(raw_reservations, list) or not raw_reservations:
        raise RestructureError("reservations must be a non-empty list")
    pending: dict[str, str] = {}
    for index, raw in enumerate(raw_reservations, start=1):
        if not isinstance(raw, dict):
            raise RestructureError(f"reservations[{index}] must be an object")
        plan_path = normalized_path(
            raw.get("plan_path"),
            PLAN_PATH_RE,
            f"reservations[{index}].plan_path",
        )
        commit = raw.get("authorizing_commit")
        if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise RestructureError(
                f"reservations[{index}] has an invalid authorizing commit"
            )
        if plan_path in pending:
            raise RestructureError(
                "one transaction may reserve each live plan once"
            )
        pending[plan_path] = commit
    return pending


def validate_reservation_specs(
    raw_reservations: Any,
    *,
    repository_state: dict[str, Any],
    transaction_id: str,
) -> list[dict[str, Any]]:
    """Record an already-committed owner-authorized reservation-field change.

    The authorizing commit is what grants the change, so the record reproduces
    that commit's own parent-to-commit plan bytes instead of rewriting the live
    plan. The operation therefore writes no plan file and only appends the
    durable record that repository verification re-authorizes.
    """
    if not isinstance(raw_reservations, list) or not raw_reservations:
        raise RestructureError("reservations must be a non-empty list")
    existing_records = repository_state["rebind_records"]
    effective_projections = repository_state["effective_projections"]
    live_successors = repository_state["live_successors"]
    records: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    for index, raw in enumerate(raw_reservations, start=1):
        label = f"reservations[{index}]"
        spec = exact_object(
            raw,
            {
                "plan_path",
                "owning_contract_path",
                "authorizing_commit",
                "prior_effective_projection_digest",
                "replacements",
            },
            label,
        )
        plan_path = normalized_path(
            spec["plan_path"],
            PLAN_PATH_RE,
            f"{label}.plan_path",
        )
        if plan_path in seen_paths:
            raise RestructureError(
                "one transaction may reserve each live plan once"
            )
        seen_paths.add(plan_path)
        live = live_successors.get(plan_path)
        if live is None:
            raise RestructureError(
                f"{label} must target one exact live contract successor"
            )
        if spec["owning_contract_path"] != live["contract_path"]:
            raise RestructureError(f"{label} owning contract mismatch")
        commit = spec["authorizing_commit"]
        if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise RestructureError(f"{label} has an invalid authorizing commit")
        original_content = committed_plan_bytes(f"{commit}^", plan_path, label)
        updated_content = committed_plan_bytes(commit, plan_path, label)
        chained = [
            record
            for record in existing_records
            if record["plan_path"] == plan_path
        ]
        previous_content = (
            chained[-1]["updated_content"] if chained else live["base_content"]
        )
        if project_context_archive_relocation(
            original_content
        ) != project_context_archive_relocation(previous_content):
            raise RestructureError(f"{label} contains a chain gap or fork")
        prior_projection = effective_projections.get(plan_path)
        if prior_projection is None or projection_digest(prior_projection) != spec[
            "prior_effective_projection_digest"
        ]:
            raise RestructureError(f"{label} prior validation projection is stale")
        if not isinstance(spec["replacements"], list) or not spec["replacements"]:
            raise RestructureError(f"{label} requires an exact replacement map")
        if apply_exact_replacements(
            original_content,
            spec["replacements"],
            kind="reservation",
            label=label,
        ) != updated_content:
            raise RestructureError(f"{label} replacement reproduction mismatch")
        before = parse_manifest(original_content)
        after = parse_manifest(updated_content)
        record = {
            "kind": "reservation",
            "transaction_id": transaction_id,
            "owning_contract_path": live["contract_path"],
            "owning_contract_digest": live["contract_digest"],
            "plan_path": plan_path,
            "original_content_digest": sha256(original_content.encode("utf-8")),
            "original_content": original_content,
            "prior_effective_projection_digest": spec[
                "prior_effective_projection_digest"
            ],
            "updated_content_digest": sha256(updated_content.encode("utf-8")),
            "updated_content": updated_content,
            "replacements": spec["replacements"],
            "promoted_preservation_path": None,
            "authorizing_commit": commit,
            "resulting_validation_projection": {},
            "record_digest": "",
        }
        authorized_field = validate_reservation_authorization(
            record,
            before,
            after,
            live["expected_preservation"],
            label,
        )
        if any(
            before.get(field) != after.get(field)
            for field in REBIND_PROTECTED_FIELDS - {authorized_field}
        ):
            raise RestructureError(
                f"{label} reservation changes protected plan identity"
            )
        validate_current_plan_rules(after, f"{label} updated plan")
        record["resulting_validation_projection"] = validate_validation_transition(
            before,
            after,
            spec["replacements"],
            activation=True,
            label=label,
        )
        record["record_digest"] = canonical_digest(
            {key: value for key, value in record.items() if key != "record_digest"}
        )
        records.append(record)
        effective_projections[plan_path] = record["resulting_validation_projection"]
    return records


STOPPED_EXECUTION_COUNTERS = (
    "candidate_generations", "correction_rounds", "focused_validation_events",
    "authoritative_validation_events", "parent_direct_remediation_rounds",
    "writable_attempt_starts", "writable_attempt_closures",
)


def stopped_source_execution_evidence(
    raw_path: Any, plan_path: str, promotion: str, promoted: str, label: str,
) -> dict[str, Any]:
    """Read an untouched canonical source ledger; never grant execution authority."""
    if not isinstance(raw_path, str) or not Path(raw_path).is_absolute():
        raise RestructureError(f"{label} requires an absolute source execution state path")
    path = Path(raw_path)
    script = Path(__file__).with_name("plan-execution-state.py")
    module_spec = importlib.util.spec_from_file_location(
        "restructure_source_execution_state", script,
    )
    if module_spec is None or module_spec.loader is None:
        raise RestructureError(f"{label} cannot load the source execution state reader")
    execution = importlib.util.module_from_spec(module_spec)
    sys.modules[module_spec.name] = execution
    module_spec.loader.exec_module(execution)
    try:
        execution.require_outside_repository(path, "source execution state")
        lock_path = path.with_name(path.name + ".lock")
        execution.reject_symlink_ancestors(lock_path, include_target=True)
        with os.fdopen(os.open(
            lock_path,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
        ), "rb") as lock:
            metadata = os.fstat(lock.fileno())
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_nlink != 1
                or metadata.st_uid != os.geteuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600
            ):
                raise execution.StateError("source execution lock must be an existing private regular file")
            fcntl.flock(lock.fileno(), fcntl.LOCK_SH)
            state, state_digest = execution.read_state_with_digest(
                path, require_canonical=True,
            )
        epoch = execution.execution_epoch(state)
    except (OSError, execution.StateError) as exc:
        raise RestructureError(f"{label} source execution evidence: {exc}") from exc
    if (
        state["schema_version"] != 6
        or state["plan_path"] != plan_path
        or state["source_head"] != promotion
        or state["plan_digest"] != sha256(promoted.encode("utf-8"))
        or state["state"] != "replan_required"
        or state["replan_reason_codes"] != ["scope_drift"]
        or state["open_attempt_id"]
        or not epoch
        or epoch["epoch"] != 0
        or state["events"][-1]["event_type"] != "scope_drift"
        or any(state[field] != 0 for field in STOPPED_EXECUTION_COUNTERS)
        or any(event["event_type"] == "parent_review" for event in state["events"])
    ):
        raise RestructureError(
            f"{label} requires the exact pre-review scope-drift source ledger with no spent budget"
        )
    return {
        "state_digest": state_digest,
        "genesis_digest": state["genesis_digest"],
        "event_chain_digest": state["event_chain_digest"],
        "source_head": state["source_head"],
        "plan_digest": state["plan_digest"],
        "primary_invariant_digest": state["primary_invariant_digest"],
        "state": state["state"],
        "replan_reason_codes": state["replan_reason_codes"],
        "epoch": 0,
        "review_rounds": 0,
        "counters": {field: state[field] for field in STOPPED_EXECUTION_COUNTERS},
    }


def build_standing_authorization_adoption(
    raw: Any, transaction_id: str, *, stopped: bool = False,
) -> dict[str, Any]:
    """Materialize committed evidence, never a replacement plan or quotation."""
    label = "stopped standing authorization adoption" if stopped else "standing authorization adoption"
    cutoff_field = "stopped_commit" if stopped else "deferred_commit"
    fields = {
        "plan_path", "owning_contract_path", "prior_record_digest",
        "promotion_commit", cutoff_field,
    }
    if stopped:
        fields.add("source_execution_state")
    spec = exact_object(raw, fields, label)
    plan_path = normalized_path(spec["plan_path"], PLAN_PATH_RE, label)
    contract_path = normalized_path(
        spec["owning_contract_path"], CONTRACT_PATH_RE, label,
    )
    for field in ("promotion_commit", cutoff_field):
        if not isinstance(spec[field], str) or not re.fullmatch(
            r"[0-9a-f]{40}", spec[field],
        ):
            raise RestructureError(f"{label} has an invalid {field}")
    if spec[cutoff_field] != run_git("rev-parse", "HEAD").decode("ascii").strip():
        raise RestructureError(f"{label} cutoff commit must equal the transaction source HEAD")
    chained = [
        record for record in load_rebind_baseline()
        if record["plan_path"] == plan_path
    ]
    if not chained or chained[-1]["record_digest"] != spec["prior_record_digest"]:
        raise RestructureError(f"{label} requires the exact prior chain leaf")
    prior = chained[-1]
    if contract_path != prior["owning_contract_path"]:
        raise RestructureError(f"{label} owning contract mismatch")
    backlog_path = f"docs/plan/backlog/{PurePosixPath(plan_path).name}"
    original = prior["updated_content"]
    updated = committed_plan_bytes(spec[cutoff_field], plan_path, label)
    parent = committed_plan_bytes(
        f"{spec['promotion_commit']}^", backlog_path, label,
    )
    promoted = committed_plan_bytes(spec["promotion_commit"], plan_path, label)
    record = {
        "kind": "stopped_standing_authorization_adoption" if stopped else "standing_authorization_adoption",
        "transaction_id": transaction_id,
        "owning_contract_path": contract_path,
        "owning_contract_digest": prior["owning_contract_digest"],
        "plan_path": plan_path,
        "original_content": original,
        "original_content_digest": sha256(original.encode("utf-8")),
        "updated_content": updated,
        "updated_content_digest": sha256(updated.encode("utf-8")),
        "prior_effective_projection_digest": projection_digest(
            prior["resulting_validation_projection"],
        ),
        "resulting_validation_projection": prior["resulting_validation_projection"],
        "replacements": [],
        "promoted_preservation_path": None,
        "prior_record_digest": prior["record_digest"],
        "promotion_commit": spec["promotion_commit"],
        cutoff_field: spec[cutoff_field],
        "backlog_plan_path": backlog_path,
        "promotion_parent_content": parent,
        "promotion_parent_content_digest": sha256(parent.encode("utf-8")),
        "promotion_content": promoted,
        "promotion_content_digest": sha256(promoted.encode("utf-8")),
    }
    if stopped:
        record["execution_evidence"] = stopped_source_execution_evidence(
            spec["source_execution_state"], plan_path,
            spec["promotion_commit"], promoted, label,
        )
    record["record_digest"] = canonical_digest(record)
    return record


def validate_schema_three_spec(
    spec: dict[str, Any], *, schema_version: int = 3, repair_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    operation = spec.get("operation")
    if schema_version in OWNER_CONTINUATION_SCHEMA_VERSIONS and operation != "reconstruct":
        raise RestructureError(
            "schema-4 specifications support only the reconstruct operation"
        )
    if operation in REPAIR_OPERATIONS:
        return validate_repair_metadata_spec(spec, repair_context)
    if operation in {"adopt_standing_authorization", "adopt_stopped_standing_authorization"}:
        exact_object(
            spec,
            {"schema_version", "operation", "source_head", "adoption"},
            "schema-3 standing authorization adoption specification",
        )
        if spec["source_head"] != current_head():
            raise RestructureError("source HEAD mismatch")
        transaction_id = canonical_digest(
            {"source_head": spec["source_head"], "specification": spec},
        )
        adoption = build_standing_authorization_adoption(
            spec["adoption"], transaction_id,
            stopped=operation == "adopt_stopped_standing_authorization",
        )
        repository_state = verify_repository_contracts(
            pending_standing_adoption=adoption,
        )
        expected_dirty = dirty_product_paths()
        active_text, rows, _ = current_active_records()
        replanned_text = (
            REPLANNED_INDEX.read_text(encoding="utf-8")
            if REPLANNED_INDEX.exists()
            else "# Replanned Plan Index\n\nid\tpath\tcontract\n"
        )
        return {
            "operation": "rebind",
            "pending_standing_adoption": adoption,
            "transaction_id": transaction_id,
            "source_head": spec["source_head"],
            "active_text": active_text,
            "active_new": render_active(rows),
            "replanned_text": replanned_text,
            "replanned_new": replanned_text,
            "replanned_existed": True,
            "source_files": [],
            "destinations": [],
            "updated_files": [],
            "baseline_new": json.dumps(
                {"schema_version": 1, "records": repository_state["rebind_records"]},
                ensure_ascii=False, sort_keys=True, indent=2,
            ) + "\n",
            "baseline_original": repository_state["rebind_baseline_content"],
            "expected_dirty_product_paths": expected_dirty,
            "expected_dirty_product_snapshot": dirty_product_snapshot(expected_dirty),
            "result_path": REBIND_BASELINE_PATH,
            "rebind_record_digests": [adoption["record_digest"]],
        }
    if operation == "reserve":
        exact_object(
            spec,
            {"schema_version", "operation", "source_head", "reservations"},
            "schema-3 reserve specification",
        )
        if spec["source_head"] != current_head():
            raise RestructureError("source HEAD mismatch")
        pending_reservations = collect_pending_reservations(spec["reservations"])
        repository_state = verify_repository_contracts(
            pending_reservations=pending_reservations,
        )
        expected_dirty = dirty_product_paths()
        transaction_id = canonical_digest(
            {
                "source_head": spec["source_head"],
                "specification": spec,
            }
        )
        active_text, rows, _ = current_active_records()
        reservation_records = validate_reservation_specs(
            spec["reservations"],
            repository_state=repository_state,
            transaction_id=transaction_id,
        )
        replanned_text = (
            REPLANNED_INDEX.read_text(encoding="utf-8")
            if REPLANNED_INDEX.exists()
            else "# Replanned Plan Index\n\nid\tpath\tcontract\n"
        )
        baseline = {
            "schema_version": 1,
            "records": [
                *repository_state["rebind_records"],
                *reservation_records,
            ],
        }
        return {
            "operation": "rebind",
            "pending_reservations": pending_reservations,
            "transaction_id": transaction_id,
            "source_head": spec["source_head"],
            "active_text": active_text,
            "active_new": render_active(rows),
            "replanned_text": replanned_text,
            "replanned_new": replanned_text,
            "replanned_existed": REPLANNED_INDEX.exists(),
            "source_files": [],
            "destinations": [],
            "updated_files": [],
            "baseline_new": json.dumps(
                baseline,
                ensure_ascii=False,
                sort_keys=True,
                indent=2,
            )
            + "\n",
            "baseline_original": repository_state["rebind_baseline_content"],
            "expected_dirty_product_paths": expected_dirty,
            "expected_dirty_product_snapshot": dirty_product_snapshot(
                expected_dirty
            ),
            "result_path": REBIND_BASELINE_PATH,
            "rebind_record_digests": [
                record["record_digest"] for record in reservation_records
            ],
        }
    if operation == "rebind_lineage":
        exact_object(
            spec,
            {"schema_version", "operation", "source_head", "rebindings"},
            "schema-3 lineage rebind specification",
        )
        if spec["source_head"] != current_head():
            raise RestructureError("source HEAD mismatch")
        repository_state = verify_repository_contracts()
        expected_dirty = dirty_product_paths()
        transaction_id = canonical_digest(
            {
                "source_head": spec["source_head"],
                "specification": spec,
            }
        )
        active_text, rows, records_by_path = current_active_records()
        checked_paths = {path for _, path in checked_rows()}
        rebind_records, updated_files, _ = validate_rebinding_specs(
            spec["rebindings"],
            repository_state=repository_state,
            transaction_id=transaction_id,
            authorized_old_references=checked_paths | set(records_by_path),
            authorized_new_references=checked_paths | set(records_by_path),
            allowed_kinds={"lineage_rebind"},
        )
        new_records = dict(records_by_path)
        for path, _, content in updated_files:
            if path in new_records:
                new_records[path] = (new_records[path][0], parse_manifest(content))
        validate_active_predecessors(new_records)
        replanned_text = (
            REPLANNED_INDEX.read_text(encoding="utf-8")
            if REPLANNED_INDEX.exists()
            else "# Replanned Plan Index\n\nid\tpath\tcontract\n"
        )
        baseline = {
            "schema_version": 1,
            "records": [
                *repository_state["rebind_records"],
                *rebind_records,
            ],
        }
        return {
            "operation": "rebind",
            "transaction_id": transaction_id,
            "source_head": spec["source_head"],
            "active_text": active_text,
            "active_new": render_active(rows),
            "replanned_text": replanned_text,
            "replanned_new": replanned_text,
            "replanned_existed": REPLANNED_INDEX.exists(),
            "source_files": [],
            "destinations": [],
            "updated_files": updated_files,
            "baseline_new": json.dumps(
                baseline,
                ensure_ascii=False,
                sort_keys=True,
                indent=2,
            )
            + "\n",
            "baseline_original": repository_state["rebind_baseline_content"],
            "expected_dirty_product_paths": expected_dirty,
            "expected_dirty_product_snapshot": dirty_product_snapshot(
                expected_dirty
            ),
            "result_path": REBIND_BASELINE_PATH,
            "rebind_record_digests": [
                record["record_digest"] for record in rebind_records
            ],
        }
    if operation == "rebind":
        exact_object(
            spec,
            {"schema_version", "operation", "source_head", "rebindings"},
            "schema-3 rebind specification",
        )
        if spec["source_head"] != current_head():
            raise RestructureError("source HEAD mismatch")
        repository_state = verify_repository_contracts()
        expected_dirty = dirty_product_paths()
        transaction_id = canonical_digest(
            {
                "source_head": spec["source_head"],
                "specification": spec,
            }
        )
        active_text, rows, records_by_path = current_active_records()
        rebind_records, updated_files, updated_statuses = validate_rebinding_specs(
            spec["rebindings"],
            repository_state=repository_state,
            transaction_id=transaction_id,
            authorized_old_references={
                path
                for _, path in checked_rows()
            }
            | set(records_by_path),
            authorized_new_references={
                path
                for _, path in checked_rows()
            }
            | set(records_by_path),
            allowed_kinds={"activation"},
        )
        updated_content = {
            path: content for path, _, content in updated_files
        }
        new_records = dict(records_by_path)
        for path, content in updated_content.items():
            new_records[path] = (
                updated_statuses[path],
                parse_manifest(content),
            )
        validate_active_predecessors(new_records)
        new_rows = [
            (plan_id, path, updated_statuses.get(path, status))
            for plan_id, path, status in rows
        ]
        baseline = {
            "schema_version": 1,
            "records": [
                *repository_state["rebind_records"],
                *rebind_records,
            ],
        }
        return {
            "operation": "rebind",
            "transaction_id": transaction_id,
            "source_head": spec["source_head"],
            "active_text": active_text,
            "active_new": render_active(new_rows),
            "replanned_text": (
                REPLANNED_INDEX.read_text(encoding="utf-8")
                if REPLANNED_INDEX.exists()
                else "# Replanned Plan Index\n\nid\tpath\tcontract\n"
            ),
            "replanned_new": (
                REPLANNED_INDEX.read_text(encoding="utf-8")
                if REPLANNED_INDEX.exists()
                else "# Replanned Plan Index\n\nid\tpath\tcontract\n"
            ),
            "replanned_existed": REPLANNED_INDEX.exists(),
            "source_files": [],
            "destinations": [],
            "updated_files": updated_files,
            "baseline_new": json.dumps(
                baseline,
                ensure_ascii=False,
                sort_keys=True,
                indent=2,
            )
            + "\n",
            "baseline_original": repository_state["rebind_baseline_content"],
            "expected_dirty_product_paths": expected_dirty,
            "expected_dirty_product_snapshot": dirty_product_snapshot(
                expected_dirty
            ),
            "result_path": REBIND_BASELINE_PATH,
            "rebind_record_digests": [
                record["record_digest"] for record in rebind_records
            ],
        }
    reconstruct_fields = {
        "schema_version",
        "operation",
        "source_head",
        "sources",
        "dirty_product_paths",
        "contract_path",
        "successors",
        "prerequisite_plans",
        "rebindings",
    }
    if schema_version in OWNER_CONTINUATION_SCHEMA_VERSIONS:
        reconstruct_fields = reconstruct_fields | {"owner_continuation_authorization"}
    promotion_fields_present = {
        "promoted_dirty_paths",
        "successor_id_reservations",
    } & set(spec)
    if promotion_fields_present:
        if promotion_fields_present != {
            "promoted_dirty_paths",
            "successor_id_reservations",
        }:
            raise RestructureError(
                "dirty-path promotion requires promoted_dirty_paths and "
                "successor_id_reservations together"
            )
        if schema_version not in DIRTY_PROMOTION_SCHEMA_VERSIONS:
            raise RestructureError(
                "dirty-path promotion requires a supported owner-continuation schema"
            )
        reconstruct_fields |= promotion_fields_present
    exact_object(
        spec,
        reconstruct_fields,
        f"schema-{schema_version} reconstruction specification",
    )
    if operation != "reconstruct":
        raise RestructureError(
            "schema-3 operation must be reconstruct, rebind, rebind_lineage, or reserve"
        )
    owner_continuation_authorization = (
        validate_owner_continuation_authorization(
            spec["owner_continuation_authorization"]
        )
        if schema_version in OWNER_CONTINUATION_SCHEMA_VERSIONS
        else None
    )
    source_head = spec["source_head"]
    if (
        not isinstance(source_head, str)
        or not re.fullmatch(r"[0-9a-f]{40}", source_head)
        or source_head != current_head()
    ):
        raise RestructureError("source HEAD mismatch")
    repository_state = verify_repository_contracts()
    active_text, rows, active_records = current_active_records()
    raw_sources = spec["sources"]
    if (
        not isinstance(raw_sources, list)
        or not raw_sources
        or len(raw_sources) > MAX_PLANS
    ):
        raise RestructureError("sources must contain between one and eight plans")
    source_infos: list[dict[str, Any]] = []
    source_paths: list[str] = []
    source_ids: list[str] = []
    today = datetime.now().date()
    expected_half = "01-15" if today.day <= 15 else "16-31"
    expected_prefix = (
        f"docs/plan/replanned/{today.year:04d}/{today.month:02d}/{expected_half}/"
    )
    manifests = {
        path: manifest
        for path, (_, manifest) in active_records.items()
    }
    for index, raw_source in enumerate(raw_sources):
        source = exact_object(
            raw_source,
            {
                "path",
                "source_kind",
                "original_plan_digest",
                "stopped_plan_digest",
                "acceptance",
                "reason_codes",
                "archive_path",
            },
            f"sources[{index}]",
        )
        source_kind = source["source_kind"]
        if not isinstance(source_kind, str) or source_kind not in SOURCE_KINDS:
            raise RestructureError(
                f"sources[{index}].source_kind must be contract_successor or direct_active"
            )
        path = normalized_path(
            source["path"],
            PLAN_PATH_RE,
            f"sources[{index}].path",
        )
        match = PLAN_PATH_RE.fullmatch(path)
        assert match
        source_id = match.group(1)
        if path in source_paths or source_id in source_ids:
            raise RestructureError("sources must have unique ordered identities")
        source_paths.append(path)
        source_ids.append(source_id)
        active = active_records.get(path)
        if active is None:
            raise RestructureError(f"sources[{index}] is not an exact active plan")
        status, manifest = active
        if index == 0 and status != "replan_required":
            raise RestructureError("the first coupled source must already be stopped")
        if index > 0 and not source_dependency_reaches(
            path,
            set(source_paths[:index]),
            manifests,
        ):
            raise RestructureError(
                f"sources[{index}] does not depend on an earlier coupled source"
            )
        live = repository_state["live_successors"].get(path)
        if source_kind == "contract_successor":
            if live is None or live["lifecycle"] != "active":
                raise RestructureError(
                    f"sources[{index}] is not an exact live contract successor"
                )
            source_lineage = {
                "source_contract_path": live["contract_path"],
                "source_contract_digest": live["contract_digest"],
            }
        else:
            validate_direct_active_source(
                label=f"sources[{index}]",
                path=path,
                plan_id=source_id,
                manifest=manifest,
                rows=rows,
                repository_state=repository_state,
            )
            source_lineage = {}
        content = read_regular_file(ROOT / path, path).decode("utf-8")
        original_digest = sha256(content.encode("utf-8"))
        if (
            source["original_plan_digest"] != original_digest
            or not SHA_RE.fullmatch(str(source["original_plan_digest"]))
        ):
            raise RestructureError(f"sources[{index}] original digest mismatch")
        reasons = validate_reason_codes(
            source["reason_codes"],
            f"sources[{index}].reason_codes",
        )
        stopped_content = derive_stopped_source_content(content, reasons)
        stopped_digest = sha256(stopped_content.encode("utf-8"))
        if source["stopped_plan_digest"] != stopped_digest:
            raise RestructureError(f"sources[{index}] stopped digest mismatch")
        accepted = acceptance_records(content)
        if source["acceptance"] != accepted:
            raise RestructureError(f"sources[{index}] acceptance mismatch")
        archive_path = normalized_path(
            source["archive_path"],
            ARCHIVE_PATH_RE,
            f"sources[{index}].archive_path",
        )
        if (
            not archive_path.startswith(expected_prefix)
            or Path(archive_path).name != Path(path).name
        ):
            raise RestructureError(
                f"sources[{index}] archive path must use the current partition and basename"
            )
        source_infos.append(
            {
                "id": source_id,
                "path": path,
                "head": source_head,
                "source_kind": source_kind,
                "original_plan_digest": original_digest,
                "original_content": content,
                "stopped_plan_digest": stopped_digest,
                "stopped_content": stopped_content,
                "acceptance": accepted,
                "acceptance_digests": [
                    record["digest"] for record in accepted
                ],
                "acceptance_text_by_digest": {
                    record["digest"]: record["text"] for record in accepted
                },
                "reason_codes": reasons,
                "archive_path": archive_path,
                **source_lineage,
            }
        )
    contract_path = normalized_path(
        spec["contract_path"],
        CONTRACT_PATH_RE,
        "contract_path",
    )
    if not Path(contract_path).name.startswith(source_ids[0] + "-"):
        raise RestructureError("schema-3 contract must use the first source id")
    raw_successors = spec["successors"]
    if (
        not isinstance(raw_successors, list)
        or not raw_successors
        or len(raw_successors) > MAX_PLANS
    ):
        raise RestructureError("successors must contain between one and eight plans")
    raw_successor_paths = [
        normalized_path(
            exact_object(
                entry,
                {
                    "id",
                    "path",
                    "content",
                    "acceptance_mappings",
                    "integration_source_ids",
                },
                f"successors[{index}]",
            )["path"],
            PLAN_PATH_RE,
            f"successors[{index}].path",
        )
        for index, entry in enumerate(raw_successors)
    ]
    if len(raw_successor_paths) != len(set(raw_successor_paths)):
        raise RestructureError("created successor paths must be unique")
    successors = [
        validate_schema_three_successor(
            entry,
            label=f"successors[{index}]",
            contract_path=contract_path,
            source_infos=source_infos,
            all_plan_paths=raw_successor_paths,
        )
        for index, entry in enumerate(raw_successors)
    ]
    validate_schema_three_integration_coverage(successors, source_infos)
    validate_live_evidence_carry(
        [
            (source["path"], parse_manifest(source["original_content"]))
            for source in source_infos
        ],
        [(successor["path"], successor["manifest"]) for successor in successors],
    )
    raw_prerequisites = spec["prerequisite_plans"]
    if not isinstance(raw_prerequisites, list):
        raise RestructureError("prerequisite_plans must be a list")
    prerequisites = [
        validate_prerequisite_plan(entry, f"prerequisite_plans[{index}]")
        for index, entry in enumerate(raw_prerequisites)
    ]
    created_entries = [*successors, *prerequisites]
    if schema_version in OWNER_CONTINUATION_SCHEMA_VERSIONS:
        for entry in created_entries:
            validate_created_plan_admission(entry["manifest"], entry["path"])
    created_paths = [entry["path"] for entry in created_entries]
    created_ids = [entry["id"] for entry in created_entries]
    if (
        len(created_paths) != len(set(created_paths))
        or len(created_ids) != len(set(created_ids))
        or set(created_ids) & set(source_ids)
    ):
        raise RestructureError("created plan identities conflict")
    prerequisite_paths = {entry["path"] for entry in prerequisites}
    prerequisite_order = {
        entry["path"]: index for index, entry in enumerate(prerequisites)
    }
    prerequisite_dependencies: dict[str, list[str]] = {}
    for prerequisite in prerequisites:
        path = prerequisite["path"]
        dependencies = [
            predecessor
            for predecessor in predecessor_paths(
                prerequisite["manifest"],
                path,
            )
            if predecessor in prerequisite_paths
        ]
        if any(
            prerequisite_order[dependency] >= prerequisite_order[path]
            for dependency in dependencies
        ):
            raise RestructureError(
                "prerequisite plans may depend only on earlier prerequisites"
            )
        prerequisite_dependencies[path] = dependencies
    reachable_prerequisites = {
        predecessor
        for successor in successors
        for predecessor in predecessor_paths(
            successor["manifest"],
            successor["path"],
        )
        if predecessor in prerequisite_paths
    }
    pending = list(reachable_prerequisites)
    while pending:
        path = pending.pop()
        for dependency in prerequisite_dependencies[path]:
            if dependency not in reachable_prerequisites:
                reachable_prerequisites.add(dependency)
                pending.append(dependency)
    if reachable_prerequisites != prerequisite_paths:
        raise RestructureError(
            "every prerequisite plan must reach a mapped successor"
        )
    actual_dirty = dirty_product_paths()
    if spec["dirty_product_paths"] != actual_dirty:
        raise RestructureError(
            "dirty_product_paths must exactly match current Git status"
        )
    promoted_dirty = (
        validate_promoted_dirty_paths(
            spec["promoted_dirty_paths"],
            actual_dirty=actual_dirty,
            created_entries=created_entries,
            label="promoted_dirty_paths",
        )
        if promotion_fields_present
        else []
    )
    preserved = [
        path
        for entry in created_entries
        for path in entry["preservation_scope"]
    ]
    expected_preserved = sorted(set(actual_dirty) - set(promoted_dirty))
    if (
        len(preserved) != len(set(preserved))
        or sorted(preserved) != expected_preserved
    ):
        raise RestructureError(
            "created plan preservation_scope must exactly match non-promoted "
            "dirty_product_paths"
        )
    reject_preservation_write_overlap(
        preserved,
        [items(entry["manifest"], "write_scope") for entry in created_entries],
        "created plans",
    )
    destinations = [
        contract_path,
        *[source["archive_path"] for source in source_infos],
        *created_paths,
    ]
    for destination in destinations:
        reject_symlink_ancestors(destination, include_target=False)
        if (ROOT / destination).exists() or (ROOT / destination).is_symlink():
            raise RestructureError(f"destination already exists: {destination}")
    known_ids: set[str] = set()
    for base in (ROOT / base_path for base_path in PLAN_FILE_BASES):
        if base.exists():
            for path in base.glob("**/[0-9][0-9][0-9]-*.md"):
                if str(path.relative_to(ROOT)) not in source_paths:
                    known_ids.add(path.name[:3])
    if known_ids & set(created_ids):
        raise RestructureError("a created plan id already exists")
    validate_created_plan_id_reservations(
        [
            (entry["id"], entry["path"], entry["manifest"])
            for entry in created_entries
        ]
    )
    successor_id_reservations = (
        validate_successor_id_reservations(
            spec["successor_id_reservations"],
            created_entries=created_entries,
            verify_live=True,
            label="successor_id_reservations",
        )
        if promotion_fields_present
        else []
    )
    transaction_id = canonical_digest(
        {
            "source_head": source_head,
            "specification": spec,
        }
    )
    authorized_old_references = {
        reference
        for source in source_infos
        for reference in (
            {
                source["path"],
                *manifest_reference_values(
                    parse_manifest(source["original_content"])
                ),
            }
            | (
                contract_reference_values(source["source_contract_path"])
                if "source_contract_path" in source
                else set()
            )
        )
    }
    authorized_new_references = {
        contract_path,
        *[source["archive_path"] for source in source_infos],
        *created_paths,
        *[
            value
            for entry in created_entries
            for value in items(entry["manifest"], "write_scope")
            if value != "none"
        ],
    }
    rebind_records, updated_files, updated_statuses = validate_rebinding_specs(
        spec["rebindings"],
        repository_state=repository_state,
        transaction_id=transaction_id,
        authorized_old_references=authorized_old_references,
        authorized_new_references=authorized_new_references,
        allowed_kinds={"rebind"},
    )
    updated_content = {
        path: content for path, _, content in updated_files
    }
    future_records = {
        path: value
        for path, value in active_records.items()
        if path not in source_paths
    }
    for entry in created_entries:
        future_records[entry["path"]] = (
            scalar(entry["manifest"], "status"),
            entry["manifest"],
        )
    for path, content in updated_content.items():
        future_records[path] = (
            updated_statuses[path],
            parse_manifest(content),
        )
    validate_active_predecessors(future_records)
    prior_replanned_text = (
        REPLANNED_INDEX.read_text(encoding="utf-8")
        if REPLANNED_INDEX.exists()
        else "# Replanned Plan Index\n\nid\tpath\tcontract\n"
    )
    prior_replanned = replanned_rows(prior_replanned_text)
    if any(
        row[0] in source_ids
        or row[1] in {source["archive_path"] for source in source_infos}
        or row[2] == contract_path
        for row in prior_replanned
    ):
        raise RestructureError("replanned index conflicts with coupled sources")
    contract = {
        "schema_version": schema_version,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "contract_path": contract_path,
        "source_head": source_head,
        "sources": source_infos,
        "dirty_product_paths": actual_dirty,
        "successors": [
            {
                "id": entry["id"],
                "path": entry["path"],
                "content_digest": entry["content_digest"],
                "content": entry["content"],
                "acceptance_mappings": entry["acceptance_mappings"],
                "integration_source_ids": entry["integration_source_ids"],
                **entry["validation_projection"],
            }
            for entry in successors
        ],
        "prerequisite_plans": [
            {
                "id": entry["id"],
                "path": entry["path"],
                "content_digest": entry["content_digest"],
                "content": entry["content"],
                "authorization": entry["authorization"],
                **entry["validation_projection"],
            }
            for entry in prerequisites
        ],
        "rebind_record_digests": [
            record["record_digest"] for record in rebind_records
        ],
    }
    if owner_continuation_authorization is not None:
        contract["owner_continuation_authorization"] = owner_continuation_authorization
    if promotion_fields_present:
        contract["promoted_dirty_paths"] = promoted_dirty
        contract["successor_id_reservations"] = successor_id_reservations
    archives = [
        (
            source["archive_path"],
            build_multi_archive(
                source["stopped_content"],
                source_paths=source_paths,
                contract_path=contract_path,
                plan_paths=raw_successor_paths,
                acceptance_digests=source["acceptance_digests"],
            ),
        )
        for source in source_infos
    ]
    new_rows = [
        (
            plan_id,
            path,
            updated_statuses.get(path, status),
        )
        for plan_id, path, status in rows
        if path not in source_paths
    ]
    new_rows.extend(
        (
            entry["id"],
            entry["path"],
            scalar(entry["manifest"], "status"),
        )
        for entry in created_entries
    )
    new_replanned = [
        *prior_replanned,
        *[
            (source["id"], source["archive_path"], contract_path)
            for source in source_infos
        ],
    ]
    baseline = {
        "schema_version": 1,
        "records": [
            *repository_state["rebind_records"],
            *rebind_records,
        ],
    }
    return {
        "operation": "reconstruct",
        "transaction_id": transaction_id,
        "source_head": source_head,
        "active_text": active_text,
        "active_new": render_active(new_rows),
        "replanned_text": prior_replanned_text,
        "replanned_new": render_replanned(new_replanned),
        "replanned_existed": REPLANNED_INDEX.exists(),
        "source_files": [
            (source["path"], source["original_content"])
            for source in source_infos
        ],
        "archived_plans": {
            source["path"]: source["archive_path"] for source in source_infos
        },
        "destinations": [
            (
                contract_path,
                json.dumps(
                    contract,
                    ensure_ascii=False,
                    sort_keys=True,
                    indent=2,
                )
                + "\n",
            ),
            *archives,
            *[(entry["path"], entry["content"]) for entry in created_entries],
        ],
        "updated_files": updated_files,
        "baseline_new": (
            json.dumps(
                baseline,
                ensure_ascii=False,
                sort_keys=True,
                indent=2,
            )
            + "\n"
            if rebind_records
            else None
        ),
        "baseline_original": repository_state["rebind_baseline_content"],
        "expected_dirty_product_paths": actual_dirty,
        "expected_dirty_product_snapshot": dirty_product_snapshot(actual_dirty),
        "result_path": contract_path,
        "successor_id_reservations": successor_id_reservations,
        "rebind_record_digests": [
            record["record_digest"] for record in rebind_records
        ],
    }


def validate_spec(spec: dict[str, Any], *, repair_context: dict[str, Any] | None = None) -> dict[str, Any]:
    schema_version = spec.get("schema_version")
    if schema_version == 1 and not isinstance(schema_version, bool):
        state = validate_single_source_spec(spec)
        state.update(
            {
                "operation": "single_reconstruct",
                "transaction_id": canonical_digest(
                    {
                        "source_head": current_head(),
                        "specification": spec,
                    }
                ),
                "source_head": current_head(),
                "source_files": [
                    (
                        str(state["source_file"].relative_to(ROOT)),
                        state["source_text"],
                    )
                ],
                "updated_files": [],
                "baseline_new": None,
                "baseline_original": rebind_baseline_content(),
                "result_path": state["contract_path"],
            }
        )
    elif schema_version in {3, 4} and not isinstance(schema_version, bool):
        state = validate_schema_three_spec(spec, schema_version=schema_version, repair_context=repair_context)
    else:
        raise RestructureError("schema_version must be 1, 3, or 4")
    rows = (
        replanned_rows(REPLANNED_INDEX.read_text(encoding="utf-8"))
        if REPLANNED_INDEX.is_file()
        else []
    )
    state["expected_historical_contract_snapshot"] = (
        historical_contract_snapshot(rows)
    )
    return state


def atomic_write(path: Path, text: str) -> None:
    mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o644
    atomic_replace_text(path, text, mode)


def missing_parent_directories(relative: str) -> list[Path]:
    parents: list[Path] = []
    current = (ROOT / relative).parent
    while current != ROOT and not current.exists():
        parents.append(current)
        current = current.parent
    return parents


def transaction_operation(
    relative: str,
    target_content: str | None,
    *,
    role: str,
    expected_original: str | None | object,
    transaction_id: str,
) -> dict[str, Any]:
    path = PurePosixPath(relative)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise RestructureError(f"transaction path is not normalized: {relative}")
    original_content, original_mode = file_snapshot(relative)
    if (
        expected_original is not _UNSET
        and original_content != expected_original
    ):
        raise RestructureError(f"transaction source changed during preflight: {relative}")
    target_mode = original_mode or 0o644
    if not 0 <= target_mode <= 0o777 or target_mode & 0o002:
        raise RestructureError(
            f"transaction path has an unsafe file mode: {relative}"
        )
    temporary = str(
        PurePosixPath(relative).parent
        / f".{PurePosixPath(relative).name}.{transaction_id[7:23]}.tmp"
    )
    return {
        "path": relative,
        "role": role,
        "original_content": original_content,
        "original_digest": (
            sha256(original_content.encode("utf-8"))
            if original_content is not None
            else None
        ),
        "original_mode": original_mode,
        "target_content": target_content,
        "target_digest": (
            sha256(target_content.encode("utf-8"))
            if target_content is not None
            else None
        ),
        "target_mode": target_mode,
        "temporary_path": temporary,
    }


_UNSET = object()


def build_transaction_operations(state: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    transaction_id = state["transaction_id"]
    operations: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(
        relative: str,
        target: str | None,
        role: str,
        expected: str | None | object = _UNSET,
    ) -> None:
        if relative in seen:
            raise RestructureError(f"transaction writes one path more than once: {relative}")
        seen.add(relative)
        operations.append(
            transaction_operation(
                relative,
                target,
                role=role,
                expected_original=expected,
                transaction_id=transaction_id,
            )
        )

    for relative, content in state["destinations"]:
        add(relative, content, "destination", None)
    for relative, original, content in sorted(state["updated_files"]):
        add(relative, content, "rebind", original)
    if state["baseline_new"] is not None:
        add(
            REBIND_BASELINE_PATH,
            state["baseline_new"],
            "rebind_baseline",
            state["baseline_original"],
        )
    # The transaction never mutates an active index whose current bytes are
    # malformed, and never stages a replacement the grammar rejects.
    active_rows(state["active_text"])
    active_rows(state["active_new"])
    if state["active_new"] != state["active_text"]:
        add("docs/plan/plan.md", state["active_new"], "active_index", state["active_text"])
    if state["replanned_new"] != state["replanned_text"]:
        add(
            "docs/plan/replanned.md",
            state["replanned_new"],
            "replanned_index",
            state["replanned_text"] if state["replanned_existed"] else None,
        )
    for relative, content in state["source_files"]:
        add(relative, None, "source_delete", content)
    created_directories = sorted(
        {
            str(path.relative_to(ROOT))
            for operation in operations
            for path in missing_parent_directories(operation["path"])
        },
        key=lambda value: (len(PurePosixPath(value).parts), value),
    )
    return operations, created_directories


def require_transaction_repository_state(
    state: dict[str, Any],
    operations: list[dict[str, Any]],
    *,
    targets_written: bool,
) -> None:
    if current_head() != state["source_head"]:
        raise RestructureError("transaction source HEAD changed during execution")
    if not targets_written and state.get("_repair_recheck") is not None:
        state["_repair_recheck"]()
    dirty_paths = dirty_product_paths()
    if dirty_paths != state["expected_dirty_product_paths"]:
        raise RestructureError("dirty product paths changed during execution")
    if dirty_product_snapshot(dirty_paths) != state[
        "expected_dirty_product_snapshot"
    ]:
        raise RestructureError("dirty product candidates changed during execution")
    require_historical_contract_snapshot(
        state["expected_historical_contract_snapshot"],
        mutable_paths=(
            {
                operation["path"]
                for operation in operations
                if operation["path"] == "docs/plan/replanned.md"
            }
            if targets_written
            else set()
        ),
    )
    digest_key = "target_digest" if targets_written else "original_digest"
    for operation in operations:
        if operation_current_digest(operation) != operation[digest_key]:
            raise RestructureError(
                f"transaction path changed during execution: {operation['path']}"
            )


def overlay_current_worktree(snapshot: Path) -> None:
    paths = run_git("ls-files", "-co", "--exclude-standard", "-z").split(b"\0")
    for raw in paths:
        if not raw:
            continue
        relative = raw.decode("utf-8", "strict")
        source = ROOT / relative
        target = snapshot / relative
        if not source.exists() and not source.is_symlink():
            if target.exists() or target.is_symlink():
                target.unlink()
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        if source.is_symlink():
            target.unlink(missing_ok=True)
            target.symlink_to(os.readlink(source))
        elif source.is_file():
            shutil.copy2(source, target, follow_symlinks=False)
        else:
            raise RestructureError(
                f"prospective verification cannot copy path type: {relative}"
            )


def verify_prospective_repository(operations: list[dict[str, Any]]) -> None:
    with tempfile.TemporaryDirectory(prefix="plan-restructure-prospective-") as raw:
        snapshot = Path(raw) / "repository"
        completed = git_result("-c", "core.hooksPath=" + os.devnull,
                               "clone", "-q", "--shared", str(ROOT.resolve()), str(snapshot))
        if completed.returncode != 0:
            raise RestructureError(
                completed.stderr.decode("utf-8", "replace").strip()
                or "could not create prospective repository"
            )
        overlay_current_worktree(snapshot)
        for operation in operations:
            target = snapshot / operation["path"]
            if operation["target_content"] is None:
                if target.exists() or target.is_symlink():
                    target.unlink()
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(operation["target_content"], encoding="utf-8")
            os.chmod(target, operation["target_mode"], follow_symlinks=False)
        verified = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "--verify"],
            cwd=snapshot,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if verified.returncode != 0:
            raise RestructureError(
                "prospective repository verification failed: "
                + (verified.stderr.strip() or verified.stdout.strip())
            )


def git_mutation_lock_paths() -> list[Path]:
    index = git_local_path("index")
    symbolic = git_result("symbolic-ref", "-q", "HEAD")
    head_target = (
        git_local_path(symbolic.stdout.decode().strip())
        if symbolic.returncode == 0 and symbolic.stdout.strip()
        else git_local_path("HEAD")
    )
    return [
        Path(str(index) + ".lock"),
        Path(str(head_target) + ".lock"),
    ]


@contextmanager
def hold_git_mutation_locks(
    identity: str,
    *,
    allow_existing_owned: bool,
) -> Any:
    lock_paths = git_mutation_lock_paths()
    owned: list[Path] = []
    encoded = (identity + "\n").encode("utf-8")
    try:
        for path in lock_paths:
            path.parent.mkdir(parents=True, exist_ok=True)
            reject_filesystem_symlinks(path, include_target=False)
            try:
                descriptor = os.open(
                    path,
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | os.O_CLOEXEC
                    | os.O_NOFOLLOW,
                    0o600,
                )
            except FileExistsError:
                if (
                    not allow_existing_owned
                    or read_regular_file(path, str(path), mode_0600=True)
                    != encoded
                ):
                    raise RestructureError(
                        f"Git mutation lock is already held: {path}"
                    )
            else:
                try:
                    os.write(descriptor, encoded)
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
                fsync_directory(path.parent)
            owned.append(path)
        yield
    finally:
        for path in reversed(owned):
            if path.exists():
                if read_regular_file(path, str(path), mode_0600=True) != encoded:
                    raise RestructureError(
                        f"Git mutation lock identity changed: {path}"
                    )
                path.unlink()
                fsync_directory(path.parent)


def journal_directory() -> Path:
    return git_local_path("project-agent-workflow/restructure-journals")


def journal_file(journal_identity: str) -> Path:
    return journal_directory() / f"{journal_identity[7:39]}.json"


def canonical_journal_identity(payload: dict[str, Any]) -> str:
    identity = {
        "schema_version": payload["schema_version"],
        "transaction_id": payload["transaction_id"],
        "source_head": payload["source_head"],
        "specification_digest": payload["specification_digest"],
        "operation": payload["operation"],
        "operations": payload["operations"],
        "created_directories": payload["created_directories"],
        "dirty_product_snapshot": payload["dirty_product_snapshot"],
        "historical_contract_snapshot": payload[
            "historical_contract_snapshot"
        ],
        "result_path": payload["result_path"],
    }
    if payload["schema_version"] >= 3:
        identity["successor_id_reservations"] = payload[
            "successor_id_reservations"
        ]
    return canonical_digest(identity)


def require_recoverable_journal(payload: dict[str, Any], *, reserve_replacements: bool = False) -> None:
    bounded = payload
    if reserve_replacements:
        # Native stat device/inode identifiers fit unsigned 64 bits on supported runtimes.
        # Reserve both identities before any product write, not only the initial nulls.
        maximum_identity = {"device": (1 << 64) - 1, "inode": (1 << 64) - 1,
                            "mode": 0o777, "link_count": 1, "digest": "sha256:" + "f" * 64}
        bounded = dict(payload, phase=max(JOURNAL_PHASES, key=len),
                       next_operation=len(payload["operations"]),
                       replacement_identities=[dict.fromkeys(REPLACEMENT_IDENTITY_KEYS, maximum_identity)
                                               for _operation in payload["operations"]])
    size = 1  # Final newline is part of every emitted journal.
    encoder = json.JSONEncoder(ensure_ascii=False, sort_keys=True, indent=2)
    for part in encoder.iterencode(bounded):
        size += len(part.encode("utf-8"))
        if size > MAX_REPAIR_JOURNAL_BYTES:
            raise RestructureError("transaction journal cannot remain within its recovery bound")


def write_new_journal(path: Path, payload: dict[str, Any]) -> None:
    require_recoverable_journal(payload, reserve_replacements=True)
    ensure_directories(path.parent)
    reject_filesystem_symlinks(path, include_target=False)
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
        0o600,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, sort_keys=True, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        fsync_directory(path.parent)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def update_journal(path: Path, payload: dict[str, Any], phase: str, next_operation: int) -> None:
    if phase not in JOURNAL_PHASES:
        raise RestructureError(f"unknown transaction phase: {phase}")
    current_phase = payload["phase"]
    if phase not in JOURNAL_TRANSITIONS.get(current_phase, set()):
        raise RestructureError(
            f"invalid transaction phase transition: {current_phase} -> {phase}"
        )
    if (
        phase == current_phase
        and phase in {"applying", "rolling_back", "replaying", "verifying"}
        and next_operation < payload["next_operation"]
    ):
        raise RestructureError("transaction progress cannot move backward")
    payload["phase"] = phase
    payload["next_operation"] = next_operation
    validate_journal_phase_state(payload)
    require_recoverable_journal(payload)
    atomic_replace_text(
        path,
        json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        0o600,
    )


def load_journal(
    path: Path,
    journal_identity: str,
    *,
    expected_source_head: str | None = None,
) -> dict[str, Any]:
    expected = journal_file(journal_identity)
    if path.absolute() != expected.absolute():
        raise RestructureError("recovery journal identity does not match its Git-local path")
    reject_filesystem_symlinks(path, include_target=True)
    try:
        payload = json.loads(
            read_regular_file(path, "transaction journal", mode_0600=True, max_bytes=MAX_REPAIR_JOURNAL_BYTES)
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RestructureError("transaction journal is invalid JSON") from exc
    journal_fields = {
        "schema_version",
        "journal_identity",
        "transaction_id",
        "source_head",
        "specification_digest",
        "operation",
        "phase",
        "next_operation",
        "operations",
        "created_directories",
        "dirty_product_snapshot",
        "historical_contract_snapshot",
        "result_path",
        "replacement_identities",
    }
    if payload.get("schema_version") == 3:
        journal_fields.add("successor_id_reservations")
    exact_object(
        payload,
        journal_fields,
        "transaction journal",
    )
    if (
        payload["schema_version"] not in SUPPORTED_JOURNAL_SCHEMA_VERSIONS
        or payload["journal_identity"] != journal_identity
        or canonical_journal_identity(payload) != journal_identity
        or payload["phase"] not in JOURNAL_PHASES
        or payload["source_head"]
        != (current_head() if expected_source_head is None else expected_source_head)
    ):
        raise RestructureError("transaction journal identity or source HEAD is stale")
    if (
        not isinstance(payload["next_operation"], int)
        or isinstance(payload["next_operation"], bool)
        or payload["next_operation"] < 0
        or not isinstance(payload["operations"], list)
        or payload["next_operation"] > len(payload["operations"])
        or not isinstance(payload["created_directories"], list)
        or not isinstance(payload["dirty_product_snapshot"], list)
        or not isinstance(payload["historical_contract_snapshot"], list)
    ):
        raise RestructureError("transaction journal progress is invalid")
    if payload["schema_version"] == 3:
        reservations = payload["successor_id_reservations"]
        if not isinstance(reservations, list):
            raise RestructureError(
                "transaction successor reservations are invalid"
            )
        destination_paths = {
            operation["path"]
            for operation in payload["operations"]
            if isinstance(operation, dict)
            and operation.get("role") == "destination"
            and isinstance(operation.get("path"), str)
        }
        identities: set[tuple[str, str]] = set()
        for index, raw in enumerate(reservations):
            if not isinstance(raw, dict) or set(raw) != {
                "id",
                "path",
                "input_digest",
            }:
                raise RestructureError(
                    f"transaction successor reservation {index} is invalid"
                )
            plan_id = raw["id"]
            relative_path = raw["path"]
            input_digest = raw["input_digest"]
            identity = (plan_id, relative_path)
            if (
                not isinstance(plan_id, str)
                or not re.fullmatch(r"[0-9]{3}", plan_id)
                or not isinstance(relative_path, str)
                or Path(relative_path).name[:3] != plan_id
                or relative_path not in destination_paths
                or not isinstance(input_digest, str)
                or not SHA_RE.fullmatch(input_digest)
                or identity in identities
            ):
                raise RestructureError(
                    f"transaction successor reservation {index} is invalid"
                )
            identities.add(identity)
    dirty_paths: list[str] = []
    for index, entry in enumerate(payload["dirty_product_snapshot"]):
        if (
            not isinstance(entry, dict)
            or set(entry)
            != {"path", "status_digest", "index_digest", "file"}
            or not isinstance(entry["path"], str)
            or not isinstance(entry["status_digest"], str)
            or not SHA_RE.fullmatch(entry["status_digest"])
            or not isinstance(entry["index_digest"], str)
            or not SHA_RE.fullmatch(entry["index_digest"])
            or not isinstance(entry["file"], dict)
        ):
            raise RestructureError(
                f"transaction dirty snapshot {index} is invalid"
            )
        dirty_paths.append(entry["path"])
    if dirty_paths != sorted(set(dirty_paths)):
        raise RestructureError("transaction dirty snapshot paths are invalid")
    historical_paths: list[str] = []
    for index, entry in enumerate(payload["historical_contract_snapshot"]):
        if (
            not isinstance(entry, dict)
            or set(entry)
            != {
                "path",
                "content_digest",
                "committed_digest",
                "mode",
                "device",
                "inode",
                "link_count",
            }
            or not isinstance(entry["path"], str)
            or not isinstance(entry["content_digest"], str)
            or not SHA_RE.fullmatch(entry["content_digest"])
            or (
                entry["committed_digest"] is not None
                and (
                    not isinstance(entry["committed_digest"], str)
                    or not SHA_RE.fullmatch(entry["committed_digest"])
                )
            )
            or any(
                isinstance(entry[field], bool)
                or not isinstance(entry[field], int)
                for field in ("mode", "device", "inode", "link_count")
            )
        ):
            raise RestructureError(
                f"transaction historical snapshot {index} is invalid"
            )
        historical_paths.append(entry["path"])
    if historical_paths != sorted(set(historical_paths)):
        raise RestructureError(
            "transaction historical snapshot paths are invalid"
        )
    seen: set[str] = set()
    for index, operation in enumerate(payload["operations"]):
        exact_object(
            operation,
            {
                "path",
                "role",
                "original_content",
                "original_digest",
                "original_mode",
                "target_content",
                "target_digest",
                "target_mode",
                "temporary_path",
            },
            f"transaction operation {index}",
        )
        path_value = operation["path"]
        if (
            not isinstance(path_value, str)
            or path_value in seen
            or PurePosixPath(path_value).is_absolute()
            or any(
                part in {"", ".", ".."}
                for part in PurePosixPath(path_value).parts
            )
        ):
            raise RestructureError("transaction journal path is invalid")
        seen.add(path_value)
        for prefix in ("original", "target"):
            content = operation[f"{prefix}_content"]
            digest_value = operation[f"{prefix}_digest"]
            if content is None:
                if digest_value is not None:
                    raise RestructureError("transaction journal digest is invalid")
            elif (
                not isinstance(content, str)
                or digest_value != sha256(content.encode("utf-8"))
            ):
                raise RestructureError("transaction journal content digest mismatch")
        if not isinstance(operation["target_mode"], int):
            raise RestructureError("transaction journal mode is invalid")
        if (
            isinstance(operation["target_mode"], bool)
            or not 0 <= operation["target_mode"] <= 0o777
            or operation["target_mode"] & 0o002
        ):
            raise RestructureError("transaction journal mode is invalid")
    if not isinstance(payload["replacement_identities"], list) or len(
        payload["replacement_identities"]
    ) != len(payload["operations"]):
        raise RestructureError("transaction replacement identities are invalid")
    for index, entry in enumerate(payload["replacement_identities"]):
        if not isinstance(entry, dict) or set(entry) != REPLACEMENT_IDENTITY_KEYS:
            raise RestructureError(
                f"transaction replacement identity {index} is invalid"
            )
        for key in sorted(REPLACEMENT_IDENTITY_KEYS):
            if entry[key] is not None:
                validate_identity_record(
                    entry[key],
                    f"transaction replacement {key} {index}",
                )
    validate_journal_phase_state(payload)
    return payload


def operation_current_digest(operation: dict[str, Any]) -> str | None:
    content, _ = file_snapshot(operation["path"])
    return sha256(content.encode("utf-8")) if content is not None else None


def file_identity(path: Path, label: str, *, expected_mode: int | None = None) -> dict[str, Any]:
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise RestructureError(f"{label} must be one unlinked regular file")
        mode = stat.S_IMODE(metadata.st_mode)
        if expected_mode is not None and mode != expected_mode:
            raise RestructureError(f"{label} does not carry its bound target mode")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(descriptor, 65_536)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        os.close(descriptor)
    return {
        "device": metadata.st_dev,
        "inode": metadata.st_ino,
        "mode": mode,
        "link_count": metadata.st_nlink,
        "digest": sha256(b"".join(chunks)),
    }


def optional_file_identity(path: Path, label: str) -> dict[str, Any] | None:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if path.is_symlink():
            raise RestructureError(f"symlink target is not allowed: {label}") from None
        return None
    except OSError as exc:
        raise RestructureError(f"{label} is not a readable regular file") from exc
    os.close(descriptor)
    return file_identity(path, label)


def current_file_identity(relative: str, label: str) -> dict[str, Any] | None:
    reject_symlink_ancestors(relative, include_target=True)
    return optional_file_identity(ROOT / relative, label)


def validate_identity_record(value: Any, label: str) -> None:
    if not isinstance(value, dict) or set(value) != IDENTITY_KEYS:
        raise RestructureError(f"{label} identity record is invalid")
    if (
        not isinstance(value["digest"], str)
        or not SHA_RE.fullmatch(value["digest"])
        or any(
            isinstance(value[field], bool) or not isinstance(value[field], int)
            for field in ("device", "inode", "mode", "link_count")
        )
        or value["link_count"] != 1
        or not 0 <= value["mode"] <= 0o777
        or value["mode"] & 0o002
    ):
        raise RestructureError(f"{label} identity record is invalid")


def require_identity_match(
    observed: dict[str, Any] | None,
    expected: dict[str, Any] | None,
    label: str,
) -> None:
    if expected is None:
        raise RestructureError(f"{label} identity is missing")
    if observed is None:
        raise RestructureError(f"{label} identity is absent from disk")
    if observed != expected:
        raise RestructureError(f"{label} identity was externally replaced")


def operation_replaces_content(operation: dict[str, Any]) -> bool:
    return (
        operation["target_content"] is not None
        and operation["original_digest"] != operation["target_digest"]
    )


def require_known_operation_state(
    operation: dict[str, Any],
    identity: dict[str, Any],
) -> None:
    current = operation_current_digest(operation)
    if current not in {
        operation["original_digest"],
        operation["target_digest"],
    }:
        raise RestructureError(
            f"transaction path has ambiguous content: {operation['path']}"
        )
    temporary = ROOT / operation["temporary_path"]
    if temporary.exists() or temporary.is_symlink():
        temporary_bytes = read_regular_file(
            temporary,
            operation["temporary_path"],
        )
        if (
            operation["target_digest"] is None
            or sha256(temporary_bytes) != operation["target_digest"]
        ):
            raise RestructureError(
                f"transaction temporary file is stale: {operation['temporary_path']}"
            )
        if identity["temporary"] is not None:
            require_identity_match(
                file_identity(temporary, operation["temporary_path"]),
                identity["temporary"],
                f"transaction temporary file {operation['temporary_path']}",
            )


def operation_temporary_digest(operation: dict[str, Any]) -> str | None:
    temporary = ROOT / operation["temporary_path"]
    if not temporary.exists() and not temporary.is_symlink():
        return None
    return sha256(read_regular_file(temporary, operation["temporary_path"]))


def validate_operation_identity_state(
    operation: dict[str, Any],
    identity: dict[str, Any],
    phase: str,
    index: int,
    next_operation: int,
    total: int,
    current: str | None,
) -> None:
    label = operation["path"]
    replaces = operation_replaces_content(operation)
    temporary_path = ROOT / operation["temporary_path"]
    observed_temporary = optional_file_identity(
        temporary_path,
        operation["temporary_path"],
    )
    if observed_temporary is not None and identity["temporary"] is not None:
        require_identity_match(
            observed_temporary,
            identity["temporary"],
            f"transaction temporary file {operation['temporary_path']}",
        )
    if phase == "temps_prepared" and operation["target_content"] is not None:
        require_identity_match(
            observed_temporary,
            identity["temporary"],
            f"transaction temporary file {operation['temporary_path']}",
        )
    applied_phases = {"commit_point", "replaying", "verifying", "complete"}
    if replaces and (
        phase in applied_phases
        or (phase == "applying" and index < next_operation)
        or (
            phase == "applying"
            and index == next_operation
            and current == operation["target_digest"]
        )
    ):
        require_identity_match(
            current_file_identity(label, f"transaction target {label}"),
            identity["temporary"],
            f"transaction target {label}",
        )
    if phase == "rolled_back":
        restored_from = 0
    elif phase == "rolling_back":
        restored_from = total - next_operation
    else:
        if identity["restored"] is not None:
            raise RestructureError(
                f"transaction target {label} records an impossible restoration identity"
            )
        return
    if index < restored_from:
        return
    if operation["original_content"] is None:
        if identity["restored"] is not None:
            raise RestructureError(
                f"transaction target {label} records an impossible restoration identity"
            )
        return
    require_identity_match(
        current_file_identity(label, f"restored transaction target {label}"),
        identity["restored"],
        f"restored transaction target {label}",
    )


def validate_journal_phase_state(payload: dict[str, Any]) -> None:
    phase = payload["phase"]
    next_operation = payload["next_operation"]
    operations = payload["operations"]
    if phase in {"prepared", "temps_prepared", "rolled_back"} and next_operation != 0:
        raise RestructureError("transaction phase has invalid progress")
    if phase in {"commit_point", "verifying", "complete"} and next_operation != len(
        operations
    ):
        raise RestructureError("post-commit transaction phase is incomplete")
    for index, operation in enumerate(operations):
        current = operation_current_digest(operation)
        temporary = operation_temporary_digest(operation)
        original = operation["original_digest"]
        target = operation["target_digest"]
        identity = payload["replacement_identities"][index]
        validate_operation_identity_state(
            operation,
            identity,
            phase,
            index,
            next_operation,
            len(operations),
            current,
        )
        if phase == "prepared":
            if current != original or temporary not in {None, target}:
                raise RestructureError("prepared transaction state is inconsistent")
        elif phase == "temps_prepared":
            expected_temporary = target if target is not None else None
            if current != original or temporary != expected_temporary:
                raise RestructureError(
                    "prepared temporary transaction state is inconsistent"
                )
        elif phase == "applying":
            if index < next_operation:
                if current != target:
                    raise RestructureError(
                        "applying transaction progress is inconsistent"
                    )
            elif index > next_operation:
                if current != original:
                    raise RestructureError(
                        "applying transaction progress is inconsistent"
                    )
            else:
                if current not in {original, target}:
                    raise RestructureError(
                        "applying transaction content is inconsistent"
                    )
            expected_temporary = target if current == original and target is not None else None
            if temporary != expected_temporary:
                raise RestructureError(
                    "applying transaction temporary state is inconsistent"
                )
        elif phase == "rolling_back":
            restored_from = len(operations) - next_operation
            if index >= restored_from:
                if current != original or temporary is not None:
                    raise RestructureError(
                        "rolling-back transaction progress is inconsistent"
                    )
            else:
                if current not in {original, target}:
                    raise RestructureError(
                        "rolling-back transaction content is inconsistent"
                    )
                allowed_temporaries = (
                    {None, target}
                    if current == original and target is not None
                    else {None}
                )
                if temporary not in allowed_temporaries:
                    raise RestructureError(
                        "rolling-back transaction temporary state is inconsistent"
                    )
        elif phase in {"commit_point", "replaying", "verifying", "complete"}:
            if current != target or temporary is not None:
                raise RestructureError("post-commit transaction state is inconsistent")
        elif phase == "rolled_back":
            if current != original or temporary is not None:
                raise RestructureError("rolled-back transaction state is inconsistent")


def remove_operation_temporary(
    operation: dict[str, Any],
    identity: dict[str, Any],
) -> None:
    temporary = ROOT / operation["temporary_path"]
    if temporary.exists() or temporary.is_symlink():
        read_regular_file(temporary, operation["temporary_path"])
        temporary.unlink()
        fsync_directory(temporary.parent)


def prepare_operation_temporary(
    operation: dict[str, Any],
    identity: dict[str, Any],
) -> None:
    target = operation["target_content"]
    if target is None:
        identity["temporary"] = None
        return
    temporary = ROOT / operation["temporary_path"]
    ensure_directories(temporary.parent)
    reject_symlink_ancestors(operation["temporary_path"], include_target=False)
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
        operation["target_mode"],
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), operation["target_mode"])
            handle.write(target)
            handle.flush()
            os.fsync(handle.fileno())
        fsync_directory(temporary.parent)
        identity["temporary"] = file_identity(
            temporary,
            operation["temporary_path"],
            expected_mode=operation["target_mode"],
        )
        if identity["temporary"]["digest"] != operation["target_digest"]:
            raise RestructureError(
                f"transaction temporary file is stale: {operation['temporary_path']}"
            )
    except BaseException:
        identity["temporary"] = None
        temporary.unlink(missing_ok=True)
        raise


def apply_operation(
    operation: dict[str, Any],
    identity: dict[str, Any],
) -> None:
    relative = operation["path"]
    target = ROOT / relative
    require_known_operation_state(operation, identity)
    if operation["target_content"] is None:
        if target.exists():
            read_regular_file(target, relative)
            target.unlink()
            fsync_directory(target.parent)
        return
    temporary = ROOT / operation["temporary_path"]
    if operation_current_digest(operation) == operation["target_digest"]:
        if operation_replaces_content(operation):
            require_identity_match(
                current_file_identity(relative, f"transaction target {relative}"),
                identity["temporary"],
                f"transaction target {relative}",
            )
        remove_operation_temporary(operation, identity)
        return
    if not temporary.is_file():
        raise RestructureError(
            f"transaction temporary file is missing: {operation['temporary_path']}"
        )
    require_identity_match(
        file_identity(temporary, operation["temporary_path"]),
        identity["temporary"],
        f"transaction temporary file {operation['temporary_path']}",
    )
    os.replace(temporary, target)
    os.chmod(target, operation["target_mode"], follow_symlinks=False)
    fsync_directory(target.parent)
    require_identity_match(
        current_file_identity(relative, f"transaction target {relative}"),
        identity["temporary"],
        f"transaction target {relative}",
    )
    identity["restored"] = None


def restore_operation(
    operation: dict[str, Any],
    identity: dict[str, Any],
) -> None:
    require_known_operation_state(operation, identity)
    target = ROOT / operation["path"]
    if operation["original_content"] is None:
        if target.exists():
            read_regular_file(target, operation["path"])
            target.unlink()
            fsync_directory(target.parent)
        identity["restored"] = None
    else:
        mode = operation["original_mode"] or 0o644
        atomic_replace_text(
            target,
            operation["original_content"],
            mode,
        )
        identity["restored"] = file_identity(
            target,
            operation["path"],
            expected_mode=mode,
        )
        if identity["restored"]["digest"] != operation["original_digest"]:
            raise RestructureError(
                f"restored transaction target {operation['path']} identity is stale"
            )
    remove_operation_temporary(operation, identity)
    identity["temporary"] = None


def rollback_journal(
    path: Path,
    payload: dict[str, Any],
    *,
    crash_phase: str | None = None,
) -> None:
    if payload["phase"] != "rolling_back":
        update_journal(path, payload, "rolling_back", 0)
    start = payload["next_operation"]
    operations = payload["operations"]
    for progress in range(start, len(operations)):
        operation = operations[len(operations) - progress - 1]
        maybe_crash(crash_phase, f"rollback_before_operation_{progress + 1}")
        restore_operation(
            operation,
            payload["replacement_identities"][len(operations) - progress - 1],
        )
        update_journal(path, payload, "rolling_back", progress + 1)
        maybe_crash(crash_phase, f"rollback_after_operation_{progress + 1}")
    for relative in sorted(
        payload["created_directories"],
        key=lambda value: len(PurePosixPath(value).parts),
        reverse=True,
    ):
        directory = ROOT / relative
        try:
            directory.rmdir()
            fsync_directory(directory.parent)
        except OSError:
            pass
    maybe_crash(crash_phase, "rollback_after_directories")
    update_journal(path, payload, "rolled_back", 0)


def roll_forward_journal(
    path: Path,
    payload: dict[str, Any],
    *,
    crash_phase: str | None = None,
) -> None:
    if payload["phase"] == "commit_point":
        update_journal(path, payload, "replaying", 0)
    elif payload["phase"] != "replaying":
        raise RestructureError("roll-forward requires a post-commit replay phase")
    start = payload["next_operation"]
    for index in range(start, len(payload["operations"])):
        operation = payload["operations"][index]
        maybe_crash(crash_phase, f"replay_before_operation_{index + 1}")
        apply_operation(operation, payload["replacement_identities"][index])
        update_journal(path, payload, "replaying", index + 1)
        maybe_crash(crash_phase, f"replay_after_operation_{index + 1}")
    update_journal(path, payload, "verifying", len(payload["operations"]))
    maybe_crash(crash_phase, "replay_before_verify")
    verify_repository_contracts()
    update_journal(path, payload, "complete", len(payload["operations"]))


def maybe_crash(crash_phase: str | None, phase: str) -> None:
    if crash_phase == phase:
        raise SimulatedCrash(f"injected crash at {phase}")




def repair_journal_record(payload: dict[str, Any]) -> dict[str, Any] | None:
    """Recognize a newly appended typed tail, not a generic rebind or old prefix."""
    operations = payload.get("operations")
    if not isinstance(operations, list):
        raise RestructureError("recovery operations are not a list")
    found = []
    for operation in operations:
        if not isinstance(operation, dict):
            raise RestructureError("recovery operation is not an object")
        target = operation.get("target_content")
        if not isinstance(target, str):
            continue
        try:
            baseline = repair_json_object(target.encode(), "recovery baseline candidate")
        except RestructureError:
            if operation.get("role") == "rebind_baseline" or operation.get("path") == REBIND_BASELINE_PATH:
                raise
            continue
        records = baseline.get("records")
        if (not isinstance(records, list) or not records or not isinstance(records[-1], dict)
                or records[-1].get("kind") not in REPAIR_REBIND_KINDS):
            continue
        original = operation.get("original_content")
        before = {"schema_version": 1, "records": []} if original is None else repair_json_object(
            original.encode() if isinstance(original, str) else b"", "recovery baseline original")
        old = before.get("records")
        if isinstance(old, list) and records == old:
            continue
        if (operation.get("role") != "rebind_baseline" or operation.get("path") != REBIND_BASELINE_PATH
                or set(baseline) != {"schema_version", "records"} or baseline["schema_version"] != 1
                or set(before) != {"schema_version", "records"} or before["schema_version"] != 1
                or not isinstance(old, list) or len(records) != len(old) + 1 or records[:-1] != old):
            raise RestructureError("typed repair recovery has no unique append-only canonical baseline operation")
        record = records[-1]
        if (record.get("transaction_id") != payload.get("transaction_id")
                or record.get("record_digest") != canonical_digest({key: value for key, value in record.items()
                                                                        if key != "record_digest"})):
            raise RestructureError("typed repair recovery tail identity mismatch")
        validate_repair_evidence(record.get("repair_evidence"), "recovery source facts")
        found.append(record)
    if len(found) > 1:
        raise RestructureError("typed repair recovery has duplicate baseline operations")
    return found[0] if found else None


def repair_recovery_control(record: dict[str, Any]) -> str | None:
    """Select code before verification; never fall back after a controller refusal."""
    _actor_path, actor_record = repair_actor_record()
    published = run_git("rev-parse", "--verify", actor_record["source_ref"] + "^{commit}").decode().strip()
    _mode, raw_policy = repair_published_file(published, "docs/agent/delegation-policy.json")
    policy = repair_json_object(raw_policy, "published recovery policy")
    pin = policy.get("controller_adoption_commit")
    if not isinstance(pin, str) or not re.fullmatch(r"[0-9a-f]{40}", pin):
        raise RestructureError("typed repair recovery has no published adopted control")
    entrypoint = Path(__file__).absolute()
    try:
        relative = entrypoint.relative_to(ROOT.resolve()).as_posix()
    except ValueError as exc:
        raise RestructureError("typed repair recovery needs the actor's trusted entrypoint") from exc
    mode, adopted_entrypoint = repair_published_file(pin, relative)
    if (read_regular_file(entrypoint, "recovery entrypoint", max_bytes=MAX_REPAIR_JOURNAL_BYTES) == adopted_entrypoint
            and bool(entrypoint.stat().st_mode & 0o111) == (mode == b"100755")):
        return None
    evidence = record["repair_evidence"]
    if sha256(raw_policy) != evidence["source_policy_digest"] or evidence["source_custody_digest"] is None:
        raise RestructureError("unadopted repair recovery has no exact retained installation control")
    directory = _actor_path.parent
    selected = []
    entries = list(directory.glob("*.json"))
    if len(entries) > 512:
        raise RestructureError("retained recovery custody exceeds its bounded directory")
    for path in entries:
        if path.name.endswith(".journal.json"):
            continue
        try:
            candidate = repair_input_snapshot(path, "retained recovery custody", max_bytes=65536, private=True)["value"]
        except (OSError, UnicodeError, RestructureError):
            # Account-wide unrelated tasks can retire between enumeration and read.
            # Losing the matching source still fails the exact unique-digest gate below.
            continue
        # The stored custody fact uses C's existing default-ASCII canonical encoding.
        custody_digest = sha256(json.dumps(candidate, sort_keys=True, separators=(",", ":")).encode())
        if custody_digest != evidence["source_custody_digest"]:
            continue
        worktree = candidate.get("worktree_path")
        task = candidate.get("task")
        if (not isinstance(worktree, str) or not isinstance(task, dict) or task.get("kind") != "plan"
                or not Path(worktree).is_absolute() or str(Path(worktree)) != os.path.normpath(worktree)
                or run_git("-C", worktree, "rev-parse", "HEAD").decode().strip() != evidence["source_head"]):
            raise RestructureError("retained recovery custody no longer names the frozen source")
        selected.append(worktree)
    if len(selected) != 1:
        raise RestructureError("retained recovery control is missing or ambiguous")
    return selected[0]


def execute(spec_path: Path, *, fail_after_writes: int = 0, crash_phase: str | None = None) -> str:
    expected = repair_input_snapshot(spec_path, "restructure specification")
    specification = expected["value"]
    with ExitStack() as stack:
        context = None
        if specification.get("operation") in REPAIR_OPERATIONS:
            raw = repair_operation_spec(specification)
            context = stack.enter_context(repair_controller(raw["control_worktree"]))
        else:
            require_task_worktree("restructuring this plan")
        return _execute(spec_path, expected, repair_context=context,
                        fail_after_writes=fail_after_writes, crash_phase=crash_phase)


def recover_transaction(path: Path, journal_identity: str, *, crash_phase: str | None = None) -> str:
    if not isinstance(journal_identity, str) or not SHA_RE.fullmatch(journal_identity):
        raise RestructureError("recovery requires one exact journal identity")
    if path.absolute() != journal_file(journal_identity).absolute():
        raise RestructureError("recovery journal identity does not match its Git-local path")
    reject_filesystem_symlinks(path, include_target=True)
    expected = repair_input_snapshot(path, "transaction journal", max_bytes=MAX_REPAIR_JOURNAL_BYTES, private=True)
    payload = load_journal(path, journal_identity)
    require_repair_input_snapshot(path, expected, "transaction journal", max_bytes=MAX_REPAIR_JOURNAL_BYTES, private=True)
    record = repair_journal_record(payload)
    with ExitStack() as stack:
        if record is not None:
            stack.enter_context(repair_controller(repair_recovery_control(record)))
        else:
            require_task_worktree("recovering this restructuring")
        return _recover_transaction(path, journal_identity, expected, crash_phase=crash_phase)
def _execute(
    spec_path: Path,
    expected_input: dict[str, Any],
    *,
    repair_context: dict[str, Any] | None = None,
    fail_after_writes: int = 0,
    crash_phase: str | None = None,
) -> str:
    reject_symlink_ancestors(".agent-artifacts/plan-lifecycle.lock", include_target=True)
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    lock_descriptor = os.open(LOCK, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock_descriptor, "a", encoding="utf-8") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        require_repair_input_snapshot(spec_path, expected_input, "restructure specification")
        specification = expected_input["value"]
        state = validate_spec(specification, repair_context=repair_context)
        legacy_stopped_sources = {
            relative
            for relative, content in state["source_files"]
            if (
                state["operation"] == "single_reconstruct"
                and committed_file_bytes(relative) == content.encode("utf-8")
            )
        }
        repository_state = verify_repository_contracts(
            legacy_stopped_sources=legacy_stopped_sources,
            pending_reservations=state.get("pending_reservations"),
            pending_standing_adoption=state.get("pending_standing_adoption"),
        )
        apply_referrer_context_rebinds(state)
        project_companion_baseline(state, repository_state)
        operations, created_directories = build_transaction_operations(state)
        validate_prospective_plan_context_files(operations)
        verify_no_surviving_archived_context_references(state, operations)
        verify_prospective_repository(operations)
        payload = {
            "schema_version": JOURNAL_SCHEMA_VERSION,
            "journal_identity": "",
            "transaction_id": state["transaction_id"],
            "source_head": state["source_head"],
            "specification_digest": canonical_digest(specification),
            "operation": state["operation"],
            "phase": "prepared",
            "next_operation": 0,
            "operations": operations,
            "created_directories": created_directories,
            "dirty_product_snapshot": state[
                "expected_dirty_product_snapshot"
            ],
            "historical_contract_snapshot": state[
                "expected_historical_contract_snapshot"
            ],
            "result_path": state["result_path"],
            "successor_id_reservations": state.get(
                "successor_id_reservations",
                [],
            ),
            "replacement_identities": [
                {"temporary": None, "restored": None} for _ in operations
            ],
        }
        payload["journal_identity"] = canonical_journal_identity(payload)
        journal_path = journal_file(payload["journal_identity"])
        with hold_git_mutation_locks(
            payload["journal_identity"],
            allow_existing_owned=False,
        ):
            require_transaction_repository_state(
                state,
                operations,
                targets_written=False,
            )
            if journal_path.exists() or journal_path.is_symlink():
                raise RestructureError("transaction journal already exists")
            write_new_journal(journal_path, payload)
            try:
                mark_successor_id_reservations(
                    payload["successor_id_reservations"]
                )
                maybe_crash(crash_phase, "after_journal")
                for index, operation in enumerate(operations):
                    prepare_operation_temporary(
                        operation,
                        payload["replacement_identities"][index],
                    )
                update_journal(journal_path, payload, "temps_prepared", 0)
                maybe_crash(crash_phase, "after_temps")
                require_transaction_repository_state(
                    state,
                    operations,
                    targets_written=False,
                )
                destination_writes = 0
                for index, operation in enumerate(operations):
                    update_journal(journal_path, payload, "applying", index)
                    apply_operation(
                        operation,
                        payload["replacement_identities"][index],
                    )
                    if operation["role"] == "destination":
                        destination_writes += 1
                    if fail_after_writes and destination_writes == fail_after_writes:
                        raise OSError("injected transition write failure")
                    maybe_crash(crash_phase, f"after_operation_{index + 1}")
                require_transaction_repository_state(
                    state,
                    operations,
                    targets_written=True,
                )
                update_journal(
                    journal_path,
                    payload,
                    "commit_point",
                    len(operations),
                )
                maybe_crash(crash_phase, "after_commit_point")
                update_journal(
                    journal_path,
                    payload,
                    "verifying",
                    len(operations),
                )
                verify_repository_contracts()
                update_journal(
                    journal_path,
                    payload,
                    "complete",
                    len(operations),
                )
            except SimulatedCrash:
                raise
            except BaseException:
                if payload["phase"] in {"prepared", "temps_prepared", "applying"}:
                    try:
                        rollback_journal(journal_path, payload)
                    finally:
                        release_successor_id_reservations(
                            payload["successor_id_reservations"]
                        )
                raise
    return state["result_path"]


def _recover_transaction(
    path: Path,
    journal_identity: str,
    expected_input: dict[str, Any],
    *,
    crash_phase: str | None = None,
) -> str:
    reject_symlink_ancestors(".agent-artifacts/plan-lifecycle.lock", include_target=True)
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    lock_descriptor = os.open(
        LOCK,
        os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW,
        0o600,
    )
    with os.fdopen(lock_descriptor, "a", encoding="utf-8") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        with hold_git_mutation_locks(
            journal_identity,
            allow_existing_owned=True,
        ):
            require_repair_input_snapshot(path, expected_input, "transaction journal",
                                          max_bytes=MAX_REPAIR_JOURNAL_BYTES, private=True)
            payload = load_journal(path, journal_identity)
            if dirty_product_snapshot(
                [entry["path"] for entry in payload["dirty_product_snapshot"]]
            ) != payload["dirty_product_snapshot"]:
                raise RestructureError(
                    "dirty product candidates changed before recovery"
                )
            require_historical_contract_snapshot(
                payload["historical_contract_snapshot"],
                mutable_paths={
                    operation["path"]
                    for operation in payload["operations"]
                    if operation["path"] == "docs/plan/replanned.md"
                },
            )
            for index, operation in enumerate(payload["operations"]):
                require_known_operation_state(
                    operation,
                    payload["replacement_identities"][index],
                )
            if payload["phase"] in {
                "prepared",
                "temps_prepared",
                "applying",
                "rolling_back",
            }:
                try:
                    rollback_journal(
                        path,
                        payload,
                        crash_phase=crash_phase,
                    )
                finally:
                    if payload["phase"] == "rolled_back":
                        release_successor_id_reservations(
                            payload.get("successor_id_reservations", [])
                        )
            elif payload["phase"] in {"commit_point", "replaying"}:
                roll_forward_journal(
                    path,
                    payload,
                    crash_phase=crash_phase,
                )
            elif payload["phase"] == "verifying":
                maybe_crash(crash_phase, "replay_before_verify")
                verify_repository_contracts()
                update_journal(
                    path,
                    payload,
                    "complete",
                    len(payload["operations"]),
                )
            elif payload["phase"] == "complete":
                verify_repository_contracts()
            elif payload["phase"] == "rolled_back":
                release_successor_id_reservations(
                    payload.get("successor_id_reservations", [])
                )
            else:
                raise RestructureError("transaction journal phase is unknown")
    return payload["result_path"]


def declared_reserved_plan_ids(
    manifest: dict[str, str | list[str]], own_id: str, label: str
) -> list[str]:
    value = manifest.get("reserved_plan_ids")
    if value is None:
        return []
    if not isinstance(value, list) or not value:
        raise RestructureError(f"{label} declares a malformed reserved plan id list")
    for entry in value:
        if PLAN_ID_RE.fullmatch(entry) is None:
            raise RestructureError(
                f"{label} declares a malformed reserved plan id: {entry}"
            )
    if len(set(value)) != len(value):
        raise RestructureError(f"{label} declares a duplicate reserved plan id")
    if value != sorted(value):
        raise RestructureError(f"{label} declares reserved plan ids out of order")
    if own_id in value:
        raise RestructureError(f"{label} reserves its own plan id")
    return value


def declared_reserved_by(manifest: dict[str, str | list[str]], label: str) -> str:
    value = manifest.get("reserved_by")
    if value is None:
        return ""
    if not isinstance(value, str) or PLAN_ID_RE.fullmatch(value) is None:
        raise RestructureError(f"{label} declares a malformed reserved_by plan id")
    return value


def live_plan_records() -> list[tuple[str, str, dict[str, str | list[str]]]]:
    records: list[tuple[str, str, dict[str, str | list[str]]]] = []
    if ACTIVE_INDEX.is_file():
        for plan_id, path, _status in active_rows(
            read_active_index(ACTIVE_INDEX)
        ):
            target = ROOT / path
            if not target.is_file():
                raise RestructureError(f"missing active plan: {path}")
            records.append(
                (plan_id, path, parse_manifest(target.read_text(encoding="utf-8")))
            )
    for location in ("docs/plan/backlog", "docs/plan/shelved"):
        directory = ROOT / location
        if not directory.is_dir():
            continue
        for entry in sorted(directory.glob("**/[0-9][0-9][0-9]-*.md")):
            records.append(
                (
                    entry.name[:3],
                    str(entry.relative_to(ROOT)),
                    parse_manifest(entry.read_text(encoding="utf-8")),
                )
            )
    return records


def live_plan_id_reservations() -> dict[str, tuple[str, str]]:
    reservations: dict[str, tuple[str, str]] = {}
    for plan_id, path, manifest in live_plan_records():
        for reserved in declared_reserved_plan_ids(
            manifest, plan_id, f"live plan {path}"
        ):
            claimed = reservations.get(reserved)
            if claimed is not None:
                raise RestructureError(
                    f"plan id {reserved} is reserved by two live plans: "
                    f"{claimed[1]} and {path}"
                )
            reservations[reserved] = (plan_id, path)
    return reservations


def validate_created_plan_id_reservations(
    created: list[tuple[str, str, dict[str, str | list[str]]]],
) -> None:
    reservations = live_plan_id_reservations()
    for plan_id, path, manifest in created:
        declared = declared_reserved_by(manifest, f"created plan {path}")
        reservation = reservations.get(plan_id)
        if reservation is None:
            continue
        if declared != reservation[0]:
            raise RestructureError(
                f"created plan {path} uses plan id {plan_id} reserved by "
                f"{reservation[1]}"
            )


def validate_repository_plan_id_reservations() -> None:
    reservations = live_plan_id_reservations()
    for base in PLAN_FILE_BASES:
        directory = ROOT / base
        if not directory.is_dir():
            continue
        for entry in sorted(directory.glob("**/[0-9][0-9][0-9]-*.md")):
            relative = str(entry.relative_to(ROOT))
            manifest = parse_manifest(entry.read_text(encoding="utf-8"))
            declared = declared_reserved_by(manifest, f"plan {relative}")
            reservation = reservations.get(entry.name[:3])
            if reservation is not None and declared != reservation[0]:
                raise RestructureError(
                    f"plan {relative} uses plan id {entry.name[:3]} reserved by "
                    f"{reservation[1]}"
                )


def archived_plan_locations(plan_id: str, basename: str) -> list[str]:
    candidates = [
        path
        for row_id, path in checked_rows()
        if row_id == plan_id and Path(path).name == basename
    ]
    if REPLANNED_INDEX.is_file():
        candidates += [
            path
            for row_id, path, _contract in replanned_rows(
                REPLANNED_INDEX.read_text(encoding="utf-8")
            )
            if row_id == plan_id and Path(path).name == basename
        ]
    return [path for path in candidates if (ROOT / path).is_file()]


def validate_plan_context_files(
    path: str,
    manifest: dict[str, str | list[str]],
    *,
    additional_paths: frozenset[str] = frozenset(),
) -> None:
    for entry in items(manifest, "context_files"):
        if entry == "none":
            continue
        posix = PurePosixPath(entry)
        if posix.is_absolute() or any(part in {"", ".", ".."} for part in posix.parts):
            raise RestructureError(
                f"active plan {path} context file is not repository relative: {entry}"
            )
        reject_symlink_ancestors(entry, include_target=True)
        if entry in additional_paths or (ROOT / entry).is_file():
            continue
        active_match = PLAN_PATH_RE.fullmatch(entry)
        if active_match is not None and archived_plan_locations(
            active_match.group(1), Path(entry).name
        ):
            raise RestructureError(
                f"active plan {path} context file names the archived former active "
                f"path: {entry}"
            )
        raise RestructureError(
            f"active plan {path} context file does not resolve: {entry}"
        )


def validate_prospective_plan_context_files(
    operations: list[dict[str, Any]],
) -> None:
    written = frozenset(
        operation["path"]
        for operation in operations
        if operation["target_content"] is not None
    )
    for operation in operations:
        if operation["target_content"] is None:
            continue
        if PLAN_PATH_RE.fullmatch(operation["path"]) is None:
            continue
        validate_plan_context_files(
            operation["path"],
            parse_manifest(operation["target_content"]),
            additional_paths=written,
        )


def validate_active_plan_context_files() -> None:
    if not ACTIVE_INDEX.is_file():
        return
    for _plan_id, path, _status in active_rows(read_active_index(ACTIVE_INDEX)):
        target = ROOT / path
        if not target.is_file():
            raise RestructureError(f"missing active plan: {path}")
        validate_plan_context_files(
            path, parse_manifest(target.read_text(encoding="utf-8"))
        )


def validate_live_plan_archived_context_references() -> None:
    """Reject every live plan entry that still names an archived former active path.

    ``validate_active_plan_context_files`` reads only the plans listed in
    ``docs/plan/plan.md``, so a backlog resident would keep such an entry until it
    is promoted. Both the archiving restructuring transaction and
    ``scripts/finalize-active-plan.sh`` rebind these entries as they archive, so a
    surviving entry is unrepaired drift rather than a lifecycle window.
    """
    for _plan_id, path, manifest in live_plan_records():
        for entry in items(manifest, "context_files"):
            match = PLAN_PATH_RE.fullmatch(entry)
            if match is None or (ROOT / entry).is_file():
                continue
            if archived_plan_locations(match.group(1), Path(entry).name):
                raise RestructureError(
                    f"live plan {path} context file names the archived former active "
                    f"path: {entry}"
                )


LIVE_PLAN_REFERENCE_FIELDS = ("context_files", "integration_gates")


def validate_live_plan_reference_targets() -> None:
    """Refuse a plan still to be executed when it names a plan path with no file behind it.

    Only `context_files` and `integration_gates` are scanned. A path a plan
    declares it will write, and a path quoted inside evidence prose, name work
    that does not exist yet by design. `predecessor_plans` is left to the active
    predecessor rules, which already resolve an active predecessor against
    `docs/plan/plan.md` and the checked index and would contradict a plain
    file-existence test.

    An archive under checked, replanned or shelved records the paths that were
    true when it was written, so it is excluded. A plan in active or backlog is
    still going to be executed, and a reference it carries has to resolve before
    that execution can start.
    """

    for _plan_id, path, manifest in live_plan_records():
        if path.startswith("docs/plan/shelved/"):
            continue
        for field in LIVE_PLAN_REFERENCE_FIELDS:
            for entry in items(manifest, field):
                if not entry.startswith("docs/plan/") or not entry.endswith(".md"):
                    continue
                if (ROOT / entry).is_file():
                    continue
                raise RestructureError(
                    f"live plan {path} {field} names a plan path that does not "
                    f"exist: {entry}"
                )


def rewrite_context_file_entries(
    content: str,
    replacements: dict[str, str],
    label: str,
) -> str:
    body_offset = manifest_body_offset(content)
    prefix = content[:body_offset]
    ranges = [
        (start, end)
        for key, start, end in manifest_field_ranges(prefix)
        if key == "context_files"
    ]
    if len(ranges) != 1:
        raise RestructureError(f"{label} must have exactly one context_files field")
    start, end = ranges[0]
    rewritten_lines: list[str] = []
    applied = 0
    for line in prefix[start:end].splitlines(keepends=True):
        stripped = line.strip()
        if stripped.startswith("- "):
            entry = stripped[2:].strip()
            target = replacements.get(entry)
            if target is not None:
                indent = line[: len(line) - len(line.lstrip())]
                ending = line[len(line.rstrip("\r\n")) :]
                rewritten_lines.append(f"{indent}- {target}{ending}")
                applied += 1
                continue
        rewritten_lines.append(line)
    if applied == 0:
        raise RestructureError(f"{label} has no context entry to rebind")
    return prefix[:start] + "".join(rewritten_lines) + prefix[end:] + content[body_offset:]


def context_archive_relocation(entry: str) -> str | None:
    """Return the one archive path that an entry's former active path now names.

    An entry qualifies only when it is an active plan path, no file exists at that
    path, and exactly one checked or replanned archive carries the same plan id and
    file name. Anything else has no single unambiguous target and is left alone.
    """
    match = PLAN_PATH_RE.fullmatch(entry)
    if match is None or (ROOT / entry).is_file():
        return None
    locations = archived_plan_locations(match.group(1), Path(entry).name)
    return locations[0] if len(locations) == 1 else None


def project_context_archive_relocation(content: str) -> str:
    """Rewrite context entries that name an archived plan's former active path.

    Lifecycle verification compares a live plan against a baseline written before
    the referenced plan was archived. Projecting both sides through this canonical
    relocation makes a rebound entry and its unrebound baseline compare equal, so a
    lifecycle-protected contract successor can be rebound in place. The relocation
    keeps the same plan file as the referent, and every other manifest and body byte
    stays under the original comparison.
    """
    body_offset = manifest_body_offset(content)
    prefix = content[:body_offset]
    ranges = [
        (start, end)
        for key, start, end in manifest_field_ranges(prefix)
        if key == "context_files"
    ]
    if len(ranges) != 1:
        return content
    start, end = ranges[0]
    projected: list[str] = []
    for line in prefix[start:end].splitlines(keepends=True):
        stripped = line.strip()
        if stripped.startswith("- "):
            target = context_archive_relocation(stripped[2:].strip())
            if target is not None:
                indent = line[: len(line) - len(line.lstrip())]
                ending = line[len(line.rstrip("\r\n")) :]
                projected.append(f"{indent}- {target}{ending}")
                continue
        projected.append(line)
    return prefix[:start] + "".join(projected) + prefix[end:] + content[body_offset:]


def apply_referrer_context_rebinds(state: dict[str, Any]) -> None:
    """Rebind every pre-existing live plan that names a path this transaction archives.

    The transaction archives active plans, so a context entry naming a former
    active path would otherwise be left naming a path that no longer exists.
    Rewriting the referrer inside the same transaction keeps the reference resolvable
    without the archived-path exemption this repository no longer grants.

    A plan the specification already rebinds keeps its declared content, because its
    rebind record fixes the updated digest before this point. Plans the transaction
    creates are never rewritten; they declare their own context.

    A lifecycle-protected contract successor is rewritten like any other referrer.
    ``validate_lifecycle_evolution`` projects both compared sides through
    ``project_context_archive_relocation``, so this rewrite changes no compared byte.
    """
    archived: dict[str, str] = state.get("archived_plans") or {}
    if not archived:
        return
    updated_files: list[tuple[str, str, str]] = state.setdefault("updated_files", [])
    declared = {path for path, _original, _content in updated_files}
    for _plan_id, resident_path, manifest in live_plan_records():
        if resident_path in archived or resident_path in declared:
            continue
        replacements = {
            entry: archived[entry]
            for entry in items(manifest, "context_files")
            if entry in archived
        }
        if not replacements:
            continue
        original = (ROOT / resident_path).read_text(encoding="utf-8")
        updated_files.append(
            (
                resident_path,
                original,
                rewrite_context_file_entries(
                    original, replacements, f"live plan {resident_path}"
                ),
            )
        )


def project_companion_baseline(
    state: dict[str, Any],
    repository_state: dict[str, Any],
) -> None:
    """Publish the companion records this transaction's archival already implies.

    ``verify_companion_baseline`` compares the published live validation successor
    records against records derived from the repository, and the prospective state is
    verified the same way. Archiving a live schema-1 contract successor removes it
    from the derived records, so without this projection every such reconstruction
    fails prospective verification and the successor can never be restructured.

    The projection removes only the successors this transaction archives and removes a
    record only when it retains no live successor. Every other record, successor, and
    field keeps its published bytes, so a disagreement this transaction did not cause
    still fails verification.

    The projected bytes are bound to the bytes repository verification already accepted.
    An external replacement between verification and this point is rejected instead of
    silently leaving the published baseline outside the journal.
    """
    archived: dict[str, str] = state.get("archived_plans") or {}
    if not archived:
        return
    original = repository_state.get("companion_text")
    path = ROOT / COMPANION_PATH
    if original is None:
        if path.exists():
            raise RestructureError(
                "live validation successor companion baseline changed during the transaction"
            )
        return
    reject_symlink_ancestors(COMPANION_PATH, include_target=True)
    if not path.is_file() or read_regular_file(
        path, COMPANION_PATH
    ).decode("utf-8") != original:
        raise RestructureError(
            "live validation successor companion baseline changed during the transaction"
        )
    try:
        baseline = json.loads(original)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RestructureError(
            "invalid live validation successor companion baseline"
        ) from exc
    exact_object(baseline, {"schema_version", "records"}, "companion baseline")
    records = baseline["records"]
    if baseline["schema_version"] != 1 or not isinstance(records, list):
        raise RestructureError(
            "invalid live validation successor companion baseline"
        )
    projected: list[Any] = []
    for record in records:
        if not isinstance(record, dict) or not isinstance(
            record.get("successors"), list
        ):
            raise RestructureError(
                "invalid live validation successor companion baseline"
            )
        retained = [
            successor
            for successor in record["successors"]
            if not isinstance(successor, dict)
            or successor.get("path") not in archived
        ]
        if retained == record["successors"]:
            projected.append(record)
            continue
        if retained:
            projected.append({**record, "successors": retained})
    if projected == records:
        return
    updated = json.dumps(
        {"schema_version": 1, "records": projected},
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    ) + "\n"
    state.setdefault("updated_files", []).append(
        (COMPANION_PATH, original, updated)
    )


def verify_no_surviving_archived_context_references(
    state: dict[str, Any],
    operations: list[dict[str, Any]],
) -> None:
    archived: dict[str, str] = state.get("archived_plans") or {}
    if not archived:
        return
    written = {
        operation["path"]: operation["target_content"] for operation in operations
    }
    for _plan_id, resident_path, manifest in live_plan_records():
        if resident_path in archived:
            continue
        if resident_path in written:
            content = written[resident_path]
            if content is None:
                continue
            parsed = parse_manifest(content)
        else:
            parsed = manifest
        for entry in items(parsed, "context_files"):
            if entry in archived:
                raise RestructureError(
                    f"live plan {resident_path} would still name the archived plan "
                    f"path {entry} after this transaction"
                )


def validate_repository_active_predecessors() -> None:
    active_records: dict[str, tuple[str, dict[str, str | list[str]]]] = {}
    if ACTIVE_INDEX.is_file():
        for plan_id, path, status in active_rows(read_active_index(ACTIVE_INDEX)):
            match = PLAN_PATH_RE.fullmatch(path)
            if match is None or match.group(1) != plan_id:
                raise RestructureError(f"active plan identity mismatch: {path}")
            target = ROOT / path
            if not target.is_file():
                raise RestructureError(f"missing active plan: {path}")
            manifest = parse_manifest(target.read_text(encoding="utf-8"))
            if scalar(manifest, "status") != status:
                raise RestructureError(f"active plan status mismatch: {path}")
            active_records[path] = (status, manifest)
    validate_active_predecessors(active_records)


def load_rebind_baseline() -> list[dict[str, Any]]:
    path = ROOT / REBIND_BASELINE_PATH
    committed = committed_file_bytes(REBIND_BASELINE_PATH)
    if not path.exists():
        if committed is not None:
            raise RestructureError("missing published live successor rebind baseline")
        return []
    reject_symlink_ancestors(REBIND_BASELINE_PATH, include_target=True)
    try:
        baseline = json.loads(
            read_regular_file(path, REBIND_BASELINE_PATH)
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RestructureError("invalid live successor rebind baseline") from exc
    exact_object(baseline, {"schema_version", "records"}, "rebind baseline")
    records = baseline["records"]
    if baseline["schema_version"] != 1 or not isinstance(records, list):
        raise RestructureError("live successor rebind baseline schema mismatch")
    if committed is not None:
        try:
            committed_baseline = json.loads(committed)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RestructureError("committed rebind baseline is invalid") from exc
        if (
            not isinstance(committed_baseline, dict)
            or committed_baseline.get("schema_version") != 1
            or not isinstance(committed_baseline.get("records"), list)
            or records[:len(committed_baseline["records"])]
            != committed_baseline["records"]
        ):
            raise RestructureError("live successor rebind baseline is not append-only")
    for index, raw in enumerate(records):
        base_fields = {
            "kind",
            "transaction_id",
            "owning_contract_path",
            "owning_contract_digest",
            "plan_path",
            "original_content_digest",
            "original_content",
            "prior_effective_projection_digest",
            "updated_content_digest",
            "updated_content",
            "replacements",
            "promoted_preservation_path",
            "resulting_validation_projection",
            "record_digest",
        }
        if isinstance(raw, dict) and raw.get("kind") == "reservation":
            base_fields = base_fields | {"authorizing_commit"}
        if isinstance(raw, dict) and raw.get("kind") in {
            "standing_authorization_adoption", "stopped_standing_authorization_adoption",
        }:
            base_fields |= {
                "prior_record_digest", "promotion_commit",
                "backlog_plan_path", "promotion_parent_content",
                "promotion_parent_content_digest", "promotion_content",
                "promotion_content_digest",
            }
            if raw["kind"] == "stopped_standing_authorization_adoption":
                base_fields |= {"stopped_commit", "execution_evidence"}
            else:
                base_fields.add("deferred_commit")
        if isinstance(raw, dict) and raw.get("kind") in REPAIR_REBIND_KINDS:
            base_fields |= {"metadata_head", "repair_evidence", "repair_plan_digest",
                            "deferral_record_digest", "accepted_repair"}
        record = exact_object(
            raw,
            base_fields,
            f"rebind baseline record {index}",
        )
        if record["kind"] not in REBIND_KINDS:
            raise RestructureError("rebind baseline kind is invalid")
        if record["kind"] == "reservation" and (
            not isinstance(record["authorizing_commit"], str)
            or not re.fullmatch(r"[0-9a-f]{40}", record["authorizing_commit"])
        ):
            raise RestructureError("rebind baseline authorizing commit is invalid")
        normalized_path(
            record["plan_path"],
            LIVE_PLAN_PATH_RE
            if record["kind"] == "lineage_rebind"
            else PLAN_PATH_RE,
            f"rebind baseline record {index} plan path",
        )
        normalized_path(
            record["owning_contract_path"],
            CONTRACT_PATH_RE,
            f"rebind baseline record {index} contract path",
        )
        for field in (
            "transaction_id",
            "owning_contract_digest",
            "original_content_digest",
            "prior_effective_projection_digest",
            "updated_content_digest",
            "record_digest",
        ):
            if not isinstance(record[field], str) or not SHA_RE.fullmatch(record[field]):
                raise RestructureError(f"rebind baseline {field} is invalid")
        if (
            not isinstance(record["original_content"], str)
            or sha256(record["original_content"].encode("utf-8"))
            != record["original_content_digest"]
            or not isinstance(record["updated_content"], str)
            or sha256(record["updated_content"].encode("utf-8"))
            != record["updated_content_digest"]
            or not isinstance(record["replacements"], list)
            or not isinstance(record["resulting_validation_projection"], dict)
        ):
            raise RestructureError("rebind baseline content is invalid")
        if canonical_digest(
            {key: value for key, value in record.items() if key != "record_digest"}
        ) != record["record_digest"]:
            raise RestructureError("rebind baseline record digest mismatch")
    return records


def rebind_baseline_content() -> str | None:
    path = ROOT / REBIND_BASELINE_PATH
    if not path.exists():
        if path.is_symlink():
            raise RestructureError("live successor rebind baseline is a symlink")
        return None
    return read_regular_file(path, REBIND_BASELINE_PATH).decode("utf-8")


def blob_bytes_at_commit(commit: str, relative: str) -> bytes | None:
    result = git_result("cat-file", "-e", f"{commit}:{relative}")
    if result.returncode != 0:
        return None
    return run_git("show", f"{commit}:{relative}")


def load_pre_boundary_reconciliations() -> dict[str, dict[str, str]]:
    """Read the frozen registry of plans archived before the lifecycle rule was enforced.

    A plan that left `deferred` without an activation record can no longer be
    corrected in band, because a rebinding targets one live active successor and
    the plan already resides in an immutable checked archive. The registry closes
    exactly those cases: every entry binds the expected chain baseline, the archive
    path, and the archive bytes, and every entry must already be archived at a
    boundary commit that the registry itself names. The file is write-once, so a
    defect introduced after the registry was committed can never be admitted here.
    """
    path = ROOT / PRE_BOUNDARY_PATH
    if not path.exists():
        if path.is_symlink():
            raise RestructureError(
                "pre-boundary lifecycle reconciliation registry is a symlink"
            )
        return {}
    reject_symlink_ancestors(PRE_BOUNDARY_PATH, include_target=True)
    published = read_regular_file(path, PRE_BOUNDARY_PATH)
    try:
        registry = json.loads(published)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RestructureError(
            "invalid pre-boundary lifecycle reconciliation registry"
        ) from exc
    exact_object(
        registry,
        {"schema_version", "boundary_commit", "reconciliations"},
        "pre-boundary lifecycle reconciliation registry",
    )
    entries = registry["reconciliations"]
    if registry["schema_version"] != 1 or not isinstance(entries, list) or not entries:
        raise RestructureError(
            "pre-boundary lifecycle reconciliation registry schema mismatch"
        )
    boundary = registry["boundary_commit"]
    if not isinstance(boundary, str) or not re.fullmatch(r"[0-9a-f]{40}", boundary):
        raise RestructureError(
            "pre-boundary lifecycle reconciliation boundary commit is invalid"
        )
    if not commit_is_ancestor_of_head(boundary):
        raise RestructureError(
            "pre-boundary lifecycle reconciliation boundary commit is unreachable"
        )
    committed = committed_file_bytes(PRE_BOUNDARY_PATH)
    if committed is not None:
        if committed != published:
            raise RestructureError(
                "pre-boundary lifecycle reconciliation registry is not write-once"
            )
        history = run_git(
            "log", "--all", "--format=%H", "--", PRE_BOUNDARY_PATH
        ).decode("utf-8").split()
        if len(history) != 1:
            raise RestructureError(
                "pre-boundary lifecycle reconciliation registry was rewritten"
            )
    reconciliations: dict[str, dict[str, str]] = {}
    for index, raw in enumerate(entries):
        entry = exact_object(
            raw,
            {"plan_path", "baseline_digest", "archive_path", "archive_digest", "reason"},
            f"pre-boundary reconciliation {index}",
        )
        label = f"pre-boundary reconciliation {index}"
        plan_path = normalized_path(
            entry["plan_path"], PLAN_PATH_RE, f"{label} plan path"
        )
        archive_path = normalized_path(
            entry["archive_path"], CHECKED_PATH_RE, f"{label} archive path"
        )
        if plan_path in reconciliations:
            raise RestructureError(f"{label} duplicates a reconciled plan")
        if Path(plan_path).name != Path(archive_path).name:
            raise RestructureError(f"{label} archive is not the same plan")
        if (ROOT / plan_path).exists():
            raise RestructureError(f"{label} plan is still live at its active path")
        for field in ("baseline_digest", "archive_digest"):
            if not isinstance(entry[field], str) or not SHA_RE.fullmatch(entry[field]):
                raise RestructureError(f"{label} {field} is invalid")
        if not isinstance(entry["reason"], str) or not entry["reason"].strip():
            raise RestructureError(f"{label} records no reason")
        reject_symlink_ancestors(archive_path, include_target=True)
        archive_file = ROOT / archive_path
        if not archive_file.is_file():
            raise RestructureError(f"{label} archive is missing")
        archive_bytes = read_regular_file(archive_file, archive_path)
        if sha256(archive_bytes) != entry["archive_digest"]:
            raise RestructureError(f"{label} archive bytes changed")
        if not archive_is_closed(archive_bytes.decode("utf-8"), archive_path):
            raise RestructureError(f"{label} archive is not a checked completion")
        if blob_bytes_at_commit(boundary, archive_path) != archive_bytes:
            raise RestructureError(
                f"{label} archive was not committed before the boundary"
            )
        reconciliations[plan_path] = {
            "baseline_digest": entry["baseline_digest"],
            "archive_path": archive_path,
            "archive_digest": entry["archive_digest"],
        }
    return reconciliations


def reconciled_pre_boundary_archive(
    reconciliations: dict[str, dict[str, str]],
    path: str,
    baseline_content: str,
    state: dict[str, Any],
) -> bool:
    entry = reconciliations.get(path)
    if entry is None:
        return False
    label = f"pre-boundary reconciliation {path}"
    if state["lifecycle"] != "checked" or state.get("live_path") != entry["archive_path"]:
        raise RestructureError(f"{label} does not describe the live archive")
    if sha256(state["live_content"].encode("utf-8")) != entry["archive_digest"]:
        raise RestructureError(f"{label} archive digest mismatch")
    if sha256(baseline_content.encode("utf-8")) != entry["baseline_digest"]:
        raise RestructureError(f"{label} baseline digest mismatch")
    return True


def load_pre_boundary_contract_sources() -> dict[str, str]:
    """Read the frozen registry of archived contracts whose source was never stopped.

    Restructuring requires a source plan to be canonically stopped first, and
    verification reasserts that requirement against every archived contract. An
    archived contract that records an unstopped source can never satisfy it: its
    bytes are immutable committed history, and an independently recorded parent
    contract may bind the same plan text. The registry closes exactly those named
    records. Every entry binds the contract path and bytes, the archive path and
    bytes, and the recorded source status, and every listed artifact must already
    exist with those exact bytes at a boundary commit the registry itself names.
    The file is write-once, so a record created after the boundary is never
    admitted, and contract creation keeps requiring a canonically stopped source.
    """
    path = ROOT / PRE_BOUNDARY_CONTRACT_SOURCE_PATH
    label_registry = "pre-boundary contract source registry"
    if not path.exists():
        if path.is_symlink():
            raise RestructureError(f"{label_registry} is a symlink")
        return {}
    reject_symlink_ancestors(PRE_BOUNDARY_CONTRACT_SOURCE_PATH, include_target=True)
    published = read_regular_file(path, PRE_BOUNDARY_CONTRACT_SOURCE_PATH)
    try:
        registry = json.loads(published)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RestructureError(f"invalid {label_registry}") from exc
    exact_object(
        registry,
        {"schema_version", "boundary_commit", "reconciliations"},
        label_registry,
    )
    entries = registry["reconciliations"]
    if registry["schema_version"] != 1 or not isinstance(entries, list) or not entries:
        raise RestructureError(f"{label_registry} schema mismatch")
    boundary = registry["boundary_commit"]
    if not isinstance(boundary, str) or not re.fullmatch(r"[0-9a-f]{40}", boundary):
        raise RestructureError(f"{label_registry} boundary commit is invalid")
    if not commit_is_ancestor_of_head(boundary):
        raise RestructureError(f"{label_registry} boundary commit is unreachable")
    committed = committed_file_bytes(PRE_BOUNDARY_CONTRACT_SOURCE_PATH)
    if committed is not None:
        if committed != published:
            raise RestructureError(f"{label_registry} is not write-once")
        history = run_git(
            "log", "--all", "--format=%H", "--", PRE_BOUNDARY_CONTRACT_SOURCE_PATH
        ).decode("utf-8").split()
        if len(history) != 1:
            raise RestructureError(f"{label_registry} was rewritten")
    sources: dict[str, str] = {}
    for index, raw in enumerate(entries):
        label = f"pre-boundary contract source {index}"
        entry = exact_object(
            raw,
            {
                "contract_path",
                "contract_digest",
                "archive_path",
                "archive_digest",
                "source_status",
                "reason",
            },
            label,
        )
        contract_path = normalized_path(
            entry["contract_path"], CONTRACT_PATH_RE, f"{label} contract path"
        )
        archive_path = normalized_path(
            entry["archive_path"], ARCHIVE_PATH_RE, f"{label} archive path"
        )
        if contract_path in sources:
            raise RestructureError(f"{label} duplicates a reconciled contract")
        for field in ("contract_digest", "archive_digest"):
            if not isinstance(entry[field], str) or not SHA_RE.fullmatch(entry[field]):
                raise RestructureError(f"{label} {field} is invalid")
        if not isinstance(entry["reason"], str) or not entry["reason"].strip():
            raise RestructureError(f"{label} records no reason")
        status = entry["source_status"]
        if (
            not isinstance(status, str)
            or status not in ACTIVE_PLAN_STATUSES
            or status == "replan_required"
        ):
            raise RestructureError(f"{label} source status is not an unstopped status")
        for relative, digest in (
            (contract_path, entry["contract_digest"]),
            (archive_path, entry["archive_digest"]),
        ):
            reject_symlink_ancestors(relative, include_target=True)
            live = ROOT / relative
            if not live.is_file():
                raise RestructureError(f"{label} is missing {relative}")
            live_bytes = read_regular_file(live, relative)
            if sha256(live_bytes) != digest:
                raise RestructureError(f"{label} bytes changed: {relative}")
            if blob_bytes_at_commit(boundary, relative) != live_bytes:
                raise RestructureError(
                    f"{label} was not committed before the boundary: {relative}"
                )
        try:
            contract = json.loads((ROOT / contract_path).read_bytes())
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RestructureError(f"{label} contract is invalid JSON") from exc
        if (
            not isinstance(contract, dict)
            or contract.get("schema_version") not in {1, 2}
            or contract.get("contract_path") != contract_path
            or contract.get("archive_path") != archive_path
        ):
            raise RestructureError(f"{label} contract identity mismatch")
        source = contract.get("source")
        if not isinstance(source, dict) or not isinstance(source.get("content"), str):
            raise RestructureError(f"{label} contract records no source content")
        if not isinstance(source.get("path"), str) or Path(source["path"]).stem != Path(
            archive_path
        ).stem:
            raise RestructureError(f"{label} archive is not the recorded source plan")
        source_manifest = parse_manifest(source["content"])
        if scalar(source_manifest, "status") != status:
            raise RestructureError(f"{label} recorded source status mismatch")
        if "replan_reason_codes" in source_manifest:
            raise RestructureError(f"{label} recorded source was already stopped")
        if status != "deferred" and "completion_deferred_reason" in source_manifest:
            raise RestructureError(
                f"{label} recorded source carries stale completion_deferred_reason"
            )
        sources[contract_path] = status
    return sources


def pre_boundary_contract_source_status(
    registered: dict[str, str],
    contract_path: str,
    source_manifest: dict[str, str | list[str]],
) -> str | None:
    """Return the reconciled status of a registered contract source, or None."""
    status = registered.get(contract_path)
    if status is None:
        return None
    if scalar(source_manifest, "status") != status:
        raise RestructureError(
            f"pre-boundary contract source {contract_path} status drifted"
        )
    return status


def compare_contract_identity(
    original: dict[str, str | list[str]],
    base: dict[str, str | list[str]],
    label: str,
    *,
    ignore_fields: frozenset[str] = frozenset(),
) -> None:
    fields = REBIND_PROTECTED_FIELDS - {"status"} - ignore_fields
    changed = sorted(
        field for field in fields if original.get(field) != base.get(field)
    )
    if changed:
        raise RestructureError(
            f"{label} original content already drifted in: {', '.join(changed)}"
        )


def split_validation_notes(
    content: str,
) -> tuple[str, str | None, str]:
    lines = content.splitlines(keepends=True)
    matches = [
        index
        for index, line in enumerate(lines)
        if line.rstrip("\r\n") == "## Validation Notes"
    ]
    if len(matches) > 1:
        raise RestructureError("plan contains multiple Validation Notes sections")
    if not matches:
        return content, None, ""
    start = matches[0]
    prefix_end = start
    while prefix_end and not lines[prefix_end - 1].strip():
        prefix_end -= 1
    end = len(lines)
    for index in range(start + 1, len(lines)):
        if lines[index].rstrip("\r\n").startswith("## "):
            end = index
            break
    return (
        "".join(lines[:prefix_end]),
        "".join(lines[start + 1:end]),
        "".join(lines[end:]),
    )


def validate_task_checkbox_transition(
    baseline: str,
    live: str,
    label: str,
) -> None:
    baseline_lines = baseline.splitlines(keepends=True)
    live_lines = live.splitlines(keepends=True)
    if len(baseline_lines) != len(live_lines):
        raise RestructureError(f"{label} changes non-validation-note line count")
    checkbox = re.compile(r"^(\s*[-*+]\s+)\[([ xX])\](.*)$")
    for original, updated in zip(baseline_lines, live_lines, strict=True):
        if original == updated:
            continue
        original_newline = original[len(original.rstrip("\r\n")):]
        updated_newline = updated[len(updated.rstrip("\r\n")):]
        original_match = checkbox.fullmatch(original.rstrip("\r\n"))
        updated_match = checkbox.fullmatch(updated.rstrip("\r\n"))
        if (
            original_newline != updated_newline
            or original_match is None
            or updated_match is None
            or original_match.group(1) != updated_match.group(1)
            or original_match.group(3) != updated_match.group(3)
            or original_match.group(2) != " "
            or updated_match.group(2) != "x"
        ):
            raise RestructureError(
                f"{label} changes bytes outside an unchecked-to-checked task marker"
            )


def validate_lifecycle_body_transition(
    baseline_content: str,
    live_content: str,
    label: str,
) -> None:
    lifecycle_fields = {
        "status",
        "completion_deferred_reason",
        "replan_reason_codes",
        "shelved_reason",
        "shelved_at",
    }
    baseline_projected = project_lifecycle_fields(baseline_content, lifecycle_fields)
    live_projected = project_lifecycle_fields(live_content, lifecycle_fields)
    baseline_prefix, baseline_notes, baseline_suffix = split_validation_notes(
        baseline_projected
    )
    live_prefix, live_notes, live_suffix = split_validation_notes(live_projected)
    validate_task_checkbox_transition(baseline_prefix, live_prefix, label)
    if baseline_notes is None:
        if live_notes is None:
            if live_suffix:
                raise RestructureError(f"{label} has an invalid section boundary")
            return
        if live_suffix:
            raise RestructureError(
                f"{label} may add Validation Notes only as the final section"
            )
        if len(live_notes.encode("utf-8")) > 65_536:
            raise RestructureError(f"{label} Validation Notes append is too large")
        return
    if live_notes is None:
        raise RestructureError(f"{label} removes Validation Notes")
    validate_task_checkbox_transition(
        baseline_suffix,
        live_suffix,
        label,
    )
    if not live_notes.startswith(baseline_notes):
        raise RestructureError(f"{label} rewrites existing Validation Notes")
    if len(live_notes[len(baseline_notes):].encode("utf-8")) > 65_536:
        raise RestructureError(f"{label} Validation Notes append is too large")


def validate_lifecycle_evolution(
    baseline_content: str,
    live_content: str,
    label: str,
) -> None:
    baseline_content = project_context_archive_relocation(baseline_content)
    live_content = project_context_archive_relocation(live_content)
    baseline = parse_manifest(baseline_content)
    live = parse_manifest(live_content)
    baseline_status = scalar(baseline, "status")
    live_status = scalar(live, "status")
    if baseline_status == "deferred" and live_status == "deferred":
        if live_content != baseline_content:
            raise RestructureError(
                f"{label} deferred projection changed without an activation record"
            )
        return
    if baseline_status not in {
        "in_progress",
        "deferred",
        "backlog",
        "shelved",
    } or live_status not in {
        "in_progress",
        "ready_to_archive",
        "checked",
        "replan_required",
        "backlog",
        "shelved",
    }:
        raise RestructureError(f"{label} has an invalid lifecycle transition")
    if baseline_status == "deferred" and live_status not in {
        "replan_required",
        "backlog",
        "shelved",
    }:
        raise RestructureError(
            f"{label} deferred projection changed without an activation record"
        )
    if live_status == "replan_required":
        validate_canonical_stopped_manifest(live, label)
    elif (
        scalar(live, "completion_deferred_reason")
        or items(live, "replan_reason_codes")
    ):
        raise RestructureError(f"{label} carries stale stopped-lifecycle fields")
    if live_status != "shelved" and (
        scalar(live, "shelved_reason") or scalar(live, "shelved_at")
    ):
        raise RestructureError(f"{label} carries stale shelved fields")
    lifecycle_fields = {
        "status",
        "completion_deferred_reason",
        "replan_reason_codes",
        "shelved_reason",
        "shelved_at",
    }
    for field in sorted(set(baseline) | set(live)):
        if field not in lifecycle_fields and baseline.get(field) != live.get(field):
            raise RestructureError(
                f"{label} changes protected manifest field: {field}"
            )
    validate_lifecycle_body_transition(
        baseline_content,
        live_content,
        label,
    )


def validate_rebind_leaf_lifecycle(
    record: dict[str, Any], baseline: str, live: str, label: str,
) -> None:
    """A stopped quotation adoption freezes the source; other leaves keep their gates."""
    if record["kind"] == "stopped_standing_authorization_adoption":
        if baseline != live:
            raise RestructureError(f"{label} stopped adoption projection changed")
        validate_canonical_stopped_manifest(
            parse_manifest(live), label, expected_reason_codes=["scope_drift"],
        )
    else:
        validate_lifecycle_evolution(baseline, live, label)


def commit_is_ancestor_of_head(commit: str) -> bool:
    return git_result("merge-base", "--is-ancestor", commit, "HEAD").returncode == 0


def committed_plan_bytes(commit: str, plan_path: str, label: str) -> str:
    try:
        blob = run_git("show", f"{commit}:{plan_path}")
    except RestructureError as exc:
        raise RestructureError(
            f"{label} authorizing commit does not contain {plan_path}"
        ) from exc
    try:
        return blob.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RestructureError(f"{label} authorizing plan bytes are invalid") from exc


def validate_reservation_authorization(
    record: dict[str, Any],
    before: dict[str, str | list[str]],
    after: dict[str, str | list[str]],
    expected_preservation: Any,
    label: str,
) -> str:
    """Bind one reservation-field change to the commit that authorized it.

    Reservation fields stay immutable against rebind and activation records. A
    reservation record is the only durable carrier for an owner-authorized change,
    and it is accepted only when the named commit is an ancestor of HEAD and its
    own parent-to-commit transition on the same plan path carries exactly the same
    field values the record claims.
    """
    commit = record["authorizing_commit"]
    if not commit_is_ancestor_of_head(commit):
        raise RestructureError(
            f"{label} authorizing commit is not an ancestor of HEAD"
        )
    changed = sorted(
        field
        for field in RESERVATION_FIELDS
        if before.get(field) != after.get(field)
    )
    if len(changed) != 1:
        raise RestructureError(
            f"{label} must change exactly one reservation field"
        )
    field = changed[0]
    if field == "preservation_scope" and expected_preservation is not None:
        raise RestructureError(
            f"{label} may not change a contract-bound preservation_scope"
        )
    plan_path = record["plan_path"]
    if committed_plan_bytes(f"{commit}^", plan_path, label) != record[
        "original_content"
    ] or committed_plan_bytes(commit, plan_path, label) != record["updated_content"]:
        raise RestructureError(
            f"{label} authorizing commit does not carry the reservation change"
        )
    return field


def validate_standing_quotation(content: str, label: str) -> str:
    quotation = scalar(parse_manifest(content), "standing_continuation_authorization")
    canonical_line = f"standing_continuation_authorization: {quotation}"
    header = content[:manifest_body_offset(content)]
    field_lines = [
        line[:-1] if line.endswith("\n") else line
        for line in content.splitlines(keepends=True)
        if re.match(r"^\s*standing_continuation_authorization\s*:", line)
    ]
    if (
        not quotation or admission_placeholder(quotation)
        or len(quotation.encode("utf-8")) > 400
        or quotation.splitlines() != [quotation]
        or any(ord(char) < 0x20 or ord(char) == 0x7F for char in quotation)
        or field_lines != [canonical_line]
        or header.splitlines().count(canonical_line) != 1
    ):
        raise RestructureError(f"{label} requires one canonical bounded owner quotation")
    return quotation


def validate_standing_snapshot(
    original: str, updated: str, ignored_fields: set[str], label: str,
) -> None:
    """Permit only the named manifest fields and append-only notes, not tasks."""
    before = parse_manifest(original)
    after = parse_manifest(updated)
    if any(
        before.get(field) != after.get(field)
        for field in (set(before) | set(after)) - ignored_fields
    ):
        raise RestructureError(f"{label} changes the protected plan projection")
    original_parts = split_validation_notes(
        project_lifecycle_fields(original, ignored_fields),
    )
    updated_parts = split_validation_notes(
        project_lifecycle_fields(updated, ignored_fields),
    )
    if original_parts[0] != updated_parts[0] or original_parts[2] != updated_parts[2]:
        raise RestructureError(f"{label} changes bytes outside append-only notes")
    before_notes, after_notes = original_parts[1], updated_parts[1]
    if before_notes is None or after_notes is None or not after_notes.startswith(before_notes):
        raise RestructureError(f"{label} rewrites Validation Notes")
    if len(after_notes[len(before_notes):].encode("utf-8")) > 65_536:
        raise RestructureError(f"{label} Validation Notes append is too large")


def committed_plan_locations(commit: str, name: str) -> list[str]:
    """Find every lifecycle location of this exact identity in one Git tree."""
    paths = run_git(
        "ls-tree", "-r", "--name-only", commit, "--", "docs/plan",
    ).decode().splitlines()
    return [
        path for path in paths
        if PurePosixPath(path).name == name
        and PurePosixPath(path).parts[2] in {"active", "backlog", "shelved", "checked", "replanned"}
    ]


def committed_plan_index_identity(commit: str, name: str) -> list[tuple[str, str, str]]:
    rows = active_rows(run_git("show", f"{commit}:docs/plan/plan.md").decode("utf-8"))
    return [row for row in rows if row[0] == name[:3]]


def validate_standing_publication_cutoff(record: dict[str, Any], label: str) -> None:
    """An uncommitted record binds HEAD; its first publication retains that parent."""
    head = run_git("rev-parse", "HEAD").decode("ascii").strip()
    committed = json.loads(run_git("show", f"{head}:{REBIND_BASELINE_PATH}"))["records"]
    cutoff = record[
        "stopped_commit" if record["kind"] == "stopped_standing_authorization_adoption"
        else "deferred_commit"
    ]
    if record not in committed:
        if cutoff != head:
            raise RestructureError(f"{label} cutoff is not the transaction source HEAD")
        return
    pattern = f'^[[:space:]]*"record_digest"[[:space:]]*:[[:space:]]*"{record["record_digest"]}"'
    publications = run_git(
        "log", "--full-history", "--ancestry-path", "--format=%H", "--max-count=2",
        "-G", pattern, f"{cutoff}..{head}", "--", REBIND_BASELINE_PATH,
    ).decode("ascii").splitlines()
    if len(publications) != 1:
        raise RestructureError(f"{label} requires one immutable publication after its source cutoff")
    publication = publications[0]
    parents = run_git("rev-list", "--parents", "-n", "1", publication).decode("ascii").split()
    published = json.loads(run_git("show", f"{publication}:{REBIND_BASELINE_PATH}"))["records"]
    if parents != [publication, cutoff] or record not in published:
        raise RestructureError(f"{label} first publication does not bind its source cutoff")


def validate_stopped_execution_evidence(
    value: Any, promotion: str, promoted: str, label: str,
) -> None:
    """Check the bounded parent-verified source facts frozen at record creation."""
    evidence = exact_object(
        value,
        {
            "state_digest", "genesis_digest", "event_chain_digest", "source_head",
            "plan_digest", "primary_invariant_digest", "state", "replan_reason_codes",
            "epoch", "review_rounds", "counters",
        },
        f"{label} execution evidence",
    )
    for field in (
        "state_digest", "genesis_digest", "event_chain_digest", "plan_digest",
        "primary_invariant_digest",
    ):
        if not isinstance(evidence[field], str) or not SHA_RE.fullmatch(evidence[field]):
            raise RestructureError(f"{label} has an invalid execution {field}")
    counters = exact_object(
        evidence["counters"], set(STOPPED_EXECUTION_COUNTERS), f"{label} execution counters",
    )
    if (
        evidence["source_head"] != promotion
        or evidence["plan_digest"] != sha256(promoted.encode("utf-8"))
        or evidence["primary_invariant_digest"] != sha256(
            scalar(parse_manifest(promoted), "primary_invariant").encode("utf-8")
        )
        or evidence["state"] != "replan_required"
        or evidence["replan_reason_codes"] != ["scope_drift"]
        or type(evidence["epoch"]) is not int
        or evidence["epoch"] != 0
        or type(evidence["review_rounds"]) is not int
        or evidence["review_rounds"] != 0
        or any(type(count) is not int or count != 0 for count in counters.values())
    ):
        raise RestructureError(f"{label} execution evidence is not an unspent scope-drift stop")


def validate_stopped_standing_manifest(
    manifest: dict[str, str | list[str]], label: str, *, current: bool = False,
) -> None:
    """Admit only pre-review scope-stop metadata, never a resumed source."""
    status = scalar(manifest, "status")
    annotation = scalar(manifest, "replan_required_reason")
    reasons = items(manifest, "replan_reason_codes")
    if (
        status not in {"in_progress", "replan_required"}
        or scalar(manifest, "completion_deferred_reason")
        or (status == "in_progress" and (annotation or reasons))
        or (status == "replan_required" and reasons != ["scope_drift"]
            and not (not current and not reasons and bounded_admission_text(annotation, 400)))
        or (annotation and not bounded_admission_text(annotation, 400))
        or (current and (status != "replan_required" or annotation))
    ):
        raise RestructureError(f"{label} has invalid pre-review scope-stop metadata")


def validate_standing_authorization_adoption(
    record: dict[str, Any], prior: dict[str, Any] | None, label: str,
) -> None:
    """Prove the first promotion and an admitted immutable committed cutoff."""
    stopped = record["kind"] == "stopped_standing_authorization_adoption"
    stopped_fields = {"status", "replan_reason_codes", "replan_required_reason"}
    if (
        prior is None or record["prior_record_digest"] != prior["record_digest"]
        or record["replacements"] or record["promoted_preservation_path"] is not None
    ):
        raise RestructureError(f"{label} requires the exact prior chain leaf")
    plan_path = record["plan_path"]
    backlog_path = f"docs/plan/backlog/{PurePosixPath(plan_path).name}"
    if record["backlog_plan_path"] != backlog_path:
        raise RestructureError(f"{label} has a different backlog identity")
    promotion = record["promotion_commit"]
    cutoff = record["stopped_commit" if stopped else "deferred_commit"]
    for commit in (promotion, cutoff):
        if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise RestructureError(f"{label} has an invalid commit")
        if not commit_is_ancestor_of_head(commit):
            raise RestructureError(f"{label} commit is not an ancestor of HEAD")
    if len(run_git("rev-list", "--parents", "-n", "1", promotion).split()) != 2:
        raise RestructureError(f"{label} promotion requires one exact parent")
    if git_result("merge-base", "--is-ancestor", promotion, cutoff).returncode != 0:
        raise RestructureError(f"{label} source cutoff precedes the promotion")
    parent = committed_plan_bytes(f"{promotion}^", backlog_path, label)
    promoted = committed_plan_bytes(promotion, plan_path, label)
    snapshot = committed_plan_bytes(cutoff, plan_path, label)
    for field, actual in (
        ("promotion_parent_content", parent), ("promotion_content", promoted),
        ("updated_content", snapshot),
    ):
        if record[field] != actual or record[f"{field}_digest"] != sha256(actual.encode("utf-8")):
            raise RestructureError(f"{label} committed plan blob mismatch")
    try:
        committed_records = json.loads(
            run_git("show", f"{promotion}:{REBIND_BASELINE_PATH}"),
        )["records"]
        committed_chain = [
            item for item in committed_records if item.get("plan_path") == plan_path
        ]
        if run_git("ls-tree", "--name-only", f"{promotion}^", "--", REBIND_BASELINE_PATH).strip():
            parent_records = json.loads(
                run_git("show", f"{promotion}^:{REBIND_BASELINE_PATH}"),
            )["records"]
        else:
            parent_records = []
        parent_chain = [item for item in parent_records if item.get("plan_path") == plan_path]
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise RestructureError(f"{label} promotion has an invalid committed baseline") from exc
    if not committed_chain or committed_chain[-1] != prior:
        raise RestructureError(f"{label} prior chain leaf was not committed at promotion")
    original = record["original_content"]
    if parent_chain != committed_chain[:len(parent_chain)]:
        raise RestructureError(f"{label} promotion changes its committed chain prefix")
    unpublished = committed_chain[len(parent_chain):]
    if unpublished:
        if any(item["kind"] != "lineage_rebind" for item in unpublished):
            raise RestructureError(f"{label} unpublished promotion tail is not canonical lineage")
        parent_baseline = unpublished[0]["original_content"]
    else:
        parent_baseline = original
    validate_lifecycle_evolution(
        parent_baseline, parent, f"{label} committed pre-promotion lifecycle",
    )
    before, first, paused = (parse_manifest(text) for text in (original, promoted, snapshot))
    parent_manifest = parse_manifest(parent)
    if (
        scalar(before, "status") not in {"backlog", "deferred"}
        or scalar(parent_manifest, "status") != "backlog"
        or scalar(parent_manifest, "completion_deferred_reason")
        or "standing_continuation_authorization" in before
        or "standing_continuation_authorization" in parent_manifest
        or scalar(first, "status") != "in_progress"
        or scalar(first, "completion_deferred_reason")
        or (not stopped and (
            scalar(paused, "status") != "deferred"
            or not scalar(paused, "completion_deferred_reason").strip()
        ))
    ):
        raise RestructureError(f"{label} requires first backlog promotion and a concrete deferred snapshot")
    if stopped:
        validate_stopped_standing_manifest(paused, label, current=True)
        validate_stopped_execution_evidence(
            record["execution_evidence"], promotion, promoted, label,
        )
    quotation = validate_standing_quotation(promoted, label)
    if quotation != validate_standing_quotation(snapshot, label):
        raise RestructureError(f"{label} changes the owner quotation")
    validate_standing_snapshot(
        original, promoted,
        {"status", "completion_deferred_reason", "standing_continuation_authorization"},
        label,
    )
    validate_standing_snapshot(
        promoted, snapshot,
        stopped_fields if stopped else {"status", "completion_deferred_reason"}, label,
    )
    name = PurePosixPath(plan_path).name
    paths = [
        plan_path, backlog_path, f"docs/plan/shelved/{name}",
        f":(glob)docs/plan/checked/**/{name}", f":(glob)docs/plan/replanned/**/{name}",
    ]
    validate_standing_publication_cutoff(record, label)
    for commit, expected in (
        (f"{promotion}^", backlog_path), (promotion, plan_path), (cutoff, plan_path),
    ):
        present = committed_plan_locations(commit, name)
        if present != [expected]:
            raise RestructureError(f"{label} has an alternate lifecycle path")
        content = committed_plan_bytes(commit, expected, label)
        expected_rows = (
            [(name[:3], expected, scalar(parse_manifest(content), "status"))]
            if expected == plan_path else []
        )
        if committed_plan_index_identity(commit, name) != expected_rows:
            raise RestructureError(f"{label} historical active index does not match its lifecycle")
    history = run_git(
        "log", "--full-history", "--reverse", "--topo-order", "--format=%H",
        "--max-count=257", f"{promotion}^", "--", *paths,
    ).decode("ascii").splitlines()
    if len(history) > 256:
        raise RestructureError(f"{label} promotion history exceeds its bounded proof")
    if not history:
        raise RestructureError(f"{label} has no pre-promotion plan history")
    history = [history[0]] + run_git(
        "log", "--full-history", "--reverse", "--topo-order", "--format=%H",
        "--max-count=257", f"{history[0]}..{promotion}^",
        "--", *paths, "docs/plan/plan.md",
    ).decode("ascii").splitlines()
    if len(history) > 256:
        raise RestructureError(f"{label} promotion index history exceeds its bounded proof")
    for commit in history:
        present = committed_plan_locations(commit, name)
        index_rows = committed_plan_index_identity(commit, name)
        if not present and not index_rows:
            continue
        if len(present) != 1:
            raise RestructureError(f"{label} has an alternate or missing prior lifecycle path")
        path = present[0]
        manifest = parse_manifest(committed_plan_bytes(commit, path, label))
        expected_rows = (
            [(name[:3], path, scalar(manifest, "status"))]
            if PurePosixPath(path).parts[2] == "active" else []
        )
        if index_rows != expected_rows:
            raise RestructureError(f"{label} has an inconsistent prior active index")
        if (
            scalar(manifest, "status") not in {"backlog", "deferred", "shelved"}
            or PurePosixPath(path).parts[2] in {"checked", "replanned"}
            or "standing_continuation_authorization" in manifest
        ):
            raise RestructureError(f"{label} is not the first implementation-start quotation")
    file_history = set(run_git(
        "log", "--full-history", "--format=%H", "--max-count=257",
        f"{promotion}..{cutoff}", "--", *paths,
    ).decode("ascii").splitlines())
    later = run_git(
        "log", "--full-history", "--reverse", "--topo-order", "--format=%H",
        "--max-count=257", f"{promotion}..{cutoff}", "--", *paths, "docs/plan/plan.md",
    ).decode("ascii").splitlines()
    if len(later) > 256:
        raise RestructureError(f"{label} source history exceeds its bounded proof")
    previous_commit, previous_content, previous_status = promotion, promoted, "in_progress"
    for commit in later:
        index_rows = committed_plan_index_identity(commit, name)
        if commit not in file_history:
            parents = run_git("rev-list", "--parents", "-n", "1", commit).decode("ascii").split()[1:]
            if all(index_rows == committed_plan_index_identity(parent_commit, name) for parent_commit in parents):
                continue
        if git_result("merge-base", "--is-ancestor", previous_commit, commit).returncode != 0:
            raise RestructureError(f"{label} has divergent plan-changing history")
        present = committed_plan_locations(commit, name)
        if present != [plan_path]:
            raise RestructureError(f"{label} has an alternate lifecycle path")
        content = committed_plan_bytes(commit, plan_path, label)
        manifest = parse_manifest(content)
        status = scalar(manifest, "status")
        if index_rows != [(name[:3], plan_path, status)]:
            raise RestructureError(f"{label} has an inconsistent intermediate active index")
        if stopped:
            validate_stopped_standing_manifest(manifest, label)
            if previous_status == "replan_required" and status != "replan_required":
                raise RestructureError(f"{label} resumes a stopped source")
        elif (
            status not in {"in_progress", "deferred"}
            or bool(scalar(manifest, "completion_deferred_reason").strip()) != (status == "deferred")
            or (previous_status == "deferred" and status != "deferred")
        ):
            raise RestructureError(f"{label} has an invalid intermediate lifecycle")
        if validate_standing_quotation(content, label) != quotation:
            raise RestructureError(f"{label} has an invalid intermediate quotation")
        validate_standing_snapshot(
            previous_content, content,
            stopped_fields if stopped else (
                {"status", "completion_deferred_reason"} if previous_status == "in_progress" else set()
            ),
            label,
        )
        previous_commit, previous_content, previous_status = commit, content, status


def stranded_plan_lifecycle(path: str) -> str:
    return PurePosixPath(path).parts[2]


def locate_stranded_plan(
    recorded_path: str,
    replanned_sources: dict[str, dict[str, str]] | None = None,
) -> str | None:
    """Find where a plan named by an existing rebind record lives today.

    A record is keyed by the path the plan held when it was rebound, and the
    records are append-only, so the key can never be rewritten. An ordinary
    promotion, shelving or completion moves the plan, and a lookup by path alone
    would then lose it and strand its own record. Resolving the plan by identity
    keeps the record verifiable across those moves.

    Identity must be single-valued to mean anything. A plan that appears in more
    than one lifecycle location gives the record no one set of bytes to bind, so
    that is refused with the locations named rather than resolved by whichever
    copy is found first.
    """

    name = PurePosixPath(recorded_path).name
    found = {
        path
        for _plan_id, path, _manifest in live_plan_records()
        if PurePosixPath(path).name == name
    }
    if (ROOT / recorded_path).is_file():
        found.add(recorded_path)
    found.update(checked_paths_for_successor(name[:3], recorded_path))
    source = (replanned_sources or {}).get(f"docs/plan/active/{name}")
    if source is not None:
        found.add(source["archive_path"])
    if len(found) > 1:
        raise RestructureError(
            "rebind record names a plan in more than one location: "
            f"{recorded_path} -> " + ", ".join(sorted(found))
        )
    return found.pop() if found else None


def register_stranded_reference_plans(
    records: list[dict[str, Any]],
    live_successors: dict[str, dict[str, Any]],
    contract_digests: dict[str, str],
    replanned_sources: dict[str, dict[str, str]] | None = None,
) -> None:
    """Reach an unstarted plan that a reconstruction stranded but no contract owns.

    A plan authored straight into the backlog is named by no reconstruction
    contract, so the successor map cannot address it. When the plan it depends on
    is replanned, that dependency stops resolving and the plan can never start,
    yet the one operation allowed to restate such a reference could reach only
    plans a contract already owned. Registering the plan against the contract
    whose chain made its reference unresolvable keeps the resulting record bound
    to that immutable chain instead of floating free of it.

    Membership cannot depend on the reference still being unresolved, because a
    successful rebinding resolves it. An already recorded rebinding therefore
    registers its own target from the record, and resolves that plan by identity
    wherever it has since moved, so promotion, shelving, or completion never
    strands a record the repository still has to verify. A plan already
    registered under its historical key owns its live file, so its current path
    is never registered a second time: two chains over one file would each
    reject the other's bytes.
    """

    contract_for_source: dict[str, str] = {}
    if REPLANNED_INDEX.is_file():
        for _, archive_path, contract_path in replanned_rows(
            REPLANNED_INDEX.read_text(encoding="utf-8")
        ):
            contract_for_source[
                f"docs/plan/active/{Path(archive_path).name}"
            ] = contract_path
            contract_for_source[archive_path] = contract_path
    recorded = {
        record["plan_path"]: record["owning_contract_path"]
        for record in records
        if record["kind"] == "lineage_rebind"
    }
    resolvable: dict[str, set[str]] | None = None

    def is_resolvable(reference: str) -> bool:
        """Ask whether a reference still resolves, without forcing the map early.

        Building the resolution map reads the whole activation archive, which a
        repository mid-finalization has every right to be holding open. Only a
        plan that actually names a replanned source needs the answer, so the map
        is built on first demand and verification of an unrelated repository
        never depends on it.
        """

        nonlocal resolvable
        if resolvable is None:
            resolvable, _ = replan_lineage_resolution()
        return reference in resolvable

    def register(key: str, live_path: str, owner: str) -> None:
        if owner not in contract_digests:
            raise RestructureError(
                f"stranded reference plan names an unknown contract: {key}"
            )
        source = (replanned_sources or {}).get(
            f"docs/plan/active/{PurePosixPath(key).name}"
        )
        if source is not None and live_path == source["archive_path"]:
            content = source["stopped_content"]
            replan_original_content = source["original_content"]
        else:
            content = read_regular_file(ROOT / live_path, live_path).decode("utf-8")
            replan_original_content = None
        manifest = parse_manifest(content)
        live_successors[key] = {
            "contract_path": owner,
            "contract_digest": contract_digests[owner],
            "base_manifest": manifest,
            "base_content": content,
            "base_projection": validation_projection(
                manifest,
                f"stranded reference plan {key}",
                require_witness=scalar(manifest, "validation_witness_schema") == "1",
                enforce_witness_semantics=False,
            ),
            "expected_preservation": None,
            "live_manifest": manifest,
            "live_content": content,
            "live_path": live_path,
            "lifecycle": stranded_plan_lifecycle(live_path),
            "replan_original_content": replan_original_content,
            "enforce_projection_semantics": False,
            "role": "stranded_reference",
        }

    for key, owner in recorded.items():
        if key in live_successors:
            continue
        located = locate_stranded_plan(key, replanned_sources)
        if located is None:
            continue
        register(key, located, owner)
    for _plan_id, path, _manifest in live_plan_records():
        if path in live_successors or not contract_for_source:
            continue
        if any(
            (state.get("live_path") or key) == path
            for key, state in live_successors.items()
        ):
            continue
        content = read_regular_file(ROOT / path, path).decode("utf-8")
        references = ACTIVE_REFERENCE_RE.findall(content) + REPLANNED_REFERENCE_RE.findall(
            content
        )
        implicated = {
            contract_for_source[reference]
            for reference in references
            if reference in contract_for_source and is_resolvable(reference)
        }
        if len(implicated) != 1:
            continue
        register(path, path, implicated.pop())


def verify_rebind_records(
    records: list[dict[str, Any]],
    live_successors: dict[str, dict[str, Any]],
    contract_digests: dict[str, str],
    legacy_stopped_sources: set[str],
    pending_reservations: dict[str, str] | None = None,
) -> dict[str, dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        grouped.setdefault(record["plan_path"], []).append(record)
    unknown = sorted(set(grouped) - set(live_successors))
    if unknown:
        raise RestructureError(
            "rebind baseline targets unknown live successors: " + ", ".join(unknown)
        )
    pending = pending_reservations or {}
    reconciliations = load_pre_boundary_reconciliations()
    unreconciled = sorted(set(reconciliations) - set(live_successors))
    if unreconciled:
        raise RestructureError(
            "pre-boundary reconciliation targets unknown live successors: "
            + ", ".join(unreconciled)
        )
    effective: dict[str, dict[str, Any]] = {}
    for path, state in live_successors.items():
        projection = state["base_projection"]
        if projection is None:
            raise RestructureError(f"live successor lacks validation authority: {path}")
        chain = grouped.get(path, [])
        pending_commit = pending.get(path)
        if not chain:
            live_manifest = state["live_manifest"]
            if state["expected_preservation"] is not None and preservation_scope(
                live_manifest,
                f"live successor {path}",
                required=True,
            ) != state["expected_preservation"]:
                raise RestructureError(
                    f"live successor preservation_scope mismatch: {path}"
                )
            if state["enforce_projection_semantics"]:
                validate_projection(
                    projection,
                    live_manifest,
                    f"live successor {path}",
                )
            elif validation_projection(
                live_manifest,
                f"live successor {path}",
                require_witness=projection["validation_witness_schema"] == 1,
                enforce_witness_semantics=False,
            ) != projection:
                raise RestructureError(
                    f"live successor {path} validation projection mismatch"
                )
            if (
                state["enforce_projection_semantics"]
                and state["lifecycle"] in {"active", "checked", "backlog", "shelved"}
            ):
                if (
                    scalar(live_manifest, "status") == "replan_required"
                    and path in legacy_stopped_sources
                ):
                    validate_canonical_stopped_manifest(
                        live_manifest,
                        f"legacy stopped successor {path}",
                    )
                else:
                    baseline_content = (
                        committed_plan_bytes(
                            pending_commit,
                            path,
                            f"pending reservation {path}",
                        )
                        if pending_commit is not None
                        else state["base_content"]
                    )
                    if not reconciled_pre_boundary_archive(
                        reconciliations,
                        path,
                        baseline_content,
                        state,
                    ):
                        validate_lifecycle_evolution(
                            baseline_content,
                            state["live_content"],
                            f"live successor lifecycle: {path}",
                        )
            effective[path] = projection
            continue
        previous_content: str | None = None
        for index, record in enumerate(chain):
            label = f"rebind baseline {path}/{index}"
            if (
                record["owning_contract_path"] != state["contract_path"]
                or contract_digests.get(record["owning_contract_path"])
                != record["owning_contract_digest"]
            ):
                raise RestructureError(f"{label} owning contract mismatch")
            if (
                previous_content is not None
                and project_context_archive_relocation(record["original_content"])
                != project_context_archive_relocation(previous_content)
            ):
                if record["kind"] != "independent_repair_deferral":
                    raise RestructureError(f"{label} contains a chain gap or fork")
                validate_lifecycle_evolution(previous_content, record["original_content"], label)
            before = parse_manifest(record["original_content"])
            after = parse_manifest(record["updated_content"])
            if index == 0 and not (
                record["kind"] == "lineage_rebind"
                and not state["enforce_projection_semantics"]
            ):
                compare_contract_identity(
                    before,
                    state["base_manifest"],
                    label,
                    ignore_fields=(
                        frozenset()
                        if state["expected_preservation"] is not None
                        else frozenset({"preservation_scope"})
                    ),
                )
            if validation_projection(
                before,
                f"{label} original",
                require_witness=scalar(before, "validation_witness_schema") == "1",
                enforce_witness_semantics=False,
            ) != projection:
                raise RestructureError(f"{label} prior validation authority mismatch")
            if record["prior_effective_projection_digest"] != projection_digest(
                projection
            ):
                raise RestructureError(f"{label} prior projection digest mismatch")
            if record["kind"] in {
                "standing_authorization_adoption", "stopped_standing_authorization_adoption",
            }:
                validate_standing_authorization_adoption(
                    record, chain[index - 1] if index else None, label,
                )
            elif record["kind"] in REPAIR_REBIND_KINDS:
                validate_repair_metadata_record(record, chain[:index], label)
            elif apply_exact_replacements(
                record["original_content"], record["replacements"],
                kind=record["kind"], label=label,
            ) != record["updated_content"]:
                raise RestructureError(f"{label} replacement reproduction mismatch")
            if record["kind"] == "rebind":
                if manifest_identity_values(before) != manifest_identity_values(after):
                    raise RestructureError(f"{label} changes protected plan identity")
                if record["promoted_preservation_path"] is not None:
                    raise RestructureError(f"{label} has an invalid promotion")
            elif record["kind"] == "reservation":
                if record["promoted_preservation_path"] is not None:
                    raise RestructureError(f"{label} has an invalid promotion")
                authorized_field = validate_reservation_authorization(
                    record,
                    before,
                    after,
                    state["expected_preservation"],
                    label,
                )
                if any(
                    before.get(field) != after.get(field)
                    for field in REBIND_PROTECTED_FIELDS - {authorized_field}
                ):
                    raise RestructureError(
                        f"{label} reservation changes protected plan identity"
                    )
            elif record["kind"] == "lineage_rebind":
                if record["promoted_preservation_path"] is not None:
                    raise RestructureError(f"{label} has an invalid promotion")
                validate_lineage_reference_transition(
                    before,
                    after,
                    record["replacements"],
                    label,
                )
            elif record["kind"] == "activation":
                if pending_repair_record(chain[:index], path) is not None:
                    raise RestructureError(f"{label} generic activation cannot replace checked repair proof")
                protected = REBIND_PROTECTED_FIELDS - {"status", "preservation_scope"}
                if any(before.get(field) != after.get(field) for field in protected):
                    raise RestructureError(
                        f"{label} activation changes protected plan identity"
                    )
                if (
                    scalar(before, "status") != "deferred"
                    or scalar(after, "status") != "in_progress"
                    or not scalar(before, "completion_deferred_reason").strip()
                    or scalar(after, "completion_deferred_reason")
                ):
                    raise RestructureError(f"{label} activation state mismatch")
                validate_activation_reference_transition(
                    after,
                    record["updated_content"],
                    record["replacements"],
                    record["promoted_preservation_path"],
                    label,
                )
                validate_activation_promotion(
                    before,
                    after,
                    record["promoted_preservation_path"],
                    label,
                )
            validate_current_plan_rules(after, f"{label} updated")
            projection = validate_validation_transition(
                before,
                after,
                record["replacements"],
                activation=record["kind"] != "rebind",
                label=label,
            )
            if projection != record["resulting_validation_projection"]:
                raise RestructureError(f"{label} resulting projection mismatch")
            previous_content = record["updated_content"]
        assert previous_content is not None
        if pending_commit is not None:
            previous_content = committed_plan_bytes(
                pending_commit,
                path,
                f"pending reservation {path}",
            )
        replan_original = state.get("replan_original_content")
        if (
            state["lifecycle"] == "replanned"
            and isinstance(replan_original, str)
            and replan_original != state["live_content"]
        ):
            validate_rebind_leaf_lifecycle(
                chain[-1],
                previous_content,
                replan_original,
                f"rebind baseline final projection: {path}",
            )
            stopped_manifest = parse_manifest(state["live_content"])
            reasons = validate_reason_codes(
                items(stopped_manifest, "replan_reason_codes"),
                f"replanned successor {path} reason codes",
            )
            if derive_stopped_source_content(replan_original, reasons) != state[
                "live_content"
            ]:
                raise RestructureError(
                    f"replanned successor stop projection mismatch: {path}"
                )
        else:
            if not reconciled_pre_boundary_archive(
                reconciliations,
                path,
                previous_content,
                state,
            ):
                validate_rebind_leaf_lifecycle(
                    chain[-1],
                    previous_content,
                    state["live_content"],
                    f"rebind baseline final projection: {path}",
                )
        live_manifest = parse_manifest(state["live_content"])
        if validation_projection(
            live_manifest,
            f"live rebound successor {path}",
            require_witness=projection["validation_witness_schema"] == 1,
        ) != projection:
            raise RestructureError(
                f"live rebound successor validation projection mismatch: {path}"
            )
        effective[path] = projection
    return effective


def verify_prerequisite_lifecycle(
    entry: dict[str, Any],
    contract_path: str,
) -> dict[str, Any]:
    path = entry["path"]
    plan_id = entry["id"]
    active = active_records_for_successor(plan_id, path)
    checked = checked_paths_for_successor(plan_id, path)
    replanned = replanned_records_for_id(plan_id, path)
    if sum((bool(active), bool(checked), bool(replanned))) != 1:
        raise RestructureError(f"prerequisite plan lifecycle is ambiguous: {path}")
    checked_archive: str | None = None
    if active:
        target = ROOT / path
        expected_status = active[0][2]
        lifecycle = "active"
    elif checked:
        target = ROOT / checked[0]
        checked_archive = checked[0]
        expected_status = "checked"
        lifecycle = "checked"
    else:
        archive_path, owning_contract = replanned[0]
        target = ROOT / archive_path
        expected_status = "replanned"
        lifecycle = "replanned"
        if owning_contract == contract_path:
            raise RestructureError(f"prerequisite cannot be its own contract source: {path}")
    if not target.is_file():
        raise RestructureError(f"missing prerequisite lifecycle file: {path}")
    live_text = target.read_text(encoding="utf-8")
    live = parse_manifest(live_text)
    base = parse_manifest(entry["content"])
    if checked_archive is not None:
        status_matches = archive_is_closed(live_text, checked_archive)
    else:
        status_matches = scalar(live, "status") == expected_status
    if not status_matches:
        raise RestructureError(f"prerequisite lifecycle status mismatch: {path}")
    protected = REBIND_PROTECTED_FIELDS - {
        "status",
        "replan_source",
        "replan_sources",
        "replan_contract",
        "successor_plans",
        "inherited_acceptance_digests",
        "integration_source_ids",
    }
    for field in protected:
        if live.get(field) != base.get(field):
            raise RestructureError(f"prerequisite contract drift in {field}: {path}")
    projection = {
        key: entry[key]
        for key in (
            "authoritative_validation",
            "authoritative_validation_digest",
            "validation_witness_schema",
            "validation_witness_map_digest",
        )
    }
    validate_projection(
        projection,
        live,
        f"prerequisite lifecycle {path}",
    )
    return {
        "live_content": target.read_text(encoding="utf-8"),
        "live_manifest": live,
        "live_path": str(target.relative_to(ROOT)),
        "lifecycle": lifecycle,
    }


def verify_schema_three_contract(
    contract_path: str,
    contract_bytes: bytes,
    contract: dict[str, Any],
    indexed_rows: list[tuple[str, str, str]],
    rebind_record_digests: set[str],
    live_successors: dict[str, dict[str, Any]],
    contract_digests: dict[str, str],
    direct_active_sources: dict[str, str],
    schema_version: int = 3,
    registered_sources: dict[str, str] | None = None,
) -> None:
    contract_fields = {
        "schema_version",
        "created_at",
        "contract_path",
        "source_head",
        "sources",
        "dirty_product_paths",
        "successors",
        "prerequisite_plans",
        "rebind_record_digests",
    }
    if schema_version in OWNER_CONTINUATION_SCHEMA_VERSIONS:
        contract_fields = contract_fields | {"owner_continuation_authorization"}
    promotion_fields_present = {
        "promoted_dirty_paths",
        "successor_id_reservations",
    } & set(contract)
    if promotion_fields_present:
        if promotion_fields_present != {
            "promoted_dirty_paths",
            "successor_id_reservations",
        }:
            raise RestructureError(
                f"schema-{schema_version} contract {contract_path} has an incomplete "
                "dirty-path promotion record"
            )
        if schema_version not in DIRTY_PROMOTION_SCHEMA_VERSIONS:
            raise RestructureError(
                f"schema-{schema_version} contract {contract_path} cannot promote "
                "dirty paths"
            )
        contract_fields |= promotion_fields_present
    exact_object(
        contract,
        contract_fields,
        f"schema-{schema_version} contract {contract_path}",
    )
    if schema_version in OWNER_CONTINUATION_SCHEMA_VERSIONS:
        validate_owner_continuation_authorization(
            contract["owner_continuation_authorization"]
        )
        for entry in [*contract["successors"], *contract["prerequisite_plans"]]:
            if not isinstance(entry, dict) or not isinstance(entry.get("content"), str):
                raise RestructureError(
                    f"schema-{schema_version} contract {contract_path} has an invalid created plan"
                )
            validate_created_plan_admission(
                parse_manifest(entry["content"]),
                f"schema-{schema_version} contract {contract_path} plan {entry.get('path')}",
            )
    if contract["contract_path"] != contract_path:
        raise RestructureError("schema-3 contract identity mismatch")
    try:
        datetime.fromisoformat(contract["created_at"])
    except (TypeError, ValueError) as exc:
        raise RestructureError("schema-3 contract timestamp is invalid") from exc
    if (
        not isinstance(contract["source_head"], str)
        or not re.fullmatch(r"[0-9a-f]{40}", contract["source_head"])
    ):
        raise RestructureError("schema-3 contract source HEAD is invalid")
    sources = contract["sources"]
    if not isinstance(sources, list) or not sources:
        raise RestructureError("schema-3 contract has no sources")
    source_infos: list[dict[str, Any]] = []
    source_paths: list[str] = []
    source_ids: list[str] = []
    expected_rows: list[tuple[str, str, str]] = []
    for index, raw_source in enumerate(sources):
        if not isinstance(raw_source, dict):
            raise RestructureError(f"schema-3 source {index} is not an object")
        if "source_kind" in raw_source:
            source_kind = raw_source["source_kind"]
            if not isinstance(source_kind, str) or source_kind not in SOURCE_KINDS:
                raise RestructureError(
                    f"schema-3 source {index} declares an unknown source kind"
                )
            source_fields = SCHEMA_THREE_SOURCE_FIELDS | {"source_kind"}
            if source_kind == "contract_successor":
                source_fields = source_fields | SCHEMA_THREE_CONTRACT_SOURCE_FIELDS
        else:
            source_kind = "contract_successor"
            source_fields = (
                SCHEMA_THREE_SOURCE_FIELDS | SCHEMA_THREE_CONTRACT_SOURCE_FIELDS
            )
        source = exact_object(
            raw_source,
            source_fields,
            f"schema-3 source {index}",
        )
        path = normalized_path(source["path"], PLAN_PATH_RE, "schema-3 source path")
        match = PLAN_PATH_RE.fullmatch(path)
        assert match
        if source["id"] != match.group(1) or source["head"] != contract["source_head"]:
            raise RestructureError("schema-3 source identity mismatch")
        if index == 0:
            validate_canonical_stopped_manifest(
                parse_manifest(source["original_content"]),
                "schema-3 first source",
                expected_reason_codes=source["reason_codes"],
            )
        else:
            validate_reason_codes(
                source["reason_codes"],
                f"schema-3 source {index} reason_codes",
            )
        if (
            sha256(source["original_content"].encode("utf-8"))
            != source["original_plan_digest"]
            or sha256(source["stopped_content"].encode("utf-8"))
            != source["stopped_plan_digest"]
            or derive_stopped_source_content(
                source["original_content"],
                source["reason_codes"],
            )
            != source["stopped_content"]
            or acceptance_records(source["original_content"]) != source["acceptance"]
        ):
            raise RestructureError("schema-3 source content mismatch")
        accepted_digests = [record["digest"] for record in source["acceptance"]]
        accepted_map = {
            record["digest"]: record["text"] for record in source["acceptance"]
        }
        if (
            source["acceptance_digests"] != accepted_digests
            or source["acceptance_text_by_digest"] != accepted_map
        ):
            raise RestructureError("schema-3 source acceptance projection mismatch")
        if source_kind == "contract_successor":
            source_contract_path = normalized_path(
                source["source_contract_path"],
                CONTRACT_PATH_RE,
                "schema-3 source contract path",
            )
            source_contract = ROOT / source_contract_path
            if (
                not source_contract.is_file()
                or sha256(read_regular_file(source_contract, source_contract_path))
                != source["source_contract_digest"]
            ):
                raise RestructureError("schema-3 source contract digest mismatch")
        else:
            if path in direct_active_sources:
                raise RestructureError(
                    f"direct active source is reconstructed twice: {path}"
                )
            direct_active_sources[path] = contract_path
        archive_path = normalized_path(
            source["archive_path"],
            ARCHIVE_PATH_RE,
            "schema-3 source archive path",
        )
        archive_file = ROOT / archive_path
        if not archive_file.is_file():
            raise RestructureError("schema-3 source archive is missing")
        source_paths.append(path)
        source_ids.append(source["id"])
        expected_rows.append((source["id"], archive_path, contract_path))
        source_infos.append(source)
    if (
        len(source_paths) != len(set(source_paths))
        or len(source_ids) != len(set(source_ids))
        or sorted(indexed_rows) != sorted(expected_rows)
    ):
        raise RestructureError("schema-3 source index mapping is incomplete")
    successor_paths = [
        normalized_path(
            raw["path"],
            PLAN_PATH_RE,
            "schema-3 successor path",
        )
        for raw in contract["successors"]
        if isinstance(raw, dict) and "path" in raw
    ]
    if len(successor_paths) != len(contract["successors"]):
        raise RestructureError("schema-3 successor list is invalid")
    for source in source_infos:
        archive = parse_manifest(
            (ROOT / source["archive_path"]).read_text(encoding="utf-8")
        )
        if (
            scalar(archive, "status") != "replanned"
            or items(archive, "replan_sources") != source_paths
            or scalar(archive, "replan_contract") != contract_path
            or items(archive, "successor_plans") != successor_paths
            or items(archive, "inherited_acceptance_digests")
            != source["acceptance_digests"]
            or items(archive, "acceptance")
            != [record["text"] for record in source["acceptance"]]
        ):
            raise RestructureError("schema-3 source archive lineage mismatch")
    validated_successors: list[dict[str, Any]] = []
    for index, raw in enumerate(contract["successors"]):
        successor = exact_object(
            raw,
            {
                "id",
                "path",
                "content_digest",
                "content",
                "acceptance_mappings",
                "integration_source_ids",
                "authoritative_validation",
                "authoritative_validation_digest",
                "validation_witness_schema",
                "validation_witness_map_digest",
            },
            f"schema-3 contract successor {index}",
        )
        validated = validate_schema_three_successor(
            {
                key: successor[key]
                for key in (
                    "id",
                    "path",
                    "content",
                    "acceptance_mappings",
                    "integration_source_ids",
                )
            },
            label=f"schema-3 contract successor {index}",
            contract_path=contract_path,
            source_infos=source_infos,
            all_plan_paths=successor_paths,
        )
        if (
            successor["content_digest"] != validated["content_digest"]
            or {
                key: successor[key]
                for key in (
                    "authoritative_validation",
                    "authoritative_validation_digest",
                    "validation_witness_schema",
                    "validation_witness_map_digest",
                )
            }
            != validated["validation_projection"]
        ):
            raise RestructureError("schema-3 successor projection mismatch")
        validated_successors.append(validated)
    validate_schema_three_integration_coverage(
        validated_successors,
        source_infos,
    )
    contract_preservation: list[str] = []
    contract_scopes: list[list[str]] = []
    for successor in validated_successors:
        path = successor["path"]
        active = active_records_for_successor(successor["id"], path)
        checked = checked_paths_for_successor(successor["id"], path)
        backlog = backlog_paths_for_successor(successor["id"], path)
        shelved = shelved_paths_for_successor(successor["id"], path)
        replanned = replanned_records_for_id(successor["id"], path)
        if sum(
            (bool(active), bool(checked), bool(backlog), bool(shelved), bool(replanned))
        ) != 1:
            raise RestructureError(f"schema-3 successor lifecycle is ambiguous: {path}")
        checked_archive: str | None = None
        if active:
            live_file = ROOT / path
            expected_status = active[0][2]
            lifecycle = "active"
            replan_original_content = None
        elif checked:
            live_file = ROOT / checked[0]
            checked_archive = checked[0]
            expected_status = "checked"
            lifecycle = "checked"
            replan_original_content = None
        elif backlog:
            reject_symlink_ancestors(backlog[0], include_target=True)
            live_file = ROOT / backlog[0]
            expected_status = "backlog"
            lifecycle = "backlog"
            replan_original_content = None
        elif shelved:
            reject_symlink_ancestors(shelved[0], include_target=True)
            live_file = ROOT / shelved[0]
            expected_status = "shelved"
            lifecycle = "shelved"
            replan_original_content = None
        else:
            replanned_state = validate_replanned_successor(
                successor["id"],
                path,
                successor["acceptance_digests"],
                items(successor["manifest"], "acceptance"),
                None,
                None,
                registered_sources,
            )
            live_content = replanned_state["stopped_content"]
            replan_original_content = replanned_state["original_content"]
            live_file = None
            expected_status = replanned_state["effective_status"]
            lifecycle = "replanned"
        if live_file is not None and not live_file.is_file():
            raise RestructureError(f"schema-3 successor file is missing: {path}")
        if live_file is not None:
            live_content = live_file.read_text(encoding="utf-8")
        live_manifest = parse_manifest(live_content)
        if checked_archive is not None:
            status_matches = archive_is_closed(live_content, checked_archive)
        else:
            status_matches = scalar(live_manifest, "status") == expected_status
        if not status_matches:
            raise RestructureError(f"schema-3 successor lineage mismatch: {path}")
        if lifecycle != "replanned" and (
            items(live_manifest, "replan_sources") != source_paths
            or scalar(live_manifest, "replan_contract") != contract_path
            or items(live_manifest, "inherited_acceptance_digests")
            != successor["acceptance_digests"]
            or items(live_manifest, "acceptance")
            != items(successor["manifest"], "acceptance")
        ):
            raise RestructureError(f"schema-3 successor lineage mismatch: {path}")
        contract_preservation.extend(successor["preservation_scope"])
        contract_scopes.append(items(successor["manifest"], "write_scope"))
        if path in live_successors:
            raise RestructureError(
                f"live successor is owned by multiple contracts: {path}"
            )
        live_successors[path] = {
            "contract_path": contract_path,
            "contract_digest": sha256(contract_bytes),
            "base_manifest": successor["manifest"],
            "base_content": successor["content"],
            "base_projection": successor["validation_projection"],
            "expected_preservation": successor["preservation_scope"],
            "live_manifest": live_manifest,
            "live_content": live_content,
            "live_path": (
                str(live_file.relative_to(ROOT)) if live_file is not None else None
            ),
            "lifecycle": lifecycle,
            "replan_original_content": replan_original_content,
            "enforce_projection_semantics": True,
            "role": "successor",
        }
    prerequisites = contract["prerequisite_plans"]
    if not isinstance(prerequisites, list):
        raise RestructureError("schema-3 prerequisite list is invalid")
    prerequisite_paths: set[str] = set()
    validated_prerequisites: list[dict[str, Any]] = []
    for index, raw in enumerate(prerequisites):
        prerequisite = exact_object(
            raw,
            {
                "id",
                "path",
                "content_digest",
                "content",
                "authorization",
                "authoritative_validation",
                "authoritative_validation_digest",
                "validation_witness_schema",
                "validation_witness_map_digest",
            },
            f"schema-3 prerequisite {index}",
        )
        validated = validate_prerequisite_plan(
            {
                key: prerequisite[key]
                for key in ("id", "path", "content", "authorization")
            },
            f"schema-3 prerequisite {index}",
        )
        if (
            prerequisite["content_digest"] != validated["content_digest"]
            or {
                key: prerequisite[key]
                for key in (
                    "authoritative_validation",
                    "authoritative_validation_digest",
                    "validation_witness_schema",
                    "validation_witness_map_digest",
                )
            }
            != validated["validation_projection"]
        ):
            raise RestructureError("schema-3 prerequisite projection mismatch")
        prerequisite_paths.add(prerequisite["path"])
        contract_preservation.extend(validated["preservation_scope"])
        contract_scopes.append(items(validated["manifest"], "write_scope"))
        lifecycle_state = verify_prerequisite_lifecycle(
            prerequisite,
            contract_path,
        )
        if prerequisite["path"] in live_successors:
            raise RestructureError(
                f"prerequisite is owned by multiple contracts: {prerequisite['path']}"
            )
        live_successors[prerequisite["path"]] = {
            "contract_path": contract_path,
            "contract_digest": sha256(contract_bytes),
            "base_manifest": validated["manifest"],
            "base_content": prerequisite["content"],
            "base_projection": validated["validation_projection"],
            "expected_preservation": validated["preservation_scope"],
            **lifecycle_state,
            "enforce_projection_semantics": True,
            "role": "prerequisite",
        }
        validated_prerequisites.append(validated)
    referenced = {
        predecessor
        for successor in validated_successors
        for predecessor in predecessor_paths(
            successor["manifest"],
            successor["path"],
        )
        if predecessor in prerequisite_paths
    }
    prerequisite_order = {
        entry["path"]: index
        for index, entry in enumerate(validated_prerequisites)
    }
    dependencies: dict[str, list[str]] = {}
    for prerequisite in validated_prerequisites:
        path = prerequisite["path"]
        dependencies[path] = [
            predecessor
            for predecessor in predecessor_paths(
                prerequisite["manifest"],
                path,
            )
            if predecessor in prerequisite_paths
        ]
        if any(
            prerequisite_order[dependency] >= prerequisite_order[path]
            for dependency in dependencies[path]
        ):
            raise RestructureError(
                "schema-3 prerequisite ordering is invalid"
            )
    pending = list(referenced)
    while pending:
        path = pending.pop()
        for dependency in dependencies[path]:
            if dependency not in referenced:
                referenced.add(dependency)
                pending.append(dependency)
    if referenced != prerequisite_paths:
        raise RestructureError("schema-3 prerequisite mapping is incomplete")
    contract_dirty_paths = validate_dirty_product_path_list(
        contract["dirty_product_paths"],
        f"schema-{schema_version} contract dirty_product_paths",
    )
    promoted_dirty = (
        validate_promoted_dirty_paths(
            contract["promoted_dirty_paths"],
            actual_dirty=contract_dirty_paths,
            created_entries=[
                *validated_successors,
                *validated_prerequisites,
            ],
            label=f"schema-{schema_version} contract promoted_dirty_paths",
        )
        if promotion_fields_present
        else []
    )
    expected_preservation = sorted(
        set(contract_dirty_paths) - set(promoted_dirty)
    )
    if (
        len(contract_preservation) != len(set(contract_preservation))
        or sorted(contract_preservation) != expected_preservation
    ):
        raise RestructureError("schema-3 preservation mapping is invalid")
    reject_preservation_write_overlap(
        contract_preservation,
        contract_scopes,
        f"schema-3 contract {contract_path}",
    )
    if promotion_fields_present:
        validate_successor_id_reservations(
            contract["successor_id_reservations"],
            created_entries=[*validated_successors, *validated_prerequisites],
            verify_live=False,
            label=f"schema-{schema_version} contract successor_id_reservations",
        )
    digests = contract["rebind_record_digests"]
    if (
        not isinstance(digests, list)
        or len(digests) != len(set(digests))
        or any(value not in rebind_record_digests for value in digests)
    ):
        raise RestructureError("schema-3 rebind record mapping is invalid")
    contract_digests[contract_path] = sha256(contract_bytes)


SHELVED_DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


def validate_repository_shelved_plans() -> None:
    """Require every shelved plan to record why and when it was shelved.

    A shelved plan is one the owner decided not to implement. Without a written
    reason and date the location becomes a place where work stops for reasons
    nobody can reconstruct, which is the failure this location exists to
    prevent, so a missing or blank field is rejected rather than defaulted.
    """

    for base in PLAN_FILE_BASES:
        if base == "docs/plan/shelved":
            continue
        other = ROOT / base
        if not other.is_dir():
            continue
        for entry in sorted(other.glob("**/[0-9][0-9][0-9]-*.md")):
            manifest = parse_manifest(entry.read_text(encoding="utf-8"))
            if scalar(manifest, "status") == "shelved":
                raise RestructureError(
                    "shelved status is written only under docs/plan/shelved: "
                    f"{entry.relative_to(ROOT)}"
                )
    directory = ROOT / "docs/plan/shelved"
    if not directory.is_dir():
        return
    for entry in sorted(directory.glob("**/[0-9][0-9][0-9]-*.md")):
        path = str(entry.relative_to(ROOT))
        manifest = parse_manifest(entry.read_text(encoding="utf-8"))
        if scalar(manifest, "status") != "shelved":
            raise RestructureError(f"shelved plan status must be shelved: {path}")
        if not scalar(manifest, "shelved_reason").strip():
            raise RestructureError(f"shelved plan requires shelved_reason: {path}")
        shelved_at = scalar(manifest, "shelved_at").strip()
        if not SHELVED_DATE_RE.fullmatch(shelved_at):
            raise RestructureError(
                f"shelved plan requires shelved_at as YYYY-MM-DD: {path}"
            )


def verify_repository_contracts(
    *,
    legacy_stopped_sources: set[str] | None = None,
    pending_reservations: dict[str, str] | None = None,
    pending_standing_adoption: dict[str, Any] | None = None,
) -> dict[str, Any]:
    allowed_legacy_stopped_sources = legacy_stopped_sources or set()
    registered_sources = load_pre_boundary_contract_sources()
    validate_repository_active_predecessors()
    validate_repository_plan_id_reservations()
    validate_repository_shelved_plans()
    validate_active_plan_context_files()
    validate_live_plan_archived_context_references()
    validate_live_plan_reference_targets()
    # Stage D-3 (#136) retired the shipped replanned index, and the update
    # validator classifies its deletion as safe: an absent index is an
    # empty index, not a defect (batch D3-B8).
    rows = (
        replanned_rows(REPLANNED_INDEX.read_text(encoding="utf-8"))
        if REPLANNED_INDEX.is_file()
        else []
    )
    immutable_history = historical_contract_snapshot(rows)
    baseline_content = rebind_baseline_content()
    rebind_records = load_rebind_baseline()
    if pending_standing_adoption is not None:
        rebind_records = [*rebind_records, pending_standing_adoption]
    rebind_record_digests = {
        record["record_digest"] for record in rebind_records
    }
    first_rebind_original = {
        record["plan_path"]: record["original_content"]
        for record in reversed(rebind_records)
    }
    companion_records: list[dict[str, Any]] = []
    live_successors: dict[str, dict[str, Any]] = {}
    contract_digests: dict[str, str] = {}
    replanned_sources: dict[str, dict[str, str]] = {}

    def register_verified_source(
        path: str, archive: str, original: str, stopped: str
    ) -> None:
        if path in replanned_sources:
            raise RestructureError(
                f"replanned source is owned by multiple contracts: {path}"
            )
        replanned_sources[path] = {
            "archive_path": archive,
            "original_content": original,
            "stopped_content": stopped,
        }

    rows_by_contract: dict[str, list[tuple[str, str, str]]] = {}
    for row in rows:
        rows_by_contract.setdefault(row[2], []).append(row)
    verified_schema_three: set[str] = set()
    direct_active_sources: dict[str, str] = {}
    for plan_id, archive_path, contract_path in rows:
        normalized_path(archive_path, ARCHIVE_PATH_RE, "replanned archive path")
        normalized_path(contract_path, CONTRACT_PATH_RE, "replanned contract path")
        reject_symlink_ancestors(archive_path, include_target=True)
        reject_symlink_ancestors(contract_path, include_target=True)
        archive_file = ROOT / archive_path
        contract_file = ROOT / contract_path
        if not archive_file.is_file() or not contract_file.is_file():
            raise RestructureError(f"missing replanned archive or contract for {plan_id}")
        try:
            contract_bytes = contract_file.read_bytes()
            contract = json.loads(contract_bytes)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RestructureError(f"invalid durable contract for {plan_id}: {exc}") from exc
        schema_version = contract.get("schema_version") if isinstance(contract, dict) else None
        if schema_version in {3, 4}:
            if contract_path in verified_schema_three:
                continue
            verify_schema_three_contract(
                contract_path,
                contract_bytes,
                contract,
                rows_by_contract[contract_path],
                rebind_record_digests,
                live_successors,
                contract_digests,
                direct_active_sources,
                schema_version=schema_version,
                registered_sources=registered_sources,
            )
            for source in contract["sources"]:
                register_verified_source(
                    source["path"], source["archive_path"],
                    source["original_content"], source["stopped_content"],
                )
            verified_schema_three.add(contract_path)
            continue
        if schema_version not in {1, 2}:
            raise RestructureError(f"contract identity mismatch for {plan_id}")
        if len(rows_by_contract[contract_path]) != 1:
            raise RestructureError(
                f"single-source contract has multiple replanned index rows: {contract_path}"
            )
        exact_object(
            contract,
            {"schema_version", "created_at", "contract_path", "source", "reason_codes", "dirty_product_paths", "archive_path", "successors"},
            f"contract {plan_id}",
        )
        if contract["contract_path"] != contract_path:
            raise RestructureError(f"contract identity mismatch for {plan_id}")
        if contract["archive_path"] != archive_path:
            raise RestructureError(f"contract archive mismatch for {plan_id}")
        try:
            datetime.fromisoformat(contract["created_at"])
        except (TypeError, ValueError) as exc:
            raise RestructureError(f"contract timestamp is invalid for {plan_id}") from exc
        source = exact_object(
            contract["source"], {"path", "head", "plan_digest", "acceptance", "content"}, f"contract source {plan_id}"
        )
        source_path = normalized_path(source["path"], PLAN_PATH_RE, "contract source path")
        source_match = PLAN_PATH_RE.fullmatch(source_path)
        assert source_match
        if source_match.group(1) != plan_id:
            raise RestructureError(f"replanned index and source id mismatch for {plan_id}")
        if Path(archive_path).name != Path(source_path).name:
            raise RestructureError(f"replanned archive basename mismatch for {plan_id}")
        if not isinstance(source["content"], str) or sha256(source["content"].encode()) != source["plan_digest"]:
            raise RestructureError(f"contract source content digest mismatch for {plan_id}")
        if acceptance_records(source["content"]) != source["acceptance"]:
            raise RestructureError(f"contract source acceptance mismatch for {plan_id}")
        source_manifest = parse_manifest(source["content"])
        reconciled_status = pre_boundary_contract_source_status(
            registered_sources, contract_path, source_manifest
        )
        if reconciled_status is None:
            if scalar(source_manifest, "status") != "replan_required":
                raise RestructureError(f"contract source status mismatch for {plan_id}")
            validate_canonical_stopped_manifest(
                source_manifest,
                f"contract source {plan_id}",
                expected_reason_codes=contract["reason_codes"],
            )
        else:
            validate_reason_codes(
                contract["reason_codes"],
                f"contract source {plan_id} contract reason_codes",
            )
        contract_digest = sha256(contract_bytes)
        contract_digests[contract_path] = contract_digest
        source_records = source["acceptance"]
        source_digests = [record["digest"] for record in source_records]
        source_text_by_digest = {record["digest"]: record["text"] for record in source_records}
        successors = contract["successors"]
        if not isinstance(successors, list) or not successors:
            raise RestructureError(f"contract has no successors for {plan_id}")
        paths: list[str] = []
        mapped: set[str] = set()
        integration_count = 0
        contract_preservation: list[str] = []
        contract_write_scopes: list[list[str]] = []
        preservation_declared = False
        preservation_mode: bool | None = None
        live_companion_successors: list[dict[str, Any]] = []
        for index, raw_successor in enumerate(successors):
            successor_keys = {
                "id",
                "path",
                "content_digest",
                "content",
                "acceptance_digests",
                "integration",
            }
            if schema_version == 2:
                successor_keys.update(
                    {
                        "authoritative_validation",
                        "authoritative_validation_digest",
                        "validation_witness_schema",
                        "validation_witness_map_digest",
                    }
                )
            successor = exact_object(
                raw_successor,
                successor_keys,
                f"contract successor {plan_id}/{index}",
            )
            path = normalized_path(successor["path"], PLAN_PATH_RE, "contract successor path")
            match = PLAN_PATH_RE.fullmatch(path)
            assert match
            if successor["id"] != match.group(1):
                raise RestructureError(f"contract successor id mismatch for {plan_id}")
            if not isinstance(successor["content"], str) or sha256(successor["content"].encode()) != successor["content_digest"]:
                raise RestructureError(f"contract successor content digest mismatch for {plan_id}")
            successor_manifest = parse_manifest(successor["content"])
            projection = (
                {
                    "authoritative_validation": successor["authoritative_validation"],
                    "authoritative_validation_digest": successor[
                        "authoritative_validation_digest"
                    ],
                    "validation_witness_schema": successor[
                        "validation_witness_schema"
                    ],
                    "validation_witness_map_digest": successor[
                        "validation_witness_map_digest"
                    ],
                }
                if schema_version == 2
                else None
            )
            if schema_version == 2:
                validate_projection(
                    projection,
                    successor_manifest,
                    f"contract successor {plan_id}/{index}",
                )
            has_preservation = "preservation_scope" in successor_manifest
            preservation_declared = preservation_declared or has_preservation
            if schema_version == 2:
                if preservation_mode is None:
                    preservation_mode = has_preservation
                elif preservation_mode != has_preservation:
                    raise RestructureError(
                        f"contract successors mix preservation schemas for {plan_id}"
                    )
            expected_preservation = (
                preservation_scope(
                    successor_manifest,
                    f"contract successor {plan_id}/{index}",
                    required=True,
                )
                if has_preservation
                else None
            )
            if expected_preservation is not None:
                contract_preservation.extend(expected_preservation)
                contract_write_scopes.append(items(successor_manifest, "write_scope"))
            digests = successor["acceptance_digests"]
            if not isinstance(digests, list) or not digests or len(digests) != len(set(digests)):
                raise RestructureError(f"contract successor mapping is invalid for {plan_id}")
            if any(digest not in source_text_by_digest for digest in digests):
                raise RestructureError(f"contract successor mapping is unknown for {plan_id}")
            if digests != [digest for digest in source_digests if digest in set(digests)]:
                raise RestructureError(f"contract successor mapping order mismatch for {plan_id}")
            if items(successor_manifest, "inherited_acceptance_digests") != digests:
                raise RestructureError(f"contract successor lineage mismatch for {plan_id}")
            expected_successor_acceptance = [source_text_by_digest[digest] for digest in digests]
            if items(successor_manifest, "acceptance") != expected_successor_acceptance:
                raise RestructureError(f"contract successor acceptance mismatch for {plan_id}")
            reject_symlink_ancestors(path, include_target=True)
            active_file = ROOT / path
            active_records = active_records_for_successor(successor["id"], path)
            checked_paths = checked_paths_for_successor(successor["id"], path)
            backlog_paths = backlog_paths_for_successor(successor["id"], path)
            shelved_paths = shelved_paths_for_successor(successor["id"], path)
            replanned_records = replanned_records_for_id(successor["id"], path)
            if sum(
                (
                    bool(active_records),
                    bool(checked_paths),
                    bool(backlog_paths),
                    bool(shelved_paths),
                    bool(replanned_records),
                )
            ) > 1:
                raise RestructureError(f"successor has ambiguous durable records: {path}")
            if len(checked_paths) > 1:
                raise RestructureError(f"successor has multiple checked index entries: {path}")
            if active_file.is_file() and not active_records:
                raise RestructureError(f"successor has an unindexed active file: {path}")
            checked_archive: str | None = None
            if active_records:
                if not active_file.is_file():
                    raise RestructureError(f"missing active successor plan: {path}")
                expected_live_status = active_records[0][2]
                if expected_live_status not in ACTIVE_PLAN_STATUSES:
                    raise RestructureError(f"invalid active successor status: {path}")
                live_successor_file = active_file
                lifecycle = "active"
                replan_original_content = None
            elif checked_paths:
                reject_symlink_ancestors(checked_paths[0], include_target=True)
                live_successor_file = ROOT / checked_paths[0]
                if not live_successor_file.is_file():
                    raise RestructureError(f"missing checked successor plan for {plan_id}: {checked_paths[0]}")
                expected_live_status = "checked"
                lifecycle = "checked"
                replan_original_content = None
                checked_archive = checked_paths[0]
            elif backlog_paths:
                reject_symlink_ancestors(backlog_paths[0], include_target=True)
                live_successor_file = ROOT / backlog_paths[0]
                if not live_successor_file.is_file():
                    raise RestructureError(f"missing backlog successor plan for {plan_id}: {backlog_paths[0]}")
                expected_live_status = "backlog"
                lifecycle = "backlog"
                replan_original_content = None
            elif shelved_paths:
                reject_symlink_ancestors(shelved_paths[0], include_target=True)
                live_successor_file = ROOT / shelved_paths[0]
                if not live_successor_file.is_file():
                    raise RestructureError(
                        f"missing shelved successor plan for {plan_id}: {shelved_paths[0]}"
                    )
                expected_live_status = "shelved"
                lifecycle = "shelved"
                replan_original_content = None
            elif replanned_records:
                replanned_state = validate_replanned_successor(
                    successor["id"],
                    path,
                    digests,
                    expected_successor_acceptance,
                    None,
                    None,
                    registered_sources,
                )
                live_content = replanned_state["stopped_content"]
                replan_original_content = replanned_state["original_content"]
                live_successor_file = None
                expected_live_status = replanned_state["effective_status"]
                lifecycle = "replanned"
            else:
                raise RestructureError(f"missing live successor plan for {plan_id}: {path}")
            if live_successor_file is not None:
                live_content = live_successor_file.read_text(encoding="utf-8")
            live_successor_manifest = parse_manifest(live_content)
            if checked_archive is not None:
                status_matches = archive_is_closed(live_content, checked_archive)
            else:
                status_matches = scalar(live_successor_manifest, "status") == expected_live_status
            if not status_matches:
                raise RestructureError(f"live successor status mismatch for {plan_id}: {path}")
            if items(live_successor_manifest, "inherited_acceptance_digests") != digests:
                raise RestructureError(f"live successor lineage mismatch for {plan_id}: {path}")
            if items(live_successor_manifest, "acceptance") != expected_successor_acceptance:
                raise RestructureError(f"live successor acceptance mismatch for {plan_id}: {path}")
            state_projection = projection
            if schema_version == 1:
                projection_content = first_rebind_original.get(path, live_content)
                projection_manifest = parse_manifest(projection_content)
                state_projection = validation_projection(
                    projection_manifest,
                    f"live successor {plan_id}/{index}",
                    require_witness=(
                        scalar(
                            projection_manifest,
                            "validation_witness_schema",
                        )
                        == "1"
                    ),
                    enforce_witness_semantics=False,
                )
                if (
                    lifecycle != "replanned"
                    and scalar(
                        projection_manifest,
                        "validation_witness_schema",
                    )
                    == "1"
                ):
                    live_companion_successors.append(
                        {
                            "path": path,
                            "acceptance_digests": digests,
                            **state_projection,
                        }
                    )
            if path in live_successors:
                raise RestructureError(
                    f"live successor is owned by multiple contracts: {path}"
                )
            live_successors[path] = {
                "contract_path": contract_path,
                "contract_digest": contract_digest,
                "base_manifest": successor_manifest,
                "base_content": successor["content"],
                "base_projection": state_projection,
                "expected_preservation": expected_preservation,
                "live_manifest": live_successor_manifest,
                "live_content": live_content,
                "live_path": (
                    str(live_successor_file.relative_to(ROOT))
                    if live_successor_file is not None
                    else None
                ),
                "lifecycle": lifecycle,
                "replan_original_content": replan_original_content,
                "enforce_projection_semantics": schema_version == 2,
                "role": "successor",
            }
            mapped.update(digests)
            paths.append(path)
            if successor["integration"] is True:
                integration_count += 1
                if digests != source_digests or items(successor_manifest, "acceptance") != [record["text"] for record in source_records]:
                    raise RestructureError(f"contract integration baseline mismatch for {plan_id}")
            elif successor["integration"] is not False:
                raise RestructureError(f"contract integration flag is invalid for {plan_id}")
        if len(paths) != len(set(paths)) or mapped != set(source_digests) or integration_count != 1:
            raise RestructureError(f"contract mapping is incomplete or ambiguous for {plan_id}")
        if preservation_declared:
            dirty_paths = contract["dirty_product_paths"]
            if (
                not isinstance(dirty_paths, list)
                or sorted(set(contract_preservation)) != dirty_paths
                or (
                    schema_version == 2
                    and len(contract_preservation) != len(set(contract_preservation))
                )
            ):
                raise RestructureError(
                    f"contract preservation_scope does not match dirty paths for {plan_id}"
                )
            reject_preservation_write_overlap(
                contract_preservation,
                contract_write_scopes,
                f"contract {plan_id}",
            )
        archive_text = archive_file.read_text(encoding="utf-8")
        archive_manifest = parse_manifest(archive_text)
        if scalar(archive_manifest, "status") != "replanned":
            raise RestructureError(f"archive status mismatch for {plan_id}")
        if scalar(archive_manifest, "replan_source") != source["path"]:
            raise RestructureError(f"archive source lineage mismatch for {plan_id}")
        if scalar(archive_manifest, "replan_contract") != contract_path:
            raise RestructureError(f"archive contract lineage mismatch for {plan_id}")
        if items(archive_manifest, "successor_plans") != paths:
            raise RestructureError(f"archive successor lineage mismatch for {plan_id}")
        if items(archive_manifest, "inherited_acceptance_digests") != source_digests:
            raise RestructureError(f"archive acceptance lineage mismatch for {plan_id}")
        if items(archive_manifest, "acceptance") != [record["text"] for record in source_records]:
            raise RestructureError(f"archive acceptance text mismatch for {plan_id}")
        register_verified_source(
            source_path, archive_path, source["content"], source["content"]
        )
        if schema_version == 1 and live_companion_successors:
            companion_records.append(
                {
                    "contract_path": contract_path,
                    "contract_digest": contract_digest,
                    "successors": live_companion_successors,
                }
            )
    companion_text = verify_companion_baseline(companion_records)
    claimed_direct_sources = sorted(
        set(direct_active_sources) & set(live_successors)
    )
    if claimed_direct_sources:
        raise RestructureError(
            "direct active source is also a contract successor: "
            f"{claimed_direct_sources[0]}"
        )
    register_stranded_reference_plans(
        rebind_records,
        live_successors,
        contract_digests,
        replanned_sources,
    )
    effective_projections = verify_rebind_records(
        rebind_records,
        live_successors,
        contract_digests,
        allowed_legacy_stopped_sources,
        pending_reservations or {},
    )
    return {
        "rebind_records": rebind_records,
        "live_successors": live_successors,
        "contract_digests": contract_digests,
        "effective_projections": effective_projections,
        "rebind_baseline_content": baseline_content,
        "companion_text": companion_text,
        "historical_contract_snapshot": immutable_history,
    }


def companion_publication_recorded() -> bool:
    return bool(
        run_git("log", "--all", "--format=%H", "--", COMPANION_PATH).strip()
    )


def companion_absence_allowed() -> bool:
    if companion_publication_recorded() or not ACTIVE_INDEX.is_file():
        return False
    publisher_records = [
        row for row in active_rows(read_active_index(ACTIVE_INDEX))
        if row[0] == "190" or row[1] == COMPANION_PLAN_PATH
    ]
    if len(publisher_records) != 1:
        return False
    plan_id, path, status = publisher_records[0]
    if (
        (plan_id, path) != ("190", COMPANION_PLAN_PATH)
        or status not in {"deferred", "in_progress"}
    ):
        return False
    publisher = ROOT / path
    if not publisher.is_file():
        return False
    publisher_manifest = parse_manifest(publisher.read_text(encoding="utf-8"))
    if (
        scalar(publisher_manifest, "status") != status
        or COMPANION_PATH not in items(publisher_manifest, "write_scope")
    ):
        return False
    for row_id, row_path, _ in active_rows(read_active_index(ACTIVE_INDEX)):
        target = ROOT / row_path
        if not target.is_file():
            return False
        manifest = parse_manifest(target.read_text(encoding="utf-8"))
        if row_id != "190" and COMPANION_PATH in items(manifest, "write_scope"):
            return False
        if COMPANION_PATH in items(manifest, "context_files"):
            return False
    return True


def verify_companion_baseline(records: list[dict[str, Any]]) -> str | None:
    path = ROOT / COMPANION_PATH
    if not path.exists():
        if not records or companion_absence_allowed():
            return None
        raise RestructureError("missing live validation successor companion baseline")
    reject_symlink_ancestors(COMPANION_PATH, include_target=True)
    published = read_regular_file(path, COMPANION_PATH).decode("utf-8")
    try:
        baseline = json.loads(published)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RestructureError("invalid live validation successor companion baseline") from exc
    exact_object(baseline, {"schema_version", "records"}, "companion baseline")
    if baseline["schema_version"] != 1 or baseline["records"] != records:
        raise RestructureError("live validation successor companion baseline mismatch")
    return published


def require_task_worktree(action: str) -> None:
    """Refuse a governed restructuring write outside its bound task worktree.

    A repository that ships no guard keeps its previous behavior. A shipped
    guard that refuses or fails stops the write, so a broken boundary never
    silently allows one.
    """

    try:
        load_worktree_guard_module().require_task_worktree(action=action)
    except RestructureError as error:
        if str(error) == "could not locate worktree_guard.py":
            return
        raise
    except Exception as error:
        raise RestructureError(f"{error}") from error


def reserve_successor_id(request_path: Path) -> str:
    request, request_bytes = read_json_object(
        request_path,
        "successor reservation request",
    )
    request = exact_object(
        request,
        {"schema_version", "source_plan", "lifecycle", "slug", "owner"},
        "successor reservation request",
    )
    if request["schema_version"] != 1:
        raise RestructureError("successor reservation request schema_version must be 1")
    source_plan = normalized_path(
        request["source_plan"],
        PLAN_PATH_RE,
        "successor reservation source_plan",
    )
    source_path = ROOT / source_plan
    if not source_path.is_file():
        raise RestructureError("successor reservation source plan does not exist")
    source_manifest = parse_manifest(source_path.read_text(encoding="utf-8"))
    if scalar(source_manifest, "status") != "replan_required":
        raise RestructureError(
            "successor reservation source plan must be replan_required"
        )
    lifecycle = request["lifecycle"]
    slug = request["slug"]
    owner = request["owner"]
    if (
        lifecycle != "active"
        or not isinstance(slug, str)
        or re.fullmatch(r"[a-z0-9][a-z0-9-]*", slug) is None
        or not isinstance(owner, str)
        or not owner.strip()
        or len(owner.encode("utf-8")) > 200
    ):
        raise RestructureError("successor reservation request fields are invalid")
    input_digest = sha256(request_bytes)
    guard = load_worktree_guard_module()
    try:
        guard.require_task_worktree(action="reserving a restructuring successor id")
        reservation = guard.reserve_plan_id(
            ROOT,
            input_digest=input_digest,
            lifecycle=lifecycle,
            slug=slug,
            owner=owner,
        )
        if (ROOT / reservation["relative_path"]).exists():
            guard.mark_plan_id_written(
                ROOT,
                input_digest=input_digest,
                plan_id=reservation["plan_id"],
            )
            reservation = guard.reserve_plan_id(
                ROOT,
                input_digest=input_digest,
                lifecycle=lifecycle,
                slug=slug,
                owner=owner,
            )
    except Exception as error:
        raise RestructureError(str(error)) from error
    return json.dumps(
        {
            "id": reservation["plan_id"],
            "path": reservation["relative_path"],
            "input_digest": input_digest,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("specification", type=Path, nargs="?")
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--recover", type=Path)
    parser.add_argument("--journal-id")
    parser.add_argument("--reserve-successor-id", type=Path)
    args = parser.parse_args()
    try:
        selected = sum(
            (
                bool(args.verify),
                args.recover is not None,
                args.specification is not None,
                args.reserve_successor_id is not None,
            )
        )
        if selected != 1:
            raise RestructureError(
                "select exactly one specification, --verify, --recover, or "
                "--reserve-successor-id"
            )
        if args.reserve_successor_id is not None:
            if args.journal_id:
                raise RestructureError(
                    "--reserve-successor-id does not accept --journal-id"
                )
            print(reserve_successor_id(args.reserve_successor_id))
        elif args.recover is not None:
            if not args.journal_id or not SHA_RE.fullmatch(args.journal_id):
                raise RestructureError("--recover requires one exact --journal-id")
            print(recover_transaction(args.recover, args.journal_id))
        elif args.verify:
            if args.specification is not None:
                raise RestructureError("--verify does not accept a specification")
            if args.journal_id:
                raise RestructureError("--verify does not accept --journal-id")
            verify_repository_contracts()
            print("replanned contracts verified")
        else:
            if args.specification is None:
                raise RestructureError("missing restructure specification")
            if args.journal_id:
                raise RestructureError("a specification does not accept --journal-id")
            print(execute(args.specification))
    except (OSError, UnicodeError, RestructureError) as exc:
        print(f"plan restructuring failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
