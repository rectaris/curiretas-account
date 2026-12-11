#!/usr/bin/env python3
"""Maintain historical and prospective parent-owned plan execution state."""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import importlib.util
import itertools
import json
import math
import os
import re
import secrets
import shlex
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import ModuleType
from typing import Any


SCHEMA_VERSION = 6
NECESSITY_SCHEMA_VERSION = 8
NECESSITY_POLICY_VERSION = "necessity-1"
NECESSITY_EVENT_MAX_BYTES = 65_536
NECESSITY_RECORD_TYPES = {
    "continuation_assessed", "correction_started", "correction_completed",
    "review_started", "review_failed", "authority_revalidated",
    "repair_classification",
}
MAX_BYTES = 65_536
EXECUTION_STATE_MAX_BYTES = 131_072
CANDIDATE_MANIFEST_MAX_BYTES = 1024 * 1024
# One shared set of per-kind bounds for native review evidence. The capture
# side records a run as completed only within these bounds, and every
# acceptance read of the same evidence kind uses the same bound. The
# candidate-manifest bound above exists only for small structured records
# and must not be reused for session-proportional evidence.
NATIVE_STDOUT_MAX_BYTES = 16 * 1024 * 1024
NATIVE_STDERR_MAX_BYTES = 4 * 1024 * 1024
RESOURCE_EVIDENCE_MAX_BYTES = NATIVE_STDOUT_MAX_BYTES
MAX_EVENTS = 64
MAX_MIGRATION_COMPATIBILITY_EVENTS = 3
INDEPENDENT_REVIEW_LIMIT = 2
MAX_CORRECTIONS = INDEPENDENT_REVIEW_LIMIT - 1
MAX_PARENT_REMEDIATIONS = INDEPENDENT_REVIEW_LIMIT - 1
MAX_DIAGNOSIS_ATTEMPTS = 3
SESSION_CHECKPOINT_SCHEMA_VERSION = 2
REVIEW_RECEIPT_SCHEMA_VERSION = 1
REVIEWER_REGISTRY_SCHEMA_VERSION = 1
CONTINUATION_REGISTRY_SCHEMA_VERSION = 1
CONTINUATION_AUTHORIZATION_SCHEMA_VERSION = 1
ADVERSARIAL_PREFLIGHT_SCHEMA_VERSION = 1
MAX_REGISTRY_RECORD_BYTES = 4096
MAX_CONTINUATION_EPOCH = 1
MAX_CUMULATIVE_REVIEWS = INDEPENDENT_REVIEW_LIMIT * (MAX_CONTINUATION_EPOCH + 1)
# Owner resolution is a terminal transfer of responsibility, not another review
# epoch. It adds no review slot, so its epoch index equals the unchanged
# cumulative maximum and its child admits no formal review at all.
OWNER_RESOLUTION_EPOCH = MAX_CUMULATIVE_REVIEWS
OWNER_RESOLUTION_EPOCH_SCHEMA_VERSION = 4
OWNER_RESOLUTION_AUTHORIZATION_SCHEMA_VERSION = 4
OWNER_RESOLUTION_EVIDENCE_SCHEMA_VERSION = 1
OWNER_ACCEPTANCE_SCHEMA_VERSION = 1
OWNER_RESOLUTION_DIFF_SCHEMA_VERSION = 1
MAX_OWNER_RESOLUTION_PATHS = 64
MAX_OWNER_RESOLUTION_FINDINGS = 16
MAX_OWNER_RESOLUTION_TEXT_BYTES = 400
PLACEHOLDER_AUTHORIZATIONS = {"todo", "tbd", "placeholder", "none", ""}
SESSION_BOUNDARIES = {
    "checked",
    "replanned",
    "repair_required",
    "descope_required",
    "replan_required",
    "authoritative_failure",
}
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
PLAN_RE = re.compile(r"docs/plan/active/[0-9]{3}-[a-z0-9][a-z0-9-]*\.md")
BACKLOG_RE = re.compile(r"docs/plan/backlog/[0-9]{3}-[a-z0-9][a-z0-9-]*\.md")
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
REASON_CODES = {
    "scope_drift",
    "spec_drift",
    "security_boundary_drift",
    "multiple_independent_invariants",
    "post_authoritative_design_change",
    "candidate_correction_budget_exhausted",
    "parent_remediation_budget_exhausted",
}
REPAIR_REASON_CODES = {"independent_repair_required"}
DESCOPE_REASON_CODES = {"bounded_acceptance_reduction_required"}
DESCOPE_PENDING_REASON_CODES = {
    "implementation_finding_budget_exhausted",
    "boundary_finding_budget_exhausted",
    "parent_remediation_budget_exhausted",
}
REVIEW_REASON_CODES = {
    "acceptance_unmet",
    "out_of_scope_change",
    "required_spec_missed",
    "integration_contract_mismatch",
    "focused_validation_failed",
    "evidence_incomplete",
    "multiple_invariants_coupled",
}
IMPLEMENTATION_REVIEW_REASON_CODES = {
    "acceptance_unmet",
    "focused_validation_failed",
    "evidence_incomplete",
}
BOUNDARY_REVIEW_REASON_CODES = {
    "out_of_scope_change",
    "required_spec_missed",
    "integration_contract_mismatch",
}
DESIGN_REVIEW_REASON_CODES = {"multiple_invariants_coupled"}
IMPLEMENTATION_FINDING_BUDGET = INDEPENDENT_REVIEW_LIMIT
BOUNDARY_FINDING_BUDGET = INDEPENDENT_REVIEW_LIMIT - 1
MODES = {"candidate", "parent_direct"}
ATTEMPT_KINDS = {"initial", "correction"}
REVIEW_OUTCOMES = {"accepted", "correction_requested", "rejected"}
EVENT_TYPES = {
    "candidate_generation",
    "correction_rejected",
    "parent_review",
    "focused_validation",
    "authoritative_validation",
    "authoritative_failure",
    "failure_diagnosis",
    "scope_drift",
    "spec_drift",
    "security_boundary_drift",
    "post_authoritative_design_change",
    "repair_classification",
    "descope_classification",
    "elapsed_checkpoint",
    "writable_attempt_started",
    "attempt_closed",
    "successor_claimed",
    "session_checkpoint_emitted",
    "session_checkpoint_claimed",
    "session_checkpoint_migrated",
    "predecessor_checkpoint_bound",
    "execution_epoch_started",
    "adversarial_preflight",
    "review_route_checked",
    # One parent-owned required-evidence record identity, bound here so that a
    # replaced or missing record stays detectable from execution evidence
    # alone. The record digest travels as this event's single invariant digest,
    # which keeps existing ledgers valid without an event schema migration.
    "required_evidence_reserved",
    "owner_acceptance",
    "standing_authorization_recorded",
    "cloud_reserved", "cloud_failed", "cloud_result_observed", "cloud_addition_admitted", "cloud_ordinary_correction",
}
RECORD_EVENT_TYPES = EVENT_TYPES - {
    "writable_attempt_started",
    "attempt_closed",
    "execution_epoch_started",
    "adversarial_preflight",
    "review_route_checked",
    "required_evidence_reserved",
    "owner_acceptance",
    "standing_authorization_recorded",
    "cloud_reserved", "cloud_failed", "cloud_result_observed", "cloud_addition_admitted", "cloud_ordinary_correction",
}
EXACT_KEYS = {
    "schema_version", "run_id", "plan_path", "plan_digest", "source_head",
    "primary_invariant_digest", "candidate_lifecycle_identity_digest", "state",
    "implementation_mode", "candidate_generations", "correction_rounds",
    "parent_direct_remediation_rounds", "focused_validation_events",
    "authoritative_validation_events", "repair_reason_codes", "replan_reason_codes",
    "descope_reason_codes", "descope_pending_reason_codes",
    "predecessor_plan_digest", "predecessor_accepted_candidate_digest",
    "predecessor_closing_event_digest", "predecessor_accepted_source_head",
    "writable_attempt_starts",
    "writable_attempt_closures", "open_attempt_id", "accepted_candidate_digest",
    "accepted_closing_event_digest", "accepted_source_head", "successor_claim_digest",
    "review_reason_codes", "last_monotonic_ns", "genesis_digest", "event_chain_digest", "events",
}
EVENT_KEYS = {
    "sequence", "event_id", "event_type", "implementation_mode", "invariant_digests",
    "finding_severities", "independent_review_receipt_digest", "repair_classification",
    "repair_evidence_digest",
    "candidate_lifecycle_digest",
    "attempt_id", "attempt_kind", "candidate_digest", "review_outcome",
    "review_reason_code", "review_author", "review_evidence_digest",
    "review_target_digest",
    "predecessor_plan_digest", "predecessor_accepted_candidate_digest",
    "predecessor_closing_event_digest", "predecessor_accepted_source_head",
    "accepted_source_head", "successor_run_id", "successor_plan_digest",
    "successor_source_head", "successor_primary_invariant_digest", "successor_genesis_digest",
    "elapsed_seconds", "monotonic_ns", "previous_event_digest", "event_digest",
}
PRE_REVIEW_TARGET_EVENT_KEYS = EVENT_KEYS - {"review_target_digest"}
PRE_SUCCESSOR_GENESIS_EVENT_KEYS = EVENT_KEYS - {"successor_genesis_digest"}
LEGACY_EVENT_KEYS = EVENT_KEYS - {"successor_genesis_digest", "review_target_digest"}
DIAGNOSIS_EVENT_KEYS = EVENT_KEYS | {
    "failure_evidence", "failure_evidence_digest", "diagnosis_evidence",
    "diagnosis_evidence_digest",
}
PRE_REVIEW_TARGET_DIAGNOSIS_EVENT_KEYS = DIAGNOSIS_EVENT_KEYS - {"review_target_digest"}
PRE_SUCCESSOR_GENESIS_DIAGNOSIS_EVENT_KEYS = DIAGNOSIS_EVENT_KEYS - {
    "successor_genesis_digest"
}
LEGACY_DIAGNOSIS_EVENT_KEYS = DIAGNOSIS_EVENT_KEYS - {
    "successor_genesis_digest", "review_target_digest"
}
DESCOPE_EVENT_KEYS = EVENT_KEYS | {"descope_classification", "descope_evidence_digest"}
EPOCH_EVENT_KEYS = EVENT_KEYS | {"execution_epoch"}
PREFLIGHT_EVENT_KEYS = EVENT_KEYS | {
    "preflight_evidence", "preflight_evidence_digest"
}
REVIEW_EVENT_KEYS = EVENT_KEYS | {"review_specification_digests"}
REVIEW_ROUTE_EVENT_KEYS = EVENT_KEYS | {"review_route_evidence"}
OWNER_ACCEPTANCE_EVENT_KEYS = EVENT_KEYS | {
    "owner_acceptance", "owner_acceptance_digest"
}
REVIEW_ROUTE_EVIDENCE_KEYS = {
    "schema_version", "probe_packet_digest", "manifest_digest",
    "reviewer_session_digest", "inheritance_evidence_digest",
    "inherited_turns", "tool_call_count",
}
EXECUTION_EPOCH_KEYS = {
    "schema_version", "epoch", "predecessor_state_digest",
    "predecessor_run_id", "predecessor_event_chain_digest",
    "predecessor_review_count", "cumulative_review_limit",
    "owner_authorization_digest", "continuation_registry_identity_digest",
    "continuation_registry_event_digest",
}
CONTINUATION_AUTHORIZATION_KEYS = {
    "schema_version", "plan_path", "plan_digest", "source_head",
    "primary_invariant_digest", "implementation_mode",
    "predecessor_state_digest", "predecessor_run_id",
    "predecessor_event_chain_digest", "next_epoch", "child_run_id",
    "child_state_path_digest", "continuation_registry_identity_digest",
    "cumulative_review_limit", "owner_authorization",
}
FINAL_CONTINUATION_FIELDS = {"predecessor_source_head", "reviewer_registry"}
OWNER_RESOLUTION_FIELDS = {"finding_evidence_digest", "allowed_paths"}
OWNER_RESOLUTION_EVIDENCE_KEYS = {
    "schema_version", "plan_digest", "run_id", "review_event_id",
    "review_receipt_digest", "review_target_digest", "finding_severities",
    "findings",
}
OWNER_ACCEPTANCE_KEYS = {
    "schema_version", "plan_path", "plan_digest", "source_head",
    "primary_invariant_digest", "run_id", "genesis_digest", "execution_epoch",
    "finding_evidence_digest", "allowed_paths", "resolution_diff_digest",
    "focused_validation_event_digest", "authoritative_validation_event_digest",
    "owner_acceptance",
}
PREFLIGHT_EVIDENCE_KEYS = {
    "schema_version", "plan_digest", "review_target_digest",
    "review_identity_digest", "applicable_specification_digests", "cases",
}
PREFLIGHT_CASE_KEYS = {"id", "result", "evidence_digest"}
CONTINUATION_REGISTRY_HEADER_KEYS = {
    "record_type", "schema_version", "registry_id", "path_digest", "genesis_digest",
}
CONTINUATION_REGISTRY_EVENT_KEYS = {
    "record_type", "schema_version", "sequence", "registry_id",
    "plan_digest", "predecessor_state_digest", "predecessor_run_id",
    "predecessor_genesis_digest", "predecessor_event_chain_digest",
    "authorization_digest", "child_run_id",
    "child_state_path_digest", "child_genesis_digest",
    "previous_event_digest", "event_digest",
}
REPAIR_CLASSIFICATION_KEYS = {
    "schema_version", "plan_path", "plan_digest", "source_head", "primary_invariant_digest",
    "affected_invariant_digests", "candidate_lifecycle_identity_digest", "candidate_lifecycle_digest",
    "independent_review_receipt_digest", "bounded_write_scope", "bounded_validation_scope",
    "source_scope_unchanged", "validation_authority_unchanged",
    "invariant_boundaries_unchanged", "source_acceptance_unchanged",
    "safety_conditions_unchanged", "external_effect_authority_unchanged",
    "independent_invariant_count",
}
DESCOPE_CLASSIFICATION_KEYS = {
    "schema_version", "plan_path", "plan_digest", "source_head", "primary_invariant_digest",
    "affected_invariant_digests", "candidate_lifecycle_identity_digest",
    "candidate_lifecycle_digest", "independent_review_receipt_digest",
    "source_acceptance_digests", "retained_acceptance_digests", "deferred_acceptance_digests",
    "deferred_backlog_path", "bounded_write_scope", "source_scope_unchanged",
    "validation_authority_unchanged", "invariant_boundaries_unchanged",
    "primary_invariant_unchanged", "safety_conditions_unchanged",
    "external_effect_authority_unchanged", "independent_invariant_count",
}
FAILURE_EVIDENCE_KEYS = {
    "schema_version", "plan_path", "plan_digest", "source_head",
    "implementation_mode",
    "candidate_lifecycle_identity_digest", "candidate_lifecycle_digest",
    "candidate_manifest_digest", "validation_report_digest",
    "failed_operation_digest", "observed_exit_status",
}
DIAGNOSIS_EVIDENCE_KEYS = {
    "schema_version", "plan_path", "plan_digest", "source_head",
    "candidate_lifecycle_identity_digest", "candidate_lifecycle_digest",
    "authoritative_failure_event_digest", "failure_evidence_digest",
    "failed_operation_digest", "observed_exit_status", "affected_invariant_digest",
    "independent_review_receipt_digest", "reproduction_evidence_digest",
    "diagnosis_result",
}
DIAGNOSIS_RESULTS = {"confirmed", "inconclusive", "disputed"}
RESOURCE_METRICS = {
    "provider_input_tokens",
    "provider_cached_input_tokens",
    "provider_output_tokens",
    "provider_reasoning_tokens",
    "model_response_count",
    "compaction_count",
    "helper_turn_count",
    "tool_call_count",
}
RESOURCE_EVIDENCE_SOURCES = {
    "external_transcript": "transcript_log",
    "codex_hooks": "hook_event_log",
}
REVIEW_VERDICT_PREFIX = "REVIEW-VERDICT:"
REVIEW_VERDICT_SEVERITIES = ("High", "Medium", "Low")
TRUNCATED_CONTENT_KEYS = {"head", "length", "sha256", "truncated"}
# import-codex-transcript.py keeps exactly this many characters of a longer string.
TRUNCATED_CONTENT_HEAD_LENGTH = 12000
REVIEW_VERDICT_INSTRUCTIONS = (
    "Review verdict format. The first non-empty line of your final message must be\n"
    "exactly one verdict line, with nothing before it. When you report no findings,\n"
    "that line is:\n"
    "REVIEW-VERDICT: none\n"
    "Otherwise it names every finding severity you report, each at most once,\n"
    "comma-separated without spaces, in the order High, Medium, Low, such as:\n"
    "REVIEW-VERDICT: High,Low\n"
    "REVIEW-VERDICT: Medium\n"
    "Put your findings after the verdict line. Write no other line in the final\n"
    "message that starts with the verdict prefix, and do not wrap the verdict line\n"
    "in quotes, backticks or other formatting.\n"
)
SESSION_CHECKPOINT_KEYS = {
    "schema_version", "plan_path", "plan_digest", "source_head", "run_id",
    "execution_state", "execution_event_chain_digest", "boundary",
    "root_session_identity", "resource_observations", "reviewer_registry",
    "checkpoint_digest", "successor_claim",
}
REVIEWER_REGISTRY_REFERENCE_KEYS = {
    "registry_id", "path_digest", "event_count", "event_chain_digest",
}
REVIEWER_REGISTRY_HEADER_KEYS = {
    "record_type", "schema_version", "registry_id", "path_digest", "genesis_digest",
}
MAINTENANCE_REVIEW_REGISTRY_EVENT_KEYS = {
    "record_type", "schema_version", "sequence", "registry_id",
    "reviewer_session_digest", "source_genesis_digest",
    "maintenance_request_digest", "maintenance_receipt_digest",
    "previous_event_digest", "event_digest",
}
REVIEWER_REGISTRY_EVENT_KEYS = {
    "record_type", "schema_version", "sequence", "registry_id",
    "reviewer_session_digest", "plan_digest", "run_id", "event_id",
    "execution_genesis_digest", "review_receipt_digest",
    "previous_event_digest", "event_digest",
}
SUCCESSOR_CLAIM_KEYS = {
    "run_id", "plan_digest", "source_head", "primary_invariant_digest", "genesis_digest",
}
REVIEW_RECEIPT_KEYS = {
    "schema_version", "plan_digest", "review_target_digest", "admitted_diff_digest",
    "worker_receipt_digests", "applicable_specification_digests",
    "reviewer_session_digest", "inherited_turns", "inheritance_evidence",
    "inheritance_evidence_digest",
    "review_round", "packet_digest",
}
VALIDATION_FAILURE_KINDS = {
    "command", "dependency_integrity", "runtime_integrity",
    "head_immutability", "ref_immutability", "runner_setup", "source_integrity",
}
CANDIDATE_LIFECYCLE_KEYS = {
    "schema_version", "orchestration_run_id", "current_manifest_digest",
    "current_patch_digest", "correction_round", "candidate_generations", "phase",
    "focused_required", "focused_validation_count", "authoritative_validation_count",
    "parent_review_rejections",
    "plan_execution_attempt_id",
}
EMPTY_CHAIN_DIGEST = "sha256:" + hashlib.sha256(b"").hexdigest()


class StateError(ValueError):
    pass


# json.loads raises JSONDecodeError and UnicodeDecodeError, but it also raises
# a plain ValueError when a numeric literal exceeds the interpreter's integer
# string conversion limit. Every external parse therefore converts ValueError,
# not only those two subclasses, so digest-bound legacy bytes cannot escape as
# an uncaught crash past a caller that recovers from StateError. StateError is
# itself a ValueError, so a parse handler must never wrap a validator call.


_SANDBOXED_WORKER_MODULE: ModuleType | None = None
_PARALLEL_PLAN_MODULE: ModuleType | None = None
_WORKTREE_GUARD_MODULE: ModuleType | None = None


# Cloud evidence is deliberately a separate, parent-acquisition trust boundary.
# These checks prove consistency, not service provenance or native execution.
CLOUD_STATE_KEYS = {"review_mode", "cloud_owner", "cloud_owner_digest", "cloud_prior_usage", "cloud_reviewer_registry"}
CLOUD_EVENT_KEYS = EVENT_KEYS | {"cloud_evidence"}
CLOUD_REVIEW_EVENT_KEYS = REVIEW_EVENT_KEYS | {"cloud_evidence"}
CLOUD_CHECKPOINT_KEYS = SESSION_CHECKPOINT_KEYS | {"review_mode", "owner_selection_digest"}
CLOUD_RECEIPT_KEYS = {
    "schema_version", "record_type", "review_mode", "owner_selection_digest",
    "request_id", "plan_digest", "review_target_digest", "admitted_diff_digest",
    "worker_receipt_digests", "applicable_specification_digests", "review_round",
    "packet_digest", "preflight_digest", "source_identity", "capture_digest",
    "result_digest", "finding_severities", "findings", "guarantees", "model_observations",
}
CLOUD_GUARANTEES = {
    "source_provenance": "trusted_parent_acquisition",
    "native_inheritance_zero": "unknown", "native_tool_count": "unknown",
    "provider_execution": "unknown", "monetary_spend": "unknown",
}
CLOUD_OWNER_KEYS = {
    "schema_version", "record_type", "review_mode", "trust_boundary",
    "owner_quotation", "approval_source", "repository_digest", "plan_digest",
    "primary_invariant_digest", "source_head", "scope_digest", "specification_digests",
    "parent_task_id", "connector", "create_tool", "read_tool", "budget", "requested_model", "requested_effort",
}
CLOUD_RESERVATION_KEYS = {
    "schema_version", "request_id", "purpose", "reserved_unix_ns", "request",
}
CLOUD_REQUEST_KEYS = {
    "review_mode", "owner_selection_digest", "execution_genesis_digest",
    "request_id", "purpose", "plan_digest", "source_head", "scope_digest",
    "review_target_digest", "packet_digest", "preflight_digest", "review_round",
    "worker_receipt_digests", "applicable_specification_digests",
}
CLOUD_RESULT_KEYS = {
    "schema_version", "request_id", "review_mode", "owner_selection_digest",
    "packet_digest", "review_target_digest", "preflight_digest", "verdict", "findings",
}
CLOUD_PREFIX = "CLOUD-REVIEW-RESULT: "
CLOUD_REQUEST_PREFIX = "CLOUD-REVIEW-REQUEST: "


# One prospective425 admission. Original headers and event prefixes stay literal.
CONTINUATION_ADDITION_EVENT_KEYS = CONTINUATION_REGISTRY_EVENT_KEYS | {"approval_digest"}
CLOUD_ADDITION_KEYS = {
    "schema_version", "record_type", "approval_identity", "owner_quotation",
    "source_path", "source_digest", "source_leaf", "source_owner_digest",
    "source_genesis_digest", "destination", "lifecycle_path", "managed_owner",
    "continuation_registry", "reviewer_registry", "registry_identity",
    "reviewer_reference", "accepted_control", "binding", "owner_selection",
    "ordinary_corrections", "validation_cycles", "event_id", "file_identities", "worktree_path",
}
CLOUD_ADDITION_PRODUCT_PATHS = (
    "scripts/agent-eval.py", "scripts/project_workflow/agent_eval_models.py",
    "tests/test-agent-eval.py", "scripts/project_workflow/copier_inventory.py",
    "scripts/check-copier-template.py", "docs/agent/SPEC_EXTERNAL_SERVICES.md", "evals/README.md",
)
CLOUD_ADDITION_CONTROL_PATHS = (
    "scripts/plan-execution-state.py", "scripts/run-sandboxed-plan-worker.py",
    "scripts/parallel-plan-state.py", "scripts/manage-plan-worktrees.py",
    "scripts/plan_validation_commands.py", "scripts/project_workflow/worktree_guard.py",
    "scripts/project_workflow/worker_backends.py", "scripts/project_workflow/plan_authoring.py",
    "scripts/create-root-plan.py", "scripts/check-root-agent-policy.py",
    "template/.project-agent-workflow/scripts/planlib.py",
    "template/.project-agent-workflow/scripts/plan-execution-state.py",
    "template/.project-agent-workflow/scripts/run-sandboxed-plan-worker.py",
    "template/.project-agent-workflow/scripts/parallel-plan-state.py",
    "template/.project-agent-workflow/scripts/manage-plan-worktrees.py",
    "template/.project-agent-workflow/scripts/worktree_guard.py",
    "template/.project-agent-workflow/scripts/plan_validation_commands.py",
    "template/.project-agent-workflow/scripts/worker_backends.py",
    "scripts/AGENTS.md", "scripts/check-copier-template.py", "scripts/project_workflow/copier_inventory.py",
)


def cloud_addition(state: dict[str, Any]) -> dict[str, Any] | None:
    matches = [event for event in state.get("events", [])
               if event["event_type"] == "cloud_addition_admitted"]
    if len(matches) > 1:
        raise StateError("a finite addition cannot be amended or repeated")
    return matches[0] if matches else None


def execution_binding(state: dict[str, Any]) -> dict[str, Any]:
    """Resolve operation inputs explicitly; never change serialized genesis fields."""
    event = cloud_addition(state)
    if event is None:
        return {key: state[key] for key in (
            "source_head", "plan_digest", "candidate_lifecycle_identity_digest",
            "cloud_owner", "cloud_owner_digest") if key in state}
    proof = event["cloud_evidence"]["approval"]
    return {**proof["binding"], "cloud_owner": proof["owner_selection"],
            "cloud_owner_digest": canonical_digest(proof["owner_selection"])}


def execution_value(state: dict[str, Any], key: str) -> Any:
    return execution_binding(state)[key]


def binding_view(state: dict[str, Any]) -> dict[str, Any]:
    # Only for pure evidence validators. This object must never be serialized.
    return {**state, **execution_binding(state)}


def addition_private_bytes(path: Path, label: str, maximum: int = EXECUTION_STATE_MAX_BYTES) -> bytes:
    if not path.is_absolute() or str(path) != os.path.normpath(str(path)):
        raise StateError(f"{label} must name one normalized absolute path")
    require_outside_repository(path, label)
    reject_symlink_ancestors(path, include_target=True)
    parent = path.parent.stat()
    if parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700:
        raise StateError(f"{label} parent must be an owned mode-0700 directory")
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        metadata = os.fstat(descriptor)
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                or stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_uid != os.geteuid()):
            raise StateError(f"{label} must be an owned single-link mode-0600 regular file")
        data = os.read(descriptor, maximum + 1)
        if len(data) > maximum:
            raise StateError(f"{label} exceeds size limit")
        return data
    finally:
        os.close(descriptor)


def addition_git_entry(root: Path, commit: str, path: str) -> bytes:
    return git_output(root, "ls-tree", "-z", commit, "--", path)


def addition_plan_projection(raw: bytes) -> tuple[str, str]:
    text = raw.decode("utf-8", "strict")
    if len(re.findall(r"(?m)^status: (?:in_progress|deferred)$", text)) != 1:
        raise StateError("finite source/current plan lifecycle status is ambiguous")
    if len(re.findall(r"(?m)^completion_deferred_reason:", text)) > 1:
        raise StateError("finite plan deferral annotation is repeated")
    before, marker, notes = text.partition("\n## Validation Notes\n")
    if not marker:
        raise StateError("finite addition plan must retain Validation Notes")
    # Only the documented lifecycle annotations may differ. Preserve every
    # other byte, including acceptance order, validation and witness mapping.
    before = re.sub(r"(?m)^status: (?:in_progress|deferred)\n", "", before)
    before = re.sub(r"(?m)^completion_deferred_reason: [^\n]*\n", "", before)
    return before, notes


def validate_addition_approval(proof: Any, source: dict[str, Any], source_raw: bytes) -> None:
    cloud_exact(proof, CLOUD_ADDITION_KEYS, "finite addition approval")
    if (type(proof["schema_version"]) is not int or proof["schema_version"] != 1
            or proof["record_type"] != "owner_finite_cloud_addition"):
        raise StateError("unsupported finite addition approval")
    cloud_exact(proof["approval_identity"], {"source_thread", "message_id"}, "actual approval identity")
    for value in proof["approval_identity"].values():
        cloud_text(value, "actual approval identity", 200)
    require_bounded_owner_text(proof["owner_quotation"], "finite addition owner quotation")
    if (review_mode(source) != "delegated_cloud" or source["implementation_mode"] != "parent_direct"
            or source["state"] != "active" or cloud_addition(source) is not None
            or not source["plan_path"].startswith("docs/plan/active/425-")
            or execution_epoch(source) is None or execution_epoch(source)["epoch"] != 1
            or cloud_usage(source) != {"task_creations": 3, "formal_reviews": 1}
            or source["cloud_owner"]["budget"]["task_creations"] != 4
            or source["cloud_owner"]["budget"]["formal_reviews"] != 2
            or source["cloud_owner"]["budget"]["deadline_unix_s"] > time.time()
            or len(source["events"]) != 3
            or [e["event_type"] for e in source["events"]] != [
                "execution_epoch_started", "cloud_reserved", "cloud_failed"]
            or source["events"][-1]["cloud_evidence"]["reason"] != "source_invalid"
            or source["events"][1]["cloud_evidence"]["purpose"] != "route"):
        raise StateError("finite addition admits only the preserved expired425 epoch1 leaf")
    if (proof["source_digest"] != digest(source_raw) or proof["source_leaf"] != source["event_chain_digest"]
            or proof["source_owner_digest"] != source["cloud_owner_digest"]
            or proof["source_genesis_digest"] != source["genesis_digest"]):
        raise StateError("finite addition does not bind the exact old source/owner/genesis/leaf")
    cloud_exact(proof["binding"], {"source_head", "plan_digest", "candidate_lifecycle_identity_digest"},
                "finite addition working binding")
    for key in ("plan_digest", "candidate_lifecycle_identity_digest"):
        require_digest(proof["binding"][key], "working " + key)
    if not re.fullmatch(r"[0-9a-f]{40}", proof["binding"]["source_head"]):
        raise StateError("working source HEAD must be a complete Git object id")
    working = {**source, **proof["binding"]}
    validate_cloud_owner(proof["owner_selection"], working)
    new, old = proof["owner_selection"], source["cloud_owner"]
    stable = CLOUD_OWNER_KEYS - {"owner_quotation", "approval_source", "plan_digest", "source_head",
                                "specification_digests", "budget"}
    if (any(new[k] != old[k] for k in stable) or new["owner_quotation"] != proof["owner_quotation"]
            or new["approval_source"] != canonical_digest(proof["approval_identity"])
            or new["budget"]["task_creations"] != 5 or new["budget"]["formal_reviews"] != 2
            or new["budget"]["deadline_unix_s"] == old["budget"]["deadline_unix_s"]
            or type(proof["ordinary_corrections"]) is not int or proof["ordinary_corrections"] != 1
            or type(proof["validation_cycles"]) is not int or proof["validation_cycles"] != 2):
        raise StateError("finite approval changes quality, identity, scope or finite limits")
    if proof["binding"]["candidate_lifecycle_identity_digest"] != lifecycle_identity_digest(
            source["run_id"], Path(proof["lifecycle_path"])):
        raise StateError("finite approval lifecycle path binding mismatch")
    for key in ("source_path", "destination", "lifecycle_path", "continuation_registry", "reviewer_registry", "worktree_path"):
        cloud_text(proof[key], "finite approval " + key, 1024)
        path = Path(proof[key])
        if not path.is_absolute() or str(path) != os.path.normpath(str(path)):
            raise StateError("finite approval paths must be normalized and absolute")
    if len({proof[k] for k in ("source_path", "destination", "lifecycle_path", "continuation_registry", "reviewer_registry")}) != 5:
        raise StateError("finite approval paths must be distinct")
    if not isinstance(proof["event_id"], str) or not ID_RE.fullmatch(proof["event_id"]):
        raise StateError("finite approval event identity invalid")
    cloud_exact(proof["file_identities"], {"source_path", "continuation_registry", "reviewer_registry"}, "finite file identities")
    for identity in proof["file_identities"].values():
        cloud_exact(identity, {"device", "inode"}, "finite file identity")
        if any(type(number) is not int or not 0 <= number < 2**64 for number in identity.values()):
            raise StateError("finite file identity must contain bounded integers")
    cloud_text(proof["managed_owner"], "finite approval managed owner", 200)
    require_digest(proof["registry_identity"], "finite approval registry identity")
    validate_reviewer_registry_reference_shape(proof["reviewer_reference"])
    cloud_exact(proof["accepted_control"], {"commit", "state_path", "state_digest", "source_ref"}, "accepted control proof")
    if proof["accepted_control"]["source_ref"] != "refs/heads/dev":
        raise StateError("finite425 control must be published to its owner-approved local dev branch")
    require_digest(proof["accepted_control"]["state_digest"], "accepted control state digest")
    if not re.fullmatch(r"[0-9a-f]{40}", proof["accepted_control"]["commit"]):
        raise StateError("accepted control commit must be complete")


def require_addition_control(proof: dict[str, Any], source: dict[str, Any]) -> None:
    root = repository_root()
    control = proof["accepted_control"]
    raw = addition_private_bytes(Path(control["state_path"]), "accepted control execution")
    if digest(raw) != control["state_digest"]:
        raise StateError("accepted control execution changed")
    accepted = validate_state(cloud_json(raw))
    if accepted["genesis_digest"] == source["genesis_digest"] or cloud_addition(accepted):
        raise StateError("finite admission cannot accept its own control implementation")
    require_cloud_completion(accepted, target_override=latest_formal_review(accepted)["review_target_digest"]
                             if latest_formal_review(accepted) else "")
    latest = latest_formal_review(accepted)
    accepted_plan = git_output(root, "show", f'{accepted["source_head"]}:{accepted["plan_path"]}')
    if digest(accepted_plan) != accepted["plan_digest"]:
        raise StateError("accepted control plan bytes changed")
    commit = control["commit"]
    require_predecessor_ancestry(accepted["source_head"], commit)
    require_predecessor_ancestry(commit, git_output(root, "rev-parse", "--verify", control["source_ref"]).decode().strip())
    archives = [path for path in git_output(root, "ls-tree", "-rz", "--name-only", commit, "--", "docs/plan/checked").decode().split("\0")
                if path and Path(path).name == Path(accepted["plan_path"]).name]
    if len(archives) != 1 or not re.search(r"(?m)^status: checked$", git_output(root, "show", f"{commit}:{archives[0]}").decode()):
        raise StateError("finite control has no unique normally checked implementation archive")
    reviewed_scope = addition_plan_list(accepted_plan, "write_scope")
    for controller in ("scripts/plan-execution-state.py", "template/.project-agent-workflow/scripts/plan-execution-state.py"):
        if controller not in reviewed_scope or addition_git_entry(root, accepted["source_head"], controller) == addition_git_entry(root, commit, controller):
            raise StateError("finite addition controller was not part of the independently reviewed change")
    accepted_patch = git_output(root, "diff", "--binary", "--full-index", accepted["source_head"], commit,
                                "--", *addition_plan_list(accepted_plan, "write_scope"))
    for path in git_output(root, "diff", "--name-only", accepted["source_head"], commit).decode().splitlines():
        if path in CLOUD_ADDITION_CONTROL_PATHS and path not in reviewed_scope:
            raise StateError("accepted commit includes unreviewed control changes: " + path)
    if not latest or digest(accepted_patch) != latest["review_target_digest"]:
        raise StateError("control commit differs from its independently reviewed exact patch")
    require_predecessor_ancestry(commit, proof["binding"]["source_head"])
    require_predecessor_ancestry(source["source_head"], proof["binding"]["source_head"])
    # Pin the actual executable and every fixed runtime/validation dependency.
    # Candidate bytes or an unaccepted dependency cannot self-certify admission.
    paths = set(CLOUD_ADDITION_CONTROL_PATHS)
    paths.update(path for path in addition_plan_list(accepted_plan, "context_files") if path != source["plan_path"])
    paths.update(path for path in addition_plan_list(accepted_plan, "required_specs") if path != "references/orchestration.md")
    paths.update(("AGENTS.md", "references/orchestration.md", "docs/agent/SPEC_PLAN_WORKFLOW.md"))
    script = Path(__file__).resolve()
    if script.read_bytes() != git_output(root, "show", f"{commit}:scripts/plan-execution-state.py"):
        raise StateError("finite admission requires the independently accepted controller bytes")
    physical_root = script.parent.parent
    for path in paths:
        if addition_git_entry(root, commit, path) != addition_git_entry(root, proof["binding"]["source_head"], path):
            raise StateError("finite admission control dependency drift: " + path)
        file = root / path
        reject_symlink_ancestors(file, include_target=True)
        expected = git_output(root, "show", f"{commit}:{path}")
        physical_file = physical_root / path
        reject_symlink_ancestors(physical_file, include_target=True)
        mode = addition_git_entry(root, commit, path).split(b" ", 1)[0]
        if (not file.is_file() or file.read_bytes() != expected
                or bool(file.stat().st_mode & 0o111) != (mode == b"100755")
                or (path in CLOUD_ADDITION_CONTROL_PATHS and (not physical_file.is_file()
                    or physical_file.read_bytes() != expected
                    or bool(physical_file.stat().st_mode & 0o111) != (mode == b"100755")))):
            raise StateError("finite admission dirty or missing control dependency: " + path)
    for path in CLOUD_ADDITION_PRODUCT_PATHS:
        if addition_git_entry(root, source["source_head"], path) != addition_git_entry(root, proof["binding"]["source_head"], path):
            raise StateError("finite admission product mode/blob/absence drift: " + path)
    if (git_output(root, "diff", "--name-only", "HEAD", "--", *CLOUD_ADDITION_PRODUCT_PATHS)
            or git_output(root, "ls-files", "--others", "--exclude-standard", "--", *CLOUD_ADDITION_PRODUCT_PATHS)):
        raise StateError("finite admission requires unchanged product bytes before admission")
    old_plan = git_output(root, "show", f'{source["source_head"]}:{source["plan_path"]}')
    new_plan = git_output(root, "show", f'{proof["binding"]["source_head"]}:{source["plan_path"]}')
    old_body, old_notes = addition_plan_projection(old_plan)
    new_body, new_notes = addition_plan_projection(new_plan)
    if old_body != new_body or not new_notes.startswith(old_notes):
        raise StateError("finite admission protected plan requirements or history changed")
    if len(re.findall(r"(?m)^status: in_progress$", new_plan.decode())) != 1:
        raise StateError("finite admission requires normally published425 activation")
    if plan_write_scope(source) != list(CLOUD_ADDITION_PRODUCT_PATHS):
        raise StateError("finite admission excludes overlapping442 recovery scope")


def validate_addition_event(event: dict[str, Any], source: dict[str, Any]) -> None:
    evidence = cloud_exact(event["cloud_evidence"], {"approval", "approval_digest", "claim_digest", "source_bytes"},
                           "finite addition event")
    raw_text = evidence["source_bytes"]
    if not isinstance(raw_text, str) or len(raw_text.encode()) > EXECUTION_STATE_MAX_BYTES:
        raise StateError("finite addition source bytes must be bounded")
    raw = raw_text.encode()
    original = validate_state(cloud_json(raw))
    validate_addition_approval(evidence["approval"], original, raw)
    if evidence["approval_digest"] != canonical_digest(evidence["approval"]):
        raise StateError("finite admission approval digest mismatch")
    require_digest(evidence["claim_digest"], "finite admission durable claim digest")
    if source != original:
        raise StateError("finite admission changes its immutable old header or event prefix")
    envelope = {"sequence", "event_id", "event_type", "implementation_mode", "elapsed_seconds", "monotonic_ns",
                "previous_event_digest", "event_digest"}
    if any(event[key] for key in EVENT_KEYS - envelope):
        raise StateError("finite admission carries unrelated authority or findings")


def require_addition_files(state: dict[str, Any], path: Path) -> None:
    event = cloud_addition(state)
    if event is None:
        return
    evidence = event["cloud_evidence"]
    proof = evidence["approval"]
    if str(path.absolute()) != proof["destination"]:
        raise StateError("finite addition working ledger was copied or moved")
    if addition_private_bytes(Path(proof["source_path"]), "old finite source").decode() != evidence["source_bytes"]:
        raise StateError("finite addition original source changed")
    require_addition_file_identities(proof)
    registry = read_continuation_registry(Path(proof["continuation_registry"]))
    if registry["identity_digest"] != proof["registry_identity"]:
        raise StateError("finite addition continuation registry replaced")
    matches = [item for item in registry["events"] if item["event_digest"] == evidence["claim_digest"]]
    expected_claim = {"record_type": "cloud_addition_consumed", "predecessor_state_digest": proof["source_digest"],
                      "predecessor_genesis_digest": proof["source_genesis_digest"],
                      "predecessor_event_chain_digest": proof["source_leaf"],
                      "predecessor_run_id": state["run_id"], "child_run_id": state["run_id"],
                      "child_genesis_digest": state["genesis_digest"],
                      "child_state_path_digest": continuation_state_path_digest(path),
                      "authorization_digest": canonical_digest(proof["approval_identity"]),
                      "approval_digest": canonical_digest(proof)}
    if len(matches) != 1 or any(matches[0][k] != v for k, v in expected_claim.items()):
        raise StateError("finite addition durable destination claim is missing")
    reviewer = read_reviewer_registry(Path(proof["reviewer_registry"]))
    validate_reviewer_registry_reference(proof["reviewer_reference"], reviewer, exact=False)
    require_cloud_registry_binding(state, reviewer)


def admit_cloud_addition(args: argparse.Namespace) -> None:
    path, source_path, approval_path = Path(args.state), Path(args.source_state), Path(args.approval)
    # Lock source first, then the existing canonical continuation registry. Every
    # refused preflight has zero durable effect; the append is never refunded.
    raw_approval = addition_private_bytes(approval_path, "finite owner approval")
    proof = cloud_exact(cloud_json(raw_approval), CLOUD_ADDITION_KEYS, "finite owner approval")
    if proof["source_path"] != str(source_path) or proof["destination"] != str(path):
        raise StateError("finite approval source/destination mismatch")
    addition_private_bytes(source_path, "finite old source before locking")
    with with_lock(source_path) as source_lock:
        fcntl.flock(source_lock.fileno(), fcntl.LOCK_EX)
        require_addition_file_identities(proof)
        raw = addition_private_bytes(source_path, "finite old source")
        source = validate_state(cloud_json(raw))
        require_cloud_results_published(source)
        validate_addition_approval(proof, source, raw)
        if proof["source_path"] != str(source_path) or proof["destination"] != str(path):
            raise StateError("finite approval source/destination mismatch")
        if source["run_id"] != args.run_id or not ID_RE.fullmatch(args.event_id) or proof["event_id"] != args.event_id:
            raise StateError("finite admission run/event mismatch")
        if any(event["event_id"] == args.event_id for event in source["events"]):
            raise StateError("finite admission event replay")
        binding = addition_task_binding(source["plan_path"], "finite cloud addition")
        if (binding is None or binding.record["owner"]["id"] != proof["managed_owner"]
                or str(binding.worktree) != proof["worktree_path"]
                or binding.record["source_ref"] != proof["accepted_control"]["source_ref"]):
            raise StateError("finite admission requires its exact managed task owner")
        working = {**source, **proof["binding"]}
        require_repository_baseline(working)
        validate_cloud_owner(proof["owner_selection"], working, current=True)
        require_addition_control(proof, source)
        for destination in (path, Path(proof["lifecycle_path"])):
            reject_symlink_ancestors(destination, include_target=True)
            parent = destination.parent.stat()
            if parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700:
                raise StateError("finite destination parent must be owned mode0700")
        registry_path = Path(proof["continuation_registry"])
        reviewer_path = Path(proof["reviewer_registry"])
        addition_private_bytes(registry_path, "finite continuation registry")
        addition_private_bytes(reviewer_path, "finite reviewer registry")
        with with_lock(registry_path) as registry_lock:
            fcntl.flock(registry_lock.fileno(), fcntl.LOCK_EX)
            with with_lock(reviewer_path) as reviewer_lock:
                fcntl.flock(reviewer_lock.fileno(), fcntl.LOCK_EX)
                registry = read_continuation_registry(registry_path)
                reviewer = read_reviewer_registry(reviewer_path)
                if registry["identity_digest"] != proof["registry_identity"]:
                    raise StateError("finite continuation registry identity mismatch")
                validate_reviewer_registry_reference(proof["reviewer_reference"], reviewer, exact=False)
                require_cloud_registry_binding(source, reviewer)
                epoch = execution_epoch(source)
                origins = [e for e in registry["events"] if e["event_digest"] == epoch["continuation_registry_event_digest"]
                           and e["child_genesis_digest"] == source["genesis_digest"]
                           and e["child_state_path_digest"] == continuation_state_path_digest(source_path)]
                if len(origins) != 1:
                    raise StateError("finite source is not the canonical claimed child path")
                authorization_digest = canonical_digest(proof["approval_identity"])
                identity = {"plan_digest": source["plan_digest"], "predecessor_state_digest": digest(raw),
                            "predecessor_run_id": source["run_id"], "predecessor_genesis_digest": source["genesis_digest"],
                            "predecessor_event_chain_digest": source["event_chain_digest"],
                            "authorization_digest": authorization_digest, "approval_digest": canonical_digest(proof), "child_run_id": source["run_id"],
                            "child_state_path_digest": continuation_state_path_digest(path),
                            "child_genesis_digest": source["genesis_digest"]}
                prior = [item for item in registry["events"] if item["predecessor_genesis_digest"] == source["genesis_digest"]
                         or item["authorization_digest"] == authorization_digest]
                if prior and (len(prior) != 1 or any(prior[0][k] != v for k, v in identity.items())):
                    raise StateError("finite source or actual approval was already consumed")
                if not prior and (path.exists() or Path(proof["lifecycle_path"]).exists()):
                    raise StateError("finite destination or lifecycle is already occupied")
                require_addition_file_identities(proof)
                if addition_private_bytes(approval_path, "finite approval recheck") != raw_approval:
                    raise StateError("finite owner approval changed under locks")
                if addition_private_bytes(source_path, "finite source recheck") != raw:
                    raise StateError("finite old source changed under its claim lock")
                claim = prior[0] if prior else {"record_type": "cloud_addition_consumed", "schema_version": 1,
                    "sequence": len(registry["events"]) + 1, "registry_id": registry["header"]["registry_id"],
                    **identity, "previous_event_digest": registry["event_chain_digest"]}
                if not prior:
                    claim["event_digest"] = canonical_digest(claim)
                if path.exists():
                    existing = read_state(path)
                    admitted = cloud_addition(existing)
                    if admitted is None or admitted["event_id"] != args.event_id or admitted["cloud_evidence"]["approval"] != proof:
                        raise StateError("finite crash recovery differs from the durable operation")
                    print(admitted["event_digest"])
                    return
                if Path(proof["lifecycle_path"]).exists():
                    raise StateError("finite crash recovery cannot guess an occupied lifecycle")
                event = empty_execution_event(source, event_id=args.event_id, event_type="cloud_addition_admitted")
                event["cloud_evidence"] = {"approval": proof, "approval_digest": canonical_digest(proof),
                                           "claim_digest": claim["event_digest"], "source_bytes": raw.decode()}
                cloud_append(source, event)
                data = (json.dumps(source, sort_keys=True, indent=2) + "\n").encode()
                if len(data) > MAX_BYTES:
                    raise StateError("finite working ledger exceeds bounded cloud JSON limit")
                if not prior:
                    append_continuation_claim_locked(registry_path, registry, claim)
                require_addition_file_identities(proof)
                atomic_write_private_bytes(path, (json.dumps(source, sort_keys=True, indent=2) + "\n").encode(), create_new=True)
                print(event["event_digest"])


def append_continuation_claim_locked(path: Path, registry: dict[str, Any], event: dict[str, Any]) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CLOEXEC | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "ab") as handle:
        metadata = os.fstat(handle.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                or stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_uid != os.geteuid()
                or (metadata.st_dev, metadata.st_ino) != registry["file_identity"]):
            raise StateError("continuation registry changed under its claim lock")
        handle.write(canonical_registry_record(event))
        handle.flush()
        os.fsync(handle.fileno())


def addition_plan_list(raw: bytes, field: str) -> list[str]:
    lines = raw.decode("utf-8", "strict").splitlines()
    if lines.count(field + ":") != 1:
        raise StateError("accepted control plan field is missing or repeated: " + field)
    result = []
    for line in lines[lines.index(field + ":") + 1:]:
        if line.startswith("  - "):
            result.append(line[4:])
        elif line and not line.startswith(" "):
            break
        elif line.strip():
            raise StateError("accepted control plan field is malformed: " + field)
    if not result or len(result) != len(set(result)):
        raise StateError("accepted control plan field is empty or repeated: " + field)
    return result



def require_addition_file_identities(proof: dict[str, Any]) -> None:
    for key, expected in proof["file_identities"].items():
        path = Path(proof[key])
        addition_private_bytes(path, "finite bound " + key)
        metadata = path.stat(follow_symlinks=False)
        if {"device": metadata.st_dev, "inode": metadata.st_ino} != expected:
            raise StateError("finite bound file was replaced: " + key)


def validate_cloud_ordinary_correction(value: Any, state: dict[str, Any]) -> None:
    cloud_exact(value, {"admission_digest", "failed_event_digest", "operation_digest", "observed_exit_status",
                        "output_digest", "review_target_digest", "cause", "invariant_digest", "boundary_digest"},
                "finite ordinary correction evidence")
    addition = cloud_addition(state)
    if addition is None or value["admission_digest"] != addition["event_digest"]:
        raise StateError("ordinary correction requires one admitted finite working context")
    if any(e["event_type"] == "cloud_ordinary_correction" for e in state["events"]):
        raise StateError("finite ordinary correction allowance exhausted")
    if state["state"] not in {"rejected", "diagnosis_required"}:
        raise StateError("ordinary correction requires retained failed validation")
    validations = [e for e in state["events"] if e["event_type"] in {"focused_validation", "authoritative_validation"}]
    failed = validations[-1] if validations else None
    if failed is None or failed["event_digest"] != value["failed_event_digest"]:
        raise StateError("ordinary correction differs from latest failed validation")
    command = failed["cloud_evidence"]["commands"][-1]
    if (command["exit_status"] == 0 or value["observed_exit_status"] != command["exit_status"]
            or value["operation_digest"] != canonical_digest(command["command"])
            or value["output_digest"] != command["output_digest"]
            or value["review_target_digest"] != failed["cloud_evidence"]["review_target_digest"]
            or value["invariant_digest"] != state["primary_invariant_digest"]
            or value["boundary_digest"] != canonical_digest({"binding": execution_binding(state),
                  "scope": list(CLOUD_ADDITION_PRODUCT_PATHS)})):
        raise StateError("ordinary correction loses actual failure, target or unchanged boundary evidence")
    cloud_text(value["cause"], "confirmed same-boundary ordinary cause", 600)
    if any(word in value["cause"].lower() for word in ("unknown", "unresolved", "inconclusive", "disputed")):
        raise StateError("ordinary cause is unresolved")
    require_cloud_review_reservations_closed(state) if any(
        e["event_type"] == "cloud_reserved" and e["cloud_evidence"]["purpose"] == "review"
        for e in state["events"]) else None
    latest = latest_formal_review(state)
    if latest and set(latest["finding_severities"]) & {"High", "Medium"}:
        raise StateError("ordinary correction cannot clear unresolved formal findings")


def record_cloud_ordinary_correction(args: argparse.Namespace) -> None:
    path = Path(args.state)
    with with_lock(path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        state = read_state(path)
        if review_mode(state) != "delegated_cloud" or cloud_addition(state) is None:
            raise StateError("ordinary correction requires one admitted finite cloud context")
        if state["run_id"] != args.run_id:
            raise StateError("finite ordinary correction run mismatch")
        require_repository_baseline(state)
        require_lifecycle_identity(state, args.run_id, Path(args.lifecycle_state))
        if execution_value(state, "cloud_owner")["budget"]["deadline_unix_s"] <= time.time():
            raise StateError("finite ordinary correction allowance expired")
        proof = read_cloud_json(Path(args.evidence), "parent confirmed ordinary cause")
        validate_cloud_ordinary_correction(proof, state)
        event = empty_execution_event(state, event_id=args.event_id, event_type="cloud_ordinary_correction")
        event["cloud_evidence"] = proof
        cloud_append(state, event)
        atomic_write(path, state)



def require_addition_execution_context(state: dict[str, Any]) -> None:
    addition = cloud_addition(state)
    if addition is None:
        return
    proof = addition["cloud_evidence"]["approval"]
    if cloud_repository_digest() != proof["owner_selection"]["repository_digest"]:
        raise StateError("finite working repository identity changed")
    binding = addition_task_binding(state["plan_path"], "using finite working context")
    if (binding is None or str(binding.worktree) != proof["worktree_path"]
            or binding.record["owner"]["id"] != proof["managed_owner"]):
        raise StateError("finite working context owner/worktree changed")
    if proof["owner_selection"]["budget"]["deadline_unix_s"] <= time.time():
        raise StateError("finite working allowance expired")
    require_addition_runtime_control(state, proof)




def require_addition_runtime_control(state: dict[str, Any], proof: dict[str, Any]) -> None:
    root = repository_root()
    paths = set(CLOUD_ADDITION_CONTROL_PATHS) - set(CLOUD_ADDITION_PRODUCT_PATHS)
    paths.update({"AGENTS.md", "references/orchestration.md", "docs/agent/SPEC_PLAN_WORKFLOW.md"})
    paths.update(path for path in plan_list_field(state, "required_specs") if path not in CLOUD_ADDITION_PRODUCT_PATHS)
    entries = git_output(root, "ls-tree", "-r", "-z", proof["accepted_control"]["commit"], "--", *sorted(paths))
    expected = {}
    for entry in entries.split(b"\0"):
        if entry:
            metadata, path = entry.split(b"\t", 1)
            mode, kind, blob = metadata.split()
            if kind != b"blob" or mode not in {b"100644", b"100755"}:
                raise StateError("finite runtime control is not a regular Git file")
            expected[path.decode()] = (mode, blob.decode())
    if set(expected) != paths:
        raise StateError("finite runtime control closure is incomplete")
    physical_root = Path(__file__).resolve().parent.parent
    for path, (mode, blob) in expected.items():
        files = [root / path]
        if path in CLOUD_ADDITION_CONTROL_PATHS:
            files.append(physical_root / path)
        for file in files:
            reject_symlink_ancestors(file, include_target=True)
            raw = file.read_bytes()
            identity = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            if identity != blob or bool(file.stat().st_mode & 0o111) != (mode == b"100755"):
                raise StateError("finite runtime control changed: " + path)


def addition_task_binding(plan: str, action: str) -> Any:
    guard = load_worktree_guard_module()
    try:
        return guard.require_task_worktree(repository_root(), kind="plan", plan=plan, action=action)
    except guard.WorktreeError as exc:
        raise StateError(str(exc)) from exc


def review_mode(value: dict[str, Any]) -> str:
    return value.get("review_mode", "native")


def cloud_exact(value: Any, keys: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise StateError(f"{label} has an invalid exact shape")
    return value


def cloud_text(value: Any, label: str, maximum: int = 400) -> str:
    if not isinstance(value, str) or not value or len(value.encode("utf-8")) > maximum:
        raise StateError(f"{label} must be bounded nonempty text")
    if any(ord(c) < 32 for c in value):
        raise StateError(f"{label} contains control characters")
    return value


def cloud_json(raw: bytes | str) -> Any:
    def pairs(entries: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, item in entries:
            if key in result:
                raise StateError("cloud JSON repeats a decoded key")
            result[key] = item
        return result

    if not isinstance(raw, (str, bytes)):
        raise StateError("cloud JSON must be UTF-8 bytes or text")
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8", "strict")
        except UnicodeError as exc:
            raise StateError("cloud JSON must be UTF-8") from exc
    if len(raw.encode("utf-8")) > MAX_BYTES:
        raise StateError("cloud JSON exceeds size limit")
    try:
        value = json.loads(raw, object_pairs_hook=pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(StateError("nonfinite JSON")))
        pending = [(value, 0)]
        count = 0
        while pending:
            item, depth = pending.pop()
            count += 1
            if depth > 32 or count > 8192:
                raise StateError("cloud JSON exceeds structure limit")
            if isinstance(item, str):
                item.encode("utf-8", "strict")
            elif isinstance(item, dict):
                pending.extend((entry, depth + 1) for entry in item.values())
                pending.extend((key, depth + 1) for key in item)
            elif isinstance(item, list):
                pending.extend((entry, depth + 1) for entry in item)
        return value
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise StateError("invalid bounded cloud JSON") from exc


def read_cloud_json(path: Path, label: str) -> Any:
    return cloud_json(read_external_artifact(path, label))


def cloud_repository_digest() -> str:
    return canonical_digest(load_worktree_guard_module().repository_identity(repository_root()))


def validate_cloud_owner(value: Any, state: dict[str, Any], *, current: bool = False) -> None:
    cloud_exact(value, CLOUD_OWNER_KEYS, "cloud owner selection")
    if (type(value["schema_version"]) is not int or value["schema_version"] != 1
            or value["record_type"] != "parent_owner_review_selection"
            or value["review_mode"] != "delegated_cloud"
            or value["trust_boundary"] != "parent_acquisition"):
        raise StateError("cloud owner selection must retain the parent acquisition boundary")
    require_bounded_owner_text(value["owner_quotation"], "cloud owner quotation")
    for key in ("approval_source", "parent_task_id", "connector", "create_tool", "read_tool", "requested_model", "requested_effort"):
        cloud_text(value[key], f"cloud owner {key}")
    for key in ("repository_digest", "plan_digest", "primary_invariant_digest", "scope_digest"):
        require_digest(value[key], f"cloud owner {key}")
    if (value["plan_digest"] != state["plan_digest"]
            or value["primary_invariant_digest"] != state["primary_invariant_digest"]
            or value["source_head"] != state["source_head"]):
        raise StateError("cloud owner selection differs from the execution baseline")
    specs = value["specification_digests"]
    if not isinstance(specs, list) or len(specs) > 64:
        raise StateError("cloud owner specifications must be bounded")
    for item in specs:
        require_digest(item, "cloud owner specification")
    budget = cloud_exact(value["budget"], {"task_creations", "formal_reviews", "deadline_unix_s",
                                          "monetary_hardcap_required"}, "cloud budget")
    for key, maximum in (("task_creations", MAX_CUMULATIVE_REVIEWS + 1),
                         ("formal_reviews", MAX_CUMULATIVE_REVIEWS),
                         ("deadline_unix_s", 2**53 - 1)):
        if type(budget[key]) is not int or not 1 <= budget[key] <= maximum:
            raise StateError(f"cloud {key} must be a finite bounded positive integer")
    if budget["monetary_hardcap_required"] is not False:
        raise StateError("cloud tool cannot measure or enforce a required monetary hardcap")
    if current:
        if (value["repository_digest"] != cloud_repository_digest()
                or value["scope_digest"] != canonical_digest(plan_write_scope(state))
                or specs != applicable_specification_digests(state)):
            raise StateError("cloud owner repo/scope/specification binding mismatch")
        if budget["deadline_unix_s"] <= time.time():
            raise StateError("cloud owner deadline expired")


def cloud_usage(state: dict[str, Any]) -> dict[str, int]:
    usage = dict(state["cloud_prior_usage"])
    for event in state["events"]:
        if event["event_type"] == "cloud_reserved":
            usage["task_creations"] += 1
            usage["formal_reviews"] += event["cloud_evidence"]["purpose"] == "review"
    return usage


def cloud_reservation(state: dict[str, Any], request_id: str) -> dict[str, Any]:
    matches = [e["cloud_evidence"] for e in state["events"]
               if e["event_type"] == "cloud_reserved"
               and e["cloud_evidence"]["request_id"] == request_id]
    if len(matches) != 1:
        raise StateError("cloud result requires one precreation reservation")
    return matches[0]


def cloud_append(state: dict[str, Any], event: dict[str, Any]) -> None:
    event["event_digest"] = canonical_digest({k: v for k, v in event.items() if k != "event_digest"})
    state["events"].append(event)
    state["last_monotonic_ns"] = event["monotonic_ns"]
    state["event_chain_digest"] = event["event_digest"]
    state.update(derive_summary(state["events"]))
    validate_state(state)


def require_cloud_results_published(state: dict[str, Any]) -> None:
    if review_mode(state) != "delegated_cloud":
        return
    completed = {e["cloud_evidence"]["request_id"] for e in state["events"]
                 if e["event_type"] in {"parent_review", "review_route_checked"}}
    for event in state["events"]:
        if event["event_type"] == "cloud_result_observed":
            receipt = event["cloud_evidence"]
            if receipt["request_id"] not in completed:
                raise StateError("unpublished cloud result retained for request "
                                 + receipt["request_id"] + "; findings="
                                 + repr(receipt["finding_severities"]))


def cloud_live(state: dict[str, Any], args: argparse.Namespace) -> None:
    if review_mode(state) != "delegated_cloud" or state["run_id"] != args.run_id:
        raise StateError("cloud operation mode/run binding mismatch")
    if state["state"] != "active":
        raise StateError(stopped_message(state))
    require_repository_baseline(state)
    if getattr(args, "lifecycle_state", None):
        require_lifecycle_identity(state, args.run_id, Path(args.lifecycle_state))
    require_group_execution_permit(state["plan_path"], "execution", args)
    if execution_value(state, "cloud_owner")["budget"]["deadline_unix_s"] <= time.time():
        raise StateError("cloud deadline expired")


def cloud_target_packet(state: dict[str, Any], args: argparse.Namespace) -> tuple[dict[str, Any], str]:
    if args.purpose == "route":
        packet = review_route_probe_packet(state)
        return packet, ""
    require_review_route(state)
    if not args.lifecycle_state:
        raise StateError("cloud review requires the bound lifecycle path")
    if state["implementation_mode"] == "candidate":
        target, identity, _, _, workers = candidate_review_identity(
            state, Path(args.lifecycle_state), Path(args.candidate_manifest))
    else:
        target, identity, _ = parent_direct_review_identity(state)
        workers = []
    preflights = [e for e in state["events"] if e["event_type"] == "adversarial_preflight"
                 and e["review_target_digest"] == target
                 and e["candidate_lifecycle_digest"] == identity]
    if not preflights:
        raise StateError("cloud review requires exact-target adversarial preflight")
    return {
        "plan_digest": execution_value(state, "plan_digest"), "review_target_digest": target,
        "admitted_diff_digest": target, "worker_receipt_digests": workers,
        "applicable_specification_digests": applicable_specification_digests(state),
    }, preflights[-1]["event_digest"]


def reserve_cloud_review(args: argparse.Namespace) -> None:
    path = Path(args.state)
    with with_lock(path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        state = read_state(path)
        cloud_live(state, args)
        if args.purpose == "review":
            require_plan_standing_registration(state)
        cloud_text(args.request_id, "cloud request id", 128)
        if any(e.get("cloud_evidence", {}).get("request_id") == args.request_id for e in state["events"]):
            raise StateError("cloud request id cannot be reused")
        usage = cloud_usage(state)
        budget = execution_value(state, "cloud_owner")["budget"]
        if usage["task_creations"] >= budget["task_creations"]:
            raise StateError("cloud creation budget exhausted")
        local_reviews = sum(e["event_type"] == "cloud_reserved"
                            and e["cloud_evidence"]["purpose"] == "review" for e in state["events"])
        epoch = execution_epoch(state)
        local_limit = 1 if epoch and epoch["epoch"] >= 2 else INDEPENDENT_REVIEW_LIMIT
        if args.purpose == "review" and (usage["formal_reviews"] >= budget["formal_reviews"]
                                         or local_reviews >= local_limit):
            raise StateError("cloud reserved review budget exhausted")
        if args.purpose == "route":
            addition = cloud_addition(state)
            if addition and any(e["event_type"] == "cloud_reserved" and e["cloud_evidence"]["purpose"] == "route"
                                for e in state["events"][addition["sequence"]:]):
                raise StateError("finite addition permits only one replacement route")
            failed = {e["cloud_evidence"]["request_id"] for e in state["events"] if e["event_type"] == "cloud_failed"}
            if any(e["event_type"] == "review_route_checked" or (e["event_type"] == "cloud_reserved"
                   and e["cloud_evidence"]["purpose"] == "route" and e["cloud_evidence"]["request_id"] not in failed)
                   for e in state["events"]):
                raise StateError("cloud route creation is already open or checked")
        packet, preflight = cloud_target_packet(state, args)
        request = {
            "review_mode": "delegated_cloud", "owner_selection_digest": execution_value(state, "cloud_owner_digest"),
            "execution_genesis_digest": state["genesis_digest"], "request_id": args.request_id,
            "purpose": args.purpose, "plan_digest": execution_value(state, "plan_digest"),
            "source_head": execution_value(state, "source_head"), "scope_digest": execution_value(state, "cloud_owner")["scope_digest"],
            "review_target_digest": packet.get("review_target_digest", canonical_digest(packet)),
            "packet_digest": canonical_digest(packet), "preflight_digest": preflight,
            "review_round": local_reviews + 1 if args.purpose == "review" else 1,
            "worker_receipt_digests": packet.get("worker_receipt_digests", []),
            "applicable_specification_digests": packet.get("applicable_specification_digests", []),
        }
        event = empty_execution_event(state, event_id=args.event_id, event_type="cloud_reserved")
        event["cloud_evidence"] = {"schema_version": 1, "request_id": args.request_id,
                                   "purpose": args.purpose, "reserved_unix_ns": time.time_ns(),
                                   "request": request}
        cloud_append(state, event)
        atomic_write(path, state)
        print(CLOUD_REQUEST_PREFIX + json.dumps(request, sort_keys=True, separators=(",", ":")))


def capture_response(value: Any, tool: str, reservation: dict[str, Any]) -> tuple[dict[str, Any], int]:
    cloud_exact(value, {"tool", "input", "response_json", "observed_unix_ns"}, "parent tool capture")
    if value["tool"] != tool:
        raise StateError("cloud capture tool differs from owner-selected tool")
    timestamp = value["observed_unix_ns"]
    if (type(timestamp) is not int or timestamp <= reservation["reserved_unix_ns"]
            or timestamp > time.time_ns() + 5_000_000_000):
        raise StateError("cloud capture must follow reservation and not be future dated")
    response = cloud_json(value["response_json"])
    if not isinstance(response, dict) or response.get("isError", False) is not False:
        raise StateError("cloud tool failed or returned a malformed public response")
    body = response.get("structuredContent")
    if not isinstance(body, dict):
        raise StateError("cloud tool capture requires its actual structuredContent")
    return body, timestamp


def cloud_read_pages(pages: Any, owner: dict[str, Any], reservation: dict[str, Any],
                     selection: dict[str, str]) -> tuple[str, int]:
    if not isinstance(pages, list) or not 1 <= len(pages) <= 16:
        raise StateError("cloud public read requires a bounded complete page set")
    cursor = None
    seen: set[str] = set()
    results: list[str] = []
    previous_time = reservation["reserved_unix_ns"]
    for page in pages:
        body, stamp = capture_response(page, owner["read_tool"], reservation)
        cloud_exact(body, {"threadId", "parentThreadId", "latestTurn", "items", "nextCursor"}, "cloud read body")
        request = page["input"]
        if (not isinstance(request, dict) or not {"threadId"} <= set(request)
                or set(request) - {"threadId", "limit", "cursor"}
                or request["threadId"] != selection["thread_id"]
                or request.get("cursor") != cursor or stamp < previous_time):
            raise StateError("cloud page request/cursor/time binding mismatch")
        turn = body["latestTurn"]
        if (body["threadId"] != selection["thread_id"] or not isinstance(turn, dict)
                or turn.get("id") != selection["turn_id"] or turn.get("status") != "completed"
                or turn.get("error") is not None):
            raise StateError("selected fixed cloud turn has no public completed status")
        items = body["items"]
        if not isinstance(items, list) or len(items) > 128:
            raise StateError("cloud public items exceed bounds")
        for item in items:
            if not isinstance(item, dict):
                raise StateError("cloud public item must be an object")
            item_id = cloud_text(item.get("id"), "cloud item id", 200)
            if item_id in seen:
                raise StateError("cloud public pages repeat an item")
            seen.add(item_id)
            if item.get("turnId") == selection["turn_id"] and item.get("role") == "assistant":
                if item.get("truncated") is not False or not isinstance(item.get("text"), str):
                    raise StateError("cloud selected-turn item is truncated or missing text")
                text = item["text"]
                if text.startswith(CLOUD_PREFIX):
                    if item_id != selection["result_id"]:
                        raise StateError("cloud selected turn contains another structured result")
                    results.append(text)
                elif "REVIEW-VERDICT:" in text or CLOUD_PREFIX in text:
                    raise StateError("cloud selected turn contains ambiguous review results")
        cursor = body["nextCursor"]
        if cursor is not None:
            cloud_text(cursor, "cloud next cursor", 1024)
        previous_time = stamp
        if cursor is None and page is not pages[-1]:
            raise StateError("cloud capture adds pages after pagination ended")
    if cursor is not None or len(results) != 1:
        raise StateError("cloud result missing, conflicting or incompletely paginated")
    return results[0], previous_time


def validate_cloud_capture(value: Any, state: dict[str, Any], reservation: dict[str, Any]) -> dict[str, Any]:
    cloud_exact(value, {"schema_version", "record_type", "review_mode", "owner_selection_digest",
                        "request", "selection", "create", "read", "reread"}, "cloud acquisition")
    if (type(value["schema_version"]) is not int or value["schema_version"] != 1 or value["record_type"] != "parent_cloud_capture"
            or value["review_mode"] != "delegated_cloud"
            or value["owner_selection_digest"] != execution_value(state, "cloud_owner_digest")
            or value["request"] != reservation["request"]):
        raise StateError("cloud acquisition mode/owner/reserved request mismatch")
    owner = execution_value(state, "cloud_owner")
    selection = cloud_exact(value["selection"], {"thread_id", "turn_id", "result_id"}, "fixed cloud selection")
    for item in selection.values():
        cloud_text(item, "fixed cloud identity", 200)
    if selection["thread_id"] == owner["parent_task_id"]:
        raise StateError("implementation task cannot review itself")
    created, create_time = capture_response(value["create"], owner["create_tool"], reservation)
    if (created.get("threadId") != selection["thread_id"]
            or created.get("turnId") != selection["turn_id"]
            or created.get("admissionOutcome") != "started"):
        raise StateError("cloud selection differs from its fresh create admission")
    creation_input = value["create"]["input"]
    prefix = CLOUD_REQUEST_PREFIX + json.dumps(value["request"], sort_keys=True, separators=(",", ":"))
    if (not isinstance(creation_input, dict) or not isinstance(creation_input.get("prompt"), str)
            or not creation_input["prompt"].startswith(prefix + "\nRead-only review.\n")
            or creation_input["prompt"].count(CLOUD_REQUEST_PREFIX) != 1
            or creation_input.get("fork_turns") != "none"):
        raise StateError("cloud create must carry the exact fixed read-only request and request no history fork")
    first, read_time = cloud_read_pages(value["read"], owner, reservation, selection)
    second, reread_time = cloud_read_pages(value["reread"], owner, reservation, selection)
    if (first != second or not create_time <= read_time <= reread_time
            or time.time_ns() - reread_time > 60_000_000_000):
        raise StateError("cloud result changed or lacks an immediate preaccept reread")
    result = cloud_json(first[len(CLOUD_PREFIX):])
    cloud_exact(result, CLOUD_RESULT_KEYS, "structured cloud review result")
    request = reservation["request"]
    for key in ("request_id", "review_mode", "owner_selection_digest", "packet_digest",
                "review_target_digest", "preflight_digest"):
        if result[key] != request[key]:
            raise StateError(f"cloud result {key} differs from the reserved exact request")
    if type(result["schema_version"]) is not int or result["schema_version"] != 1:
        raise StateError("unsupported cloud result schema")
    severities = list(parse_review_verdict_line(result["verdict"]))
    findings = result["findings"]
    if not isinstance(findings, list) or len(findings) > 16:
        raise StateError("cloud findings must be bounded")
    observed = set()
    for finding in findings:
        cloud_exact(finding, {"severity", "reason_code", "text", "evidence_digest"}, "cloud finding")
        if finding["severity"] not in REVIEW_VERDICT_SEVERITIES or finding["reason_code"] not in REVIEW_REASON_CODES:
            raise StateError("cloud finding severity/reason is invalid")
        cloud_text(finding["text"], "cloud finding text")
        require_digest(finding["evidence_digest"], "cloud finding evidence")
        observed.add(finding["severity"])
    if set(severities) != observed:
        raise StateError("cloud verdict contradicts its findings")
    return {"schema_version": 2, "record_type": "delegated_cloud_review_receipt",
            "review_mode": "delegated_cloud", "owner_selection_digest": execution_value(state, "cloud_owner_digest"),
            "request_id": request["request_id"], "plan_digest": execution_value(state, "plan_digest"),
            "review_target_digest": request["review_target_digest"],
            "admitted_diff_digest": request["review_target_digest"],
            "worker_receipt_digests": request["worker_receipt_digests"],
            "applicable_specification_digests": request["applicable_specification_digests"],
            "review_round": request["review_round"], "packet_digest": request["packet_digest"],
            "preflight_digest": request["preflight_digest"],
            "source_identity": {"connector": owner["connector"], **selection},
            "capture_digest": canonical_digest(value), "result_digest": digest(first),
            "finding_severities": severities, "findings": findings, "guarantees": dict(CLOUD_GUARANTEES),
            "model_observations": {"requested_model": owner["requested_model"], "requested_effort": owner["requested_effort"],
                                   "reported_model": created.get("model"), "reported_effort": created.get("effort"),
                                   "provider_execution": "unknown"}}


def validate_cloud_receipt(value: Any, expected_plan_digest: str | None = None) -> dict[str, Any]:
    cloud_exact(value, CLOUD_RECEIPT_KEYS, "cloud review receipt")
    if (value["schema_version"] != 2 or value["record_type"] != "delegated_cloud_review_receipt"
            or value["review_mode"] != "delegated_cloud" or value["guarantees"] != CLOUD_GUARANTEES):
        raise StateError("cloud receipt mode/non-guarantees mismatch")
    if expected_plan_digest and value["plan_digest"] != expected_plan_digest:
        raise StateError("cloud receipt plan mismatch")
    for key in ("owner_selection_digest", "plan_digest", "review_target_digest", "admitted_diff_digest",
                "packet_digest", "capture_digest", "result_digest"):
        require_digest(value[key], f"cloud receipt {key}")
    require_digest(value["preflight_digest"], "cloud receipt preflight", allow_empty=True)
    if value["review_target_digest"] != value["admitted_diff_digest"] or type(value["review_round"]) is not int or value["review_round"] not in {1, 2}:
        raise StateError("cloud receipt target/round mismatch")
    cloud_text(value["request_id"], "cloud receipt request id", 128)
    source = cloud_exact(value["source_identity"], {"connector", "thread_id", "turn_id", "result_id"}, "cloud source identity")
    for item in source.values():
        cloud_text(item, "cloud source identity", 200)
    for field in ("worker_receipt_digests", "applicable_specification_digests"):
        entries = value[field]
        if not isinstance(entries, list) or len(entries) > 64:
            raise StateError("cloud receipt digest list exceeds bounds")
        for item in entries:
            require_digest(item, "cloud receipt list digest")
    if (not isinstance(value["finding_severities"], list)
            or any(s not in REVIEW_VERDICT_SEVERITIES for s in value["finding_severities"])
            or len(value["finding_severities"]) != len(set(value["finding_severities"]))):
        raise StateError("cloud receipt finding severities invalid")
    observations = cloud_exact(value["model_observations"], {"requested_model", "requested_effort", "reported_model", "reported_effort", "provider_execution"}, "cloud model observations")
    if observations["provider_execution"] != "unknown":
        raise StateError("cloud receipt cannot invent provider execution")
    for key, item in observations.items():
        if item is not None:
            cloud_text(item, f"cloud model {key}")
    findings = value["findings"]
    if not isinstance(findings, list) or len(findings) > 16:
        raise StateError("cloud receipt findings exceed bounds")
    observed = set()
    for finding in findings:
        cloud_exact(finding, {"severity", "reason_code", "text", "evidence_digest"}, "cloud receipt finding")
        if finding["severity"] not in REVIEW_VERDICT_SEVERITIES or finding["reason_code"] not in REVIEW_REASON_CODES:
            raise StateError("cloud receipt finding invalid")
        cloud_text(finding["text"], "cloud receipt finding text")
        require_digest(finding["evidence_digest"], "cloud receipt finding evidence")
        observed.add(finding["severity"])
    if observed != set(value["finding_severities"]):
        raise StateError("cloud receipt findings contradict verdict")
    packet = {key: value[key] for key in ("plan_digest", "review_target_digest", "admitted_diff_digest",
                                        "worker_receipt_digests", "applicable_specification_digests")}
    if value["preflight_digest"] and canonical_digest(packet) != value["packet_digest"]:
        raise StateError("cloud receipt packet digest mismatch")
    return value


def receipt_identity(receipt: dict[str, Any]) -> tuple[str, str]:
    if review_mode(receipt) == "delegated_cloud":
        return "delegated_cloud", canonical_digest(receipt["source_identity"])
    return "native", receipt["reviewer_session_digest"]


def require_receipt_mode(receipt: dict[str, Any], state: dict[str, Any]) -> None:
    if review_mode(receipt) != review_mode(state):
        raise StateError("receipt/checkpoint review mode mismatch")
    if review_mode(state) == "delegated_cloud" and receipt["owner_selection_digest"] != execution_value(state, "cloud_owner_digest"):
        raise StateError("receipt/checkpoint cloud owner mismatch")
    if review_mode(state) == "delegated_cloud" and "model_observations" in receipt:
        for field in ("requested_model", "requested_effort"):
            if receipt["model_observations"][field] != execution_value(state, "cloud_owner")[field]:
                raise StateError("cloud requested model observations differ from owner selection")


def require_checkpoint_mode(checkpoint: dict[str, Any], state: dict[str, Any]) -> None:
    if review_mode(checkpoint) != review_mode(state):
        raise StateError("checkpoint review mode mismatch")
    if checkpoint["plan_digest"] == execution_value(state, "plan_digest"):
        require_receipt_mode(checkpoint, state)


def cloud_unknown_resources() -> dict[str, Any]:
    return {"schema_version": 1, "root_session_identity": {"status": "not_observed", "digest": None},
            "evidence_digests": {key: None for key in RESOURCE_EVIDENCE_SOURCES},
            "metrics": {key: {"status": "not_observed", "value": None, "provenance": "not_observed"}
                        for key in RESOURCE_METRICS}}


def cloud_receipt_bytes(receipt: dict[str, Any]) -> bytes:
    return (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode()


def validate_cloud_events(state: dict[str, Any]) -> None:
    validate_cloud_owner(state["cloud_owner"], state)
    validate_reviewer_registry_reference_shape(state["cloud_reviewer_registry"])
    if (state["review_mode"] != "delegated_cloud"
            or state["cloud_owner_digest"] != canonical_digest(state["cloud_owner"])):
        raise StateError("cloud genesis owner/mode digest mismatch")
    prior = cloud_exact(state["cloud_prior_usage"], {"task_creations", "formal_reviews"}, "cloud prior usage")
    for key, count in prior.items():
        if type(count) is not int or count < 0:
            raise StateError(f"cloud prior {key} must be nonnegative")
    usage = cloud_usage(state)
    if any(usage[key] > execution_value(state, "cloud_owner")["budget"][key] for key in usage):
        raise StateError("cloud immutable reservations exceed owner budget")
    reserved: dict[str, dict[str, Any]] = {}
    ended: set[str] = set()
    observed: dict[str, dict[str, Any]] = {}
    review_reservations = 0
    genesis_state = state
    for position, event in enumerate(genesis_state["events"]):
        prefix = {**genesis_state, "events": genesis_state["events"][:position]}
        prefix.update(derive_summary(prefix["events"]))
        state = binding_view(prefix)
        kind = event["event_type"]
        evidence = event.get("cloud_evidence")
        if observed.keys() - ended and kind not in {"parent_review", "review_route_checked"}:
            raise StateError("unpublished cloud result cannot be followed by another operation")
        if kind == "cloud_addition_admitted":
            continue
        if kind == "cloud_ordinary_correction":
            validate_cloud_ordinary_correction(evidence, prefix)
            continue
        if kind == "cloud_reserved":
            cloud_exact(evidence, CLOUD_RESERVATION_KEYS, "cloud reservation")
            request = cloud_exact(evidence["request"], CLOUD_REQUEST_KEYS, "cloud request")
            identifier = evidence["request_id"]
            cloud_text(identifier, "cloud request id", 128)
            if (identifier in reserved or type(evidence["schema_version"]) is not int or evidence["schema_version"] != 1
                    or evidence["purpose"] not in {"route", "review"}
                    or type(evidence["reserved_unix_ns"]) is not int
                    or evidence["reserved_unix_ns"] <= 0
                    or request["request_id"] != identifier or request["purpose"] != evidence["purpose"]
                    or request["review_mode"] != "delegated_cloud"
                    or request["owner_selection_digest"] != state["cloud_owner_digest"]
                    or request["execution_genesis_digest"] != state["genesis_digest"]
                    or request["plan_digest"] != state["plan_digest"]
                    or request["source_head"] != state["source_head"]
                    or request["scope_digest"] != state["cloud_owner"]["scope_digest"]):
                raise StateError("cloud reservation identity/owner binding invalid")
            for field in ("packet_digest", "review_target_digest"):
                require_digest(request[field], f"cloud request {field}")
            require_digest(request["preflight_digest"], "cloud request preflight", allow_empty=True)
            if evidence["purpose"] == "review":
                review_reservations += 1
            if request["review_round"] != (review_reservations if evidence["purpose"] == "review" else 1):
                raise StateError("cloud review round differs from reservation order")
            reserved[identifier] = evidence
        elif kind in {"cloud_failed", "parent_review", "review_route_checked", "cloud_result_observed"}:
            if evidence is None:
                raise StateError("cloud run cannot accept native review evidence")
            identifier = evidence.get("request_id")
            if identifier not in reserved or identifier in ended:
                raise StateError("cloud request has no unique open reservation")
            if kind == "cloud_failed":
                ended.add(identifier)
                cloud_exact(evidence, {"request_id", "reason"}, "cloud failed reservation")
                if evidence["reason"] not in {"create_failed", "timeout", "crash", "source_invalid"}:
                    raise StateError("invalid cloud failure reason")
                continue
            receipt = validate_cloud_receipt(evidence, state["plan_digest"])
            require_receipt_mode(receipt, state)
            request = reserved[identifier]["request"]
            expected_purpose = (request["purpose"] if kind == "cloud_result_observed"
                                else "route" if kind == "review_route_checked" else "review")
            if request["purpose"] != expected_purpose:
                raise StateError("cloud reservation purpose mismatch")
            for field in ("packet_digest", "preflight_digest", "review_target_digest", "review_round",
                          "worker_receipt_digests", "applicable_specification_digests"):
                if receipt[field] != request[field]:
                    raise StateError("cloud receipt differs from reserved request")
            if kind == "cloud_result_observed":
                envelope = {"sequence", "event_id", "event_type", "implementation_mode",
                            "elapsed_seconds", "monotonic_ns", "previous_event_digest", "event_digest"}
                if any(event[key] for key in EVENT_KEYS - envelope):
                    raise StateError("cloud observation carries unrelated formal event evidence")
                if request["purpose"] == "route" and receipt["finding_severities"]:
                    raise StateError("cloud route observation cannot have findings")
                observed[identifier] = receipt
                continue
            if observed.get(identifier) != receipt:
                raise StateError("cloud finalization differs from its retained observation")
            ended.add(identifier)
            if kind == "parent_review":
                if (receipt["finding_severities"] != event["finding_severities"]
                        or receipt["review_target_digest"] != event["review_target_digest"]
                        or digest(cloud_receipt_bytes(receipt)) != event["independent_review_receipt_digest"]):
                    raise StateError("cloud formal review differs from its receipt")
            elif receipt["finding_severities"]:
                raise StateError("cloud route probe has findings")
        elif kind in {"focused_validation", "authoritative_validation"}:
            validate_cloud_validation(evidence, state)
            if evidence["stage"] != kind:
                raise StateError("cloud validation stage differs from event")
        elif evidence is not None:
            raise StateError("cloud evidence attached to an unsupported event")


def validate_cloud_validation(value: Any, state: dict[str, Any]) -> None:
    cloud_exact(value, {"review_mode", "owner_selection_digest", "stage", "review_target_digest",
                        "commands", "started_unix_ns", "finished_unix_ns"}, "parent cloud validation")
    require_receipt_mode(value, state)
    require_digest(value["review_target_digest"], "cloud validation target")
    if value["stage"] not in {"focused_validation", "authoritative_validation"}:
        raise StateError("invalid cloud validation stage")
    if (type(value["started_unix_ns"]) is not int or type(value["finished_unix_ns"]) is not int
            or not 0 < value["started_unix_ns"] <= value["finished_unix_ns"]):
        raise StateError("invalid cloud validation time interval")
    commands = value["commands"]
    if not isinstance(commands, list) or not 1 <= len(commands) <= 32:
        raise StateError("cloud validation commands must be bounded")
    for command in commands:
        cloud_exact(command, {"command", "exit_status", "output_digest"}, "parent validation command")
        cloud_text(command["command"], "parent validation command", 400)
        if type(command["exit_status"]) is not int or not -255 <= command["exit_status"] <= 255:
            raise StateError("parent validation exit status must be a bounded integer")
        require_digest(command["output_digest"], "parent validation output digest")
    if any(command["exit_status"] != 0 for command in commands[:-1]):
        raise StateError("parent validation capture cannot continue after a failed command")


def record_cloud_failure(args: argparse.Namespace) -> None:
    path = Path(args.state)
    with with_lock(path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        state = read_state(path)
        cloud_live(state, args)
        cloud_reservation(state, args.request_id)
        event = empty_execution_event(state, event_id=args.event_id, event_type="cloud_failed")
        event["cloud_evidence"] = {"request_id": args.request_id, "reason": args.reason}
        cloud_append(state, event)
        atomic_write(path, state)


def record_cloud_result(args: argparse.Namespace) -> None:
    path = Path(args.state)
    with with_lock(path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        state = read_state(path)
        cloud_live(state, args)
        reservation = cloud_reservation(state, args.request_id)
        args.purpose = reservation["purpose"]
        packet, preflight = cloud_target_packet(state, args)
        if (canonical_digest(packet) != reservation["request"]["packet_digest"]
                or preflight != reservation["request"]["preflight_digest"]):
            raise StateError("cloud target/preflight changed after reservation")
        capture = read_cloud_json(Path(args.capture), "parent cloud acquisition")
        receipt = validate_cloud_capture(capture, state, reservation)
        is_route = reservation["purpose"] == "route"
        if not is_route:
            require_plan_standing_registration(state)
        if is_route and receipt["finding_severities"]:
            raise StateError("cloud route probe cannot have findings")
        if is_route and any(e["event_type"] == "review_route_checked" for e in state["events"]):
            raise StateError("cloud route already checked")
        if not is_route:
            focused = [e for e in state["events"] if e["event_type"] == "focused_validation"
                       and e.get("cloud_evidence", {}).get("review_target_digest") == receipt["review_target_digest"]]
            if not focused:
                raise StateError("cloud review lacks actual exact-target focused validation capture")
        output = Path(args.output_receipt)
        # Retain the validated result before every fallible external publication.
        # This observation is not an admitted formal review and grants no gate.
        observed = cloud_json(json.dumps(state))
        observation = empty_execution_event(
            observed, event_id="cloud-observed-" + digest(args.event_id).removeprefix("sha256:"),
            event_type="cloud_result_observed")
        observation["cloud_evidence"] = receipt
        cloud_append(observed, observation)
        lifecycle_bytes = None
        event = empty_execution_event(observed, event_id=args.event_id,
                                      event_type="review_route_checked" if is_route else "parent_review")
        event["cloud_evidence"] = receipt
        if is_route:
            event["review_route_evidence"] = receipt
        else:
            if state["implementation_mode"] == "candidate":
                _, identity, attempt, candidate, _ = candidate_review_identity(
                    state, Path(args.lifecycle_state), Path(args.candidate_manifest))
                event["attempt_id"] = attempt
                event["candidate_digest"] = candidate
            else:
                _, identity, lifecycle_bytes = parent_direct_review_identity(state)
            event["invariant_digests"] = [state["primary_invariant_digest"]]
            event["candidate_lifecycle_digest"] = identity
            event["review_target_digest"] = receipt["review_target_digest"]
            event["independent_review_receipt_digest"] = digest(cloud_receipt_bytes(receipt))
            event["finding_severities"] = receipt["finding_severities"]
            event["review_specification_digests"] = receipt["applicable_specification_digests"]
        # Validate both events, including capacity and formal gates, before
        # publishing the observation or claiming the one-use source.
        prospective = cloud_json(json.dumps(observed))
        cloud_append(prospective, event)
        def observe_result() -> None:
            atomic_write(path, observed)

        def publish_result() -> None:
            require_outside_repository(output, "cloud review receipt")
            if output.exists():
                if (read_cloud_json(output, "cloud review receipt") != receipt
                        or file_digest(output) != digest(cloud_receipt_bytes(receipt))):
                    raise StateError("cloud receipt output already contains other evidence or bytes")
            else:
                atomic_write(output, receipt, create_new=True)
            if lifecycle_bytes is not None:
                atomic_write_private_bytes(Path(args.lifecycle_state), lifecycle_bytes, create_new=False)
            atomic_write(path, prospective)

        admit_cloud_source(Path(args.reviewer_registry), state, args.event_id, receipt,
                           digest(cloud_receipt_bytes(receipt)), "route" if is_route else "review",
                           observe=observe_result, publish=publish_result)


def record_cloud_validation(args: argparse.Namespace) -> None:
    if getattr(args, "ordinary_correction", False):
        record_cloud_ordinary_correction(args)
        return
    path = Path(args.state)
    with with_lock(path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        state = read_state(path)
        cloud_live(state, args)
        if not args.lifecycle_state:
            raise StateError("cloud validation requires the bound lifecycle path")
        capture_bytes = read_external_artifact(Path(args.evidence), "parent actual validation capture")
        value = cloud_json(capture_bytes)
        validate_cloud_validation(value, state)
        candidate_digest = ""
        if state["implementation_mode"] == "candidate":
            target, _, _, candidate_digest, _ = candidate_review_identity(state, Path(args.lifecycle_state), Path(args.candidate_manifest))
            identity = file_digest(Path(args.lifecycle_state))
            lifecycle_bytes = None
        else:
            target, identity, lifecycle_bytes = parent_direct_review_identity(state)
        if value["review_target_digest"] != target:
            raise StateError("cloud validation target differs from current diff")
        stage = value["stage"]
        expected = plan_list_field(state, "focused_validation" if stage == "focused_validation" else "validation")
        failed = value["commands"][-1]["exit_status"] != 0
        observed = [entry["command"] for entry in value["commands"]]
        if observed != (expected[:len(observed)] if failed else expected) or len(observed) > len(expected):
            raise StateError("cloud validation command coverage differs from declared plan")
        if stage == "authoritative_validation":
            require_cloud_review_reservations_closed(state)
            if cloud_addition(state) and state["authoritative_validation_events"]:
                previous = [e for e in state["events"] if e["event_type"] == "authoritative_validation"][-1]
                if (all(c["exit_status"] == 0 for c in previous["cloud_evidence"]["commands"])
                        or not any(e["event_type"] == "cloud_ordinary_correction" and e["sequence"] > previous["sequence"]
                                   for e in state["events"])):
                    raise StateError("finite full rerun requires one retained failed cycle and confirmed correction")
            latest = latest_formal_review(state)
            if (latest is None or latest["review_target_digest"] != target
                    or set(latest["finding_severities"]) & {"High", "Medium"}
                    or state["authoritative_validation_events"] >= (2 if cloud_addition(state) else 1)):
                raise StateError("cloud authoritative validation requires latest accepted exact review once")
        event = empty_execution_event(state, event_id=args.event_id, event_type=stage)
        event["candidate_lifecycle_digest"] = identity
        event["cloud_evidence"] = value
        cloud_append(state, event)
        if failed and stage == "authoritative_validation":
            # Record the actual attempt and its failure together, never a passing
            # witness followed by an optional failure-report operation.
            failure = empty_execution_event(state, event_id=args.event_id, event_type="authoritative_failure")
            failure["event_id"] = args.event_id + ":failure"
            if not ID_RE.fullmatch(failure["event_id"]):
                failure["event_id"] = "cloud-failure-" + digest(args.event_id).removeprefix("sha256:")
            failure["candidate_lifecycle_digest"] = identity
            index = len(value["commands"]) - 1
            failure_evidence = {
                "schema_version": 1, "plan_path": state["plan_path"], "plan_digest": execution_value(state, "plan_digest"),
                "source_head": execution_value(state, "source_head"), "implementation_mode": state["implementation_mode"],
                "candidate_lifecycle_identity_digest": execution_value(state, "candidate_lifecycle_identity_digest"),
                "candidate_lifecycle_digest": identity, "candidate_manifest_digest": candidate_digest,
                "validation_report_digest": digest(capture_bytes),
                "failed_operation_digest": validation_operation_digest(
                    suite="authoritative", kind="command", command_index=index,
                    argv=authoritative_plan_commands(repository_root() / state["plan_path"])[index]),
                "observed_exit_status": value["commands"][-1]["exit_status"],
            }
            failure.update({"failure_evidence": failure_evidence,
                            "failure_evidence_digest": canonical_digest(failure_evidence),
                            "diagnosis_evidence": {}, "diagnosis_evidence_digest": ""})
            cloud_append(state, failure)
        if lifecycle_bytes is not None:
            atomic_write_private_bytes(Path(args.lifecycle_state), lifecycle_bytes, create_new=False)
        atomic_write(path, state)


def require_cloud_review_reservations_closed(state: dict[str, Any]) -> None:
    reservations = [event for event in state["events"] if event["event_type"] == "cloud_reserved"
                    and event["cloud_evidence"]["purpose"] == "review"]
    ended = {event["cloud_evidence"]["request_id"] for event in state["events"]
             if event["event_type"] in {"cloud_failed", "parent_review"}}
    if any(event["cloud_evidence"]["request_id"] not in ended for event in reservations):
        raise StateError("cloud acceptance cannot ignore an open or newer reserved review")
    latest = latest_formal_review(state)
    if (not reservations or latest is None
            or reservations[-1]["cloud_evidence"]["request_id"] != latest["cloud_evidence"]["request_id"]):
        raise StateError("cloud acceptance requires the latest reserved review's result")


def require_cloud_completion(state: dict[str, Any], target_override: str | None = None) -> None:
    require_cloud_results_published(state)
    latest = latest_formal_review(state)
    target = target_override or (parent_direct_review_identity(state)[0] if state["implementation_mode"] == "parent_direct"
                                 else latest["review_target_digest"] if latest else "")
    if (latest is None or latest["review_target_digest"] != target
            or set(latest["finding_severities"]) & {"High", "Medium"}):
        raise StateError("cloud completion requires latest clear exact-target formal review")
    require_cloud_review_reservations_closed(state)
    for kind in ("focused_validation", "authoritative_validation"):
        matches = [e for e in state["events"] if e["event_type"] == kind
                   and e.get("cloud_evidence", {}).get("review_target_digest") == target
                   and all(command["exit_status"] == 0 for command in e["cloud_evidence"]["commands"])]
        if not matches or (kind == "authoritative_validation" and len(matches) != 1):
            raise StateError("cloud completion requires exact-target actual validation captures")
    if not 1 <= state["authoritative_validation_events"] <= (2 if cloud_addition(state) else 1):
        raise StateError("cloud completion requires the unchanged authoritative suite within its finite limit")


def cloud_registry_event_valid(event: dict[str, Any]) -> None:
    keys = REVIEWER_REGISTRY_EVENT_KEYS - {"reviewer_session_digest"} | {
        "review_mode", "owner_selection_digest", "cloud_source_identity", "purpose"}
    cloud_exact(event, keys, "cloud registry admission")
    if (event["schema_version"] != 2 or event["record_type"] != "cloud_source_admission"
            or event["review_mode"] != "delegated_cloud" or event["purpose"] not in {"route", "review"}):
        raise StateError("cloud registry admission identity invalid")
    source = cloud_exact(event["cloud_source_identity"], {"connector", "thread_id", "turn_id", "result_id"}, "cloud registry source")
    for item in source.values():
        cloud_text(item, "cloud registry source", 200)
    require_digest(event["owner_selection_digest"], "cloud registry owner")


def cloud_task_key(source: dict[str, str]) -> str:
    return canonical_digest({"connector": source["connector"], "thread_id": source["thread_id"]})


def require_cloud_registry_binding(state: dict[str, Any], registry: dict[str, Any]) -> None:
    validate_reviewer_registry_reference(state["cloud_reviewer_registry"], registry, exact=False)
    epoch = execution_epoch(state)
    if epoch and "reviewer_registry" in epoch:
        validate_reviewer_registry_reference(epoch["reviewer_registry"], registry, exact=False)
    for event in state["events"]:
        if event["event_type"] not in {"review_route_checked", "parent_review"}:
            continue
        receipt = event["cloud_evidence"]
        admitted = registry["cloud_tasks"].get(cloud_task_key(receipt["source_identity"]))
        request = cloud_reservation(state, receipt["request_id"])["request"]
        expected = {"plan_digest": request["plan_digest"], "run_id": state["run_id"],
                    "event_id": event["event_id"], "execution_genesis_digest": state["genesis_digest"],
                    "owner_selection_digest": request["owner_selection_digest"],
                    "cloud_source_identity": receipt["source_identity"],
                    "review_receipt_digest": digest(cloud_receipt_bytes(receipt)),
                    "purpose": "route" if event["event_type"] == "review_route_checked" else "review"}
        if admitted is None or any(admitted[key] != value for key, value in expected.items()):
            raise StateError("cloud reviewer registry lost or changed a retained admission")


def admit_cloud_source(path: Path, state: dict[str, Any], event_id: str,
                       receipt: dict[str, Any], receipt_digest: str, purpose: str, *, observe=None, publish=None) -> None:
    with with_lock(path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        registry = read_reviewer_registry(path)
        require_cloud_registry_binding(state, registry)
        source = receipt["source_identity"]
        task_key = cloud_task_key(source)
        identity = {"review_mode": "delegated_cloud", "owner_selection_digest": execution_value(state, "cloud_owner_digest"),
                    "cloud_source_identity": source, "purpose": purpose,
                    "plan_digest": execution_value(state, "plan_digest"), "run_id": state["run_id"], "event_id": event_id,
                    "execution_genesis_digest": state["genesis_digest"], "review_receipt_digest": receipt_digest}
        prior = registry["cloud_tasks"].get(task_key)
        if prior is not None:
            if all(prior[key] == value for key, value in identity.items()):
                if observe is not None:
                    observe()
                if publish is not None:
                    publish()
                return
            raise StateError("cloud review task/result cannot be reused")
        event = {"record_type": "cloud_source_admission", "schema_version": 2,
                 "sequence": len(registry["events"]) + 1, "registry_id": registry["header"]["registry_id"],
                 **identity, "previous_event_digest": registry["event_chain_digest"], "event_digest": ""}
        event["event_digest"] = canonical_digest({key: item for key, item in event.items() if key != "event_digest"})
        if observe is not None:
            observe()
        descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CLOEXEC | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "ab") as handle:
            handle.write(canonical_registry_record(event))
            handle.flush()
            os.fsync(handle.fileno())
        if publish is not None:
            publish()


def sanitized_git_environment() -> dict[str, str]:
    return {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}


def digest(data: bytes | str) -> str:
    raw = data.encode() if isinstance(data, str) else data
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def file_digest(path: Path) -> str:
    reject_symlink_ancestors(path, include_target=True)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise StateError("candidate lifecycle must be a regular file")
        hasher = hashlib.sha256()
        while True:
            chunk = os.read(descriptor, 65_536)
            if not chunk:
                break
            hasher.update(chunk)
        return "sha256:" + hasher.hexdigest()
    finally:
        os.close(descriptor)


def load_sandboxed_worker_module() -> ModuleType:
    global _SANDBOXED_WORKER_MODULE
    if _SANDBOXED_WORKER_MODULE is not None:
        return _SANDBOXED_WORKER_MODULE
    path = Path(__file__).with_name("run-sandboxed-plan-worker.py")
    spec = importlib.util.spec_from_file_location("plan_execution_state_worker", path)
    if spec is None or spec.loader is None:
        raise StateError("could not load the sandboxed plan worker verifier")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    _SANDBOXED_WORKER_MODULE = module
    return module


def load_parallel_plan_module() -> ModuleType:
    global _PARALLEL_PLAN_MODULE
    if _PARALLEL_PLAN_MODULE is not None:
        return _PARALLEL_PLAN_MODULE
    path = Path(__file__).with_name("parallel-plan-state.py")
    spec = importlib.util.spec_from_file_location("plan_execution_state_group", path)
    if spec is None or spec.loader is None:
        raise StateError("could not load the parallel plan group authority")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    _PARALLEL_PLAN_MODULE = module
    return module


def load_worktree_guard_module() -> ModuleType:
    global _WORKTREE_GUARD_MODULE
    if _WORKTREE_GUARD_MODULE is not None:
        return _WORKTREE_GUARD_MODULE
    base = Path(__file__).resolve().parent
    for relative in ("worktree_guard.py", "project_workflow/worktree_guard.py"):
        path = base / relative
        if not path.is_file():
            continue
        spec = importlib.util.spec_from_file_location("plan_execution_state_worktree_guard", path)
        if spec is None or spec.loader is None:
            break
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        _WORKTREE_GUARD_MODULE = module
        return module
    raise StateError("shared raw-history worktree guard is unavailable")


def require_group_execution_permit(
    plan_path: str,
    operation: str,
    args: argparse.Namespace | None = None,
) -> None:
    """Admit a grouped member only through verified group authority.

    An ungrouped plan is unaffected. An enrolled member passes only with the
    grouped execution adapter installed and either its exact current member
    permit or, for lifecycle operations, its recorded verified publication.
    """

    module = load_parallel_plan_module()
    permit = getattr(args, "group_permit", None) if args is not None else None
    state = getattr(args, "group_state", None) if args is not None else None
    try:
        module.require_group_permit(
            repository_root(), plan_path, operation, permit=permit, state=state
        )
    except module.GroupError as exc:
        raise StateError(str(exc)) from exc


def lifecycle_identity_digest(run_id: str, lifecycle_path: Path) -> str:
    return digest(f"{run_id}\0{lifecycle_path.resolve()}")


def parent_direct_lifecycle_bytes(value: dict[str, str]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def validate_parent_direct_lifecycle(
    raw: bytes, state: dict[str, Any]
) -> dict[str, str]:
    try:
        value = json.loads(raw)
    except ValueError as exc:
        raise StateError("parent-direct lifecycle record is invalid JSON") from exc
    expected_keys = {
        "implementation_mode", "source_head", "admitted_diff_digest"
    }
    if not isinstance(value, dict) or set(value) != expected_keys:
        raise StateError("parent-direct lifecycle record has an invalid exact shape")
    if (
        value["implementation_mode"] != "parent_direct"
        or value["source_head"] != execution_value(state, "source_head")
    ):
        raise StateError("parent-direct lifecycle record differs from the execution baseline")
    require_digest(value["admitted_diff_digest"], "parent-direct admitted diff digest")
    if raw != parent_direct_lifecycle_bytes(value):
        raise StateError("parent-direct lifecycle record is not canonical")
    return value


def validate_legacy_parent_direct_lifecycle(
    raw: bytes, state: dict[str, Any]
) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    for line in raw.splitlines(keepends=True):
        if len(line) > MAX_REGISTRY_RECORD_BYTES or not line.endswith(b"\n"):
            raise StateError("legacy parent-direct lifecycle registry is truncated")
        try:
            record = json.loads(line)
        except ValueError as exc:
            raise StateError(
                "legacy parent-direct lifecycle record is invalid JSON"
            ) from exc
        if not isinstance(record, dict) or canonical_registry_record(record) != line:
            raise StateError(
                "legacy parent-direct lifecycle registry record is not canonical"
            )
        records.append(record)
    if not records:
        raise StateError("legacy parent-direct lifecycle registry is empty")
    header = records[0]
    if set(header) != CONTINUATION_REGISTRY_HEADER_KEYS:
        raise StateError(
            "legacy parent-direct lifecycle registry header has an invalid exact shape"
        )
    if (
        header["record_type"] != "continuation_registry"
        or header["schema_version"] != CONTINUATION_REGISTRY_SCHEMA_VERSION
    ):
        raise StateError("legacy parent-direct lifecycle record is unsupported")
    for field in ("registry_id", "path_digest", "genesis_digest"):
        require_digest(header[field], f"legacy parent-direct {field}")
    identity = {
        key: header[key]
        for key in CONTINUATION_REGISTRY_HEADER_KEYS - {"genesis_digest"}
    }
    if header["genesis_digest"] != canonical_digest(identity):
        raise StateError("legacy parent-direct lifecycle registry digest mismatch")
    previous = header["genesis_digest"]
    consumed: set[str] = set()
    for sequence, event in enumerate(records[1:], start=1):
        if set(event) != CONTINUATION_REGISTRY_EVENT_KEYS:
            raise StateError(
                "legacy parent-direct lifecycle registry event has an invalid exact shape"
            )
        if (
            event["record_type"] != "continuation_consumed"
            or event["schema_version"] != CONTINUATION_REGISTRY_SCHEMA_VERSION
            or event["sequence"] != sequence
            or event["registry_id"] != header["registry_id"]
            or event["previous_event_digest"] != previous
        ):
            raise StateError(
                "legacy parent-direct lifecycle registry event identity mismatch"
            )
        for field in (
            "plan_digest",
            "predecessor_state_digest",
            "predecessor_genesis_digest",
            "predecessor_event_chain_digest",
            "authorization_digest",
            "child_state_path_digest",
            "child_genesis_digest",
            "event_digest",
        ):
            require_digest(event[field], f"legacy parent-direct {field}")
        if (
            not ID_RE.fullmatch(event["predecessor_run_id"])
            or not ID_RE.fullmatch(event["child_run_id"])
        ):
            raise StateError(
                "legacy parent-direct lifecycle registry run id is invalid"
            )
        expected = canonical_digest(
            {key: event[key] for key in event if key != "event_digest"}
        )
        if event["event_digest"] != expected:
            raise StateError(
                "legacy parent-direct lifecycle registry event digest mismatch"
            )
        continuation_identity = canonical_digest({
            "plan_digest": event["plan_digest"],
            "predecessor_run_id": event["predecessor_run_id"],
            "predecessor_genesis_digest": event["predecessor_genesis_digest"],
        })
        if continuation_identity in consumed:
            raise StateError(
                "legacy parent-direct lifecycle registry contains a replay"
            )
        consumed.add(continuation_identity)
        previous = event["event_digest"]
    epoch = execution_epoch(state)
    if (
        epoch is None
        or epoch["continuation_registry_identity_digest"] != header["genesis_digest"]
    ):
        raise StateError(
            "legacy parent-direct lifecycle registry differs from the execution epoch"
        )
    return header


def reject_symlink_ancestors(path: Path, *, include_target: bool) -> None:
    absolute = path.absolute()
    parts = absolute.parts
    current = Path(parts[0])
    limit = len(parts) if include_target else len(parts) - 1
    for part in parts[1:limit]:
        current /= part
        if current.is_symlink():
            raise StateError(f"symlink path component is not allowed: {current}")


def repository_root() -> Path:
    completed = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], check=False,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env=sanitized_git_environment(),
    )
    if completed.returncode != 0:
        raise StateError("current directory is not a Git repository")
    return Path(completed.stdout.strip()).resolve()


def git_output(root: Path, *arguments: str) -> bytes:
    environment = sanitized_git_environment()
    environment.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
                       GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")
    completed = subprocess.run(
        ["git", "-c", "core.fsmonitor=false", *arguments], cwd=root, check=False,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=environment,
    )
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", "replace").strip()
        raise StateError(detail or f"git {' '.join(arguments)} failed")
    return completed.stdout


def current_head(root: Path) -> str:
    return git_output(root, "rev-parse", "HEAD").decode().strip()


def require_clean_repository(root: Path) -> None:
    if git_output(root, "status", "--porcelain=1", "--untracked-files=all"):
        raise StateError("accepted closure requires a clean repository")


def canonical_digest(value: Any) -> str:
    return digest(json.dumps(value, sort_keys=True, separators=(",", ":")))


def root_session_identity(value: str | None) -> dict[str, Any]:
    if not isinstance(value, str) or not value:
        return {"status": "not_observed", "digest": None}
    return {"status": "observed", "digest": digest(value)}


def resource_observations_from_manifest(path: Path) -> dict[str, Any]:
    root = repository_root()
    resolved = path.resolve()
    try:
        relative = resolved.relative_to(root)
    except ValueError as exc:
        raise StateError("resource manifest must be inside the current repository") from exc
    if (
        len(relative.parts) != 3
        or relative.parts[0] != ".agent-logs"
        or relative.name != "manifest.json"
    ):
        raise StateError("resource manifest must be .agent-logs/<run-id>/manifest.json")
    checker = Path(__file__).with_name("check-agent-log-manifest.py")
    completed = subprocess.run(
        [sys.executable, os.fspath(checker), os.fspath(resolved)],
        cwd=root,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=sanitized_git_environment(),
    )
    if completed.returncode != 0:
        detail = completed.stderr.strip()
        raise StateError(detail or "resource manifest validation failed")
    manifest = read_bounded_json(path, "resource manifest", outside_repository=False)
    if not isinstance(manifest, dict):
        raise StateError("resource manifest must be an object")
    observations = validate_resource_observations(manifest.get("resource_observations"))
    validate_resource_identity_evidence(resolved.parent, manifest, observations)
    return observations


def source_session_digests(data: bytes, source: str) -> set[str]:
    session_digests: set[str] = set()
    try:
        lines = data.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise StateError(f"resource {source} evidence is not UTF-8") from exc
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError as exc:
            raise StateError(
                f"resource {source} evidence line {line_number} is invalid JSON"
            ) from exc
        if not isinstance(record, dict):
            raise StateError(
                f"resource {source} evidence line {line_number} must be an object"
            )
        candidates: list[Any] = []
        if source == "codex_hooks":
            payload = record.get("payload")
            if isinstance(payload, dict):
                candidates.append(payload.get("session_id"))
        else:
            metadata = record.get("metadata")
            if isinstance(metadata, dict):
                candidates.extend(
                    (metadata.get("session_id"), metadata.get("root_session_id"))
                )
        for candidate in candidates:
            if isinstance(candidate, str) and candidate:
                session_digests.add(digest(candidate))
    return session_digests


def read_bound_resource_evidence(
    run_dir: Path,
    declared_path: str,
    source: str,
    expected_digest: str,
) -> bytes:
    relative = Path(declared_path)
    if not declared_path or relative.is_absolute() or ".." in relative.parts:
        raise StateError(f"resource {source} evidence path is not safe")
    path = run_dir / relative
    try:
        path.resolve().relative_to(run_dir.resolve())
    except ValueError as exc:
        raise StateError(f"resource {source} evidence resolves outside the run directory") from exc
    reject_symlink_ancestors(path, include_target=True)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise StateError(f"resource {source} evidence must be a regular file")
        data = os.read(descriptor, RESOURCE_EVIDENCE_MAX_BYTES + 1)
    finally:
        os.close(descriptor)
    if len(data) > RESOURCE_EVIDENCE_MAX_BYTES:
        raise StateError(f"resource {source} evidence exceeds size limit")
    if digest(data) != expected_digest:
        raise StateError(
            f"resource {source} evidence digest changed after manifest validation"
        )
    return data


def validate_resource_identity_evidence(
    run_dir: Path,
    manifest: dict[str, Any],
    observations: dict[str, Any],
) -> None:
    identity = observations["root_session_identity"]
    if identity["status"] != "observed":
        return
    evidence_digests = observations["evidence_digests"]
    derived: set[str] = set()
    for source, manifest_field in RESOURCE_EVIDENCE_SOURCES.items():
        if evidence_digests[source] is None:
            continue
        declared_path = manifest.get(manifest_field)
        if not isinstance(declared_path, str):
            raise StateError(f"resource manifest does not declare {manifest_field}")
        evidence = read_bound_resource_evidence(
            run_dir,
            declared_path,
            source,
            evidence_digests[source],
        )
        derived.update(source_session_digests(evidence, source))
    if not derived:
        raise StateError(
            "observed resource root-session identity is not derived from bound runtime evidence"
        )
    if len(derived) != 1:
        raise StateError("bound runtime evidence contains conflicting root-session identities")
    if identity["digest"] not in derived:
        raise StateError(
            "resource root-session identity does not match bound runtime evidence"
        )


def review_turn_zero_from_manifest(
    path: Path,
    reviewer_session_digest: str,
    packet_digest: str,
    inheritance_evidence_digest: str,
) -> None:
    observations = resource_observations_from_manifest(path)
    identity = observations["root_session_identity"]
    if identity != {"status": "observed", "digest": reviewer_session_digest}:
        raise StateError("reviewer session differs from bound runtime evidence")
    tool_calls = observations["metrics"]["tool_call_count"]
    if tool_calls["status"] != "observed" or tool_calls["value"] < 1:
        raise StateError("staged review requires at least one observed reviewer tool call")
    manifest = read_bounded_json(path, "review resource manifest", outside_repository=False)
    run_dir = path.resolve().parent
    matched_source = False
    matched_observation = False
    for source, manifest_field in RESOURCE_EVIDENCE_SOURCES.items():
        source_digest = observations["evidence_digests"][source]
        if source_digest != inheritance_evidence_digest:
            continue
        matched_source = True
        declared_path = manifest.get(manifest_field)
        if not isinstance(declared_path, str):
            raise StateError(f"review resource manifest does not declare {manifest_field}")
        evidence = read_bound_resource_evidence(
            run_dir, declared_path, source, source_digest
        )
        try:
            records = [
                json.loads(line) for line in evidence.decode("utf-8").splitlines()
                if line.strip()
            ]
        except ValueError as exc:
            raise StateError("review runtime evidence is invalid JSONL") from exc
        observations_in_source = 0
        for record in records:
            if not isinstance(record, dict):
                continue
            if source == "codex_hooks":
                if record.get("event") != "ReviewPacketStart":
                    continue
                payload = record.get("payload")
            else:
                if record.get("record_type") != "review_packet_start":
                    continue
                payload = record.get("metadata")
            observations_in_source += 1
            if not isinstance(payload, dict):
                continue
            session_id = payload.get("session_id")
            inherited_turns = payload.get("inherited_turns")
            if (
                isinstance(session_id, str)
                and digest(session_id) == reviewer_session_digest
                and payload.get("review_packet_digest") == packet_digest
                and inherited_turns == 0
                and not isinstance(inherited_turns, bool)
            ):
                matched_observation = True
        if observations_in_source != 1:
            raise StateError(
                "review runtime evidence must contain exactly one packet turn observation"
            )
    if not matched_source:
        raise StateError("review inheritance evidence digest is not bound by the runtime manifest")
    if not matched_observation:
        raise StateError(
            "runtime evidence does not observe this review packet at inherited turn zero"
        )


def parse_review_verdict_line(line: str) -> tuple[str, ...]:
    """Return the severities one fixed verdict line states, in canonical order."""

    if not line.startswith(REVIEW_VERDICT_PREFIX + " "):
        raise StateError(
            "reviewer final message does not start with a REVIEW-VERDICT line"
        )
    body = line[len(REVIEW_VERDICT_PREFIX) + 1:]
    if body == "none":
        return ()
    parts = body.split(",")
    if any(part not in REVIEW_VERDICT_SEVERITIES for part in parts):
        raise StateError("reviewer verdict line is not in the fixed grammar")
    positions = [REVIEW_VERDICT_SEVERITIES.index(part) for part in parts]
    if positions != sorted(set(positions)):
        raise StateError(
            "reviewer verdict severities must appear at most once, in the order "
            "High, Medium, Low"
        )
    return tuple(parts)


def review_message_text(content: Any) -> str:
    """Read one transcript message, unwrapping only the importer's truncation object.

    The importer truncates only strings longer than its head length and keeps
    exactly that many characters. A reviewer-authored object of that size
    exceeds the head length itself and is therefore truncated again, so an
    object that satisfies the size relation cannot be literal reviewer text.
    """

    candidate = content
    if isinstance(content, str):
        try:
            candidate = json.loads(content)
        except (ValueError, RecursionError):
            candidate = content
    if (
        isinstance(candidate, dict)
        and set(candidate) == TRUNCATED_CONTENT_KEYS
        and candidate["truncated"] is True
        and isinstance(candidate["head"], str)
        and len(candidate["head"]) == TRUNCATED_CONTENT_HEAD_LENGTH
        and type(candidate["length"]) is int
        and candidate["length"] > TRUNCATED_CONTENT_HEAD_LENGTH
    ):
        return candidate["head"]
    if isinstance(content, str):
        return content
    raise StateError("reviewer final message content is not text")


def review_verdict_from_manifest(
    path: Path,
    reviewer_session_digest: str,
) -> tuple[str, ...]:
    """Return the severities the bound reviewer transcript's final message states."""

    observations = resource_observations_from_manifest(path)
    if observations["root_session_identity"] != {
        "status": "observed",
        "digest": reviewer_session_digest,
    }:
        raise StateError("reviewer session differs from bound runtime evidence")
    transcript_digest = observations["evidence_digests"]["external_transcript"]
    if transcript_digest is None:
        raise StateError(
            "staged review requires an observed reviewer transcript bound by the "
            "review resource manifest"
        )
    manifest = read_bounded_json(path, "review resource manifest", outside_repository=False)
    manifest_field = RESOURCE_EVIDENCE_SOURCES["external_transcript"]
    declared_path = manifest.get(manifest_field)
    if not isinstance(declared_path, str):
        raise StateError(f"review resource manifest does not declare {manifest_field}")
    evidence = read_bound_resource_evidence(
        path.resolve().parent, declared_path, "external_transcript", transcript_digest
    )
    if source_session_digests(evidence, "external_transcript") != {reviewer_session_digest}:
        raise StateError("bound reviewer transcript is not attributed to the reviewer session")
    final_message: dict[str, Any] | None = None
    for line in evidence.decode("utf-8").splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except (ValueError, RecursionError) as exc:
            raise StateError("bound reviewer transcript is invalid JSONL") from exc
        if (
            isinstance(record, dict)
            and record.get("record_type") == "message"
            and record.get("role") == "assistant"
        ):
            final_message = record
    if final_message is None:
        raise StateError("bound reviewer transcript contains no assistant message")
    lines = [
        line for line in review_message_text(final_message.get("content")).splitlines()
        if line.strip()
    ]
    if not lines:
        raise StateError("reviewer final message is empty")
    verdict = parse_review_verdict_line(lines[0])
    if any(line.lstrip().startswith(REVIEW_VERDICT_PREFIX) for line in lines[1:]):
        raise StateError("reviewer final message contains more than one verdict line")
    return verdict


def print_review_verdict_instructions(args: argparse.Namespace) -> None:
    del args
    sys.stdout.write(REVIEW_VERDICT_INSTRUCTIONS)


def validate_resource_observations(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {
        "schema_version", "root_session_identity", "evidence_digests", "metrics"
    }:
        raise StateError("resource observations have an invalid exact field shape")
    if value["schema_version"] != 1:
        raise StateError("resource observations have an unsupported schema version")
    evidence_digests = value["evidence_digests"]
    if (
        not isinstance(evidence_digests, dict)
        or set(evidence_digests) != set(RESOURCE_EVIDENCE_SOURCES)
    ):
        raise StateError("resource evidence digests have an invalid exact field shape")
    for source, evidence_digest in evidence_digests.items():
        if evidence_digest is not None:
            require_digest(evidence_digest, f"resource {source} evidence digest")
    has_bound_evidence = any(
        evidence_digest is not None for evidence_digest in evidence_digests.values()
    )
    identity = value["root_session_identity"]
    if not isinstance(identity, dict) or set(identity) != {"status", "digest"}:
        raise StateError("resource root-session identity has an invalid exact field shape")
    if identity["status"] == "observed":
        require_digest(identity["digest"], "resource root-session identity digest")
        if not has_bound_evidence:
            raise StateError(
                "observed resource root-session identity requires bound runtime evidence"
            )
    elif identity != {"status": "not_observed", "digest": None}:
        raise StateError("unavailable resource root-session identity must remain not_observed")
    metrics = value["metrics"]
    if not isinstance(metrics, dict) or set(metrics) != RESOURCE_METRICS:
        raise StateError("resource metrics have an invalid exact field shape")
    for name, observation in metrics.items():
        if not isinstance(observation, dict) or set(observation) != {
            "status", "value", "provenance"
        }:
            raise StateError(f"resource metric {name} has an invalid exact field shape")
        if observation["status"] == "observed":
            metric_value = observation["value"]
            if isinstance(metric_value, bool) or not isinstance(metric_value, int) or metric_value < 0:
                raise StateError(f"resource metric {name} must be a nonnegative integer")
            expected = "provider" if name.startswith("provider_") else "deterministic_proxy"
            if observation["provenance"] != expected:
                raise StateError(f"resource metric {name} has invalid provenance")
            if not has_bound_evidence:
                raise StateError(
                    f"observed resource metric {name} requires bound runtime evidence"
                )
        elif observation != {
            "status": "not_observed",
            "value": None,
            "provenance": "not_observed",
        }:
            raise StateError(f"unavailable resource metric {name} must remain not_observed")
    return value


def validate_review_receipt(
    value: Any, expected_plan_digest: str | None = None, *,
    prospective_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if isinstance(value, dict) and value.get("review_mode") == "delegated_cloud":
        if prospective_state is not None:
            raise StateError("prospective native execution cannot receive cloud evidence")
        return validate_cloud_receipt(value, expected_plan_digest)
    extra = {"execution_genesis_digest", "execution_policy_digest", "review_reservation_digest"}
    keys = REVIEW_RECEIPT_KEYS | extra if prospective_state is not None else REVIEW_RECEIPT_KEYS
    if not isinstance(value, dict) or set(value) != keys:
        raise StateError("review receipt has an invalid exact field shape")
    if value["schema_version"] != (2 if prospective_state is not None else REVIEW_RECEIPT_SCHEMA_VERSION):
        raise StateError("review receipt has an unsupported schema version")
    if prospective_state is not None:
        if type(value["schema_version"]) is not int:
            raise StateError("prospective receipt schema must be an integer")
        if prospective_state.get("schema_version") != NECESSITY_SCHEMA_VERSION:
            raise StateError("prospective receipt requires its policy-bound execution")
        for field in extra:
            require_digest(value[field], field)
        if (value["execution_genesis_digest"] != prospective_state["genesis_digest"]
                or value["execution_policy_digest"] != prospective_state["execution_policy"]["digest"]):
            raise StateError("prospective receipt policy/genesis mismatch")
    for field in (
        "plan_digest", "review_target_digest", "admitted_diff_digest",
        "reviewer_session_digest", "packet_digest",
    ):
        require_digest(value[field], field)
    if expected_plan_digest and value["plan_digest"] != expected_plan_digest:
        raise StateError("review receipt plan digest mismatch")
    if value["review_target_digest"] != value["admitted_diff_digest"]:
        raise StateError("review target must be the admitted diff digest")
    for field in ("worker_receipt_digests", "applicable_specification_digests"):
        entries = value[field]
        if not isinstance(entries, list) or len(entries) > 64 or len(entries) != len(set(entries)):
            raise StateError(f"{field} must be a bounded unique list")
        for entry in entries:
            require_digest(entry, field)
    inherited_turns = value["inherited_turns"]
    inheritance_evidence = value["inheritance_evidence"]
    inheritance_digest = value["inheritance_evidence_digest"]
    if inheritance_evidence == "observed":
        if isinstance(inherited_turns, bool) or not isinstance(inherited_turns, int):
            raise StateError("observed review inherited_turns must be an integer")
        require_digest(inheritance_digest, "inheritance_evidence_digest")
    elif (
        inheritance_evidence != "not_observed"
        or inherited_turns is not None
        or inheritance_digest is not None
    ):
        raise StateError("unavailable review inheritance must remain not_observed")
    if prospective_state is not None:
        if inheritance_evidence != "observed" or inherited_turns != 0:
            raise StateError("prospective review requires observed turn-zero inheritance")
        if type(value["review_round"]) is not int or value["review_round"] < 1:
            raise StateError("prospective review round must be a positive observation")
    elif value["review_round"] not in {1, 2}:
        raise StateError("review_round must be one or two")
    packet = {
        key: value[key]
        for key in (
            "plan_digest", "review_target_digest", "admitted_diff_digest",
            "worker_receipt_digests", "applicable_specification_digests",
        )
    }
    if prospective_state is not None:
        packet.update({key: value[key] for key in extra})
    if canonical_digest(packet) != value["packet_digest"]:
        raise StateError("review packet digest mismatch")
    return value


def checkpoint_payload_digest(value: dict[str, Any]) -> str:
    return canonical_digest({
        key: item for key, item in value.items()
        if key not in {"checkpoint_digest", "successor_claim"}
    })


def validate_session_checkpoint(value: Any) -> dict[str, Any]:
    cloud = isinstance(value, dict) and value.get("review_mode") == "delegated_cloud"
    expected_keys = CLOUD_CHECKPOINT_KEYS if cloud else SESSION_CHECKPOINT_KEYS
    if not isinstance(value, dict) or set(value) != expected_keys:
        raise StateError("session checkpoint has an invalid exact field shape")
    if cloud:
        require_digest(value["owner_selection_digest"], "cloud checkpoint owner selection")
    if value["schema_version"] != (3 if cloud else SESSION_CHECKPOINT_SCHEMA_VERSION):
        raise StateError("session checkpoint has an unsupported schema version")
    if not PLAN_RE.fullmatch(value["plan_path"]):
        raise StateError("session checkpoint plan path is invalid")
    for field in ("plan_digest", "execution_event_chain_digest", "checkpoint_digest"):
        require_digest(value[field], field)
    if not re.fullmatch(r"[0-9a-f]{40}", value["source_head"]):
        raise StateError("session checkpoint source HEAD is invalid")
    if not ID_RE.fullmatch(value["run_id"]):
        raise StateError("session checkpoint run id is invalid")
    if value["boundary"] not in SESSION_BOUNDARIES:
        raise StateError("session checkpoint boundary is invalid")
    boundary_states = {
        "checked": {"active", "accepted"},
        "replanned": {"replan_required"},
        "replan_required": {"replan_required"},
        "repair_required": {"repair_required"},
        "authoritative_failure": {"diagnosis_required"},
    }
    if value["execution_state"] not in boundary_states[value["boundary"]]:
        raise StateError("session checkpoint state does not match its boundary")
    identity = value["root_session_identity"]
    if not isinstance(identity, dict) or set(identity) != {"status", "digest"}:
        raise StateError("checkpoint root-session identity has an invalid exact field shape")
    if identity["status"] == "observed":
        require_digest(identity["digest"], "checkpoint root-session identity digest")
    elif identity != {"status": "not_observed", "digest": None}:
        raise StateError("unavailable checkpoint root-session identity must remain not_observed")
    validate_resource_observations(value["resource_observations"])
    registry = value["reviewer_registry"]
    if not isinstance(registry, dict) or set(registry) != REVIEWER_REGISTRY_REFERENCE_KEYS:
        raise StateError("checkpoint reviewer registry has an invalid exact shape")
    for field in ("registry_id", "path_digest", "event_chain_digest"):
        require_digest(registry[field], field)
    if (
        isinstance(registry["event_count"], bool)
        or not isinstance(registry["event_count"], int)
        or registry["event_count"] < 0
    ):
        raise StateError("checkpoint reviewer registry event count is invalid")
    claim = value["successor_claim"]
    if claim is not None:
        if not isinstance(claim, dict) or set(claim) != SUCCESSOR_CLAIM_KEYS:
            raise StateError("checkpoint successor claim has an invalid exact field shape")
        if not ID_RE.fullmatch(claim["run_id"]):
            raise StateError("checkpoint successor run id is invalid")
        for field in ("plan_digest", "primary_invariant_digest", "genesis_digest"):
            require_digest(claim[field], field)
        if not re.fullmatch(r"[0-9a-f]{40}", claim["source_head"]):
            raise StateError("checkpoint successor source HEAD is invalid")
    if checkpoint_payload_digest(value) != value["checkpoint_digest"]:
        raise StateError("session checkpoint digest mismatch")
    return value


def read_session_checkpoint(path: Path) -> dict[str, Any]:
    require_outside_repository(path, "session checkpoint")
    _, data = open_read(path)
    if len(data) > MAX_BYTES:
        raise StateError("session checkpoint exceeds size limit")
    try:
        parsed = json.loads(data)
    except ValueError as exc:
        raise StateError(f"invalid session checkpoint JSON: {exc}") from exc
    if isinstance(parsed, dict) and review_mode(parsed) == "delegated_cloud":
        parsed = cloud_json(data)
    return validate_session_checkpoint(parsed)


def require_repository_baseline(state: dict[str, Any]) -> None:
    root = repository_root()
    require_addition_execution_context(state)
    if current_head(root) != execution_value(state, "source_head"):
        raise StateError("repository source HEAD differs from the execution baseline")
    plan = root / state["plan_path"]
    reject_symlink_ancestors(plan, include_target=True)
    try:
        plan_bytes = plan.read_bytes()
    except OSError as exc:
        raise StateError("execution plan is unavailable") from exc
    if digest(plan_bytes) != execution_value(state, "plan_digest"):
        raise StateError("repository plan digest differs from the execution baseline")
    try:
        plan_text = plan_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StateError("execution plan must be UTF-8") from exc
    invariants = re.findall(r"^primary_invariant: (.+)$", plan_text, flags=re.MULTILINE)
    if len(invariants) != 1 or digest(invariants[0]) != state["primary_invariant_digest"]:
        raise StateError("repository primary invariant differs from the execution baseline")


def state_genesis_digest(value: dict[str, Any]) -> str:
    identity_keys = (
        "schema_version", "run_id", "plan_path", "plan_digest", "source_head",
        "primary_invariant_digest", "candidate_lifecycle_identity_digest",
        "implementation_mode", "predecessor_plan_digest",
        "predecessor_accepted_candidate_digest", "predecessor_closing_event_digest",
        "predecessor_accepted_source_head",
    )
    identity = {key: value[key] for key in identity_keys}
    if review_mode(value) == "delegated_cloud":
        identity.update({key: value[key] for key in CLOUD_STATE_KEYS})
    return digest(json.dumps(identity, sort_keys=True, separators=(",", ":")))


def require_outside_repository(path: Path, label: str) -> None:
    root = repository_root()
    absolute = path.absolute()
    try:
        absolute.relative_to(root)
    except ValueError:
        return
    raise StateError(f"{label} must be outside the repository")


def require_digest(value: Any, label: str, *, allow_empty: bool = False) -> str:
    if allow_empty and value == "":
        return ""
    if not isinstance(value, str) or not DIGEST_RE.fullmatch(value):
        raise StateError(f"{label} must be sha256:<64 lowercase hex>")
    return value


def open_read(path: Path, maximum_bytes: int = MAX_BYTES) -> tuple[int, bytes]:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise StateError("execution state must be a regular file")
        data = os.read(descriptor, maximum_bytes + 1)
        return metadata.st_mode & 0o777, data
    finally:
        os.close(descriptor)


def read_external_artifact(
    path: Path, label: str, maximum_bytes: int = MAX_BYTES
) -> bytes:
    require_outside_repository(path, label)
    reject_symlink_ancestors(path, include_target=True)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise StateError(f"{label} must be a regular file")
        data = os.read(descriptor, maximum_bytes + 1)
        if len(data) > maximum_bytes:
            raise StateError(f"{label} exceeds size limit")
        return data
    finally:
        os.close(descriptor)


def read_bounded_json(path: Path, label: str, *, outside_repository: bool) -> Any:
    if outside_repository:
        data = read_external_artifact(path, label)
    else:
        reject_symlink_ancestors(path, include_target=True)
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise StateError(f"{label} must be a regular file")
            data = os.read(descriptor, MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise StateError(f"{label} exceeds size limit")
        finally:
            os.close(descriptor)
    try:
        value = json.loads(data)
    except ValueError as exc:
        raise StateError(f"{label} is invalid JSON") from exc
    return cloud_json(data) if isinstance(value, dict) and review_mode(value) == "delegated_cloud" else value


def classify_repair(value: dict[str, Any]) -> str:
    if not value["source_scope_unchanged"] or not value["bounded_write_scope"]:
        return "scope_drift"
    if (
        not value["validation_authority_unchanged"]
        or not value["source_acceptance_unchanged"]
        or not value["bounded_validation_scope"]
    ):
        return "spec_drift"
    if not value["safety_conditions_unchanged"] or not value["external_effect_authority_unchanged"]:
        return "security_boundary_drift"
    if not value["invariant_boundaries_unchanged"] or value["independent_invariant_count"] != 1:
        return "multiple_independent_invariants"
    return "independent_repair_required"


def validate_repair_classification(
    value: Any,
    state: dict[str, Any],
    invariants: list[str],
    receipt: str,
    lifecycle_digest: str,
) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != REPAIR_CLASSIFICATION_KEYS:
        raise StateError("repair classification evidence has an invalid exact schema")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise StateError("repair classification evidence has an invalid schema version")
    if type(value["independent_invariant_count"]) is not int or value["independent_invariant_count"] < 1:
        raise StateError("repair classification evidence has an invalid invariant count")
    boolean_keys = {
        "bounded_write_scope", "bounded_validation_scope", "source_acceptance_unchanged",
        "source_scope_unchanged", "validation_authority_unchanged",
        "invariant_boundaries_unchanged", "safety_conditions_unchanged",
        "external_effect_authority_unchanged",
    }
    if any(type(value[key]) is not bool for key in boolean_keys):
        raise StateError("repair classification evidence has a non-boolean condition")
    expected_identity = {
        "plan_path": state["plan_path"],
        "plan_digest": execution_value(state, "plan_digest"),
        "source_head": execution_value(state, "source_head"),
        "primary_invariant_digest": state["primary_invariant_digest"],
        "affected_invariant_digests": invariants,
        "candidate_lifecycle_identity_digest": execution_value(state, "candidate_lifecycle_identity_digest"),
        "candidate_lifecycle_digest": lifecycle_digest,
        "independent_review_receipt_digest": receipt,
    }
    if any(value[key] != expected for key, expected in expected_identity.items()):
        raise StateError("repair classification evidence does not match the execution baseline")
    if value["independent_invariant_count"] != len(invariants):
        raise StateError("repair classification invariant count does not match affected invariants")
    return value


def load_repair_classification(
    path: Path,
    state: dict[str, Any],
    invariants: list[str],
    receipt: str,
    lifecycle_digest: str,
) -> tuple[dict[str, Any], str]:
    data = read_external_artifact(path, "repair classification evidence")
    try:
        value = json.loads(data)
    except ValueError as exc:
        raise StateError("repair classification evidence is invalid JSON") from exc
    classification = validate_repair_classification(value, state, invariants, receipt, lifecycle_digest)
    canonical = (json.dumps(classification, sort_keys=True, indent=2) + "\n").encode()
    if data != canonical:
        raise StateError("repair classification evidence is not canonical JSON")
    return classification, digest(data)


def classify_descope(value: dict[str, Any]) -> str:
    if not value["source_scope_unchanged"] or not value["bounded_write_scope"]:
        return "scope_drift"
    if not value["validation_authority_unchanged"]:
        return "spec_drift"
    if not value["safety_conditions_unchanged"] or not value["external_effect_authority_unchanged"]:
        return "security_boundary_drift"
    if (
        not value["invariant_boundaries_unchanged"]
        or not value["primary_invariant_unchanged"]
        or value["independent_invariant_count"] != 1
    ):
        return "multiple_independent_invariants"
    return "bounded_acceptance_reduction_required"


def validate_descope_classification(
    value: Any,
    state: dict[str, Any],
    invariants: list[str],
    receipt: str,
    lifecycle_digest: str,
) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != DESCOPE_CLASSIFICATION_KEYS:
        raise StateError("descope classification evidence has an invalid exact schema")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise StateError("descope classification evidence has an invalid schema version")
    if type(value["independent_invariant_count"]) is not int or value["independent_invariant_count"] < 1:
        raise StateError("descope classification evidence has an invalid invariant count")
    boolean_keys = {
        "bounded_write_scope", "source_scope_unchanged", "validation_authority_unchanged",
        "invariant_boundaries_unchanged", "primary_invariant_unchanged",
        "safety_conditions_unchanged", "external_effect_authority_unchanged",
    }
    if any(type(value[key]) is not bool for key in boolean_keys):
        raise StateError("descope classification evidence has a non-boolean condition")
    expected_identity = {
        "plan_path": state["plan_path"],
        "plan_digest": execution_value(state, "plan_digest"),
        "source_head": execution_value(state, "source_head"),
        "primary_invariant_digest": state["primary_invariant_digest"],
        "affected_invariant_digests": invariants,
        "candidate_lifecycle_identity_digest": execution_value(state, "candidate_lifecycle_identity_digest"),
        "candidate_lifecycle_digest": lifecycle_digest,
        "independent_review_receipt_digest": receipt,
    }
    if any(value[key] != expected for key, expected in expected_identity.items()):
        raise StateError("descope classification evidence does not match the execution baseline")
    if value["independent_invariant_count"] != len(invariants):
        raise StateError("descope classification invariant count does not match affected invariants")
    source = value["source_acceptance_digests"]
    retained = value["retained_acceptance_digests"]
    deferred = value["deferred_acceptance_digests"]
    for label, digests in (
        ("source", source), ("retained", retained), ("deferred", deferred),
    ):
        if not isinstance(digests, list) or len(digests) != len(set(digests)) or any(
            not isinstance(item, str) or not DIGEST_RE.fullmatch(item) for item in digests
        ):
            raise StateError(f"descope classification has invalid {label} acceptance digests")
    if not source:
        raise StateError("descope classification requires the source acceptance digests")
    if not retained:
        raise StateError("descope classification must retain at least one acceptance item")
    if not deferred:
        raise StateError("descope classification must defer at least one acceptance item")
    if len(retained) + len(deferred) != len(source):
        raise StateError("descope classification must partition every source acceptance digest")
    if set(retained) | set(deferred) != set(source):
        raise StateError("descope classification must preserve every source acceptance digest")
    if set(retained) & set(deferred):
        raise StateError("descope acceptance partitions must be disjoint")
    for subset in (retained, deferred):
        if [item for item in source if item in set(subset)] != subset:
            raise StateError("descope acceptance partitions must preserve source order")
    backlog_path = value["deferred_backlog_path"]
    if not isinstance(backlog_path, str) or not BACKLOG_RE.fullmatch(backlog_path):
        raise StateError("descope classification requires an exact backlog plan path")
    return value


def load_descope_classification(
    path: Path,
    state: dict[str, Any],
    invariants: list[str],
    receipt: str,
    lifecycle_digest: str,
) -> tuple[dict[str, Any], str]:
    data = read_external_artifact(path, "descope classification evidence")
    try:
        value = json.loads(data)
    except ValueError as exc:
        raise StateError("descope classification evidence is invalid JSON") from exc
    classification = validate_descope_classification(
        value, state, invariants, receipt, lifecycle_digest
    )
    canonical = (json.dumps(classification, sort_keys=True, indent=2) + "\n").encode()
    if data != canonical:
        raise StateError("descope classification evidence is not canonical JSON")
    return classification, digest(data)


def validation_operation_digest(
    *, suite: str, kind: str, command_index: int, argv: list[str]
) -> str:
    identity = {
        "suite": suite,
        "kind": kind,
        "command_index": command_index,
        "argv": argv,
    }
    return digest(json.dumps(identity, sort_keys=True, separators=(",", ":")))


def authoritative_plan_commands(plan_path: Path) -> list[list[str]]:
    commands: list[list[str]] = []
    in_validation = False
    for line in plan_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            break
        if line == "validation:":
            in_validation = True
            continue
        if in_validation:
            if line.startswith("  - "):
                try:
                    argv = shlex.split(line[4:], posix=True)
                except ValueError as exc:
                    raise StateError("execution plan has an invalid authoritative command") from exc
                if not argv:
                    raise StateError("execution plan has an empty authoritative command")
                commands.append(argv)
                continue
            if line and not line.startswith(" "):
                break
    if not commands:
        raise StateError("execution plan has no authoritative validation commands")
    return commands


def load_authoritative_failure(
    path: Path,
    state: dict[str, Any],
    lifecycle_path: Path,
    lifecycle_digest: str,
) -> tuple[dict[str, Any], str]:
    data = read_external_artifact(
        path, "authoritative validation report", CANDIDATE_MANIFEST_MAX_BYTES
    )
    try:
        report = json.loads(data)
    except ValueError as exc:
        raise StateError("authoritative validation report is invalid JSON") from exc
    if not isinstance(report, dict):
        raise StateError("authoritative validation report must be a JSON object")
    if report.get("suite") != "authoritative" or report.get("passed") is not False:
        raise StateError("diagnosis requires a failed authoritative validation report")
    if report.get("plan_path") != state["plan_path"]:
        raise StateError("authoritative validation report does not match the execution plan")
    if report.get("implementation_mode") != state["implementation_mode"]:
        raise StateError("authoritative validation report has the wrong implementation mode")
    if report.get("plan_digest") != execution_value(state, "plan_digest"):
        raise StateError("authoritative validation report does not match the plan digest")
    if report.get("source_head") != execution_value(state, "source_head"):
        raise StateError("authoritative validation report does not match the source HEAD")
    failure = report.get("failure")
    if not isinstance(failure, dict) or set(failure) != {
        "kind", "command_index", "operation_digest", "observed_exit_status"
    }:
        raise StateError("authoritative validation report lacks exact failure identity")
    kind = failure["kind"]
    command_index = failure["command_index"]
    observed_exit_status = failure["observed_exit_status"]
    if kind not in VALIDATION_FAILURE_KINDS:
        raise StateError("authoritative validation report has an unknown failure kind")
    if type(command_index) is not int or command_index < 0:
        raise StateError("authoritative validation report has an invalid command index")
    if type(observed_exit_status) is not int or not -255 <= observed_exit_status <= 255:
        raise StateError("authoritative validation report has an invalid observed exit status")
    commands = report.get("commands")
    if not isinstance(commands, list) or command_index >= len(commands):
        raise StateError("authoritative validation report failure does not identify one command")
    if len(commands) != command_index + 1:
        raise StateError("authoritative validation report contains operations after the failure")
    command = commands[command_index]
    if not isinstance(command, dict) or not isinstance(command.get("argv"), list) or any(
        not isinstance(item, str) for item in command.get("argv", [])
    ):
        raise StateError("authoritative validation report has an invalid failed command")
    command_status = command.get("returncode")
    if type(command_status) is not int or not -255 <= command_status <= 255:
        raise StateError("authoritative validation report has an invalid command status")
    for index, item in enumerate(commands):
        if not isinstance(item, dict) or item.get("index") != index:
            raise StateError("authoritative validation report command sequence is inconsistent")
        prior_status = item.get("returncode")
        if type(prior_status) is not int or not -255 <= prior_status <= 255:
            raise StateError("authoritative validation report has an invalid command status")
        if index < command_index and prior_status != 0:
            raise StateError("authoritative validation report continues after an earlier failure")
    if kind == "command":
        if command_status == 0 or observed_exit_status != command_status:
            raise StateError("authoritative command failure status is inconsistent")
    elif command_status != 0 or observed_exit_status != 1:
        raise StateError("authoritative safety-check failure must use exit status 1")
    plan_commands = authoritative_plan_commands(repository_root() / state["plan_path"])
    if len(plan_commands) <= command_index or any(
        not isinstance(item, dict)
        or item.get("argv") != plan_commands[index]
        for index, item in enumerate(commands)
    ):
        raise StateError("authoritative validation report operation differs from plan authority")
    expected_operation = validation_operation_digest(
        suite="authoritative",
        kind=kind,
        command_index=command_index,
        argv=command["argv"],
    )
    if failure["operation_digest"] != expected_operation:
        raise StateError("authoritative failed-operation identity is inconsistent")
    candidate_manifest_digest = ""
    if state["implementation_mode"] == "candidate":
        lifecycle_data = read_external_artifact(lifecycle_path, "candidate lifecycle")
        try:
            lifecycle = json.loads(lifecycle_data)
        except ValueError as exc:
            raise StateError("candidate lifecycle is invalid JSON") from exc
        if not isinstance(lifecycle, dict) or set(lifecycle) != CANDIDATE_LIFECYCLE_KEYS:
            raise StateError("candidate lifecycle state has an invalid exact schema")
        if lifecycle.get("schema_version") != 2 or lifecycle.get(
            "orchestration_run_id"
        ) != state["run_id"]:
            raise StateError("candidate lifecycle run identity mismatch")
        attempt_id = state["open_attempt_id"]
        if not attempt_id or lifecycle.get("plan_execution_attempt_id") != attempt_id:
            raise StateError("failed candidate lifecycle attempt identity mismatch")
        for key in ("current_manifest_digest", "current_patch_digest"):
            if not isinstance(lifecycle[key], str) or not re.fullmatch(
                r"[0-9a-f]{64}", lifecycle[key]
            ):
                raise StateError(f"candidate lifecycle state has an invalid digest: {key}")
        for key in (
            "correction_round", "candidate_generations", "focused_validation_count",
            "authoritative_validation_count", "parent_review_rejections",
        ):
            value = lifecycle[key]
            if type(value) is not int or not 0 <= value <= 3:
                raise StateError(f"candidate lifecycle state has an invalid counter: {key}")
        if lifecycle["candidate_generations"] != lifecycle["correction_round"] + 1 or lifecycle[
            "parent_review_rejections"
        ] != lifecycle["correction_round"]:
            raise StateError("candidate lifecycle state has inconsistent correction lineage")
        if (
            lifecycle["candidate_generations"] != state["candidate_generations"]
            or lifecycle["correction_round"] != state["correction_rounds"]
            or lifecycle["focused_validation_count"] != state["focused_validation_events"]
            or lifecycle["authoritative_validation_count"]
            != state["authoritative_validation_events"]
        ):
            raise StateError("failed candidate lifecycle lineage differs from the execution ledger")
        if type(lifecycle["focused_required"]) is not bool:
            raise StateError("candidate lifecycle focused_required must be boolean")
        if lifecycle.get("phase") != "authoritative_failed" or lifecycle.get(
            "authoritative_validation_count"
        ) != 1 or (lifecycle["focused_required"] and lifecycle["focused_validation_count"] != 1):
            raise StateError("diagnosis requires one completed authoritative_failed lifecycle")
        raw_candidate_digest = report.get("candidate_manifest_digest")
        if not isinstance(raw_candidate_digest, str) or not re.fullmatch(
            r"[0-9a-f]{64}", raw_candidate_digest
        ):
            raise StateError("authoritative validation report has an invalid candidate digest")
        if lifecycle.get("current_manifest_digest") != raw_candidate_digest:
            raise StateError("validation report does not match the failed candidate lifecycle")
        raw_patch_digest = report.get("candidate_patch_digest")
        if not isinstance(raw_patch_digest, str) or not re.fullmatch(
            r"[0-9a-f]{64}", raw_patch_digest
        ) or lifecycle["current_patch_digest"] != raw_patch_digest:
            raise StateError("validation report patch does not match the failed candidate lifecycle")
        if report.get("plan_execution_attempt_id") != attempt_id:
            raise StateError("validation report attempt does not match the failed candidate lifecycle")
        candidate_manifest_digest = "sha256:" + raw_candidate_digest
    elif report.get("candidate_manifest_digest") not in {None, ""}:
        raise StateError("parent-direct failure cannot claim a candidate manifest")
    evidence = {
        "schema_version": 1,
        "plan_path": state["plan_path"],
        "plan_digest": execution_value(state, "plan_digest"),
        "source_head": execution_value(state, "source_head"),
        "implementation_mode": state["implementation_mode"],
        "candidate_lifecycle_identity_digest": execution_value(state, "candidate_lifecycle_identity_digest"),
        "candidate_lifecycle_digest": lifecycle_digest,
        "candidate_manifest_digest": candidate_manifest_digest,
        "validation_report_digest": digest(data),
        "failed_operation_digest": expected_operation,
        "observed_exit_status": observed_exit_status,
    }
    return evidence, digest(json.dumps(evidence, sort_keys=True, separators=(",", ":")))


def authoritative_failure_event(state: dict[str, Any]) -> dict[str, Any] | None:
    failures = [event for event in state["events"] if event["event_type"] == "authoritative_failure"]
    if len(failures) > 1:
        raise StateError("execution state contains multiple authoritative failures")
    return failures[0] if failures else None


def confirmed_diagnosis_invariant(state: dict[str, Any]) -> str:
    confirmed = [
        event for event in state["events"]
        if event["event_type"] == "failure_diagnosis"
        and event["diagnosis_evidence"]["diagnosis_result"] == "confirmed"
    ]
    if len(confirmed) > 1:
        raise StateError("execution state contains multiple confirmed diagnoses")
    return confirmed[0]["invariant_digests"][0] if confirmed else ""


def validate_diagnosis_evidence(
    value: Any,
    state: dict[str, Any],
    invariants: list[str],
    receipt: str,
    lifecycle_digest: str,
) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != DIAGNOSIS_EVIDENCE_KEYS:
        raise StateError("failure diagnosis evidence has an invalid exact schema")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise StateError("failure diagnosis evidence has an invalid schema version")
    failure_event = authoritative_failure_event(state)
    if failure_event is None:
        raise StateError("failure diagnosis lacks an authoritative failure")
    failure = failure_event["failure_evidence"]
    if lifecycle_digest != failure["candidate_lifecycle_digest"]:
        raise StateError("failure diagnosis lifecycle differs from authoritative failure")
    expected_identity = {
        "plan_path": state["plan_path"],
        "plan_digest": execution_value(state, "plan_digest"),
        "source_head": execution_value(state, "source_head"),
        "candidate_lifecycle_identity_digest": execution_value(state, "candidate_lifecycle_identity_digest"),
        "candidate_lifecycle_digest": failure["candidate_lifecycle_digest"],
        "authoritative_failure_event_digest": failure_event["event_digest"],
        "failure_evidence_digest": failure_event["failure_evidence_digest"],
        "failed_operation_digest": failure["failed_operation_digest"],
        "observed_exit_status": failure["observed_exit_status"],
        "independent_review_receipt_digest": receipt,
    }
    if any(value[key] != expected for key, expected in expected_identity.items()):
        raise StateError("failure diagnosis evidence does not match the authoritative failure")
    require_digest(value["reproduction_evidence_digest"], "reproduction_evidence_digest")
    result = value["diagnosis_result"]
    if result not in DIAGNOSIS_RESULTS:
        raise StateError("failure diagnosis evidence has an invalid result")
    affected = value["affected_invariant_digest"]
    if result == "confirmed":
        if len(invariants) != 1 or affected != invariants[0]:
            raise StateError("confirmed diagnosis must identify exactly one affected invariant")
        require_digest(affected, "affected_invariant_digest")
    elif invariants or affected != "":
        raise StateError("unconfirmed diagnosis cannot claim an affected invariant")
    return value


def load_diagnosis_evidence(
    path: Path,
    state: dict[str, Any],
    invariants: list[str],
    receipt: str,
    lifecycle_digest: str,
) -> tuple[dict[str, Any], str]:
    data = read_external_artifact(path, "failure diagnosis evidence")
    try:
        value = json.loads(data)
    except ValueError as exc:
        raise StateError("failure diagnosis evidence is invalid JSON") from exc
    evidence = validate_diagnosis_evidence(value, state, invariants, receipt, lifecycle_digest)
    canonical = (json.dumps(evidence, sort_keys=True, indent=2) + "\n").encode()
    if data != canonical:
        raise StateError("failure diagnosis evidence is not canonical JSON")
    return evidence, digest(data)


def validate_event_budget(events: Any) -> None:
    if (
        not isinstance(events, list)
        or len(events) > MAX_EVENTS + MAX_MIGRATION_COMPATIBILITY_EVENTS
    ):
        raise StateError("invalid event list")
    if len(events) <= MAX_EVENTS:
        return
    allowed_compatibility_types = [
        "session_checkpoint_migrated",
        "session_checkpoint_claimed",
        "successor_claimed",
    ]
    migration_indices = [
        index for index, event in enumerate(events)
        if isinstance(event, dict)
        and event.get("event_type") == "session_checkpoint_migrated"
    ]
    if len(migration_indices) != 1:
        raise StateError(
            "event-budget compatibility suffix must be migration, checkpoint "
            "claim, then successor claim"
        )
    migration_index = migration_indices[0]
    compatibility_types = [
        event.get("event_type") if isinstance(event, dict) else None
        for event in events[migration_index:]
    ]
    if (
        migration_index < MAX_EVENTS - 2
        or compatibility_types
        != allowed_compatibility_types[:len(compatibility_types)]
    ):
        raise StateError(
            "event-budget compatibility suffix must be migration, checkpoint "
            "claim, then successor claim"
        )


def formal_review_count(state: dict[str, Any]) -> int:
    if state.get("schema_version") == NECESSITY_SCHEMA_VERSION:
        return state["current_work"]["formal_reviews"]
    return sum(
        event["event_type"] == "parent_review"
        and bool(event["independent_review_receipt_digest"])
        and bool(event.get("review_target_digest", ""))
        for event in state["events"]
    )


def execution_epoch(state: dict[str, Any]) -> dict[str, Any] | None:
    epochs = [
        event["execution_epoch"]
        for event in state["events"]
        if event["event_type"] == "execution_epoch_started"
    ]
    if len(epochs) > 1:
        raise StateError("execution ledger contains multiple epoch starts")
    return epochs[0] if epochs else None


def require_bounded_owner_text(value: Any, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value.encode("utf-8")) > MAX_OWNER_RESOLUTION_TEXT_BYTES
        or value.strip().lower() in PLACEHOLDER_AUTHORIZATIONS
    ):
        raise StateError(f"{label} is not bounded")
    return value


def validate_owner_resolution_paths(value: Any) -> list[str]:
    """Return the exact repository-relative paths one owner resolution may touch.

    The list is the write boundary of the single terminal correction, so it is
    stored and compared as exact normalized paths. An absolute path, a
    traversal, or an unsorted or repeated entry is refused rather than
    normalized, because a scope that can be rewritten while it is being checked
    does not bound the write it authorizes. A path that names a directory
    rather than a file is refused separately, where the repository is
    available, because a directory has no content identity to bind.
    """

    if not isinstance(value, list) or not 1 <= len(value) <= MAX_OWNER_RESOLUTION_PATHS:
        raise StateError("owner-resolution allowed paths are invalid")
    for entry in value:
        if (
            not isinstance(entry, str)
            or not entry
            or len(entry.encode("utf-8")) > 256
            or entry != entry.strip()
            or entry.startswith("/")
            or entry.endswith("/")
            or "\\" in entry
            or "//" in entry
            or entry != os.path.normpath(entry)
            or Path(entry).is_absolute()
            or any(part in {"", ".", ".."} for part in entry.split("/"))
        ):
            raise StateError(f"owner-resolution allowed path is invalid: {entry!r}")
    if len(value) != len(set(value)) or value != sorted(value):
        raise StateError("owner-resolution allowed paths are invalid")
    return value


def owner_resolution_epoch(state: dict[str, Any]) -> dict[str, Any] | None:
    epoch = execution_epoch(state)
    if epoch and epoch["schema_version"] == OWNER_RESOLUTION_EPOCH_SCHEMA_VERSION:
        return epoch
    return None


def latest_formal_review(state: dict[str, Any]) -> dict[str, Any] | None:
    reviews = [
        event
        for event in state["events"]
        if event["event_type"] == "parent_review"
        and event["independent_review_receipt_digest"]
        and event.get("review_target_digest", "")
    ]
    return reviews[-1] if reviews else None


def validate_owner_resolution_evidence(
    value: Any,
    *,
    predecessor: dict[str, Any],
    review: dict[str, Any],
) -> dict[str, Any]:
    """Bind the external finding record to the exact fourth formal review.

    Owner resolution is admitted by what the last review actually found, so the
    evidence must name that review's identity and repeat its recorded
    severities. A High finding, or any severity list the ledger does not carry,
    refuses here rather than at the later acceptance.
    """

    if not isinstance(value, dict) or set(value) != OWNER_RESOLUTION_EVIDENCE_KEYS:
        raise StateError("owner-resolution finding evidence has an invalid exact shape")
    if value["schema_version"] != OWNER_RESOLUTION_EVIDENCE_SCHEMA_VERSION:
        raise StateError(
            "owner-resolution finding evidence has an unsupported schema version"
        )
    if (
        value["plan_digest"] != predecessor["plan_digest"]
        or value["run_id"] != predecessor["run_id"]
        or value["review_event_id"] != review["event_id"]
        or value["review_receipt_digest"]
        != review["independent_review_receipt_digest"]
        or value["review_target_digest"] != review["review_target_digest"]
    ):
        raise StateError(
            "owner-resolution finding evidence differs from the fourth formal review"
        )
    severities = value["finding_severities"]
    if (
        not isinstance(severities, list)
        or severities != review["finding_severities"]
        or "High" in severities
        or "Medium" not in severities
    ):
        raise StateError(
            "owner resolution requires a latest review with Medium findings and no High finding"
        )
    findings = value["findings"]
    if (
        not isinstance(findings, list)
        or not 1 <= len(findings) <= MAX_OWNER_RESOLUTION_FINDINGS
        or len(findings) != len(set(findings))
    ):
        raise StateError("owner-resolution finding evidence has an invalid finding list")
    for finding in findings:
        require_bounded_owner_text(finding, "owner-resolution finding")
    return value


def owner_resolution_diff_digest(
    root: Path, source_head: str, allowed_paths: list[str]
) -> str:
    """Digest the exact current content of the allowed paths against a commit.

    A textual diff would depend on rename detection and diff settings, so the
    identity is derived from the committed blob digest and the working-file
    digest and mode of each allowed path. An added path and a deleted path are
    therefore as visible as a modified one. A path that is neither committed
    nor a current regular file has no content identity to bind, so it is
    refused instead of digested as a constant: a directory entry would
    otherwise make this check pass for every write beneath it.
    """

    guard = load_worktree_guard_module()
    entries = []
    for relative in allowed_paths:
        target = root / relative
        require_plain_path_components(Path(relative), "owner-resolution allowed path")
        reject_symlink_ancestors(target, include_target=True)
        committed = guard.git(
            root, "cat-file", "blob", f"{source_head}:{relative}", check=False
        )
        tracked = committed.returncode == 0
        present = target.is_file()
        if not tracked and not present:
            raise StateError(
                "owner-resolution allowed path names no committed or current file: "
                f"{relative}"
            )
        entries.append(
            {
                "path": relative,
                "committed": digest(committed.stdout) if tracked else "",
                "current": file_digest(target) if present else "",
                "current_executable": (
                    bool(target.stat().st_mode & 0o111) if present else False
                ),
            }
        )
    return canonical_digest(
        {
            "schema_version": OWNER_RESOLUTION_DIFF_SCHEMA_VERSION,
            "source_head": source_head,
            "entries": entries,
        }
    )


def validate_owner_acceptance_shape(
    value: Any,
    state: dict[str, Any],
    epoch: dict[str, Any],
    prior_events: list[dict[str, Any]],
) -> dict[str, Any]:
    """Bind an owner acceptance to one exact resolution in one exact ledger.

    The acceptance is the second, separate decision that closes an owner
    resolution, so it repeats the ledger identity, the evidence that admitted
    the resolution, the exact allowed paths, the content identity of the
    correction, and the two validation events that preceded it. Copying an
    acceptance between ledgers, epochs, or corrections therefore fails here.
    """

    if not isinstance(value, dict) or set(value) != OWNER_ACCEPTANCE_KEYS:
        raise StateError("owner acceptance has an invalid exact shape")
    if value["schema_version"] != OWNER_ACCEPTANCE_SCHEMA_VERSION:
        raise StateError("owner acceptance has an unsupported schema version")
    if (
        value["plan_path"] != state["plan_path"]
        or value["plan_digest"] != execution_value(state, "plan_digest")
        or value["source_head"] != execution_value(state, "source_head")
        or value["primary_invariant_digest"] != state["primary_invariant_digest"]
        or value["run_id"] != state["run_id"]
        or value["genesis_digest"] != state["genesis_digest"]
    ):
        raise StateError("owner acceptance differs from the execution ledger identity")
    if (
        type(value["execution_epoch"]) is not int
        or value["execution_epoch"] != epoch["epoch"]
        or value["finding_evidence_digest"] != epoch["finding_evidence_digest"]
        or value["allowed_paths"] != epoch["allowed_paths"]
    ):
        raise StateError("owner acceptance differs from the owner-resolution epoch")
    require_digest(value["resolution_diff_digest"], "resolution_diff_digest")
    require_digest(
        value["focused_validation_event_digest"], "focused_validation_event_digest"
    )
    require_digest(
        value["authoritative_validation_event_digest"],
        "authoritative_validation_event_digest",
    )
    for event_type, expected in (
        ("focused_validation", value["focused_validation_event_digest"]),
        ("authoritative_validation", value["authoritative_validation_event_digest"]),
    ):
        if not any(
            event["event_type"] == event_type and event["event_digest"] == expected
            for event in prior_events
        ):
            raise StateError(
                f"owner acceptance names no recorded {event_type.replace('_', ' ')}"
            )
    require_bounded_owner_text(value["owner_acceptance"], "owner acceptance statement")
    return value


def validate_execution_epoch(value: Any) -> dict[str, Any]:
    if (
        isinstance(value, dict)
        and value.get("schema_version") == OWNER_RESOLUTION_EPOCH_SCHEMA_VERSION
    ):
        if set(value) != (
            EXECUTION_EPOCH_KEYS | FINAL_CONTINUATION_FIELDS | OWNER_RESOLUTION_FIELDS
        ):
            raise StateError(
                "owner-resolution execution epoch has an invalid exact field shape"
            )
        if (
            type(value["epoch"]) is not int
            or value["epoch"] != OWNER_RESOLUTION_EPOCH
            or type(value["predecessor_review_count"]) is not int
            or value["predecessor_review_count"] != MAX_CUMULATIVE_REVIEWS
            or type(value["cumulative_review_limit"]) is not int
            or value["cumulative_review_limit"] != MAX_CUMULATIVE_REVIEWS
            or not isinstance(value["predecessor_source_head"], str)
            or not re.fullmatch(r"[0-9a-f]{40}", value["predecessor_source_head"])
        ):
            raise StateError("owner-resolution epoch has invalid terminal bounds")
        require_digest(value["finding_evidence_digest"], "finding_evidence_digest")
        validate_owner_resolution_paths(value["allowed_paths"])
        validate_reviewer_registry_reference_shape(value["reviewer_registry"])
        if value["reviewer_registry"]["event_count"] < MAX_CUMULATIVE_REVIEWS:
            raise StateError("owner-resolution epoch omits prior reviewer admissions")
        # Reuse the envelope checks without widening historical schema-one limits.
        historical = {key: value[key] for key in EXECUTION_EPOCH_KEYS}
        historical.update(schema_version=1, epoch=1, predecessor_review_count=2)
        validate_execution_epoch(historical)
        return value
    if isinstance(value, dict) and value.get("schema_version") in (2, 3):
        if set(value) != EXECUTION_EPOCH_KEYS | FINAL_CONTINUATION_FIELDS:
            raise StateError("final execution epoch has an invalid exact field shape")
        fourth = value["schema_version"] == 3
        if (
            type(value["schema_version"]) is not int
            or type(value["epoch"]) is not int or value["epoch"] != (3 if fourth else 2)
            or type(value["predecessor_review_count"]) is not int
            or (fourth and value["predecessor_review_count"] != MAX_CUMULATIVE_REVIEWS - 1)
            or (not fourth and value["predecessor_review_count"] not in {
                INDEPENDENT_REVIEW_LIMIT, MAX_CUMULATIVE_REVIEWS - 1
            })
            or not isinstance(value["predecessor_source_head"], str)
            or not re.fullmatch(r"[0-9a-f]{40}", value["predecessor_source_head"])
        ):
            raise StateError("final execution epoch has invalid terminal bounds")
        validate_reviewer_registry_reference_shape(value["reviewer_registry"])
        if value["reviewer_registry"]["event_count"] < value["predecessor_review_count"]:
            raise StateError("final execution epoch omits prior reviewer admissions")
        # Reuse the envelope checks without widening historical schema-one limits.
        historical = {key: value[key] for key in EXECUTION_EPOCH_KEYS}
        historical.update(schema_version=1, epoch=1, predecessor_review_count=2)
        validate_execution_epoch(historical)
        return value
    if not isinstance(value, dict) or set(value) != EXECUTION_EPOCH_KEYS:
        raise StateError("execution epoch has an invalid exact field shape")
    if value["schema_version"] != 1:
        raise StateError("execution epoch has an unsupported schema version")
    epoch = value["epoch"]
    if isinstance(epoch, bool) or not isinstance(epoch, int) or not 0 <= epoch <= MAX_CONTINUATION_EPOCH:
        raise StateError("execution epoch is outside the supported bound")
    prior_reviews = value["predecessor_review_count"]
    limit = value["cumulative_review_limit"]
    if (
        isinstance(prior_reviews, bool)
        or not isinstance(prior_reviews, int)
        or prior_reviews < 0
        or isinstance(limit, bool)
        or not isinstance(limit, int)
        or limit < INDEPENDENT_REVIEW_LIMIT
        or limit > MAX_CUMULATIVE_REVIEWS
    ):
        raise StateError("execution epoch review accounting is invalid")
    digest_fields = (
        "predecessor_state_digest",
        "predecessor_event_chain_digest",
        "owner_authorization_digest",
        "continuation_registry_identity_digest",
        "continuation_registry_event_digest",
    )
    for field in digest_fields:
        require_digest(value[field], field, allow_empty=epoch == 0)
    predecessor_run_id = value["predecessor_run_id"]
    if not isinstance(predecessor_run_id, str) or (
        predecessor_run_id and not ID_RE.fullmatch(predecessor_run_id)
    ):
        raise StateError("execution epoch predecessor run id is invalid")
    if epoch == 0:
        if (
            predecessor_run_id
            or prior_reviews
            or value["predecessor_state_digest"]
            or value["predecessor_event_chain_digest"]
            or value["owner_authorization_digest"]
            or value["continuation_registry_event_digest"]
            or not value["continuation_registry_identity_digest"]
            or limit != INDEPENDENT_REVIEW_LIMIT
        ):
            raise StateError("initial execution epoch contains continuation evidence")
    elif (
        not predecessor_run_id
        or not 1 <= prior_reviews <= INDEPENDENT_REVIEW_LIMIT
        or limit != MAX_CUMULATIVE_REVIEWS
        or any(not value[field] for field in digest_fields)
    ):
        raise StateError("continuation epoch evidence is incomplete")
    return value


def validate_preflight_evidence(
    value: Any,
    *,
    state: dict[str, Any],
    review_target: str,
    review_identity: str,
    expected_specification_digests: list[str] | None,
) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != PREFLIGHT_EVIDENCE_KEYS:
        raise StateError("adversarial preflight evidence has an invalid exact shape")
    if value["schema_version"] != ADVERSARIAL_PREFLIGHT_SCHEMA_VERSION:
        raise StateError("adversarial preflight evidence has an unsupported schema version")
    specifications = value["applicable_specification_digests"]
    if (
        not isinstance(specifications, list)
        or not specifications
        or len(specifications) != len(set(specifications))
    ):
        raise StateError("adversarial preflight specification digests are invalid")
    for specification in specifications:
        require_digest(specification, "preflight specification digest")
    if (
        value["plan_digest"] != execution_value(state, "plan_digest")
        or value["review_target_digest"] != review_target
        or value["review_identity_digest"] != review_identity
        or (
            expected_specification_digests is not None
            and specifications != expected_specification_digests
        )
    ):
        raise StateError("adversarial preflight evidence differs from the current review target")
    cases = value["cases"]
    if not isinstance(cases, list) or not 1 <= len(cases) <= 32:
        raise StateError("adversarial preflight requires between one and 32 cases")
    identifiers: set[str] = set()
    for case in cases:
        if not isinstance(case, dict) or set(case) != PREFLIGHT_CASE_KEYS:
            raise StateError("adversarial preflight case has an invalid exact shape")
        identifier = case["id"]
        if (
            not isinstance(identifier, str)
            or not ID_RE.fullmatch(identifier)
            or identifier in identifiers
        ):
            raise StateError("adversarial preflight case id is invalid or duplicated")
        identifiers.add(identifier)
        if case["result"] != "passed":
            raise StateError("adversarial preflight contains a non-passing case")
        require_digest(case["evidence_digest"], "preflight case evidence_digest")
    return value


def review_route_probe_packet(state: dict[str, Any]) -> dict[str, Any]:
    addition = cloud_addition(state)
    if addition:
        return {"schema_version": 1, "record_type": "review_route_probe",
                "execution_genesis_digest": state["genesis_digest"],
                "finite_addition_digest": addition["event_digest"]}
    return {
        "schema_version": 1,
        "record_type": "review_route_probe",
        "execution_genesis_digest": state["genesis_digest"],
    }


def validate_review_route_evidence(value: Any, state: dict[str, Any]) -> None:
    if review_mode(state) == "delegated_cloud":
        validate_cloud_receipt(value, execution_value(state, "plan_digest"))
        require_receipt_mode(value, state)
        if value["packet_digest"] != canonical_digest(review_route_probe_packet(state)) or value["finding_severities"]:
            raise StateError("cloud route receipt does not bind the clear probe packet")
        return
    if not isinstance(value, dict) or set(value) != REVIEW_ROUTE_EVIDENCE_KEYS:
        raise StateError("review-route evidence has an invalid exact shape")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise StateError("review-route evidence has an unsupported schema version")
    for field in (
        "probe_packet_digest", "manifest_digest", "reviewer_session_digest",
        "inheritance_evidence_digest",
    ):
        require_digest(value[field], f"review-route {field}")
    if value["probe_packet_digest"] != canonical_digest(review_route_probe_packet(state)):
        raise StateError("review-route probe packet differs from this execution")
    if type(value["inherited_turns"]) is not int or value["inherited_turns"] != 0:
        raise StateError("review-route probe must observe zero inherited turns")
    if type(value["tool_call_count"]) is not int or value["tool_call_count"] < 1:
        raise StateError("review-route probe requires at least one observed reviewer tool call")


def require_review_route(state: dict[str, Any]) -> None:
    epoch = execution_epoch(state)
    if epoch is None or epoch["schema_version"] == OWNER_RESOLUTION_EPOCH_SCHEMA_VERSION:
        # Owner resolution spends no review slot, so no review route applies.
        return
    if not any(event["event_type"] == "review_route_checked" for event in state["events"]):
        raise StateError("epoch-enabled execution requires a recorded review-route check before writes")


def validate_state(value: Any) -> dict[str, Any]:
    if isinstance(value, dict) and value.get("schema_version") == NECESSITY_SCHEMA_VERSION:
        return necessity_projection(value)
    cloud = isinstance(value, dict) and value.get("review_mode") == "delegated_cloud"
    base_keys = EXACT_KEYS | CLOUD_STATE_KEYS if cloud else EXACT_KEYS
    if not isinstance(value, dict) or set(value) not in {
        frozenset(base_keys), frozenset(base_keys | {"candidate_lifecycle_path"})
    }:
        raise StateError("execution state has an invalid exact schema")
    if "candidate_lifecycle_path" in value:
        recorded_path = value["candidate_lifecycle_path"]
        if not isinstance(recorded_path, str) or not recorded_path \
                or not Path(recorded_path).is_absolute() \
                or str(Path(recorded_path)) != os.path.normpath(str(Path(recorded_path))):
            raise StateError("recorded lifecycle path is not canonical")
    if value["schema_version"] != (7 if cloud else SCHEMA_VERSION) or isinstance(value["schema_version"], bool):
        raise StateError("execution state schema version mismatch")
    if not isinstance(value["run_id"], str) or not ID_RE.fullmatch(value["run_id"]):
        raise StateError("invalid run_id")
    if not isinstance(value["plan_path"], str) or not PLAN_RE.fullmatch(value["plan_path"]):
        raise StateError("invalid plan_path")
    require_digest(value["plan_digest"], "plan_digest")
    if not isinstance(value["source_head"], str) or not re.fullmatch(r"[0-9a-f]{40}", value["source_head"]):
        raise StateError("invalid source_head")
    require_digest(value["primary_invariant_digest"], "primary_invariant_digest")
    require_digest(value["candidate_lifecycle_identity_digest"], "candidate_lifecycle_identity_digest")
    predecessor_fields = (
        "predecessor_plan_digest",
        "predecessor_accepted_candidate_digest",
        "predecessor_closing_event_digest",
    )
    predecessor_values = [
        require_digest(value[key], key, allow_empty=True) for key in predecessor_fields
    ]
    if any(predecessor_values) and not all(predecessor_values):
        raise StateError("predecessor acceptance digests must be all present or all absent")
    predecessor_source = value["predecessor_accepted_source_head"]
    if not isinstance(predecessor_source, str) or (
        predecessor_source and not re.fullmatch(r"[0-9a-f]{40}", predecessor_source)
    ):
        raise StateError("invalid predecessor accepted source HEAD")
    if bool(predecessor_source) != bool(any(predecessor_values)):
        raise StateError("predecessor accepted source HEAD must accompany predecessor digests")
    accepted_fields = ("accepted_candidate_digest", "accepted_closing_event_digest")
    accepted_values = [
        require_digest(value[key], key, allow_empty=True) for key in accepted_fields
    ]
    if any(accepted_values) and not all(accepted_values):
        raise StateError("accepted candidate and closing-event digests must be paired")
    accepted_source = value["accepted_source_head"]
    if not isinstance(accepted_source, str) or (
        accepted_source and not re.fullmatch(r"[0-9a-f]{40}", accepted_source)
    ):
        raise StateError("invalid accepted source HEAD")
    if bool(accepted_source) != bool(any(accepted_values)):
        raise StateError("accepted source HEAD must accompany accepted candidate evidence")
    require_digest(value["successor_claim_digest"], "successor_claim_digest", allow_empty=True)
    if value["state"] not in {
        "active", "accepted", "rejected", "diagnosis_required",
        "repair_required", "descope_required", "descope_pending", "replan_required"
    }:
        raise StateError("invalid state")
    if value["implementation_mode"] not in MODES:
        raise StateError("invalid implementation_mode")
    counter_keys = (
        "candidate_generations", "correction_rounds", "parent_direct_remediation_rounds",
        "focused_validation_events", "authoritative_validation_events",
        "writable_attempt_starts", "writable_attempt_closures", "last_monotonic_ns",
    )
    for key in counter_keys:
        item = value[key]
        if isinstance(item, bool) or not isinstance(item, int) or item < 0:
            raise StateError(f"{key} must be a nonnegative integer")
    reasons = value["replan_reason_codes"]
    if not isinstance(reasons, list) or len(reasons) != len(set(reasons)) or any(
        not isinstance(reason, str) or reason not in REASON_CODES | REVIEW_REASON_CODES
        for reason in reasons
    ):
        raise StateError("invalid replan_reason_codes")
    if value["state"] == "replan_required" and not reasons:
        raise StateError("replan_required state needs a reason")
    repair_reasons = value["repair_reason_codes"]
    if not isinstance(repair_reasons, list) or len(repair_reasons) != len(set(repair_reasons)) or any(
        not isinstance(reason, str) or reason not in REPAIR_REASON_CODES for reason in repair_reasons
    ):
        raise StateError("invalid repair_reason_codes")
    if value["state"] == "repair_required" and not repair_reasons:
        raise StateError("repair_required state needs a reason")
    descope_reasons = value["descope_reason_codes"]
    if not isinstance(descope_reasons, list) or len(descope_reasons) != len(set(descope_reasons)) or any(
        not isinstance(reason, str) or reason not in DESCOPE_REASON_CODES
        for reason in descope_reasons
    ):
        raise StateError("invalid descope_reason_codes")
    if value["state"] == "descope_required" and not descope_reasons:
        raise StateError("descope_required state needs a reason")
    descope_pending_reasons = value["descope_pending_reason_codes"]
    if (
        not isinstance(descope_pending_reasons, list)
        or len(descope_pending_reasons) != len(set(descope_pending_reasons))
        or any(
            not isinstance(reason, str) or reason not in DESCOPE_PENDING_REASON_CODES
            for reason in descope_pending_reasons
        )
    ):
        raise StateError("invalid descope_pending_reason_codes")
    if value["state"] == "descope_pending" and not descope_pending_reasons:
        raise StateError("descope_pending state needs a reason")
    if value["state"] == "active" and (
        reasons or repair_reasons or descope_reasons or descope_pending_reasons
    ):
        raise StateError("active state cannot have stop reasons")
    review_reasons = value["review_reason_codes"]
    if not isinstance(review_reasons, list) or len(review_reasons) != len(set(review_reasons)) or any(
        not isinstance(reason, str) or reason not in REVIEW_REASON_CODES
        for reason in review_reasons
    ):
        raise StateError("invalid review_reason_codes")
    if not isinstance(value["open_attempt_id"], str) or (
        value["open_attempt_id"] and not ID_RE.fullmatch(value["open_attempt_id"])
    ):
        raise StateError("invalid open_attempt_id")
    if value["state"] == "accepted" and not all(accepted_values):
        raise StateError("accepted state requires accepted candidate evidence")
    if value["state"] != "accepted" and any(accepted_values):
        raise StateError("only accepted state may retain accepted candidate evidence")
    if reasons and repair_reasons:
        raise StateError("repair and replan reasons cannot be combined")
    if descope_reasons and (reasons or repair_reasons):
        raise StateError("descope reasons cannot be combined with repair or replan reasons")
    events = value["events"]
    validate_event_budget(events)
    seen_ids: set[str] = set()
    seen_review_receipts: set[str] = set()
    bounded_review_count = 0
    candidate_attempt_reviews: dict[str, tuple[str, str, str]] = {}
    validated_events: list[dict[str, Any]] = []
    previous_ns = 0
    require_digest(value["genesis_digest"], "genesis_digest")
    if value["genesis_digest"] != state_genesis_digest(value):
        raise StateError("execution-state genesis identity digest mismatch")
    previous_digest = value["genesis_digest"]
    for index, event in enumerate(events, start=1):
        allowed_event_keys = {
            frozenset(EVENT_KEYS), frozenset(PRE_REVIEW_TARGET_EVENT_KEYS),
            frozenset(PRE_SUCCESSOR_GENESIS_EVENT_KEYS), frozenset(LEGACY_EVENT_KEYS),
            frozenset(DIAGNOSIS_EVENT_KEYS),
            frozenset(PRE_REVIEW_TARGET_DIAGNOSIS_EVENT_KEYS),
            frozenset(PRE_SUCCESSOR_GENESIS_DIAGNOSIS_EVENT_KEYS),
            frozenset(LEGACY_DIAGNOSIS_EVENT_KEYS),
            frozenset(DESCOPE_EVENT_KEYS),
            frozenset(EPOCH_EVENT_KEYS),
            frozenset(PREFLIGHT_EVENT_KEYS),
            frozenset(REVIEW_EVENT_KEYS),
            frozenset(REVIEW_ROUTE_EVENT_KEYS),
            frozenset(OWNER_ACCEPTANCE_EVENT_KEYS),
        }
        if cloud:
            allowed_event_keys.update({frozenset(CLOUD_EVENT_KEYS), frozenset(CLOUD_REVIEW_EVENT_KEYS),
                                       frozenset(REVIEW_ROUTE_EVENT_KEYS | {"cloud_evidence"})})
        if cloud and isinstance(event, dict):
            kind = event.get("event_type")
            if kind in {"cloud_reserved", "cloud_failed", "cloud_result_observed", "cloud_addition_admitted", "cloud_ordinary_correction", "focused_validation", "authoritative_validation"} and set(event) != CLOUD_EVENT_KEYS:
                raise StateError("cloud event requires dedicated exact evidence")
            if kind == "parent_review" and set(event) != CLOUD_REVIEW_EVENT_KEYS:
                raise StateError("cloud formal review requires dedicated receipt evidence")
        if not isinstance(event, dict) or frozenset(event) not in allowed_event_keys:
            raise StateError("event has an invalid exact schema")
        event_state = {**value, "events": list(validated_events)}
        event_state.update(derive_summary(validated_events))
        event_state["last_monotonic_ns"] = previous_ns
        event_state["event_chain_digest"] = previous_digest
        successor_genesis_digest = event.get("successor_genesis_digest", "")
        if event["sequence"] != index or isinstance(event["sequence"], bool):
            raise StateError("event sequence mismatch")
        if not isinstance(event["event_id"], str) or not ID_RE.fullmatch(event["event_id"]):
            raise StateError("invalid event_id")
        if event["event_id"] in seen_ids:
            raise StateError("duplicate event_id")
        seen_ids.add(event["event_id"])
        if not cloud and event["event_type"] in {"cloud_reserved", "cloud_failed", "cloud_result_observed"}:
            raise StateError("native run cannot contain cloud events")
        if event["event_type"] not in EVENT_TYPES or event["implementation_mode"] not in MODES:
            raise StateError("invalid event classification")
        event_keys = frozenset(event)
        if event["event_type"] == "cloud_addition_admitted":
            if not cloud or event_keys != frozenset(CLOUD_EVENT_KEYS):
                raise StateError("finite addition requires its exact cloud event shape")
            validate_addition_event(event, event_state)
        if event["event_type"] == "cloud_ordinary_correction":
            if not cloud or event_keys != frozenset(CLOUD_EVENT_KEYS):
                raise StateError("ordinary correction requires its exact cloud evidence")
            validate_cloud_ordinary_correction(event["cloud_evidence"], event_state)
        if event["event_type"] == "execution_epoch_started":
            if event_keys != frozenset(EPOCH_EVENT_KEYS):
                raise StateError("execution epoch start has an invalid exact schema")
        elif event["event_type"] == "adversarial_preflight":
            if event_keys != frozenset(PREFLIGHT_EVENT_KEYS):
                raise StateError("adversarial preflight has an invalid exact schema")
        elif event["event_type"] == "review_route_checked":
            if event_keys != frozenset(REVIEW_ROUTE_EVENT_KEYS | ({"cloud_evidence"} if cloud else set())):
                raise StateError("review-route check has an invalid exact schema")
        elif event["event_type"] == "owner_acceptance":
            if event_keys != frozenset(OWNER_ACCEPTANCE_EVENT_KEYS):
                raise StateError("owner acceptance has an invalid exact schema")
        elif event_keys in {
            frozenset(EPOCH_EVENT_KEYS),
            frozenset(PREFLIGHT_EVENT_KEYS),
            frozenset(REVIEW_ROUTE_EVENT_KEYS),
            frozenset(OWNER_ACCEPTANCE_EVENT_KEYS),
        }:
            raise StateError("event carries evidence reserved for another event type")
        if event["event_type"] == "execution_epoch_started":
            if index != 1:
                raise StateError("execution epoch start must be the first event")
            epoch = validate_execution_epoch(event["execution_epoch"])
            if event["implementation_mode"] != value["implementation_mode"]:
                raise StateError("execution epoch implementation mode mismatch")
            if epoch["schema_version"] in (2, 3, OWNER_RESOLUTION_EPOCH_SCHEMA_VERSION) and value[
                "implementation_mode"
            ] != "parent_direct":
                raise StateError("final execution epoch requires parent-direct implementation")
            if any(
                (
                    event["invariant_digests"],
                    event["finding_severities"],
                    event["independent_review_receipt_digest"],
                    event["repair_classification"],
                    event["repair_evidence_digest"],
                    event["candidate_lifecycle_digest"],
                    event["attempt_id"],
                    event["attempt_kind"],
                    event["candidate_digest"],
                    event["review_outcome"],
                    event["review_reason_code"],
                    event["review_author"],
                    event["review_evidence_digest"],
                    event["review_target_digest"],
                    event["predecessor_plan_digest"],
                    event["predecessor_accepted_candidate_digest"],
                    event["predecessor_closing_event_digest"],
                    event["predecessor_accepted_source_head"],
                    event["accepted_source_head"],
                    event["successor_run_id"],
                    event["successor_plan_digest"],
                    event["successor_source_head"],
                    event["successor_primary_invariant_digest"],
                    successor_genesis_digest,
                )
            ):
                raise StateError("execution epoch start carries unrelated event evidence")
            if epoch["predecessor_review_count"] + bounded_review_count > epoch[
                "cumulative_review_limit"
            ]:
                raise StateError("execution epoch exceeds the cumulative review limit")
        elif "execution_epoch" in event:
            raise StateError("only an execution epoch start may carry epoch evidence")
        prior_summary = derive_summary(validated_events)
        if prior_summary["state"] != "active":
            successor_is_allowed = (
                prior_summary["state"] == "accepted"
                and event["event_type"] == "successor_claimed"
            )
            checkpoint_event_allowed = (
                event["event_type"] == "session_checkpoint_emitted"
                and not any(
                    prior["event_type"] == "session_checkpoint_emitted"
                    for prior in validated_events
                )
            ) or (
                event["event_type"] == "session_checkpoint_claimed"
                and any(
                    prior["event_type"] == "session_checkpoint_emitted"
                    for prior in validated_events
                )
                and not any(
                    prior["event_type"] == "session_checkpoint_claimed"
                    for prior in validated_events
                )
            ) or (
                event["event_type"] == "session_checkpoint_migrated"
                and any(
                    prior["event_type"] == "session_checkpoint_emitted"
                    for prior in validated_events
                )
                and not any(
                    prior["event_type"] == "session_checkpoint_migrated"
                    for prior in validated_events
                )
            )
            diagnosis_is_allowed = (
                prior_summary["state"] == "diagnosis_required"
                and event["event_type"] in {"failure_diagnosis", "repair_classification"}
            )
            descope_pending_is_allowed = (
                prior_summary["state"] == "descope_pending"
                and event["event_type"] in {
                    "descope_classification",
                    "scope_drift",
                    "spec_drift",
                    "security_boundary_drift",
                    "post_authoritative_design_change",
                }
            )
            if (
                not (event["event_type"] == "cloud_ordinary_correction" and cloud_addition(event_state)
                     and prior_summary["state"] in {"rejected", "diagnosis_required"})
                and not successor_is_allowed
                and not diagnosis_is_allowed
                and not descope_pending_is_allowed
                and not checkpoint_event_allowed
            ):
                raise StateError("event history continues after a terminal execution state")
        invariants = event["invariant_digests"]
        if not isinstance(invariants, list) or len(invariants) != len(set(invariants)) or any(
            not isinstance(item, str) or not DIGEST_RE.fullmatch(item) for item in invariants
        ):
            raise StateError("invalid invariant_digests")
        severities = event["finding_severities"]
        if not isinstance(severities, list) or len(severities) != len(set(severities)) or any(
            severity not in {"High", "Medium", "Low"} for severity in severities
        ):
            raise StateError("invalid finding_severities")
        require_digest(
            event["independent_review_receipt_digest"],
            "independent_review_receipt_digest",
            allow_empty=True,
        )
        receipt_digest = event["independent_review_receipt_digest"]
        receipt_required = event["event_type"] in {
            "repair_classification", "failure_diagnosis", "descope_classification"
        } or (
            event["event_type"] == "parent_review"
            and (
                event["implementation_mode"] == "parent_direct"
                or bool(event.get("review_target_digest", ""))
            )
        )
        if receipt_required:
            if not receipt_digest:
                raise StateError("event is missing an independent review receipt")
            if receipt_digest in seen_review_receipts:
                raise StateError("independent review receipt replay is not allowed")
            seen_review_receipts.add(receipt_digest)
        require_digest(event["repair_evidence_digest"], "repair_evidence_digest", allow_empty=True)
        classification = event["repair_classification"]
        if not isinstance(classification, dict):
            raise StateError("invalid repair classification")
        require_digest(event["candidate_lifecycle_digest"], "candidate_lifecycle_digest", allow_empty=True)
        attempt_id = event["attempt_id"]
        if not isinstance(attempt_id, str) or (attempt_id and not ID_RE.fullmatch(attempt_id)):
            raise StateError("invalid attempt_id")
        if event["attempt_kind"] not in ATTEMPT_KINDS | {""}:
            raise StateError("invalid attempt_kind")
        require_digest(event["candidate_digest"], "candidate_digest", allow_empty=True)
        if event["review_outcome"] not in REVIEW_OUTCOMES | {""}:
            raise StateError("invalid review_outcome")
        if event["review_reason_code"] not in REVIEW_REASON_CODES | {""}:
            raise StateError("invalid review_reason_code")
        if event["review_author"] not in {"", "parent"}:
            raise StateError("review outcome reason must be parent-authored")
        require_digest(event["review_evidence_digest"], "review_evidence_digest", allow_empty=True)
        review_target_digest = event.get("review_target_digest", "")
        require_digest(review_target_digest, "review_target_digest", allow_empty=True)
        if event["event_type"] not in {
            "parent_review", "adversarial_preflight", "attempt_closed",
            "session_checkpoint_emitted", "session_checkpoint_claimed",
            "session_checkpoint_migrated", "predecessor_checkpoint_bound",
        } and review_target_digest:
            raise StateError("only a parent review may bind a review target")
        event_predecessors = [
            require_digest(event[key], key, allow_empty=True) for key in predecessor_fields
        ]
        if any(event_predecessors) and not all(event_predecessors):
            raise StateError("event predecessor digests must be all present or all absent")
        event_predecessor_source = event["predecessor_accepted_source_head"]
        if not isinstance(event_predecessor_source, str) or (
            event_predecessor_source
            and not re.fullmatch(r"[0-9a-f]{40}", event_predecessor_source)
        ):
            raise StateError("event has an invalid predecessor accepted source HEAD")
        if bool(event_predecessor_source) != bool(any(event_predecessors)):
            raise StateError("event predecessor source HEAD is incomplete")
        event_accepted_source = event["accepted_source_head"]
        if not isinstance(event_accepted_source, str) or (
            event_accepted_source and not re.fullmatch(r"[0-9a-f]{40}", event_accepted_source)
        ):
            raise StateError("event has an invalid accepted source HEAD")
        successor_run_id = event["successor_run_id"]
        if not isinstance(successor_run_id, str) or (
            successor_run_id and not ID_RE.fullmatch(successor_run_id)
        ):
            raise StateError("event has an invalid successor run id")
        for key in ("successor_plan_digest", "successor_primary_invariant_digest"):
            require_digest(event[key], key, allow_empty=True)
        require_digest(successor_genesis_digest, "successor_genesis_digest", allow_empty=True)
        successor_source = event["successor_source_head"]
        if not isinstance(successor_source, str) or (
            successor_source and not re.fullmatch(r"[0-9a-f]{40}", successor_source)
        ):
            raise StateError("event has an invalid successor source HEAD")
        if event["event_type"] == "standing_authorization_recorded":
            epoch = execution_epoch({"events": validated_events})
            if (
                epoch is None or epoch["epoch"] != 0
                or any(prior["event_type"] in {
                    "parent_review", "standing_authorization_recorded",
                } for prior in validated_events)
                or len(event["invariant_digests"]) != 1
            ):
                raise StateError("standing authorization requires one registration before review")
            envelope = {
                "sequence", "event_id", "event_type", "implementation_mode",
                "elapsed_seconds", "monotonic_ns", "previous_event_digest", "event_digest",
                "invariant_digests",
            }
            if set(event) != EVENT_KEYS or any(event[key] for key in EVENT_KEYS - envelope):
                raise StateError("standing authorization carries unrelated event evidence")
        if event["event_type"] == "review_route_checked":
            if execution_epoch({"events": validated_events}) is None or any(
                prior["event_type"] == "review_route_checked" for prior in validated_events
            ):
                raise StateError("review-route check requires one unchecked execution epoch")
            if (
                execution_epoch({"events": validated_events})["schema_version"]
                == OWNER_RESOLUTION_EPOCH_SCHEMA_VERSION
            ):
                raise StateError("owner resolution admits no review route")
            if any(
                prior["event_type"] == "writable_attempt_started" for prior in validated_events
            ):
                raise StateError("review-route check must be recorded before any writable attempt")
            envelope = {
                "sequence", "event_id", "event_type", "implementation_mode",
                "elapsed_seconds", "monotonic_ns", "previous_event_digest", "event_digest",
            }
            if any(event[key] for key in EVENT_KEYS - envelope):
                raise StateError("review-route check carries unrelated event evidence")
            validate_review_route_evidence(event["review_route_evidence"], binding_view(event_state))
        elif event["event_type"] == "owner_acceptance":
            resolution = execution_epoch({"events": validated_events})
            if (
                resolution is None
                or resolution["schema_version"] != OWNER_RESOLUTION_EPOCH_SCHEMA_VERSION
            ):
                raise StateError("owner acceptance requires an owner-resolution epoch")
            if any(prior["event_type"] == "owner_acceptance" for prior in validated_events):
                raise StateError("owner resolution permits one owner acceptance")
            if not any(
                prior["event_type"] == "focused_validation" for prior in validated_events
            ):
                raise StateError("owner acceptance requires a recorded focused validation")
            if not any(
                prior["event_type"] == "authoritative_validation" for prior in validated_events
            ):
                raise StateError(
                    "owner acceptance requires a recorded authoritative validation"
                )
            envelope = {
                "sequence", "event_id", "event_type", "implementation_mode",
                "elapsed_seconds", "monotonic_ns", "previous_event_digest", "event_digest",
            }
            if any(event[key] for key in EVENT_KEYS - envelope):
                raise StateError("owner acceptance carries unrelated event evidence")
            require_digest(event["owner_acceptance_digest"], "owner_acceptance_digest")
            validate_owner_acceptance_shape(
                event["owner_acceptance"], value, resolution, validated_events
            )
            if canonical_digest(event["owner_acceptance"]) != event["owner_acceptance_digest"]:
                raise StateError("owner acceptance digest mismatch")
        elif "owner_acceptance" in event or "owner_acceptance_digest" in event:
            raise StateError("only an owner acceptance may carry owner-acceptance evidence")
        elif event["event_type"] == "parent_review" and review_target_digest:
            if (
                not review_target_digest
                or not event["candidate_lifecycle_digest"]
                or event["review_outcome"]
                or event["review_reason_code"]
                or event["review_author"]
                or event["review_evidence_digest"]
                or event_accepted_source
                or any(event_predecessors)
                or event_predecessor_source
                or successor_run_id
                or event["successor_plan_digest"]
                or successor_source
                or event["successor_primary_invariant_digest"]
                or successor_genesis_digest
            ):
                raise StateError("parent review has invalid candidate identity data")
            if event["implementation_mode"] == "candidate":
                if not attempt_id or not event["candidate_digest"]:
                    raise StateError("candidate review lacks admitted candidate identity")
                candidate_identity = (
                    event["candidate_lifecycle_digest"],
                    event["candidate_digest"],
                    review_target_digest,
                )
                prior_identity = candidate_attempt_reviews.setdefault(
                    attempt_id, candidate_identity
                )
                if prior_identity != candidate_identity:
                    raise StateError(
                        "writable attempt reviews bind different admitted candidates"
                    )
            elif attempt_id or event["candidate_digest"]:
                raise StateError("parent-direct review cannot claim a writable candidate")
            bounded_review_count += 1
            if bounded_review_count > INDEPENDENT_REVIEW_LIMIT:
                raise StateError(
                    "review budget permits one initial review and one bounded rereview"
                )
            epoch = execution_epoch({"events": validated_events + [event]})
            if epoch and epoch["predecessor_review_count"] + bounded_review_count > epoch[
                "cumulative_review_limit"
            ]:
                raise StateError("numbered-plan cumulative review budget is exhausted")
            if epoch and epoch["schema_version"] == OWNER_RESOLUTION_EPOCH_SCHEMA_VERSION:
                raise StateError(
                    "owner resolution admits no formal review; the review budget is spent"
                )
            if epoch and epoch["schema_version"] in (2, 3) and bounded_review_count > 1:
                raise StateError("terminal continuation permits only one formal review")
            if epoch:
                matching_preflight = [
                    prior for prior in validated_events
                    if prior["event_type"] == "adversarial_preflight"
                    and prior["review_target_digest"] == review_target_digest
                    and prior["candidate_lifecycle_digest"]
                    == event["candidate_lifecycle_digest"]
                ]
                if not matching_preflight:
                    raise StateError(
                        "formal review requires a passing adversarial preflight "
                        "for the exact review target"
                    )
                review_specifications = event.get("review_specification_digests")
                if (
                    not isinstance(review_specifications, list)
                    or review_specifications
                    != matching_preflight[-1]["preflight_evidence"][
                        "applicable_specification_digests"
                    ]
                ):
                    raise StateError(
                        "formal review specifications differ from adversarial preflight"
                    )
            elif "review_specification_digests" in event:
                raise StateError("legacy review cannot carry epoch specification evidence")
        elif event["event_type"] == "adversarial_preflight":
            if (
                not review_target_digest
                or not event["candidate_lifecycle_digest"]
                or event["review_outcome"]
                or event["review_reason_code"]
                or event["review_author"]
                or event["review_evidence_digest"]
                or receipt_digest
                or severities
                or invariants
                or event_accepted_source
                or any(event_predecessors)
                or event_predecessor_source
                or successor_run_id
                or event["successor_plan_digest"]
                or successor_source
                or event["successor_primary_invariant_digest"]
                or successor_genesis_digest
            ):
                raise StateError("adversarial preflight has invalid event evidence")
            evidence = event["preflight_evidence"]
            validate_preflight_evidence(
                evidence,
                state=binding_view(event_state),
                review_target=review_target_digest,
                review_identity=event["candidate_lifecycle_digest"],
                expected_specification_digests=None,
            )
            require_digest(
                event["preflight_evidence_digest"],
                "preflight_evidence_digest",
            )
            if event["preflight_evidence_digest"] != canonical_digest(evidence):
                raise StateError("adversarial preflight evidence digest mismatch")
        elif "preflight_evidence" in event or "preflight_evidence_digest" in event:
            raise StateError("only adversarial preflight may carry preflight evidence")
        elif "review_specification_digests" in event:
            raise StateError("only an epoch formal review may carry specification evidence")
        elif event["event_type"] == "writable_attempt_started":
            if (
                execution_epoch({"events": validated_events}) or {}
            ).get("schema_version") == OWNER_RESOLUTION_EPOCH_SCHEMA_VERSION:
                raise StateError(
                    "owner resolution admits no writable candidate attempt"
                )
            if not attempt_id or not event["attempt_kind"]:
                raise StateError("writable attempt start is missing its identifier or kind")
            if any((event["candidate_digest"], event["review_outcome"], event["review_reason_code"],
                    event["review_author"], event["review_evidence_digest"],
                    event_accepted_source, successor_run_id, event["successor_plan_digest"],
                    successor_source, event["successor_primary_invariant_digest"],
                    successor_genesis_digest)):
                raise StateError("writable attempt start contains review outcome data")
            if event_predecessors != predecessor_values:
                raise StateError("writable attempt start predecessor evidence differs from its run")
            if event_predecessor_source != predecessor_source:
                raise StateError("writable attempt start predecessor source differs from its run")
        elif event["event_type"] == "attempt_closed":
            if not attempt_id or event["attempt_kind"] or not event["review_outcome"]:
                raise StateError("attempt closure has invalid attempt identity fields")
            if event["review_author"] != "parent" or not event["review_evidence_digest"]:
                raise StateError("attempt closure requires parent review evidence")
            if not invariants:
                raise StateError("attempt closure must identify affected invariants")
            if event["review_outcome"] == "accepted":
                if (not event["candidate_digest"] or event["review_reason_code"]
                        or not event_accepted_source or not review_target_digest):
                    raise StateError("accepted attempt closure has invalid candidate or reason data")
                accepted_identity = review_candidate_identity_digest(
                    attempt_id, event["candidate_digest"], review_target_digest
                )
                matching_reviews = [
                    prior for prior in validated_events
                    if prior["event_type"] == "parent_review"
                    and prior["candidate_lifecycle_digest"] == accepted_identity
                    and prior["attempt_id"] == attempt_id
                    and prior["candidate_digest"] == event["candidate_digest"]
                    and prior.get("review_target_digest", "") == review_target_digest
                ]
                if not matching_reviews:
                    raise StateError("accepted candidate identity lacks a bounded review")
                if set(matching_reviews[-1]["finding_severities"]) & {"High", "Medium"}:
                    raise StateError("accepted candidate review has unresolved findings")
            elif not event["review_reason_code"] or event_accepted_source:
                raise StateError("non-accepted attempt closure requires a review reason code")
            if any(event_predecessors) or event_predecessor_source:
                raise StateError("attempt closure cannot restate predecessor evidence")
            if any((successor_run_id, event["successor_plan_digest"], successor_source,
                    event["successor_primary_invariant_digest"],
                    successor_genesis_digest)):
                raise StateError("attempt closure cannot contain successor identity")
        elif event["event_type"] == "successor_claimed":
            successor_values = (
                successor_run_id, event["successor_plan_digest"], successor_source,
                event["successor_primary_invariant_digest"], successor_genesis_digest,
            )
            if not all(successor_values):
                raise StateError("successor claim has incomplete child identity")
            if any((attempt_id, event["attempt_kind"], event["candidate_digest"],
                    event["review_outcome"], event["review_reason_code"],
                    event["review_author"], event["review_evidence_digest"],
                    *event_predecessors, event_predecessor_source, event_accepted_source)):
                raise StateError("successor claim contains unrelated attempt data")
        elif event["event_type"] in {
            "session_checkpoint_emitted", "session_checkpoint_claimed",
            "session_checkpoint_migrated", "predecessor_checkpoint_bound",
        }:
            if not event["candidate_digest"] or not review_target_digest:
                raise StateError("session checkpoint event lacks checkpoint identity")
            if any((
                attempt_id, event["attempt_kind"], event["review_outcome"],
                event["review_reason_code"], event["review_author"],
                event["review_evidence_digest"], *event_predecessors,
                event_predecessor_source, event_accepted_source,
            )):
                raise StateError("session checkpoint event contains unrelated attempt data")
            successor_values = (
                successor_run_id, event["successor_plan_digest"], successor_source,
                event["successor_primary_invariant_digest"], successor_genesis_digest,
            )
            if (
                event["event_type"] in {
                    "session_checkpoint_emitted", "session_checkpoint_migrated",
                }
                and any(successor_values)
            ):
                raise StateError("checkpoint issuance cannot contain successor identity")
            if (
                event["event_type"] in {
                    "session_checkpoint_claimed", "predecessor_checkpoint_bound",
                }
                and not all(successor_values)
            ):
                raise StateError("checkpoint claim has incomplete successor identity")
        elif any((attempt_id, event["attempt_kind"], event["candidate_digest"],
                  event["review_outcome"], event["review_reason_code"],
                  event["review_author"], event["review_evidence_digest"], *event_predecessors,
                  event_predecessor_source, event_accepted_source, successor_run_id,
                  event["successor_plan_digest"], successor_source,
                  event["successor_primary_invariant_digest"], successor_genesis_digest)):
            raise StateError("non-attempt event contains writable-attempt data")
        diagnosis_keys_present = frozenset(event) == frozenset(DIAGNOSIS_EVENT_KEYS)
        failure_evidence = event.get("failure_evidence", {})
        failure_evidence_digest = event.get("failure_evidence_digest", "")
        diagnosis_evidence = event.get("diagnosis_evidence", {})
        diagnosis_evidence_digest = event.get("diagnosis_evidence_digest", "")
        if event["event_type"] == "authoritative_failure":
            if not diagnosis_keys_present or set(failure_evidence) != FAILURE_EVIDENCE_KEYS:
                raise StateError("authoritative failure event has an invalid exact schema")
            if diagnosis_evidence or diagnosis_evidence_digest:
                raise StateError("authoritative failure event contains diagnosis evidence")
            if failure_evidence["schema_version"] != 1:
                raise StateError("authoritative failure evidence has an invalid schema version")
            expected_failure_identity = {
                "plan_path": value["plan_path"],
                "plan_digest": execution_value(event_state, "plan_digest"),
                "source_head": execution_value(event_state, "source_head"),
                "implementation_mode": value["implementation_mode"],
                "candidate_lifecycle_identity_digest": execution_value(event_state, "candidate_lifecycle_identity_digest"),
                "candidate_lifecycle_digest": event["candidate_lifecycle_digest"],
            }
            if any(failure_evidence[key] != expected for key, expected in expected_failure_identity.items()):
                raise StateError("authoritative failure evidence does not match the execution baseline")
            require_digest(
                failure_evidence["candidate_manifest_digest"],
                "candidate_manifest_digest",
                allow_empty=value["implementation_mode"] == "parent_direct",
            )
            for key in ("validation_report_digest", "failed_operation_digest"):
                require_digest(failure_evidence[key], key)
            if value["implementation_mode"] == "candidate" and not failure_evidence[
                "candidate_manifest_digest"
            ]:
                raise StateError("candidate failure evidence lacks a candidate manifest")
            if value["implementation_mode"] == "parent_direct" and failure_evidence[
                "candidate_manifest_digest"
            ]:
                raise StateError("parent-direct failure evidence contains a candidate manifest")
            status = failure_evidence["observed_exit_status"]
            if type(status) is not int or not -255 <= status <= 255:
                raise StateError("authoritative failure evidence has an invalid exit status")
            require_digest(failure_evidence_digest, "failure_evidence_digest")
            expected_failure_digest = digest(
                json.dumps(failure_evidence, sort_keys=True, separators=(",", ":"))
            )
            if failure_evidence_digest != expected_failure_digest:
                raise StateError("authoritative failure evidence digest mismatch")
            if invariants or receipt_digest or severities:
                raise StateError("authoritative failure cannot pre-claim diagnosis results")
        elif event["event_type"] == "failure_diagnosis":
            if not diagnosis_keys_present or failure_evidence or failure_evidence_digest:
                raise StateError("failure diagnosis event has an invalid exact schema")
            if not receipt_digest or severities:
                raise StateError("failure diagnosis requires one independent review receipt")
            validate_diagnosis_evidence(
                diagnosis_evidence, value, invariants, receipt_digest,
                event["candidate_lifecycle_digest"],
            )
            require_digest(diagnosis_evidence_digest, "diagnosis_evidence_digest")
            canonical_diagnosis = (
                json.dumps(diagnosis_evidence, sort_keys=True, indent=2) + "\n"
            ).encode()
            if diagnosis_evidence_digest != digest(canonical_diagnosis):
                raise StateError("failure diagnosis evidence digest mismatch")
        elif diagnosis_keys_present:
            raise StateError("non-diagnosis event contains diagnosis evidence fields")
        if event["event_type"] == "repair_classification":
            if not invariants:
                raise StateError("repair classification event must affect at least one invariant")
            if not event["independent_review_receipt_digest"] or not event["repair_evidence_digest"]:
                raise StateError("repair classification event is missing evidence")
            if not event["candidate_lifecycle_digest"]:
                raise StateError("repair classification event is missing candidate lifecycle evidence")
            if severities:
                raise StateError("repair classification event cannot contain unresolved findings")
            validate_repair_classification(
                classification,
                value,
                invariants,
                event["independent_review_receipt_digest"],
                event["candidate_lifecycle_digest"],
            )
            canonical_classification = (json.dumps(classification, sort_keys=True, indent=2) + "\n").encode()
            if event["repair_evidence_digest"] != digest(canonical_classification):
                raise StateError("repair evidence digest does not match embedded classification")
        elif event["repair_evidence_digest"] or classification:
            raise StateError("non-repair event contains repair classification evidence")
        descope_keys_present = frozenset(event) == frozenset(DESCOPE_EVENT_KEYS)
        descope_classification = event.get("descope_classification", {})
        descope_evidence_digest = event.get("descope_evidence_digest", "")
        if event["event_type"] == "descope_classification":
            if not descope_keys_present:
                raise StateError("descope classification event has an invalid exact schema")
            if not isinstance(descope_classification, dict):
                raise StateError("invalid descope classification")
            if not invariants:
                raise StateError("descope classification event must affect at least one invariant")
            require_digest(descope_evidence_digest, "descope_evidence_digest")
            if not event["independent_review_receipt_digest"]:
                raise StateError("descope classification event is missing evidence")
            if not event["candidate_lifecycle_digest"]:
                raise StateError("descope classification event is missing candidate lifecycle evidence")
            if severities:
                raise StateError("descope classification event cannot contain unresolved findings")
            validate_descope_classification(
                descope_classification,
                value,
                invariants,
                event["independent_review_receipt_digest"],
                event["candidate_lifecycle_digest"],
            )
            canonical_descope = (
                json.dumps(descope_classification, sort_keys=True, indent=2) + "\n"
            ).encode()
            if descope_evidence_digest != digest(canonical_descope):
                raise StateError("descope evidence digest does not match embedded classification")
        elif descope_keys_present:
            raise StateError("non-descope event contains descope classification evidence")
        elapsed = event["elapsed_seconds"]
        if isinstance(elapsed, bool) or not isinstance(elapsed, (int, float)) or not math.isfinite(elapsed) or elapsed < 0:
            raise StateError("elapsed_seconds must be finite and nonnegative")
        monotonic_ns = event["monotonic_ns"]
        if isinstance(monotonic_ns, bool) or not isinstance(monotonic_ns, int) or monotonic_ns <= previous_ns:
            raise StateError("event monotonic_ns must increase")
        previous_ns = monotonic_ns
        if event["previous_event_digest"] != previous_digest:
            raise StateError("event hash-chain predecessor mismatch")
        require_digest(event["event_digest"], "event_digest")
        unsigned = {key: value for key, value in event.items() if key != "event_digest"}
        expected_event_digest = digest(json.dumps(unsigned, sort_keys=True, separators=(",", ":")))
        if event["event_digest"] != expected_event_digest:
            raise StateError("event hash-chain digest mismatch")
        previous_digest = event["event_digest"]
        validated_events.append(event)
    if events and value["last_monotonic_ns"] != events[-1]["monotonic_ns"]:
        raise StateError("last_monotonic_ns mismatch")
    if value["event_chain_digest"] != previous_digest:
        raise StateError("event_chain_digest mismatch")
    if cloud:
        validate_cloud_events(value)
    derived = derive_summary(events)
    for key, expected in derived.items():
        if value[key] != expected:
            raise StateError(f"{key} does not match the immutable event history")
    return value


def derive_summary(events: list[dict[str, Any]]) -> dict[str, Any]:
    candidate_generations = 0
    correction_rounds = 0
    parent_rounds = 0
    focused_events = 0
    authoritative_events = 0
    attempt_starts = 0
    attempt_closures = 0
    open_attempt_id = ""
    last_attempt_kind = ""
    last_review_outcome = ""
    accepted_candidate_digest = ""
    accepted_closing_event_digest = ""
    accepted_source_head = ""
    successor_claim_digest = ""
    terminal_rejection = False
    review_reason_codes: list[str] = []
    reasons: list[str] = []
    repair_reasons: list[str] = []
    descope_reasons: list[str] = []
    descope_pending_reasons: list[str] = []
    implementation_finding_count = 0
    boundary_finding_count = 0
    authoritative_failure_seen = False
    diagnosis_attempts = 0
    confirmed_invariant = ""

    def add_reason(reason: str) -> None:
        if reason not in reasons:
            reasons.append(reason)

    def add_descope_pending_reason(reason: str) -> None:
        if reason not in descope_pending_reasons:
            descope_pending_reasons.append(reason)

    finite_context = False
    for event in events:
        event_type = event["event_type"]
        if event_type == "cloud_addition_admitted":
            finite_context = True
        elif event_type == "cloud_ordinary_correction":
            terminal_rejection = False
            authoritative_failure_seen = False
        if event_type == "candidate_generation":
            if candidate_generations != 0:
                raise StateError("initial candidate generation already recorded")
            candidate_generations += 1
        elif event_type == "correction_rejected":
            if candidate_generations != correction_rounds + 1:
                raise StateError("correction event is out of order")
            correction_rounds += 1
            candidate_generations += 1
            if correction_rounds >= MAX_CORRECTIONS:
                add_reason("candidate_correction_budget_exhausted")
        elif event_type == "parent_review":
            if len(event["invariant_digests"]) > 1:
                add_reason("multiple_independent_invariants")
            if event["implementation_mode"] == "parent_direct" and set(
                event["finding_severities"]
            ) & {"High", "Medium"}:
                parent_rounds += 1
                if parent_rounds >= MAX_PARENT_REMEDIATIONS:
                    add_descope_pending_reason("parent_remediation_budget_exhausted")
        elif event_type == "focused_validation":
            focused_events += 1
            if event.get("cloud_evidence") and any(
                command["exit_status"] != 0 for command in event["cloud_evidence"]["commands"]
            ):
                terminal_rejection = True
        elif event_type == "authoritative_validation":
            authoritative_events += 1
        elif event_type == "authoritative_failure":
            if (authoritative_events < 1 or (not finite_context and authoritative_events != 1)
                    or authoritative_failure_seen):
                raise StateError("authoritative failure is out of order")
            authoritative_failure_seen = True
        elif event_type == "failure_diagnosis":
            if not authoritative_failure_seen or confirmed_invariant:
                raise StateError("failure diagnosis is out of order")
            diagnosis_attempts += 1
            if diagnosis_attempts > MAX_DIAGNOSIS_ATTEMPTS:
                raise StateError("failure diagnosis attempt budget is exhausted")
            if event["diagnosis_evidence"]["diagnosis_result"] == "confirmed":
                confirmed_invariant = event["invariant_digests"][0]
        elif event_type in {
            "scope_drift", "spec_drift", "security_boundary_drift", "post_authoritative_design_change"
        }:
            add_reason(event_type)
        elif event_type == "repair_classification":
            if not confirmed_invariant or event["invariant_digests"] != [confirmed_invariant]:
                raise StateError("repair classification requires the confirmed affected invariant")
            classification_result = classify_repair(event["repair_classification"])
            if classification_result == "independent_repair_required":
                repair_reasons.append(classification_result)
            else:
                add_reason(classification_result)
        elif event_type == "descope_classification":
            classification_result = classify_descope(event["descope_classification"])
            if classification_result == "bounded_acceptance_reduction_required":
                descope_reasons.append(classification_result)
            else:
                add_reason(classification_result)
        elif event_type == "writable_attempt_started":
            if open_attempt_id:
                raise StateError("writable attempts overlap")
            attempt_kind = event["attempt_kind"]
            if attempt_kind == "initial":
                if attempt_starts:
                    raise StateError("initial writable attempt may start only once")
            elif last_review_outcome != "correction_requested":
                raise StateError("correction attempt lacks a parent correction decision")
            if attempt_kind == "correction" and correction_rounds >= MAX_CORRECTIONS:
                raise StateError("candidate correction budget is exhausted")
            attempt_starts += 1
            candidate_generations += 1
            if attempt_kind == "correction":
                correction_rounds += 1
            open_attempt_id = event["attempt_id"]
            last_attempt_kind = attempt_kind
            last_review_outcome = ""
        elif event_type == "attempt_closed":
            if not open_attempt_id or event["attempt_id"] != open_attempt_id:
                raise StateError("attempt closure does not match the open writable attempt")
            attempt_closures += 1
            open_attempt_id = ""
            outcome = event["review_outcome"]
            last_review_outcome = outcome
            reason = event["review_reason_code"]
            if reason:
                if reason not in review_reason_codes:
                    review_reason_codes.append(reason)
                if reason in DESIGN_REVIEW_REASON_CODES:
                    add_reason(reason)
                elif outcome in {"correction_requested", "rejected"}:
                    if reason in IMPLEMENTATION_REVIEW_REASON_CODES:
                        implementation_finding_count += 1
                        if implementation_finding_count >= IMPLEMENTATION_FINDING_BUDGET:
                            add_descope_pending_reason(
                                "implementation_finding_budget_exhausted"
                            )
                    elif reason in BOUNDARY_REVIEW_REASON_CODES:
                        boundary_finding_count += 1
                        if boundary_finding_count >= BOUNDARY_FINDING_BUDGET:
                            add_descope_pending_reason(
                                "boundary_finding_budget_exhausted"
                            )
            if outcome == "accepted":
                if last_attempt_kind not in ATTEMPT_KINDS:
                    raise StateError("accepted closure lacks a writable attempt")
                accepted_candidate_digest = event["candidate_digest"]
                accepted_closing_event_digest = event["event_digest"]
                accepted_source_head = event["accepted_source_head"]
            elif outcome == "rejected":
                if correction_rounds >= MAX_CORRECTIONS:
                    add_reason("candidate_correction_budget_exhausted")
                else:
                    terminal_rejection = True
            elif correction_rounds >= MAX_CORRECTIONS:
                add_reason("candidate_correction_budget_exhausted")
        elif event_type == "successor_claimed":
            if not accepted_candidate_digest or successor_claim_digest:
                raise StateError("successor claim is not attached to one accepted leaf")
            successor_claim_digest = event["event_digest"]
    if reasons:
        state = "replan_required"
    elif descope_reasons:
        state = "descope_required"
    elif repair_reasons:
        state = "repair_required"
    elif accepted_candidate_digest:
        state = "accepted"
    elif terminal_rejection:
        state = "rejected"
    elif authoritative_failure_seen:
        state = "diagnosis_required"
    elif descope_pending_reasons:
        state = "descope_pending"
    else:
        state = "active"
    return {
        "state": state,
        "candidate_generations": candidate_generations,
        "correction_rounds": correction_rounds,
        "parent_direct_remediation_rounds": parent_rounds,
        "focused_validation_events": focused_events,
        "authoritative_validation_events": authoritative_events,
        "writable_attempt_starts": attempt_starts,
        "writable_attempt_closures": attempt_closures,
        "open_attempt_id": open_attempt_id,
        "accepted_candidate_digest": accepted_candidate_digest,
        "accepted_closing_event_digest": accepted_closing_event_digest,
        "accepted_source_head": accepted_source_head,
        "successor_claim_digest": successor_claim_digest,
        "review_reason_codes": review_reason_codes,
        "repair_reason_codes": repair_reasons,
        "descope_reason_codes": descope_reasons,
        "descope_pending_reason_codes": descope_pending_reasons,
        "replan_reason_codes": reasons,
    }


def read_state(path: Path) -> dict[str, Any]:
    return read_state_with_digest(path)[0]


def read_state_with_digest(
    path: Path, *, require_canonical: bool = False
) -> tuple[dict[str, Any], str]:
    reject_symlink_ancestors(path, include_target=True)
    _, data = open_read(path, EXECUTION_STATE_MAX_BYTES)
    if len(data) > EXECUTION_STATE_MAX_BYTES:
        raise StateError("execution state exceeds size limit")
    try:
        parsed = json.loads(data)
    except ValueError as exc:
        raise StateError(f"invalid execution state JSON: {exc}") from exc
    if isinstance(parsed, dict) and parsed.get("schema_version") == NECESSITY_SCHEMA_VERSION:
        return necessity_read_state(path.absolute(), parsed)
    if isinstance(parsed, dict) and review_mode(parsed) == "delegated_cloud":
        parsed = cloud_json(data)
    value = validate_state(parsed)
    # Pure validate_state remains usable for read-only inspection. Every
    # operation-facing reader stops on a durable but unpublished result,
    # including continuation, checkpoint and authorization ingestion.
    require_cloud_results_published(value)
    require_addition_files(value, path)
    if require_canonical and data != (
        json.dumps(value, sort_keys=True, indent=2) + "\n"
    ).encode():
        raise StateError("predecessor execution state is not canonical")
    return value, digest(data)


def predecessor_acceptance_from_state(predecessor: dict[str, Any]) -> dict[str, str]:
    if predecessor["state"] != "accepted" or predecessor["open_attempt_id"]:
        raise StateError("predecessor execution state lacks an accepted closing transition")
    return {
        "predecessor_plan_digest": predecessor["plan_digest"],
        "predecessor_accepted_candidate_digest": predecessor["accepted_candidate_digest"],
        "predecessor_closing_event_digest": predecessor["accepted_closing_event_digest"],
        "predecessor_accepted_source_head": predecessor["accepted_source_head"],
    }


def read_predecessor_acceptance(path: Path) -> tuple[dict[str, str], bool]:
    require_outside_repository(path, "predecessor execution state")
    with with_lock(path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_SH)
        predecessor = read_state(path)
    checkpoint_emitted = any(
        event["event_type"] == "session_checkpoint_emitted"
        for event in predecessor["events"]
    )
    return predecessor_acceptance_from_state(predecessor), checkpoint_emitted


def successor_identity(state: dict[str, Any]) -> dict[str, str]:
    return {
        "successor_run_id": state["run_id"],
        "successor_plan_digest": state["plan_digest"],
        "successor_source_head": state["source_head"],
        "successor_primary_invariant_digest": state["primary_invariant_digest"],
        "successor_genesis_digest": state["genesis_digest"],
    }


def checkpoint_successor_claim(state: dict[str, Any]) -> dict[str, str]:
    return {
        "run_id": state["run_id"],
        "plan_digest": execution_value(state, "plan_digest"),
        "source_head": execution_value(state, "source_head"),
        "primary_invariant_digest": state["primary_invariant_digest"],
        "genesis_digest": state["genesis_digest"],
    }


def claim_predecessor_for_successor(
    predecessor_path: Path,
    expected: dict[str, str],
    successor: dict[str, Any],
    elapsed_seconds: float,
) -> None:
    require_outside_repository(predecessor_path, "predecessor execution state")
    with with_lock(predecessor_path) as predecessor_lock:
        fcntl.flock(predecessor_lock.fileno(), fcntl.LOCK_EX)
        predecessor = read_state(predecessor_path)
        observed = predecessor_acceptance_from_state(predecessor)
        if observed != expected:
            raise StateError("predecessor acceptance proof is stale or mismatched")
        identity = successor_identity(successor)
        emitted_checkpoints = [
            event for event in predecessor["events"]
            if event["event_type"] == "session_checkpoint_emitted"
        ]
        if emitted_checkpoints:
            matching_claims = [
                event for event in predecessor["events"]
                if event["event_type"] == "session_checkpoint_claimed"
                and all(
                    event[field] == value
                    for field, value in identity.items()
                )
            ]
            if len(matching_claims) != 1:
                raise StateError(
                    "issued session checkpoint is not claimed by this successor"
                )
        prior_claims = [
            event for event in predecessor["events"]
            if event["event_type"] == "successor_claimed"
        ]
        if prior_claims:
            prior = prior_claims[0]
            if any(prior[key] != value for key, value in identity.items()):
                raise StateError("accepted predecessor is already claimed by another successor")
            return
        monotonic_ns = max(time.monotonic_ns(), predecessor["last_monotonic_ns"] + 1)
        event = {
            "sequence": len(predecessor["events"]) + 1,
            "event_id": f"successor:{successor['run_id']}",
            "event_type": "successor_claimed",
            "implementation_mode": predecessor["implementation_mode"],
            "invariant_digests": [],
            "finding_severities": [],
            "independent_review_receipt_digest": "",
            "repair_classification": {},
            "repair_evidence_digest": "",
            "candidate_lifecycle_digest": "",
            "attempt_id": "",
            "attempt_kind": "",
            "candidate_digest": "",
            "review_outcome": "",
            "review_reason_code": "",
            "review_author": "",
            "review_evidence_digest": "",
            "review_target_digest": "",
            "predecessor_plan_digest": "",
            "predecessor_accepted_candidate_digest": "",
            "predecessor_closing_event_digest": "",
            "predecessor_accepted_source_head": "",
            "accepted_source_head": "",
            **identity,
            "elapsed_seconds": elapsed_seconds,
            "monotonic_ns": monotonic_ns,
            "previous_event_digest": predecessor["event_chain_digest"],
        }
        event["event_digest"] = digest(
            json.dumps(event, sort_keys=True, separators=(",", ":"))
        )
        predecessor["events"].append(event)
        predecessor["last_monotonic_ns"] = monotonic_ns
        predecessor["event_chain_digest"] = event["event_digest"]
        for key, value in derive_summary(predecessor["events"]).items():
            predecessor[key] = value
        validate_state(predecessor)
        atomic_write(predecessor_path, predecessor)


def require_predecessor_ancestry(accepted_source_head: str, successor_source_head: str) -> None:
    root = repository_root()
    environment = sanitized_git_environment()
    environment.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
                       GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")
    completed = subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "merge-base", "--is-ancestor",
         accepted_source_head, successor_source_head],
        cwd=root, check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=environment,
    )
    if completed.returncode != 0:
        raise StateError("successor source HEAD is not based on the accepted predecessor source")


def atomic_write(path: Path, value: dict[str, Any], create_new: bool = False) -> None:
    """Publish one complete state file.

    A later update replaces the previous record, so a replacing rename is
    right. The very first publication must not replace anything, including a
    foreign file that appears after the caller's absence check, so it is
    published with a link that fails when the name is taken. Either way the
    final name only ever appears once the content is written and flushed;
    a failure leaves the temporary file, never an unusable final record.
    """

    reject_symlink_ancestors(path, include_target=False)
    data = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    if len(data) > EXECUTION_STATE_MAX_BYTES:
        raise StateError("execution state exceeds size limit")
    path.parent.mkdir(parents=True, exist_ok=True)
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    directory_descriptor = os.open(path.parent, directory_flags)
    temporary_name = f".{path.name}.{secrets.token_hex(16)}.tmp"
    descriptor = -1
    try:
        descriptor = os.open(
            temporary_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600,
            dir_fd=directory_descriptor,
        )
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            descriptor = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if create_new:
            try:
                os.link(
                    temporary_name, path.name,
                    src_dir_fd=directory_descriptor, dst_dir_fd=directory_descriptor,
                )
            except FileExistsError as exc:
                raise StateError("execution state already exists") from exc
        else:
            os.replace(
                temporary_name, path.name,
                src_dir_fd=directory_descriptor, dst_dir_fd=directory_descriptor,
            )
        os.fsync(directory_descriptor)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            os.unlink(temporary_name, dir_fd=directory_descriptor)
        except FileNotFoundError:
            pass
        os.close(directory_descriptor)


def atomic_write_private_bytes(path: Path, data: bytes, *, create_new: bool) -> None:
    reject_symlink_ancestors(path, include_target=False)
    path.parent.mkdir(parents=True, exist_ok=True)
    directory_descriptor = os.open(
        path.parent,
        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    temporary_name = f".{path.name}.{secrets.token_hex(16)}.tmp"
    descriptor = -1
    try:
        descriptor = os.open(
            temporary_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600,
            dir_fd=directory_descriptor,
        )
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            descriptor = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if create_new:
            try:
                os.link(
                    temporary_name, path.name,
                    src_dir_fd=directory_descriptor, dst_dir_fd=directory_descriptor,
                )
            except FileExistsError as exc:
                raise StateError("parent-direct lifecycle record already exists") from exc
        else:
            os.replace(
                temporary_name, path.name,
                src_dir_fd=directory_descriptor, dst_dir_fd=directory_descriptor,
            )
        os.fsync(directory_descriptor)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            os.unlink(temporary_name, dir_fd=directory_descriptor)
        except FileNotFoundError:
            pass
        os.close(directory_descriptor)


def with_lock(path: Path, *, private: bool = False):
    lock_path = path.with_name(path.name + ".lock")
    reject_symlink_ancestors(lock_path, include_target=True)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    directory_descriptor = os.open(
        lock_path.parent,
        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC | os.O_NOFOLLOW
    if private:
        flags |= os.O_NONBLOCK
    try:
        descriptor = os.open(
            lock_path.name,
            flags,
            0o600,
            dir_fd=directory_descriptor,
        )
    finally:
        os.close(directory_descriptor)
    if private:
        try:
            metadata = os.fstat(descriptor)
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                    or metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) != 0o600):
                raise StateError("execution lock must be an owned private single-link regular file")
        except BaseException:
            os.close(descriptor)
            raise
    return os.fdopen(descriptor, "a", encoding="utf-8")


def reviewer_registry_path_digest(path: Path) -> str:
    return digest(str(path.absolute()))


def canonical_registry_record(value: dict[str, Any]) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def initialize_reviewer_registry(args: argparse.Namespace) -> None:
    path = Path(args.output)
    require_outside_repository(path, "reviewer session registry")
    reject_symlink_ancestors(path, include_target=True)
    if path.exists() or path.is_symlink():
        raise StateError("reviewer session registry already exists")
    registry_id = digest(secrets.token_bytes(32))
    identity = {
        "record_type": "reviewer_session_registry",
        "schema_version": REVIEWER_REGISTRY_SCHEMA_VERSION,
        "registry_id": registry_id,
        "path_digest": reviewer_registry_path_digest(path),
    }
    header = {
        **identity,
        "genesis_digest": canonical_digest(identity),
    }
    data = canonical_registry_record(header)
    path.parent.mkdir(parents=True, exist_ok=True)
    directory_descriptor = os.open(
        path.parent,
        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    descriptor = -1
    try:
        descriptor = os.open(
            path.name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600,
            dir_fd=directory_descriptor,
        )
        with os.fdopen(descriptor, "wb") as handle:
            descriptor = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.fsync(directory_descriptor)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        os.close(directory_descriptor)


def continuation_registry_path_digest(path: Path) -> str:
    return digest(str(path.absolute()))


def continuation_state_path_digest(path: Path) -> str:
    return digest(str(path.absolute()))


def initialize_continuation_registry(args: argparse.Namespace) -> None:
    path = Path(args.output)
    require_outside_repository(path, "continuation registry")
    reject_symlink_ancestors(path, include_target=True)
    if path.exists() or path.is_symlink():
        raise StateError("continuation registry already exists")
    registry_id = digest(secrets.token_bytes(32))
    identity = {
        "record_type": "continuation_registry",
        "schema_version": CONTINUATION_REGISTRY_SCHEMA_VERSION,
        "registry_id": registry_id,
        "path_digest": continuation_registry_path_digest(path),
    }
    header = {**identity, "genesis_digest": canonical_digest(identity)}
    data = canonical_registry_record(header)
    path.parent.mkdir(parents=True, exist_ok=True)
    directory_descriptor = os.open(
        path.parent,
        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    descriptor = -1
    try:
        descriptor = os.open(
            path.name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600,
            dir_fd=directory_descriptor,
        )
        with os.fdopen(descriptor, "wb") as handle:
            descriptor = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.fsync(directory_descriptor)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        os.close(directory_descriptor)


def read_continuation_registry(path: Path) -> dict[str, Any]:
    require_outside_repository(path, "continuation registry")
    reject_symlink_ancestors(path, include_target=True)
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    records: list[dict[str, Any]] = []
    with os.fdopen(descriptor, "rb") as handle:
        metadata = os.fstat(handle.fileno())
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise StateError("continuation registry must use mode 0600")
        for line_number, line in enumerate(handle, start=1):
            if len(line) > MAX_REGISTRY_RECORD_BYTES:
                raise StateError("continuation registry record exceeds size limit")
            if not line.endswith(b"\n"):
                raise StateError("continuation registry has a truncated record")
            try:
                record = json.loads(line)
            except ValueError as exc:
                raise StateError("continuation registry contains invalid JSON") from exc
            if not isinstance(record, dict) or canonical_registry_record(record) != line:
                raise StateError("continuation registry record is not canonical")
            records.append(record)
    if not records:
        raise StateError("continuation registry is empty")
    header = records[0]
    if set(header) != CONTINUATION_REGISTRY_HEADER_KEYS:
        raise StateError("continuation registry header has an invalid exact shape")
    if (
        header["record_type"] != "continuation_registry"
        or header["schema_version"] != CONTINUATION_REGISTRY_SCHEMA_VERSION
        or header["path_digest"] != continuation_registry_path_digest(path)
    ):
        raise StateError("continuation registry identity mismatch")
    expected_genesis = canonical_digest(
        {key: header[key] for key in header if key != "genesis_digest"}
    )
    if header["genesis_digest"] != expected_genesis:
        raise StateError("continuation registry genesis digest mismatch")
    previous = header["genesis_digest"]
    events: list[dict[str, Any]] = []
    consumed: dict[str, dict[str, Any]] = {}
    for sequence, event in enumerate(records[1:], start=1):
        addition_claim = event.get("record_type") == "cloud_addition_consumed"
        if set(event) != (CONTINUATION_ADDITION_EVENT_KEYS if addition_claim else CONTINUATION_REGISTRY_EVENT_KEYS):
            raise StateError("continuation registry event has an invalid exact shape")
        if addition_claim:
            require_digest(event["approval_digest"], "finite claim approval digest")
        if (
            event["record_type"] not in {"continuation_consumed", "cloud_addition_consumed"}
            or event["schema_version"] != CONTINUATION_REGISTRY_SCHEMA_VERSION
            or event["sequence"] != sequence
            or event["registry_id"] != header["registry_id"]
            or event["previous_event_digest"] != previous
        ):
            raise StateError("continuation registry event identity mismatch")
        for field in (
            "plan_digest",
            "predecessor_state_digest",
            "predecessor_genesis_digest",
            "predecessor_event_chain_digest",
            "authorization_digest",
            "child_state_path_digest",
            "child_genesis_digest",
            "event_digest",
        ):
            require_digest(event[field], field)
        if (
            not ID_RE.fullmatch(event["predecessor_run_id"])
            or not ID_RE.fullmatch(event["child_run_id"])
        ):
            raise StateError("continuation registry run id is invalid")
        expected = canonical_digest(
            {key: event[key] for key in event if key != "event_digest"}
        )
        if event["event_digest"] != expected:
            raise StateError("continuation registry event digest mismatch")
        continuation_identity = canonical_digest(
            {
                "plan_digest": event["plan_digest"],
                "predecessor_run_id": event["predecessor_run_id"],
                "predecessor_genesis_digest": event["predecessor_genesis_digest"],
            }
        )
        prior = consumed.setdefault(continuation_identity, event)
        if prior is not event:
            raise StateError("continuation predecessor identity was consumed more than once")
        previous = event["event_digest"]
        events.append(event)
    return {
        "header": header,
        "events": events,
        "consumed": consumed,
        "event_chain_digest": previous,
        "file_identity": (metadata.st_dev, metadata.st_ino),
        "identity_digest": header["genesis_digest"],
    }


def consume_continuation_authorization(
    path: Path,
    *,
    plan_digest: str,
    predecessor_state_digest: str,
    predecessor_run_id: str,
    predecessor_genesis_digest: str,
    predecessor_event_chain_digest: str,
    authorization_digest: str,
    child_run_id: str,
    child_state_path_digest: str,
    child_genesis_digest: str,
    expected_registry_identity_digest: str,
) -> str:
    require_digest(plan_digest, "continuation plan digest")
    require_digest(predecessor_state_digest, "continuation predecessor state digest")
    require_digest(predecessor_genesis_digest, "continuation predecessor genesis digest")
    require_digest(
        predecessor_event_chain_digest,
        "continuation predecessor event-chain digest",
    )
    require_digest(authorization_digest, "continuation authorization digest")
    require_digest(child_state_path_digest, "continuation child state path digest")
    require_digest(child_genesis_digest, "continuation child genesis digest")
    require_digest(
        expected_registry_identity_digest,
        "continuation registry identity digest",
    )
    if not ID_RE.fullmatch(predecessor_run_id) or not ID_RE.fullmatch(child_run_id):
        raise StateError("continuation run id is invalid")
    with with_lock(path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        registry = read_continuation_registry(path)
        if registry["identity_digest"] != expected_registry_identity_digest:
            raise StateError(
                "continuation registry differs from the predecessor execution"
            )
        identity = {
            "plan_digest": plan_digest,
            "predecessor_state_digest": predecessor_state_digest,
            "predecessor_run_id": predecessor_run_id,
            "predecessor_genesis_digest": predecessor_genesis_digest,
            "predecessor_event_chain_digest": predecessor_event_chain_digest,
            "authorization_digest": authorization_digest,
            "child_run_id": child_run_id,
            "child_state_path_digest": child_state_path_digest,
            "child_genesis_digest": child_genesis_digest,
        }
        continuation_identity = canonical_digest(
            {
                "plan_digest": plan_digest,
                "predecessor_run_id": predecessor_run_id,
                "predecessor_genesis_digest": predecessor_genesis_digest,
            }
        )
        prior = registry["consumed"].get(continuation_identity)
        if prior is not None:
            if all(prior[key] == value for key, value in identity.items()):
                return prior["event_digest"]
            raise StateError("stopped execution ledger is already continued")
        event = {
            "record_type": "continuation_consumed",
            "schema_version": CONTINUATION_REGISTRY_SCHEMA_VERSION,
            "sequence": len(registry["events"]) + 1,
            "registry_id": registry["header"]["registry_id"],
            **identity,
            "previous_event_digest": registry["event_chain_digest"],
            "event_digest": "",
        }
        event["event_digest"] = canonical_digest(
            {key: event[key] for key in event if key != "event_digest"}
        )
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_APPEND | os.O_CLOEXEC | os.O_NOFOLLOW,
        )
        with os.fdopen(descriptor, "ab") as handle:
            metadata = os.fstat(handle.fileno())
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_nlink != 1
                or stat.S_IMODE(metadata.st_mode) != 0o600
                or (metadata.st_dev, metadata.st_ino) != registry["file_identity"]
            ):
                raise StateError("continuation registry changed while consuming authorization")
            handle.write(canonical_registry_record(event))
            handle.flush()
            os.fsync(handle.fileno())
        return event["event_digest"]


def read_reviewer_registry(path: Path, *, require_private: bool = False) -> dict[str, Any]:
    require_outside_repository(path, "reviewer session registry")
    reject_symlink_ancestors(path, include_target=True)
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    if require_private:
        flags |= os.O_NONBLOCK
    descriptor = os.open(path, flags)
    records: list[dict[str, Any]] = []
    with os.fdopen(descriptor, "rb") as handle:
        if require_private:
            metadata = os.fstat(handle.fileno())
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                    or metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) != 0o600):
                raise StateError("canonical reviewer registry must already be private and owned")
        for line_number, line in enumerate(handle, start=1):
            if len(line) > MAX_REGISTRY_RECORD_BYTES:
                raise StateError("reviewer session registry record exceeds size limit")
            if not line.endswith(b"\n"):
                raise StateError("reviewer session registry has a truncated record")
            try:
                record = json.loads(line)
            except ValueError as exc:
                raise StateError("reviewer session registry contains invalid JSON") from exc
            if not isinstance(record, dict) or canonical_registry_record(record) != line:
                raise StateError("reviewer session registry record is not canonical")
            records.append(record)
    if not records:
        raise StateError("reviewer session registry is empty")
    header = records[0]
    if set(header) != REVIEWER_REGISTRY_HEADER_KEYS:
        raise StateError("reviewer session registry header has an invalid exact shape")
    if (
        header["record_type"] != "reviewer_session_registry"
        or header["schema_version"] != REVIEWER_REGISTRY_SCHEMA_VERSION
    ):
        raise StateError("reviewer session registry header is unsupported")
    require_digest(header["registry_id"], "reviewer registry id")
    require_digest(header["path_digest"], "reviewer registry path digest")
    if header["path_digest"] != reviewer_registry_path_digest(path):
        raise StateError("reviewer session registry was copied to another path")
    identity = {
        key: header[key] for key in REVIEWER_REGISTRY_HEADER_KEYS - {"genesis_digest"}
    }
    if header["genesis_digest"] != canonical_digest(identity):
        raise StateError("reviewer session registry genesis digest mismatch")
    previous_digest = header["genesis_digest"]
    reviewers: dict[str, dict[str, Any]] = {}
    cloud_tasks: dict[str, dict[str, Any]] = {}
    events: list[dict[str, Any]] = []
    for sequence, event in enumerate(records[1:], start=1):
        is_cloud = review_mode(event) == "delegated_cloud"
        is_maintenance = event.get("record_type") == "accepted_maintenance_review_admission"
        if is_maintenance:
            if set(event) != MAINTENANCE_REVIEW_REGISTRY_EVENT_KEYS or type(event["schema_version"]) is not int:
                raise StateError("maintenance reviewer admission has an invalid exact shape")
        elif is_cloud:
            cloud_registry_event_valid(event)
        elif set(event) != REVIEWER_REGISTRY_EVENT_KEYS:
            raise StateError("reviewer session registry event has an invalid exact shape")
        if (
            event["record_type"] != ("accepted_maintenance_review_admission" if is_maintenance else
                                     "cloud_source_admission" if is_cloud else "reviewer_session_admission")
            or event["schema_version"] != (2 if is_cloud else REVIEWER_REGISTRY_SCHEMA_VERSION)
            or event["sequence"] != sequence
            or isinstance(event["sequence"], bool)
            or event["registry_id"] != header["registry_id"]
        ):
            raise StateError("reviewer session registry event identity mismatch")
        identity_fields = (
            ("source_genesis_digest", "maintenance_request_digest", "maintenance_receipt_digest")
            if is_maintenance else ("plan_digest", "execution_genesis_digest", "review_receipt_digest")
        )
        for field in (*identity_fields, "previous_event_digest", "event_digest"):
            require_digest(event[field], field)
        if not is_cloud:
            require_digest(event["reviewer_session_digest"], "reviewer_session_digest")
        if not is_maintenance and (not ID_RE.fullmatch(event["run_id"]) or not ID_RE.fullmatch(event["event_id"])):
            raise StateError("reviewer session registry event id is invalid")
        if event["previous_event_digest"] != previous_digest:
            raise StateError("reviewer session registry event chain mismatch")
        unsigned = {key: event[key] for key in event if key != "event_digest"}
        if event["event_digest"] != canonical_digest(unsigned):
            raise StateError("reviewer session registry event digest mismatch")
        if is_cloud:
            key = cloud_task_key(event["cloud_source_identity"])
            if key in cloud_tasks:
                raise StateError("cloud registry contains a replay")
            cloud_tasks[key] = event
        else:
            if event["reviewer_session_digest"] in reviewers:
                raise StateError("reviewer session registry contains a replay")
            reviewers[event["reviewer_session_digest"]] = event
        events.append(event)
        previous_digest = event["event_digest"]
    return {
        "header": header,
        "events": events,
        "reviewers": reviewers,
        "cloud_tasks": cloud_tasks,
        "event_chain_digest": previous_digest,
    }


def reviewer_registry_reference(registry: dict[str, Any]) -> dict[str, Any]:
    header = registry["header"]
    return {
        "registry_id": header["registry_id"],
        "path_digest": header["path_digest"],
        "event_count": len(registry["events"]),
        "event_chain_digest": registry["event_chain_digest"],
    }


def validate_reviewer_registry_reference_shape(reference: Any) -> None:
    if not isinstance(reference, dict) or set(reference) != REVIEWER_REGISTRY_REFERENCE_KEYS:
        raise StateError("reviewer registry reference has an invalid exact shape")
    for field in ("registry_id", "path_digest", "event_chain_digest"):
        require_digest(reference[field], field)
    count = reference["event_count"]
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        raise StateError("reviewer registry event count is invalid")


def validate_reviewer_registry_reference(
    reference: Any,
    registry: dict[str, Any],
    *,
    exact: bool,
) -> None:
    validate_reviewer_registry_reference_shape(reference)
    count = reference["event_count"]
    current = reviewer_registry_reference(registry)
    if any(reference[field] != current[field] for field in ("registry_id", "path_digest")):
        raise StateError("reviewer registry identity differs from the checkpoint")
    if exact:
        if reference != current:
            raise StateError("reviewer registry advanced or diverged from the checkpoint")
        return
    if count > len(registry["events"]):
        raise StateError("reviewer registry is older than the checkpoint")
    prefix_digest = (
        registry["header"]["genesis_digest"]
        if count == 0
        else registry["events"][count - 1]["event_digest"]
    )
    if prefix_digest != reference["event_chain_digest"]:
        raise StateError("reviewer registry does not contain the checkpoint chain")


def snapshot_reviewer_registry(path: Path, *, existing_private: bool = False) -> dict[str, Any]:
    with (necessity_read_lock(path) if existing_private else with_lock(path)) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_SH)
        return read_reviewer_registry(path, require_private=existing_private)


def admit_reviewer_session(
    path: Path,
    *,
    reviewer_session_digest: str,
    plan_digest: str,
    run_id: str,
    event_id: str,
    execution_genesis_digest: str,
    review_receipt_digest: str,
    predecessor_reference: dict[str, Any] | None,
) -> dict[str, Any]:
    for value, label in (
        (reviewer_session_digest, "reviewer_session_digest"),
        (plan_digest, "plan_digest"),
        (execution_genesis_digest, "execution_genesis_digest"),
        (review_receipt_digest, "review_receipt_digest"),
    ):
        require_digest(value, label)
    if not ID_RE.fullmatch(run_id) or not ID_RE.fullmatch(event_id):
        raise StateError("reviewer session admission id is invalid")
    with with_lock(path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        registry = read_reviewer_registry(path)
        if predecessor_reference is not None:
            validate_reviewer_registry_reference(
                predecessor_reference,
                registry,
                exact=False,
            )
        admission_identity = {
            "reviewer_session_digest": reviewer_session_digest,
            "plan_digest": plan_digest,
            "run_id": run_id,
            "event_id": event_id,
            "execution_genesis_digest": execution_genesis_digest,
            "review_receipt_digest": review_receipt_digest,
        }
        prior = registry["reviewers"].get(reviewer_session_digest)
        if prior is not None:
            if (prior["record_type"] == "reviewer_session_admission"
                    and all(prior[key] == value for key, value in admission_identity.items())):
                return prior
            raise StateError("reviewer session cannot be reused across numbered plans")
        event = {
            "record_type": "reviewer_session_admission",
            "schema_version": REVIEWER_REGISTRY_SCHEMA_VERSION,
            "sequence": len(registry["events"]) + 1,
            "registry_id": registry["header"]["registry_id"],
            **admission_identity,
            "previous_event_digest": registry["event_chain_digest"],
            "event_digest": "",
        }
        event["event_digest"] = canonical_digest(
            {key: event[key] for key in event if key != "event_digest"}
        )
        data = canonical_registry_record(event)
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_APPEND | os.O_CLOEXEC | os.O_NOFOLLOW,
        )
        with os.fdopen(descriptor, "ab") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        return event


def admit_maintenance_reviewer_session(
    path: Path, *, reviewer_session_digest: str, source_genesis_digest: str,
    maintenance_request_digest: str, maintenance_receipt_digest: str,
    predecessor_reference: dict[str, Any],
) -> dict[str, Any]:
    """Admit an actual standalone request, never a maintenance execution genesis."""
    identity = {
        "reviewer_session_digest": reviewer_session_digest,
        "source_genesis_digest": source_genesis_digest,
        "maintenance_request_digest": maintenance_request_digest,
        "maintenance_receipt_digest": maintenance_receipt_digest,
    }
    for field, value in identity.items():
        require_digest(value, field)
    with with_lock(path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        return _admit_maintenance_reviewer_session_locked(
            path, identity=identity, predecessor_reference=predecessor_reference)


def _admit_maintenance_reviewer_session_locked(
    path: Path, *, identity: dict[str, str], predecessor_reference: dict[str, Any],
) -> dict[str, Any]:
    """Append after the caller validates identity and holds the canonical EX lock."""
    registry = read_reviewer_registry(path, require_private=True)
    validate_reviewer_registry_reference(predecessor_reference, registry, exact=False)
    prior = registry["reviewers"].get(identity["reviewer_session_digest"])
    if prior is not None:
        if (prior["record_type"] == "accepted_maintenance_review_admission"
                and all(prior[key] == value for key, value in identity.items())):
            return prior
        raise StateError("reviewer session cannot be reused across admission purposes")
    event = {
        "record_type": "accepted_maintenance_review_admission",
        "schema_version": REVIEWER_REGISTRY_SCHEMA_VERSION,
        "sequence": len(registry["events"]) + 1,
        "registry_id": registry["header"]["registry_id"],
        **identity,
        "previous_event_digest": registry["event_chain_digest"],
    }
    event["event_digest"] = canonical_digest(event)
    descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CLOEXEC | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "ab") as handle:
        handle.write(canonical_registry_record(event))
        handle.flush()
        os.fsync(handle.fileno())
    return event


def empty_execution_event(
    state: dict[str, Any],
    *,
    event_id: str,
    event_type: str,
    candidate_lifecycle_digest: str = "",
    attempt_id: str = "",
    candidate_digest: str = "",
    review_target_digest: str = "",
) -> dict[str, Any]:
    monotonic_ns = max(time.monotonic_ns(), state["last_monotonic_ns"] + 1)
    return {
        "sequence": len(state["events"]) + 1,
        "event_id": event_id,
        "event_type": event_type,
        "implementation_mode": state["implementation_mode"],
        "invariant_digests": [],
        "finding_severities": [],
        "independent_review_receipt_digest": "",
        "repair_classification": {},
        "repair_evidence_digest": "",
        "candidate_lifecycle_digest": candidate_lifecycle_digest,
        "attempt_id": attempt_id,
        "attempt_kind": "",
        "candidate_digest": candidate_digest,
        "review_outcome": "",
        "review_reason_code": "",
        "review_author": "",
        "review_evidence_digest": "",
        "review_target_digest": review_target_digest,
        "predecessor_plan_digest": "",
        "predecessor_accepted_candidate_digest": "",
        "predecessor_closing_event_digest": "",
        "predecessor_accepted_source_head": "",
        "accepted_source_head": "",
        "successor_run_id": "",
        "successor_plan_digest": "",
        "successor_source_head": "",
        "successor_primary_invariant_digest": "",
        "successor_genesis_digest": "",
        "elapsed_seconds": 0.0,
        "monotonic_ns": monotonic_ns,
        "previous_event_digest": state["event_chain_digest"],
    }


def append_execution_epoch(
    state: dict[str, Any],
    epoch: dict[str, Any],
) -> None:
    event = empty_execution_event(
        state,
        event_id=f"epoch:{epoch['epoch']}",
        event_type="execution_epoch_started",
    )
    event["monotonic_ns"] = state["last_monotonic_ns"] + 1
    event["execution_epoch"] = epoch
    event["event_digest"] = canonical_digest(
        {key: event[key] for key in event if key != "event_digest"}
    )
    state["events"].append(event)
    state["last_monotonic_ns"] = event["monotonic_ns"]
    state["event_chain_digest"] = event["event_digest"]


def initial_state(
    *,
    run_id: str,
    plan_path: str,
    plan_digest: str,
    source_head: str,
    invariant_digest: str,
    lifecycle_path: Path,
    implementation_mode: str,
    predecessor: dict[str, str] | None = None,
    cloud_owner: dict[str, Any] | None = None,
    cloud_prior_usage: dict[str, int] | None = None,
    cloud_reviewer_registry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    predecessor = predecessor or {
        "predecessor_plan_digest": "",
        "predecessor_accepted_candidate_digest": "",
        "predecessor_closing_event_digest": "",
        "predecessor_accepted_source_head": "",
    }
    state = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "plan_path": plan_path,
        "plan_digest": plan_digest,
        "source_head": source_head,
        "primary_invariant_digest": invariant_digest,
        "candidate_lifecycle_identity_digest": lifecycle_identity_digest(
            run_id, lifecycle_path
        ),
        "candidate_lifecycle_path": str(lifecycle_path.resolve()),
        "state": "active",
        "implementation_mode": implementation_mode,
        "candidate_generations": 0,
        "correction_rounds": 0,
        "parent_direct_remediation_rounds": 0,
        "focused_validation_events": 0,
        "authoritative_validation_events": 0,
        **predecessor,
        "writable_attempt_starts": 0,
        "writable_attempt_closures": 0,
        "open_attempt_id": "",
        "accepted_candidate_digest": "",
        "accepted_closing_event_digest": "",
        "accepted_source_head": "",
        "successor_claim_digest": "",
        "review_reason_codes": [],
        "repair_reason_codes": [],
        "descope_reason_codes": [],
        "descope_pending_reason_codes": [],
        "replan_reason_codes": [],
        "last_monotonic_ns": 0,
        "genesis_digest": "",
        "event_chain_digest": "",
        "events": [],
    }
    if cloud_owner is not None:
        state.update({"schema_version": 7, "review_mode": "delegated_cloud",
                      "cloud_owner": cloud_owner, "cloud_owner_digest": canonical_digest(cloud_owner),
                      "cloud_prior_usage": cloud_prior_usage or {"task_creations": 0, "formal_reviews": 0},
                      "cloud_reviewer_registry": cloud_reviewer_registry})
    state["genesis_digest"] = state_genesis_digest(state)
    state["event_chain_digest"] = state["genesis_digest"]
    return state


def init_state(args: argparse.Namespace) -> None:
    path = Path(args.state)
    lifecycle_path = Path(args.lifecycle_state)
    require_outside_repository(path, "execution state")
    require_outside_repository(lifecycle_path, "candidate lifecycle state")
    require_group_execution_permit(args.plan, "execution", args)
    require_group_member_ledger_binding(args)
    if path.exists() or path.is_symlink():
        raise StateError("execution state already exists")
    plan = Path(args.plan)
    plan_bytes = plan.read_bytes()
    if digest(plan_bytes) != args.plan_digest:
        raise StateError("plan digest mismatch")
    invariant_digest = require_digest(args.primary_invariant_digest, "primary_invariant_digest")
    plan_text = plan_bytes.decode("utf-8")
    mode_matches = re.findall(
        r"^implementation_mode: (candidate|parent_direct)$",
        plan_text,
        flags=re.MULTILINE,
    )
    if len(mode_matches) > 1 or (
        mode_matches and mode_matches[0] != args.implementation_mode
    ):
        raise StateError("plan implementation_mode does not match the execution mode")
    invariant_matches = re.findall(r"^primary_invariant: (.+)$", plan_text, flags=re.MULTILINE)
    if len(invariant_matches) > 1 or (invariant_matches and digest(invariant_matches[0]) != invariant_digest):
        raise StateError("primary invariant digest mismatch")
    actual_head = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], text=True, env=sanitized_git_environment()
    ).strip()
    if actual_head != args.source_head:
        raise StateError("source HEAD mismatch")
    predecessor = {
        "predecessor_plan_digest": "",
        "predecessor_accepted_candidate_digest": "",
        "predecessor_closing_event_digest": "",
        "predecessor_accepted_source_head": "",
    }
    predecessor_checkpoint_emitted = False
    if args.predecessor_state:
        try:
            predecessor, predecessor_checkpoint_emitted = read_predecessor_acceptance(
                Path(args.predecessor_state)
            )
        except StateError:
            if not args.predecessor_checkpoint:
                raise
        if predecessor["predecessor_accepted_source_head"]:
            require_predecessor_ancestry(
                predecessor["predecessor_accepted_source_head"], args.source_head
            )
    cloud_registry = None
    if getattr(args, "review_mode", "native") == "delegated_cloud":
        if not args.reviewer_registry:
            raise StateError("new cloud genesis requires its parent-owned reviewer registry")
        cloud_registry = reviewer_registry_reference(snapshot_reviewer_registry(Path(args.reviewer_registry)))
    state = initial_state(
        run_id=args.run_id,
        plan_path=args.plan,
        plan_digest=args.plan_digest,
        source_head=args.source_head,
        invariant_digest=invariant_digest,
        lifecycle_path=lifecycle_path,
        implementation_mode=args.implementation_mode,
        predecessor=predecessor,
        cloud_owner=read_cloud_json(Path(args.cloud_owner_selection), "parent owner selection")
            if getattr(args, "review_mode", "native") == "delegated_cloud" and args.cloud_owner_selection else None,
        cloud_reviewer_registry=cloud_registry,
    )
    if getattr(args, "review_mode", "native") == "delegated_cloud":
        if not args.cloud_owner_selection or not args.require_adversarial_preflight:
            raise StateError("new cloud genesis requires owner selection and adversarial preflight")
        validate_cloud_owner(state["cloud_owner"], state, current=True)
    elif getattr(args, "cloud_owner_selection", None):
        raise StateError("native genesis cannot receive cloud owner selection")
    if args.require_adversarial_preflight:
        if not args.continuation_registry:
            raise StateError(
                "epoch-enabled execution requires a continuation registry"
            )
        registry = read_continuation_registry(Path(args.continuation_registry))
        append_execution_epoch(
            state,
            {
                "schema_version": 1,
                "epoch": 0,
                "predecessor_state_digest": "",
                "predecessor_run_id": "",
                "predecessor_event_chain_digest": "",
                "predecessor_review_count": 0,
                "cumulative_review_limit": INDEPENDENT_REVIEW_LIMIT,
                "owner_authorization_digest": "",
                "continuation_registry_identity_digest": registry["identity_digest"],
                "continuation_registry_event_digest": "",
            },
        )
    elif args.continuation_registry:
        raise StateError(
            "a continuation registry is only valid with adversarial preflight"
        )
    validate_state(state)
    checkpoint_inputs = (args.predecessor_checkpoint,) if review_mode(state) == "delegated_cloud" else (args.predecessor_checkpoint, args.root_session_manifest, args.reviewer_registry)
    if review_mode(state) == "delegated_cloud" and args.root_session_manifest:
        raise StateError("cloud checkpoint claim does not reinterpret native root manifests")
    if len([item for item in checkpoint_inputs if item]) not in {0, len(checkpoint_inputs)}:
        raise StateError(
            "predecessor checkpoint, root session manifest, and reviewer registry "
            "must be supplied together"
        )
    if predecessor_checkpoint_emitted and not args.predecessor_checkpoint:
        raise StateError(
            "issued predecessor session checkpoint requires checkpoint and root-session evidence"
        )
    if args.predecessor_checkpoint:
        if not args.predecessor_state:
            raise StateError("predecessor checkpoint requires predecessor execution state")
        successor_resources = (cloud_unknown_resources() if review_mode(state) == "delegated_cloud"
                               else resource_observations_from_manifest(Path(args.root_session_manifest)))
        claim_session_checkpoint(
            Path(args.predecessor_checkpoint),
            Path(args.predecessor_state),
            state,
            successor_resources["root_session_identity"],
            Path(args.reviewer_registry),
        )
        bind_checkpoint_to_successor_state(
            state,
            read_session_checkpoint(Path(args.predecessor_checkpoint)),
        )
        validate_state(state)
    with with_lock(path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        if path.exists() or path.is_symlink():
            raise StateError("execution state already exists")
        atomic_write(path, state, create_new=True)


PARENT_DIRECT_PREPARATION_SCHEMA_VERSION = 1

PARENT_DIRECT_PREPARATION_DESTINATIONS = (
    ("reviewer_registry", "reviewer session registry"),
    ("continuation_registry", "continuation registry"),
    ("state", "execution state"),
    ("lifecycle_state", "candidate lifecycle state"),
)


def require_plain_path_components(path: Path, label: str) -> None:
    """Refuse `.` and `..` so one lexical form identifies one destination.

    `Path.absolute()` keeps traversal components, so repository containment,
    duplicate detection, nesting detection and the recorded path digests would
    otherwise compare unequal strings that name the same file.
    """

    if any(part in {".", ".."} for part in path.parts):
        raise StateError(f"{label} must not use a relative traversal component")


def preparation_destinations(args: argparse.Namespace) -> list[tuple[str, str, Path]]:
    return [
        (name, label, Path(getattr(args, name)))
        for name, label in PARENT_DIRECT_PREPARATION_DESTINATIONS
    ]


def require_free_preparation_destinations(
    destinations: list[tuple[str, str, Path]]
) -> None:
    """Refuse every occupied, unsafe, shared or nested destination before any write.

    This runs before the first constructor so a later occupied path cannot leave
    an earlier record behind. The constructors keep their own checks, so a
    concurrent creator is still refused rather than overwritten.
    """

    claimed: list[tuple[str, Path]] = []
    for name, label, path in destinations:
        require_plain_path_components(path, label)
        require_outside_repository(path, label)
        reject_symlink_ancestors(path, include_target=True)
        absolute = path.absolute()
        for other_name, other in claimed:
            if absolute == other:
                raise StateError(
                    f"{label} must not reuse the {other_name} destination"
                )
            if absolute in other.parents or other in absolute.parents:
                raise StateError(
                    f"{label} must not contain or sit inside the {other_name} destination"
                )
        claimed.append((name, absolute))
        if path.exists() or path.is_symlink():
            raise StateError(f"{label} destination is already occupied")


def reject_unassigned_verification(plan_text: str) -> None:
    """Refuse execution start while any acceptance item lacks a witness.

    Match the canonical manifest reader's nonempty-list condition without
    loading another controller. Refuse before any group claim or registry.
    """

    unassigned = False
    for raw in plan_text.splitlines():
        line = raw.rstrip()
        if line.startswith("## "):
            break
        if not line.strip():
            continue
        if ":" in line and not line.startswith(" "):
            key, rest = line.split(":", 1)
            unassigned = key.strip() == "validation_witness_unassigned"
            pending = unassigned and bool(rest.strip())
        else:
            pending = unassigned and line.lstrip().startswith("- ")
        if pending:
            raise StateError("unassigned verification cannot authorize execution start")


def require_committed_active_plan(plan_arg: str, source_head: str) -> dict[str, str]:
    """Bind preparation to the exact committed bytes of one active plan.

    Digests are derived from the committed plan rather than supplied, so a
    fresh start cannot be bound to a plan revision that is not published.
    """

    root = repository_root()
    require_plain_path_components(Path(plan_arg), "execution plan")
    absolute = Path(plan_arg).absolute()
    try:
        relative = absolute.relative_to(root).as_posix()
    except ValueError as exc:
        raise StateError("execution plan must live inside the repository") from exc
    if not PLAN_RE.fullmatch(relative):
        raise StateError(
            "parent-direct preparation requires a numbered active plan under docs/plan/active/"
        )
    reject_symlink_ancestors(absolute, include_target=True)
    if not absolute.is_file():
        raise StateError(f"missing active plan: {relative}")
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], check=False, cwd=root,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env=sanitized_git_environment(),
    )
    if head.returncode != 0 or head.stdout.strip() != source_head:
        raise StateError("source HEAD mismatch")
    committed = subprocess.run(
        ["git", "cat-file", "blob", f"{source_head}:{relative}"], check=False, cwd=root,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=sanitized_git_environment(),
    )
    if committed.returncode != 0:
        raise StateError(f"active plan is not committed at the baseline: {relative}")
    plan_bytes = absolute.read_bytes()
    if committed.stdout != plan_bytes:
        raise StateError(f"active plan has uncommitted changes: {relative}")
    try:
        plan_text = plan_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StateError("execution plan must be UTF-8") from exc
    reject_unassigned_verification(plan_text)
    statuses = re.findall(r"^status: (.+)$", plan_text, flags=re.MULTILINE)
    if statuses[:1] != ["in_progress"]:
        raise StateError("parent-direct preparation requires an in_progress active plan")
    modes = re.findall(r"^implementation_mode:(.*)$", plan_text, flags=re.MULTILINE)
    if len(modes) > 1 or (modes and modes[0].strip() != "parent_direct"):
        raise StateError("plan implementation_mode does not match the execution mode")
    invariants = re.findall(r"^primary_invariant: (.+)$", plan_text, flags=re.MULTILINE)
    if len(invariants) != 1 or not invariants[0].strip():
        raise StateError("execution plan must declare exactly one nonblank primary_invariant")
    return {
        "path": relative,
        "plan_digest": digest(plan_bytes),
        "primary_invariant_digest": digest(invariants[0]),
    }


def verify_parent_direct_preparation(
    args: argparse.Namespace, plan: dict[str, str]
) -> dict[str, Any]:
    """Report readiness only after the existing readers accept every record."""

    lifecycle = Path(args.lifecycle_state)
    if lifecycle.exists() or lifecycle.is_symlink():
        raise StateError("candidate lifecycle state destination became occupied")
    state = read_state(Path(args.state))
    reviewer = read_reviewer_registry(Path(args.reviewer_registry))
    continuation = read_continuation_registry(Path(args.continuation_registry))
    expected = {
        "run_id": args.run_id,
        "plan_path": plan["path"],
        "plan_digest": plan["plan_digest"],
        "source_head": args.source_head,
        "primary_invariant_digest": plan["primary_invariant_digest"],
        "implementation_mode": "parent_direct",
        "state": "active",
        "candidate_lifecycle_identity_digest": lifecycle_identity_digest(
            args.run_id, Path(args.lifecycle_state)
        ),
    }
    for key, value in expected.items():
        if state[key] != value:
            raise StateError(f"prepared execution state has an unexpected {key}")
    if state["events"] and any(
        event["event_type"] != "execution_epoch_started" for event in state["events"]
    ):
        raise StateError("prepared execution state must hold no execution event yet")
    epochs = [
        event["execution_epoch"]
        for event in state["events"]
        if event["event_type"] == "execution_epoch_started"
    ]
    if len(epochs) != 1 or epochs[0]["epoch"] != 0:
        raise StateError("prepared execution state must hold exactly one epoch-zero record")
    if epochs[0]["continuation_registry_identity_digest"] != continuation["identity_digest"]:
        raise StateError(
            "prepared epoch zero is not bound to the prepared continuation registry"
        )
    if reviewer["events"] or reviewer["header"]["path_digest"] != reviewer_registry_path_digest(
        Path(args.reviewer_registry)
    ):
        raise StateError(
            "prepared reviewer session registry is not a fresh registry at its own path"
        )
    if continuation["events"] or continuation["header"][
        "path_digest"
    ] != continuation_registry_path_digest(Path(args.continuation_registry)):
        raise StateError(
            "prepared continuation registry is not a fresh registry at its own path"
        )
    return {
        "schema_version": PARENT_DIRECT_PREPARATION_SCHEMA_VERSION,
        "record_type": "parent_direct_execution_preparation",
        "ready": True,
        "run_id": args.run_id,
        "plan_path": plan["path"],
        "plan_digest": plan["plan_digest"],
        "source_head": args.source_head,
        "primary_invariant_digest": plan["primary_invariant_digest"],
        "implementation_mode": "parent_direct",
        "execution_genesis_digest": state["genesis_digest"],
        "execution_epoch": 0,
        "cumulative_review_limit": epochs[0]["cumulative_review_limit"],
        "reviewer_registry_id": reviewer["header"]["registry_id"],
        "reviewer_registry_path_digest": reviewer["header"]["path_digest"],
        "continuation_registry_identity_digest": continuation["identity_digest"],
        "created_records": [
            str(Path(args.reviewer_registry).absolute()),
            str(Path(args.continuation_registry).absolute()),
            str(Path(args.state).absolute()),
        ],
        "grants_authority": False,
        "establishes_global_run_uniqueness": False,
    }


def emit_preparation_report(report: dict[str, Any]) -> None:
    print(json.dumps(report, indent=2, sort_keys=True))


def retained_preparation_records(args: argparse.Namespace) -> list[str]:
    """Name every record that is present now, in creation order.

    A constructor can publish its file and then fail while flushing metadata,
    so a list built from returned calls can understate what survived. Probing
    the destinations reports what a parent actually has to deal with.
    """

    retained: list[str] = []
    for name in ("reviewer_registry", "continuation_registry", "state"):
        path = Path(getattr(args, name))
        try:
            present = path.exists() or path.is_symlink()
        except OSError:
            present = True
        if present:
            retained.append(str(path.absolute()))
    return retained


def claim_group_member_ledger(args: argparse.Namespace) -> dict[str, Any] | None:
    """Claim the one execution ledger a parent-direct group member may own.

    An ungrouped plan is unaffected. A registered member claims once, before
    any ledger record exists, so a retained partial setup refuses a second
    initialization and no new run name, session or checkout replenishes a
    member budget.
    """

    module = load_parallel_plan_module()
    root = repository_root()
    try:
        enrolment = module.session_enrolment(root, args.plan)
    except module.GroupError as exc:
        raise StateError(str(exc)) from exc
    if enrolment is None:
        return None
    group_state = getattr(args, "group_state", None)
    if group_state is None:
        raise StateError(
            f"{args.plan} is a parent-direct session group member; its preparation "
            "requires the live session group state that records its one-use "
            "execution ledger claim"
        )
    try:
        return module.claim_member_ledger(
            root,
            Path(group_state),
            args.plan,
            run_id=args.run_id,
            state_path=Path(args.state),
            lifecycle_path=Path(args.lifecycle_state),
            session_id=getattr(args, "session_id", None),
        )
    except module.GroupError as exc:
        raise StateError(str(exc)) from exc


def require_group_member_ledger_binding(args: argparse.Namespace) -> None:
    """Admit a fresh member ledger only where its one-use claim already names it.

    An ungrouped plan is unaffected. A registered parent-direct member reaches
    this path through every fresh initialization, so the claim taken during
    preparation is the only ledger it can ever own.
    """

    module = load_parallel_plan_module()
    root = repository_root()
    try:
        enrolment = module.session_enrolment(root, args.plan)
    except module.GroupError as exc:
        raise StateError(str(exc)) from exc
    if enrolment is None:
        return
    group_state = getattr(args, "group_state", None)
    if group_state is None:
        raise StateError(
            f"{args.plan} is a parent-direct session group member; initializing its "
            "execution ledger requires the live session group state that records "
            "its one-use ledger claim"
        )
    try:
        module.require_member_ledger_binding(
            root,
            Path(group_state),
            args.plan,
            run_id=args.run_id,
            state_path=Path(args.state),
            lifecycle_path=Path(args.lifecycle_state),
        )
    except module.GroupError as exc:
        raise StateError(str(exc)) from exc


def prepare_parent_direct_execution(args: argparse.Namespace) -> None:
    """Compose fresh epoch-zero parent-direct setup into one refusable operation.

    This replaces three separate fresh-start calls. It reduces the chance of an
    omitted record; it grants no implementation, review, continuation or
    publication authority, and it satisfies no later review or completion
    evidence.

    Freshness is checked per destination, exactly as the three calls it
    composes check it. Like those calls, it establishes no global uniqueness
    for a plan or run identity, so choosing unused destinations for a plan
    that already has a ledger remains as possible, and as prohibited, as it
    was before. The report states this rather than implying otherwise.
    """

    if not ID_RE.fullmatch(args.run_id):
        raise StateError("run id is invalid")
    destinations = preparation_destinations(args)
    require_free_preparation_destinations(destinations)
    plan = require_committed_active_plan(args.plan, args.source_head)
    ledger_claim = claim_group_member_ledger(args)
    created: list[str] = []
    try:
        initialize_reviewer_registry(
            argparse.Namespace(output=args.reviewer_registry)
        )
        created.append(str(Path(args.reviewer_registry).absolute()))
        initialize_continuation_registry(
            argparse.Namespace(output=args.continuation_registry)
        )
        created.append(str(Path(args.continuation_registry).absolute()))
        init_state(
            argparse.Namespace(
                state=args.state,
                run_id=args.run_id,
                plan=plan["path"],
                group_permit=None,
                group_state=getattr(args, "group_state", None),
                plan_digest=plan["plan_digest"],
                source_head=args.source_head,
                primary_invariant_digest=plan["primary_invariant_digest"],
                lifecycle_state=args.lifecycle_state,
                predecessor_state=None,
                predecessor_checkpoint=None,
                root_session_manifest=None,
                reviewer_registry=None,
                implementation_mode="parent_direct",
                require_adversarial_preflight=True,
                continuation_registry=args.continuation_registry,
            )
        )
        created.append(str(Path(args.state).absolute()))
        report = verify_parent_direct_preparation(args, plan)
        report["group_member_ledger_claim"] = ledger_claim
    except (OSError, UnicodeError, StateError) as exc:
        retained = retained_preparation_records(args)
        emit_preparation_report(
            {
                "schema_version": PARENT_DIRECT_PREPARATION_SCHEMA_VERSION,
                "record_type": "parent_direct_execution_preparation",
                "ready": False,
                "run_id": args.run_id,
                "created_records": created,
                "retained_records": retained,
                "failure": str(exc),
            }
        )
        raise StateError(
            "parent-direct preparation stopped and retained "
            f"{len(retained)} created record(s): {exc}"
        ) from exc
    emit_preparation_report(report)


def read_private_json(path: Path, label: str) -> tuple[dict[str, Any], str]:
    require_outside_repository(path, label)
    reject_symlink_ancestors(path, include_target=True)
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise StateError(f"{label} must be a single-link mode-0600 regular file")
        data = os.read(descriptor, MAX_BYTES + 1)
    finally:
        os.close(descriptor)
    if len(data) > MAX_BYTES:
        raise StateError(f"{label} exceeds size limit")
    try:
        value = json.loads(data)
    except ValueError as exc:
        raise StateError(f"{label} is invalid JSON") from exc
    if not isinstance(value, dict):
        raise StateError(f"{label} must be an object")
    return value, digest(data)


def validate_continuation_authorization(
    value: dict[str, Any],
    *,
    predecessor: dict[str, Any],
    predecessor_state_digest: str,
    child_run_id: str,
    child_state_path_digest: str,
    continuation_registry_identity_digest: str,
) -> dict[str, Any]:
    if set(value) != CONTINUATION_AUTHORIZATION_KEYS:
        raise StateError("continuation authorization has an invalid exact shape")
    if value["schema_version"] != CONTINUATION_AUTHORIZATION_SCHEMA_VERSION:
        raise StateError("continuation authorization has an unsupported schema version")
    current_epoch = execution_epoch(predecessor)
    prior_epoch = current_epoch["epoch"] if current_epoch else 0
    expected = {
        "plan_path": predecessor["plan_path"],
        "plan_digest": predecessor["plan_digest"],
        "source_head": predecessor["source_head"],
        "primary_invariant_digest": predecessor["primary_invariant_digest"],
        "implementation_mode": predecessor["implementation_mode"],
        "predecessor_state_digest": predecessor_state_digest,
        "predecessor_run_id": predecessor["run_id"],
        "predecessor_event_chain_digest": predecessor["event_chain_digest"],
        "next_epoch": prior_epoch + 1,
        "child_run_id": child_run_id,
        "child_state_path_digest": child_state_path_digest,
        "continuation_registry_identity_digest": (
            continuation_registry_identity_digest
        ),
        "cumulative_review_limit": MAX_CUMULATIVE_REVIEWS,
    }
    if any(value.get(key) != expected_value for key, expected_value in expected.items()):
        raise StateError("continuation authorization differs from the stopped execution")
    authorization = value["owner_authorization"]
    if (
        not isinstance(authorization, str)
        or not authorization.strip()
        or len(authorization.encode("utf-8")) > 400
        or authorization.strip().lower() in {"todo", "tbd", "placeholder"}
    ):
        raise StateError("owner continuation authorization is not bounded")
    return value


def continuation_authorization_input(
    path: Path, proposed: dict[str, Any] | None,
) -> tuple[dict[str, Any], str]:
    if proposed is None:
        return read_private_json(path, "continuation authorization")
    return proposed, digest(canonical_registry_record(proposed))


STANDING_BINDINGS = (
    "plan_path", "plan_digest", "source_head", "primary_invariant_digest",
    "implementation_mode",
)
STANDING_KEYS = {
    "schema_version", "record_type", *STANDING_BINDINGS, "owner_authorization",
    "epoch_zero_genesis_digest", "epoch_zero_state_path_digest",
    "continuation_registry_identity_digest", "path_digest",
}


def standing_paths(paths: list[Path]) -> None:
    """Reject aliases, links and lock collisions before any record effect."""
    canonical = []
    for path in paths:
        reject_symlink_ancestors(path, include_target=True)
        target = path.resolve()
        require_outside_repository(target, "standing authorization input or output")
        for candidate in (target, target.with_name(target.name + ".lock")):
            reject_symlink_ancestors(candidate, include_target=True)
            if candidate.exists():
                metadata = candidate.lstat()
                if (
                    not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                    or stat.S_IMODE(metadata.st_mode) != 0o600
                ):
                    raise StateError("standing paths must be single-link mode-0600 files")
        canonical.append(target)
    locks = {path.with_name(path.name + ".lock") for path in canonical}
    if len(set(canonical)) != len(canonical) or set(canonical) & locks:
        raise StateError("standing authorization paths alias an input or lock")


# The same placeholder vocabulary plan authoring, planlib admission and the
# root checker refuse, so no path admits a placeholder as the owner's words.
STANDING_PLACEHOLDER_VALUES = frozenset({
    "-", "?", "n/a", "na", "none", "pending", "placeholder",
    "t.b.d.", "tbd", "todo", "unknown", "xxx",
})


def bounded_owner_quotation(value: Any) -> None:
    normalized = value.strip().lower() if isinstance(value, str) else ""
    if (
        not normalized
        or len(value.encode("utf-8")) > 400
        or normalized in STANDING_PLACEHOLDER_VALUES
        or normalized.strip(" .") in STANDING_PLACEHOLDER_VALUES
    ):
        raise StateError("standing owner authorization is not bounded")


STANDING_PLAN_FIELD = "standing_continuation_authorization"


def plan_standing_quotation(plan_text: str) -> str | None:
    """Return the owner's verbatim words a plan records as its standing authorization.

    Absence keeps the explicit --owner-authorization path. Keys are recognized
    exactly as the restructuring and plan-library parsers recognize them: an
    unindented line whose text before the first colon strips to the key, in
    the leading manifest that ends at the first `## ` heading. The field is
    then admitted only in its canonical spelling, once, and as one bounded
    single-line value; a body occurrence, a noncanonical spelling, a
    duplicate, or a blank, placeholder, padded, over-400-byte or not strictly
    single-line value refuses rather than being normalized.
    """
    in_manifest = True
    found: list[str] = []
    for line in plan_text.splitlines(keepends=True):
        bare = line.rstrip()
        if bare.startswith("## "):
            in_manifest = False
        if bare.startswith(" ") or ":" not in bare:
            continue
        if bare.split(":", 1)[0].strip() != STANDING_PLAN_FIELD:
            continue
        if not in_manifest:
            raise StateError(
                f"plan declares {STANDING_PLAN_FIELD} outside its leading manifest"
            )
        if not line.startswith(STANDING_PLAN_FIELD + ":"):
            raise StateError(f"plan spells {STANDING_PLAN_FIELD} noncanonically")
        found.append(line)
    if not found:
        return None
    if len(found) != 1:
        raise StateError(f"plan declares {STANDING_PLAN_FIELD} more than once")
    line = found[0][:-1] if found[0].endswith("\n") else found[0]
    raw = line[len(STANDING_PLAN_FIELD) + 1:]
    value = raw[1:] if raw.startswith(" ") else ""
    if (
        value != value.strip()
        or (value and value.splitlines() != [value])
        or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value)
    ):
        raise StateError(f"plan {STANDING_PLAN_FIELD} is not one bounded single-line value")
    bounded_owner_quotation(value)
    return value


def execution_plan_standing(state: dict[str, Any]) -> str | None:
    """Return the standing words of the exact committed plan the ledger binds.

    Only the source-head blob whose digest is the ledger plan digest may supply
    the quotation. A ledger bound to other plan bytes keeps the explicit path
    only while neither those bytes nor the source-head blob declares the field,
    so neither an uncommitted addition nor an uncommitted deletion counts.
    """
    root = repository_root()
    committed = subprocess.run(
        ["git", "cat-file", "blob", f"{state['source_head']}:{state['plan_path']}"],
        check=False, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=sanitized_git_environment(),
    )
    committed_bytes = committed.stdout if committed.returncode == 0 else None
    try:
        if committed_bytes is not None and digest(committed_bytes) == state["plan_digest"]:
            return plan_standing_quotation(committed_bytes.decode("utf-8"))
        plan = root / state["plan_path"]
        reject_symlink_ancestors(plan, include_target=True)
        try:
            working = plan.read_bytes()
        except OSError as exc:
            raise StateError("execution plan is unavailable") from exc
        if digest(working) != state["plan_digest"]:
            raise StateError("execution plan bytes matching the ledger plan digest are unavailable")
        declarations = [plan_standing_quotation(working.decode("utf-8"))]
        if committed_bytes is not None:
            declarations.append(plan_standing_quotation(committed_bytes.decode("utf-8")))
    except UnicodeDecodeError as exc:
        raise StateError("execution plan must be UTF-8") from exc
    if any(declaration is not None for declaration in declarations):
        raise StateError(
            f"plan {STANDING_PLAN_FIELD} must be committed at the ledger source head "
            "and bound by the ledger plan digest"
        )
    return None


def require_plan_standing_registration(state: dict[str, Any]) -> None:
    """Refuse an epoch-zero review before a plan-declared standing record exists."""
    epoch = execution_epoch(state)
    if epoch is None or epoch["epoch"] != 0 or any(
        event["event_type"] == "standing_authorization_recorded"
        for event in state["events"]
    ):
        return
    if execution_plan_standing(state) is not None:
        raise StateError(
            f"the plan declares {STANDING_PLAN_FIELD}; register it with "
            "standing-authorization before the first formal review"
        )


def register_standing_authorization(args: argparse.Namespace) -> None:
    path, output = Path(args.state), Path(args.output)
    registry_path = Path(args.continuation_registry)
    standing_paths([path, output, registry_path])
    with with_lock(path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        state = read_state(path)
        epoch = execution_epoch(state)
        if (
            state["run_id"] != args.run_id or state["plan_path"] != args.plan
            or state["state"] != "active" or epoch is None or epoch["epoch"] != 0
            or any(event["event_type"] in {
                "parent_review", "standing_authorization_recorded",
            } for event in state["events"])
        ):
            raise StateError("standing authorization requires the exact unreviewed epoch-zero run")
        require_repository_baseline(state)
        declared = execution_plan_standing(state)
        if declared is None:
            if args.owner_authorization is None:
                raise StateError(
                    f"the plan declares no {STANDING_PLAN_FIELD}; "
                    "supply --owner-authorization"
                )
            quotation = args.owner_authorization
        elif args.owner_authorization not in (None, declared):
            raise StateError(
                f"--owner-authorization differs from the plan's {STANDING_PLAN_FIELD}"
            )
        else:
            quotation = declared
        bounded_owner_quotation(quotation)
        if output.exists():
            raise StateError("standing authorization output already exists")
        with with_lock(registry_path) as registry_lock:
            fcntl.flock(registry_lock.fileno(), fcntl.LOCK_EX)
            registry = read_continuation_registry(registry_path)
            if registry["identity_digest"] != epoch["continuation_registry_identity_digest"]:
                raise StateError("standing authorization registry differs from epoch zero")
            record = {
                "schema_version": 1, "record_type": "standing_continuation_authorization",
                **{key: state[key] for key in STANDING_BINDINGS},
                "owner_authorization": quotation,
                "epoch_zero_genesis_digest": state["genesis_digest"],
                "epoch_zero_state_path_digest": continuation_state_path_digest(path),
                "continuation_registry_identity_digest": registry["identity_digest"],
                "path_digest": continuation_state_path_digest(output),
            }
            data = canonical_registry_record(record)
            event = empty_execution_event(
                state, event_id="standing-authorization",
                event_type="standing_authorization_recorded",
            )
            event["invariant_digests"] = [digest(data)]
            event["event_digest"] = canonical_digest(event)
            state["events"].append(event)
            state["event_chain_digest"] = event["event_digest"]
            state["last_monotonic_ns"] = event["monotonic_ns"]
            validate_state(state)
            # Consume registration before publishing the record. An interrupted
            # publication stays consumed rather than allowing another quotation.
            atomic_write(path, state)
            atomic_write_private_bytes(output, data, create_new=True)


def read_standing_authorization(
    path: Path, origin_path: Path, registry_path: Path,
) -> tuple[dict[str, Any], str, dict[str, Any]]:
    standing, standing_digest = read_private_json(path, "standing authorization")
    origin = read_state(origin_path)
    epoch = execution_epoch(origin)
    if (
        set(standing) != STANDING_KEYS
        or type(standing["schema_version"]) is not int or standing["schema_version"] != 1
        or standing["record_type"] != "standing_continuation_authorization"
        or epoch is None or epoch["epoch"] != 0
        or any(standing[key] != origin[key] for key in STANDING_BINDINGS)
        or standing["epoch_zero_genesis_digest"] != origin["genesis_digest"]
        or standing["epoch_zero_state_path_digest"] != continuation_state_path_digest(origin_path)
        or standing["path_digest"] != continuation_state_path_digest(path)
        or standing["continuation_registry_identity_digest"]
        != epoch["continuation_registry_identity_digest"]
        or read_continuation_registry(registry_path)["identity_digest"]
        != standing["continuation_registry_identity_digest"]
    ):
        raise StateError("standing authorization differs from its plan, genesis or registry")
    bounded_owner_quotation(standing["owner_authorization"])
    registered = [
        event for event in origin["events"]
        if event["event_type"] == "standing_authorization_recorded"
    ]
    if len(registered) != 1 or registered[0]["invariant_digests"] != [standing_digest]:
        raise StateError("standing authorization lacks its original pre-review registration")
    return standing, standing_digest, origin


def standing_derivation(args: argparse.Namespace, *, verify: bool) -> None:
    standing_path, origin_path = Path(args.standing_authorization), Path(args.epoch_zero_state)
    predecessor_path, registry_path = Path(args.predecessor_state), Path(args.continuation_registry)
    authorization_path, receipt_path = Path(args.authorization), Path(args.receipt)
    paths = [standing_path, origin_path, registry_path, authorization_path, receipt_path]
    if predecessor_path != origin_path:
        paths.append(predecessor_path)
    paths.extend([Path(args.state), Path(args.lifecycle_state)])
    if args.epoch_one_state:
        paths.append(Path(args.epoch_one_state))
    if args.reviewer_registry:
        paths.append(Path(args.reviewer_registry))
    standing_paths(paths)
    standing, standing_digest, origin = read_standing_authorization(
        standing_path, origin_path, registry_path,
    )
    predecessor, predecessor_digest = read_state_with_digest(
        predecessor_path, require_canonical=True,
    )
    epoch = execution_epoch(predecessor)
    if (
        epoch is None or epoch["epoch"] not in (0, 1, 2)
        or any(predecessor[key] != origin[key] for key in (
            "plan_path", "plan_digest", "primary_invariant_digest", "implementation_mode",
        ))
        or args.plan != origin["plan_path"]
        or (epoch["epoch"] == 0 and predecessor != origin)
    ):
        raise StateError("standing authorization permits only this plan's continuations through epoch three")
    next_epoch = epoch["epoch"] + 1
    if (
        predecessor["state"] != "descope_pending"
        or predecessor["descope_pending_reason_codes"] != ["parent_remediation_budget_exhausted"]
        or predecessor["open_attempt_id"]
        or (next_epoch == 1 and args.source_head != predecessor["source_head"])
    ):
        raise StateError("standing authorization requires the exact stopped predecessor and source")
    if next_epoch > 1 and not args.reviewer_registry:
        raise StateError("standing terminal derivation requires the reviewer registry")
    if next_epoch == 3 and not args.epoch_one_state:
        raise StateError("standing fourth-review derivation requires epoch one")
    chain = [(origin_path, origin)]
    if next_epoch == 3:
        middle_path = Path(args.epoch_one_state)
        chain.append((middle_path, read_state(middle_path)))
    if next_epoch > 1:
        chain.append((predecessor_path, predecessor))
    registry = read_continuation_registry(registry_path)
    for index, ((older_path, older), (newer_path, newer)) in enumerate(
        zip(chain, chain[1:]), start=1,
    ):
        newer_epoch = execution_epoch(newer)
        older_digest = read_state_with_digest(older_path, require_canonical=True)[1]
        if (
            newer_epoch is None or newer_epoch["epoch"] != index
            or newer_epoch["predecessor_state_digest"] != older_digest
            or newer_epoch["predecessor_run_id"] != older["run_id"]
            or newer_epoch["predecessor_event_chain_digest"] != older["event_chain_digest"]
            or newer_epoch["continuation_registry_identity_digest"] != registry["identity_digest"]
            or not any(
                event["event_digest"] == newer_epoch["continuation_registry_event_digest"]
                and event["predecessor_genesis_digest"] == older["genesis_digest"]
                and event["predecessor_state_digest"] == older_digest
                and event["predecessor_event_chain_digest"] == older["event_chain_digest"]
                and event["child_genesis_digest"] == newer["genesis_digest"]
                and event["child_run_id"] == newer["run_id"]
                and event["child_state_path_digest"] == continuation_state_path_digest(newer_path)
                and event["authorization_digest"] == newer_epoch["owner_authorization_digest"]
                for event in registry["events"]
            )
        ):
            raise StateError("standing authorization does not bind this continuation history")
    authorization = {
        "schema_version": next_epoch,
        **{key: predecessor[key] for key in STANDING_BINDINGS},
        "source_head": args.source_head,
        "predecessor_state_digest": predecessor_digest,
        "predecessor_run_id": predecessor["run_id"],
        "predecessor_event_chain_digest": predecessor["event_chain_digest"],
        "next_epoch": next_epoch, "child_run_id": args.run_id,
        "child_state_path_digest": continuation_state_path_digest(Path(args.state)),
        "continuation_registry_identity_digest": standing["continuation_registry_identity_digest"],
        "cumulative_review_limit": MAX_CUMULATIVE_REVIEWS,
        "owner_authorization": standing["owner_authorization"],
    }
    if next_epoch > 1:
        authorization["predecessor_source_head"] = predecessor["source_head"]
        authorization["reviewer_registry"] = reviewer_registry_reference(
            snapshot_reviewer_registry(Path(args.reviewer_registry))
        )
    if verify:
        actual, authorization_digest = read_private_json(authorization_path, "derived authorization")
        # A registry may grow after derivation; its bound prefix stays valid.
        if next_epoch > 1:
            validate_reviewer_registry_reference(
                actual.get("reviewer_registry"),
                snapshot_reviewer_registry(Path(args.reviewer_registry)), exact=False,
            )
            authorization["reviewer_registry"] = actual["reviewer_registry"]
        if canonical_registry_record(actual) != canonical_registry_record(authorization):
            raise StateError("derived authorization differs from its standing record or stopped ledger")
    else:
        if authorization_path.exists() or receipt_path.exists():
            raise StateError("standing derivation output already exists")
        continuation_args = argparse.Namespace(
            **vars(args), implementation_mode=predecessor["implementation_mode"],
            final_continuation=next_epoch > 1, fourth_review_continuation=next_epoch == 3,
            owner_resolution=False,
        )
        handler = continue_final_state if next_epoch > 1 else continue_state
        handler(continuation_args, proposed_authorization=authorization)
        authorization_digest = digest(canonical_registry_record(authorization))
    receipt = {
        "schema_version": 1, "record_type": "standing_continuation_derivation",
        "standing_record_digest": standing_digest,
        "authorization_digest": authorization_digest,
        "plan_digest": origin["plan_digest"],
        "epoch_zero_genesis_digest": origin["genesis_digest"],
        "predecessor_genesis_digest": predecessor["genesis_digest"],
        "predecessor_state_digest": predecessor_digest, "next_epoch": next_epoch,
    }
    if verify:
        actual_receipt, _ = read_private_json(receipt_path, "standing derivation receipt")
        if canonical_registry_record(actual_receipt) != canonical_registry_record(receipt):
            raise StateError("standing derivation receipt differs from its authorization or ledger")
    else:
        # Publish evidence first: a partial derivation must grant no authority.
        atomic_write_private_bytes(receipt_path, canonical_registry_record(receipt), create_new=True)
        atomic_write_private_bytes(
            authorization_path, canonical_registry_record(authorization), create_new=True,
        )


def derive_standing_authorization(args: argparse.Namespace) -> None:
    standing_derivation(args, verify=False)


def verify_standing_authorization(args: argparse.Namespace) -> None:
    standing_derivation(args, verify=True)


def continue_final_state(
    args: argparse.Namespace, *, proposed_authorization: dict[str, Any] | None = None,
) -> None:
    path = Path(args.state)
    references = (
        args.predecessor_state, args.epoch_zero_state, args.lifecycle_state,
        args.authorization, args.continuation_registry, args.reviewer_registry,
    )
    if getattr(args, "fourth_review_continuation", False):
        references += (args.epoch_one_state,)
    if getattr(args, "owner_resolution", False):
        references += (args.epoch_one_state, args.epoch_two_state, args.finding_evidence)
    canonical_paths = []
    for raw in (args.state, *references):
        candidate = Path(raw)
        require_plain_path_components(candidate, "final continuation path")
        reject_symlink_ancestors(candidate, include_target=True)
        canonical = candidate.resolve()
        require_outside_repository(canonical, "final continuation path")
        if not canonical.name:
            raise StateError("final continuation path must name a regular file")
        if canonical.exists():
            metadata = canonical.lstat()
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise StateError("final continuation path must name a single-link regular file")
        canonical_paths.append(canonical)
    if len(set(canonical_paths)) != len(canonical_paths):
        raise StateError("final continuation path aliases an input")
    lock_paths = [
        candidate.with_name(candidate.name + ".lock") for candidate in canonical_paths
    ]
    for lock_path in lock_paths:
        reject_symlink_ancestors(lock_path, include_target=True)
        if lock_path.exists():
            metadata = lock_path.lstat()
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise StateError("final continuation lock path must name a single-link regular file")
    if set(canonical_paths) & set(lock_paths):
        raise StateError("final continuation input aliases a lock path")
    require_group_execution_permit(args.plan, "execution", args)
    with with_lock(path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        continue_state(args, proposed_authorization=proposed_authorization)


def bind_continuation_registry_event(state: dict[str, Any], event_digest: str) -> None:
    event = state["events"][0]
    event["execution_epoch"]["continuation_registry_event_digest"] = event_digest
    event["event_digest"] = canonical_digest(
        {key: event[key] for key in event if key != "event_digest"}
    )
    state["event_chain_digest"] = event["event_digest"]
    validate_state(state)


def publish_continuation_state(path: Path, state: dict[str, Any], *, create_new: bool) -> None:
    if path.exists() or path.is_symlink():
        if read_state(path) == state:
            return
        raise StateError("continuation execution state already exists")
    atomic_write(path, state, create_new=create_new)


def continue_state(
    args: argparse.Namespace, *, proposed_authorization: dict[str, Any] | None = None,
) -> None:
    path = Path(args.state)
    predecessor_path = Path(args.predecessor_state)
    lifecycle_path = Path(args.lifecycle_state)
    authorization_path = Path(args.authorization)
    registry_path = Path(args.continuation_registry)
    final = getattr(args, "final_continuation", False)
    fourth = getattr(args, "fourth_review_continuation", False)
    resolution = getattr(args, "owner_resolution", False)
    if resolution:
        final = True
        fourth = False
    for external, label in (
        (path, "execution state"),
        (predecessor_path, "predecessor execution state"),
        (lifecycle_path, "candidate lifecycle state"),
        (authorization_path, "continuation authorization"),
        (registry_path, "continuation registry"),
    ):
        require_outside_repository(external, label)
    if final:
        require_outside_repository(Path(args.epoch_zero_state), "epoch-zero execution state")
        require_outside_repository(Path(args.reviewer_registry), "reviewer registry")
        if fourth:
            require_outside_repository(Path(args.epoch_one_state), "epoch-one execution state")
        if resolution:
            require_outside_repository(Path(args.epoch_one_state), "epoch-one execution state")
            require_outside_repository(Path(args.epoch_two_state), "epoch-two execution state")
            require_outside_repository(
                Path(args.finding_evidence), "owner-resolution finding evidence"
            )
    require_group_execution_permit(args.plan, "execution", args)
    if final and load_parallel_plan_module().enrolled_member(repository_root(), args.plan):
        raise StateError("final continuation requires an ungrouped plan")
    if not ID_RE.fullmatch(args.run_id):
        raise StateError("invalid run_id")
    with with_lock(predecessor_path) as predecessor_lock:
        fcntl.flock(predecessor_lock.fileno(), fcntl.LOCK_EX)
        predecessor, predecessor_digest = read_state_with_digest(
            predecessor_path, require_canonical=True
        )
        if (
            predecessor["state"] != "descope_pending"
            or predecessor["descope_pending_reason_codes"]
            != ["parent_remediation_budget_exhausted"]
            or predecessor["open_attempt_id"]
        ):
            raise StateError(
                "continuation requires a closed parent-review budget exhaustion"
            )
        prior_epoch = execution_epoch(predecessor)
        if prior_epoch is None:
            raise StateError(
                "legacy execution ledger is not eligible for same-plan continuation"
            )
        if not final and prior_epoch["epoch"] >= MAX_CONTINUATION_EPOCH:
            raise StateError("same-plan continuation epoch limit is exhausted")
        prior_review_count = formal_review_count(predecessor)
        if not 1 <= prior_review_count <= INDEPENDENT_REVIEW_LIMIT:
            raise StateError(
                "continuation requires exactly one or two prior formal reviews"
            )
        final_reference = None
        if final:
            if resolution:
                expected_schema = MAX_CUMULATIVE_REVIEWS - 1
                expected_predecessor_reviews = MAX_CUMULATIVE_REVIEWS - 1
            elif fourth:
                expected_schema = 2
                expected_predecessor_reviews = 2
            else:
                expected_schema = 1
                expected_predecessor_reviews = None
            if (
                prior_epoch["schema_version"] != expected_schema
                or prior_epoch["epoch"] != expected_schema
                or predecessor["implementation_mode"] != "parent_direct"
                or args.implementation_mode != "parent_direct"
                or prior_review_count != 1
                or (
                    expected_predecessor_reviews is not None
                    and prior_epoch["predecessor_review_count"] != expected_predecessor_reviews
                )
                or (
                    expected_predecessor_reviews is None
                    and not 1 <= prior_epoch["predecessor_review_count"] <= INDEPENDENT_REVIEW_LIMIT
                )
            ):
                raise StateError(
                    "owner resolution requires epoch three with exactly four prior reviews"
                    if resolution else
                    "fourth-review continuation requires epoch two with exactly three prior reviews"
                    if fourth else
                    "final continuation requires epoch one with one local review "
                    "and one or two original reviews"
                )
            authorization, authorization_digest = continuation_authorization_input(
                authorization_path, proposed_authorization
            )
            origin, origin_digest = read_state_with_digest(
                Path(args.epoch_zero_state), require_canonical=True
            )
            if resolution:
                chain_specs = [
                    (Path(args.epoch_one_state), 1, 1, 1),
                    (Path(args.epoch_two_state), 2, 2, 2),
                ]
            elif fourth:
                chain_specs = [(Path(args.epoch_one_state), 1, 1, 1)]
            else:
                chain_specs = []
            history = []
            edges = []
            successor_state = predecessor
            successor_epoch = prior_epoch
            successor_path = predecessor_path
            for middle_path, middle_schema, middle_index, middle_reviews in reversed(chain_specs):
                middle, middle_digest = read_state_with_digest(
                    middle_path, require_canonical=True
                )
                middle_epoch = execution_epoch(middle)
                if (
                    middle_epoch is None
                    or middle_epoch["schema_version"] != middle_schema
                    or middle_epoch["epoch"] != middle_index
                    or middle_epoch["predecessor_review_count"] != middle_reviews
                    or formal_review_count(middle) != 1
                    or middle["state"] != "descope_pending"
                    or middle["descope_pending_reason_codes"]
                    != ["parent_remediation_budget_exhausted"]
                    or middle["open_attempt_id"]
                    or middle_digest != successor_epoch["predecessor_state_digest"]
                    or middle["run_id"] != successor_epoch["predecessor_run_id"]
                    or middle["event_chain_digest"]
                    != successor_epoch["predecessor_event_chain_digest"]
                    or middle["source_head"] != successor_epoch["predecessor_source_head"]
                    or any(middle[key] != predecessor[key] for key in (
                        "plan_path", "plan_digest", "primary_invariant_digest", "implementation_mode",
                    ))
                ):
                    raise StateError(
                        "owner resolution differs from its bound stopped epoch history"
                        if resolution else
                        "fourth-review continuation differs from the bound epoch-one ledger"
                    )
                history.insert(0, middle)
                edges.insert(0, (middle, middle_digest, successor_state, successor_path))
                successor_state = middle
                successor_epoch = middle_epoch
                successor_path = middle_path
            origin_successor = successor_state
            origin_successor_epoch = successor_epoch
            history.insert(0, origin)
            edges.insert(0, (origin, origin_digest, origin_successor, successor_path))
            if (
                origin_digest != origin_successor_epoch["predecessor_state_digest"]
                or origin["run_id"] != origin_successor_epoch["predecessor_run_id"]
                or origin["event_chain_digest"] != origin_successor_epoch["predecessor_event_chain_digest"]
                or execution_epoch(origin) is None
                or execution_epoch(origin)["epoch"] != 0
                or formal_review_count(origin) != origin_successor_epoch["predecessor_review_count"]
                or any(origin[key] != origin_successor[key] for key in (
                    "plan_path", "plan_digest", "source_head",
                    "primary_invariant_digest", "implementation_mode",
                ))
            ):
                raise StateError("final continuation origin differs from the bound epoch-zero ledger")
            if (fourth or resolution) and (
                origin["state"] != "descope_pending"
                or origin["descope_pending_reason_codes"] != ["parent_remediation_budget_exhausted"]
                or origin["open_attempt_id"]
            ):
                raise StateError(
                    "owner resolution requires four closed stopped histories"
                    if resolution else
                    "fourth-review continuation requires three closed stopped histories"
                )
            reviewers = snapshot_reviewer_registry(Path(args.reviewer_registry))
            if fourth or resolution:
                validate_reviewer_registry_reference(
                    prior_epoch["reviewer_registry"], reviewers, exact=False
                )
            final_reference = authorization.get("reviewer_registry")
            validate_reviewer_registry_reference(final_reference, reviewers, exact=False)
            covered_admissions = reviewers["events"][:final_reference["event_count"]]
            for previous in (*history, predecessor):
                for event in previous["events"]:
                    if event["event_type"] != "parent_review" or not event["review_target_digest"]:
                        continue
                    if not any(
                        admission["execution_genesis_digest"] == previous["genesis_digest"]
                        and admission["plan_digest"] == previous["plan_digest"]
                        and admission["run_id"] == previous["run_id"]
                        and admission["event_id"] == event["event_id"]
                        and admission["review_receipt_digest"]
                        == event["independent_review_receipt_digest"]
                        for admission in covered_admissions
                    ):
                        raise StateError("final continuation registry omits a prior formal review")
            prior_review_count += prior_epoch["predecessor_review_count"]
        registry = read_continuation_registry(registry_path)
        if (
            registry["identity_digest"]
            != prior_epoch["continuation_registry_identity_digest"]
        ):
            raise StateError(
                "continuation registry differs from the predecessor execution"
            )
        if final:
            if (fourth or resolution) and any(
                execution_epoch(previous)["continuation_registry_identity_digest"]
                != registry["identity_digest"]
                for previous in history
            ):
                raise StateError("fourth-review continuation history uses a different registry")
            for older, older_digest, newer, newer_path in edges:
                newer_epoch = execution_epoch(newer)
                if newer_epoch is None or (
                    newer_epoch["continuation_registry_identity_digest"] != registry["identity_digest"]
                    or not any(
                        event["event_digest"] == newer_epoch["continuation_registry_event_digest"]
                        and event["child_genesis_digest"] == newer["genesis_digest"]
                        and event["child_run_id"] == newer["run_id"]
                        and event["child_state_path_digest"] == continuation_state_path_digest(newer_path)
                        and event["predecessor_state_digest"] == older_digest
                        and event["predecessor_genesis_digest"] == older["genesis_digest"]
                        and event["predecessor_event_chain_digest"] == older["event_chain_digest"]
                        and event["authorization_digest"] == newer_epoch["owner_authorization_digest"]
                        for event in registry["events"]
                    )
                ):
                    raise StateError("final continuation registry does not bind the prior continuation")
        if not final:
            authorization, authorization_digest = continuation_authorization_input(
                authorization_path, proposed_authorization
            )
        source_head = predecessor["source_head"]
        checked_authorization = authorization
        authorization_predecessor = predecessor
        if final:
            source_head = args.source_head
            expected_keys = CONTINUATION_AUTHORIZATION_KEYS | FINAL_CONTINUATION_FIELDS
            expected_authorization_schema = 3 if fourth else 2
            if resolution:
                expected_keys = expected_keys | OWNER_RESOLUTION_FIELDS
                expected_authorization_schema = OWNER_RESOLUTION_AUTHORIZATION_SCHEMA_VERSION
            if (
                set(authorization) != expected_keys
                or type(authorization["schema_version"]) is not int
                or authorization["schema_version"] != expected_authorization_schema
                or type(authorization["next_epoch"]) is not int
                or type(authorization["cumulative_review_limit"]) is not int
                or authorization["predecessor_source_head"] != predecessor["source_head"]
                or authorization["reviewer_registry"] != final_reference
                or not isinstance(source_head, str)
                or not re.fullmatch(r"[0-9a-f]{40}", source_head)
            ):
                raise StateError("final continuation authorization has an invalid binding")
            checked_authorization = {
                key: authorization[key] for key in CONTINUATION_AUTHORIZATION_KEYS
            }
            checked_authorization["schema_version"] = CONTINUATION_AUTHORIZATION_SCHEMA_VERSION
            authorization_predecessor = {**predecessor, "source_head": source_head}
        validate_continuation_authorization(
            checked_authorization,
            predecessor=authorization_predecessor,
            predecessor_state_digest=predecessor_digest,
            child_run_id=args.run_id,
            child_state_path_digest=continuation_state_path_digest(path),
            continuation_registry_identity_digest=registry["identity_digest"],
        )
        if args.plan != predecessor["plan_path"]:
            raise StateError("continuation plan path differs from the stopped execution")
        if args.implementation_mode != predecessor["implementation_mode"]:
            raise StateError("continuation implementation mode differs from the stopped execution")
        plan = Path(args.plan)
        plan_bytes = plan.read_bytes()
        if digest(plan_bytes) != predecessor["plan_digest"]:
            raise StateError("continuation plan digest differs from the stopped execution")
        if current_head(repository_root()) != source_head:
            raise StateError("continuation source HEAD differs from the stopped execution")
        if final:
            root = repository_root()
            guard = load_worktree_guard_module()
            ancestry = guard.git(
                root, "merge-base", "--is-ancestor", predecessor["source_head"], source_head,
                check=False,
            )
            if ancestry.returncode != 0:
                raise StateError("final continuation source is not a verified descendant")
            for commit in (predecessor["source_head"], source_head):
                committed = guard.git(
                    root, "cat-file", "blob", f"{commit}:{args.plan}", check=False,
                )
                if committed.returncode != 0 or committed.stdout != plan_bytes:
                    raise StateError("final continuation requires unchanged committed plan bytes")
        invariant = re.findall(
            r"^primary_invariant: (.+)$",
            plan_bytes.decode("utf-8"),
            flags=re.MULTILINE,
        )
        if (
            len(invariant) != 1
            or digest(invariant[0]) != predecessor["primary_invariant_digest"]
        ):
            raise StateError("continuation primary invariant differs from the stopped execution")
        resolution_fields: dict[str, Any] = {}
        if resolution:
            review = latest_formal_review(predecessor)
            if review is None:
                raise StateError("owner resolution requires a recorded fourth formal review")
            evidence, evidence_digest = read_private_json(
                Path(args.finding_evidence), "owner-resolution finding evidence"
            )
            if evidence_digest != authorization["finding_evidence_digest"]:
                raise StateError(
                    "owner-resolution authorization binds different finding evidence"
                )
            validate_owner_resolution_evidence(
                evidence, predecessor=predecessor, review=review
            )
            allowed_paths = validate_owner_resolution_paths(authorization["allowed_paths"])
            scope = plan_list_field({"plan_path": args.plan}, "write_scope")
            outside = [
                entry for entry in allowed_paths if not path_is_in_write_scope(entry, scope)
            ]
            if outside:
                raise StateError(
                    "owner-resolution allowed paths fall outside the plan write scope: "
                    + ", ".join(outside)
                )
            owner_resolution_diff_digest(repository_root(), source_head, allowed_paths)
            resolution_fields = {
                "finding_evidence_digest": evidence_digest,
                "allowed_paths": allowed_paths,
            }
        cloud_registry = None
        if review_mode(predecessor) == "delegated_cloud":
            if not getattr(args, "reviewer_registry", None):
                raise StateError("cloud continuation requires its bound reviewer registry")
            reviewers = snapshot_reviewer_registry(Path(args.reviewer_registry))
            require_cloud_registry_binding(predecessor, reviewers)
            cloud_registry = reviewer_registry_reference(reviewers)
        state = initial_state(
            run_id=args.run_id,
            plan_path=args.plan,
            plan_digest=predecessor["plan_digest"],
            source_head=source_head,
            invariant_digest=predecessor["primary_invariant_digest"],
            lifecycle_path=lifecycle_path,
            implementation_mode=args.implementation_mode,
            cloud_owner=predecessor.get("cloud_owner"),
            cloud_prior_usage=cloud_usage(predecessor) if review_mode(predecessor) == "delegated_cloud" else None,
            cloud_reviewer_registry=cloud_registry,
        )
        append_execution_epoch(
            state,
            {
                "schema_version": (
                    OWNER_RESOLUTION_EPOCH_SCHEMA_VERSION if resolution
                    else 3 if fourth else 2 if final else 1
                ),
                "epoch": (
                    OWNER_RESOLUTION_EPOCH if resolution
                    else 3 if fourth else 2 if final else 1
                ),
                "predecessor_state_digest": predecessor_digest,
                "predecessor_run_id": predecessor["run_id"],
                "predecessor_event_chain_digest": predecessor["event_chain_digest"],
                "predecessor_review_count": prior_review_count,
                "cumulative_review_limit": MAX_CUMULATIVE_REVIEWS,
                "owner_authorization_digest": authorization_digest,
                "continuation_registry_identity_digest": registry[
                    "identity_digest"
                ],
                "continuation_registry_event_digest": digest("pending"),
                **({
                    "predecessor_source_head": predecessor["source_head"],
                    "reviewer_registry": final_reference,
                } if final else {}),
                **resolution_fields,
            },
        )
        validate_state(state)
        if (fourth or resolution) and not path.exists() and any(
            admission["execution_genesis_digest"] == state["genesis_digest"]
            for admission in reviewers["events"]
        ):
            raise StateError("fourth-review continuation cannot recover an already reviewed child")
        if final:
            consumed_identity = canonical_digest({
                "plan_digest": predecessor["plan_digest"],
                "predecessor_run_id": predecessor["run_id"],
                "predecessor_genesis_digest": predecessor["genesis_digest"],
            })
            prior_consumption = registry["consumed"].get(consumed_identity)
            if (fourth or resolution) and prior_consumption is not None and not path.exists():
                raise StateError("fourth-review continuation cannot recover a missing consumed child")
            if path.exists() or path.is_symlink():
                if prior_consumption is None:
                    raise StateError("final continuation destination is already occupied")
                expected = json.loads(json.dumps(state))
                bind_continuation_registry_event(expected, prior_consumption["event_digest"])
                if read_state(path) != expected:
                    raise StateError("final continuation destination differs from exact recovery")
        if proposed_authorization is not None:
            # Derivation exercises the existing admission predicates but cannot
            # consume a predecessor or create a child execution.
            identity = canonical_digest({
                "plan_digest": predecessor["plan_digest"],
                "predecessor_run_id": predecessor["run_id"],
                "predecessor_genesis_digest": predecessor["genesis_digest"],
            })
            if identity in registry["consumed"] or path.exists():
                raise StateError("standing derivation requires an unused child and predecessor")
            return
        registry_event_digest = consume_continuation_authorization(
            registry_path,
            plan_digest=predecessor["plan_digest"],
            predecessor_state_digest=predecessor_digest,
            predecessor_run_id=predecessor["run_id"],
            predecessor_genesis_digest=predecessor["genesis_digest"],
            predecessor_event_chain_digest=predecessor["event_chain_digest"],
            authorization_digest=authorization_digest,
            child_run_id=args.run_id,
            child_state_path_digest=continuation_state_path_digest(path),
            child_genesis_digest=state["genesis_digest"],
            expected_registry_identity_digest=prior_epoch[
                "continuation_registry_identity_digest"
            ],
        )
        bind_continuation_registry_event(state, registry_event_digest)
        if final:
            publish_continuation_state(path, state, create_new=True)
        else:
            with with_lock(path) as state_lock:
                fcntl.flock(state_lock.fileno(), fcntl.LOCK_EX)
                publish_continuation_state(path, state, create_new=False)


def checkpoint_boundary_matches(state: dict[str, Any], boundary: str) -> bool:
    if boundary == "checked":
        return (
            state["implementation_mode"] == "parent_direct"
            and state["state"] == "active"
            and 1 <= state["authoritative_validation_events"] <= (2 if cloud_addition(state) else 1)
        ) or state["state"] == "accepted"
    if boundary in {"replanned", "replan_required"}:
        return state["state"] == "replan_required"
    if boundary == "repair_required":
        return state["state"] == "repair_required"
    return state["state"] == "diagnosis_required"


def append_checkpoint_event(
    state: dict[str, Any],
    *,
    event_type: str,
    checkpoint: dict[str, Any],
    successor: dict[str, str] | None = None,
    migration_source_digest: str = "",
) -> None:
    successor = successor or {
        "run_id": "",
        "plan_digest": "",
        "source_head": "",
        "primary_invariant_digest": "",
        "genesis_digest": "",
    }
    monotonic_ns = max(time.monotonic_ns(), state["last_monotonic_ns"] + 1)
    event = {
        "sequence": len(state["events"]) + 1,
        "event_id": {
            "session_checkpoint_emitted":
                f"checkpoint:{checkpoint['checkpoint_digest'][7:23]}",
            "session_checkpoint_claimed":
                f"checkpoint-claim:{successor['run_id']}",
            "session_checkpoint_migrated":
                f"checkpoint-migrate:{checkpoint['checkpoint_digest'][7:23]}",
            "predecessor_checkpoint_bound":
                f"checkpoint-bound:{checkpoint['checkpoint_digest'][7:23]}",
        }[event_type],
        "event_type": event_type,
        "implementation_mode": state["implementation_mode"],
        "invariant_digests": [],
        "finding_severities": [],
        "independent_review_receipt_digest": "",
        "repair_classification": {},
        "repair_evidence_digest": "",
        "candidate_lifecycle_digest": "",
        "attempt_id": "",
        "attempt_kind": "",
        "candidate_digest": checkpoint["checkpoint_digest"],
        "review_outcome": "",
        "review_reason_code": "",
        "review_author": "",
        "review_evidence_digest": "",
        "review_target_digest": (
            migration_source_digest or checkpoint["checkpoint_digest"]
        ),
        "predecessor_plan_digest": "",
        "predecessor_accepted_candidate_digest": "",
        "predecessor_closing_event_digest": "",
        "predecessor_accepted_source_head": "",
        "accepted_source_head": "",
        "successor_run_id": successor["run_id"],
        "successor_plan_digest": successor["plan_digest"],
        "successor_source_head": successor["source_head"],
        "successor_primary_invariant_digest": successor["primary_invariant_digest"],
        "successor_genesis_digest": successor["genesis_digest"],
        "elapsed_seconds": 0.0,
        "monotonic_ns": monotonic_ns,
        "previous_event_digest": state["event_chain_digest"],
    }
    event["event_digest"] = digest(
        json.dumps(event, sort_keys=True, separators=(",", ":"))
    )
    state["events"].append(event)
    state["last_monotonic_ns"] = monotonic_ns
    state["event_chain_digest"] = event["event_digest"]
    for key, value in derive_summary(state["events"]).items():
        state[key] = value
    validate_state(state)


def bind_checkpoint_to_successor_state(
    state: dict[str, Any],
    checkpoint: dict[str, Any],
) -> None:
    require_checkpoint_mode(checkpoint, state)
    claims = [
        event for event in state["events"]
        if event["event_type"] == "predecessor_checkpoint_bound"
    ]
    if claims:
        if (
            len(claims) != 1
            or claims[0]["candidate_digest"] != checkpoint["checkpoint_digest"]
        ):
            raise StateError("execution ledger is already bound to another checkpoint")
        return
    append_checkpoint_event(
        state,
        event_type="predecessor_checkpoint_bound",
        checkpoint=checkpoint,
        successor=checkpoint_successor_claim(state),
    )


def create_session_checkpoint(args: argparse.Namespace) -> None:
    state_path = Path(args.state)
    registry_path = Path(args.reviewer_registry)
    with (
        with_lock(state_path) as state_lock,
        with_lock(registry_path) as registry_lock,
    ):
        fcntl.flock(state_lock.fileno(), fcntl.LOCK_EX)
        fcntl.flock(registry_lock.fileno(), fcntl.LOCK_SH)
        create_session_checkpoint_locked(args)


def create_session_checkpoint_locked(args: argparse.Namespace) -> None:
    state_path = Path(args.state)
    state = read_state(state_path)
    require_addition_execution_context(state)
    if state["run_id"] != args.run_id:
        raise StateError("run_id mismatch")
    if any(
        event["event_type"] == "session_checkpoint_emitted"
        for event in state["events"]
    ):
        raise StateError("execution boundary already emitted a session checkpoint")
    if len(state["events"]) > MAX_EVENTS - 3:
        raise StateError(
            "session checkpoint requires reserved event capacity for emission and claims"
        )
    checkpoint_source_head = execution_value(state, "source_head")
    if args.boundary == "checked":
        root = repository_root()
        plan = root / state["plan_path"]
        if digest(plan.read_bytes()) != execution_value(state, "plan_digest"):
            raise StateError("execution plan differs from the checkpoint baseline")
        require_clean_repository(root)
        checkpoint_source_head = current_head(root)
        if state["implementation_mode"] == "parent_direct":
            require_predecessor_ancestry(execution_value(state, "source_head"), checkpoint_source_head)
        elif checkpoint_source_head != state["accepted_source_head"]:
            raise StateError("accepted candidate source HEAD differs from the checkpoint source")
    else:
        require_repository_baseline(state)
    if not checkpoint_boundary_matches(state, args.boundary):
        raise StateError("execution state does not match the requested checkpoint boundary")
    if review_mode(state) == "delegated_cloud":
        resources = cloud_unknown_resources()
        if args.resource_manifest:
            raise StateError("cloud checkpoint does not reinterpret native resource manifests")
    else:
        if not args.resource_manifest:
            raise StateError("session checkpoint requires one resource manifest")
        resources = resource_observations_from_manifest(Path(args.resource_manifest))
    checkpoint_identity = resources["root_session_identity"]
    review_events = [
        event for event in state["events"]
        if event["event_type"] == "parent_review"
    ]
    accepted_identity = ""
    required_review_target = ""
    final_patch = b""
    if args.boundary == "checked" and state["implementation_mode"] == "candidate":
        accepted = next(
            event for event in reversed(state["events"])
            if event["event_type"] == "attempt_closed"
            and event["review_outcome"] == "accepted"
        )
        required_review_target = accepted["review_target_digest"]
        accepted_identity = review_candidate_identity_digest(
            accepted["attempt_id"],
            accepted["candidate_digest"],
            required_review_target,
        )
    elif args.boundary == "checked" and state["implementation_mode"] == "parent_direct":
        final_patch = require_commit_within_write_scope(
            root,
            execution_value(state, "source_head"),
            checkpoint_source_head,
            plan_write_scope(state),
        )
        required_review_target = digest(final_patch)
    if review_mode(state) == "delegated_cloud" and args.boundary == "checked":
        require_cloud_completion(state, required_review_target)
    reviewer_sessions: list[str] = []
    review_receipt_digests: list[str] = []
    checkpoint_review_target = ""
    for receipt_path in args.review_receipt or []:
        receipt_file = Path(receipt_path)
        receipt = validate_review_receipt(
            read_bounded_json(
                receipt_file,
                "review receipt",
                outside_repository=True,
            ),
            execution_value(state, "plan_digest"),
        )
        if checkpoint_review_target and receipt["review_target_digest"] != checkpoint_review_target:
            raise StateError("checkpoint review receipts must describe one accepted candidate")
        if required_review_target and receipt["review_target_digest"] != required_review_target:
            raise StateError("checkpoint review receipt differs from the checked target")
        checkpoint_review_target = receipt["review_target_digest"]
        require_receipt_mode(receipt, state)
        reviewer_sessions.append(receipt_identity(receipt))
        review_receipt_digests.append(file_digest(receipt_file))
    if len(reviewer_sessions) != len(set(reviewer_sessions)):
        raise StateError("reviewer session replay is not allowed")
    if args.boundary == "checked" and not reviewer_sessions:
        raise StateError("checked checkpoint requires at least one bounded review receipt")
    recorded_review_receipts = [
        event["independent_review_receipt_digest"]
        for event in state["events"]
        if event["event_type"] == "parent_review"
        and event["independent_review_receipt_digest"]
        and (
            event["candidate_lifecycle_digest"] == accepted_identity
            if accepted_identity
            else event.get("review_target_digest", "") == checkpoint_review_target
        )
    ]
    if review_receipt_digests != recorded_review_receipts:
        raise StateError("checkpoint review receipts differ from the execution review history")
    registry = read_reviewer_registry(Path(args.reviewer_registry))
    if review_mode(state) == "delegated_cloud":
        require_cloud_registry_binding(state, registry)
    all_review_events = [
        event for event in state["events"]
        if event["event_type"] == "parent_review"
        and event["independent_review_receipt_digest"]
    ]
    registry_events = [
        event for event in registry["events"]
        if event["plan_digest"] == execution_value(state, "plan_digest")
        and event["run_id"] == state["run_id"]
        and event["execution_genesis_digest"] == state["genesis_digest"]
        and event.get("purpose", "review") == "review"
    ]
    if len(registry_events) != len(all_review_events):
        raise StateError("reviewer registry differs from the execution review history")
    registry_by_receipt = {
        event["review_receipt_digest"]: event for event in registry_events
    }
    for review_event in all_review_events:
        admission = registry_by_receipt.get(
            review_event["independent_review_receipt_digest"]
        )
        if admission is None or admission["event_id"] != review_event["event_id"]:
            raise StateError("reviewer registry admission differs from the bounded review")
        require_receipt_mode(admission, state)
    for receipt_digest, reviewer_session in zip(
        review_receipt_digests,
        reviewer_sessions,
        strict=True,
    ):
        admission = registry_by_receipt.get(receipt_digest)
        if (
            admission is None
            or (("delegated_cloud", canonical_digest(admission["cloud_source_identity"]))
                if review_mode(admission) == "delegated_cloud" else ("native", admission["reviewer_session_digest"])) != reviewer_session
        ):
            raise StateError("reviewer registry admission differs from the bounded review")
    if args.boundary == "checked" and state["implementation_mode"] == "parent_direct":
        if not review_events or digest(final_patch) != review_events[-1]["review_target_digest"]:
            raise StateError("checked parent-direct diff differs from the reviewed target")
        if set(review_events[-1]["finding_severities"]) & {"High", "Medium"}:
            raise StateError("checked parent-direct review has unresolved findings")
    if args.boundary == "checked" and state["implementation_mode"] == "candidate":
        if not any(
            event["candidate_lifecycle_digest"] == accepted_identity
            for event in review_events
        ):
            raise StateError("accepted candidate identity lacks a bounded review")
    checkpoint = {
        "schema_version": SESSION_CHECKPOINT_SCHEMA_VERSION,
        "plan_path": state["plan_path"],
        "plan_digest": execution_value(state, "plan_digest"),
        "source_head": checkpoint_source_head,
        "run_id": state["run_id"],
        "execution_state": state["state"],
        "execution_event_chain_digest": state["event_chain_digest"],
        "boundary": args.boundary,
        "root_session_identity": checkpoint_identity,
        "resource_observations": resources,
        "reviewer_registry": reviewer_registry_reference(registry),
        "checkpoint_digest": "",
        "successor_claim": None,
    }
    if review_mode(state) == "delegated_cloud":
        checkpoint.update({"schema_version": 3, "review_mode": "delegated_cloud",
                           "owner_selection_digest": execution_value(state, "cloud_owner_digest")})
    checkpoint["checkpoint_digest"] = checkpoint_payload_digest(checkpoint)
    validate_session_checkpoint(checkpoint)
    output = Path(args.output)
    require_outside_repository(output, "session checkpoint")
    current = read_state(state_path)
    if current["event_chain_digest"] != checkpoint["execution_event_chain_digest"]:
        raise StateError("execution ledger changed while issuing the session checkpoint")
    if any(
        event["event_type"] == "successor_claimed"
        for event in current["events"]
    ):
        raise StateError("execution boundary is already claimed by a successor")
    if any(
        event["event_type"] == "session_checkpoint_emitted"
        for event in current["events"]
    ):
        raise StateError("execution boundary already emitted a session checkpoint")
    append_checkpoint_event(
        current,
        event_type="session_checkpoint_emitted",
        checkpoint=checkpoint,
    )
    if output.exists() or output.is_symlink():
        if read_session_checkpoint(output) != checkpoint:
            raise StateError("session checkpoint output already exists with other bytes")
    else:
        atomic_write(output, checkpoint)
    atomic_write(state_path, current)


def verify_session_checkpoint(args: argparse.Namespace) -> None:
    checkpoint = read_session_checkpoint(Path(args.checkpoint))
    state = read_state(Path(args.state))
    require_receipt_mode(checkpoint, state)
    issued = [
        event for event in state["events"]
        if event["event_type"] in {
            "session_checkpoint_emitted", "session_checkpoint_migrated",
        }
        and event["candidate_digest"] == checkpoint["checkpoint_digest"]
        and (
            event["previous_event_digest"] == checkpoint["execution_event_chain_digest"]
            or event["event_type"] == "session_checkpoint_migrated"
        )
    ]
    if len(issued) != 1:
        raise StateError("session checkpoint is not issued by the execution ledger")


def claim_session_checkpoint(
    path: Path,
    predecessor_state_path: Path,
    successor: dict[str, Any],
    successor_root_session: dict[str, Any],
    reviewer_registry_path: Path,
) -> None:
    if review_mode(successor) == "native" and successor_root_session["status"] != "observed":
        raise StateError("successor root-session identity is not observed")
    with with_lock(predecessor_state_path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        predecessor_state = read_state(predecessor_state_path)
        checkpoint = read_session_checkpoint(path)
        require_checkpoint_mode(checkpoint, successor)
        require_receipt_mode(checkpoint, predecessor_state)
        registry = snapshot_reviewer_registry(reviewer_registry_path)
        validate_reviewer_registry_reference(
            checkpoint["reviewer_registry"],
            registry,
            exact=True,
        )
        if (
            checkpoint["plan_digest"] != execution_value(predecessor_state, "plan_digest")
            or checkpoint["plan_path"] != predecessor_state["plan_path"]
        ):
            raise StateError("session checkpoint differs from the predecessor execution ledger")
        predecessor_identity = checkpoint["root_session_identity"]
        if review_mode(successor) == "native" and predecessor_identity["status"] != "observed":
            raise StateError("predecessor root-session identity is not observed")
        if review_mode(successor) == "native" and predecessor_identity["digest"] == successor_root_session["digest"]:
            raise StateError("successor plan cannot start in the checkpointed root session")
        if checkpoint["plan_path"] == successor["plan_path"]:
            raise StateError("session checkpoint must cross a numbered-plan boundary")
        require_predecessor_ancestry(checkpoint["source_head"], successor["source_head"])
        claim = checkpoint_successor_claim(successor)
        checkpoint_claims = [
            event for event in predecessor_state["events"]
            if event["event_type"] == "session_checkpoint_claimed"
            and event["candidate_digest"] == checkpoint["checkpoint_digest"]
        ]
        if checkpoint_claims:
            prior = checkpoint_claims[0]
            prior_claim = {
                "run_id": prior["successor_run_id"],
                "plan_digest": prior["successor_plan_digest"],
                "source_head": prior["successor_source_head"],
                "primary_invariant_digest": prior["successor_primary_invariant_digest"],
                "genesis_digest": prior["successor_genesis_digest"],
            }
            if prior_claim != claim:
                raise StateError("session checkpoint is already claimed by another successor")
            return
        emitted = [
            event for event in predecessor_state["events"]
            if event["event_type"] in {
                "session_checkpoint_emitted", "session_checkpoint_migrated",
            }
            and event["candidate_digest"] == checkpoint["checkpoint_digest"]
            and (
                event["previous_event_digest"] == checkpoint["execution_event_chain_digest"]
                or event["event_type"] == "session_checkpoint_migrated"
            )
        ]
        if len(emitted) != 1:
            raise StateError("session checkpoint lacks one ledger issuance event")
        append_checkpoint_event(
            predecessor_state,
            event_type="session_checkpoint_claimed",
            checkpoint=checkpoint,
            successor=claim,
        )
        atomic_write(predecessor_state_path, predecessor_state)


def require_claimed_session_checkpoint(
    checkpoint: dict[str, Any],
    predecessor_state_path: Path,
    successor: dict[str, Any],
) -> None:
    with with_lock(predecessor_state_path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_SH)
        predecessor = read_state(predecessor_state_path)
    if (
        checkpoint["plan_digest"] != execution_value(predecessor, "plan_digest")
        or checkpoint["plan_path"] != predecessor["plan_path"]
    ):
        raise StateError("review predecessor checkpoint differs from its execution ledger")
    identity = successor_identity(successor)
    matching_claims = [
        event for event in predecessor["events"]
        if event["event_type"] == "session_checkpoint_claimed"
        and event["candidate_digest"] == checkpoint["checkpoint_digest"]
        and all(event[field] == value for field, value in identity.items())
    ]
    if len(matching_claims) != 1:
        raise StateError("review predecessor checkpoint is not claimed by this execution")


def plan_list_field(state: dict[str, Any], field: str) -> list[str]:
    plan = repository_root() / state["plan_path"]
    if state.get("schema_version") == NECESSITY_SCHEMA_VERSION:
        # Requirements come from the admitted source, not a mutable lifecycle path.
        lines = git_output(repository_root(), "show", f"{state['source_head']}:{state['plan_path']}").decode().splitlines()
    else:
        lines = plan.read_text(encoding="utf-8").splitlines()
    try:
        start = lines.index(f"{field}:") + 1
    except ValueError as exc:
        raise StateError(f"execution plan lacks {field}") from exc
    paths: list[str] = []
    for line in lines[start:]:
        if line.startswith("  - "):
            paths.append(line[4:])
            continue
        if line and not line.startswith(" "):
            break
        if line.strip():
            raise StateError(f"execution plan {field} has invalid structure")
    if not paths or len(paths) != len(set(paths)):
        raise StateError(f"execution plan {field} must be a nonempty unique list")
    return paths


def plan_write_scope(state: dict[str, Any]) -> list[str]:
    return plan_list_field(state, "write_scope")


def applicable_specification_digests(state: dict[str, Any]) -> list[str]:
    root = repository_root()
    return [file_digest(root / path) for path in plan_list_field(state, "required_specs")]


def path_is_in_write_scope(path: str, write_scope: list[str]) -> bool:
    return any(
        path == allowed.rstrip("/") or path.startswith(allowed.rstrip("/") + "/")
        for allowed in write_scope
    )


def require_commit_within_write_scope(
    root: Path, baseline: str, checked_head: str, write_scope: list[str]
) -> bytes:
    changed = git_output(
        root, "diff", "--name-only", "-z", baseline, checked_head, "--"
    ).decode("utf-8").split("\0")
    outside = [
        path for path in changed if path and not path_is_in_write_scope(path, write_scope)
    ]
    if outside:
        raise StateError(
            "checked parent-direct commit changes paths outside write_scope: "
            + ", ".join(outside)
        )
    return git_output(
        root, "diff", "--binary", "--full-index", baseline, checked_head, "--"
    )


def review_candidate_identity_digest(
    attempt_id: str, candidate_manifest_digest: str, admitted_diff_digest: str
) -> str:
    if not ID_RE.fullmatch(attempt_id):
        raise StateError("review candidate attempt identifier is invalid")
    require_digest(candidate_manifest_digest, "review candidate manifest digest")
    require_digest(admitted_diff_digest, "review admitted diff digest")
    return canonical_digest({
        "attempt_id": attempt_id,
        "candidate_manifest_digest": candidate_manifest_digest,
        "admitted_diff_digest": admitted_diff_digest,
    })


def parent_direct_review_identity(
    state: dict[str, Any],
) -> tuple[str, str, bytes]:
    root = repository_root()
    require_repository_baseline(state)
    patch = git_output(
        root,
        "diff",
        "--binary",
        "--full-index",
        execution_value(state, "source_head"),
        "--",
        *plan_write_scope(state),
    )
    if not patch:
        raise StateError("parent-direct review requires an admitted write-scope diff")
    target = digest(patch)
    lifecycle = {
        "implementation_mode": "parent_direct",
        "source_head": execution_value(state, "source_head"),
        "admitted_diff_digest": target,
    }
    raw = parent_direct_lifecycle_bytes(lifecycle)
    return target, digest(raw), raw


def materialize_parent_direct_lifecycle(
    state: dict[str, Any],
    lifecycle_path: Path,
    *,
    expected_identity: str,
    expected: bytes,
    allow_update: bool,
) -> str:
    require_lifecycle_identity(state, state["run_id"], lifecycle_path)
    require_outside_repository(lifecycle_path, "parent-direct lifecycle state")
    require_digest(expected_identity, "parent-direct lifecycle identity")
    validate_parent_direct_lifecycle(expected, state)
    if digest(expected) != expected_identity:
        raise StateError("parent-direct lifecycle identity mismatch")
    _target, current_identity, current = parent_direct_review_identity(state)
    if current_identity != expected_identity or current != expected:
        raise StateError(
            "parent-direct write-scope diff changed before lifecycle publication"
        )
    if lifecycle_path.exists() or lifecycle_path.is_symlink():
        raw = read_external_artifact(
            lifecycle_path, "parent-direct lifecycle state"
        )
        if raw == expected:
            return expected_identity
        validate_parent_direct_lifecycle(raw, state)
        if not allow_update:
            raise StateError(
                "parent-direct lifecycle record differs from the current reviewed target"
            )
        atomic_write_private_bytes(lifecycle_path, expected, create_new=False)
    else:
        atomic_write_private_bytes(lifecycle_path, expected, create_new=True)
    if file_digest(lifecycle_path) != expected_identity:
        raise StateError("parent-direct lifecycle record publication mismatch")
    return expected_identity


def verify_parent_direct_lifecycle(
    state: dict[str, Any], lifecycle_path: Path
) -> str:
    require_lifecycle_identity(state, state["run_id"], lifecycle_path)
    if not lifecycle_path.exists() and not lifecycle_path.is_symlink():
        raise StateError("parent-direct lifecycle state is unavailable")
    raw = read_external_artifact(
        lifecycle_path, "parent-direct lifecycle state"
    )
    validate_parent_direct_lifecycle(raw, state)
    return digest(raw)


def latest_recorded_lifecycle_digest(state: dict[str, Any]) -> str:
    latest_start = max(
        (
            index for index, event in enumerate(state["events"])
            if event["event_type"] == "writable_attempt_started"
        ),
        default=-1,
    )
    recorded = [
        event["candidate_lifecycle_digest"]
        for event in state["events"][latest_start + 1:]
        if event["candidate_lifecycle_digest"]
    ]
    return recorded[-1] if recorded else ""


def latest_parent_direct_review_digest(state: dict[str, Any]) -> str:
    reviewed = [
        event["candidate_lifecycle_digest"]
        for event in state["events"]
        if (
            event["event_type"] == "parent_review"
            and event["implementation_mode"] == "parent_direct"
            and event["candidate_lifecycle_digest"]
        )
    ]
    if not reviewed:
        raise StateError(
            "legacy parent-direct lifecycle recovery requires a recorded parent review"
        )
    return reviewed[-1]


def latest_formal_parent_direct_review_digest(state: dict[str, Any]) -> str:
    reviewed = [
        event["candidate_lifecycle_digest"]
        for event in state["events"]
        if (
            event["event_type"] == "parent_review"
            and event["implementation_mode"] == "parent_direct"
            and event["candidate_lifecycle_digest"]
            and event["review_target_digest"]
        )
    ]
    if not reviewed:
        raise StateError(
            "current parent-direct diff lacks a matching recorded formal review"
        )
    return reviewed[-1]


def recover_parent_direct_lifecycle(args: argparse.Namespace) -> None:
    state_path = Path(args.state)
    lifecycle_path = Path(args.lifecycle_state)
    source_path = Path(args.continuation_registry)
    with with_lock(state_path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        state = read_state(state_path)
        if state["run_id"] != args.run_id:
            raise StateError("run_id mismatch")
        if state["implementation_mode"] != "parent_direct":
            raise StateError("lifecycle recovery requires parent-direct execution")
        if state["state"] == "active":
            raise StateError("lifecycle recovery requires a stopped historical execution")
        require_lifecycle_identity(state, args.run_id, lifecycle_path)
        if lifecycle_path.exists() or lifecycle_path.is_symlink():
            raise StateError("bound lifecycle state is already occupied")
        registry = read_continuation_registry(source_path)
        epoch = execution_epoch(state)
        if (
            epoch is None
            or epoch["continuation_registry_identity_digest"]
            != registry["identity_digest"]
        ):
            raise StateError(
                "continuation registry differs from the execution epoch"
            )
        raw = read_external_artifact(
            source_path, "legacy continuation registry"
        )
        validate_legacy_parent_direct_lifecycle(raw, state)
        latest = latest_recorded_lifecycle_digest(state)
        if not latest or digest(raw) != latest:
            raise StateError(
                "continuation registry digest does not match the latest lifecycle event"
            )
        latest_parent_direct_review_digest(state)
        atomic_write_private_bytes(lifecycle_path, raw, create_new=True)
        if file_digest(lifecycle_path) != latest:
            raise StateError("legacy parent-direct lifecycle recovery mismatch")
        print(json.dumps({
            "record_type": "legacy_parent_direct_lifecycle_recovery",
            "schema_version": 1,
            "run_id": state["run_id"],
            "lifecycle_identity_digest": state[
                "candidate_lifecycle_identity_digest"
            ],
            "recovered_lifecycle_digest": latest,
            "continuation_registry_identity_digest": registry["identity_digest"],
            "ledger_rewritten": False,
        }, sort_keys=True))


def candidate_review_identity(
    state: dict[str, Any], lifecycle_path: Path, manifest_path: Path
) -> tuple[str, str, str, str, list[str]]:
    attempt_id = state["open_attempt_id"]
    if not attempt_id:
        raise StateError("candidate review requires one open writable attempt")
    raw = read_external_artifact(lifecycle_path, "candidate lifecycle state")
    lifecycle_digest = digest(raw)
    try:
        candidate_digest = f"sha256:{json.loads(raw)['current_manifest_digest']}"
    except (KeyError, TypeError, ValueError) as exc:
        raise StateError("candidate lifecycle state is invalid JSON") from exc
    lifecycle = load_candidate_lifecycle_for_close(
        lifecycle_path,
        state["run_id"],
        attempt_id,
        lifecycle_digest,
        candidate_digest,
    )
    if lifecycle["phase"] != "admitted":
        raise StateError("candidate review requires the admitted lifecycle phase")
    worker = load_sandboxed_worker_module()
    try:
        verified = worker.verify_candidate_manifest(
            repo_root=repository_root(),
            git_bin="git",
            planlib=worker.load_planlib(),
            manifest_path=manifest_path,
            expected_plan=state["plan_path"],
            require_applicable=True,
            require_clean=True,
        )
    except worker.RunnerError as exc:
        raise StateError(f"candidate manifest failed admission verification: {exc}") from exc
    if verified["manifest_digest"] != candidate_digest.removeprefix("sha256:"):
        raise StateError("verified candidate manifest differs from the lifecycle leaf")
    manifest = verified["manifest"]
    if manifest.get("plan_execution_attempt_id") != attempt_id:
        raise StateError("verified candidate manifest attempt differs from the open attempt")
    if lifecycle["current_patch_digest"] != verified["patch_digest"]:
        raise StateError("verified candidate patch differs from the lifecycle leaf")
    target = f"sha256:{verified['patch_digest']}"
    identity = review_candidate_identity_digest(
        attempt_id,
        candidate_digest,
        target,
    )
    return (
        target,
        identity,
        attempt_id,
        candidate_digest,
        [f"sha256:{verified['worker_completion_receipt_digest']}"],
    )


def print_review_route_packet(args: argparse.Namespace) -> None:
    state = read_state(Path(args.state))
    if state["run_id"] != args.run_id:
        raise StateError("run_id mismatch")
    if state["state"] != "active":
        raise StateError(stopped_message(state))
    if execution_epoch(state) is None:
        raise StateError("legacy execution ledger does not require a review-route check")
    require_repository_baseline(state)
    packet = review_route_probe_packet(state)
    print(f"ReviewPacket: {canonical_digest(packet)}")
    print(json.dumps(packet, sort_keys=True, separators=(",", ":")))


def review_route_manifest_digest(path: Path) -> str:
    reject_symlink_ancestors(path, include_target=True)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise StateError("review-route manifest must be a regular file")
        data = os.read(descriptor, MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise StateError("review-route manifest exceeds size limit")
        return digest(data)
    finally:
        os.close(descriptor)


def record_review_route_check(args: argparse.Namespace) -> None:
    path = Path(args.state)
    with with_lock(path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        state = read_state(path)
        if state["run_id"] != args.run_id:
            raise StateError("run_id mismatch")
        if state["state"] != "active":
            raise StateError(stopped_message(state))
        if execution_epoch(state) is None:
            raise StateError("legacy execution ledger does not require a review-route check")
        if any(event["event_type"] == "review_route_checked" for event in state["events"]):
            raise StateError("review-route check is already recorded")
        if any(event["event_type"] == "writable_attempt_started" for event in state["events"]):
            raise StateError("review-route check must be recorded before any writable attempt")
        require_group_execution_permit(state["plan_path"], "execution", args)
        require_repository_baseline(state)
        if review_mode(state) == "delegated_cloud":
            raise StateError("cloud route requires cloud-result and parent public captures")
        manifest = Path(args.probe_manifest)
        manifest_digest = review_route_manifest_digest(manifest)
        observations = resource_observations_from_manifest(manifest)
        session_digest = observations["root_session_identity"]["digest"]
        packet_digest = canonical_digest(review_route_probe_packet(state))
        review_turn_zero_from_manifest(
            manifest, session_digest, packet_digest, args.inheritance_evidence_digest
        )
        if review_route_manifest_digest(manifest) != manifest_digest:
            raise StateError("review-route manifest changed during verification")
        evidence = {
            "schema_version": 1,
            "probe_packet_digest": packet_digest,
            "manifest_digest": manifest_digest,
            "reviewer_session_digest": session_digest,
            "inheritance_evidence_digest": args.inheritance_evidence_digest,
            "inherited_turns": 0,
            "tool_call_count": observations["metrics"]["tool_call_count"]["value"],
        }
        validate_review_route_evidence(evidence, state)
        event = empty_execution_event(
            state, event_id=args.event_id, event_type="review_route_checked"
        )
        event["review_route_evidence"] = evidence
        event["event_digest"] = canonical_digest(event)
        state["events"].append(event)
        state["last_monotonic_ns"] = event["monotonic_ns"]
        state["event_chain_digest"] = event["event_digest"]
        validate_state(state)
        atomic_write(path, state)


def record_adversarial_preflight(args: argparse.Namespace) -> None:
    path = Path(args.state)
    with with_lock(path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        state = read_state(path)
        if state["run_id"] != args.run_id:
            raise StateError("run_id mismatch")
        if state["implementation_mode"] != args.implementation_mode:
            raise StateError("preflight implementation mode differs from the execution ledger")
        if state["state"] != "active":
            raise StateError(stopped_message(state))
        if execution_epoch(state) is None:
            raise StateError("legacy execution ledger does not require adversarial preflight")
        require_repository_baseline(state)
        if args.implementation_mode == "candidate":
            if not args.candidate_manifest:
                raise StateError("candidate preflight requires the admitted candidate manifest")
            (
                review_target,
                review_identity,
                attempt_id,
                candidate_digest,
                _worker_receipts,
            ) = candidate_review_identity(
                state,
                Path(args.lifecycle_state),
                Path(args.candidate_manifest),
            )
        else:
            if args.candidate_manifest:
                raise StateError("parent-direct preflight cannot use a candidate manifest")
            review_target, review_identity, lifecycle_bytes = (
                parent_direct_review_identity(state)
            )
            attempt_id = ""
            candidate_digest = ""
        evidence, _evidence_digest = read_private_json(
            Path(args.preflight_evidence),
            "adversarial preflight evidence",
        )
        validate_preflight_evidence(
            evidence,
            state=state,
            review_target=review_target,
            review_identity=review_identity,
            expected_specification_digests=applicable_specification_digests(state),
        )
        if any(
            event["event_type"] == "adversarial_preflight"
            and event["review_target_digest"] == review_target
            and event["candidate_lifecycle_digest"] == review_identity
            for event in state["events"]
        ):
            raise StateError("adversarial preflight for this review target already exists")
        event = empty_execution_event(
            state,
            event_id=args.event_id,
            event_type="adversarial_preflight",
            candidate_lifecycle_digest=review_identity,
            attempt_id=attempt_id,
            candidate_digest=candidate_digest,
            review_target_digest=review_target,
        )
        event["preflight_evidence"] = evidence
        event["preflight_evidence_digest"] = canonical_digest(evidence)
        event["event_digest"] = canonical_digest(
            {key: event[key] for key in event if key != "event_digest"}
        )
        state["events"].append(event)
        state["last_monotonic_ns"] = event["monotonic_ns"]
        state["event_chain_digest"] = event["event_digest"]
        for key, value in derive_summary(state["events"]).items():
            state[key] = value
        validate_state(state)
        if args.implementation_mode == "parent_direct":
            materialized = materialize_parent_direct_lifecycle(
                state,
                Path(args.lifecycle_state),
                expected_identity=review_identity,
                expected=lifecycle_bytes,
                allow_update=True,
            )
            if materialized != review_identity:
                raise StateError("parent-direct lifecycle identity mismatch")
        atomic_write(path, state)


def spend_group_member_review(args: argparse.Namespace) -> None:
    """Spend the group review budget before this ledger records a member review.

    The execution ledger and the group authority must describe one review
    history, so a member cannot take a second pre-handoff review by recording
    it only here. The group budget is taken first, which keeps the documented
    lock order and leaves an interrupted review spent rather than repeatable.
    """

    module = load_parallel_plan_module()
    root = repository_root()
    state = read_state(Path(args.state))
    plan_path = state["plan_path"]
    try:
        enrolment = module.session_enrolment(root, plan_path)
    except module.GroupError as exc:
        raise StateError(str(exc)) from exc
    if enrolment is None:
        return
    group_state = getattr(args, "group_state", None)
    if group_state is None:
        raise StateError(
            f"{plan_path} is a parent-direct session group member; recording its "
            "formal review requires the live session group state that owns its "
            "review budget"
        )
    receipt = validate_review_receipt(
        read_bounded_json(
            Path(args.review_receipt), "review receipt", outside_repository=True
        ),
        state["plan_digest"],
    )
    registry = reviewer_registry_reference(
        read_reviewer_registry(Path(args.reviewer_registry))
    )
    try:
        module.spend_member_review(
            root,
            Path(group_state),
            plan_path,
            assembly_record_digest=receipt["review_target_digest"],
            registry_path_digest=registry["path_digest"],
            registry_event_count=registry["event_count"],
            registry_event_chain_digest=registry["event_chain_digest"],
            integration_session_id=getattr(args, "integration_session_id", None),
            integration_session_pid=getattr(args, "integration_session_pid", None),
        )
    except module.GroupError as exc:
        raise StateError(str(exc)) from exc


def record_bounded_review(args: argparse.Namespace) -> None:
    if review_mode(read_state(Path(args.state))) == "delegated_cloud":
        raise StateError("cloud run requires cloud-result, never native review manifests")
    if args.implementation_mode == "candidate":
        if not args.candidate_manifest:
            raise StateError("candidate review requires the admitted candidate manifest")
    elif args.candidate_manifest:
        raise StateError("parent-direct review cannot use a candidate manifest")
    record_event(argparse.Namespace(
        state=args.state,
        run_id=args.run_id,
        event_id=args.event_id,
        event_type="parent_review",
        implementation_mode=args.implementation_mode,
        invariant_digest=args.invariant_digest,
        finding_severity=args.finding_severity,
        independent_review_receipt_digest="",
        repair_evidence_file=None,
        validation_report=None,
        diagnosis_evidence_file=None,
        candidate_lifecycle_digest="",
        review_target_digest="",
        review_attempt_id="",
        review_candidate_digest="",
        bounded_review=True,
        review_receipt=args.review_receipt,
        review_resource_manifest=args.review_resource_manifest,
        candidate_manifest=args.candidate_manifest,
        predecessor_state=args.predecessor_state,
        predecessor_checkpoint=args.predecessor_checkpoint,
        reviewer_registry=args.reviewer_registry,
        lifecycle_state=args.lifecycle_state,
        elapsed_seconds=args.elapsed_seconds,
        group_state=getattr(args, "group_state", None),
    ))


def trigger(state: dict[str, Any], reason: str) -> None:
    state["state"] = "replan_required"
    if reason not in state["replan_reason_codes"]:
        state["replan_reason_codes"].append(reason)


def require_independent_repair(state: dict[str, Any]) -> None:
    state["state"] = "repair_required"
    if "independent_repair_required" not in state["repair_reason_codes"]:
        state["repair_reason_codes"].append("independent_repair_required")


def stopped_message(state: dict[str, Any]) -> str:
    if state["state"] == "replan_required":
        return "plan execution is stopped for restructuring"
    if state["state"] == "descope_required":
        return "plan execution is stopped for a bounded acceptance reduction"
    if state["state"] == "descope_pending":
        return (
            "plan execution is stopped pending a bounded descope classification "
            "or hard drift escalation"
        )
    if state["state"] == "accepted":
        return "plan execution is closed with an accepted candidate"
    if state["state"] == "rejected":
        return "plan execution is closed with a rejected candidate"
    if state["state"] == "diagnosis_required":
        return "plan execution is stopped pending confirmed failure diagnosis"
    return "plan execution is stopped for an independent repair"


def record_event(args: argparse.Namespace) -> None:
    path = Path(args.state)
    with with_lock(path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        state = read_state(path)
        if state["run_id"] != args.run_id:
            raise StateError("run_id mismatch")
        if state["implementation_mode"] != args.implementation_mode:
            raise StateError("event implementation mode differs from the execution ledger")
        if (
            args.event_type == "parent_review"
            and owner_resolution_epoch(state) is not None
        ):
            raise StateError(
                "owner resolution admits no review; record the owner acceptance instead"
            )
        if state["state"] == "active":
            if args.event_type == "failure_diagnosis":
                raise StateError("failure diagnosis requires an authoritative failure")
            if args.event_type == "repair_classification":
                raise StateError("repair classification requires a confirmed failure diagnosis")
        elif state["state"] == "diagnosis_required":
            if args.event_type not in {"failure_diagnosis", "repair_classification"}:
                raise StateError(stopped_message(state))
            if args.event_type == "failure_diagnosis" and confirmed_diagnosis_invariant(state):
                raise StateError("confirmed failure diagnosis already exists")
            diagnosis_attempts = sum(
                event["event_type"] == "failure_diagnosis" for event in state["events"]
            )
            if args.event_type == "failure_diagnosis" and diagnosis_attempts >= MAX_DIAGNOSIS_ATTEMPTS:
                raise StateError("failure diagnosis attempt budget is exhausted")
            if args.event_type == "repair_classification" and not confirmed_diagnosis_invariant(state):
                raise StateError("repair classification requires a confirmed failure diagnosis")
        elif state["state"] == "descope_pending":
            if args.event_type not in {
                "descope_classification",
                "scope_drift",
                "spec_drift",
                "security_boundary_drift",
                "post_authoritative_design_change",
            }:
                raise StateError(stopped_message(state))
        else:
            raise StateError(stopped_message(state))
        if any(event["event_id"] == args.event_id for event in state["events"]):
            raise StateError("event replay is not allowed")
        if not ID_RE.fullmatch(args.event_id):
            raise StateError("invalid event_id")
        if len(state["events"]) >= MAX_EVENTS:
            raise StateError("event budget exhausted")
        if args.event_type == "parent_review":
            # Before any receipt, registry or ledger effect: a plan that records
            # the owner's standing words must bind them before it spends a review.
            require_plan_standing_registration(state)
        if (
            args.event_type == "parent_review"
            and args.implementation_mode == "parent_direct"
            and execution_epoch(state) is not None
            and not getattr(args, "bounded_review", False)
            and not args.candidate_lifecycle_digest
        ):
            raise StateError(
                "epoch-enabled parent-direct review requires a bound lifecycle digest"
            )
        invariants = args.invariant_digest or []
        if len(invariants) != len(set(invariants)):
            raise StateError("invariant digests must be unique")
        for invariant in invariants:
            require_digest(invariant, "invariant_digest")
        severities = args.finding_severity or []
        if len(severities) != len(set(severities)) or any(
            severity not in {"High", "Medium", "Low"} for severity in severities
        ):
            raise StateError("invalid finding severities")
        if args.event_type == "required_evidence_reserved":
            if len(invariants) != 1:
                raise StateError(
                    "a required-evidence reservation carries exactly one invariant "
                    "digest, the record digest it binds"
                )
            if severities:
                raise StateError(
                    "a required-evidence reservation records no review findings"
                )
        if (
            not isinstance(args.elapsed_seconds, (int, float))
            or isinstance(args.elapsed_seconds, bool)
            or not math.isfinite(args.elapsed_seconds)
            or args.elapsed_seconds < 0
        ):
            raise StateError("elapsed_seconds must be finite and nonnegative")
        if review_mode(state) == "delegated_cloud" and args.event_type in {"parent_review", "focused_validation", "authoritative_validation"}:
            raise StateError("cloud review/validation requires its dedicated parent capture entrypoint")
        if getattr(args, "bounded_review", False):
            receipt_path = Path(args.review_receipt)
            review_receipt = validate_review_receipt(
                read_bounded_json(
                    receipt_path,
                    "review receipt",
                    outside_repository=True,
                ),
                execution_value(state, "plan_digest"),
            )
            if (
                review_receipt["inheritance_evidence"] != "observed"
                or review_receipt["inherited_turns"] != 0
            ):
                raise StateError("staged review requires observed zero inherited turns")
            review_manifest_digest = review_route_manifest_digest(
                Path(args.review_resource_manifest)
            )
            review_turn_zero_from_manifest(
                Path(args.review_resource_manifest),
                review_receipt["reviewer_session_digest"],
                review_receipt["packet_digest"],
                review_receipt["inheritance_evidence_digest"],
            )
            stated_severities = review_verdict_from_manifest(
                Path(args.review_resource_manifest),
                review_receipt["reviewer_session_digest"],
            )
            if (
                review_route_manifest_digest(Path(args.review_resource_manifest))
                != review_manifest_digest
            ):
                raise StateError("review resource manifest changed during verification")
            if set(severities) != set(stated_severities):
                stated = ",".join(stated_severities) or "none"
                recorded = ",".join(
                    severity for severity in REVIEW_VERDICT_SEVERITIES
                    if severity in severities
                ) or "none"
                raise StateError(
                    f"recorded finding severities ({recorded}) differ from the bound "
                    f"reviewer verdict ({stated})"
                )
            require_lifecycle_identity(
                state, args.run_id, Path(args.lifecycle_state)
            )
            if (
                args.implementation_mode == "parent_direct"
                and execution_epoch(state) is None
                and Path(args.lifecycle_state).exists()
            ):
                validate_parent_direct_lifecycle(
                    read_external_artifact(
                        Path(args.lifecycle_state),
                        "parent-direct lifecycle state",
                    ),
                    state,
                )
            if args.implementation_mode == "candidate":
                (
                    review_target,
                    review_identity,
                    review_attempt_id,
                    review_candidate_digest,
                    expected_worker_receipts,
                ) = candidate_review_identity(
                    state,
                    Path(args.lifecycle_state),
                    Path(args.candidate_manifest),
                )
                attempt_reviews = [
                    event for event in state["events"]
                    if event["event_type"] == "parent_review"
                    and event["attempt_id"] == review_attempt_id
                    and event["review_target_digest"]
                ]
                if any(
                    event["candidate_lifecycle_digest"] != review_identity
                    or event["candidate_digest"] != review_candidate_digest
                    or event["review_target_digest"] != review_target
                    for event in attempt_reviews
                ):
                    raise StateError(
                        "writable attempt is already bound to another admitted candidate"
                    )
            else:
                review_target, review_identity, lifecycle_bytes = (
                    parent_direct_review_identity(state)
                )
                review_attempt_id = ""
                review_candidate_digest = ""
                expected_worker_receipts = []
            epoch = execution_epoch(state)
            matching_preflight = [
                event
                for event in state["events"]
                if event["event_type"] == "adversarial_preflight"
                and event["review_target_digest"] == review_target
                and event["candidate_lifecycle_digest"] == review_identity
            ]
            if epoch:
                if not matching_preflight:
                    raise StateError(
                        "formal review requires a passing adversarial preflight "
                        "for the exact review target"
                    )
                if (
                    review_receipt["applicable_specification_digests"]
                    != matching_preflight[-1]["preflight_evidence"][
                        "applicable_specification_digests"
                    ]
                ):
                    raise StateError(
                        "formal review specifications differ from adversarial preflight"
                    )
            if (
                review_receipt["review_target_digest"] != review_target
                or review_receipt["admitted_diff_digest"] != review_target
            ):
                raise StateError("review receipt target differs from the admitted candidate diff")
            if review_receipt["worker_receipt_digests"] != expected_worker_receipts:
                raise StateError("review receipt does not bind the verified worker receipt")
            if (
                review_receipt["applicable_specification_digests"]
                != applicable_specification_digests(state)
            ):
                raise StateError(
                    "review receipt does not bind the applicable specifications"
                )
            prior_reviews = [
                event for event in state["events"]
                if event["event_type"] == "parent_review"
                and event["independent_review_receipt_digest"]
                and event["review_target_digest"]
            ]
            if (
                review_receipt["review_round"] != len(prior_reviews) + 1
                or len(prior_reviews) >= INDEPENDENT_REVIEW_LIMIT
            ):
                raise StateError(
                    "review budget permits one initial review and one bounded rereview"
                )
            if epoch and (
                epoch["predecessor_review_count"] + len(prior_reviews)
                >= epoch["cumulative_review_limit"]
            ):
                raise StateError("cumulative review limit is exhausted")
            if epoch and epoch["schema_version"] == OWNER_RESOLUTION_EPOCH_SCHEMA_VERSION:
                raise StateError(
                    "owner resolution admits no formal review; the review budget is spent"
                )
            if epoch and epoch["schema_version"] in (2, 3) and prior_reviews:
                raise StateError("terminal continuation permits only one formal review")
            has_predecessor = bool(state["predecessor_plan_digest"])
            checkpoint_claims = [
                event for event in state["events"]
                if event["event_type"] == "predecessor_checkpoint_bound"
            ]
            if (has_predecessor or checkpoint_claims) and not (
                args.predecessor_state and args.predecessor_checkpoint
            ):
                raise StateError(
                    "dependent plan review requires the predecessor state and session checkpoint"
                )
            predecessor_reference = (
                epoch["reviewer_registry"] if epoch and epoch["schema_version"] in (2, 3) else None
            )
            if args.predecessor_checkpoint:
                if not args.predecessor_state:
                    raise StateError(
                        "review predecessor checkpoint requires the predecessor execution state"
                    )
                checkpoint = read_session_checkpoint(Path(args.predecessor_checkpoint))
                if (
                    state["predecessor_plan_digest"]
                    and checkpoint["plan_digest"] != state["predecessor_plan_digest"]
                ):
                    raise StateError(
                        "review predecessor checkpoint differs from the execution ledger"
                    )
                require_claimed_session_checkpoint(
                    checkpoint,
                    Path(args.predecessor_state),
                    state,
                )
                if (
                    checkpoint_claims
                    and (
                        len(checkpoint_claims) != 1
                        or checkpoint_claims[0]["candidate_digest"]
                        != checkpoint["checkpoint_digest"]
                    )
                ):
                    raise StateError(
                        "review predecessor checkpoint differs from the claimed checkpoint"
                    )
                predecessor_reference = checkpoint["reviewer_registry"]
            receipt_digest = file_digest(receipt_path)
            if any(
                event["independent_review_receipt_digest"] == receipt_digest
                for event in state["events"]
            ):
                raise StateError("independent review receipt replay is not allowed")
            admit_reviewer_session(
                Path(args.reviewer_registry),
                reviewer_session_digest=review_receipt["reviewer_session_digest"],
                plan_digest=execution_value(state, "plan_digest"),
                run_id=state["run_id"],
                event_id=args.event_id,
                execution_genesis_digest=state["genesis_digest"],
                review_receipt_digest=receipt_digest,
                predecessor_reference=predecessor_reference,
            )
            spend_group_member_review(args)
            args.independent_review_receipt_digest = receipt_digest
            args.candidate_lifecycle_digest = review_identity
            args.review_target_digest = review_target
            args.review_attempt_id = review_attempt_id
            args.review_candidate_digest = review_candidate_digest
            args.review_specification_digests = (
                review_receipt["applicable_specification_digests"]
                if epoch
                else None
            )
        receipt = args.independent_review_receipt_digest or ""
        repair_classification: dict[str, Any] = {}
        repair_evidence = ""
        failure_evidence: dict[str, Any] = {}
        failure_evidence_digest = ""
        diagnosis_evidence: dict[str, Any] = {}
        diagnosis_evidence_digest = ""
        descope_classification: dict[str, Any] = {}
        descope_evidence_digest = ""
        descope_evidence_file = getattr(args, "descope_evidence_file", None)
        lifecycle = args.candidate_lifecycle_digest or ""
        if lifecycle:
            lifecycle_path = Path(args.lifecycle_state)
            require_lifecycle_identity(state, args.run_id, lifecycle_path)
            if args.implementation_mode == "parent_direct":
                if execution_epoch(state) is None:
                    if args.event_type == "parent_review":
                        _target, current_identity, lifecycle_bytes = (
                            parent_direct_review_identity(state)
                        )
                        if lifecycle != current_identity:
                            raise StateError(
                                "parent-direct lifecycle content digest mismatch"
                            )
                    else:
                        if (
                            not lifecycle_path.exists()
                            and not lifecycle_path.is_symlink()
                        ):
                            raise StateError(
                                "parent-direct lifecycle state is unavailable"
                            )
                        if file_digest(lifecycle_path) != lifecycle:
                            raise StateError(
                                "parent-direct lifecycle content digest mismatch"
                            )
                elif owner_resolution_epoch(state) is not None:
                    if file_digest(lifecycle_path) != lifecycle:
                        raise StateError(
                            "parent-direct lifecycle content digest mismatch"
                        )
                else:
                    _target, current_identity, lifecycle_bytes = (
                        parent_direct_review_identity(state)
                    )
                    if lifecycle != current_identity:
                        raise StateError("parent-direct lifecycle content digest mismatch")
                    if args.event_type != "parent_review":
                        recorded_identity = verify_parent_direct_lifecycle(
                            state, lifecycle_path
                        )
                        if lifecycle != recorded_identity:
                            raise StateError(
                                "parent-direct lifecycle content digest mismatch"
                            )
        if args.event_type == "parent_review" and (
            args.implementation_mode == "parent_direct" or receipt
        ):
            require_digest(receipt, "independent_review_receipt_digest")
        if args.event_type == "repair_classification":
            if not invariants:
                raise StateError("repair classification requires at least one affected invariant")
            require_digest(receipt, "independent_review_receipt_digest")
            if not args.repair_evidence_file:
                raise StateError("repair classification requires an evidence file")
            if any(event["independent_review_receipt_digest"] == receipt for event in state["events"]):
                raise StateError("independent review receipt replay is not allowed")
            if severities:
                raise StateError("repair classification cannot carry unresolved findings")
        elif args.repair_evidence_file:
            raise StateError("repair evidence is only valid for independent repair")
        if args.event_type == "authoritative_failure":
            if not args.validation_report:
                raise StateError("authoritative failure requires a validation report")
            if invariants or severities or receipt:
                raise StateError("authoritative failure cannot pre-claim diagnosis results")
            if state["authoritative_validation_events"] != 1:
                raise StateError("authoritative failure requires exactly one authoritative event")
        elif args.validation_report:
            raise StateError("validation report is only valid for authoritative failure")
        if args.event_type == "failure_diagnosis":
            require_digest(receipt, "independent_review_receipt_digest")
            if not args.diagnosis_evidence_file:
                raise StateError("failure diagnosis requires an evidence file")
            if severities:
                raise StateError("failure diagnosis cannot carry unresolved findings")
            if any(event["independent_review_receipt_digest"] == receipt for event in state["events"]):
                raise StateError("independent review receipt replay is not allowed")
        elif args.diagnosis_evidence_file:
            raise StateError("diagnosis evidence is only valid for failure diagnosis")
        if args.event_type == "descope_classification":
            if not invariants:
                raise StateError("descope classification requires at least one affected invariant")
            require_digest(receipt, "independent_review_receipt_digest")
            if not descope_evidence_file:
                raise StateError("descope classification requires an evidence file")
            if any(event["independent_review_receipt_digest"] == receipt for event in state["events"]):
                raise StateError("independent review receipt replay is not allowed")
            if severities:
                raise StateError("descope classification cannot carry unresolved findings")
        elif descope_evidence_file:
            raise StateError("descope evidence is only valid for a bounded descope")
        if args.event_type in {
            "parent_review", "scope_drift", "spec_drift", "security_boundary_drift",
            "post_authoritative_design_change",
        } and not invariants:
            raise StateError("this event requires at least one affected invariant digest")
        if args.event_type in {
            "candidate_generation", "correction_rejected", "focused_validation",
            "authoritative_validation", "authoritative_failure", "failure_diagnosis",
            "repair_classification", "descope_classification",
        }:
            require_digest(lifecycle, "candidate_lifecycle_digest")
            if lifecycle != file_digest(Path(args.lifecycle_state)):
                raise StateError("candidate lifecycle content digest mismatch")
        if args.event_type in {
            "authoritative_failure", "failure_diagnosis", "repair_classification"
        }:
            require_repository_baseline(state)
        if args.event_type == "repair_classification":
            confirmed = confirmed_diagnosis_invariant(state)
            if invariants != [confirmed]:
                raise StateError("repair classification must use the confirmed affected invariant")
            confirmed_event = next(
                event for event in state["events"]
                if event["event_type"] == "failure_diagnosis"
                and event["diagnosis_evidence"]["diagnosis_result"] == "confirmed"
            )
            if lifecycle != confirmed_event["candidate_lifecycle_digest"]:
                raise StateError("repair classification lifecycle differs from confirmed diagnosis")
            repair_classification, repair_evidence = load_repair_classification(
                Path(args.repair_evidence_file), state, invariants, receipt, lifecycle,
            )
        elif args.event_type == "authoritative_failure":
            failure_evidence, failure_evidence_digest = load_authoritative_failure(
                Path(args.validation_report), state, Path(args.lifecycle_state), lifecycle,
            )
        elif args.event_type == "failure_diagnosis":
            diagnosis_evidence, diagnosis_evidence_digest = load_diagnosis_evidence(
                Path(args.diagnosis_evidence_file), state, invariants, receipt, lifecycle,
            )
        elif args.event_type == "descope_classification":
            descope_classification, descope_evidence_digest = load_descope_classification(
                Path(descope_evidence_file), state, invariants, receipt, lifecycle,
            )
        monotonic_ns = time.monotonic_ns()
        if monotonic_ns <= state["last_monotonic_ns"]:
            monotonic_ns = state["last_monotonic_ns"] + 1
        event = {
            "sequence": len(state["events"]) + 1,
            "event_id": args.event_id,
            "event_type": args.event_type,
            "implementation_mode": args.implementation_mode,
            "invariant_digests": invariants,
            "finding_severities": severities,
            "independent_review_receipt_digest": receipt,
            "repair_classification": repair_classification,
            "repair_evidence_digest": repair_evidence,
            "candidate_lifecycle_digest": lifecycle,
            "attempt_id": getattr(args, "review_attempt_id", ""),
            "attempt_kind": "",
            "candidate_digest": getattr(args, "review_candidate_digest", ""),
            "review_outcome": "",
            "review_reason_code": "",
            "review_author": "",
            "review_evidence_digest": "",
            "review_target_digest": getattr(args, "review_target_digest", ""),
            "predecessor_plan_digest": "",
            "predecessor_accepted_candidate_digest": "",
            "predecessor_closing_event_digest": "",
            "predecessor_accepted_source_head": "",
            "accepted_source_head": "",
            "successor_run_id": "",
            "successor_plan_digest": "",
            "successor_source_head": "",
            "successor_primary_invariant_digest": "",
            "successor_genesis_digest": "",
            "elapsed_seconds": args.elapsed_seconds,
            "monotonic_ns": monotonic_ns,
            "previous_event_digest": state["event_chain_digest"],
        }
        if getattr(args, "review_specification_digests", None) is not None:
            event["review_specification_digests"] = args.review_specification_digests
        if args.event_type in {"authoritative_failure", "failure_diagnosis"}:
            event.update(
                {
                    "failure_evidence": failure_evidence,
                    "failure_evidence_digest": failure_evidence_digest,
                    "diagnosis_evidence": diagnosis_evidence,
                    "diagnosis_evidence_digest": diagnosis_evidence_digest,
                }
            )
        if args.event_type == "descope_classification":
            event.update(
                {
                    "descope_classification": descope_classification,
                    "descope_evidence_digest": descope_evidence_digest,
                }
            )
        event["event_digest"] = digest(
            json.dumps(event, sort_keys=True, separators=(",", ":"))
        )
        state["events"].append(event)
        state["last_monotonic_ns"] = monotonic_ns
        state["event_chain_digest"] = event["event_digest"]
        if args.event_type == "post_authoritative_design_change" and not state[
            "authoritative_validation_events"
        ]:
            raise StateError("post-authoritative design change requires an authoritative event")
        for key, value in derive_summary(state["events"]).items():
            state[key] = value
        validate_state(state)
        if (
            args.event_type == "parent_review"
            and args.implementation_mode == "parent_direct"
            and lifecycle
        ):
            materialized = materialize_parent_direct_lifecycle(
                state,
                Path(args.lifecycle_state),
                expected_identity=lifecycle,
                expected=lifecycle_bytes,
                allow_update=True,
            )
            if materialized != lifecycle:
                raise StateError("parent-direct lifecycle identity mismatch")
        atomic_write(path, state)


def require_lifecycle_identity(state: dict[str, Any], run_id: str, lifecycle_path: Path) -> None:
    if execution_value(state, "candidate_lifecycle_identity_digest") != lifecycle_identity_digest(
        run_id, lifecycle_path
    ):
        raise StateError("candidate lifecycle identity mismatch")


def recorded_lifecycle_path(state: dict[str, Any]) -> Path | None:
    """Return the admission-recorded lifecycle path when it verifies.

    The recorded string is recovery information only: it is trusted solely
    after the canonical destination checks pass and the lifecycle identity
    digest recomputed from the run identifier and the resolved string equals
    the digest currently bound in the ledger. A retained old-form record
    has no field and returns None. A field that is malformed, unsafe, or
    fails the digest check refuses as a corrupted record, with one verified
    exception: the finite cloud-addition continuation legitimately rebinds
    the lifecycle identity to a new path while keeping the source ledger's
    genesis record. That exception applies only when an admitted
    cloud-addition event is present and the recorded path is exactly the
    record retained in that event's fold-verified source bytes;
    the stale record then returns None and resolution falls back to the
    supplied path under the handlers' own digest verification.
    """
    value = state.get("candidate_lifecycle_path")
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise StateError("recorded lifecycle path is not a canonical string")
    path = Path(value)
    if not path.is_absolute() or str(path) != os.path.normpath(str(path)):
        raise StateError("recorded lifecycle path is not canonical")
    require_outside_repository(path, "recorded candidate lifecycle state")
    reject_symlink_ancestors(path, include_target=True)
    recorded_digest = lifecycle_identity_digest(state["run_id"], path)
    if recorded_digest == execution_value(
        state, "candidate_lifecycle_identity_digest"
    ):
        return path
    event = cloud_addition(state)
    if event is not None:
        # The stale record is genuine only if it is the exact record the
        # admission carried forward: the event's retained source bytes are
        # pinned by the fold (which verified the destination's prefix equals
        # that source), so a record equal to the source's record, under the
        # same genesis, was not rewritten after the rebinding.
        try:
            original = cloud_json(event["cloud_evidence"]["source_bytes"].encode())
        except (KeyError, TypeError, ValueError, StateError):
            original = None
        if (isinstance(original, dict)
                and original.get("genesis_digest") == state["genesis_digest"]
                and original.get("candidate_lifecycle_path") == value):
            return None
    raise StateError(
        "recorded lifecycle path does not verify against the bound lifecycle identity")


def resolve_lifecycle_path(state: dict[str, Any], supplied: str | None) -> Path | None:
    """Resolve one lifecycle-bound operation's effective lifecycle path.

    A supplied path must equal the recorded path when one exists and
    verifies against the current binding. An omitted path resolves to the
    recorded path when one exists and verifies; for a retained old-form
    record, or a genesis record left stale by a legitimate lifecycle
    rebinding, an omission resolves to None and the caller applies the
    historical refusal for its command.
    """
    recorded = recorded_lifecycle_path(state)
    if supplied is not None:
        candidate = Path(supplied)
        if recorded is not None and candidate.resolve() != recorded:
            raise StateError(
                "candidate lifecycle identity mismatch"
            )
        return candidate
    return recorded


def record_writable_attempt_start(args: argparse.Namespace) -> None:
    path = Path(args.state)
    lifecycle_path = Path(args.lifecycle_state)
    require_group_execution_permit(args.plan, "execution", args)
    with with_lock(path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        state = read_state(path)
        if state["run_id"] != args.run_id:
            raise StateError("run_id mismatch")
        if state["plan_path"] != args.plan:
            raise StateError("plan path mismatch")
        if state["state"] != "active":
            raise StateError(stopped_message(state))
        if owner_resolution_epoch(state) is not None:
            raise StateError("owner resolution admits no writable candidate attempt")
        if state["implementation_mode"] != "candidate":
            raise StateError("writable attempt start requires candidate implementation mode")
        require_review_route(state)
        require_repository_baseline(state)
        require_lifecycle_identity(state, args.run_id, lifecycle_path)
        if state["open_attempt_id"]:
            raise StateError("a writable attempt is already open in this dependency chain")
        if any(event["attempt_id"] == args.attempt_id for event in state["events"]):
            raise StateError("attempt identifier replay is not allowed")
        prior_candidate_digest = args.prior_candidate_digest or ""
        if args.attempt_kind == "correction":
            require_digest(prior_candidate_digest, "prior_candidate_digest")
            closures = [
                event for event in state["events"] if event["event_type"] == "attempt_closed"
            ]
            if (
                not closures
                or closures[-1]["review_outcome"] != "correction_requested"
                or closures[-1]["candidate_digest"] != prior_candidate_digest
            ):
                raise StateError("correction start is not bound to the parent-rejected candidate")
        elif prior_candidate_digest:
            raise StateError("only a correction start may bind a prior candidate")
        predecessor = {
            "predecessor_plan_digest": state["predecessor_plan_digest"],
            "predecessor_accepted_candidate_digest": state[
                "predecessor_accepted_candidate_digest"
            ],
            "predecessor_closing_event_digest": state["predecessor_closing_event_digest"],
            "predecessor_accepted_source_head": state["predecessor_accepted_source_head"],
        }
        if args.attempt_kind == "initial" and any(predecessor.values()):
            if not args.predecessor_state:
                raise StateError("dependent writable start requires predecessor execution state")
            if len([
                item for item in (
                    args.predecessor_checkpoint,
                    args.root_session_manifest,
                    args.reviewer_registry,
                )
                if item
            ]) not in {0, 3}:
                raise StateError(
                    "predecessor checkpoint, root session manifest, and reviewer registry "
                    "must be supplied together"
                )
            predecessor_path = Path(args.predecessor_state)
            if predecessor_path.absolute() == path.absolute():
                raise StateError("predecessor execution state cannot be the current ledger")
            require_predecessor_ancestry(
                predecessor["predecessor_accepted_source_head"], state["source_head"]
            )
            claim_predecessor_for_successor(
                predecessor_path, predecessor, state, args.elapsed_seconds
            )
            if args.predecessor_checkpoint:
                successor_resources = resource_observations_from_manifest(
                    Path(args.root_session_manifest)
                )
                claim_session_checkpoint(
                    Path(args.predecessor_checkpoint),
                    predecessor_path,
                    state,
                    successor_resources["root_session_identity"],
                    Path(args.reviewer_registry),
                )
                bind_checkpoint_to_successor_state(
                    state,
                    read_session_checkpoint(Path(args.predecessor_checkpoint)),
                )
        elif (
            args.attempt_kind == "initial"
            and args.predecessor_state
            and args.predecessor_checkpoint
            and args.root_session_manifest
            and args.reviewer_registry
        ):
            successor_resources = resource_observations_from_manifest(
                Path(args.root_session_manifest)
            )
            claim_session_checkpoint(
                Path(args.predecessor_checkpoint),
                Path(args.predecessor_state),
                state,
                successor_resources["root_session_identity"],
                Path(args.reviewer_registry),
            )
            bind_checkpoint_to_successor_state(
                state,
                read_session_checkpoint(Path(args.predecessor_checkpoint)),
            )
        elif (
            args.predecessor_state
            or args.predecessor_checkpoint
            or args.root_session_manifest
            or args.reviewer_registry
        ):
            raise StateError(
                "predecessor execution state, checkpoint, and root session manifest "
                "are valid only for an initial dependent start"
            )
        monotonic_ns = max(time.monotonic_ns(), state["last_monotonic_ns"] + 1)
        event = {
            "sequence": len(state["events"]) + 1,
            "event_id": f"start:{args.attempt_id}",
            "event_type": "writable_attempt_started",
            "implementation_mode": "candidate",
            "invariant_digests": [],
            "finding_severities": [],
            "independent_review_receipt_digest": "",
            "repair_classification": {},
            "repair_evidence_digest": "",
            "candidate_lifecycle_digest": "",
            "attempt_id": args.attempt_id,
            "attempt_kind": args.attempt_kind,
            "candidate_digest": "",
            "review_outcome": "",
            "review_reason_code": "",
            "review_author": "",
            "review_evidence_digest": "",
            "review_target_digest": "",
            **predecessor,
            "accepted_source_head": "",
            "successor_run_id": "",
            "successor_plan_digest": "",
            "successor_source_head": "",
            "successor_primary_invariant_digest": "",
            "successor_genesis_digest": "",
            "elapsed_seconds": args.elapsed_seconds,
            "monotonic_ns": monotonic_ns,
            "previous_event_digest": state["event_chain_digest"],
        }
        event["event_digest"] = digest(
            json.dumps(event, sort_keys=True, separators=(",", ":"))
        )
        state["events"].append(event)
        state["last_monotonic_ns"] = monotonic_ns
        state["event_chain_digest"] = event["event_digest"]
        for key, value in derive_summary(state["events"]).items():
            state[key] = value
        validate_state(state)
        atomic_write(path, state)


def load_candidate_lifecycle_for_close(
    path: Path, run_id: str, attempt_id: str, lifecycle_digest: str, candidate_digest: str
) -> dict[str, Any]:
    require_digest(lifecycle_digest, "candidate_lifecycle_digest")
    raw = read_external_artifact(path, "candidate lifecycle state")
    if digest(raw) != lifecycle_digest:
        raise StateError("candidate lifecycle content digest mismatch")
    try:
        lifecycle = json.loads(raw)
    except ValueError as exc:
        raise StateError("candidate lifecycle state is invalid JSON") from exc
    if not isinstance(lifecycle, dict) or set(lifecycle) != CANDIDATE_LIFECYCLE_KEYS:
        raise StateError("candidate lifecycle state has an invalid exact schema")
    if lifecycle["schema_version"] != 2 or lifecycle["orchestration_run_id"] != run_id:
        raise StateError("candidate lifecycle run identity mismatch")
    if lifecycle["plan_execution_attempt_id"] != attempt_id:
        raise StateError("candidate lifecycle attempt identity mismatch")
    for key in ("current_manifest_digest", "current_patch_digest"):
        if not isinstance(lifecycle[key], str) or not re.fullmatch(r"[0-9a-f]{64}", lifecycle[key]):
            raise StateError(f"candidate lifecycle state has an invalid digest: {key}")
    for key in (
        "correction_round", "candidate_generations", "focused_validation_count",
        "authoritative_validation_count", "parent_review_rejections",
    ):
        value = lifecycle[key]
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 3:
            raise StateError(f"candidate lifecycle state has an invalid counter: {key}")
    if lifecycle["candidate_generations"] != lifecycle["correction_round"] + 1 or lifecycle[
        "parent_review_rejections"
    ] != lifecycle["correction_round"]:
        raise StateError("candidate lifecycle state has inconsistent correction lineage")
    if not isinstance(lifecycle["focused_required"], bool):
        raise StateError("candidate lifecycle focused_required must be boolean")
    phase = lifecycle["phase"]
    if phase not in {
        "admitted", "focused_passed", "focused_failed", "focused_running",
        "authoritative_passed", "authoritative_failed", "authoritative_running",
        "applying", "applied",
    }:
        raise StateError("candidate lifecycle state has an invalid phase")
    focused_count = lifecycle["focused_validation_count"]
    authoritative_count = lifecycle["authoritative_validation_count"]
    if phase == "admitted" and (focused_count or authoritative_count):
        raise StateError("candidate lifecycle admitted phase has validation events")
    if phase.startswith("focused_") and (focused_count != 1 or authoritative_count != 0):
        raise StateError("candidate lifecycle focused phase has inconsistent counters")
    if phase in {
        "authoritative_running", "authoritative_passed", "authoritative_failed",
        "applying", "applied",
    } and (authoritative_count != 1 or (lifecycle["focused_required"] and focused_count != 1)):
        raise StateError("candidate lifecycle authoritative phase has inconsistent counters")
    manifest_digest = lifecycle["current_manifest_digest"]
    if candidate_digest != f"sha256:{manifest_digest}":
        raise StateError("candidate identifier differs from the lifecycle manifest")
    return lifecycle


def load_candidate_manifest_for_close(
    path: Path,
    state: dict[str, Any],
    attempt_id: str,
    candidate_digest: str,
    lifecycle: dict[str, Any],
) -> dict[str, Any]:
    raw = read_external_artifact(
        path, "candidate manifest", CANDIDATE_MANIFEST_MAX_BYTES
    )
    if digest(raw) != candidate_digest:
        raise StateError("candidate manifest digest mismatch")
    try:
        manifest = json.loads(raw)
    except ValueError as exc:
        raise StateError("candidate manifest is invalid JSON") from exc
    if not isinstance(manifest, dict):
        raise StateError("candidate manifest must be a JSON object")
    expected = {
        "orchestration_run_id": state["run_id"],
        "plan_path": state["plan_path"],
        "plan_digest": execution_value(state, "plan_digest").removeprefix("sha256:"),
        "source_head": execution_value(state, "source_head"),
        "plan_execution_attempt_id": attempt_id,
    }
    if any(manifest.get(key) != value for key, value in expected.items()):
        raise StateError("candidate manifest differs from the ledger run baseline or attempt")
    patch_digest = manifest.get("patch_digest")
    if not isinstance(patch_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", patch_digest):
        raise StateError("candidate manifest has an invalid patch digest")
    if lifecycle["current_manifest_digest"] != candidate_digest.removeprefix("sha256:"):
        raise StateError("candidate manifest is not the current lifecycle leaf")
    if lifecycle["current_patch_digest"] != patch_digest:
        raise StateError("candidate manifest patch differs from the lifecycle leaf")
    return manifest


def require_accepted_candidate_commit(
    state: dict[str, Any], manifest: dict[str, Any], accepted_source_head: str
) -> None:
    if not re.fullmatch(r"[0-9a-f]{40}", accepted_source_head):
        raise StateError("accepted source HEAD must be a full Git object id")
    root = repository_root()
    require_clean_repository(root)
    if current_head(root) != accepted_source_head:
        raise StateError("accepted source HEAD differs from the current clean repository")
    require_predecessor_ancestry(execution_value(state, "source_head"), accepted_source_head)
    commit_line = git_output(
        root, "rev-list", "--parents", "-n", "1", accepted_source_head
    ).decode().strip().split()
    if commit_line != [accepted_source_head, execution_value(state, "source_head")]:
        raise StateError("accepted source must be exactly one non-merge commit after the ledger baseline")
    patch = git_output(
        root, "diff", "--binary", "--full-index", execution_value(state, "source_head"), accepted_source_head, "--"
    )
    if hashlib.sha256(patch).hexdigest() != manifest["patch_digest"]:
        raise StateError("accepted source commit does not exactly contain the admitted candidate")


def record_attempt_close(args: argparse.Namespace) -> None:
    path = Path(args.state)
    lifecycle_path = Path(args.lifecycle_state)
    with with_lock(path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        state = read_state(path)
        if state["run_id"] != args.run_id:
            raise StateError("run_id mismatch")
        if state["state"] != "active":
            raise StateError(stopped_message(state))
        require_lifecycle_identity(state, args.run_id, lifecycle_path)
        if not state["open_attempt_id"] or state["open_attempt_id"] != args.attempt_id:
            raise StateError("attempt closure does not match the open writable attempt")
        if args.review_author != "parent":
            raise StateError("review outcome reason must be parent-authored")
        evidence_digest = require_digest(args.review_evidence_digest, "review_evidence_digest")
        reason = args.review_reason_code or ""
        if args.outcome == "accepted":
            if reason:
                raise StateError("accepted attempt closure cannot include a review reason code")
        elif reason not in REVIEW_REASON_CODES:
            raise StateError("unknown review reason code")
        invariants = args.invariant_digest or []
        if len(invariants) != len(set(invariants)):
            raise StateError("invariant digests must be unique")
        for invariant in invariants:
            require_digest(invariant, "invariant_digest")
        if reason == "multiple_invariants_coupled":
            if len(invariants) < 2 or state["primary_invariant_digest"] not in invariants:
                raise StateError(
                    "multiple_invariants_coupled requires the primary and another affected invariant"
                )
        elif invariants != [state["primary_invariant_digest"]]:
            raise StateError("attempt closure must bind the primary invariant")
        candidate_digest = args.candidate_digest or ""
        lifecycle_digest = args.candidate_lifecycle_digest or ""
        lifecycle: dict[str, Any] | None = None
        manifest: dict[str, Any] | None = None
        if candidate_digest:
            require_digest(candidate_digest, "candidate_digest")
            if any(
                event["event_type"] == "attempt_closed"
                and event["candidate_digest"] == candidate_digest
                for event in state["events"]
                if event["candidate_digest"]
            ):
                raise StateError("candidate identifier replay is not allowed")
            lifecycle = load_candidate_lifecycle_for_close(
                lifecycle_path, args.run_id, args.attempt_id, lifecycle_digest, candidate_digest
            )
            if args.candidate_manifest:
                manifest = load_candidate_manifest_for_close(
                    Path(args.candidate_manifest), state, args.attempt_id, candidate_digest, lifecycle
                )
        elif lifecycle_digest or args.candidate_manifest:
            raise StateError("candidate lifecycle and manifest require a candidate identifier")
        accepted_source_head = args.accepted_source_head or ""
        if args.outcome == "accepted":
            if lifecycle is None or lifecycle.get("phase") != "applied":
                raise StateError("accepted attempt closure requires an applied candidate lifecycle")
            if manifest is None or not accepted_source_head:
                raise StateError("accepted closure requires candidate and source-commit evidence")
            require_accepted_candidate_commit(state, manifest, accepted_source_head)
            accepted_target = f"sha256:{manifest['patch_digest']}"
            accepted_identity = review_candidate_identity_digest(
                args.attempt_id, candidate_digest, accepted_target
            )
            matching_reviews = [
                event for event in state["events"]
                if event["event_type"] == "parent_review"
                and event["candidate_lifecycle_digest"] == accepted_identity
                and event["attempt_id"] == args.attempt_id
                and event["candidate_digest"] == candidate_digest
                and event["review_target_digest"] == accepted_target
            ]
            if not matching_reviews:
                raise StateError("accepted candidate identity lacks a bounded review")
            if set(matching_reviews[-1]["finding_severities"]) & {"High", "Medium"}:
                raise StateError("accepted candidate review has unresolved findings")
        else:
            if accepted_source_head:
                raise StateError("only an accepted closure may record an accepted source HEAD")
            require_repository_baseline(state)
        monotonic_ns = max(time.monotonic_ns(), state["last_monotonic_ns"] + 1)
        event = {
            "sequence": len(state["events"]) + 1,
            "event_id": f"close:{args.attempt_id}",
            "event_type": "attempt_closed",
            "implementation_mode": "candidate",
            "invariant_digests": invariants,
            "finding_severities": [],
            "independent_review_receipt_digest": "",
            "repair_classification": {},
            "repair_evidence_digest": "",
            "candidate_lifecycle_digest": lifecycle_digest,
            "attempt_id": args.attempt_id,
            "attempt_kind": "",
            "candidate_digest": candidate_digest,
            "review_outcome": args.outcome,
            "review_reason_code": reason,
            "review_author": "parent",
            "review_evidence_digest": evidence_digest,
            "review_target_digest": (
                f"sha256:{manifest['patch_digest']}" if manifest is not None else ""
            ),
            "predecessor_plan_digest": "",
            "predecessor_accepted_candidate_digest": "",
            "predecessor_closing_event_digest": "",
            "predecessor_accepted_source_head": "",
            "accepted_source_head": accepted_source_head,
            "successor_run_id": "",
            "successor_plan_digest": "",
            "successor_source_head": "",
            "successor_primary_invariant_digest": "",
            "successor_genesis_digest": "",
            "elapsed_seconds": args.elapsed_seconds,
            "monotonic_ns": monotonic_ns,
            "previous_event_digest": state["event_chain_digest"],
        }
        event["event_digest"] = digest(
            json.dumps(event, sort_keys=True, separators=(",", ":"))
        )
        state["events"].append(event)
        state["last_monotonic_ns"] = monotonic_ns
        state["event_chain_digest"] = event["event_digest"]
        for key, value in derive_summary(state["events"]).items():
            state[key] = value
        validate_state(state)
        atomic_write(path, state)


def record_owner_acceptance(args: argparse.Namespace) -> None:
    """Record the separate owner decision that closes one owner resolution.

    The correction and its acceptance are two decisions, so this refuses unless
    the bounded correction has already passed focused and authoritative
    validation, and it binds the exact content identity of that correction. A
    later edit inside the allowed paths therefore invalidates the acceptance at
    the completion gate instead of passing unnoticed.
    """

    path = Path(args.state)
    with with_lock(path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        state = read_state(path)
        if state["run_id"] != args.run_id:
            raise StateError("run_id mismatch")
        if state["state"] != "active":
            raise StateError(stopped_message(state))
        epoch = owner_resolution_epoch(state)
        if epoch is None:
            raise StateError("owner acceptance requires an owner-resolution epoch")
        if not ID_RE.fullmatch(args.event_id):
            raise StateError("invalid event_id")
        if any(event["event_id"] == args.event_id for event in state["events"]):
            raise StateError("event replay is not allowed")
        require_repository_baseline(state)
        record, _record_digest = read_private_json(
            Path(args.acceptance), "owner acceptance"
        )
        validate_owner_acceptance_shape(record, state, epoch, state["events"])
        current = owner_resolution_diff_digest(
            repository_root(), state["source_head"], epoch["allowed_paths"]
        )
        if record["resolution_diff_digest"] != current:
            raise StateError(
                "owner acceptance does not bind the current owner-resolution correction"
            )
        event = empty_execution_event(
            state, event_id=args.event_id, event_type="owner_acceptance"
        )
        event["elapsed_seconds"] = args.elapsed_seconds
        event["owner_acceptance"] = record
        event["owner_acceptance_digest"] = canonical_digest(record)
        event["event_digest"] = canonical_digest(event)
        state["events"].append(event)
        state["last_monotonic_ns"] = event["monotonic_ns"]
        state["event_chain_digest"] = event["event_digest"]
        validate_state(state)
        atomic_write(path, state)


def check_gate(args: argparse.Namespace) -> None:
    path = Path(args.state)
    with with_lock(path) as lock:
        # Runner operations already hold a shared execution lease on this lock.
        fcntl.flock(lock.fileno(), fcntl.LOCK_SH)
        check_gate_locked(args, read_state(path))


def check_gate_locked(args: argparse.Namespace, state: dict[str, Any]) -> None:
    if cloud_addition(state) and execution_value(state, "cloud_owner")["budget"]["deadline_unix_s"] <= time.time():
        raise StateError("finite working allowance expired")
    if state["run_id"] != args.run_id:
        raise StateError("run_id mismatch")
    if args.operation in {"execution", "completion", "archive"}:
        require_group_execution_permit(state["plan_path"], args.operation, args)
    repair_plan = args.operation == "repair_plan"
    diagnosis_read = (
        state["state"] == "diagnosis_required" and args.operation == "diagnosis_read"
    )
    repair_plan_allowed = state["state"] == "repair_required" and repair_plan
    descope_plan = args.operation == "descope_plan"
    descope_plan_allowed = state["state"] == "descope_required" and descope_plan
    if state["state"] != "active" and not diagnosis_read and not repair_plan_allowed and (
        not descope_plan_allowed
    ):
        raise StateError(stopped_message(state))
    if repair_plan and state["state"] != "repair_required":
        raise StateError("repair-plan gate requires a confirmed independent repair classification")
    if descope_plan and state["state"] != "descope_required":
        raise StateError("descope-plan gate requires a bounded acceptance reduction classification")
    if args.plan and state["plan_path"] != args.plan:
        raise StateError("plan path mismatch")
    if args.open_attempt_id and state["open_attempt_id"] != args.open_attempt_id:
        raise StateError("plan execution attempt is no longer the exact open writable attempt")
    if args.operation == "execution":
        require_review_route(state)
    if review_mode(state) == "delegated_cloud" and args.operation in {"completion", "archive"}:
        require_cloud_completion(state)
    resolution_epoch = owner_resolution_epoch(state)
    if resolution_epoch is not None and args.operation in {"completion", "archive"}:
        acceptances = [
            event for event in state["events"] if event["event_type"] == "owner_acceptance"
        ]
        if len(acceptances) != 1:
            raise StateError(
                "owner resolution requires one recorded owner acceptance before completion"
            )
        record = acceptances[0]["owner_acceptance"]
        current = owner_resolution_diff_digest(
            repository_root(), execution_value(state, "source_head"), resolution_epoch["allowed_paths"]
        )
        if record["resolution_diff_digest"] != current:
            raise StateError(
                "owner-resolution correction changed after the owner acceptance"
            )
    require_repository_baseline(state)
    if args.lifecycle_state and execution_value(state, "candidate_lifecycle_identity_digest") != lifecycle_identity_digest(
        args.run_id, Path(args.lifecycle_state)
    ):
        raise StateError("candidate lifecycle identity mismatch")
    epoch = execution_epoch(state)
    if (
        state["implementation_mode"] == "parent_direct"
        and epoch is not None
        and resolution_epoch is None
        and args.operation in {
            "completion", "archive", "repair_plan", "descope_plan"
        }
    ):
        reviewed_identity = latest_formal_parent_direct_review_digest(state)
        current_identity = parent_direct_review_identity(state)[1]
        if current_identity != reviewed_identity:
            raise StateError(
                "current parent-direct diff lacks a matching recorded formal review"
            )
    latest_lifecycle = latest_recorded_lifecycle_digest(state)
    if latest_lifecycle:
        if not args.lifecycle_state:
            raise StateError("candidate lifecycle is required after a lifecycle-bound event")
        lifecycle_path = Path(args.lifecycle_state)
        if state["implementation_mode"] == "parent_direct":
            if epoch is None:
                lifecycle_digest = file_digest(lifecycle_path)
                if lifecycle_digest != latest_lifecycle:
                    raise StateError(
                        "candidate lifecycle changed after the latest budget event"
                    )
                return
            if resolution_epoch is not None:
                lifecycle_digest = file_digest(lifecycle_path)
                if lifecycle_digest != latest_lifecycle:
                    raise StateError(
                        "candidate lifecycle changed after the latest budget event"
                    )
                return
            raw = read_external_artifact(
                lifecycle_path, "parent-direct lifecycle state"
            )
            lifecycle_digest = digest(raw)
            if lifecycle_digest != latest_lifecycle:
                raise StateError(
                    "candidate lifecycle changed after the latest budget event"
                )
            try:
                validate_parent_direct_lifecycle(raw, state)
            except StateError as canonical_error:
                if epoch is None:
                    return
                try:
                    validate_legacy_parent_direct_lifecycle(raw, state)
                except StateError:
                    raise canonical_error
                current_identity = parent_direct_review_identity(state)[1]
                if current_identity != latest_parent_direct_review_digest(state):
                    raise StateError(
                        "current parent-direct diff differs from the recorded review"
                    )
            else:
                current_identity = parent_direct_review_identity(state)[1]
                if current_identity != latest_lifecycle:
                    raise StateError(
                        "current parent-direct diff differs from the recorded lifecycle"
                    )
        else:
            lifecycle_digest = file_digest(lifecycle_path)
        if lifecycle_digest != latest_lifecycle:
            raise StateError("candidate lifecycle changed after the latest budget event")



# Schema 8 is a prospective parent-direct execution mode. The legacy reducers,
# limits and serialized schemas above remain unchanged for historical records.
NECESSITY_POLICY_KEYS = {
    "schema_version", "policy_version", "repeat_policy", "execution_mode",
    "owner_instruction", "owner_source", "controller_adoption_commit",
    "safety", "historical_references", "unknown_historical_consumption",
}
NECESSITY_SAFETY = {
    "independent_review": True, "mandatory_validation": True,
    "subscription_only": True, "new_payment": False,
    "scope_expansion": False, "refusal_bypass": False,
}
NECESSITY_WORK_KEYS = {
    "route", "preflight", "review", "assessment", "open_review",
    "open_correction", "failure", "diagnosis", "focused", "authoritative",
    "hold", "accepted", "review_requests", "formal_reviews",
    "classification", "interrupted_correction",
    "corrections_started", "corrections_completed", "diagnosis_attempts", "reconstructions",
}
NECESSITY_COUNTERS = {
    "review_requests", "formal_reviews", "corrections_started",
    "corrections_completed", "diagnosis_attempts", "reconstructions",
}
NECESSITY_IDENTITY_KEYS = (
    "schema_version", "run_id", "plan_path", "plan_digest", "source_head",
    "primary_invariant_digest", "candidate_lifecycle_identity_digest",
    "implementation_mode", "execution_policy", "reviewer_registry",
    "reviewer_registry_path", "prior_execution",
)
NECESSITY_EVENT_KEYS = {
    "schema_version", "sequence", "event_id", "event_type", "target_digest",
    "evidence", "elapsed_seconds", "monotonic_ns", "previous_event_digest",
    "event_digest",
}
NECESSITY_REPLAN_EVENTS = {
    "scope_drift", "spec_drift", "security_boundary_drift",
    "multiple_independent_invariants", "post_authoritative_design_change",
}
NECESSITY_ALLOWED_EVENTS = NECESSITY_RECORD_TYPES | NECESSITY_REPLAN_EVENTS | {
    "review_route_checked", "adversarial_preflight", "parent_review",
    "focused_validation", "authoritative_validation", "failure_diagnosis",
    "elapsed_checkpoint", "implementation_accepted", "execution_retired",
}
RETIREMENT_EVENT_KIND = "execution_retired"
RETIREMENT_TRANSITION_KIND = "retired_fresh_successor"
RETIREMENT_RULES_ID = "unstarted_fresh_retirement_v1"
RETIREMENT_INSTRUCTION_TYPE = "unstarted_fresh_retirement_instruction"
ADVANCEMENT_DIGEST_VERSION = 1
ADVANCEMENT_INSTRUCTION_TYPE = "retirement_advancement_instruction"
NECESSITY_ADVANCEMENT_INSTRUCTION_KEYS = {
    "schema_version", "record_type", "instruction", "advancement_digest",
    "definition_version", "anchor", "execution_genesis_digest", "plan_digest",
}
RETIREMENT_EVIDENCE_KEYS = {
    "owner_instruction", "retired_genesis_digest", "retired_event_chain_digest",
    "eligibility", "predecessor", "recorded_pin", "current_pin", "lifecycle_path",
}
RETIREMENT_ELIGIBILITY_KEYS = {
    "rules", "counters", "current_work_digest", "writable_attempt_starts",
    "event_kind_counts",
}
RETIREMENT_BENIGN_EVENT_KINDS = {"review_route_checked", "elapsed_checkpoint"}
RETIREMENT_LIFECYCLE_REQUIRED_COMMANDS = {"record", "review", "preflight"}


def necessity_private_read(path: Path, maximum: int = EXECUTION_STATE_MAX_BYTES) -> bytes:
    reject_symlink_ancestors(path, include_target=True)
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        metadata = os.fstat(descriptor)
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                or metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) != 0o600):
            raise StateError("prospective evidence must be owned, private and single-link")
        data = os.read(descriptor, maximum + 1)
        if len(data) > maximum:
            raise StateError("prospective individual record exceeds its size bound")
        fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid",
                  "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        identity = tuple(getattr(metadata, field) for field in fields)
        if any(tuple(getattr(observed, field) for field in fields) != identity
               for observed in (os.fstat(descriptor), path.stat(follow_symlinks=False))):
            raise StateError("prospective private evidence changed while being observed")
        return data
    finally:
        os.close(descriptor)


def necessity_bytes(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def necessity_common_identity(root: Path) -> str:
    common = git_output(root, "rev-parse", "--git-common-dir").decode().strip()
    return digest(str((root / common).resolve()))


def necessity_index(root: Path) -> Path:
    import pwd
    origin = subprocess.run(["git", "config", "--get", "remote.origin.url"], cwd=root,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            env=sanitized_git_environment())
    if origin.returncode != 0:
        common = git_output(root, "rev-parse", "--git-common-dir").decode().strip()
        return (root / common).resolve() / "project-agent-workflow-current-execution.json"
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    return home / ".local/state/project-agent-workflow/current-executions" / (
        necessity_common_identity(root).removeprefix("sha256:") + ".json"
    )


def necessity_private_destination(value: str, label: str) -> Path:
    cloud_text(value, label, 4096)
    path = Path(value)
    if not path.is_absolute() or str(path) != os.path.normpath(str(path)):
        raise StateError(label + " is not canonical")
    require_outside_repository(path, label)
    reject_symlink_ancestors(path, include_target=True)
    return path


def necessity_pointer(root: Path) -> dict[str, Any]:
    value = cloud_exact(cloud_json(necessity_private_read(necessity_index(root))),
        {"schema_version", "repository_digest", "state_path", "genesis_digest"}, "current execution pointer")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise StateError("current execution pointer protocol is unsupported")
    if value["repository_digest"] != necessity_common_identity(root):
        raise StateError("current execution pointer belongs to another repository")
    require_digest(value["genesis_digest"], "current execution genesis")
    necessity_private_destination(value["state_path"], "current execution path")
    return value


def necessity_policy(path: str, commit: str | None, *, adopted: bool) -> dict[str, Any]:
    root = repository_root()
    relative = Path(path)
    if (relative.is_absolute() or ".." in relative.parts or relative.as_posix() != path
            or path != "docs/agent/delegation-policy.json"):
        raise StateError("execution policy must be the canonical docs/agent/delegation-policy.json")
    reject_symlink_ancestors(root / path, include_target=True)
    _mode, raw = open_read(root / path, MAX_BYTES)
    if len(raw) > MAX_BYTES:
        raise StateError("execution policy exceeds its individual bound")
    value = cloud_exact(cloud_json(raw), NECESSITY_POLICY_KEYS, "prospective policy")
    if (type(value["schema_version"]) is not int or value["schema_version"] != 1
            or value["policy_version"] != NECESSITY_POLICY_VERSION
            or value["repeat_policy"] != "necessity"
            or value["execution_mode"] != "parent_direct"
            or value["safety"] != NECESSITY_SAFETY
            or type(value["unknown_historical_consumption"]) is not bool):
        raise StateError("unsupported or weakened prospective policy")
    references = value["historical_references"]
    if not isinstance(references, list) or len(references) > 8:
        raise StateError("historical references must be bounded pointers, not raw history")
    for reference in references:
        cloud_text(reference, "historical reference", 400)
    if value["owner_instruction"] is None and value["owner_source"] is None:
        if adopted:
            raise StateError("generated defaults supply no owner authorization")
    else:
        cloud_text(value["owner_instruction"], "actual owner instruction", 400)
        cloud_text(value["owner_source"], "actual owner source", 400)
        if value["owner_instruction"].strip().lower() in PLACEHOLDER_AUTHORIZATIONS:
            raise StateError("prospective policy needs an actual owner instruction")
    controller_commit = value["controller_adoption_commit"]
    if controller_commit is not None and not re.fullmatch(r"[0-9a-f]{40}", controller_commit):
        raise StateError("controller adoption must bind one exact commit")
    if adopted:
        if not controller_commit:
            raise StateError("controller operational adoption is pending; no legacy-limit fallback")
        if not commit or not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise StateError("prospective admission needs the exact published policy commit")
        if git_output(root, "show", f"{commit}:{path}") != raw:
            raise StateError("working policy differs from its published adoption bytes")
        require_predecessor_ancestry(controller_commit, commit)
        require_predecessor_ancestry(commit, current_head(root))
    return {"path": path, "commit": commit, "digest": digest(raw), "value": value,
            "repository_digest": necessity_common_identity(root)}


def necessity_control_paths(root: Path) -> list[tuple[str, Path]]:
    physical = Path(__file__).resolve().parent
    managed = (root / ".project-agent-workflow/scripts/plan-execution-state.py").is_file()
    prefix = ".project-agent-workflow/scripts/" if managed else "scripts/"
    paths = [(prefix + name, physical / name) for name in (
        "plan-execution-state.py", "check-agent-log-manifest.py", "plan_validation_commands.py",
        "restructure-plan.py", "parallel-plan-state.py"
    )]
    guard = next((candidate for candidate in (physical / "worktree_guard.py",
        physical / "project_workflow/worktree_guard.py") if candidate.is_file()),
        physical / "worktree_guard.py")
    guard_relative = prefix + guard.relative_to(physical).as_posix()
    paths.append((guard_relative, guard))
    repair = next((candidate for candidate in (physical / "repair_validation.py",
        physical / "project_workflow/repair_validation.py") if candidate.is_file()),
        physical / "repair_validation.py")
    paths.append((prefix + repair.relative_to(physical).as_posix(), repair))
    parallel = next((candidate for candidate in (guard.with_name("parallel-plan-state.py"),
        guard.parent.parent / "parallel-plan-state.py") if candidate.is_file()), None)
    if parallel is not None and parallel != physical / "parallel-plan-state.py":
        paths.append((str(Path(guard_relative).parent / parallel.relative_to(guard.parent))
            if parallel.parent == guard.parent else str(Path(guard_relative).parent.parent / parallel.name), parallel))
    if managed:
        paths.append((prefix + "agent_log_manifest.py", physical / "agent_log_manifest.py"))
    else:
        paths.extend((
            ("template/.project-agent-workflow/scripts/agent_log_manifest.py",
             physical.parent / "template/.project-agent-workflow/scripts/agent_log_manifest.py"),
            ("template/.project-agent-workflow/scripts/check-agent-log-manifest.py",
             physical.parent / "template/.project-agent-workflow/scripts/check-agent-log-manifest.py"),
        ))
        alternate = root / ".project-agent-workflow/scripts/worktree_guard.py"
        if alternate.is_file():
            paths.append((".project-agent-workflow/scripts/worktree_guard.py", alternate))
    for relative, executable in tuple(paths):
        if executable.name != "parallel-plan-state.py":
            continue
        adjacent = executable.with_name("plan_validation_commands.py")
        parser_relative = str(Path(relative).with_name(adjacent.name))
        if all(label != parser_relative for label, _path in paths):
            paths.append((parser_relative, adjacent))
    routing = ".project-agent-workflow/docs/agent/spec-index.yaml" if (root / ".project-agent-workflow/docs/agent/spec-index.yaml").exists() else "docs/agent/spec-index.yaml"
    paths.append((routing, root / routing))
    return paths


def necessity_published_module(path: Path, name: str, *, data_root: Path | None = None) -> ModuleType:
    root = repository_root()
    policy = necessity_policy("docs/agent/delegation-policy.json", None, adopted=False)
    commit = policy["value"]["controller_adoption_commit"] or current_head(root)
    matches = [relative for relative, physical in necessity_control_paths(root)
               if physical.resolve() == path.resolve()]
    native_dependency = False
    if not matches:
        # These unchanged native primitives are selected from adopted Git, not
        # imported from a candidate checkout or added to ordinary startup gates.
        base = Path(__file__).resolve().parent
        prefix = ".project-agent-workflow/scripts/" if (root / ".project-agent-workflow/scripts/plan-execution-state.py").is_file() else "scripts/"
        matches = [
            prefix + candidate.relative_to(base).as_posix()
            for filename in ("native_review_execution.py", "parent_authority.py", "process_runtime.py")
            for candidate in (base / filename, base / "project_workflow" / filename)
            if candidate.resolve() == path.resolve()
        ]
        native_dependency = bool(matches)
    if len(matches) != 1:
        raise StateError("prospective module has no unique published executable binding")
    if native_dependency:
        entry = git_output(root, "ls-tree", "-lz", commit, "--", matches[0])
        metadata, separator, filename = entry.partition(b"\t")
        fields = metadata.split()
        if (not separator or filename != matches[0].encode() + b"\0" or len(fields) != 4
                or fields[0] not in {b"100644", b"100755"} or fields[1] != b"blob"
                or not fields[3].isdigit() or not 0 < int(fields[3]) <= 256 * 1024):
            raise StateError("native dependency is not a bounded adopted regular source blob")
        raw = git_output(root, "cat-file", "blob", fields[2].decode("ascii"))
        if len(raw) != int(fields[3]):
            raise StateError("native dependency differs from its adopted source blob")
    else:
        raw = git_output(root, "show", f"{commit}:{matches[0]}")
    module = ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    # Select trusted published code before choosing the repository data it reads.
    with (contextlib.chdir(data_root) if data_root is not None else contextlib.nullcontext()):
        exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def necessity_repair_validation() -> ModuleType:
    physical = next(path for _relative, path in necessity_control_paths(repository_root())
                    if path.name == "repair_validation.py")
    return necessity_published_module(physical, "necessity_repair_validation")


def necessity_reconstruction_module(*, data_root: Path | None = None):
    # Execute the exact published source; never an unpublished file or timestamp cache.
    return necessity_published_module(Path(__file__).resolve().with_name("restructure-plan.py"),
                                      "necessity_reconstruction", data_root=data_root)


def necessity_task_plan_identity(plan: str, record: dict[str, Any], guard: ModuleType, root: Path,
                                *, retained_lifecycle: str | None = None) -> None:
    """Verify historical plan identity without granting a lease or live binding."""
    if record["task"]["identity"]["path"] == plan:
        return
    # Only published, fully promoted lineage can match an original task to a
    # later plan. This identity check grants no live write authority.
    module = necessity_reconstruction_module(data_root=root)
    try:
        verified = module.verify_repository_contracts()
        live = verified["live_successors"].get(plan)
        permitted = {"active"}
        if retained_lifecycle is not None:
            permitted.add(retained_lifecycle)
        if live is None or live["role"] != "successor" or live["lifecycle"] not in permitted:
            raise StateError("prospective task ownership has no verified permitted promoted successor")
        contract_path = live["contract_path"]
        cursor, seen = plan, set()
        tip = record["accepted_tip"]
        if guard.git(root, "merge-base", "--is-ancestor", tip, current_head(root), check=False).returncode:
            raise StateError("promoted task publication is not an ancestor of this checkout")
        while contract_path not in seen:
            seen.add(contract_path)
            raw = necessity_published(contract_path, data_root=root)
            if (digest(raw) != verified["contract_digests"].get(contract_path)
                    or git_output(root, "show", f"{tip}:{contract_path}") != raw):
                raise StateError("promoted task contract is not bound to its retained publication")
            contract = json.loads(raw)
            sources, successors = contract.get("sources", []), contract.get("successors", [])
            if (contract.get("schema_version") != 4 or len(sources) != 1 or len(successors) != 1
                    or successors[0]["path"] != cursor or not contract.get("promoted_dirty_paths")
                    or contract["promoted_dirty_paths"] != contract.get("dirty_product_paths")
                    or re.findall(r"^implementation_mode: (.+)$", successors[0]["content"], re.MULTILINE)
                    != ["parent_direct"]):
                raise StateError("task ownership requires a fully promoted serial parent-direct successor")
            source = sources[0]
            if source["path"] == record["task"]["identity"]["path"]:
                return
            if source.get("source_kind") != "contract_successor":
                break
            cursor = source["path"]
            contract_path = source["source_contract_path"]
        raise StateError("promoted successor does not descend from this exact bound task")
    except module.RestructureError as exc:
        raise StateError(str(exc)) from exc


def necessity_task_binding(plan: str, action: str, *, retained_lifecycle: str | None = None,
                           data_root: Path | None = None) -> Any:
    if retained_lifecycle not in {None, "checked", "replanned"}:
        raise StateError("unsupported retained task lifecycle")
    root = data_root if data_root is not None else repository_root()
    parallel = necessity_published_module(Path(__file__).resolve().with_name("parallel-plan-state.py"),
                                          "necessity_serial_group_authority")
    try:
        if parallel.enrolled_member(root, plan) is not None:
            raise StateError("prospective serial execution cannot own an enrolled parallel member")
    except parallel.GroupError as exc:
        raise StateError(str(exc)) from exc
    guard_path = next(physical for _relative, physical in necessity_control_paths(repository_root())
                      if physical.name == "worktree_guard.py"
                      and physical.parent in {Path(__file__).resolve().parent,
                                              Path(__file__).resolve().parent / "project_workflow"})
    guard = necessity_published_module(guard_path, "necessity_live_worktree_guard")
    try:
        binding = guard.require_task_worktree(root, kind="plan", action=action)
    except guard.WorktreeError as exc:
        raise StateError(str(exc)) from exc
    if binding is not None:
        necessity_task_plan_identity(plan, binding.record, guard, root, retained_lifecycle=retained_lifecycle)
    return binding


def necessity_active_rows(text: str) -> list[list[str]]:
    module = necessity_reconstruction_module()
    try:
        return [list(row) for row in module.parse_active_index(text)]
    except module.ActiveIndexError as exc:
        raise StateError(str(exc)) from exc


def necessity_lifecycle_paths(state: dict[str, Any], plan: Path) -> set[str]:
    root = repository_root()
    index = "docs/plan/plan.md"
    before = necessity_active_rows(git_output(root, "show", f"{state['source_head']}:{index}").decode())
    reject_symlink_ancestors(root / index, include_target=True)
    after = necessity_active_rows((root / index).read_text(encoding="utf-8"))
    own = [row for row in before if row[1] == state["plan_path"]]
    remaining = [row for row in after if row[1] == state["plan_path"]]
    if (len(own) != 1 or len(remaining) > 1
            or [row for row in before if row[1] != state["plan_path"]]
            != [row for row in after if row[1] != state["plan_path"]]):
        raise StateError("prospective lifecycle changed another obligation")
    module = necessity_reconstruction_module()
    status = module.scalar(module.parse_manifest(plan.read_text()), "status")
    paths = {index, state["plan_path"], plan.relative_to(root).as_posix()}
    if remaining:
        if (remaining[0][:2] != own[0][:2] or status != remaining[0][2]
                or status not in {"in_progress", "deferred", "ready_to_archive", "replan_required"}
                or plan != root / state["plan_path"]):
            raise StateError("prospective lifecycle status or identity contradicts the plan")
        if status == "ready_to_archive" and state["state"] != "accepted":
            raise StateError("unaccepted execution cannot become ready to archive")
    else:
        if plan == root / state["plan_path"] or status != "checked" or state["state"] != "accepted":
            raise StateError("prospective lifecycle dropped an unaccepted or unarchived obligation")
        checked = "docs/plan/checked.md"
        reject_symlink_ancestors(root / checked, include_target=True)
        old = git_output(root, "show", f"{state['source_head']}:{checked}").decode()
        new = (root / checked).read_text(encoding="utf-8")
        row = own[0][0] + "\t" + plan.relative_to(root).as_posix()
        if not new.startswith(old) or new[len(old):].strip() != row:
            raise StateError("prospective checked index is not the exact append-only archival transition")
        paths.add(checked)
        changed = git_output(root, "diff", "--name-only", "-z", state["source_head"], "--").decode().split("\0")
        for relative in changed:
            if relative in paths or not relative.startswith(("docs/plan/active/", "docs/plan/backlog/")):
                continue
            candidate = root / relative
            reject_symlink_ancestors(candidate, include_target=True)
            original = git_output(root, "show", f"{state['source_head']}:{relative}").decode()
            try:
                expected = module.rewrite_context_file_entries(original,
                    {state["plan_path"]: plan.relative_to(root).as_posix()}, relative)
            except module.RestructureError as exc:
                raise StateError(str(exc)) from exc
            if candidate.read_text() != expected or expected == original:
                raise StateError("archival changed a protected referrer beyond exact context relocation")
            paths.add(relative)
    return paths


def necessity_verify_control(policy: dict[str, Any]) -> None:
    root = repository_root()
    control = policy["value"]["controller_adoption_commit"]
    for relative, physical in necessity_control_paths(root):
        expected = git_output(root, "show", f"{control}:{relative}")
        for file in (root / relative, physical):
            reject_symlink_ancestors(file, include_target=True)
            mode, raw = open_read(file, CANDIDATE_MANIFEST_MAX_BYTES)
            entry = git_output(root, "ls-tree", control, "--", relative).split()
            if len(entry) < 4 or entry[1] != b"blob" or entry[0] not in {b"100644", b"100755"}:
                raise StateError("prospective control is not a regular committed file")
            if raw != expected or bool(mode & 0o111) != (entry[0] == b"100755"):
                raise StateError("prospective control dependency changed: " + relative)


def necessity_manifest_checker() -> ModuleType:
    root = repository_root()
    managed = next((physical for relative, physical in necessity_control_paths(root)
                    if relative.endswith(".project-agent-workflow/scripts/check-agent-log-manifest.py")),
                   Path(__file__).with_name("check-agent-log-manifest.py"))
    return necessity_published_module(managed, "necessity_retained_manifest_checker")


def necessity_retained_binding(checker: ModuleType, checkout: Path, plan_path: str,
                               binding: dict[str, str]) -> Path:
    history = "replanned" if binding["path"].startswith("docs/plan/replanned/") else "checked"
    index = checkout / f"docs/plan/{history}.md"
    reject_symlink_ancestors(index, include_target=True)
    if git_output(checkout, "show", f"HEAD:docs/plan/{history}.md") != index.read_bytes():
        raise StateError("retained history index is not published in its evidence checkout")
    try:
        archive = checker.validate_retained_plan_binding(checkout, plan_path, binding)
    except checker.ValidationError as exc:
        raise StateError("retained history custody is invalid: " + str(exc)) from exc
    relative = archive.relative_to(checkout).as_posix()
    if git_output(checkout, "show", f"HEAD:{relative}") != archive.read_bytes():
        raise StateError("retained history archive is not published in its evidence checkout")
    if history == "replanned":
        contract = checkout / binding["contract"]
        if git_output(checkout, "show", f"HEAD:{binding['contract']}") != contract.read_bytes():
            raise StateError("retained reconstruction contract is not published in its evidence checkout")
    return archive


def necessity_context(state: dict[str, Any], *, target: bool = False, historical: bool = False,
                      runnable: bool = False, stopped_read: bool = False) -> str:
    root = repository_root()
    policy = state["execution_policy"]
    if policy["repository_digest"] != necessity_common_identity(root):
        raise StateError("prospective execution belongs to another repository")
    current_policy = necessity_policy(policy["path"], current_head(root), adopted=True)
    changed_policy = ({key: value for key, value in current_policy.items() if key != "commit"}
                      != {key: value for key, value in policy.items() if key != "commit"})
    necessity_verify_control(current_policy)
    if changed_policy:
        accepted_history_read = (historical and state["state"] == "accepted"
                                 and not (target or runnable or stopped_read))
        if not accepted_history_read and (
                not stopped_read or runnable or state["state"] != "repair_required"):
            raise StateError("adopted execution policy changed")
        necessity_repair_validation().historical_policy(sys.modules[__name__], state, current_policy)
    elif necessity_policy(policy["path"], policy["commit"], adopted=True) != policy:
        raise StateError("retained published execution policy changed")
    require_predecessor_ancestry(state["source_head"], current_head(root))
    plan = root / state["plan_path"]
    reject_symlink_ancestors(plan, include_target=True)
    if runnable:
        if "retirement" in state:
            raise StateError("retired execution is terminal; only its admitted successor may run")
        if not plan.is_file():
            raise StateError("prospective product authority requires its active runnable plan")
        current = necessity_reconstruction_module().parse_manifest(plan.read_text(encoding="utf-8"))
        rows = necessity_active_rows((root / "docs/plan/plan.md").read_text(encoding="utf-8"))
        live = [row for row in rows if row[2] == "in_progress"]
        if current.get("status") != "in_progress" or len(live) != 1 or live[0][1] != state["plan_path"]:
            raise StateError("prospective product authority requires the sole indexed in-progress plan")
    baseline = git_output(root, "show", f"{state['source_head']}:{state['plan_path']}")
    if digest(baseline) != state["plan_digest"]:
        raise StateError("prospective committed plan baseline changed")
    registry = snapshot_reviewer_registry(Path(state["reviewer_registry_path"]), existing_private=True)
    validate_reviewer_registry_reference(state["reviewer_registry"], registry, exact=False)
    latest_review = state["current_work"]["review"]
    if latest_review:
        validate_reviewer_registry_reference(latest_review["evidence"]["registry_reference"], registry, exact=False)
    for _previous in necessity_prior_states(state, registry=registry):
        pass
    if stopped_read and state["state"] == "repair_required":
        repair = necessity_repair_validation()
        if changed_policy or repair.read_correction(sys.modules[__name__], state) is not None:
            return repair.stopped_context(sys.modules[__name__], state, target=target)
    if not plan.is_file():
        if state["state"] == "replan_required":
            necessity_replan_transition(state)
            if target:
                raise StateError("reconstructed source is retained history, not a live product target")
            return ""
        archives = list((root / "docs/plan/checked").glob("**/" + plan.name))
        if len(archives) != 1:
            raise StateError("prospective plan has no unique active or checked location")
        plan = archives[0]
        reject_symlink_ancestors(plan, include_target=True)
    module = necessity_reconstruction_module()
    original_plan = module.project_context_archive_relocation(baseline.decode("utf-8"))
    current_plan = module.project_context_archive_relocation(plan.read_text(encoding="utf-8"))
    original_manifest = module.parse_manifest(original_plan)
    current_manifest = module.parse_manifest(current_plan)
    lifecycle_fields = {"status", "completion_deferred_reason", "replan_reason_codes"}
    try:
        for field in set(original_manifest) | set(current_manifest):
            if field not in lifecycle_fields and original_manifest.get(field) != current_manifest.get(field):
                raise StateError("prospective protected manifest changed: " + field)
        module.validate_lifecycle_body_transition(original_plan, current_plan, "prospective protected plan")
    except module.RestructureError as exc:
        raise StateError(str(exc)) from exc
    if historical:
        rows = necessity_active_rows(necessity_published("docs/plan/plan.md").decode())
        own = [row for row in rows if row[1] == state["plan_path"]]
        status = module.scalar(current_manifest, "status")
        if (plan == root / state["plan_path"] and (len(own) != 1 or own[0][2] != status)
                or plan != root / state["plan_path"] and (own or status != "checked")):
            raise StateError("retained execution lifecycle is contradictory")
        if plan != root / state["plan_path"]:
            necessity_retained_binding(necessity_manifest_checker(), root, state["plan_path"],
                {"path": plan.relative_to(root).as_posix(), "digest": digest(plan.read_bytes())})
        lifecycle = set()
    else:
        lifecycle = necessity_lifecycle_paths(state, plan)
    if not target:
        return ""
    changed = git_output(root, "diff", "--name-only", "-z", state["source_head"], "--").decode().split("\0")
    allowed = plan_write_scope(state)
    if any(path and path not in allowed and path not in lifecycle for path in changed):
        raise StateError("prospective target changes a path outside exact write_scope")
    untracked = git_output(root, "ls-files", "--others", "--exclude-standard", "-z").decode().split("\0")
    if any(path and path not in lifecycle for path in untracked):
        raise StateError("stage declared new files before capturing the prospective target")
    patch = git_output(root, "diff", "--binary", "--full-index", state["source_head"], "--", *allowed)
    if not patch:
        raise StateError("prospective target has no admitted product diff")
    return digest(patch)


def necessity_initial_work() -> dict[str, Any]:
    return {key: 0 if key in NECESSITY_COUNTERS else None for key in NECESSITY_WORK_KEYS}


def necessity_accepted_history(state: dict[str, Any]) -> None:
    if state["state"] != "accepted":
        raise StateError("dependent admission requires accepted retained history")
    require_predecessor_ancestry(state["accepted_source_head"], current_head(repository_root()))
    necessity_context(state, historical=True)
    review = state["current_work"]["review"]
    if not review:
        raise StateError("accepted retained history lacks its maintained review evidence")
    evidence = review["evidence"]
    necessity_resolve_manifest(evidence["manifest_reference"], evidence["manifest_digest"], state)


def validate_retirement_reference(value: Any) -> dict[str, Any]:
    reference = cloud_exact(value, {"event_digest", "target_digest", "sequence", "evidence"},
                            "execution retirement record")
    require_digest(reference["event_digest"], "retirement event")
    require_digest(reference["target_digest"], "retirement target", allow_empty=True)
    if type(reference["sequence"]) is not int or reference["sequence"] < 1:
        raise StateError("retirement sequence must be a positive integer")
    evidence = cloud_exact(reference["evidence"], RETIREMENT_EVIDENCE_KEYS, "retirement evidence")
    cloud_exact(evidence["owner_instruction"], {"path", "digest"}, "retirement owner instruction")
    if not isinstance(evidence["owner_instruction"]["path"], str) \
            or not evidence["owner_instruction"]["path"]:
        raise StateError("retirement owner instruction path is not a canonical string")
    require_digest(evidence["owner_instruction"]["digest"], "retirement owner instruction")
    require_digest(evidence["retired_genesis_digest"], "retired genesis")
    require_digest(evidence["retired_event_chain_digest"], "retired event chain")
    cloud_exact(evidence["eligibility"], RETIREMENT_ELIGIBILITY_KEYS, "retirement eligibility")
    cloud_exact(evidence["predecessor"], {"genesis_digest", "transition_kind", "correspondence_digest"},
                "retirement predecessor")
    require_digest(evidence["predecessor"]["genesis_digest"], "retirement predecessor genesis")
    if not isinstance(evidence["predecessor"]["transition_kind"], str) \
            or not evidence["predecessor"]["transition_kind"]:
        raise StateError("retirement predecessor transition is not a canonical string")
    if evidence["predecessor"]["correspondence_digest"] is not None:
        require_digest(evidence["predecessor"]["correspondence_digest"], "retirement correspondence")
    for key in ("recorded_pin", "current_pin"):
        pin = evidence[key]
        if pin is not None and (not isinstance(pin, str) or not re.fullmatch(r"[0-9a-f]{40}", pin)):
            raise StateError("retirement adoption pin is not an exact commit")
    lifecycle = evidence["lifecycle_path"]
    if not isinstance(lifecycle, dict) or lifecycle.get("state") not in {"verified", "unknown"}:
        raise StateError("retirement lifecycle-path state is not supported")
    if lifecycle["state"] == "verified":
        cloud_exact(lifecycle, {"state", "path"}, "retirement verified lifecycle path")
        if not isinstance(lifecycle["path"], str) or not lifecycle["path"]:
            raise StateError("retirement verified lifecycle path is not a canonical string")
    else:
        cloud_exact(lifecycle, {"state", "existence", "contents"}, "retirement unknown lifecycle path")
        if lifecycle["existence"] != "unverified" or lifecycle["contents"] != "unverified":
            raise StateError("retirement unknown lifecycle path must state its unverified scope")
    return reference


def necessity_projection(value: Any) -> dict[str, Any]:
    required = EXACT_KEYS | {"execution_policy", "journal", "current_work", "reviewer_registry",
                             "reviewer_registry_path", "prior_execution"}
    optional = {"candidate_lifecycle_path", "retirement"} & set(value) if isinstance(value, dict) else set()
    cloud_exact(value, required | optional, "prospective execution projection")
    if "candidate_lifecycle_path" in value:
        recorded_path = value["candidate_lifecycle_path"]
        if not isinstance(recorded_path, str) or not recorded_path \
                or not Path(recorded_path).is_absolute() \
                or str(Path(recorded_path)) != os.path.normpath(str(Path(recorded_path))):
            raise StateError("recorded lifecycle path is not canonical")
    if "retirement" in value:
        validate_retirement_reference(value["retirement"])
    if (type(value["schema_version"]) is not int or value["schema_version"] != NECESSITY_SCHEMA_VERSION
            or value["implementation_mode"] != "parent_direct" or value["events"] != []):
        raise StateError("invalid prospective execution mode or embedded history")
    if not ID_RE.fullmatch(value["run_id"]) or not PLAN_RE.fullmatch(value["plan_path"]):
        raise StateError("invalid prospective run or plan identity")
    for key in ("plan_digest", "primary_invariant_digest", "candidate_lifecycle_identity_digest",
                "genesis_digest", "event_chain_digest"):
        require_digest(value[key], key)
    if not re.fullmatch(r"[0-9a-f]{40}", value["source_head"]):
        raise StateError("invalid prospective source commit")
    cloud_exact(value["execution_policy"], {"path", "commit", "digest", "value", "repository_digest"}, "bound policy")
    require_digest(value["execution_policy"]["digest"], "bound policy digest")
    cloud_exact(value["current_work"], NECESSITY_WORK_KEYS, "bounded current work")
    for key in NECESSITY_COUNTERS:
        if type(value["current_work"][key]) is not int or value["current_work"][key] < 0:
            raise StateError("prospective observations must be nonnegative integers")
    cloud_exact(value["journal"], {"path", "path_digest", "store_id", "device", "inode", "event_count"}, "bound journal")
    require_digest(value["journal"]["path_digest"], "journal path")
    require_digest(value["journal"]["store_id"], "journal store")
    for key in ("device", "inode", "event_count"):
        if type(value["journal"][key]) is not int or value["journal"][key] < 0:
            raise StateError("journal identity/count must be nonnegative integers")
    validate_reviewer_registry_reference_shape(value["reviewer_registry"])
    return value


def necessity_inherited_correspondence_digest(state: dict[str, Any]) -> str | None:
    """The correspondence digest a fresh execution inherited, if it carried one.

    The binding enters through an accepted-maintenance genesis or is
    propagated unchanged through a retirement successor's genesis; both
    shapes resolve to the same digest so the once-per-correspondence rule
    cannot be bypassed by retiring a successor.
    """
    link = state.get("prior_execution")
    transition = link.get("transition") if isinstance(link, dict) else None
    if not isinstance(transition, dict):
        return None
    if transition.get("kind") == "accepted_maintenance_resume":
        return canonical_digest(transition["correspondence"])
    if transition.get("kind") == RETIREMENT_TRANSITION_KIND:
        value = transition.get("correspondence_digest")
        if value is not None:
            require_digest(value, "inherited correspondence")
        return value
    return None


def necessity_retirement_eligibility(state: dict[str, Any]) -> dict[str, int]:
    """Recompute the admitted unstarted shape from the folded ledger itself.

    Eligibility is enumerated, never a denylist: the ledger must be active,
    no writable attempt may ever have started, and every product-bearing
    current-work slot and counter must be empty. Only the route slot may be
    occupied, because a review-route check records route evidence only.
    """
    work = state["current_work"]
    occupied = [key for key in NECESSITY_WORK_KEYS
                if key not in NECESSITY_COUNTERS and key != "route" and work[key] is not None]
    counters = {key: work[key] for key in NECESSITY_COUNTERS}
    if (state["state"] != "active" or occupied or any(counters.values())
            or state["writable_attempt_starts"] != 0 or state["open_attempt_id"]
            or state["focused_validation_events"] != 0
            or state["authoritative_validation_events"] != 0
            or state["candidate_generations"] != 0 or state["correction_rounds"] != 0
            or state["parent_direct_remediation_rounds"] != 0
            or state["accepted_candidate_digest"] or state["successor_claim_digest"]):
        raise StateError("retirement requires an unstarted fresh execution with no product record")
    return counters


def necessity_fold_retirement(state: dict[str, Any], event: dict[str, Any]) -> None:
    evidence = event["evidence"]
    validate_retirement_reference({"event_digest": event["event_digest"],
        "target_digest": event["target_digest"], "sequence": event["sequence"],
        "evidence": evidence})
    prior = state["prior_execution"]
    if not prior or not isinstance(prior.get("transition"), dict):
        raise StateError("retirement requires a fresh execution whose genesis carries a transition")
    counters = necessity_retirement_eligibility(state)
    eligibility = evidence["eligibility"]
    kind_counts = eligibility["event_kind_counts"]
    if (eligibility["rules"] != RETIREMENT_RULES_ID or eligibility["counters"] != counters
            or eligibility["current_work_digest"] != canonical_digest(state["current_work"])
            or eligibility["writable_attempt_starts"] != state["writable_attempt_starts"]
            or not isinstance(kind_counts, dict)
            or any(kind not in RETIREMENT_BENIGN_EVENT_KINDS or type(count) is not int or count < 0
                   for kind, count in kind_counts.items())
            or sum(kind_counts.values()) != event["sequence"] - 1
            or kind_counts.get("review_route_checked", 0) > 1
            or (kind_counts.get("review_route_checked", 0) == 1)
                != (state["current_work"]["route"] is not None)):
        raise StateError("retirement eligibility evidence differs from the folded ledger")
    if (evidence["retired_genesis_digest"] != state["genesis_digest"]
            or evidence["retired_event_chain_digest"] != event["previous_event_digest"]):
        raise StateError("retirement does not bind the exact retired genesis and event-chain leaf")
    transition = prior["transition"]
    expected_correspondence = necessity_inherited_correspondence_digest(state)
    predecessor = evidence["predecessor"]
    if (predecessor["genesis_digest"] != prior["genesis_digest"]
            or predecessor["transition_kind"] != transition.get("kind")
            or predecessor["correspondence_digest"] != expected_correspondence):
        raise StateError("retirement predecessor binding differs from the retired genesis")
    if evidence["recorded_pin"] != state["execution_policy"]["value"]["controller_adoption_commit"]:
        raise StateError("retirement recorded pin differs from the retired execution policy")
    lifecycle = evidence["lifecycle_path"]
    recorded = state.get("candidate_lifecycle_path")
    if lifecycle["state"] == "verified":
        if recorded is not None and lifecycle["path"] != recorded:
            raise StateError("retirement lifecycle path differs from the recorded path")
        if lifecycle_identity_digest(state["run_id"], Path(lifecycle["path"])) \
                != state["candidate_lifecycle_identity_digest"]:
            raise StateError(
                "retirement lifecycle path does not verify against the bound lifecycle identity")
    elif recorded is not None:
        raise StateError("retirement cannot claim an unknown lifecycle path for a recorded admission")
    state["retirement"] = {"event_digest": event["event_digest"],
        "target_digest": event["target_digest"], "sequence": event["sequence"],
        "evidence": evidence}


def necessity_fold(state: dict[str, Any], event: dict[str, Any]) -> None:
    cloud_exact(event, NECESSITY_EVENT_KEYS, "prospective event")
    journal = state["journal"]
    if (type(event["schema_version"]) is not int or event["schema_version"] != NECESSITY_SCHEMA_VERSION
            or type(event["sequence"]) is not int or event["sequence"] != journal["event_count"] + 1
            or not ID_RE.fullmatch(event["event_id"])
            or event["event_type"] not in NECESSITY_ALLOWED_EVENTS
            or event["previous_event_digest"] != state["event_chain_digest"]
            or type(event["monotonic_ns"]) is not int or event["monotonic_ns"] <= state["last_monotonic_ns"]):
        raise StateError("prospective event identity, order or hash predecessor is invalid")
    require_digest(event["target_digest"], "prospective target", allow_empty=True)
    if (type(event["elapsed_seconds"]) not in (int, float)
            or not math.isfinite(event["elapsed_seconds"]) or event["elapsed_seconds"] < 0):
        raise StateError("prospective elapsed observation must be finite and nonnegative")
    if event["event_digest"] != canonical_digest({key: value for key, value in event.items() if key != "event_digest"}):
        raise StateError("prospective event digest differs from its actual bytes")
    if "retirement" in state:
        raise StateError("retired execution is terminal; no further record is admitted")
    work = state["current_work"]
    kind, evidence, target_digest = event["event_type"], event["evidence"], event["target_digest"]
    if work["accepted"]:
        raise StateError("accepted prospective execution is closed")
    if work["open_review"] and kind not in {"parent_review", "review_failed"}:
        raise StateError("unsettled review remains a hold, never an unused request")
    reference = {"event_digest": event["event_digest"], "target_digest": target_digest,
                 "sequence": event["sequence"], "evidence": evidence}
    if kind == "review_route_checked":
        if work["route"] or work["review_requests"]:
            raise StateError("review route must be observed once before product review")
        validate_review_route_evidence(evidence, state)
        work["route"] = reference
    elif kind == "adversarial_preflight":
        identity = digest(parent_direct_lifecycle_bytes({"implementation_mode": "parent_direct",
            "source_head": state["source_head"], "admitted_diff_digest": target_digest}))
        validate_preflight_evidence(evidence, state=state, review_target=target_digest,
                                   review_identity=identity, expected_specification_digests=None)
        if evidence["review_target_digest"] != target_digest:
            raise StateError("preflight target mismatch")
        work["preflight"] = reference
    elif kind == "continuation_assessed":
        cloud_exact(evidence, {"basis_event_digest", "cause", "strategy", "risk_evidence_digest",
                               "progress_evidence_digest", "next_action", "invariant_digest", "boundary_digest"}, "continuation assessment")
        for key in ("cause", "strategy"):
            cloud_text(evidence[key], key, 400)
        for key in ("basis_event_digest", "risk_evidence_digest", "progress_evidence_digest", "boundary_digest"):
            require_digest(evidence[key], key)
        if evidence["next_action"] not in {"review", "correct", "diagnose", "reconstruct", "alternative", "independent_split"}:
            raise StateError("unsupported necessary next action")
        boundary = canonical_digest({"plan": state["plan_digest"], "policy": state["execution_policy"]["digest"],
                                     "invariant": state["primary_invariant_digest"]})
        if evidence["invariant_digest"] != state["primary_invariant_digest"] or evidence["boundary_digest"] != boundary:
            raise StateError("assessment changes the affected invariant or authority boundary")
        basis = work["failure"] or work["review"] or work["assessment"]
        expected_basis = basis["event_digest"] if basis else state["genesis_digest"]
        if evidence["basis_event_digest"] != expected_basis:
            raise StateError("assessment does not bind the retained finding/failure")
        previous = work["assessment"]
        if (previous and previous["target_digest"] == target_digest
                and previous["evidence"]["risk_evidence_digest"] == evidence["risk_evidence_digest"]
                and previous["evidence"]["progress_evidence_digest"] == evidence["progress_evidence_digest"]
                and previous["evidence"]["strategy"] == evidence["strategy"]):
            raise StateError("unchanged evidence requires cause inspection, not blind repetition")
        work["assessment"] = reference
    elif kind == "review_started":
        cloud_exact(evidence, {"assessment_digest", "review_round"}, "prospective review request")
        if (not work["route"] or not work["preflight"] or work["preflight"]["target_digest"] != target_digest
                or not work["assessment"] or work["assessment"]["target_digest"] != target_digest
                or work["assessment"]["evidence"]["next_action"] != "review"
                or evidence["assessment_digest"] != work["assessment"]["event_digest"]
                or type(evidence["review_round"]) is not int
                or evidence["review_round"] != work["formal_reviews"] + 1
                or work["open_correction"] or work["hold"]):
            raise StateError("review lacks exact-target necessity/preflight or actual authority")
        work["review_requests"] += 1
        work["open_review"] = reference
    elif kind == "parent_review":
        cloud_exact(evidence, {"receipt", "receipt_digest", "manifest_digest", "manifest_reference", "finding_severities", "registry_reference"}, "prospective review")
        receipt = validate_review_receipt(evidence["receipt"], state["plan_digest"], prospective_state=state)
        pending = work["open_review"]
        if (not pending or pending["target_digest"] != target_digest
                or receipt["review_reservation_digest"] != pending["event_digest"]
                or receipt["review_round"] != work["formal_reviews"] + 1
                or receipt["review_target_digest"] != target_digest
                or canonical_digest(receipt) != evidence["receipt_digest"]):
            raise StateError("review does not settle this exact reserved target")
        findings = evidence["finding_severities"]
        if (not isinstance(findings, list) or findings != [s for s in REVIEW_VERDICT_SEVERITIES if s in findings]
                or any(s not in REVIEW_VERDICT_SEVERITIES for s in findings)):
            raise StateError("invalid prospective findings")
        require_digest(evidence["manifest_digest"], "actual review manifest")
        cloud_exact(evidence["manifest_reference"], {"path", "retired_task"}, "maintained review locator")
        validate_reviewer_registry_reference_shape(evidence["registry_reference"])
        work["formal_reviews"] += 1
        work["review"] = reference
        work["open_review"] = None
    elif kind == "review_failed":
        cloud_exact(evidence, {"reservation_digest", "reason", "evidence_digest"}, "observed review failure")
        pending = work["open_review"]
        if not pending or evidence["reservation_digest"] != pending["event_digest"]:
            raise StateError("review failure does not settle the reserved request")
        if evidence["reason"] not in {"timeout", "failed", "refused", "capacity", "unknown"}:
            raise StateError("review failure reason is not supported")
        require_digest(evidence["evidence_digest"], "actual failure evidence")
        if evidence["reason"] != "unknown":
            work["open_review"] = None
        if evidence["reason"] in {"refused", "capacity", "unknown"}:
            work["hold"] = reference
    elif kind == "authority_revalidated":
        cloud_exact(evidence, {"hold_digest", "evidence_digest"}, "actual authority revalidation")
        if not work["hold"] or evidence["hold_digest"] != work["hold"]["event_digest"] or work["open_review"]:
            raise StateError("unsettled or different external effect cannot be released")
        require_digest(evidence["evidence_digest"], "actual revalidation evidence")
        work["hold"] = None
    elif kind == "correction_started":
        if state["state"] == "diagnosis_required":
            raise StateError("failed validation must receive a confirmed independent diagnosis first")
        cloud_exact(evidence, {"assessment_digest"}, "actual correction start")
        assessment = work["assessment"]
        if (work["open_correction"] or work["hold"] or not assessment
                or assessment["event_digest"] != evidence["assessment_digest"]
                or assessment["target_digest"] != target_digest
                or assessment["evidence"]["next_action"] not in {"correct", "alternative"}
                or (work["failure"] and (not work["diagnosis"]
                    or work["diagnosis"]["evidence"]["result"] != "confirmed"))):
            raise StateError("correction lacks a retained cause/strategy or confirmed failure diagnosis")
        work["corrections_started"] += 1
        work["open_correction"] = reference
        work["focused"] = work["authoritative"] = None
    elif kind == "correction_completed":
        cloud_exact(evidence, {"start_digest", "change_evidence_digest"}, "actual correction completion")
        started = work["open_correction"]
        if (not started or evidence["start_digest"] != started["event_digest"]
                or started["target_digest"] == target_digest):
            raise StateError("correction completion lacks an actual changed target")
        require_digest(evidence["change_evidence_digest"], "actual correction evidence")
        work["corrections_completed"] += 1
        work["open_correction"] = None
        work["failure"] = work["diagnosis"] = None
    elif kind in {"focused_validation", "authoritative_validation"}:
        cloud_exact(evidence, {"stage", "commands", "started_unix_ns", "finished_unix_ns",
                               "execution_genesis_digest", "review_target_digest"}, "actual validation capture")
        if (evidence["stage"] != kind or evidence["execution_genesis_digest"] != state["genesis_digest"]
                or evidence["review_target_digest"] != target_digest):
            raise StateError("validation capture execution, target or stage mismatch")
        commands = evidence["commands"]
        if not isinstance(commands, list) or not commands or len(commands) > 32:
            raise StateError("validation capture must contain bounded declared commands")
        for command in commands:
            cloud_exact(command, {"command", "exit_status", "output_digest"}, "actual validation command")
            cloud_text(command["command"], "declared validation command", 400)
            if type(command["exit_status"]) is not int or not -255 <= command["exit_status"] <= 255:
                raise StateError("validation exit status must be actually observed")
            require_digest(command["output_digest"], "actual validation output")
        if (type(evidence["started_unix_ns"]) is not int or type(evidence["finished_unix_ns"]) is not int
                or not 0 < evidence["started_unix_ns"] <= evidence["finished_unix_ns"]
                or any(c["exit_status"] != 0 for c in commands[:-1])):
            raise StateError("invalid validation capture order or time")
        if work["open_correction"] or work["hold"]:
            raise StateError("validation cannot ignore an open correction or external hold")
        if kind == "focused_validation":
            state["focused_validation_events"] += 1
            work["focused"] = reference
        else:
            review = work["review"]
            if (not review or review["target_digest"] != target_digest
                    or set(review["evidence"]["finding_severities"]) & {"High", "Medium"}):
                raise StateError("authoritative validation needs a latest exact-target clearing review")
            state["authoritative_validation_events"] += 1
            work["authoritative"] = reference
        if commands[-1]["exit_status"] != 0:
            work["failure"] = reference
            work["diagnosis"] = None
            state["state"] = "diagnosis_required"
    elif kind == "failure_diagnosis":
        cloud_exact(evidence, {"failure_digest", "review_receipt_digest", "result", "invariant_digest", "reproduction_digest"}, "independent diagnosis")
        failure, review = work["failure"], work["review"]
        if (not failure or not review or evidence["failure_digest"] != failure["event_digest"]
                or evidence["review_receipt_digest"] != review["evidence"]["receipt_digest"]
                or failure["target_digest"] != target_digest or review["target_digest"] != target_digest
                or review["sequence"] <= failure["sequence"]
                or (work["diagnosis"] and evidence["review_receipt_digest"]
                    == work["diagnosis"]["evidence"]["review_receipt_digest"])
                or evidence["invariant_digest"] != state["primary_invariant_digest"]
                or evidence["result"] not in {"confirmed", "inconclusive", "disputed"}):
            raise StateError("diagnosis lacks independently reviewed exact failure/invariant evidence")
        require_digest(evidence["reproduction_digest"], "actual diagnosis reproduction")
        work["diagnosis_attempts"] += 1
        work["diagnosis"] = reference
    elif kind == "repair_classification":
        cloud_exact(evidence, {"failure_digest", "diagnosis_digest", "classification",
                               "repair_write_scope", "repair_validation"}, "independent repair classification")
        failure, diagnosis = work["failure"], work["diagnosis"]
        if (state["state"] != "diagnosis_required" or not failure or not diagnosis
                or diagnosis["evidence"]["result"] != "confirmed"
                or evidence["failure_digest"] != failure["event_digest"]
                or evidence["diagnosis_digest"] != diagnosis["event_digest"]
                or failure["target_digest"] != target_digest):
            raise StateError("classification requires the exact independently confirmed retained failure")
        affected = evidence["classification"].get("affected_invariant_digests") if isinstance(evidence["classification"], dict) else None
        if (not isinstance(affected, list) or not 1 <= len(affected) <= 8
                or any(not isinstance(value, str) for value in affected)
                or len(set(affected)) != len(affected) or state["primary_invariant_digest"] not in affected):
            raise StateError("classification needs the bounded actual affected set and unchanged primary invariant")
        for invariant in affected:
            require_digest(invariant, "affected classification invariant")
        value = validate_repair_classification(evidence["classification"], state,
            affected, diagnosis["evidence"]["review_receipt_digest"], target_digest)
        scope, commands = evidence["repair_write_scope"], evidence["repair_validation"]
        if (not isinstance(scope, list) or not scope or len(scope) > 64
                or len(set(scope)) != len(scope) or not isinstance(commands, list) or not commands
                or len(commands) > 32):
            raise StateError("independent repair needs one exact bounded write and validation scope")
        for path in scope:
            cloud_text(path, "bounded repair path", 400)
            if Path(path).is_absolute() or ".." in Path(path).parts or str(Path(path)) != path:
                raise StateError("repair scope must contain exact canonical relative file paths")
        for command in commands:
            cloud_text(command, "bounded repair validation", 400)
        reason = classify_repair(value)
        work["classification"] = reference
        state["state"] = "repair_required" if reason == "independent_repair_required" else "replan_required"
        state["repair_reason_codes"] = [reason] if state["state"] == "repair_required" else []
        state["replan_reason_codes"] = [reason] if state["state"] == "replan_required" else []
    elif kind in NECESSITY_REPLAN_EVENTS:
        keys = {"cause", "evidence_digest"}
        started = work["open_correction"]
        if started:
            keys.add("correction_interruption")
        cloud_exact(evidence, keys, "observed reconstruction cause")
        cloud_text(evidence["cause"], "observed requirement-preserving reconstruction cause", 400)
        require_digest(evidence["evidence_digest"], "actual reconstruction evidence")
        if started:
            interrupted = cloud_exact(evidence["correction_interruption"],
                {"start_digest", "effect_evidence_digest", "external_effects"}, "actual interrupted correction")
            if interrupted["start_digest"] != started["event_digest"] or interrupted["external_effects"] != "settled":
                raise StateError("reconstruction cannot abandon an unsettled correction or unknown external effects")
            require_digest(interrupted["effect_evidence_digest"], "retained actual correction effects")
            work["interrupted_correction"] = {"start": started, "disposition": reference}
            work["open_correction"] = None
        state["state"] = "replan_required"
        state["replan_reason_codes"] = [kind]
    elif kind == "implementation_accepted":
        cloud_exact(evidence, {"accepted_source_head"}, "accepted prospective implementation")
        if not re.fullmatch(r"[0-9a-f]{40}", evidence["accepted_source_head"]):
            raise StateError("acceptance needs the exact accepted commit")
        necessity_require_completion(state, target_digest)
        work["accepted"] = reference
        state["state"] = "accepted"
        state["accepted_candidate_digest"] = target_digest
        state["accepted_closing_event_digest"] = event["event_digest"]
        state["accepted_source_head"] = evidence["accepted_source_head"]
    elif kind == RETIREMENT_EVENT_KIND:
        if target_digest:
            raise StateError("retirement is a non-product record and binds no product target")
        necessity_fold_retirement(state, event)
    elif evidence != {}:
        raise StateError("elapsed observation cannot carry unrelated authority")
    state["correction_rounds"] = work["corrections_started"]
    state["parent_direct_remediation_rounds"] = work["corrections_completed"]
    journal["event_count"] = event["sequence"]
    state["last_monotonic_ns"] = event["monotonic_ns"]
    state["event_chain_digest"] = event["event_digest"]


def necessity_require_completion(state: dict[str, Any], target: str) -> None:
    work = state["current_work"]
    if (state["state"] not in {"active", "accepted"} or work["open_review"]
            or work["open_correction"] or work["hold"] or work["failure"]):
        raise StateError("prospective completion retains an unresolved operation or failure")
    review = work["review"]
    if (not review or review["target_digest"] != target
            or set(review["evidence"]["finding_severities"]) & {"High", "Medium"}):
        raise StateError("prospective completion requires the latest exact-target clearing review")
    for slot in ("focused", "authoritative"):
        capture = work[slot]
        if (not capture or capture["target_digest"] != target
                or any(c["exit_status"] != 0 for c in capture["evidence"]["commands"])):
            raise StateError("prospective completion lacks actual passing exact-target validation")


def necessity_read_state(path: Path, stored: dict[str, Any]) -> tuple[dict[str, Any], str]:
    necessity_projection(stored)
    journal_path = Path(stored["journal"]["path"])
    if (str(journal_path) != str(path.with_name(path.name + ".events.jsonl").absolute())
            or stored["journal"]["path_digest"] != digest(str(journal_path))):
        raise StateError("prospective journal is relocated or unbound")
    reject_symlink_ancestors(journal_path, include_target=True)
    descriptor = os.open(journal_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or before.st_nlink != 1
                or stat.S_IMODE(before.st_mode) != 0o600
                or (before.st_dev, before.st_ino) != (stored["journal"]["device"], stored["journal"]["inode"])):
            raise StateError("prospective journal identity or permissions changed")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            first = handle.readline(NECESSITY_EVENT_MAX_BYTES + 1)
            if len(first) > NECESSITY_EVENT_MAX_BYTES or not first.endswith(b"\n"):
                raise StateError("prospective journal header is truncated or oversized")
            header = cloud_exact(cloud_json(first), {"record_type", "genesis"}, "prospective journal header")
            if header["record_type"] != "prospective_execution_journal" or necessity_bytes(header) != first:
                raise StateError("prospective journal header is noncanonical")
            state = necessity_projection(header["genesis"])
            if (state["journal"]["event_count"] != 0 or state["current_work"] != necessity_initial_work()
                    or {k: state[k] for k in NECESSITY_IDENTITY_KEYS} != {k: stored[k] for k in NECESSITY_IDENTITY_KEYS}
                    or state["genesis_digest"] != canonical_digest({k: state[k] for k in NECESSITY_IDENTITY_KEYS}
                        | {"store_id": state["journal"]["store_id"]})):
                raise StateError("prospective journal genesis differs from its bound execution")
            published = stored["journal"]["event_count"]
            prefix = json.loads(json.dumps(state)) if published == 0 else None
            record_directory = journal_path.with_name(journal_path.name + ".records")
            reject_symlink_ancestors(record_directory, include_target=True)
            if not record_directory.is_dir() or stat.S_IMODE(record_directory.stat().st_mode) != 0o700:
                raise StateError("prospective event identity directory is unsafe")
            while True:
                raw = handle.readline(NECESSITY_EVENT_MAX_BYTES + 1)
                if not raw:
                    break
                if len(raw) > NECESSITY_EVENT_MAX_BYTES or not raw.endswith(b"\n"):
                    raise StateError("prospective journal tail is truncated or oversized; preserve it")
                event = cloud_json(raw)
                if necessity_bytes(event) != raw:
                    raise StateError("prospective journal event is noncanonical")
                key = digest(event.get("event_id", "")).removeprefix("sha256:") + ".json"
                if necessity_private_read(record_directory / key, NECESSITY_EVENT_MAX_BYTES) != raw:
                    raise StateError("prospective event identity was replayed or replaced")
                necessity_fold(state, event)
                if state["journal"]["event_count"] == published:
                    prefix = json.loads(json.dumps(state))
            if prefix != stored:
                raise StateError("prospective projection diverged from its retained journal prefix")
            if sum(1 for _ in record_directory.iterdir()) != state["journal"]["event_count"]:
                raise StateError("unpublished prospective event reservation remains held")
        after = os.fstat(descriptor)
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise StateError("prospective journal changed while being read")
    finally:
        os.close(descriptor)
    if necessity_private_read(path) != necessity_bytes(stored):
        raise StateError("prospective projection changed while being read")
    evidence_digest = canonical_digest({"genesis": state["genesis_digest"], "leaf": state["event_chain_digest"]})
    return state, evidence_digest


def necessity_publish(path: Path, state: dict[str, Any]) -> None:
    necessity_projection(state)
    raw = necessity_bytes(state)
    if len(raw) > EXECUTION_STATE_MAX_BYTES:
        raise StateError("bounded prospective projection contains excessive current evidence")
    atomic_write_private_bytes(path, raw, create_new=False)


def necessity_append(path: Path, state: dict[str, Any], event: dict[str, Any]) -> None:
    raw = necessity_bytes(event)
    if len(raw) > NECESSITY_EVENT_MAX_BYTES:
        raise StateError("prospective individual event exceeds its bound")
    trial = json.loads(json.dumps(state))
    necessity_fold(trial, event)
    if len(necessity_bytes(trial)) > EXECUTION_STATE_MAX_BYTES:
        raise StateError("prospective current-work projection exceeds its per-record bound")
    journal = Path(state["journal"]["path"])
    records = journal.with_name(journal.name + ".records")
    index = records / (digest(event["event_id"]).removeprefix("sha256:") + ".json")
    if index.exists() or index.is_symlink():
        raise StateError("prospective event identity is already consumed")
    retained_lifecycle = ("replanned" if state["state"] == "replan_required"
                          and event["event_type"] == "authority_revalidated" else None)
    necessity_task_binding(state["plan_path"], "appending prospective execution evidence",
                           retained_lifecycle=retained_lifecycle)
    atomic_write_private_bytes(index, raw, create_new=True)
    descriptor = os.open(journal, os.O_WRONLY | os.O_APPEND | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        metadata = os.fstat(descriptor)
        if (metadata.st_dev, metadata.st_ino) != (state["journal"]["device"], state["journal"]["inode"]):
            raise StateError("prospective journal changed before append")
        with os.fdopen(descriptor, "ab", closefd=False) as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        os.close(descriptor)
    necessity_publish(path, trial)


def necessity_new_event(state: dict[str, Any], args: argparse.Namespace, kind: str,
                        target: str, evidence: dict[str, Any]) -> dict[str, Any]:
    event = {"schema_version": NECESSITY_SCHEMA_VERSION, "sequence": state["journal"]["event_count"] + 1,
             "event_id": args.event_id, "event_type": kind, "target_digest": target,
             "evidence": evidence, "elapsed_seconds": getattr(args, "elapsed_seconds", 0.0),
             "monotonic_ns": max(time.monotonic_ns(), state["last_monotonic_ns"] + 1),
             "previous_event_digest": state["event_chain_digest"]}
    event["event_digest"] = canonical_digest(event)
    return event


def necessity_published(relative: str, *, data_root: Path | None = None) -> bytes:
    root = data_root if data_root is not None else repository_root()
    path = root / relative
    reject_symlink_ancestors(path, include_target=True)
    raw = path.read_bytes()
    if git_output(root, "show", f"{current_head(root)}:{relative}") != raw:
        raise StateError("continuation transition has unpublished evidence: " + relative)
    return raw


def necessity_replan_transition(state: dict[str, Any], successor: str | None = None) -> dict[str, Any]:
    if state["state"] != "replan_required":
        raise StateError("only an observed requirement-preserving replan can replace this execution")
    module = necessity_reconstruction_module()
    try:
        verified = module.verify_repository_contracts()
        records = module.replanned_records_for_id(Path(state["plan_path"]).name.split("-", 1)[0], state["plan_path"])
        if len(records) != 1:
            raise StateError("stopped execution has no unique verified reconstruction")
        archive, contract_path = records[0]
        contract = json.loads(necessity_published(contract_path))
        necessity_published(archive)
        necessity_published("docs/plan/replanned.md")
        necessity_published("docs/plan/plan.md")
        sources = contract.get("sources", [contract.get("source", {})])
        source = [item for item in sources if item.get("path") == state["plan_path"]]
        if len(source) != 1:
            raise StateError("verified reconstruction does not bind this exact stopped source")
        source = source[0]
        if source.get("reason_codes", contract.get("reason_codes")) != state["replan_reason_codes"]:
            raise StateError("reconstruction changed the observed stop reasons")
        original = git_output(repository_root(), "show", f"{state['source_head']}:{state['plan_path']}").decode()
        source_original = source.get("original_content", source.get("content"))
        if not isinstance(source_original, str):
            raise StateError("reconstruction has no preserved original source requirements")
        module.validate_lifecycle_evolution(original, source_original, "prospective reconstruction source")
        stopped = source.get("stopped_content")
        if stopped:
            module.validate_lifecycle_evolution(original, stopped, "prospective canonical stopped source")
        allowed = []
        for entry in contract["successors"]:
            path = entry["path"]
            record = verified["live_successors"].get(path)
            if record and record["role"] == "successor" and record["contract_path"] == contract_path:
                allowed.append(path)
        if successor is not None:
            if successor not in allowed:
                raise StateError("new execution is not a verified successor of the preserved source")
            necessity_published(successor)
        return {"kind": "reconstruction", "source_genesis_digest": state["genesis_digest"],
                "source_event_chain_digest": state["event_chain_digest"], "contract": contract_path,
                "contract_digest": digest(necessity_published(contract_path)), "archive": archive,
                "successors": allowed}
    except module.RestructureError as exc:
        raise StateError(str(exc)) from exc


def necessity_independent_external_paths(*paths: Path) -> None:
    """Keep new independent state and approval outside every registered checkout."""
    for record in git_output(repository_root(), "worktree", "list", "--porcelain", "-z").split(b"\0\0"):
        if not record:
            continue
        fields = [field[9:] for field in record.split(b"\0") if field.startswith(b"worktree ")]
        if len(fields) != 1:
            raise StateError("independent evidence has ambiguous registered checkout identity")
        checkout = Path(os.fsdecode(fields[0]))
        if not checkout.is_absolute() or Path(os.path.normpath(str(checkout))) != checkout:
            raise StateError("independent evidence has an unsafe registered checkout path")
        reject_symlink_ancestors(checkout, include_target=True)
        if any(path.is_relative_to(checkout) for path in paths):
            raise StateError("independent state and approval must stay outside all registered checkouts")


def necessity_independent_snapshot(source: dict[str, Any], worktree: str) -> dict[str, Any]:
    """Read frozen source custody and bytes without acquiring source write authority."""
    root = repository_root()
    checkout = Path(worktree)
    if not checkout.is_absolute() or str(checkout) != os.path.normpath(worktree):
        raise StateError("independent work needs a canonical source checkout")
    reject_symlink_ancestors(checkout, include_target=True)
    if checkout == root or necessity_common_identity(checkout) != necessity_common_identity(root):
        raise StateError("independent work needs a distinct source checkout in the same repository")
    registered = git_output(root, "worktree", "list", "--porcelain", "-z").split(b"\0")
    if b"worktree " + os.fsencode(checkout) not in registered or current_head(checkout) != source["source_head"]:
        raise StateError("independent source checkout is not the registered frozen source")
    original = git_output(root, "show", f"{source['source_head']}:{source['plan_path']}")
    for relative in (source["plan_path"], "docs/plan/plan.md"):
        reject_symlink_ancestors(checkout / relative, include_target=True)
        if (checkout / relative).read_bytes() != git_output(root, "show", f"{source['source_head']}:{relative}"):
            raise StateError("independent admission cannot change the original source plan or index")
    if digest(original) != source["plan_digest"]:
        raise StateError("independent source plan differs from its execution")
    if git_output(checkout, "ls-files", "--others", "--exclude-standard", "-z"):
        raise StateError("independent source has uncaptured new files")
    reader = necessity_reconstruction_module(data_root=checkout)
    if not reader.git_filters_are_absent(git_output(checkout, "ls-files", "-z")):
        raise StateError("independent source filter safety could not be verified")
    guard_path = next(physical for _relative, physical in necessity_control_paths(root)
                      if physical.name == "worktree_guard.py")
    guard = necessity_published_module(guard_path, "necessity_independent_source_guard")
    custody = None
    try:
        if guard.enforcement_scope(checkout)[0]:
            identity = guard.repository_identity(checkout)
            records = []
            for path in guard.candidate_record_paths():
                try:
                    record = guard.read_record(path)
                except (OSError, guard.WorktreeError):
                    continue
                if record["repository_identity"] == identity and record["worktree_path"] == worktree:
                    records.append(record)
            if (len(records) != 1 or records[0]["task"]["kind"] != "plan"
                    or records[0]["worktree_identity"] != guard.worktree_identity(checkout)
                    or records[0]["branch_ref"] != guard.git_text(checkout, "symbolic-ref", "HEAD")):
                raise StateError("independent source has no unique unchanged registered task identity")
            require_predecessor_ancestry(records[0]["start_commit"], source["source_head"])
            require_predecessor_ancestry(records[0]["accepted_tip"], source["source_head"])
            necessity_task_plan_identity(source["plan_path"], records[0], guard, checkout)
            # An expired lease grants no write authority, but does not erase historical custody.
            custody = canonical_digest(records[0])
    except guard.WorktreeError as exc:
        raise StateError(str(exc)) from exc
    index_name = git_output(checkout, "rev-parse", "--git-path", "index").decode().strip()
    index = Path(index_name) if Path(index_name).is_absolute() else checkout / index_name
    helper = necessity_repair_validation()
    index_digest = helper.hash_file(sys.modules[__name__], index, private=False)
    patch = git_output(checkout, "-c", "core.fsmonitor=false", "--no-optional-locks", "diff",
                       "--no-ext-diff", "--no-textconv", "--binary", "--full-index", source["source_head"], "--")
    if (len(patch) > CANDIDATE_MANIFEST_MAX_BYTES
            or helper.hash_file(sys.modules[__name__], index, private=False) != index_digest):
        raise StateError("independent source snapshot is oversized or unstable")
    return {"worktree": worktree, "plan_digest": digest(original),
            "index_digest": index_digest, "candidate_digest": digest(patch), "custody_digest": custody}


def necessity_independent_reference(
    transition: dict[str, Any], source: dict[str, Any], child: dict[str, Any], *, admission: bool = False,
) -> dict[str, Any]:
    """Verify one independent_work history record, never source continuation authority."""
    cloud_exact(transition, {"kind", "authorization"}, "independent-work transition")
    if transition["kind"] != "independent_work":
        raise StateError("independent work has another transition kind")
    reference = cloud_exact(transition["authorization"], {"path", "digest"}, "independent-work authorization reference")
    authorization_path = necessity_private_destination(reference["path"], "independent-work authorization")
    raw = necessity_private_read(authorization_path)
    if digest(raw) != reference["digest"]:
        raise StateError("independent-work authorization changed")
    value = cloud_exact(cloud_json(raw), {
        "schema_version", "owner_authorization", "owner_source", "source_stop", "source_state_path",
        "source_state_digest", "source_snapshot", "source_candidate", "retained_plan_path",
        "new_run_id", "new_state_path", "new_plan_path", "new_plan_digest", "new_source_head", "new_policy_digest",
    }, "independent-work authorization")
    source_journal = Path(source["journal"]["path"])
    source_path = source_journal.with_name(source_journal.name.removesuffix(".events.jsonl"))
    child_journal = Path(child["journal"]["path"])
    child_path = child_journal.with_name(child_journal.name.removesuffix(".events.jsonl"))
    expected = {"source_state_path": str(source_path), "new_run_id": child["run_id"],
                "new_state_path": str(child_path), "new_plan_path": child["plan_path"],
                "new_plan_digest": child["plan_digest"], "new_source_head": child["source_head"],
                "new_policy_digest": child["execution_policy"]["digest"]}
    if (type(value["schema_version"]) is not int or value["schema_version"] != 1
            or any(value[key] != item for key, item in expected.items())
            or child_path == source_path or child_path.is_relative_to(source_journal.with_name(source_journal.name + ".records"))
            or source["state"] != "active" or child["plan_path"] == source["plan_path"]
            or any(source["current_work"][key] for key in ("hold", "open_review", "open_correction", "failure", "accepted"))):
        raise StateError("independent work does not bind a separate approved task and settled retained source")
    for key in ("owner_authorization", "owner_source", "source_stop"):
        cloud_text(value[key], "independent-work " + key, 800 if key == "source_stop" else 400)
        if value[key].strip().lower() in PLACEHOLDER_AUTHORIZATIONS:
            raise StateError("independent work requires actual approval and an explicit retained stop")
    if digest(necessity_private_read(source_path)) != value["source_state_digest"]:
        raise StateError("independent work changed the original source state")
    helper = necessity_repair_validation()
    helper.historical_policy(sys.modules[__name__], source, child["execution_policy"])
    snapshot = cloud_exact(value["source_snapshot"],
        {"worktree", "plan_digest", "index_digest", "candidate_digest", "custody_digest"}, "frozen source snapshot")
    cloud_text(snapshot["worktree"], "frozen source worktree", 4096)
    for key in ("plan_digest", "index_digest", "candidate_digest"):
        require_digest(snapshot[key], "frozen source " + key)
    if snapshot["plan_digest"] != source["plan_digest"]:
        raise StateError("independent work replaced its source plan")
    if snapshot["custody_digest"] is not None:
        require_digest(snapshot["custody_digest"], "frozen source custody")
    candidate = cloud_exact(value["source_candidate"], {"path", "digest"}, "frozen source candidate")
    candidate_path = necessity_private_destination(candidate["path"], "frozen source candidate")
    source_records = source_journal.with_name(source_journal.name + ".records")
    if authorization_path.is_relative_to(source_records) or candidate_path.is_relative_to(source_records):
        raise StateError("independent evidence cannot occupy the original source event-identity directory")
    necessity_independent_external_paths(authorization_path, candidate_path, child_path, child_journal)
    if (candidate_path.stat().st_size > CANDIDATE_MANIFEST_MAX_BYTES
            or candidate["digest"] != snapshot["candidate_digest"]
            or helper.hash_file(sys.modules[__name__], candidate_path) != candidate["digest"]):
        raise StateError("independent work lost or substituted the frozen source candidate")
    retained = value["retained_plan_path"]
    if (not isinstance(retained, str) or not retained.startswith("docs/plan/backlog/")
            or Path(retained).as_posix() != retained or ".." in Path(retained).parts
            or Path(retained).name != Path(source["plan_path"]).name):
        raise StateError("independent work needs the source's exact published backlog identity")
    original = git_output(repository_root(), "show", f"{source['source_head']}:{source['plan_path']}").decode()
    preserved = git_output(repository_root(), "show", f"{child['source_head']}:{retained}").decode()
    expected_plan = re.sub(r"^status: in_progress$", "status: backlog", original, count=1, flags=re.MULTILINE)
    if preserved != expected_plan:
        raise StateError("independent work changed protected source bytes beyond backlog status")
    module = necessity_reconstruction_module()
    try:
        module.validate_lifecycle_evolution(original, preserved, "independent retained source")
    except module.RestructureError as exc:
        raise StateError(str(exc)) from exc
    if admission and necessity_independent_snapshot(source, snapshot["worktree"]) != snapshot:
        raise StateError("independent source custody, index or candidate changed before admission")
    return value


def necessity_parent_timeout_read(reference: Any, label: str,
                                  maximum: int | None = EXECUTION_STATE_MAX_BYTES) -> tuple[Path, bytes | None]:
    cloud_exact(reference, {"path", "digest"}, label)
    require_digest(reference["digest"], label + " digest")
    path = necessity_private_destination(reference["path"], label)
    necessity_independent_external_paths(path)
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                or before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != 0o600):
            raise StateError(label + " must be an owned private single-link regular file")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            if maximum is None:
                observed = "sha256:" + hashlib.file_digest(handle, "sha256").hexdigest()
                raw = None
            else:
                raw = handle.read(maximum + 1)
                if len(raw) > maximum:
                    raise StateError(label + " exceeds its individual size bound")
                observed = digest(raw)
        after = os.fstat(descriptor)
        reject_symlink_ancestors(path, include_target=True)
        current = path.stat(follow_symlinks=False)
        fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        if (observed != reference["digest"]
                or any(getattr(before, field) != getattr(after, field)
                       or getattr(before, field) != getattr(current, field) for field in fields)):
            raise StateError(label + " changed or differs from its retained digest")
    finally:
        os.close(descriptor)
    return path, raw


def necessity_parent_timeout_reference(
    transition: dict[str, Any], source: dict[str, Any], child: dict[str, Any], *, admission: bool = False,
) -> dict[str, Any]:
    """Verify retained parent observations, never product correctness or old-run authority."""
    cloud_exact(transition, {"kind", "authorization"}, "parent-timeout transition")
    if transition["kind"] != "parent_validation_timeout":
        raise StateError("parent timeout has another transition kind")
    helper = necessity_repair_validation()
    authorization_path, raw = necessity_parent_timeout_read(transition["authorization"], "parent-timeout authorization")
    value = cloud_exact(cloud_json(raw), {
        "schema_version", "owner_authorization", "owner_source", "parent_judgment", "parent_disposition", "source_state",
        "source_journal", "source_pointer", "source_candidate", "saved_plan", "capture", "process",
        "forensic", "failed_prefix", "source_checkout", "new_run_id", "new_state_path", "new_plan_path",
        "new_plan_digest", "new_source_head", "new_policy_digest", "new_lifecycle_path",
        "current_candidate", "candidate_provenance",
    }, "parent-timeout authorization")
    source_journal = Path(source["journal"]["path"])
    source_path = source_journal.with_name(source_journal.name.removesuffix(".events.jsonl"))
    child_journal = Path(child["journal"]["path"])
    child_path = child_journal.with_name(child_journal.name.removesuffix(".events.jsonl"))
    expected = {"new_run_id": child["run_id"], "new_state_path": str(child_path),
                "new_plan_path": child["plan_path"], "new_plan_digest": child["plan_digest"],
                "new_source_head": child["source_head"], "new_policy_digest": child["execution_policy"]["digest"]}
    work = source["current_work"]
    if (type(value["schema_version"]) is not int or value["schema_version"] != 1
            or value["parent_disposition"] != "no_product_defect_or_boundary_change_established"
            or any(value[key] != item for key, item in expected.items())
            or source["schema_version"] != NECESSITY_SCHEMA_VERSION or source["state"] != "diagnosis_required"
            or source["plan_path"] != child["plan_path"] or source["run_id"] == child["run_id"]
            or source["primary_invariant_digest"] != child["primary_invariant_digest"]
            or any(work[key] for key in ("hold", "open_review", "open_correction", "classification", "accepted"))
            or not all(work[key] for key in ("failure", "diagnosis", "review"))):
        raise StateError("parent timeout requires the exact confirmed stopped same-plan source")
    for key in ("owner_authorization", "owner_source", "parent_judgment", "candidate_provenance"):
        cloud_text(value[key], "parent-timeout " + key, 800 if key in {"parent_judgment", "candidate_provenance"} else 400)
        if value[key].strip().lower() in PLACEHOLDER_AUTHORIZATIONS:
            raise StateError("parent timeout needs actual owner approval and a concrete parent judgment")
    failure, diagnosis, review = work["failure"], work["diagnosis"], work["review"]
    if (failure["evidence"]["stage"] != "authoritative_validation"
            or diagnosis["evidence"]["result"] != "confirmed"
            or diagnosis["evidence"]["failure_digest"] != failure["event_digest"]
            or diagnosis["evidence"]["invariant_digest"] != source["primary_invariant_digest"]
            or diagnosis["evidence"]["review_receipt_digest"] != review["evidence"]["receipt_digest"]
            or set(review["evidence"]["finding_severities"]) & {"High", "Medium"}
            or review["sequence"] <= failure["sequence"] or diagnosis["sequence"] <= review["sequence"]
            or any(item["target_digest"] != failure["target_digest"] for item in (diagnosis, review))):
        raise StateError("parent timeout lacks fresh independent exact-failure confirmation")
    files = {}
    for key in ("source_state", "source_journal", "source_pointer", "source_candidate", "current_candidate",
                "saved_plan", "capture", "process", "forensic", "failed_prefix"):
        maximum = (None if key == "source_journal" else CANDIDATE_MANIFEST_MAX_BYTES
                   if key in {"source_candidate", "current_candidate"} else EXECUTION_STATE_MAX_BYTES)
        files[key] = necessity_parent_timeout_read(value[key], "parent-timeout " + key, maximum)
    if (files["source_state"][0] != source_path or files["source_state"][1] != necessity_bytes(source)
            or files["source_journal"][0] != source_journal
            or digest(files["source_candidate"][1]) != failure["target_digest"]):
        raise StateError("parent timeout replaced its original stopped state, journal or candidate")
    pointer = cloud_json(files["source_pointer"][1])
    expected_pointer = {"schema_version": 1, "repository_digest": source["execution_policy"]["repository_digest"],
                        "state_path": str(source_path), "genesis_digest": source["genesis_digest"]}
    if pointer != expected_pointer:
        raise StateError("parent timeout lost its original canonical pointer snapshot")
    paths = [authorization_path, *(item[0] for item in files.values())]
    records = source_journal.with_name(source_journal.name + ".records")
    registry = Path(source["reviewer_registry_path"])
    current_index = necessity_index(repository_root())
    identities = [source_path, source_journal, records, registry, current_index]
    locks = [path.with_name(path.name + ".lock") for path in (source_path, source_journal, registry, current_index)]
    protected = [*identities, *locks]
    observations = [authorization_path, *(item[0] for key, item in files.items()
                     if key not in {"source_state", "source_journal"})]
    if (any(a == b or a.is_relative_to(b) or b.is_relative_to(a) for a, b in itertools.combinations(paths, 2))
            or any(a == b or a.is_relative_to(b) or b.is_relative_to(a) for a in observations for b in protected)):
        raise StateError("parent-timeout evidence overlaps a retained role, identity or operational lock")
    lifecycle = necessity_private_destination(value["new_lifecycle_path"], "fresh timeout lifecycle")
    if (lifecycle_identity_digest(child["run_id"], lifecycle) != child["candidate_lifecycle_identity_digest"]
            or lifecycle_identity_digest(source["run_id"], lifecycle) == source["candidate_lifecycle_identity_digest"]):
        raise StateError("parent timeout changed its new lifecycle identity")
    if admission:
        destinations = [child_path, lifecycle, child_journal, child_journal.with_name(child_journal.name + ".records")]
        necessity_independent_external_paths(*destinations)
        protected_outputs = [*paths, *protected]
        outputs = [*destinations, child_path.with_name(child_path.name + ".lock")]
        if (any(a == b or a.is_relative_to(b) or b.is_relative_to(a) for a, b in itertools.combinations(outputs, 2))
                or any(path.exists() or path.is_symlink() for path in destinations)
                or any(a == b or a.is_relative_to(b) or b.is_relative_to(a) for a in outputs for b in protected_outputs)
                or necessity_private_read(current_index) != files["source_pointer"][1]):
            raise StateError("parent timeout needs fresh disjoint destinations and the exact current source")
    prefix = cloud_json(files["failed_prefix"][1])
    if prefix != failure["evidence"]:
        raise StateError("parent timeout changed its failed authoritative command prefix")
    commands = prefix["commands"]
    declared = plan_list_field(source, "validation")
    if (not commands or [item["command"] for item in commands] != declared[:len(commands)]
            or any(item["exit_status"] != 0 for item in commands[:-1]) or commands[-1]["exit_status"] == 0):
        raise StateError("parent timeout does not retain the unchanged failed command prefix")
    capture = cloud_exact(cloud_json(files["capture"][1]), {"command", "cwd", "environment", "exit_status",
        "started_unix_ns", "finished_unix_ns", "stdout", "stderr"}, "parent timeout capture")
    process = cloud_exact(cloud_json(files["process"][1]), {"capture", "command", "cwd", "exit_status",
        "started_unix_ns", "finished_unix_ns", "pid", "process_group", "process_started", "timed_out"},
        "parent timeout process observation")
    forensic = cloud_json(files["forensic"][1])
    if not isinstance(forensic, dict) or type(forensic.get("schema_version")) is not int or forensic["schema_version"] != 1:
        raise StateError("parent timeout lacks a bounded forensic observation")
    operation = forensic.get("original_operation")
    if not isinstance(operation, dict):
        raise StateError("parent timeout lacks the actually observed parent deadline")
    deadline = operation.get("configured_parent_timeout_seconds")
    start, finish = capture["started_unix_ns"], capture["finished_unix_ns"]
    try:
        expected_argv = ["uv", "run", "--locked", *shlex.split(commands[-1]["command"])]
    except ValueError as exc:
        raise StateError("parent timeout has an invalid original command") from exc
    if (type(start) is not int or type(finish) is not int or not 0 < start < finish
            or type(deadline) not in (int, float) or not math.isfinite(deadline) or deadline <= 0
            or (finish - start) / 1e9 < deadline
            or type(capture["exit_status"]) is not int or capture["exit_status"] not in {-15, -9, 143, 137}
            or capture["exit_status"] != commands[-1]["exit_status"]
            or value["capture"]["digest"] != commands[-1]["output_digest"]
            or process["process_started"] is not True or process["timed_out"] is not True
            or type(process["pid"]) is not int or process["pid"] <= 0 or type(process["process_group"]) is not int or process["process_group"] != process["pid"]
            or any(process[key] != capture[key] for key in ("cwd", "exit_status", "started_unix_ns", "finished_unix_ns"))
            or process["capture"] != str(files["capture"][0])
            or not isinstance(process["command"], list) or not process["command"]
            or any(not isinstance(arg, str) for arg in process["command"])
            or shlex.join(process["command"]) != capture["command"]
            or process["command"] != expected_argv
            or not isinstance(capture["stdout"], str) or not isinstance(capture["stderr"], str)):
        raise StateError("parent timeout capture, process and deadline do not bind the actual failed command")
    checkout = Path(value["source_checkout"]) if isinstance(value["source_checkout"], str) else Path()
    if (not checkout.is_absolute() or str(checkout) != os.path.normpath(str(checkout))
            or capture["cwd"] != str(checkout) or capture["environment"] != {
                "VIRTUAL_ENV": str(checkout / ".venv"), "PYTHONDONTWRITEBYTECODE": "1"}
            or prefix["started_unix_ns"] > start or finish > prefix["finished_unix_ns"]):
        raise StateError("parent timeout changed the original working environment or validation interval")
    if admission:
        root = repository_root()
        registered = git_output(root, "worktree", "list", "--porcelain", "-z").split(b"\0")
        if checkout != root or b"worktree " + os.fsencode(checkout) not in registered:
            raise StateError("parent timeout must retain its exact registered task checkout")
        necessity_task_binding(child["plan_path"], "binding the actual fresh parent-timeout candidate")
        if necessity_context(child, target=True, runnable=True) != value["current_candidate"]["digest"]:
            raise StateError("parent timeout current write-scope candidate differs from its explicit retained snapshot")
    expected_forensic = {"execution_genesis_digest": source["genesis_digest"],
        "failure_event_digest": failure["event_digest"], "affected_invariant_digest": source["primary_invariant_digest"],
        "review_target_digest": failure["target_digest"], "plan_digest": source["plan_digest"]}
    expected_operation = {"capture_digest": value["capture"]["digest"], "process_digest": value["process"]["digest"],
        "failed_prefix_report_digest": value["failed_prefix"]["digest"], "command": capture["command"],
        "exit_status": capture["exit_status"], "timed_out": True,
        "observed_duration_seconds": (finish - start) / 1e9}
    if (any(forensic.get(key) != item for key, item in expected_forensic.items())
            or any(operation.get(key) != item for key, item in expected_operation.items())
            or diagnosis["evidence"]["reproduction_digest"] != value["forensic"]["digest"]):
        raise StateError("parent timeout forensic observation is not bound to the confirmed diagnosis")
    helper.historical_policy(sys.modules[__name__], source, child["execution_policy"])
    root = repository_root()
    original = git_output(root, "show", f"{source['source_head']}:{source['plan_path']}")
    current = git_output(root, "show", f"{child['source_head']}:{child['plan_path']}")
    saved = files["saved_plan"][1]
    module = necessity_reconstruction_module()
    try:
        before = module.parse_manifest(original.decode())
        for label, raw_plan in (("saved stopped plan", saved), ("fresh source plan", current)):
            after = module.parse_manifest(raw_plan.decode())
            for field in set(before) | set(after):
                if field not in {"status", "completion_deferred_reason"} and before.get(field) != after.get(field):
                    raise StateError("parent timeout changed a protected plan field: " + field)
            module.validate_lifecycle_body_transition(original.decode(), raw_plan.decode(), label)
        module.validate_lifecycle_body_transition(saved.decode(), current.decode(), "retained timeout notes")
    except module.RestructureError as exc:
        raise StateError(str(exc)) from exc
    adopted = child["execution_policy"]["value"]["controller_adoption_commit"]
    specifications = plan_list_field(source, "required_specs")
    workflow = (".project-agent-workflow/" if (root / ".project-agent-workflow/scripts/plan-execution-state.py").is_file()
                else "") + "docs/agent/SPEC_PLAN_WORKFLOW.md"
    if workflow not in specifications:
        specifications.append(workflow)
    for relative in specifications:
        old = git_output(root, "show", f"{source['source_head']}:{relative}")
        new = git_output(root, "show", f"{child['source_head']}:{relative}")
        if old != new and (relative not in {"docs/agent/SPEC_PLAN_WORKFLOW.md",
                ".project-agent-workflow/docs/agent/SPEC_PLAN_WORKFLOW.md"}
                or git_output(root, "show", f"{adopted}:{relative}") != new):
            raise StateError("parent timeout changed a protected required specification: " + relative)
    return value


def necessity_retained_unfinished(state: dict[str, Any]) -> list[dict[str, Any]]:
    retained = []
    child = state
    for source in necessity_prior_states(state):
        transition = child["prior_execution"]["transition"]
        if isinstance(transition, dict) and transition.get("kind") == "independent_work":
            value = necessity_independent_reference(transition, source, child)
            retained.append({"authority": "retained_non_runnable", "state_path": value["source_state_path"],
                "plan": source["plan_path"], "retained_plan": value["retained_plan_path"], "state": source["state"],
                "owner_stop": value["source_stop"], "current_work": source["current_work"],
                "acceptance": plan_list_field(source, "acceptance"), "write_scope": plan_write_scope(source),
                "candidate": value["source_candidate"],
                "unknown_historical_consumption": source["execution_policy"]["value"]["unknown_historical_consumption"]})
        elif isinstance(transition, dict) and transition.get("kind") == "parent_validation_timeout":
            value = necessity_parent_timeout_reference(transition, source, child)
            retained.append({"authority": "retained_non_runnable", "state_path": value["source_state"]["path"],
                "plan": source["plan_path"], "retained_plan": source["plan_path"], "state": source["state"],
                "transition": transition["kind"], "current_work": source["current_work"],
                "acceptance": plan_list_field(source, "acceptance"), "write_scope": plan_write_scope(source),
                "candidate": value["source_candidate"], "admitted_candidate": value["current_candidate"],
                "unknown_historical_consumption": source["execution_policy"]["value"]["unknown_historical_consumption"]})
        child = source
    return retained


def necessity_prior_states(state: dict[str, Any], *, registry: dict[str, Any] | None = None):
    # Every link is immutable retained evidence, not a fresh observation budget.
    seen = {state["genesis_digest"]}
    child = state
    if state["prior_execution"] and registry is None:
        registry = snapshot_reviewer_registry(Path(state["reviewer_registry_path"]), existing_private=True)
    while child["prior_execution"]:
        reference = child["prior_execution"]
        cloud_exact(reference, {"state_path", "genesis_digest", "event_chain_digest", "plan", "state",
                               "cumulative_known", "transition"}, "retained execution link")
        path = Path(reference["state_path"])
        require_outside_repository(path, "retained execution link")
        previous = read_state(path)
        if (previous["schema_version"] != NECESSITY_SCHEMA_VERSION
                or previous["genesis_digest"] in seen
                or reference["genesis_digest"] != previous["genesis_digest"]
                or reference["event_chain_digest"] != previous["event_chain_digest"]
                or reference["plan"] != previous["plan_path"] or reference["state"] != previous["state"]):
            raise StateError("retained continuation identity, policy or history changed")
        require_predecessor_ancestry(previous["source_head"], child["source_head"])
        if previous["reviewer_registry_path"] != child["reviewer_registry_path"]:
            raise StateError("retained execution replaced the canonical reviewer registry")
        validate_reviewer_registry_reference(previous["reviewer_registry"], registry, exact=False)
        latest = previous["current_work"]["review"]
        if latest:
            validate_reviewer_registry_reference(latest["evidence"]["registry_reference"], registry, exact=False)
        expected = {key: previous["current_work"][key] + (previous["prior_execution"]["cumulative_known"][key]
                    if previous["prior_execution"] else 0) for key in NECESSITY_COUNTERS}
        transition = reference["transition"]
        changed_policy = ({key: value for key, value in previous["execution_policy"].items() if key != "commit"}
                          != {key: value for key, value in child["execution_policy"].items() if key != "commit"})
        independent = isinstance(transition, dict) and transition.get("kind") == "independent_work"
        if independent:
            necessity_independent_reference(transition, previous, child)
        parent_timeout = isinstance(transition, dict) and transition.get("kind") == "parent_validation_timeout"
        if parent_timeout:
            necessity_parent_timeout_reference(transition, previous, child)
        maintenance = isinstance(transition, dict) and transition.get("kind") == "accepted_maintenance_resume"
        if maintenance:
            observed = necessity_repair_validation().maintenance_transition(sys.modules[__name__], transition, previous, child)
            for key, value in observed.items():
                expected[key] += value
        retirement_link = isinstance(transition, dict) and transition.get("kind") == RETIREMENT_TRANSITION_KIND
        if retirement_link:
            necessity_repair_validation().retirement_successor_transition(
                sys.modules[__name__], transition, previous, child)
        correction = isinstance(transition, dict) and transition.get("repair_validation_correction") is not None
        if (changed_policy or correction) and not independent and not parent_timeout and not maintenance \
                and not retirement_link:
            if changed_policy and previous["state"] == "accepted":
                if transition is not None and (
                        not isinstance(transition, dict) or transition.get("kind") != "checked_repair_resume"):
                    raise StateError("accepted history does not authorize this changed-policy transition")
                necessity_repair_validation().historical_policy(sys.modules[__name__], previous, child["execution_policy"])
                if correction:
                    necessity_repair_validation().verify_resume_reference(sys.modules[__name__], transition)
            elif not isinstance(transition, dict) or transition.get("kind") != "independent_repair":
                if not correction or transition.get("kind") != "checked_repair_resume" or changed_policy:
                    raise StateError("retained continuation changed its adopted policy without a corrected repair")
                necessity_repair_validation().verify_resume_reference(sys.modules[__name__], transition)
            else:
                necessity_repair_validation().verify_transition(sys.modules[__name__], transition, previous, child)
        if transition is not None:
            if not isinstance(transition, dict) or transition.get("kind") not in {
                "reconstruction", "independent_repair", "checked_repair_resume", "independent_work",
                "parent_validation_timeout", "accepted_maintenance_resume", RETIREMENT_TRANSITION_KIND,
            }:
                raise StateError("retained transition has no concrete admitted operation")
            if transition["kind"] == "reconstruction":
                if (previous["state"] != "replan_required"
                        or transition.get("source_genesis_digest") != previous["genesis_digest"]
                        or transition.get("source_event_chain_digest") != previous["event_chain_digest"]
                        or child["plan_path"] not in transition.get("successors", [])):
                    raise StateError("retained reconstruction changed its source or admitted successor")
                contract = git_output(repository_root(), "show", f"{child['source_head']}:{transition['contract']}")
                if digest(contract) != transition["contract_digest"]:
                    raise StateError("retained reconstruction differs from its published contract")
                expected["reconstructions"] += 1
        if reference["cumulative_known"] != expected:
            raise StateError("retained cumulative observations changed")
        seen.add(previous["genesis_digest"])
        yield previous
        child = previous


def necessity_repair_source(source: dict[str, Any], repair_path: str, *, checked: bool,
                            admitted_resume: dict[str, Any] | None = None) -> None:
    root = repository_root()
    module = necessity_reconstruction_module()
    original = git_output(root, "show", f"{source['source_head']}:{source['plan_path']}").decode()
    if admitted_resume is None:
        live = necessity_published(source["plan_path"]).decode()
    else:
        if (not checked or admitted_resume["plan_path"] != source["plan_path"]
                or admitted_resume["primary_invariant_digest"] != source["primary_invariant_digest"]):
            raise StateError("retained repair resumption changed its source plan or invariant")
        try:
            raw = module.repair_published_file(admitted_resume["source_head"], source["plan_path"])[1]
        except module.RestructureError as exc:
            raise StateError(str(exc)) from exc
        if digest(raw) != admitted_resume["plan_digest"]:
            raise StateError("retained repair resumption changed its admitted source snapshot")
        live = raw.decode()
    before, after = module.parse_manifest(original), module.parse_manifest(live)
    expected_predecessors = module.items(before, "predecessor_plans") + [repair_path]
    if (module.items(after, "predecessor_plans") != expected_predecessors
            or module.scalar(after, "status") != ("in_progress" if checked else "deferred")):
        raise StateError("source repair prerequisite or lifecycle is not the exact recorded transition")
    for field in set(before) | set(after):
        if field not in {"status", "completion_deferred_reason", "predecessor_plans"} and before.get(field) != after.get(field):
            raise StateError("independent repair changed a protected source boundary: " + field)
    try:
        # Validate task/notes bytes as well as the preserved parsed manifest.
        before_body = module.project_lifecycle_fields(original, {"predecessor_plans"})
        after_body = module.project_lifecycle_fields(live, {"predecessor_plans"})
        module.validate_lifecycle_body_transition(before_body, after_body, "independent repair source")
    except module.RestructureError as exc:
        raise StateError(str(exc)) from exc


def _necessity_checked_repair_proof(
    source: dict[str, Any], repair: dict[str, Any], original: dict[str, Any], *,
    admitted_resume: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], bytes, bytes]:
    link = original["prior_execution"]
    if (source["state"] != "repair_required" or repair["state"] != "accepted" or not link
            or original["plan_path"] == source["plan_path"] or repair["plan_path"] != original["plan_path"]
            or repair["primary_invariant_digest"] != original["primary_invariant_digest"]
            or link["genesis_digest"] != source["genesis_digest"]):
        raise StateError("source resumption lacks its independently accepted separate repair")
    helper = necessity_repair_validation()
    classification = helper.classification(sys.modules[__name__], source)
    commands, focused, correction = helper.effective(sys.modules[__name__], source)
    expected = {"kind": "independent_repair", "source_genesis_digest": source["genesis_digest"],
                "classification_digest": classification["event_digest"],
                **({"repair_validation_correction": correction} if correction is not None else {})}
    if link["transition"] != expected:
        raise StateError("accepted repair lost its original independently classified admission")
    root = repository_root()
    original_plan = git_output(root, "show", f"{original['source_head']}:{original['plan_path']}")
    if (digest(original_plan) != original["plan_digest"]
            or plan_write_scope(original) != classification["evidence"]["repair_write_scope"]
            or plan_list_field(original, "validation") != commands
            or focused is not None and plan_list_field(original, "focused_validation") != focused):
        raise StateError("original repair admission changed its classified scope or validation")
    if correction is not None:
        helper.verify_transition(sys.modules[__name__], link["transition"], source, original)
    necessity_accepted_history(repair)
    accepted = repair["accepted_source_head"]
    if admitted_resume is not None:
        require_predecessor_ancestry(accepted, admitted_resume["source_head"])
    patch = git_output(root, "diff", "--binary", "--full-index", repair["source_head"], accepted, "--", *plan_write_scope(repair))
    if digest(patch) != repair["accepted_candidate_digest"]:
        raise StateError("checked repair commit does not contain its exact reviewed product")
    necessity_require_completion(repair, repair["accepted_candidate_digest"])
    module = necessity_reconstruction_module()
    head = None if admitted_resume is None else admitted_resume["source_head"]
    try:
        archive = module.activation_checked_pairs(source_head=head).get(repair["plan_path"])
        if not archive:
            raise StateError("separate repair is not uniquely checked and archived")
        if head is None:
            if (root / repair["plan_path"]).exists():
                raise StateError("separate repair still has its active plan")
            archive_bytes = necessity_published(archive)
            checked_index = necessity_published("docs/plan/checked.md")
        else:
            if module.repair_published_file(head, repair["plan_path"], optional=True) is not None:
                raise StateError("retained checked repair still had its active plan")
            archive_bytes = module.repair_published_file(head, archive)[1]
            checked_index = module.repair_published_file(head, "docs/plan/checked.md")[1]
    except module.RestructureError as exc:
        raise StateError(str(exc)) from exc
    transition = {"kind": "checked_repair_resume", "source_genesis_digest": source["genesis_digest"],
                  "failure_digest": source["current_work"]["failure"]["event_digest"],
                  "diagnosis_digest": source["current_work"]["diagnosis"]["event_digest"],
                  "classification_digest": source["current_work"]["classification"]["event_digest"],
                  "repair_genesis_digest": repair["genesis_digest"], "repair_accepted_commit": accepted,
                  "checked_repair": archive,
                  **({"repair_validation_correction": correction} if correction is not None else {})}
    return transition, archive_bytes, checked_index


def necessity_checked_repair(
    source: dict[str, Any], ancestors: list[dict[str, Any]], *, repair: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], bytes, bytes]:
    """Resolve original repair admission through verified same-plan resumptions."""
    retained: dict[str, dict[str, Any]] = {}
    originals: dict[str, dict[str, Any]] = {}
    resumed_sources: set[str] = set()
    succeeded_retirements: set[str] = set()
    retirement_correspondences: set[str] = set()
    for item in reversed(ancestors):
        genesis = item["genesis_digest"]
        if genesis in retained:
            raise StateError("retained repair proof repeats an execution identity")
        link = item["prior_execution"]
        transition = None if not link else link["transition"]
        if transition and transition.get("kind") == "independent_repair":
            originals[genesis] = item
        elif transition and transition.get("kind") == "checked_repair_resume":
            stopped = retained.get(transition.get("source_genesis_digest"))
            checked = retained.get(transition.get("repair_genesis_digest"))
            original = None if checked is None else originals.get(checked["genesis_digest"])
            if (stopped is None or checked is None or original is None
                    or stopped["genesis_digest"] in resumed_sources):
                raise StateError("retained repair resumption has missing, cyclic or forked proof")
            expected, _, _ = _necessity_checked_repair_proof(stopped, checked, original, admitted_resume=item)
            if transition != expected:
                raise StateError("retained repair resumption changed its accepted checked evidence")
            necessity_repair_source(stopped, expected["checked_repair"], checked=True, admitted_resume=item)
            resumed_sources.add(stopped["genesis_digest"])
            if stopped["genesis_digest"] in originals:
                originals[genesis] = originals[stopped["genesis_digest"]]
        elif transition and transition.get("kind") == "accepted_maintenance_resume":
            stopped = retained.get(transition.get("source_genesis_digest"))
            if stopped is None or stopped["genesis_digest"] in resumed_sources:
                raise StateError("retained maintenance resumption has missing, cyclic or forked original proof")
            necessity_repair_validation().maintenance_transition(sys.modules[__name__], transition, stopped, item)
            resumed_sources.add(stopped["genesis_digest"])
            if stopped["genesis_digest"] in originals:
                originals[genesis] = originals[stopped["genesis_digest"]]
        elif transition and transition.get("kind") == RETIREMENT_TRANSITION_KIND:
            retired = retained.get(transition.get("predecessor_genesis_digest"))
            if retired is None or retired["genesis_digest"] in succeeded_retirements:
                raise StateError("retained retirement succession has missing or forked proof")
            correspondence_digest = transition.get("correspondence_digest")
            if correspondence_digest is not None and correspondence_digest in retirement_correspondences:
                raise StateError("retirement and successor admission is permitted at most once per correspondence")
            necessity_repair_validation().retirement_successor_transition(
                sys.modules[__name__], transition, retired, item)
            succeeded_retirements.add(retired["genesis_digest"])
            if correspondence_digest is not None:
                retirement_correspondences.add(correspondence_digest)
            if retired["genesis_digest"] in originals:
                originals[genesis] = originals[retired["genesis_digest"]]
        retained[genesis] = item
    repairs = [(item, originals[item["genesis_digest"]]) for item in ancestors
               if item["state"] == "accepted" and item["genesis_digest"] in originals
               and originals[item["genesis_digest"]]["prior_execution"]["genesis_digest"] == source["genesis_digest"]]
    if len(repairs) != 1 or repair is not None and repairs[0][0]["genesis_digest"] != repair["genesis_digest"]:
        raise StateError("source resumption has no unique accepted repair in retained history")
    return _necessity_checked_repair_proof(source, repairs[0][0], repairs[0][1])


def necessity_init(args: argparse.Namespace) -> None:
    timeout_input = getattr(args, "parent_timeout_evidence", None)
    maintenance_input = getattr(args, "maintenance_correspondence", None)
    maintenance_digest = getattr(args, "maintenance_correspondence_digest", None)
    if (maintenance_input is None) != (maintenance_digest is None):
        raise StateError("maintenance admission requires both its exact correspondence and inspected digest")
    if maintenance_input is not None:
        necessity_private_destination(maintenance_input, "accepted maintenance correspondence")
        require_digest(maintenance_digest, "accepted maintenance correspondence digest")
    if sum(bool(value) for value in (timeout_input, maintenance_input, getattr(args, "independent_work_evidence", None))) > 1:
        raise StateError("parent timeout, independent work and accepted maintenance are distinct admissions")
    if (args.implementation_mode != "parent_direct" or getattr(args, "review_mode", "native") != "native"
            or args.group_state or args.group_permit or args.predecessor_state or args.predecessor_checkpoint):
        raise StateError("prospective admission is serial parent-direct; no inherited candidate/group authority")
    if not ID_RE.fullmatch(args.run_id):
        raise StateError("invalid prospective run identity")
    policy = necessity_policy(args.execution_policy, args.execution_policy_commit, adopted=True)
    necessity_verify_control(policy)
    if not args.reviewer_registry:
        raise StateError("prospective execution requires its canonical reviewer registry")
    if timeout_input or maintenance_input:
        registry_path = necessity_private_destination(
            str(Path(args.reviewer_registry).absolute()), "parent timeout reviewer registry")
        registry_snapshot = snapshot_reviewer_registry(registry_path, existing_private=True)
    else:
        registry_snapshot = snapshot_reviewer_registry(Path(args.reviewer_registry))
    registry = reviewer_registry_reference(registry_snapshot)
    path = necessity_private_destination(str(Path(args.state).absolute()), "prospective execution state")
    require_outside_repository(Path(args.lifecycle_state), "prospective lifecycle")
    if getattr(args, "independent_work_evidence", None) or maintenance_input:
        lifecycle = necessity_private_destination(str(Path(args.lifecycle_state).absolute()), "independent lifecycle")
        necessity_independent_external_paths(path, lifecycle)
    root = repository_root()
    plan = root / args.plan
    reject_symlink_ancestors(plan, include_target=True)
    text = plan.read_text(encoding="utf-8")
    reject_unassigned_verification(text)
    manifest = text.split("\n## ", 1)[0]
    invariants = re.findall(r"^primary_invariant: (.+)$", manifest, re.MULTILINE)
    modes = re.findall(r"^implementation_mode: (.+)$", manifest, re.MULTILINE)
    if (len(invariants) != 1 or digest(invariants[0]) != args.primary_invariant_digest
            or (modes and modes != ["parent_direct"]) or "execution_group:" in manifest):
        raise StateError("prospective invariant, implementation mode or serial authority mismatch")
    active_index = (root / "docs/plan/plan.md").read_text(encoding="utf-8").splitlines()
    if active_index[:3] != ["# Active Plan", "", "id\tpath\tstatus"]:
        raise StateError("prospective admission requires the canonical active index")
    runnable = [line.split("\t") for line in active_index[3:] if line.endswith("\tin_progress")]
    if len(runnable) != 1 or len(runnable[0]) != 3 or runnable[0][1] != args.plan:
        raise StateError("prospective admission requires the sole published runnable plan")
    if (not PLAN_RE.fullmatch(args.plan) or current_head(root) != args.source_head
            or git_output(root, "show", f"{args.source_head}:{args.plan}") != plan.read_bytes()
            or digest(plan.read_bytes()) != args.plan_digest
            or "status: in_progress\n" not in plan.read_text()):
        raise StateError("prospective admission needs its published active plan and exact source")
    state = initial_state(run_id=args.run_id, plan_path=args.plan, plan_digest=args.plan_digest,
                          source_head=args.source_head, invariant_digest=args.primary_invariant_digest,
                          lifecycle_path=Path(args.lifecycle_state), implementation_mode="parent_direct")
    state.update({"schema_version": NECESSITY_SCHEMA_VERSION, "execution_policy": policy,
                  "reviewer_registry": registry, "reviewer_registry_path": str(Path(args.reviewer_registry).absolute()),
                  "prior_execution": None, "current_work": necessity_initial_work()})
    journal = path.with_name(path.name + ".events.jsonl")
    state["journal"] = {"path": str(journal), "path_digest": digest(str(journal)),
                        "store_id": digest(secrets.token_hex(32)), "device": 0, "inode": 0, "event_count": 0}
    index_path = necessity_index(root)
    previous_pointer_bytes = necessity_private_read(index_path) if index_path.exists() else None
    independent_input = getattr(args, "independent_work_evidence", None)
    if (independent_input or timeout_input or maintenance_input) and previous_pointer_bytes is None:
        raise StateError("retained-source admission requires its existing canonical source")
    if index_path.exists():
        previous = necessity_pointer(root)
        previous_state = read_state(Path(previous["state_path"]))
        if previous["genesis_digest"] != previous_state["genesis_digest"]:
            raise StateError("retained execution pointer identity changed")
        if previous_state["reviewer_registry_path"] != state["reviewer_registry_path"]:
            raise StateError("fresh execution must preserve its canonical reviewer registry path")
        validate_reviewer_registry_reference(previous_state["reviewer_registry"], registry_snapshot, exact=False)
        previous_review = previous_state["current_work"]["review"]
        if previous_review:
            validate_reviewer_registry_reference(previous_review["evidence"]["registry_reference"], registry_snapshot, exact=False)
        transition = None
        maintenance_counts = {}
        if necessity_repair_validation().maintenance_pending(sys.modules[__name__], previous_state) and not maintenance_input:
            raise StateError("retained maintenance native effect is unsettled; no alternate source admission or reset")
        if previous_state["current_work"]["open_review"] or previous_state["current_work"]["open_correction"] or previous_state["current_work"]["hold"]:
            raise StateError("another prospective operation or actual authority hold remains unsettled")
        if timeout_input and previous_state["state"] != "diagnosis_required":
            raise StateError("parent timeout applies only to its stopped diagnosis-required source")
        if previous_state["state"] == "diagnosis_required" and not timeout_input:
            raise StateError("confirm and classify the retained failure before admitting another execution")
        if previous_state["state"] == "accepted":
            necessity_accepted_history(previous_state)
        ancestors = [previous_state, *necessity_prior_states(previous_state, registry=registry_snapshot)]
        resumed = [item for item in ancestors if item["plan_path"] == args.plan]
        if timeout_input:
            authorization = necessity_private_destination(str(Path(timeout_input).absolute()), "parent-timeout authorization")
            transition = {"kind": "parent_validation_timeout", "authorization": {
                "path": str(authorization), "digest": digest(necessity_private_read(authorization))}}
            necessity_parent_timeout_reference(transition, previous_state, state, admission=True)
            necessity_published("docs/plan/plan.md")
        elif maintenance_input:
            if previous_state["state"] != "repair_required" or previous_state["plan_path"] != args.plan:
                raise StateError("accepted maintenance admits only the same independently classified stopped source")
            helper = necessity_repair_validation()
            protected = {Path(previous["state_path"]), Path(previous_state["journal"]["path"]),
                         Path(previous_state["reviewer_registry_path"]), index_path,
                         helper.maintenance_claim_path(sys.modules[__name__], previous_state)}
            if any(output == item or output.is_relative_to(item) for output in (path, Path(args.lifecycle_state), journal)
                   for item in protected):
                raise StateError("maintenance fresh source destination aliases retained original evidence")
            transition = {"kind": "accepted_maintenance_resume", "source_genesis_digest": previous_state["genesis_digest"],
                "failure_digest": previous_state["current_work"]["failure"]["event_digest"],
                "diagnosis_digest": previous_state["current_work"]["diagnosis"]["event_digest"],
                "classification_digest": previous_state["current_work"]["classification"]["event_digest"],
                "correspondence": {"path": maintenance_input, "digest": maintenance_digest}}
            maintenance_counts = helper.maintenance_transition(sys.modules[__name__], transition, previous_state, state)
        elif "retirement" in previous_state:
            if timeout_input or independent_input:
                raise StateError("retired execution admits only its retirement successor")
            advancement = None
            if getattr(args, "advancement_instruction", None) or getattr(args, "advancement_instruction_digest", None):
                if not getattr(args, "advancement_instruction", None) or not getattr(args, "advancement_instruction_digest", None):
                    raise StateError("advancement owner instruction needs both its path and digest")
                advancement = {"path": args.advancement_instruction,
                               "digest": args.advancement_instruction_digest}
            transition = necessity_repair_validation().retirement_successor_admission(
                sys.modules[__name__], previous_state, state, advancement)
        elif resumed:
            if previous_state["state"] != "accepted":
                raise StateError("ancestor resumption cannot abandon the current unfinished execution")
            source = resumed[0]
            transition, _, _ = necessity_checked_repair(source, ancestors)
            necessity_repair_source(source, transition["checked_repair"], checked=True)
        elif independent_input:
            authorization_path = necessity_private_destination(str(Path(independent_input).absolute()),
                                                               "independent-work authorization")
            transition = {"kind": "independent_work", "authorization": {
                "path": str(authorization_path), "digest": digest(necessity_private_read(authorization_path))}}
            necessity_independent_reference(transition, previous_state, state, admission=True)
        elif previous_state["state"] == "replan_required" and not (root / previous_state["plan_path"]).exists():
            transition = necessity_replan_transition(previous_state, args.plan)
        elif previous_state["state"] == "repair_required":
            classification = previous_state["current_work"]["classification"]
            if not classification:
                raise StateError("repair admission lacks independent classification")
            necessity_repair_source(previous_state, args.plan, checked=False)
            repair_manifest = necessity_reconstruction_module().parse_manifest(text)
            evidence = classification["evidence"]
            repair_commands, focused_commands, correction = necessity_repair_validation().effective(sys.modules[__name__], previous_state)
            if (repair_manifest.get("write_scope") != evidence["repair_write_scope"]
                    or repair_manifest.get("validation") != repair_commands
                    or focused_commands is not None and repair_manifest.get("focused_validation") != focused_commands):
                raise StateError("separate repair changed its independently classified scope or validation roles")
            transition = {"kind": "independent_repair", "source_genesis_digest": previous_state["genesis_digest"],
                          "classification_digest": classification["event_digest"]}
            if correction is not None:
                transition["repair_validation_correction"] = correction
        elif previous_state["state"] != "accepted":
            raise StateError("complete the current execution or its verified repair/reconstruction before admitting new work")
        counters = {key: previous_state["current_work"][key] for key in NECESSITY_COUNTERS}
        inherited = previous_state["prior_execution"]
        if inherited:
            counters = {key: counters[key] + inherited["cumulative_known"][key] for key in NECESSITY_COUNTERS}
        if transition and transition["kind"] == "reconstruction":
            counters["reconstructions"] += 1
        for key, value in maintenance_counts.items():
            counters[key] += value
        state["prior_execution"] = {"state_path": previous["state_path"],
            "genesis_digest": previous_state["genesis_digest"], "event_chain_digest": previous_state["event_chain_digest"],
            "plan": previous_state["plan_path"], "state": previous_state["state"], "cumulative_known": counters,
            "transition": transition}
    state["genesis_digest"] = canonical_digest({k: state[k] for k in NECESSITY_IDENTITY_KEYS}
                                               | {"store_id": state["journal"]["store_id"]})
    state["event_chain_digest"] = state["genesis_digest"]
    necessity_projection(state)
    if len(necessity_bytes({"record_type": "prospective_execution_journal", "genesis": state})) > NECESSITY_EVENT_MAX_BYTES:
        raise StateError("prospective genesis exceeds its individual bound")
    necessity_context(state)
    necessity_task_binding(args.plan, "initializing prospective execution")
    if not timeout_input:
        index_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with contextlib.ExitStack() as admission_locks:
        retained_lock = (admission_locks.enter_context(necessity_read_lock(Path(state["prior_execution"]["state_path"])))
                         if independent_input else None)
        index_lock = admission_locks.enter_context(necessity_read_lock(index_path) if timeout_input else with_lock(index_path))
        fcntl.flock(index_lock.fileno(), fcntl.LOCK_EX)
        if not timeout_input:
            lock = admission_locks.enter_context(with_lock(path))
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        if timeout_input:
            retained_lock = admission_locks.enter_context(necessity_read_lock(Path(state["prior_execution"]["state_path"])))
        if retained_lock is not None:
            fcntl.flock(retained_lock.fileno(), fcntl.LOCK_SH)
        necessity_task_binding(args.plan, "admitting prospective execution under lock")
        observed_pointer = necessity_private_read(index_path) if index_path.exists() else None
        if observed_pointer != previous_pointer_bytes:
            raise StateError("prospective current execution changed before admission")
        if previous_pointer_bytes is not None:
            helper = necessity_repair_validation()
            if helper.maintenance_pending(sys.modules[__name__], previous_state) and not maintenance_input:
                raise StateError("maintenance effect was claimed before this source admission; retain the stopped source")
            if maintenance_input:
                retained_source = read_state(Path(state["prior_execution"]["state_path"]))
                if helper.maintenance_transition(sys.modules[__name__], state["prior_execution"]["transition"], retained_source, state) != maintenance_counts:
                    raise StateError("maintenance source observations changed under its admission lock")
        if independent_input:
            retained_source = read_state(Path(state["prior_execution"]["state_path"]))
            necessity_independent_reference(state["prior_execution"]["transition"], retained_source, state, admission=True)
        if timeout_input:
            retained_source = read_state(Path(state["prior_execution"]["state_path"]))
            necessity_parent_timeout_reference(state["prior_execution"]["transition"], retained_source, state, admission=True)
            if (current_head(root) != args.source_head or necessity_published(args.plan) != text.encode()
                    or necessity_published("docs/plan/plan.md").decode().splitlines() != active_index):
                raise StateError("parent-timeout published admission context changed under lock")
            necessity_context(state, runnable=True)
        if path.exists() or path.is_symlink() or journal.exists() or journal.is_symlink():
            raise StateError("prospective execution destination already exists")
        reject_symlink_ancestors(journal, include_target=True)
        if timeout_input:
            lock = admission_locks.enter_context(with_lock(path, private=True))
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        journal.parent.mkdir(parents=True, exist_ok=True)
        records = journal.with_name(journal.name + ".records")
        records.mkdir(mode=0o700)
        descriptor = os.open(journal, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        try:
            metadata = os.fstat(descriptor)
            state["journal"].update({"device": metadata.st_dev, "inode": metadata.st_ino})
            raw = necessity_bytes({"record_type": "prospective_execution_journal", "genesis": state})
            if len(raw) > NECESSITY_EVENT_MAX_BYTES:
                raise StateError("prospective genesis exceeds its individual bound")
            with os.fdopen(descriptor, "wb", closefd=False) as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            os.close(descriptor)
        atomic_write_private_bytes(path, necessity_bytes(state), create_new=True)
        index_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        atomic_write_private_bytes(index_path, necessity_bytes({"schema_version": 1,
            "repository_digest": policy["repository_digest"], "state_path": str(path),
            "genesis_digest": state["genesis_digest"]}), create_new=not index_path.exists())


def necessity_validate_commands(state: dict[str, Any], evidence: dict[str, Any], stage: str) -> None:
    field = "focused_validation" if stage == "focused_validation" else "validation"
    expected = plan_list_field(state, field)
    captures = evidence.get("commands", [])
    actual = [command.get("command") for command in captures]
    if actual != expected[:len(actual)] or not actual:
        raise StateError("validation does not capture the unchanged declared command prefix")
    if captures[-1].get("exit_status") == 0 and actual != expected:
        raise StateError("passing validation omits a declared required command")


def necessity_operation(args: argparse.Namespace, state: dict[str, Any]) -> None:
    path = Path(args.state).absolute()
    if args.run_id != state["run_id"]:
        raise StateError("prospective run identity mismatch")
    if getattr(args, "implementation_mode", "parent_direct") != "parent_direct":
        raise StateError("prospective operation does not carry candidate authority")
    supplied_lifecycle = getattr(args, "lifecycle_state", None)
    effective_lifecycle = resolve_lifecycle_path(state, supplied_lifecycle)
    if effective_lifecycle is not None:
        if lifecycle_identity_digest(
                state["run_id"], effective_lifecycle) != state["candidate_lifecycle_identity_digest"]:
            raise StateError("prospective lifecycle identity changed")
    elif supplied_lifecycle is None and args.command in RETIREMENT_LIFECYCLE_REQUIRED_COMMANDS:
        raise StateError("prospective lifecycle-bound operation requires its lifecycle path")
    if "retirement" in state and args.command not in {"check", "recover-state", "review-route-packet"}:
        raise StateError("retired execution is terminal; record operations refuse")
    if ("retirement" in state and args.command == "check"
            and getattr(args, "operation", "execution") in {"execution", "completion", "archive"}):
        # The recorded state value stays "active" by design, so an
        # authorizing gate must recognize the retirement itself; only
        # read-only historical checks remain available.
        raise StateError("retired execution is terminal; execution authorization refuses")
    invariants = getattr(args, "invariant_digest", None)
    if invariants is not None and invariants != [state["primary_invariant_digest"]]:
        raise StateError("prospective operation changes the affected invariant boundary")
    command = args.command
    if command == "review-route-packet":
        print("ReviewPacket: " + canonical_digest(review_route_probe_packet(state)))
        print(json.dumps(review_route_probe_packet(state), sort_keys=True, separators=(",", ":")))
        return
    if (command != "review-route-packet" and not (command == "check" and args.operation == "diagnosis_read")
            and (command != "recover-state" or necessity_index(repository_root()).exists())):
        pointer = necessity_pointer(repository_root())
        if pointer["genesis_digest"] != state["genesis_digest"] or pointer["state_path"] != str(path):
            raise StateError("this prospective execution is retained history, not the current write owner")
    authority_revalidation = command == "record" and args.event_type == "authority_revalidated"
    non_product_record = command == "record" and (args.event_type in NECESSITY_REPLAN_EVENTS or authority_revalidation)
    runnable = (command == "check" and args.operation == "execution" or
                state["state"] == "active" and command not in {"check", "recover-state"} and not non_product_record)
    target = necessity_context(state, target=command not in {"review-route-check", "recover-state"}
                               and not non_product_record
                               and not (command == "check" and args.operation == "execution"), runnable=runnable,
                               stopped_read=command == "check" and args.operation in {"repair_plan", "diagnosis_read"})
    if command == "recover-state":
        retained_lifecycle = ("checked" if state["state"] == "accepted" else
                              "replanned" if state["state"] == "replan_required" else None)
        necessity_task_binding(state["plan_path"], "recovering prospective execution state",
                               retained_lifecycle=retained_lifecycle)
        necessity_publish(path, state)
        return
    if command == "check":
        if args.plan and args.plan != state["plan_path"]:
            raise StateError("prospective plan mismatch")
        if args.operation == "execution":
            if (state["state"] != "active" or not state["current_work"]["route"]
                    or state["current_work"]["hold"] or state["current_work"]["open_review"]):
                raise StateError("prospective execution lacks a route or retains an actual hold")
        elif args.operation in {"completion", "archive"}:
            necessity_require_completion(state, target)
            if state["state"] != "accepted" or not state["current_work"]["accepted"]:
                raise StateError("completion and archive require committed implementation acceptance")
            accepted = state["accepted_source_head"]
            require_predecessor_ancestry(accepted, current_head(repository_root()))
            committed = git_output(repository_root(), "diff", "--binary", "--full-index",
                                   state["source_head"], accepted, "--", *plan_write_scope(state))
            if digest(committed) != target or state["accepted_candidate_digest"] != target:
                raise StateError("accepted commit no longer binds the exact reviewed product")
        elif args.operation == "repair_plan":
            work = state["current_work"]
            if (state["state"] != "repair_required" or not work["classification"]
                    or work["hold"] or work["open_review"] or work["open_correction"]
                    or not work["failure"] or work["failure"]["target_digest"] != target):
                raise StateError("repair-plan admission requires the exact independently classified stopped failure")
        elif args.operation != "diagnosis_read":
            raise StateError("prospective boundary reconstruction requires its own requirement-preserving plan transition")
        corrected_repair = (args.operation == "repair_plan" and
                            necessity_repair_validation().read_correction(sys.modules[__name__], state) is not None)
        if args.operation != "diagnosis_read" and not corrected_repair:
            necessity_task_binding(state["plan_path"], "authorizing prospective " + args.operation,
                                   retained_lifecycle="checked" if state["state"] == "accepted"
                                   and args.operation in {"completion", "archive"} else None)
        return
    if state["state"] not in {"active", "diagnosis_required"} and not authority_revalidation:
        raise StateError("prospective execution is closed or requires boundary reconstruction")
    if command == "review-route-check":
        manifest = Path(args.probe_manifest)
        observations = resource_observations_from_manifest(manifest)
        packet = canonical_digest(review_route_probe_packet(state))
        session = observations["root_session_identity"]["digest"]
        review_turn_zero_from_manifest(manifest, session, packet, args.inheritance_evidence_digest)
        evidence = {"schema_version": 1, "probe_packet_digest": packet,
                    "manifest_digest": review_route_manifest_digest(manifest), "reviewer_session_digest": session,
                    "inheritance_evidence_digest": args.inheritance_evidence_digest, "inherited_turns": 0,
                    "tool_call_count": observations["metrics"]["tool_call_count"]["value"]}
        kind = "review_route_checked"
    elif command == "preflight":
        evidence = read_bounded_json(Path(args.preflight_evidence), "prospective preflight", outside_repository=True)
        if evidence["applicable_specification_digests"] != applicable_specification_digests(state):
            raise StateError("prospective preflight does not bind current required specifications")
        if evidence["review_target_digest"] != target:
            raise StateError("prospective preflight does not bind the actual current diff")
        kind = "adversarial_preflight"
    elif command == "review":
        receipt = validate_review_receipt(read_bounded_json(Path(args.review_receipt), "prospective receipt", outside_repository=True),
                                          state["plan_digest"], prospective_state=state)
        manifest = Path(args.review_resource_manifest)
        manifest_digest = review_route_manifest_digest(manifest)
        review_turn_zero_from_manifest(manifest, receipt["reviewer_session_digest"], receipt["packet_digest"], receipt["inheritance_evidence_digest"])
        findings = list(review_verdict_from_manifest(manifest, receipt["reviewer_session_digest"]))
        if (findings != [s for s in REVIEW_VERDICT_SEVERITIES if s in (args.finding_severity or [])]
                or receipt["review_target_digest"] != target or receipt["worker_receipt_digests"] != []
                or receipt["applicable_specification_digests"] != applicable_specification_digests(state)
                or review_route_manifest_digest(manifest) != manifest_digest):
            raise StateError("actual reviewer verdict, target, specs or manifest disagree")
        evidence = {"receipt": receipt, "receipt_digest": canonical_digest(receipt), "manifest_digest": manifest_digest,
                    "manifest_reference": necessity_manifest_reference(manifest, repository_root()),
                    "finding_severities": findings, "registry_reference": state["reviewer_registry"]}
        kind = "parent_review"
        trial_event = necessity_new_event(state, args, kind, target, evidence)
        necessity_fold(json.loads(json.dumps(state)), trial_event)
        registry = Path(args.reviewer_registry)
        if str(registry.absolute()) != state["reviewer_registry_path"]:
            raise StateError("prospective reviewer registry path changed")
        snapshot = snapshot_reviewer_registry(registry)
        validate_reviewer_registry_reference(state["reviewer_registry"], snapshot, exact=False)
        prior_review = state["current_work"]["review"]
        if prior_review:
            validate_reviewer_registry_reference(prior_review["evidence"]["registry_reference"], snapshot, exact=False)
        necessity_task_binding(state["plan_path"], "admitting prospective reviewer evidence")
        admit_reviewer_session(registry, reviewer_session_digest=receipt["reviewer_session_digest"],
            plan_digest=state["plan_digest"], run_id=state["run_id"], event_id=args.event_id,
            execution_genesis_digest=state["genesis_digest"], review_receipt_digest=canonical_digest(receipt),
            predecessor_reference=state["reviewer_registry"])
        evidence["registry_reference"] = reviewer_registry_reference(snapshot_reviewer_registry(registry))
    elif command == "record":
        kind = args.event_type
        if kind not in NECESSITY_ALLOWED_EVENTS:
            raise StateError("historical event form cannot authorize prospective work")
        if kind in {"review_route_checked", "adversarial_preflight", "parent_review"}:
            raise StateError("use the actual runtime-backed route, preflight or review command")
        evidence_file = (args.validation_report if kind in {"focused_validation", "authoritative_validation"}
                         else args.diagnosis_evidence_file if kind == "failure_diagnosis"
                         else args.repair_evidence_file if kind == "repair_classification" else args.continuation_evidence)
        evidence = read_bounded_json(Path(evidence_file), "actual prospective evidence", outside_repository=True) if evidence_file else {}
        if state["state"] == "diagnosis_required" and kind not in {
            "continuation_assessed", "review_started", "review_failed", "authority_revalidated",
            "failure_diagnosis", "repair_classification", "elapsed_checkpoint"
        }:
            raise StateError("diagnosis_required permits only bounded read-only diagnosis evidence")
        if kind == "repair_classification":
            necessity_repair_validation().check_authoritative(
                sys.modules[__name__], evidence.get("repair_validation") if isinstance(evidence, dict) else None)
        if kind in {"focused_validation", "authoritative_validation"}:
            necessity_validate_commands(state, evidence, kind)
        if kind == "implementation_accepted":
            root = repository_root()
            head = current_head(root)
            committed = git_output(root, "diff", "--binary", "--full-index", state["source_head"], head, "--", *plan_write_scope(state))
            if (evidence.get("accepted_source_head") != head or head == state["source_head"]
                    or digest(committed) != target):
                raise StateError("accepted commit must contain the exact reviewed product target")
    else:
        raise StateError("this historical operation does not admit prospective execution")
    event = necessity_new_event(state, args, kind, target, evidence)
    necessity_append(path, state, event)


def necessity_read_lock(path: Path):
    lock_path = path.with_name(path.name + ".lock")
    reject_symlink_ancestors(lock_path, include_target=True)
    descriptor = os.open(lock_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    metadata = os.fstat(descriptor)
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
            or metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) != 0o600):
        os.close(descriptor)
        raise StateError("prospective read lock must already be private and owned")
    return os.fdopen(descriptor, "rb")


def necessity_pending_work(root: Path) -> dict[str, Any]:
    index = root / "docs/plan/plan.md"
    reject_symlink_ancestors(index, include_target=True)
    if not index.is_file():
        raise StateError("current work has no admitted active-plan index")
    rows = necessity_active_rows(necessity_published("docs/plan/plan.md").decode())
    runnable = [row for row in rows if row[2] == "in_progress"]
    if not runnable:
        return {"plan": None, "source_head": current_head(root), "acceptance": None, "write_scope": None,
                "safety": NECESSITY_SAFETY, "current_work": None, "observed_consumption": None,
                "remaining_tasks": [], "retained_obligations": [row[1] for row in rows if row[2] == "deferred"]}
    if len(runnable) != 1:
        raise StateError("current work requires one unambiguous runnable plan")
    path = runnable[0][1]
    plan = root / path
    reject_symlink_ancestors(plan, include_target=True)
    raw = plan.read_bytes()
    text = raw.decode("utf-8")
    if re.findall(r"^status: (.+)$", text, re.MULTILINE) != ["in_progress"]:
        raise StateError("current work index and plan status disagree")
    source = current_head(root)
    if git_output(root, "show", f"{source}:{path}") != raw:
        raise StateError("current work plan bytes are not published")
    identity = {"plan_path": path}
    return {"plan": path, "source_head": source,
            "acceptance": plan_list_field(identity, "acceptance"),
            "write_scope": plan_write_scope(identity),
            "safety": NECESSITY_SAFETY,
            "current_work": None, "observed_consumption": None,
            "remaining_tasks": [line[6:] for line in text.splitlines() if line.startswith("- [ ] ")],
            "retained_obligations": [row[1] for row in rows if row[2] == "deferred"]}


def necessity_manifest_reference(path: Path, root: Path) -> dict[str, str]:
    try:
        relative = path.absolute().relative_to(root).as_posix()
    except ValueError as exc:
        raise StateError("prospective review logs need one maintained repository-local locator") from exc
    if not relative.startswith(".agent-logs/") or ".." in Path(relative).parts:
        raise StateError("prospective review evidence must stay under local .agent-logs")
    return {"path": relative, "retired_task": root.name}


def necessity_resolve_manifest(reference: Any, expected: str, state: dict[str, Any]) -> Path:
    cloud_exact(reference, {"path", "retired_task"}, "maintained review locator")
    relative = Path(reference["path"])
    slug = reference["retired_task"]
    if (relative.is_absolute() or ".." in relative.parts
            or not reference["path"].startswith(".agent-logs/")
            or not isinstance(slug, str) or not ID_RE.fullmatch(slug)):
        raise StateError("maintained review locator is unsafe")
    root = repository_root()
    roots = {root}
    for raw_record in git_output(root, "worktree", "list", "--porcelain", "-z").split(b"\0\0"):
        if not raw_record:
            continue
        fields = [field[9:].decode("utf-8") for field in raw_record.split(b"\0")
                  if field.startswith(b"worktree ")]
        if len(fields) != 1:
            raise StateError("maintained review evidence has ambiguous Git worktree identity")
        checkout = Path(fields[0])
        if not checkout.is_absolute() or Path(os.path.normpath(str(checkout))) != checkout:
            raise StateError("maintained review evidence has an unsafe Git worktree path")
        reject_symlink_ancestors(checkout, include_target=True)
        if checkout.is_dir():
            if necessity_common_identity(checkout) != necessity_common_identity(root):
                raise StateError("maintained review evidence belongs to another repository")
            roots.add(checkout)
    locations = {root / relative}
    for checkout in roots:
        locations.add(checkout / ".agent-logs/retired-tasks" / slug / Path(*relative.parts[1:]))
        if checkout.name == slug:
            locations.add(checkout / relative)
    candidates = [path for path in locations if path.exists() or path.is_symlink()]
    if len(candidates) != 1:
        raise StateError("concrete review findings have no unique maintained evidence location")
    selected = candidates[0]
    reject_symlink_ancestors(selected, include_target=True)
    if review_route_manifest_digest(selected) != expected:
        raise StateError("concrete review evidence changed or is no longer verifiable")
    manifest = read_bounded_json(selected, "retained review manifest", outside_repository=False)
    bindings = {}
    seen = set()
    for retained in (state, *necessity_prior_states(state)):
        plan_path = retained["plan_path"]
        if plan_path in seen:
            continue
        seen.add(plan_path)
        if retained["state"] not in {"accepted", "replan_required"} or plan_path not in manifest.get("plans", []):
            continue
        if (root / plan_path).exists():
            continue
        necessity_context(retained, historical=True)
        if retained["state"] == "replan_required":
            transition = necessity_replan_transition(retained)
            archive = root / transition["archive"]
        else:
            archives = list((root / "docs/plan/checked").glob("**/" + Path(plan_path).name))
            if len(archives) != 1:
                raise StateError("retained plan reference has no unique checked history")
            archive = archives[0]
        reject_symlink_ancestors(archive, include_target=True)
        relative_archive = archive.relative_to(root).as_posix()
        raw = archive.read_bytes()
        if git_output(root, "show", f"HEAD:{relative_archive}") != raw:
            raise StateError("retained plan history is not published")
        bindings[plan_path] = {"path": relative_archive, "digest": digest(raw)}
        if retained["state"] == "replan_required":
            bindings[plan_path].update(contract=transition["contract"], contract_digest=transition["contract_digest"])
    checker = necessity_manifest_checker()
    for checkout in {root, checker.repository_root(selected.parent)}:
        for plan_path, binding in bindings.items():
            necessity_retained_binding(checker, checkout, plan_path, binding)
    try:
        checker.validate_manifest(selected, retained_plan_paths=bindings)
    except checker.ValidationError as exc:
        raise StateError("retained concrete review evidence is invalid: " + str(exc)) from exc
    observations = validate_resource_observations(manifest.get("resource_observations"))
    validate_resource_identity_evidence(selected.parent, manifest, observations)
    return selected


def necessity_retirement_instruction(state: dict[str, Any], reference: Any) -> dict[str, Any]:
    """Verify the one owner instruction bound to an execution retirement."""
    cloud_exact(reference, {"path", "digest"}, "retirement owner instruction")
    require_digest(reference["digest"], "retirement owner instruction")
    path = necessity_private_destination(reference["path"], "retirement owner instruction")
    raw = necessity_private_read(path)
    if digest(raw) != reference["digest"]:
        raise StateError("retirement owner instruction differs from its bound digest")
    record = cloud_exact(cloud_json(raw), {
        "schema_version", "record_type", "instruction",
        "execution_genesis_digest", "plan_digest",
    }, "retirement owner instruction")
    if (type(record["schema_version"]) is not int or record["schema_version"] != 1
            or record["record_type"] != RETIREMENT_INSTRUCTION_TYPE
            or record["execution_genesis_digest"] != state["genesis_digest"]
            or record["plan_digest"] != state["plan_digest"]):
        raise StateError("retirement owner instruction belongs to another execution or plan")
    cloud_text(record["instruction"], "retirement owner instruction", 400)
    return record


def necessity_advancement_instruction_value(reference: Any) -> dict[str, Any]:
    """Read one advancement owner instruction and check its own shape."""
    cloud_exact(reference, {"path", "digest"}, "advancement owner instruction")
    require_digest(reference["digest"], "advancement owner instruction")
    path = necessity_private_destination(reference["path"], "advancement owner instruction")
    raw = necessity_private_read(path)
    if digest(raw) != reference["digest"]:
        raise StateError("advancement owner instruction differs from its bound digest")
    record = cloud_exact(cloud_json(raw), NECESSITY_ADVANCEMENT_INSTRUCTION_KEYS,
                         "advancement owner instruction")
    if (type(record["schema_version"]) is not int or record["schema_version"] != 1
            or record["record_type"] != ADVANCEMENT_INSTRUCTION_TYPE
            or type(record["definition_version"]) is not int
            or record["definition_version"] != ADVANCEMENT_DIGEST_VERSION
            or not isinstance(record["anchor"], str)
            or not re.fullmatch(r"[0-9a-f]{40}", record["anchor"])):
        raise StateError("advancement owner instruction has an unsupported shape")
    require_digest(record["advancement_digest"], "advancement owner instruction")
    require_digest(record["execution_genesis_digest"], "advancement owner instruction")
    require_digest(record["plan_digest"], "advancement owner instruction")
    cloud_text(record["instruction"], "advancement owner instruction", 400)
    return record


def necessity_advancement_instruction(record: dict[str, Any], retired: dict[str, Any],
                                      child: dict[str, Any]) -> dict[str, Any]:
    """Verify one advancement owner instruction against its recorded bindings."""
    value = necessity_advancement_instruction_value(record["owner_instruction"])
    if (value["advancement_digest"] != record["advancement_digest"]
            or value["definition_version"] != record["definition_version"]
            or value["anchor"] != record["anchor"]
            or value["execution_genesis_digest"] != retired["genesis_digest"]
            or value["plan_digest"] != child["plan_digest"]):
        raise StateError("advancement owner instruction belongs to another advancement or plan")
    return value


def necessity_unsettled_dispatch_claim(state: dict[str, Any], state_path: Path) -> str | None:
    """Name a bound native dispatch claim whose effect is not yet recorded.

    A dispatch claim is an undecided authority record held outside the
    journal: while it is unsettled, the native process it authorized may
    still start or already be running, and its result could no longer be
    recorded after retirement. A route claim is settled only when the
    recorded route check binds its exact packet; a claim that cannot be
    read or attributed to another execution fails closed.
    """
    for claim_path in sorted(state_path.parent.glob("native-dispatch-*.json")):
        try:
            claim = cloud_json(necessity_private_read(claim_path))
        except (OSError, StateError, ValueError):
            return claim_path.name
        if not isinstance(claim, dict) or claim.get("record_type") != "native_dispatch_claim":
            return claim_path.name
        if claim.get("execution_genesis_digest") != state["genesis_digest"]:
            continue
        recorded_path = claim.get("state_path")
        if not isinstance(recorded_path, str) or Path(recorded_path).resolve() != state_path.resolve():
            continue
        if claim.get("purpose") == "route":
            route = state["current_work"]["route"]
            if route and route["evidence"]["probe_packet_digest"] == claim.get("packet_digest"):
                continue
        return claim_path.name
    return None


def necessity_retire_unstarted_fresh(args: argparse.Namespace, state: dict[str, Any],
                                     policy: dict[str, Any]) -> None:
    """Retire one unstarted fresh execution as an append-only journal record.

    The ledger state value and the current-execution pointer are never
    changed here; the successor's admission verifies this record and moves
    the pointer for the first time. Retirement never requires the lifecycle
    path: a path that verifies is bound as verified, and an unknown path is
    recorded as unknown with its existence and contents unverified.
    """
    path = Path(args.state).absolute()
    if args.run_id != state["run_id"]:
        raise StateError("prospective run identity mismatch")
    pointer = necessity_pointer(repository_root())
    if pointer["genesis_digest"] != state["genesis_digest"] or pointer["state_path"] != str(path):
        raise StateError("retirement applies only to the current execution")
    if "retirement" in state:
        raise StateError("execution is already retired")
    if not state["prior_execution"] or not isinstance(state["prior_execution"].get("transition"), dict):
        raise StateError("retirement requires a fresh execution whose genesis carries a transition")
    if ({key: value for key, value in state["execution_policy"].items() if key != "commit"}
            != {key: value for key, value in policy.items() if key != "commit"}):
        # The only tolerated policy difference is an adopted pin
        # advancement, proven against the published policy history.
        necessity_repair_validation().historical_policy(sys.modules[__name__], state, policy)
    instruction_path = necessity_private_destination(args.owner_instruction,
                                                     "retirement owner instruction")
    reference = {"path": str(instruction_path), "digest": args.owner_instruction_digest}
    require_digest(reference["digest"], "retirement owner instruction")
    necessity_retirement_instruction(state, reference)
    counters = necessity_retirement_eligibility(state)
    unsettled_claim = necessity_unsettled_dispatch_claim(state, path)
    if unsettled_claim is not None:
        raise StateError(
            "retirement refuses while a bound native dispatch claim is unsettled: "
            + unsettled_claim)
    journal = Path(state["journal"]["path"])
    if journal.stat().st_size > 64 * 1024 * 1024:
        raise StateError("retirement journal exceeds its enumeration bound")
    lines = journal.read_bytes().splitlines()
    if len(lines) != state["journal"]["event_count"] + 1:
        raise StateError("retirement journal enumeration differs from the folded ledger")
    kind_counts: dict[str, int] = {}
    for raw in lines[1:]:
        parsed = cloud_json(raw)
        kind = parsed.get("event_type") if isinstance(parsed, dict) else None
        if kind not in RETIREMENT_BENIGN_EVENT_KINDS:
            raise StateError("retirement requires only route or elapsed observations")
        kind_counts[kind] = kind_counts.get(kind, 0) + 1
    recorded = state.get("candidate_lifecycle_path")
    supplied = getattr(args, "lifecycle_state", None)
    if recorded is not None:
        verified = recorded_lifecycle_path(state)
        if supplied is not None and Path(supplied).resolve() != verified:
            raise StateError(
                "candidate lifecycle identity mismatch")
        lifecycle_evidence: dict[str, Any] = {"state": "verified", "path": recorded}
    elif supplied is not None:
        candidate = Path(supplied)
        if lifecycle_identity_digest(state["run_id"], candidate) \
                != state["candidate_lifecycle_identity_digest"]:
            raise StateError(
                "supplied lifecycle path does not verify against the bound lifecycle identity")
        lifecycle_evidence = {"state": "verified", "path": str(candidate.resolve())}
    else:
        lifecycle_evidence = {"state": "unknown", "existence": "unverified", "contents": "unverified"}
    transition = state["prior_execution"]["transition"]
    evidence = {
        "owner_instruction": reference,
        "retired_genesis_digest": state["genesis_digest"],
        "retired_event_chain_digest": state["event_chain_digest"],
        "eligibility": {"rules": RETIREMENT_RULES_ID, "counters": counters,
                        "current_work_digest": canonical_digest(state["current_work"]),
                        "writable_attempt_starts": state["writable_attempt_starts"],
                        "event_kind_counts": kind_counts},
        "predecessor": {"genesis_digest": state["prior_execution"]["genesis_digest"],
                        "transition_kind": transition.get("kind"),
                        "correspondence_digest": necessity_inherited_correspondence_digest(state)},
        "recorded_pin": state["execution_policy"]["value"]["controller_adoption_commit"],
        "current_pin": policy["value"]["controller_adoption_commit"],
        "lifecycle_path": lifecycle_evidence,
    }
    event = necessity_new_event(state, args, RETIREMENT_EVENT_KIND, "", evidence)
    necessity_append(path, state, event)
    print(json.dumps({"retired": True, "genesis_digest": state["genesis_digest"],
                      "retirement_event_digest": event["event_digest"]}, sort_keys=True))


def necessity_current_work(args: argparse.Namespace) -> None:
    root = repository_root()
    policy_file = root / "docs/agent/delegation-policy.json"
    index = necessity_index(root)
    if not policy_file.exists():
        if index.exists():
            raise StateError("current execution policy is missing; retained work grants no new authority")
        print("{}")
        return
    policy = necessity_policy("docs/agent/delegation-policy.json", None, adopted=False)
    if not policy["value"]["owner_instruction"]:
        if index.exists() or policy["value"]["controller_adoption_commit"] is not None:
            raise StateError("current execution owner policy is missing or contradictory")
        print("{}")
        return
    selected = Path(args.state).absolute() if args.state else None
    if selected is None and index.exists():
        pointer = necessity_pointer(root)
        selected = Path(pointer["state_path"])
    if selected is not None:
        with necessity_read_lock(selected) as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_SH)
            state = read_state(selected)
            if state["schema_version"] != NECESSITY_SCHEMA_VERSION:
                raise StateError("current work points at history, not prospective authority")
            if not args.state and state["genesis_digest"] != pointer["genesis_digest"]:
                raise StateError("current-work execution was replaced")
            necessity_context(state, historical=state["state"] == "accepted", runnable=state["state"] == "active",
                              stopped_read=state["state"] == "repair_required")
            correction = (necessity_repair_validation().read_correction(sys.modules[__name__], state)
                          if state["state"] == "repair_required" else None)
            evidence_locator = None
            if state["current_work"]["review"]:
                review_evidence = state["current_work"]["review"]["evidence"]
                manifest_path = necessity_resolve_manifest(review_evidence["manifest_reference"], review_evidence["manifest_digest"], state)
                manifest = read_bounded_json(manifest_path, "retained review manifest", outside_repository=False)
                def maintained_locator(path: Path) -> str:
                    return path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path)
                evidence_locator = {"manifest": maintained_locator(manifest_path),
                    "transcript": maintained_locator(manifest_path.parent / manifest["transcript_log"]),
                    "hook_events": maintained_locator(manifest_path.parent / manifest["hook_event_log"])
                        if manifest["hook_event_log"] is not None else None}
        resident = root / state["plan_path"]
        if resident.exists():
            task_text = resident.read_text()
        elif state["state"] == "accepted":
            archives = list((root / "docs/plan/checked").glob("**/" + resident.name))
            if len(archives) != 1:
                raise StateError("accepted work has no unique checked task record")
            task_text = archives[0].read_text()
        else:
            task_text = git_output(root, "show", f"{state['source_head']}:{state['plan_path']}").decode()
        work = state["current_work"]
        next_action = ("resolve_actual_hold" if work["hold"] or work["open_review"] else
                       "initialize_verified_reconstruction_successor" if state["state"] == "replan_required" and not (root / state["plan_path"]).exists() else
                       "preserve_requirements_and_reconstruct" if state["state"] == "replan_required" else
                       "complete_separate_repair_and_start_fresh_source_run" if state["state"] == "repair_required" else
                       "classify_confirmed_failure" if work["failure"] and work["diagnosis"] and work["diagnosis"]["evidence"]["result"] == "confirmed" else
                       "diagnose_retained_failure" if work["failure"] else
                       "complete_actual_correction" if work["open_correction"] else
                       "select_next_authorized_requirement" if state["state"] == "accepted" and not (root / state["plan_path"]).exists() else
                       "archive_accepted_work" if state["state"] == "accepted" else
                       "assess_risk_progress_and_next_necessary_action")
        result = {"schema_version": 1, "authority": "advisory_only", "state_path": str(selected),
                  "plan": state["plan_path"], "source_head": state["source_head"], "policy": state["execution_policy"],
                  "acceptance": plan_list_field(state, "acceptance"), "write_scope": plan_write_scope(state),
                  "safety": policy["value"]["safety"], "current_work": work,
                  "observed_consumption": {k: work[k] + (state["prior_execution"]["cumulative_known"][k]
                      if state["prior_execution"] else 0) for k in NECESSITY_COUNTERS},
                  "prior_execution": state["prior_execution"],
                  "review_evidence": evidence_locator,
                  "retained_obligations": [row[1] for row in necessity_active_rows((root / "docs/plan/plan.md").read_text()) if row[2] == "deferred"],
                  "remaining_tasks": [line[6:] for line in task_text.splitlines() if line.startswith("- [ ] ")],
                  "unknown_historical_consumption": policy["value"]["unknown_historical_consumption"],
                  "historical_references": policy["value"]["historical_references"], "next_action": next_action}
        retained_unfinished = necessity_retained_unfinished(state)
        if retained_unfinished:
            result["retained_unfinished_executions"] = retained_unfinished
        if correction is not None:
            declared = correction["event"]["evidence"]
            result["repair_validation_correction"] = {
                "path": correction["path"], "digest": correction["digest"], "authority": "separate_repair_only",
                "repair_validation": declared["corrected_validation"], "focused_validation": declared["focused_validation"]}
        if state["state"] == "accepted" and not resident.exists():
            pending = necessity_pending_work(root)
            if pending["plan"] is not None:
                result["retained_execution"] = {"plan": state["plan_path"], "state_path": str(selected),
                    "current_work": work, "review_evidence": evidence_locator}
                pending.pop("observed_consumption")
                result.update(pending)
                result["next_action"] = "initialize_admitted_prospective_execution"
    else:
        result = {"schema_version": 1, "authority": "advisory_only", "policy": policy,
                  "next_action": "prepare_published_parent_direct_implementation" if not policy["value"]["controller_adoption_commit"] else "initialize_admitted_prospective_execution",
                  "controller_adoption": "pending" if not policy["value"]["controller_adoption_commit"] else "owner_recorded",
                  "unknown_historical_consumption": policy["value"]["unknown_historical_consumption"],
                  "historical_references": policy["value"]["historical_references"]}
        result.update(necessity_pending_work(root))
        if result["plan"] is None:
            result["next_action"] = "select_next_authorized_requirement"
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))


def necessity_dispatch(args: argparse.Namespace) -> bool:
    if args.command == "current-work":
        sys.dont_write_bytecode = True
        os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
        sys.pycache_prefix = os.devnull
        os.environ["PYTHONPYCACHEPREFIX"] = os.devnull
        necessity_current_work(args)
        return True
    if args.command in {"maintenance-originals-check", "maintenance-review-dispatch", "maintenance-review-accept",
                        "maintenance-review-supersede-claim"}:
        sys.dont_write_bytecode = True
        os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
        sys.pycache_prefix = os.devnull
        os.environ["PYTHONPYCACHEPREFIX"] = os.devnull
        policy = necessity_policy("docs/agent/delegation-policy.json", current_head(repository_root()), adopted=True)
        necessity_verify_control(policy)
        helper = necessity_repair_validation()
        if args.command == "maintenance-review-dispatch":
            helper.maintenance_dispatch(sys.modules[__name__], args)
        elif args.command == "maintenance-review-accept":
            helper.maintenance_accept(sys.modules[__name__], args)
        elif args.command == "maintenance-review-supersede-claim":
            helper.maintenance_supersede_claim(sys.modules[__name__], args)
        else:
            reference = {"path": args.maintenance_originals, "digest": args.maintenance_originals_digest}
            source, _checked, _policy, _registry = helper.maintenance_context(sys.modules[__name__], reference)
            print(json.dumps({"structural_originals_checked": True, "fresh_native_review_required": True,
                              "source_genesis_digest": source["genesis_digest"], "source_resumed": False}, sort_keys=True))
        return True
    if args.command in {"init", "prepare-parent-direct"}:
        policy_path = getattr(args, "execution_policy", None)
        default = repository_root() / "docs/agent/delegation-policy.json"
        if not policy_path and default.exists():
            default_policy = necessity_policy("docs/agent/delegation-policy.json", None, adopted=False)
            if default_policy["value"]["owner_instruction"]:
                policy_path = "docs/agent/delegation-policy.json"
                args.execution_policy = policy_path
                args.execution_policy_commit = current_head(repository_root())
        if policy_path:
            sys.dont_write_bytecode = True
            os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
            sys.pycache_prefix = os.devnull
            os.environ["PYTHONPYCACHEPREFIX"] = os.devnull
            if args.command == "prepare-parent-direct":
                if not ID_RE.fullmatch(args.run_id):
                    raise StateError("invalid prospective run identity")
                policy = necessity_policy(args.execution_policy, args.execution_policy_commit, adopted=True)
                necessity_verify_control(policy)
                root = repository_root()
                plan = root / args.plan
                reject_symlink_ancestors(plan, include_target=True)
                source = git_output(root, "show", f"{args.source_head}:{args.plan}")
                if source != plan.read_bytes() or current_head(root) != args.source_head:
                    raise StateError("prospective preparation requires the published unchanged active plan")
                invariant = re.findall(r"^primary_invariant: (.+)$", source.decode(), re.MULTILINE)
                if len(invariant) != 1:
                    raise StateError("prospective preparation requires one invariant")
                destinations = [necessity_private_destination(str(Path(value).absolute()), "prospective preparation input")
                                for value in (args.state, args.lifecycle_state, args.reviewer_registry)]
                if len(set(destinations)) != len(destinations):
                    raise StateError("prospective preparation destinations alias")
                if any(destination.exists() for destination in destinations[:2]):
                    raise StateError("prospective preparation retains an existing execution")
                necessity_task_binding(args.plan, "preparing prospective execution")
                if (getattr(args, "independent_work_evidence", None)
                        or getattr(args, "parent_timeout_evidence", None)
                        or getattr(args, "maintenance_correspondence", None)) and not destinations[2].exists():
                    raise StateError("retained-source preparation must preserve its existing canonical reviewer registry")
                if not destinations[2].exists():
                    initialize_reviewer_registry(argparse.Namespace(output=str(destinations[2])))
                converted = argparse.Namespace(**vars(args))
                converted.command = "init"
                converted.implementation_mode = "parent_direct"
                converted.review_mode = "native"
                converted.plan_digest = digest(source)
                converted.primary_invariant_digest = digest(invariant[0])
                converted.group_permit = None
                converted.predecessor_state = converted.predecessor_checkpoint = None
                necessity_init(converted)
                print(json.dumps({"schema_version": 2, "record_type": "parent_direct_execution_preparation",
                                  "ready": True, "run_id": args.run_id, "plan_path": args.plan,
                                  "execution_state": args.state, "reviewer_registry": args.reviewer_registry,
                                  "execution_policy_digest": policy["digest"], "legacy_epoch_created": False}, sort_keys=True))
                return True
            necessity_init(args)
            return True
        if (getattr(args, "independent_work_evidence", None) or getattr(args, "parent_timeout_evidence", None)
                or getattr(args, "maintenance_correspondence", None)):
            raise StateError("retained-source admission requires the adopted prospective execution policy")
        return False
    if args.command in {"continue", "continue-final", "continue-fourth-review", "resolve-owner",
                        "report-retained-evidence"}:
        # The retained-evidence report is read-only and schema aware: it
        # reads schema 6/7 ledgers itself and marks schema 8 states out of
        # scope, so it must not enter the necessity operation routing.
        return False
    state_path = getattr(args, "state", None)
    if not state_path or not Path(state_path).exists():
        return False
    _mode, raw = open_read(Path(state_path), EXECUTION_STATE_MAX_BYTES)
    if len(raw) > EXECUTION_STATE_MAX_BYTES:
        raise StateError("execution projection exceeds size bound")
    try:
        probe = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise StateError("invalid execution projection JSON") from exc
    if not isinstance(probe, dict) or probe.get("schema_version") != NECESSITY_SCHEMA_VERSION:
        return False
    sys.dont_write_bytecode = True
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    sys.pycache_prefix = os.devnull
    os.environ["PYTHONPYCACHEPREFIX"] = os.devnull
    if args.command == "retire-unstarted-fresh":
        policy = necessity_policy("docs/agent/delegation-policy.json", current_head(repository_root()), adopted=True)
        necessity_verify_control(policy)
        with necessity_read_lock(necessity_index(repository_root())) as index_lock, necessity_read_lock(Path(state_path)) as lock:
            fcntl.flock(index_lock.fileno(), fcntl.LOCK_EX)
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            necessity_retire_unstarted_fresh(args, read_state(Path(state_path)), policy)
        return True
    if args.command == "correct-repair-validation":
        policy = necessity_policy("docs/agent/delegation-policy.json", current_head(repository_root()), adopted=True)
        necessity_verify_control(policy)
        # Read-only descriptors retain the existing lock identities and bytes.
        with necessity_read_lock(necessity_index(repository_root())) as index_lock, necessity_read_lock(Path(state_path)) as lock:
            fcntl.flock(index_lock.fileno(), fcntl.LOCK_EX)
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            state = read_state(Path(state_path))
            pointer = necessity_pointer(repository_root())
            if (args.run_id != state["run_id"] or pointer["genesis_digest"] != state["genesis_digest"]
                    or pointer["state_path"] != str(Path(state_path).absolute())):
                raise StateError("correction source is not the exact current stopped execution")
            necessity_repair_validation().create_correction(sys.modules[__name__], args, state)
        return True
    readonly = args.command in {"check", "review-route-packet"}
    lock_op = necessity_read_lock if readonly else with_lock
    with lock_op(necessity_index(repository_root())) as index_lock, lock_op(Path(state_path)) as lock:
        fcntl.flock(index_lock.fileno(), fcntl.LOCK_SH if args.command in {"check", "review-route-packet"} else fcntl.LOCK_EX)
        fcntl.flock(lock.fileno(), fcntl.LOCK_SH if args.command in {"check", "review-route-packet"} else fcntl.LOCK_EX)
        necessity_operation(args, read_state(Path(state_path)))
    return True

def necessity_unsupported_operation(args: argparse.Namespace) -> None:
    raise StateError("prospective operation requires schema8; historical records are not migrated")


def report_retained_evidence(args: argparse.Namespace) -> None:
    """Display retained test_evidence, reviewer_outcome and acceptance_holds.

    Test outcomes in an explicitly supplied report are source declarations,
    not runtime attestation or formal admission. Only already recorded,
    attributed review events supply reviewer_outcome. acceptance_holds exposes
    original stops and missing evidence; it never evaluates or changes a gate.
    """
    target = require_digest(args.target_digest, "target digest")
    if len(args.evidence) > 16:
        raise StateError("retained reporting accepts at most sixteen evidence files")

    def read_json(path: Path, limit: int) -> tuple[Any, str]:
        # Nonblocking open prevents a replaced FIFO from hanging this reader.
        reject_symlink_ancestors(path, include_target=True)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            metadata = os.fstat(fd)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > limit:
                raise StateError("retained input is not a bounded regular file")
            raw = os.read(fd, limit + 1)
        finally:
            os.close(fd)
        if len(raw) > limit:
            raise StateError("retained input exceeds its size bound")

        def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            value: dict[str, Any] = {}
            for key, item in pairs:
                if key in value:
                    raise StateError("retained input has duplicate JSON keys")
                value[key] = item
            return value

        def reject_constant(_value: str) -> Any:
            raise StateError("retained input has a nonfinite JSON constant")

        def finite_float(value: str) -> float:
            parsed = float(value)
            if not math.isfinite(parsed):
                raise StateError("retained input has an overflowing JSON number")
            return parsed

        return json.loads(
            raw, object_pairs_hook=unique_object, parse_constant=reject_constant,
            parse_float=finite_float,
        ), digest(raw)

    try:
        parsed, state_digest = read_json(Path(args.state), EXECUTION_STATE_MAX_BYTES)
    except (OSError, UnicodeError, ValueError, RecursionError, StateError) as exc:
        raise StateError("retained execution state is unavailable or invalid") from exc
    if isinstance(parsed, dict) and parsed.get("schema_version") == NECESSITY_SCHEMA_VERSION:
        try:
            necessity_projection(parsed)
        except StateError as exc:
            raise StateError("retained execution state is unavailable or invalid") from exc
        # Necessity states (schema 8) keep their history in the journal and
        # its projection, not in the flat event ledger this report reads.
        # Reporting missing_evidence for them would misstate the record, so
        # the report marks the state out of scope instead. The declared
        # schema version alone selects this branch; the report stays
        # read-only and grants no authority either way.
        print(json.dumps({
            "schema_version": 1, "read_only": True, "target_digest": target,
            "execution_state_digest": state_digest,
            "execution_state_schema_version": NECESSITY_SCHEMA_VERSION,
            "scope": "out_of_scope",
            "scope_reason": "necessity_execution_state_history_is_journal_based",
            "acceptance_holds": {
                "missing_evidence": [], "gate_decisions": "not_evaluated",
                "completion": "not_evaluated",
            },
            "report_grants_authority": False,
        }, indent=2, sort_keys=True))
        return
    try:
        state = validate_state(parsed)
    except (OSError, UnicodeError, ValueError, RecursionError, StateError) as exc:
        raise StateError("retained execution state is unavailable or invalid") from exc

    def display_test(path: Path, index: int) -> dict[str, Any]:
        view: dict[str, Any] = {
            "input_index": index, "source_digest": None,
            "binding_status": "unavailable", "evidence_class": "unknown",
            "reported_result": "not_observed", "exit_statuses": [],
            "provenance_verification": "declared_only",
            "formal_admission": "not_established_by_report",
        }
        try:
            report, view["source_digest"] = read_json(path, CANDIDATE_MANIFEST_MAX_BYTES)
        except (OSError, UnicodeError, ValueError, RecursionError, StateError):
            view["binding_status"] = "unreadable_or_malformed"
            return view
        if not isinstance(report, dict):
            view["binding_status"] = "malformed"
            return view
        view["missing_fields"] = [
            key for key in (
                "plan_path", "plan_digest", "source_head", "run_id",
                "execution_genesis_digest", "environment", "input", "expected_outcome",
            ) if key not in report or report[key] is None
        ]
        kind = report.get("record_type")
        suite = report.get("suite")
        if kind == "candidate_preflight_diagnostic":
            evidence_class = "diagnostic"
        elif kind is None and isinstance(suite, str) and suite in {"focused", "authoritative"}:
            evidence_class = "formal_validation_report"
        elif kind is None and suite is None and "exit" in report and "argv" in report:
            evidence_class = "captured_test_result"
        else:
            # An interim message or caller-supplied reviewer identity is not a
            # ledger-attributed final verdict, even if it says "passed".
            is_review = kind in ("review_outcome", "review_receipt") or (
                "reviewer_session_digest" in report
            )
            view["binding_status"] = "unattributed" if is_review else "unsupported_evidence"
            if is_review:
                view["evidence_class"] = "unverified_review_input"
                declared_target = report.get("review_target_digest")
                view["declared_target_matches"] = (
                    declared_target == target if isinstance(declared_target, str)
                    and DIGEST_RE.fullmatch(declared_target) else None
                )
            if isinstance(report.get("status"), str) and report["status"] in {
                "failed", "interim", "completed", "cancelled", "not_observed"
            }:
                view["reported_status"] = report["status"]
            return view
        view["evidence_class"] = evidence_class
        required = ("plan_path", "plan_digest", "source_head")
        if any(key in view["missing_fields"] for key in required):
            view["binding_status"] = "incomplete"
            return view
        bindings = {key: state[key] for key in required}
        bindings.update({
            "run_id": state["run_id"], "execution_genesis_digest": state["genesis_digest"],
            "implementation_mode": state["implementation_mode"],
        })
        if any(key in report and report[key] != value for key, value in bindings.items()):
            view["binding_status"] = "mismatch"
            return view
        targets: list[str] = []
        if "candidate_patch_digest" in report:
            value = report["candidate_patch_digest"]
            if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
                view["binding_status"] = "malformed"
                return view
            targets.append("sha256:" + value)
        if "admitted_diff_digest" in report:
            value = report["admitted_diff_digest"]
            if not isinstance(value, str) or not DIGEST_RE.fullmatch(value):
                view["binding_status"] = "malformed"
                return view
            targets.append(value)
        if not targets:
            view["binding_status"] = "incomplete"
            view["missing_fields"].append("candidate_patch_digest_or_admitted_diff_digest")
            return view
        if any(value != target for value in targets):
            view["binding_status"] = "mismatch"
            return view
        view["target_digest"] = target
        statuses: list[Any]
        if evidence_class == "diagnostic":
            statuses = [report.get("exit_status")]
            valid = (
                type(report.get("schema_version")) is int
                and report["schema_version"] == 1
                and report.get("evidence_class") == "diagnostic"
                and report.get("is_validation_evidence") is False
                and isinstance(report.get("status"), str) and report["status"] in {
                    "completed", "timed_out", "output_limit_exceeded"
                }
                and type(report.get("timed_out")) is bool
                and type(report.get("output_truncated")) is bool
                and type(report.get("passed")) is bool
            )
        elif evidence_class == "formal_validation_report":
            commands = report.get("commands")
            valid = (
                type(report.get("schema_version")) is int
                and report["schema_version"] == 1
                and type(report.get("passed")) is bool
                and isinstance(commands, list) and 0 < len(commands) <= 64
                and all(
                    isinstance(item, dict) and isinstance(item.get("argv"), list)
                    and bool(item["argv"]) and bool(item["argv"][0])
                    and all(isinstance(arg, str) for arg in item["argv"])
                    for item in commands
                )
                and report.get("implementation_mode") == state["implementation_mode"]
            )
            statuses = [item.get("returncode") for item in commands] if valid else []
            view["suite"] = suite
        else:
            statuses = [report.get("exit")]
            argv = report.get("argv")
            valid = isinstance(argv, list) and bool(argv) and bool(argv[0]) and all(
                isinstance(item, str) for item in argv
            )
            if "passed" in report:
                valid = valid and type(report["passed"]) is bool
            # These optional captured-result fields have defined meanings;
            # contradictory failure declarations must never derive a pass.
            for flag in ("timed_out", "output_truncated"):
                if flag in report:
                    valid = valid and type(report[flag]) is bool
            if "status" in report:
                valid = valid and isinstance(report["status"], str) and report["status"] in {
                    "completed", "failed", "timed_out", "output_limit_exceeded"
                }
            declared_failure = (
                report.get("failure") is not None
                or report.get("timed_out") is True
                or report.get("output_truncated") is True
                or report.get("status") in ("failed", "timed_out", "output_limit_exceeded")
            )
            if declared_failure:
                valid = valid and report.get("passed") is not True and (
                    report.get("exit") != 0 or report.get("passed") is False
                )
            if report.get("status") == "completed":
                valid = valid and not (
                    report.get("timed_out") is True or report.get("output_truncated") is True
                )
            if report.get("status") == "timed_out" and "timed_out" in report:
                valid = valid and report["timed_out"] is True
            if report.get("status") == "output_limit_exceeded" and "output_truncated" in report:
                valid = valid and report["output_truncated"] is True
        valid = valid and bool(statuses) and all(
            type(value) is int and -255 <= value <= 255 for value in statuses
        )
        if valid and evidence_class == "diagnostic":
            expected_status = (
                "timed_out" if report["timed_out"] else "output_limit_exceeded"
                if report["output_truncated"] else "completed"
            )
            valid = report["status"] == expected_status and report["passed"] == (
                expected_status == "completed" and statuses == [0]
            ) and not (report["passed"] and report.get("failure") is not None)
        if valid and evidence_class == "formal_validation_report":
            # Optional producer fields retain the same failure meanings as
            # captured results; omitted fields remain valid legacy reports.
            for flag in ("timed_out", "output_truncated"):
                if flag in report:
                    valid = valid and type(report[flag]) is bool
            if "status" in report:
                valid = valid and isinstance(report["status"], str) and report["status"] in {
                    "completed", "failed", "timed_out", "output_limit_exceeded"
                }
            declared_failure = (
                report.get("failure") is not None
                or report.get("timed_out") is True
                or report.get("output_truncated") is True
                or report.get("status") in ("failed", "timed_out", "output_limit_exceeded")
            )
            valid = valid and not (report["passed"] and declared_failure)
            if report.get("status") == "completed":
                valid = valid and not (
                    report.get("timed_out") is True or report.get("output_truncated") is True
                )
            if report.get("status") == "timed_out" and "timed_out" in report:
                valid = valid and report["timed_out"] is True
            if report.get("status") == "output_limit_exceeded" and "output_truncated" in report:
                valid = valid and report["output_truncated"] is True
        if valid and report.get("passed") is True:
            valid = all(value == 0 for value in statuses)
            if evidence_class == "diagnostic":
                valid = valid and report["status"] == "completed" and not (
                    report["timed_out"] or report["output_truncated"]
                )
        if not valid:
            view["binding_status"] = "malformed"
            return view
        view["binding_status"] = "matched_declared_target"
        view["exit_statuses"] = statuses
        view["reported_result"] = (
            "pass" if all(value == 0 for value in statuses)
            and report.get("passed", True) is True else "fail"
        )
        return view

    events = state["events"]
    reviews = [
        event for event in events if event["event_type"] == "parent_review"
        and event.get("review_target_digest", "") == target
        and event["independent_review_receipt_digest"]
        and event["candidate_lifecycle_digest"]
    ]
    review = reviews[-1] if reviews else None
    clearing = review is not None and not (
        set(review["finding_severities"]) & {"High", "Medium"}
    )
    review_view: dict[str, Any] = {"status": "not_recorded", "clearing_recorded": False}
    if review is not None:
        review_view = {
            "status": "clearing_recorded" if clearing else "findings_recorded",
            "clearing_recorded": clearing, "event_digest": review["event_digest"],
            "receipt_digest": review["independent_review_receipt_digest"],
            "finding_severities": review["finding_severities"],
            "provenance": "verified_execution_event_chain",
        }
    # Candidate reviews bind a stable attempt/manifest/patch identity, while
    # validation events bind the lifecycle file after its phase/counters change.
    # Attribute only validations inside that already reviewed candidate attempt;
    # legacy validations without an attributable attempt remain unassigned.
    candidate_validation_events: set[str] = set()
    current_attempt = ""
    current_candidate: tuple[str, str, str] | None = None
    reviewed_candidate = (
        (review["attempt_id"], review["candidate_digest"], target)
        if review is not None and review["implementation_mode"] == "candidate"
        else None
    )
    for event in events:
        kind = event["event_type"]
        if kind == "writable_attempt_started":
            current_attempt = event["attempt_id"]
            current_candidate = None
        elif kind in {"attempt_closed", "candidate_generation", "correction_rejected"}:
            current_candidate = None
            if kind == "attempt_closed":
                current_attempt = ""
        elif kind == "parent_review" and event.get("review_target_digest"):
            current_candidate = (
                (event["attempt_id"], event["candidate_digest"], event["review_target_digest"])
                if event["implementation_mode"] == "candidate"
                and event["attempt_id"] == current_attempt else None
            )
        elif kind in {"focused_validation", "authoritative_validation"}:
            if reviewed_candidate is not None and current_candidate == reviewed_candidate:
                candidate_validation_events.add(event["event_digest"])
    validations = [
        {"event_digest": event["event_digest"], "stage": event["event_type"]}
        for event in events if event["event_type"] in {
            "focused_validation", "authoritative_validation"
        } and review is not None and (
            event["event_digest"] in candidate_validation_events
            if review["implementation_mode"] == "candidate"
            else event["candidate_lifecycle_digest"] == review["candidate_lifecycle_digest"]
        )
    ]
    missing = []
    if not clearing:
        missing.append("target_clearing_review_not_recorded")
    if not any(item["stage"] == "authoritative_validation" for item in validations):
        missing.append("target_authoritative_validation_not_attributed")
    # The ledger state belongs to its whole run, not automatically to this
    # queried patch. This consumer does not admit or attribute an accepted close.
    if state["state"] == "accepted":
        missing.append("target_accepted_closure_not_attributed")
    supplied = [display_test(Path(path), index) for index, path in enumerate(args.evidence)]
    review_view["unverified_inputs"] = [
        item for item in supplied if item["evidence_class"] == "unverified_review_input"
    ]
    report = {
        "schema_version": 1, "read_only": True, "target_digest": target,
        "execution_state_digest": state_digest,
        "execution": {key: state[key] for key in (
            "run_id", "plan_path", "plan_digest", "source_head", "genesis_digest"
        )},
        "test_evidence": [
            item for item in supplied if item["evidence_class"] != "unverified_review_input"
        ],
        "reviewer_outcome": review_view,
        "recorded_validation_for_target": validations,
        "acceptance_holds": {
            "execution_state": state["state"], "execution_state_scope": "whole_run",
            "target_accepted_closure": "not_attributed_by_report",
            "original_stop_reasons": {key: state[key] for key in (
                "repair_reason_codes", "replan_reason_codes", "descope_reason_codes",
                "descope_pending_reason_codes", "review_reason_codes",
            )},
            "missing_evidence": missing, "gate_decisions": "not_evaluated",
            "completion": "not_evaluated", "shipment_or_adoption": "not_observed",
        },
        "consumption": {key: state[key] for key in (
            "candidate_generations", "correction_rounds", "parent_direct_remediation_rounds",
            "focused_validation_events", "authoritative_validation_events",
            "writable_attempt_starts", "writable_attempt_closures",
        )},
        "report_grants_authority": False,
    }
    print(json.dumps(report, indent=2, sort_keys=True))


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser()
    sub = root.add_subparsers(dest="command", required=True)
    retained = sub.add_parser("report-retained-evidence", help="read-only test, review and acceptance evidence for one retained patch target")
    retained.add_argument("state")
    retained.add_argument("--target-digest", required=True)
    retained.add_argument("--evidence", action="append", default=[], help="explicit retained diagnostic/validation/captured-test JSON; never admitted by this report")
    retained.set_defaults(handler=report_retained_evidence)
    correction = sub.add_parser("correct-repair-validation")
    correction.add_argument("state")
    correction.add_argument("--run-id", required=True)
    correction.add_argument("--event-id", required=True)
    correction.add_argument("--source-worktree", required=True)
    correction.set_defaults(handler=necessity_unsupported_operation)
    for name, handler in (("cloud-reserve", reserve_cloud_review), ("cloud-failure", record_cloud_failure),
                          ("cloud-result", record_cloud_result), ("cloud-validation", record_cloud_validation)):
        cloud = sub.add_parser(name)
        cloud.add_argument("state")
        cloud.add_argument("--run-id", required=True)
        cloud.add_argument("--event-id", required=True)
        cloud.add_argument("--group-permit")
        cloud.add_argument("--group-state")
        cloud.add_argument("--lifecycle-state")
        cloud.add_argument("--candidate-manifest")
        if name != "cloud-validation":
            cloud.add_argument("--request-id", required=True)
        if name == "cloud-reserve":
            cloud.add_argument("--purpose", choices=("route", "review"), required=True)
        if name == "cloud-failure":
            cloud.add_argument("--reason", choices=("create_failed", "timeout", "crash", "source_invalid"), required=True)
        if name == "cloud-result":
            cloud.add_argument("--capture", required=True)
            cloud.add_argument("--output-receipt", required=True)
            cloud.add_argument("--reviewer-registry", required=True)
        if name == "cloud-validation":
            cloud.add_argument("--evidence", required=True)
            cloud.add_argument("--ordinary-correction", action="store_true")
        cloud.set_defaults(handler=handler)
    addition = sub.add_parser("cloud-admit-addition")
    addition.add_argument("state")
    addition.add_argument("--source-state", required=True)
    addition.add_argument("--approval", required=True)
    addition.add_argument("--run-id", required=True)
    addition.add_argument("--event-id", required=True)
    addition.set_defaults(handler=admit_cloud_addition)
    registry_init = sub.add_parser("registry-init")
    registry_init.add_argument("--output", required=True)
    registry_init.set_defaults(handler=initialize_reviewer_registry)
    continuation_registry_init = sub.add_parser("continuation-registry-init")
    continuation_registry_init.add_argument("--output", required=True)
    continuation_registry_init.set_defaults(handler=initialize_continuation_registry)
    probe = sub.add_parser("review-route-packet")
    probe.add_argument("state")
    probe.add_argument("--run-id", required=True)
    probe.set_defaults(handler=print_review_route_packet)
    verdict_instructions = sub.add_parser("review-verdict-instructions")
    verdict_instructions.set_defaults(handler=print_review_verdict_instructions)
    route = sub.add_parser("review-route-check")
    route.add_argument("state")
    route.add_argument("--run-id", required=True)
    route.add_argument("--event-id", required=True)
    route.add_argument("--group-permit")
    route.add_argument("--group-state")
    route.add_argument("--probe-manifest", required=True)
    route.add_argument("--inheritance-evidence-digest", required=True)
    route.set_defaults(handler=record_review_route_check)
    recover = sub.add_parser("recover-parent-direct-lifecycle")
    recover.add_argument("state")
    recover.add_argument("--run-id", required=True)
    recover.add_argument("--lifecycle-state")
    recover.add_argument("--continuation-registry", required=True)
    recover.set_defaults(handler=recover_parent_direct_lifecycle)
    init = sub.add_parser("init")
    init.add_argument("state")
    init.add_argument("--run-id", required=True)
    init.add_argument("--plan", required=True)
    init.add_argument("--group-permit")
    init.add_argument("--group-state")
    init.add_argument("--plan-digest", required=True)
    init.add_argument("--source-head", required=True)
    init.add_argument("--primary-invariant-digest", required=True)
    init.add_argument("--lifecycle-state", required=True)
    init.add_argument("--predecessor-state")
    init.add_argument("--predecessor-checkpoint")
    init.add_argument("--root-session-manifest")
    init.add_argument("--reviewer-registry")
    init.add_argument("--implementation-mode", choices=sorted(MODES), required=True)
    init.add_argument("--require-adversarial-preflight", action="store_true")
    init.add_argument("--continuation-registry")
    init.add_argument("--review-mode", choices=("native", "delegated_cloud"), default="native")
    init.add_argument("--cloud-owner-selection")
    init.add_argument("--execution-policy")
    init.add_argument("--execution-policy-commit")
    init.add_argument("--independent-work-evidence")
    init.add_argument("--parent-timeout-evidence")
    init.add_argument("--maintenance-correspondence")
    init.add_argument("--maintenance-correspondence-digest")
    init.add_argument("--advancement-instruction")
    init.add_argument("--advancement-instruction-digest")
    init.set_defaults(handler=init_state)
    standing = sub.add_parser("standing-authorization")
    standing.add_argument("state")
    standing.add_argument("--run-id", required=True)
    standing.add_argument("--plan", required=True)
    standing.add_argument("--continuation-registry", required=True)
    standing.add_argument("--owner-authorization")
    standing.add_argument("--output", required=True)
    standing.set_defaults(handler=register_standing_authorization)
    for command, handler in (
        ("derive-authorization", derive_standing_authorization),
        ("verify-authorization", verify_standing_authorization),
    ):
        derivation = sub.add_parser(command)
        derivation.add_argument("state")
        for option in (
            "standing-authorization", "epoch-zero-state", "predecessor-state",
            "continuation-registry", "authorization", "receipt", "source-head",
            "run-id", "plan",
        ):
            derivation.add_argument("--" + option, required=True)
        derivation.add_argument("--lifecycle-state")
        derivation.add_argument("--epoch-one-state")
        derivation.add_argument("--reviewer-registry")
        derivation.add_argument("--group-permit")
        derivation.add_argument("--group-state")
        derivation.set_defaults(handler=handler)
    continuation = sub.add_parser("continue")
    continuation.add_argument("state")
    continuation.add_argument("--predecessor-state", required=True)
    continuation.add_argument("--continuation-registry", required=True)
    continuation.add_argument("--reviewer-registry")
    continuation.add_argument("--authorization", required=True)
    continuation.add_argument("--run-id", required=True)
    continuation.add_argument("--plan", required=True)
    continuation.add_argument("--group-permit")
    continuation.add_argument("--group-state")
    continuation.add_argument("--lifecycle-state", required=True)
    continuation.add_argument(
        "--implementation-mode", choices=sorted(MODES), required=True
    )
    continuation.set_defaults(handler=continue_state)
    for name in ("continue-final", "continue-fourth-review", "resolve-owner"):
        final_continuation = sub.add_parser(name)
        final_continuation.add_argument("state")
        final_continuation.add_argument("--predecessor-state", required=True)
        final_continuation.add_argument("--epoch-zero-state", required=True)
        if name in ("continue-fourth-review", "resolve-owner"):
            final_continuation.add_argument("--epoch-one-state", required=True)
        if name == "resolve-owner":
            final_continuation.add_argument("--epoch-two-state", required=True)
            final_continuation.add_argument("--finding-evidence", required=True)
        final_continuation.add_argument("--continuation-registry", required=True)
        final_continuation.add_argument("--reviewer-registry", required=True)
        final_continuation.add_argument("--authorization", required=True)
        final_continuation.add_argument("--source-head", required=True)
        final_continuation.add_argument("--run-id", required=True)
        final_continuation.add_argument("--plan", required=True)
        final_continuation.add_argument("--lifecycle-state", required=True)
        final_continuation.add_argument("--implementation-mode", choices=["parent_direct"], required=True)
        final_continuation.set_defaults(
            handler=continue_final_state, final_continuation=True,
            fourth_review_continuation=name == "continue-fourth-review",
            owner_resolution=name == "resolve-owner",
        )
    owner_accept = sub.add_parser("owner-accept")
    owner_accept.add_argument("state")
    owner_accept.add_argument("--run-id", required=True)
    owner_accept.add_argument("--event-id", required=True)
    owner_accept.add_argument("--acceptance", required=True)
    owner_accept.add_argument("--elapsed-seconds", type=float, default=0.0)
    owner_accept.set_defaults(handler=record_owner_acceptance)
    record = sub.add_parser("record")
    record.add_argument("state")
    record.add_argument("--run-id", required=True)
    record.add_argument("--event-id", required=True)
    record.add_argument("--event-type", choices=sorted(RECORD_EVENT_TYPES | NECESSITY_ALLOWED_EVENTS), required=True)
    record.add_argument("--implementation-mode", choices=sorted(MODES), required=True)
    record.add_argument("--invariant-digest", action="append")
    record.add_argument("--finding-severity", action="append", choices=("High", "Medium", "Low"))
    record.add_argument("--independent-review-receipt-digest")
    record.add_argument("--repair-evidence-file")
    record.add_argument("--validation-report")
    record.add_argument("--diagnosis-evidence-file")
    record.add_argument("--descope-evidence-file")
    record.add_argument("--continuation-evidence")
    record.add_argument("--candidate-lifecycle-digest")
    record.add_argument("--lifecycle-state")
    record.add_argument("--elapsed-seconds", type=float, default=0.0)
    record.set_defaults(handler=record_event)
    start = sub.add_parser("start")
    start.add_argument("state")
    start.add_argument("--run-id", required=True)
    start.add_argument("--plan", required=True)
    start.add_argument("--group-permit")
    start.add_argument("--group-state")
    start.add_argument("--attempt-id", required=True)
    start.add_argument("--attempt-kind", choices=sorted(ATTEMPT_KINDS), required=True)
    start.add_argument("--predecessor-state")
    start.add_argument("--predecessor-checkpoint")
    start.add_argument("--root-session-manifest")
    start.add_argument("--reviewer-registry")
    start.add_argument("--prior-candidate-digest")
    start.add_argument("--lifecycle-state")
    start.add_argument("--elapsed-seconds", type=float, default=0.0)
    start.set_defaults(handler=record_writable_attempt_start)
    close = sub.add_parser("close")
    close.add_argument("state")
    close.add_argument("--run-id", required=True)
    close.add_argument("--attempt-id", required=True)
    close.add_argument("--outcome", choices=sorted(REVIEW_OUTCOMES), required=True)
    close.add_argument("--review-author", required=True)
    close.add_argument("--review-reason-code")
    close.add_argument("--review-evidence-digest", required=True)
    close.add_argument("--invariant-digest", action="append", required=True)
    close.add_argument("--candidate-digest")
    close.add_argument("--candidate-manifest")
    close.add_argument("--candidate-lifecycle-digest")
    close.add_argument("--accepted-source-head")
    close.add_argument("--lifecycle-state")
    close.add_argument("--elapsed-seconds", type=float, default=0.0)
    close.set_defaults(handler=record_attempt_close)
    check = sub.add_parser("check")
    check.add_argument("state")
    check.add_argument("--run-id", required=True)
    check.add_argument("--plan")
    check.add_argument("--group-permit")
    check.add_argument("--group-state")
    check.add_argument("--lifecycle-state")
    check.add_argument("--open-attempt-id")
    check.add_argument(
        "--operation",
        choices=(
            "execution", "completion", "archive", "repair_plan", "descope_plan",
            "diagnosis_read",
        ),
        default="execution",
    )
    check.set_defaults(handler=check_gate)
    checkpoint = sub.add_parser("checkpoint")
    checkpoint.add_argument("state")
    checkpoint.add_argument("--run-id", required=True)
    checkpoint.add_argument("--output", required=True)
    checkpoint.add_argument("--boundary", choices=sorted(SESSION_BOUNDARIES), required=True)
    checkpoint.add_argument("--resource-manifest")
    checkpoint.add_argument("--review-receipt", action="append")
    checkpoint.add_argument("--reviewer-registry", required=True)
    checkpoint.set_defaults(handler=create_session_checkpoint)
    verify_checkpoint = sub.add_parser("verify-checkpoint")
    verify_checkpoint.add_argument("checkpoint")
    verify_checkpoint.add_argument("--state", required=True)
    verify_checkpoint.set_defaults(handler=verify_session_checkpoint)
    review = sub.add_parser("review")
    review.add_argument("state")
    review.add_argument("--run-id", required=True)
    review.add_argument("--event-id", required=True)
    review.add_argument("--implementation-mode", choices=sorted(MODES), required=True)
    review.add_argument("--review-receipt", required=True)
    review.add_argument("--review-resource-manifest", required=True)
    review.add_argument("--candidate-manifest")
    review.add_argument("--predecessor-state")
    review.add_argument("--predecessor-checkpoint")
    review.add_argument("--reviewer-registry", required=True)
    review.add_argument("--invariant-digest", action="append", required=True)
    review.add_argument("--finding-severity", action="append", choices=("High", "Medium", "Low"))
    review.add_argument("--lifecycle-state")
    review.add_argument("--elapsed-seconds", type=float, default=0.0)
    review.add_argument("--group-state")
    review.add_argument("--integration-session-id")
    review.add_argument("--integration-session-pid", type=int)
    review.set_defaults(handler=record_bounded_review)
    preflight = sub.add_parser("preflight")
    preflight.add_argument("state")
    preflight.add_argument("--run-id", required=True)
    preflight.add_argument("--event-id", required=True)
    preflight.add_argument(
        "--implementation-mode", choices=sorted(MODES), required=True
    )
    preflight.add_argument("--preflight-evidence", required=True)
    preflight.add_argument("--candidate-manifest")
    preflight.add_argument("--lifecycle-state")
    preflight.set_defaults(handler=record_adversarial_preflight)
    prepare = sub.add_parser("prepare-parent-direct")
    prepare.add_argument("state")
    prepare.add_argument("--run-id", required=True)
    prepare.add_argument("--plan", required=True)
    prepare.add_argument("--source-head", required=True)
    prepare.add_argument("--lifecycle-state", required=True)
    prepare.add_argument("--reviewer-registry", required=True)
    prepare.add_argument("--continuation-registry", required=True)
    prepare.add_argument("--group-state")
    prepare.add_argument("--session-id")
    prepare.add_argument("--execution-policy")
    prepare.add_argument("--execution-policy-commit")
    prepare.add_argument("--independent-work-evidence")
    prepare.add_argument("--parent-timeout-evidence")
    prepare.add_argument("--maintenance-correspondence")
    prepare.add_argument("--maintenance-correspondence-digest")
    prepare.set_defaults(handler=prepare_parent_direct_execution)
    for name in ("maintenance-originals-check", "maintenance-review-dispatch", "maintenance-review-accept",
                 "maintenance-review-supersede-claim"):
        maintenance = sub.add_parser(name)
        if name != "maintenance-review-accept":
            maintenance.add_argument("--maintenance-originals", required=True)
            maintenance.add_argument("--maintenance-originals-digest", required=True)
        if name in {"maintenance-review-dispatch", "maintenance-review-accept"}:
            maintenance.add_argument("--evidence-directory", required=True)
        if name == "maintenance-review-dispatch":
            maintenance.add_argument("--native-run-id", required=True)
            maintenance.add_argument("--native-executable", required=True)
            maintenance.add_argument("--native-executable-digest", required=True)
            maintenance.add_argument("--native-account-home")
            maintenance.add_argument("--provider-configured", action="store_true")
            maintenance.add_argument("--task-authorized", action="store_true")
        if name == "maintenance-review-supersede-claim":
            maintenance.add_argument("--owner-instruction", required=True)
            maintenance.add_argument("--owner-instruction-digest", required=True)
        maintenance.set_defaults(handler=necessity_unsupported_operation)
    retire = sub.add_parser("retire-unstarted-fresh")
    retire.add_argument("state")
    retire.add_argument("--run-id", required=True)
    retire.add_argument("--event-id", required=True)
    retire.add_argument("--owner-instruction", required=True)
    retire.add_argument("--owner-instruction-digest", required=True)
    retire.add_argument("--lifecycle-state")
    retire.add_argument("--elapsed-seconds", type=float, default=0.0)
    retire.set_defaults(handler=necessity_unsupported_operation)
    current_work = sub.add_parser("current-work")
    current_work.add_argument("--state")
    current_work.set_defaults(handler=necessity_current_work)
    recover = sub.add_parser("recover-state")
    recover.add_argument("state")
    recover.add_argument("--run-id", required=True)
    recover.set_defaults(handler=necessity_unsupported_operation)
    return root


LIFECYCLE_RESOLUTION_COMMANDS = {
    "record", "start", "close", "review", "preflight",
    "recover-parent-direct-lifecycle", "derive-authorization", "verify-authorization",
}
LIFECYCLE_FILL_COMMANDS = {
    "check", "cloud-reserve", "cloud-failure", "cloud-result", "cloud-validation",
}


def apply_recorded_lifecycle(args: argparse.Namespace) -> None:
    """Resolve a legacy lifecycle-bound operation's effective lifecycle path.

    The recorded path and the bound identity digest are genesis-immutable,
    so resolving them before the handler takes its lock cannot race a
    legitimate change. A supplied path must equal the recorded path; an
    omitted path resolves to the recorded path when one exists and
    verifies. For a retained old-form ledger, an omission on a command
    whose lifecycle path was historically required refuses, exactly as
    the previous required argument did.
    """
    command = args.command
    if command not in LIFECYCLE_RESOLUTION_COMMANDS | LIFECYCLE_FILL_COMMANDS:
        return
    supplied = getattr(args, "lifecycle_state", None)
    state_path = getattr(args, "state", None)
    if not state_path or not Path(state_path).exists():
        if supplied is None and command in LIFECYCLE_RESOLUTION_COMMANDS:
            raise StateError("lifecycle-bound operation requires its --lifecycle-state path")
        return
    try:
        _mode, raw = open_read(Path(state_path), EXECUTION_STATE_MAX_BYTES)
        probe = json.loads(raw)
    except (OSError, UnicodeError, ValueError, StateError):
        return
    if not isinstance(probe, dict) or "candidate_lifecycle_identity_digest" not in probe \
            or "run_id" not in probe:
        return
    resolved = resolve_lifecycle_path(probe, supplied)
    if resolved is None:
        if command in LIFECYCLE_RESOLUTION_COMMANDS:
            raise StateError(
                "lifecycle-bound operation requires its --lifecycle-state path "
                "for a ledger without a recorded lifecycle path")
        return
    args.lifecycle_state = str(resolved)


def main() -> int:
    args = parser().parse_args()
    try:
        if not necessity_dispatch(args):
            apply_recorded_lifecycle(args)
            args.handler(args)
    except (OSError, UnicodeError, StateError) as exc:
        print(f"plan execution state failed: {exc}", file=os.sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
