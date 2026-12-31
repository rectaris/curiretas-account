#!/usr/bin/env python3
"""Plan-independent execution state core.

This module holds the necessity execution-state machinery that used to live
inside plan-execution-state.py: the state reader, canonical acceptance,
reviewer registry, lineage and the review evidence checks. Native review,
PR review repair and the workflow hooks load this module directly; it must
not depend on the plan controller, so the plan lifecycle CLI can be retired
without touching the current review machinery (stage D-2, Issue #136).
"""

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
import pwd
import re
import secrets
import shlex
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path, PurePosixPath
from types import CodeType, ModuleType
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
REVIEW_RECEIPT_SCHEMA_VERSION = 1
REVIEWER_REGISTRY_SCHEMA_VERSION = 1
CONTINUATION_REGISTRY_SCHEMA_VERSION = 1
ADVERSARIAL_PREFLIGHT_SCHEMA_VERSION = 1
MAX_REGISTRY_RECORD_BYTES = 4096
MAX_CONTINUATION_EPOCH = 1
MAX_CUMULATIVE_REVIEWS = INDEPENDENT_REVIEW_LIMIT * (MAX_CONTINUATION_EPOCH + 1)
# Owner resolution is a terminal transfer of responsibility, not another review
# epoch. It adds no review slot, so its epoch index equals the unchanged
# cumulative maximum and its child admits no formal review at all.
OWNER_RESOLUTION_EPOCH = MAX_CUMULATIVE_REVIEWS
OWNER_RESOLUTION_EPOCH_SCHEMA_VERSION = 4
OWNER_ACCEPTANCE_SCHEMA_VERSION = 1
MAX_OWNER_RESOLUTION_PATHS = 64
MAX_OWNER_RESOLUTION_TEXT_BYTES = 400
PLACEHOLDER_AUTHORIZATIONS = {"todo", "tbd", "placeholder", "none", ""}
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
FINAL_CONTINUATION_FIELDS = {"predecessor_source_head", "reviewer_registry"}
OWNER_RESOLUTION_FIELDS = {"finding_evidence_digest", "allowed_paths"}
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
REVIEW_RECEIPT_KEYS = {
    "schema_version", "plan_digest", "review_target_digest", "admitted_diff_digest",
    "worker_receipt_digests", "applicable_specification_digests",
    "reviewer_session_digest", "inherited_turns", "inheritance_evidence",
    "inheritance_evidence_digest",
    "review_round", "packet_digest",
}


class StateError(ValueError):
    pass
_WORKTREE_GUARD_MODULE: ModuleType | None = None


# Cloud evidence is deliberately a separate, parent-acquisition trust boundary.
# These checks prove consistency, not service provenance or native execution.
CLOUD_STATE_KEYS = {"review_mode", "cloud_owner", "cloud_owner_digest", "cloud_prior_usage", "cloud_reviewer_registry"}
CLOUD_EVENT_KEYS = EVENT_KEYS | {"cloud_evidence"}
CLOUD_REVIEW_EVENT_KEYS = REVIEW_EVENT_KEYS | {"cloud_evidence"}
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


def require_receipt_mode(receipt: dict[str, Any], state: dict[str, Any]) -> None:
    if review_mode(receipt) != review_mode(state):
        raise StateError("receipt/checkpoint review mode mismatch")
    if review_mode(state) == "delegated_cloud" and receipt["owner_selection_digest"] != execution_value(state, "cloud_owner_digest"):
        raise StateError("receipt/checkpoint cloud owner mismatch")
    if review_mode(state) == "delegated_cloud" and "model_observations" in receipt:
        for field in ("requested_model", "requested_effort"):
            if receipt["model_observations"][field] != execution_value(state, "cloud_owner")[field]:
                raise StateError("cloud requested model observations differ from owner selection")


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


def lifecycle_identity_digest(run_id: str, lifecycle_path: Path) -> str:
    return digest(f"{run_id}\0{lifecycle_path.resolve()}")


def parent_direct_lifecycle_bytes(value: dict[str, str]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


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


def canonical_digest(value: Any) -> str:
    return digest(json.dumps(value, sort_keys=True, separators=(",", ":")))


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


def require_outside_repository(path: Path, label: str, *, root: Path | None = None) -> None:
    root = repository_root() if root is None else root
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


def authoritative_failure_event(state: dict[str, Any]) -> dict[str, Any] | None:
    failures = [event for event in state["events"] if event["event_type"] == "authoritative_failure"]
    if len(failures) > 1:
        raise StateError("execution state contains multiple authoritative failures")
    return failures[0] if failures else None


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


def latest_formal_review(state: dict[str, Any]) -> dict[str, Any] | None:
    reviews = [
        event
        for event in state["events"]
        if event["event_type"] == "parent_review"
        and event["independent_review_receipt_digest"]
        and event.get("review_target_digest", "")
    ]
    return reviews[-1] if reviews else None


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


def require_predecessor_ancestry(accepted_source_head: str, successor_source_head: str,
                                 *, root: Path | None = None) -> None:
    root = repository_root() if root is None else root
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


def plan_list_field(state: dict[str, Any], field: str, *, root: Path | None = None) -> list[str]:
    root = repository_root() if root is None else root
    plan = root / state["plan_path"]
    if state.get("schema_version") == NECESSITY_SCHEMA_VERSION:
        # Requirements come from the admitted source, not a mutable lifecycle path.
        lines = git_output(root, "show", f"{state['source_head']}:{state['plan_path']}").decode().splitlines()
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


def plan_write_scope(state: dict[str, Any], *, root: Path | None = None) -> list[str]:
    return plan_list_field(state, "write_scope", root=root)


def resolve_specification_path(root: Path, relative: str, commit: str | None = None) -> str:
    # SPEC_PLAN_WORKFLOW.md is a permanent alias of SPEC_PRESERVED_PLANS.md
    # (#136 D-4): a preserved plan declares the name its era shipped.
    # Since stage D-5R B5 the live tree carries neither spelling, so the
    # alias resolves only against a historical commit's tree (the state's
    # own era), never by live-tree presence. Only this pair resolves.
    if Path(relative).name == "SPEC_PLAN_WORKFLOW.md" and commit is not None:
        renamed = relative[: -len("SPEC_PLAN_WORKFLOW.md")] + "SPEC_PRESERVED_PLANS.md"
        present = git_output(root, "ls-tree", "-z", "--name-only", commit, "--", relative, renamed).split(b"\0")
        if renamed.encode() in present and relative.encode() not in present:
            return renamed
    return relative


def applicable_specification_digests(state: dict[str, Any], *, root: Path | None = None) -> list[str]:
    root = repository_root() if root is None else root
    digests = []
    for path in plan_list_field(state, "required_specs", root=root):
        live = root / path
        if live.is_file():
            digests.append(file_digest(live))
            continue
        # The declared spelling is absent from the live tree: the state's
        # own era commit is the only remaining authority for its bytes.
        commit = state["source_head"]
        resolved = resolve_specification_path(root, path, commit)
        digests.append(digest(git_output(root, "show", f"{commit}:{resolved}")))
    return digests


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
# Policy necessity-2 (schema_version 2) keeps the necessity-1 defaults and
# safety values and adds exactly one conditional permission: the bounded
# delegated-write trial recorded under write_delegation. The reader admits
# no other value for that item; the permission takes effect only through
# the trial machinery below, never through ordinary parent-direct starts.
NECESSITY_POLICY_VERSION_2 = "necessity-2"
NECESSITY_POLICY_KEYS_V2 = NECESSITY_POLICY_KEYS | {"write_delegation"}
NECESSITY_WRITE_DELEGATION = {
    "state": "trial",
    "capability": "bounded_implementation",
    "profiles": ["fast_scoped_worker", "scoped_worker"],
    "tier": 1,
    "risk_must_not_be": "high",
    "ambiguity_must_not_be": "high",
    "candidate_attempts": {"initial": 1, "correction": 1},
    "validation_route": "vps_handoff",
    "parent_responsibilities": [
        "independent_review", "validation_acceptance", "apply", "commit",
        "completion_record",
    ],
}


def validate_write_delegation(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or value != NECESSITY_WRITE_DELEGATION:
        raise StateError("unsupported or weakened delegated-write trial permission")
    return value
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


def necessity_pointer_at(index: Path, identity: str) -> dict[str, Any]:
    value = cloud_exact(cloud_json(necessity_private_read(index)),
        {"schema_version", "repository_digest", "state_path", "genesis_digest"}, "current execution pointer")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise StateError("current execution pointer protocol is unsupported")
    if value["repository_digest"] != identity:
        raise StateError("current execution pointer belongs to another repository")
    require_digest(value["genesis_digest"], "current execution genesis")
    necessity_private_destination(value["state_path"], "current execution path")
    return value


def necessity_pointer(root: Path) -> dict[str, Any]:
    return necessity_pointer_at(necessity_index(root), necessity_common_identity(root))


def necessity_policy(path: str, commit: str | None, *, adopted: bool,
                     root: Path | None = None) -> dict[str, Any]:
    root = repository_root() if root is None else root
    relative = Path(path)
    if (relative.is_absolute() or ".." in relative.parts or relative.as_posix() != path
            or path != "docs/agent/delegation-policy.json"):
        raise StateError("execution policy must be the canonical docs/agent/delegation-policy.json")
    reject_symlink_ancestors(root / path, include_target=True)
    _mode, raw = open_read(root / path, MAX_BYTES)
    if len(raw) > MAX_BYTES:
        raise StateError("execution policy exceeds its individual bound")
    parsed = cloud_json(raw)
    if not isinstance(parsed, dict):
        raise StateError("prospective policy is not an object")
    if set(parsed) == NECESSITY_POLICY_KEYS:
        value = cloud_exact(parsed, NECESSITY_POLICY_KEYS, "prospective policy")
        if (type(value["schema_version"]) is not int or value["schema_version"] != 1
                or value["policy_version"] != NECESSITY_POLICY_VERSION):
            raise StateError("unsupported or weakened prospective policy")
    elif set(parsed) == NECESSITY_POLICY_KEYS_V2:
        value = cloud_exact(parsed, NECESSITY_POLICY_KEYS_V2, "prospective policy")
        if (type(value["schema_version"]) is not int or value["schema_version"] != 2
                or value["policy_version"] != NECESSITY_POLICY_VERSION_2):
            raise StateError("unsupported or weakened prospective policy")
        validate_write_delegation(value["write_delegation"])
    else:
        raise StateError("unsupported or weakened prospective policy")
    if (value["repeat_policy"] != "necessity"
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
        require_predecessor_ancestry(controller_commit, commit, root=root)
        require_predecessor_ancestry(commit, current_head(root), root=root)
    return {"path": path, "commit": commit, "digest": digest(raw), "value": value,
            "repository_digest": necessity_common_identity(root)}


def necessity_control_paths(root: Path) -> list[tuple[str, Path]]:
    physical = Path(__file__).resolve().parent
    managed = (root / ".project-agent-workflow/scripts/execution-state-core.py").is_file()
    prefix = ".project-agent-workflow/scripts/" if managed else "scripts/"
    paths = [(prefix + name, physical / name) for name in (
        "execution-state-core.py", "check-agent-log-manifest.py",
        "plan_validation_commands.py"
    )]
    guard = next((candidate for candidate in (physical / "worktree_guard.py",
        physical / "project_workflow/worktree_guard.py") if candidate.is_file()),
        physical / "worktree_guard.py")
    guard_relative = prefix + guard.relative_to(physical).as_posix()
    paths.append((guard_relative, guard))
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
    routing = ".project-agent-workflow/docs/agent/spec-index.yaml" if (root / ".project-agent-workflow/docs/agent/spec-index.yaml").exists() else "docs/agent/spec-index.yaml"
    paths.append((routing, root / routing))
    return paths


# The most recent compiled code object per published-module filename.
# Fetching and verifying the adopted bytes happens on every call; only the
# pure compile step is reused, and only when the verified bytes are
# byte-for-byte identical to the bytes that produced the cached code object.
# A failed compile is never cached, so the same failure repeats next time.
_PUBLISHED_MODULE_CODE_CACHE: dict[str, tuple[bytes, CodeType]] = {}


def _published_module_code(raw: bytes, filename: str) -> CodeType:
    cached = _PUBLISHED_MODULE_CODE_CACHE.get(filename)
    if cached is not None and cached[0] == raw:
        return cached[1]
    code = compile(raw, filename, "exec")
    _PUBLISHED_MODULE_CODE_CACHE[filename] = (raw, code)
    return code


def necessity_published_module(path: Path, name: str, *, data_root: Path | None = None) -> ModuleType:
    root = repository_root()
    policy = necessity_policy("docs/agent/delegation-policy.json", None, adopted=False)
    commit = policy["value"]["controller_adoption_commit"] or current_head(root)
    matches = [relative for relative, physical in necessity_control_paths(root)
               if physical.resolve() == path.resolve()]
    native_dependency = False
    published_only = False
    if not matches:
        # These unchanged native primitives are selected from adopted Git, not
        # imported from a candidate checkout or added to ordinary startup gates.
        base = Path(__file__).resolve().parent
        # The repository-relative spelling of a dependency beside this
        # core follows the core's own layout, not the repository's: a
        # tree can carry both layouts (a root fixture with an installed
        # metadata template), and the candidates below are derived from
        # this core's directory (stage D-5R round 7, Amendment 18).
        prefix = ".project-agent-workflow/scripts/" if base.parent.name == ".project-agent-workflow" else "scripts/"
        matches = [
            prefix + candidate.relative_to(base).as_posix()
            for filename in ("native_review_execution.py", "parent_authority.py", "process_runtime.py")
            for candidate in (base / filename, base / "project_workflow" / filename)
            if candidate.resolve() == path.resolve()
        ]
        native_dependency = bool(matches)
        if not matches:
            # The retired plan modules keep as published-only dependencies:
            # historical state reads execute their adopted-commit bytes
            # through the same bounded binding, never the live file, which
            # no longer exists (stage D-5R B5).
            matches = [
                prefix + candidate.relative_to(base).as_posix()
                for filename in ("restructure-plan.py", "parallel-plan-state.py")
                for candidate in (base / filename,)
                if candidate.resolve() == path.resolve()
            ]
            published_only = bool(matches)
    if len(matches) != 1:
        raise StateError("prospective module has no unique published executable binding")
    if native_dependency or published_only:
        entry = git_output(root, "ls-tree", "-lz", commit, "--", matches[0])
        metadata, separator, filename = entry.partition(b"\t")
        fields = metadata.split()
        size_bound = 256 * 1024 if native_dependency else 1024 * 1024
        if (not separator or filename != matches[0].encode() + b"\0" or len(fields) != 4
                or fields[0] not in {b"100644", b"100755"} or fields[1] != b"blob"
                or not fields[3].isdigit() or not 0 < int(fields[3]) <= size_bound):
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
        exec(_published_module_code(raw, str(path)), module.__dict__)
    return module


def necessity_validation_commands_module() -> ModuleType:
    # The authoring parser that admits recorded validation commands. It
    # was loaded through the retired repair-validation module as
    # ``parser``; the module key follows the core now that the check
    # itself lives here (Issue #125).
    return necessity_published_module(
        Path(__file__).with_name("plan_validation_commands.py"), "necessity_validation_commands")


def check_authoritative(commands: Any) -> None:
    if (not isinstance(commands, list) or not 1 <= len(commands) <= 32
            or any(not isinstance(command, str) or not command or len(command.encode()) > 400
                   for command in commands)
            or len(set(commands)) != len(commands)):
        raise StateError("repair validation needs one unique bounded authoritative command list")
    module = necessity_validation_commands_module()
    try:
        module.parse_validation_commands(commands)
    except module.ValidationCommandError as exc:
        raise StateError(
            "repair validation is not admitted by the installed authoring parser; "
            "diagnostic selectors belong in focused_validation"
        ) from exc


def hash_file(path: Path, *, private: bool = True) -> str:
    reject_symlink_ancestors(path, include_target=True)
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or before.st_nlink != 1
                or private and stat.S_IMODE(before.st_mode) != 0o600):
            raise StateError("retained correction input is not an owned regular single-link file")
        result = hashlib.sha256()
        while block := os.read(fd, 65536):
            result.update(block)
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise StateError("retained correction input changed while observed")
        current = path.stat(follow_symlinks=False)
        if (after.st_dev, after.st_ino, after.st_ctime_ns) != (current.st_dev, current.st_ino, current.st_ctime_ns):
            raise StateError("retained correction input binding changed")
        return "sha256:" + result.hexdigest()
    finally:
        os.close(fd)


def published_policy(old: Any, current: dict[str, Any], *, root: Path | None = None) -> None:
    root = repository_root() if root is None else root
    cloud_exact(old, set(current), "retained published policy")
    if (old["repository_digest"] != current["repository_digest"] or old["path"] != current["path"]
            or not isinstance(old["commit"], str) or not re.fullmatch(r"[0-9a-f]{40}", old["commit"])):
        raise StateError("retained policy has another repository, path or invalid publication")
    raw = git_output(root, "show", f"{old['commit']}:{old['path']}")
    if len(raw) > MAX_BYTES or digest(raw) != old["digest"] or cloud_json(raw) != old["value"]:
        raise StateError("retained policy differs from its exact published original")
    old_value, current_value = dict(old["value"]), dict(current["value"])
    old_control = old_value.pop("controller_adoption_commit")
    current_control = current_value.pop("controller_adoption_commit")
    if set(old["value"]) == set(current["value"]):
        pass
    elif set(old["value"]) == NECESSITY_POLICY_KEYS and set(current["value"]) == NECESSITY_POLICY_KEYS_V2:
        # Historical split: a schema 8 record bound to necessity-1 stays
        # readable after the policy gains the necessity-2 trial item. Only
        # the version markers may advance and only the canonical
        # write_delegation item may appear; every owner, safety and
        # historical value must remain identical.
        if (old_value.pop("schema_version") != 1 or old_value.pop("policy_version") != NECESSITY_POLICY_VERSION
                or current_value.pop("schema_version") != 2
                or current_value.pop("policy_version") != NECESSITY_POLICY_VERSION_2):
            raise StateError("retained policy version transition is not the admitted necessity-2 step")
        validate_write_delegation(current_value.pop("write_delegation"))
    else:
        raise StateError("retained policy differs in shape from the current policy")
    if (not isinstance(old_control, str) or not re.fullmatch(r"[0-9a-f]{40}", old_control)
            or necessity_bytes(old_value) != necessity_bytes(current_value)):
        raise StateError("corrected repair cannot change owner policy, safety or historical obligations")
    require_predecessor_ancestry(old_control, old["commit"], root=root)
    require_predecessor_ancestry(old["commit"], current_head(root), root=root)
    require_predecessor_ancestry(old_control, current_control, root=root)


def historical_policy(state: dict[str, Any], current: dict[str, Any],
                        *, root: Path | None = None) -> None:
    root = repository_root() if root is None else root
    published_policy(state["execution_policy"], current, root=root)
    require_predecessor_ancestry(state["execution_policy"]["commit"], state["source_head"], root=root)
    require_predecessor_ancestry(state["source_head"], current_head(root), root=root)


def maintenance_failure_identity(source: dict[str, Any]) -> dict[str, str]:
    work = source["current_work"]
    return {"source_genesis_digest": source["genesis_digest"],
            "failure_digest": work["failure"]["event_digest"],
            "classification_digest": work["classification"]["event_digest"]}


def maintenance_source_path(state: dict[str, Any]) -> Path:
    journal = Path(state["journal"]["path"])
    if not journal.name.endswith(".events.jsonl"):
        raise StateError("retained journal has no canonical source-state location")
    source = journal.with_name(journal.name.removesuffix(".events.jsonl"))
    return necessity_private_destination(str(source), "retained repair source")


def maintenance_claim_path(source: dict[str, Any]) -> Path:
    # The key excludes run/directory/product/control choices: none may reset an
    # occupied effect for this exact stopped failure.
    identity = maintenance_failure_identity(source)
    return maintenance_source_path(source).parent / ("maintenance-native-" + canonical_digest(identity)[7:] + ".json")


def maintenance_pending(source: dict[str, Any]) -> bool:
    # The read-only admission gate kept from the retired maintenance
    # machinery: while a stopped failure's native effect is claimed, no
    # other admission may proceed past it. Nothing here creates a claim
    # or settles one (Issue #125, DESIGN-removal section 2.1 item 4).
    work = source["current_work"]
    if not work["failure"] or not work["classification"]:
        return False
    claim = maintenance_claim_path(source)
    return claim.exists() or claim.is_symlink()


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
                           data_root: Path | None = None, root: Path | None = None) -> Any:
    if retained_lifecycle not in {None, "checked", "replanned"}:
        raise StateError("unsupported retained task lifecycle")
    root = data_root if data_root is not None else (repository_root() if root is None else root)
    parallel = necessity_published_module(Path(__file__).resolve().with_name("parallel-plan-state.py"),
                                          "necessity_serial_group_authority")
    try:
        if parallel.enrolled_member(root, plan) is not None:
            raise StateError("prospective serial execution cannot own an enrolled parallel member")
    except parallel.GroupError as exc:
        raise StateError(str(exc)) from exc
    guard_path = next(physical for _relative, physical in necessity_control_paths(root)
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


def necessity_lifecycle_paths(state: dict[str, Any], plan: Path,
                              *, root: Path | None = None) -> set[str]:
    root = repository_root() if root is None else root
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


def _adopted_routing_relative(root: Path, control: str, fallback: str) -> str:
    # The routing index's path follows the layout of the tree that
    # published it; the working tree may carry the other layout's path,
    # so selecting by the working tree makes the adopted read fail with
    # a raw git error before the caller's own classification can run
    # (stage D-5R round 7, Amendment 18). Resolve against the adopted
    # commit's tree, keeping the installed layout's precedence; when
    # neither path exists there, keep the caller's spelling so the
    # missing-routing refusal names the expected location.
    for candidate in (".project-agent-workflow/docs/agent/spec-index.yaml",
                      "docs/agent/spec-index.yaml"):
        if subprocess.run(["git", "cat-file", "-e", f"{control}:{candidate}"],
                          cwd=root, capture_output=True).returncode == 0:
            return candidate
    return fallback


def _control_tree_entries(root: Path, control: str,
                          relatives: list[str]) -> dict[str, tuple[bytes, bytes, bytes, bytes]]:
    """Read every control entry from the adopted commit with one ls-tree.

    Keys are the requested relative paths; values keep the split shape of a
    single-path ls-tree line (mode, type, object id, path).  Any output that
    cannot be parsed exactly yields no entries, so the caller falls back to
    the per-path queries and their original failure behaviour.
    """
    try:
        raw = git_output(root, "ls-tree", "-z", control, "--", *relatives)
    except StateError:
        return {}
    entries: dict[str, tuple[bytes, bytes, bytes, bytes]] = {}
    for record in raw.split(b"\0"):
        if not record:
            continue
        metadata, separator, path = record.partition(b"\t")
        fields = metadata.split()
        if not separator or len(fields) != 3:
            return {}
        if re.fullmatch(rb"[0-9a-f]{40}([0-9a-f]{24})?", fields[2]) is None:
            return {}
        entries[os.fsdecode(path)] = (fields[0], fields[1], fields[2], path)
    return entries


def _control_blob_contents(root: Path, requests: dict[str, bytes]) -> dict[str, bytes]:
    """Fetch committed control blobs with one cat-file --batch process.

    ``requests`` maps a relative path to the object id already fixed by
    ls-tree, so the batch is only ever asked for exact objects.  A response
    is accepted only when it names the requested object as a blob and its
    bytes arrive intact within the per-file bound; anything else stops the
    batch and leaves that path (and every later one) to the caller's
    per-path fallback, which reproduces the original failure behaviour.
    At most one blob is held at a time.
    """
    if not requests:
        return {}
    environment = sanitized_git_environment()
    environment.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
                       GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")
    try:
        process = subprocess.Popen(
            ["git", "-c", "core.fsmonitor=false", "cat-file", "--batch"],
            cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env=environment)
    except OSError:
        return {}
    contents: dict[str, bytes] = {}
    stream = process.stdout
    drained = False
    try:
        for relative, oid in requests.items():
            try:
                process.stdin.write(oid + b"\n")
                process.stdin.flush()
                fields = stream.readline().split()
                if len(fields) != 3 or fields[0] != oid or fields[1] != b"blob":
                    break
                size = int(fields[2])
                if size < 0 or size > CANDIDATE_MANIFEST_MAX_BYTES + 1:
                    break
                data = stream.read(size)
                terminator = stream.read(1)
            except (OSError, ValueError):
                break
            if len(data) != size or terminator != b"\n":
                break
            contents[relative] = data
        else:
            drained = True
    finally:
        try:
            process.stdin.close()
        except OSError:
            pass
        if not drained:
            # The batch stopped early, so unread response bytes may still
            # be in flight; the process could be blocked writing them.
            # End it instead of waiting for output nobody will read.
            process.kill()
        process.wait()
    return contents


def necessity_verify_control(policy: dict[str, Any], *, root: Path | None = None) -> None:
    root = repository_root() if root is None else root
    control = policy["value"]["controller_adoption_commit"]
    resolved: list[tuple[str, Path]] = []
    for relative, physical in necessity_control_paths(root):
        if relative.endswith("docs/agent/spec-index.yaml"):
            relative = _adopted_routing_relative(root, control, relative)
        resolved.append((relative, physical))
    entries = _control_tree_entries(
        root, control, [relative for relative, _ in resolved])
    requests = {relative: entries[relative][2]
                for relative, _ in resolved
                if relative in entries
                and entries[relative][1] == b"blob"
                and entries[relative][0] in {b"100644", b"100755"}}
    contents = _control_blob_contents(root, requests)
    for relative, physical in resolved:
        entry = entries.get(relative)
        if entry is not None and relative in contents:
            expected = contents[relative]
        else:
            expected = git_output(root, "show", f"{control}:{relative}")
            entry = None
        for file in (root / relative, physical):
            reject_symlink_ancestors(file, include_target=True)
            mode, raw = open_read(file, CANDIDATE_MANIFEST_MAX_BYTES)
            if entry is None:
                entry = git_output(root, "ls-tree", control, "--", relative).split()
            if len(entry) < 4 or entry[1] != b"blob" or entry[0] not in {b"100644", b"100755"}:
                raise StateError("prospective control is not a regular committed file")
            if raw != expected or bool(mode & 0o111) != (entry[0] == b"100755"):
                raise StateError("prospective control dependency changed: " + relative)


def necessity_manifest_checker(*, root: Path | None = None) -> ModuleType:
    root = repository_root() if root is None else root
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
                      runnable: bool = False, stopped_read: bool = False,
                      root: Path | None = None) -> str:
    root = repository_root() if root is None else root
    policy = state["execution_policy"]
    if policy["repository_digest"] != necessity_common_identity(root):
        raise StateError("prospective execution belongs to another repository")
    current_policy = necessity_policy(policy["path"], current_head(root), adopted=True, root=root)
    changed_policy = ({key: value for key, value in current_policy.items() if key != "commit"}
                      != {key: value for key, value in policy.items() if key != "commit"})
    necessity_verify_control(current_policy, root=root)
    if changed_policy:
        accepted_history_read = (historical and state["state"] == "accepted"
                                 and not (target or runnable or stopped_read))
        if not accepted_history_read and (
                not stopped_read or runnable or state["state"] != "repair_required"):
            raise StateError("adopted execution policy changed")
        historical_policy(state, current_policy, root=root)
    elif necessity_policy(policy["path"], policy["commit"], adopted=True, root=root) != policy:
        raise StateError("retained published execution policy changed")
    require_predecessor_ancestry(state["source_head"], current_head(root), root=root)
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
    for _previous in necessity_prior_states(state, registry=registry, root=root):
        pass
    if not plan.is_file():
        if state["state"] == "replan_required":
            necessity_replan_transition(state, root=root)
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
        rows = necessity_active_rows(necessity_published("docs/plan/plan.md", root=root).decode())
        own = [row for row in rows if row[1] == state["plan_path"]]
        status = module.scalar(current_manifest, "status")
        if (plan == root / state["plan_path"] and (len(own) != 1 or own[0][2] != status)
                or plan != root / state["plan_path"] and (own or status != "checked")):
            raise StateError("retained execution lifecycle is contradictory")
        if plan != root / state["plan_path"]:
            necessity_retained_binding(necessity_manifest_checker(root=root), root, state["plan_path"],
                {"path": plan.relative_to(root).as_posix(), "digest": digest(plan.read_bytes())})
        lifecycle = set()
    else:
        lifecycle = necessity_lifecycle_paths(state, plan, root=root)
    if not target:
        return ""
    changed = git_output(root, "diff", "--name-only", "-z", state["source_head"], "--").decode().split("\0")
    allowed = plan_write_scope(state, root=root)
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


def necessity_accepted_history(state: dict[str, Any], *, root: Path | None = None) -> None:
    if state["state"] != "accepted":
        raise StateError("dependent admission requires accepted retained history")
    root = repository_root() if root is None else root
    require_predecessor_ancestry(state["accepted_source_head"], current_head(root), root=root)
    necessity_context(state, historical=True, root=root)
    review = state["current_work"]["review"]
    if not review:
        raise StateError("accepted retained history lacks its maintained review evidence")
    evidence = review["evidence"]
    necessity_resolve_manifest(evidence["manifest_reference"], evidence["manifest_digest"], state,
                               root=root)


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
        # The unstarted-fresh retirement record retired with the plan
        # machinery (Issue #125): the event form stays recognized so a
        # retained journal carrying it is refused explicitly here,
        # never folded silently.
        raise StateError("execution retirement is no longer admitted; the retirement record form is retired")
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


def necessity_append(path: Path, state: dict[str, Any], event: dict[str, Any],
                     *, root: Path | None = None) -> None:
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
                           retained_lifecycle=retained_lifecycle, root=root)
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


def necessity_published(relative: str, *, data_root: Path | None = None,
                        root: Path | None = None) -> bytes:
    root = data_root if data_root is not None else (repository_root() if root is None else root)
    path = root / relative
    reject_symlink_ancestors(path, include_target=True)
    raw = path.read_bytes()
    if git_output(root, "show", f"{current_head(root)}:{relative}") != raw:
        raise StateError("continuation transition has unpublished evidence: " + relative)
    return raw


def necessity_replan_transition(state: dict[str, Any], successor: str | None = None,
                                *, root: Path | None = None) -> dict[str, Any]:
    if state["state"] != "replan_required":
        raise StateError("only an observed requirement-preserving replan can replace this execution")
    module = necessity_reconstruction_module()
    try:
        verified = module.verify_repository_contracts()
        records = module.replanned_records_for_id(Path(state["plan_path"]).name.split("-", 1)[0], state["plan_path"])
        if len(records) != 1:
            raise StateError("stopped execution has no unique verified reconstruction")
        archive, contract_path = records[0]
        contract = json.loads(necessity_published(contract_path, root=root))
        necessity_published(archive, root=root)
        necessity_published("docs/plan/replanned.md", root=root)
        necessity_published("docs/plan/plan.md", root=root)
        sources = contract.get("sources", [contract.get("source", {})])
        source = [item for item in sources if item.get("path") == state["plan_path"]]
        if len(source) != 1:
            raise StateError("verified reconstruction does not bind this exact stopped source")
        source = source[0]
        if source.get("reason_codes", contract.get("reason_codes")) != state["replan_reason_codes"]:
            raise StateError("reconstruction changed the observed stop reasons")
        root = repository_root() if root is None else root
        original = git_output(root, "show", f"{state['source_head']}:{state['plan_path']}").decode()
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
            necessity_published(successor, root=root)
        return {"kind": "reconstruction", "source_genesis_digest": state["genesis_digest"],
                "source_event_chain_digest": state["event_chain_digest"], "contract": contract_path,
                "contract_digest": digest(necessity_published(contract_path, root=root)), "archive": archive,
                "successors": allowed}
    except module.RestructureError as exc:
        raise StateError(str(exc)) from exc


def necessity_independent_external_paths(*paths: Path, root: Path | None = None) -> None:
    """Keep new independent state and approval outside every registered checkout."""
    root = repository_root() if root is None else root
    for record in git_output(root, "worktree", "list", "--porcelain", "-z").split(b"\0\0"):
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


def necessity_independent_snapshot(source: dict[str, Any], worktree: str,
                                 *, root: Path | None = None) -> dict[str, Any]:
    """Read frozen source custody and bytes without acquiring source write authority."""
    root = repository_root() if root is None else root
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
            require_predecessor_ancestry(records[0]["start_commit"], source["source_head"], root=root)
            require_predecessor_ancestry(records[0]["accepted_tip"], source["source_head"], root=root)
            necessity_task_plan_identity(source["plan_path"], records[0], guard, checkout)
            # An expired lease grants no write authority, but does not erase historical custody.
            custody = canonical_digest(records[0])
    except guard.WorktreeError as exc:
        raise StateError(str(exc)) from exc
    index_name = git_output(checkout, "rev-parse", "--git-path", "index").decode().strip()
    index = Path(index_name) if Path(index_name).is_absolute() else checkout / index_name
    index_digest = hash_file(index, private=False)
    patch = git_output(checkout, "-c", "core.fsmonitor=false", "--no-optional-locks", "diff",
                       "--no-ext-diff", "--no-textconv", "--binary", "--full-index", source["source_head"], "--")
    if (len(patch) > CANDIDATE_MANIFEST_MAX_BYTES
            or hash_file(index, private=False) != index_digest):
        raise StateError("independent source snapshot is oversized or unstable")
    return {"worktree": worktree, "plan_digest": digest(original),
            "index_digest": index_digest, "candidate_digest": digest(patch), "custody_digest": custody}


def necessity_independent_reference(
    transition: dict[str, Any], source: dict[str, Any], child: dict[str, Any], *, admission: bool = False,
    root: Path | None = None,
) -> dict[str, Any]:
    """Verify one independent_work history record, never source continuation authority."""
    root = repository_root() if root is None else root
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
    historical_policy(source, child["execution_policy"], root=root)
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
    necessity_independent_external_paths(authorization_path, candidate_path, child_path, child_journal,
                                         root=root)
    if (candidate_path.stat().st_size > CANDIDATE_MANIFEST_MAX_BYTES
            or candidate["digest"] != snapshot["candidate_digest"]
            or hash_file(candidate_path) != candidate["digest"]):
        raise StateError("independent work lost or substituted the frozen source candidate")
    retained = value["retained_plan_path"]
    if (not isinstance(retained, str) or not retained.startswith("docs/plan/backlog/")
            or Path(retained).as_posix() != retained or ".." in Path(retained).parts
            or Path(retained).name != Path(source["plan_path"]).name):
        raise StateError("independent work needs the source's exact published backlog identity")
    original = git_output(root, "show", f"{source['source_head']}:{source['plan_path']}").decode()
    preserved = git_output(root, "show", f"{child['source_head']}:{retained}").decode()
    expected_plan = re.sub(r"^status: in_progress$", "status: backlog", original, count=1, flags=re.MULTILINE)
    if preserved != expected_plan:
        raise StateError("independent work changed protected source bytes beyond backlog status")
    module = necessity_reconstruction_module()
    try:
        module.validate_lifecycle_evolution(original, preserved, "independent retained source")
    except module.RestructureError as exc:
        raise StateError(str(exc)) from exc
    if admission and necessity_independent_snapshot(source, snapshot["worktree"], root=root) != snapshot:
        raise StateError("independent source custody, index or candidate changed before admission")
    return value


def necessity_parent_timeout_read(reference: Any, label: str,
                                  maximum: int | None = EXECUTION_STATE_MAX_BYTES,
                                  root: Path | None = None) -> tuple[Path, bytes | None]:
    cloud_exact(reference, {"path", "digest"}, label)
    require_digest(reference["digest"], label + " digest")
    path = necessity_private_destination(reference["path"], label)
    necessity_independent_external_paths(path, root=root)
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
    root: Path | None = None,
) -> dict[str, Any]:
    """Verify retained parent observations, never product correctness or old-run authority."""
    root = repository_root() if root is None else root
    cloud_exact(transition, {"kind", "authorization"}, "parent-timeout transition")
    if transition["kind"] != "parent_validation_timeout":
        raise StateError("parent timeout has another transition kind")
    authorization_path, raw = necessity_parent_timeout_read(transition["authorization"], "parent-timeout authorization",
                                                            root=root)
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
        files[key] = necessity_parent_timeout_read(value[key], "parent-timeout " + key, maximum,
                                                   root=root)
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
    current_index = necessity_index(root)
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
        necessity_independent_external_paths(*destinations, root=root)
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
    declared = plan_list_field(source, "validation", root=root)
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
        root = repository_root() if root is None else root
        registered = git_output(root, "worktree", "list", "--porcelain", "-z").split(b"\0")
        if checkout != root or b"worktree " + os.fsencode(checkout) not in registered:
            raise StateError("parent timeout must retain its exact registered task checkout")
        necessity_task_binding(child["plan_path"], "binding the actual fresh parent-timeout candidate",
                               root=root)
        if necessity_context(child, target=True, runnable=True, root=root) != value["current_candidate"]["digest"]:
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
    historical_policy(source, child["execution_policy"], root=root)
    root = repository_root() if root is None else root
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
    specifications = plan_list_field(source, "required_specs", root=root)
    prefix = (".project-agent-workflow/" if (root / ".project-agent-workflow/scripts/execution-state-core.py").is_file()
              else "")
    # The workflow specification was renamed (SPEC_PLAN_WORKFLOW.md ->
    # SPEC_PRESERVED_PLANS.md, #136 D-4 B5); the two spellings name one
    # specification across the rename, so each commit is read under
    # whichever spelling it contains.
    workflow_names = {prefix + "docs/agent/SPEC_PLAN_WORKFLOW.md",
                      prefix + "docs/agent/SPEC_PRESERVED_PLANS.md"}

    def specification_bytes(head: str, relative: str) -> bytes | None:
        try:
            return git_output(root, "show", f"{head}:{relative}")
        except StateError:
            return None

    def workflow_bytes(head: str) -> bytes | None:
        for relative in sorted(workflow_names):
            content = specification_bytes(head, relative)
            if content is not None:
                return content
        return None

    if not workflow_names.intersection(specifications):
        specifications.append(prefix + "docs/agent/SPEC_PRESERVED_PLANS.md")
    for relative in specifications:
        if relative in workflow_names:
            old = workflow_bytes(source["source_head"])
            new = workflow_bytes(child["source_head"])
            if old is None or new is None or (
                    old != new and workflow_bytes(adopted) != new):
                raise StateError("parent timeout changed a protected required specification: " + relative)
            continue
        old = git_output(root, "show", f"{source['source_head']}:{relative}")
        new = git_output(root, "show", f"{child['source_head']}:{relative}")
        if old != new:
            raise StateError("parent timeout changed a protected required specification: " + relative)
    return value


def necessity_retained_unfinished(state: dict[str, Any],
                                  *, root: Path | None = None) -> list[dict[str, Any]]:
    root = repository_root() if root is None else root
    retained = []
    child = state
    for source in necessity_prior_states(state, root=root):
        transition = child["prior_execution"]["transition"]
        if isinstance(transition, dict) and transition.get("kind") == "independent_work":
            value = necessity_independent_reference(transition, source, child, root=root)
            retained.append({"authority": "retained_non_runnable", "state_path": value["source_state_path"],
                "plan": source["plan_path"], "retained_plan": value["retained_plan_path"], "state": source["state"],
                "owner_stop": value["source_stop"], "current_work": source["current_work"],
                "acceptance": plan_list_field(source, "acceptance", root=root), "write_scope": plan_write_scope(source, root=root),
                "candidate": value["source_candidate"],
                "unknown_historical_consumption": source["execution_policy"]["value"]["unknown_historical_consumption"]})
        elif isinstance(transition, dict) and transition.get("kind") == "parent_validation_timeout":
            value = necessity_parent_timeout_reference(transition, source, child, root=root)
            retained.append({"authority": "retained_non_runnable", "state_path": value["source_state"]["path"],
                "plan": source["plan_path"], "retained_plan": source["plan_path"], "state": source["state"],
                "transition": transition["kind"], "current_work": source["current_work"],
                "acceptance": plan_list_field(source, "acceptance", root=root), "write_scope": plan_write_scope(source, root=root),
                "candidate": value["source_candidate"], "admitted_candidate": value["current_candidate"],
                "unknown_historical_consumption": source["execution_policy"]["value"]["unknown_historical_consumption"]})
        child = source
    return retained


def necessity_prior_states(state: dict[str, Any], *, registry: dict[str, Any] | None = None,
                           root: Path | None = None):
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
        if root is None:
            root = repository_root()
        require_outside_repository(path, "retained execution link", root=root)
        previous = read_state(path)
        if (previous["schema_version"] != NECESSITY_SCHEMA_VERSION
                or previous["genesis_digest"] in seen
                or reference["genesis_digest"] != previous["genesis_digest"]
                or reference["event_chain_digest"] != previous["event_chain_digest"]
                or reference["plan"] != previous["plan_path"] or reference["state"] != previous["state"]):
            raise StateError("retained continuation identity, policy or history changed")
        transition = reference["transition"]
        # A retirement link replaces predecessor ancestry with the
        # retirement transition validation below (manifest identity and
        # the merge-base in-scope guard); every other link must descend
        # from the accepted predecessor source.
        if not (isinstance(transition, dict) and transition.get("kind") == RETIREMENT_TRANSITION_KIND):
            require_predecessor_ancestry(previous["source_head"], child["source_head"], root=root)
        if previous["reviewer_registry_path"] != child["reviewer_registry_path"]:
            raise StateError("retained execution replaced the canonical reviewer registry")
        validate_reviewer_registry_reference(previous["reviewer_registry"], registry, exact=False)
        latest = previous["current_work"]["review"]
        if latest:
            validate_reviewer_registry_reference(latest["evidence"]["registry_reference"], registry, exact=False)
        expected = {key: previous["current_work"][key] + (previous["prior_execution"]["cumulative_known"][key]
                    if previous["prior_execution"] else 0) for key in NECESSITY_COUNTERS}
        changed_policy = ({key: value for key, value in previous["execution_policy"].items() if key != "commit"}
                          != {key: value for key, value in child["execution_policy"].items() if key != "commit"})
        independent = isinstance(transition, dict) and transition.get("kind") == "independent_work"
        if independent:
            necessity_independent_reference(transition, previous, child, root=root)
        parent_timeout = isinstance(transition, dict) and transition.get("kind") == "parent_validation_timeout"
        if parent_timeout:
            necessity_parent_timeout_reference(transition, previous, child, root=root)
        maintenance = isinstance(transition, dict) and transition.get("kind") == "accepted_maintenance_resume"
        if maintenance:
            # The accepted-maintenance verifier retired with the plan
            # machinery (Issue #125): the link is refused explicitly
            # here instead of being re-verified or silently admitted.
            raise StateError("retained maintenance transition can no longer be verified; the maintenance resume form is retired")
        retirement_link = isinstance(transition, dict) and transition.get("kind") == RETIREMENT_TRANSITION_KIND
        if retirement_link:
            raise StateError("retained retirement transition can no longer be verified; the retirement successor form is retired")
        if isinstance(transition, dict) and transition.get("kind") in {"independent_repair", "checked_repair_resume"}:
            raise StateError("retained repair transition can no longer be verified; the repair resume form is retired")
        correction = isinstance(transition, dict) and transition.get("repair_validation_correction") is not None
        if (changed_policy or correction) and not independent and not parent_timeout:
            if changed_policy and not correction and previous["state"] == "accepted" and transition is None:
                # An accepted predecessor whose adopted policy advanced
                # only in its controller adoption commit is ordinary
                # continuation, not one of the retired repair forms:
                # verify the retained policy link with the migrated
                # historical policy check instead of refusing it.
                historical_policy(previous, child["execution_policy"], root=root)
            else:
                raise StateError("retained continuation changed its adopted policy or carries a repair correction; such history can no longer be verified")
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
                contract = git_output(root, "show", f"{child['source_head']}:{transition['contract']}")
                if digest(contract) != transition["contract_digest"]:
                    raise StateError("retained reconstruction differs from its published contract")
                expected["reconstructions"] += 1
        if reference["cumulative_known"] != expected:
            raise StateError("retained cumulative observations changed")
        seen.add(previous["genesis_digest"])
        yield previous
        child = previous




def necessity_init(args: argparse.Namespace, *, root: Path | None = None) -> None:
    root = repository_root() if root is None else root
    timeout_input = getattr(args, "parent_timeout_evidence", None)
    if sum(bool(value) for value in (timeout_input, getattr(args, "independent_work_evidence", None))) > 1:
        raise StateError("parent timeout and independent work are distinct admissions")
    if (args.implementation_mode != "parent_direct" or getattr(args, "review_mode", "native") != "native"
            or args.group_state or args.group_permit or args.predecessor_state or args.predecessor_checkpoint):
        raise StateError("prospective admission is serial parent-direct; no inherited candidate/group authority")
    if not ID_RE.fullmatch(args.run_id):
        raise StateError("invalid prospective run identity")
    policy = necessity_policy(args.execution_policy, args.execution_policy_commit, adopted=True,
                              root=root)
    necessity_verify_control(policy, root=root)
    trial_require_no_active_reservation(root=root)
    if not args.reviewer_registry:
        raise StateError("prospective execution requires its canonical reviewer registry")
    if timeout_input:
        registry_path = necessity_private_destination(
            str(Path(args.reviewer_registry).absolute()), "parent timeout reviewer registry")
        registry_snapshot = snapshot_reviewer_registry(registry_path, existing_private=True)
    else:
        registry_snapshot = snapshot_reviewer_registry(Path(args.reviewer_registry))
    registry = reviewer_registry_reference(registry_snapshot)
    path = necessity_private_destination(str(Path(args.state).absolute()), "prospective execution state")
    require_outside_repository(Path(args.lifecycle_state), "prospective lifecycle", root=root)
    if getattr(args, "independent_work_evidence", None):
        lifecycle = necessity_private_destination(str(Path(args.lifecycle_state).absolute()), "independent lifecycle")
        necessity_independent_external_paths(path, lifecycle, root=root)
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
    if (independent_input or timeout_input) and previous_pointer_bytes is None:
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
        if maintenance_pending(previous_state):
            raise StateError("retained maintenance native effect is unsettled; no alternate source admission or reset")
        if previous_state["current_work"]["open_review"] or previous_state["current_work"]["open_correction"] or previous_state["current_work"]["hold"]:
            raise StateError("another prospective operation or actual authority hold remains unsettled")
        if timeout_input and previous_state["state"] != "diagnosis_required":
            raise StateError("parent timeout applies only to its stopped diagnosis-required source")
        if previous_state["state"] == "diagnosis_required" and not timeout_input:
            raise StateError("confirm and classify the retained failure before admitting another execution")
        if previous_state["state"] == "accepted":
            necessity_accepted_history(previous_state, root=root)
        ancestors = [previous_state, *necessity_prior_states(previous_state, registry=registry_snapshot,
                                                             root=root)]
        resumed = [item for item in ancestors if item["plan_path"] == args.plan]
        if timeout_input:
            authorization = necessity_private_destination(str(Path(timeout_input).absolute()), "parent-timeout authorization")
            transition = {"kind": "parent_validation_timeout", "authorization": {
                "path": str(authorization), "digest": digest(necessity_private_read(authorization))}}
            necessity_parent_timeout_reference(transition, previous_state, state, admission=True, root=root)
            necessity_published("docs/plan/plan.md", root=root)
        elif "retirement" in previous_state:
            raise StateError("retired execution is terminal; retirement successor admission is no longer supported")
        elif resumed:
            raise StateError("ancestor resumption relied on the retired checked-repair verification; admission is no longer supported")
        elif independent_input:
            authorization_path = necessity_private_destination(str(Path(independent_input).absolute()),
                                                               "independent-work authorization")
            transition = {"kind": "independent_work", "authorization": {
                "path": str(authorization_path), "digest": digest(necessity_private_read(authorization_path))}}
            necessity_independent_reference(transition, previous_state, state, admission=True, root=root)
        elif previous_state["state"] == "replan_required" and not (root / previous_state["plan_path"]).exists():
            transition = necessity_replan_transition(previous_state, args.plan, root=root)
        elif previous_state["state"] == "repair_required":
            raise StateError("separate repair admission is no longer supported; the independent repair form is retired")
        elif previous_state["state"] != "accepted":
            raise StateError("complete the current execution or its verified repair/reconstruction before admitting new work")
        counters = {key: previous_state["current_work"][key] for key in NECESSITY_COUNTERS}
        inherited = previous_state["prior_execution"]
        if inherited:
            counters = {key: counters[key] + inherited["cumulative_known"][key] for key in NECESSITY_COUNTERS}
        if transition and transition["kind"] == "reconstruction":
            counters["reconstructions"] += 1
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
    necessity_context(state, root=root)
    necessity_task_binding(args.plan, "initializing prospective execution", root=root)
    if not timeout_input:
        index_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with contextlib.ExitStack() as admission_locks:
        # The execution control record's lock comes first, in the
        # order trial admission takes it (record, index, state), and
        # is held through the final trial re-check and the state and
        # index installation below: a trial in another clone reserves
        # under this same lock, so holding it is what makes the
        # repository-wide exclusion between the two admission forms
        # hold. The first check above already read the registry, so
        # requiring the record's lock path here adds no new refusal.
        registry_lock = admission_locks.enter_context(with_lock(trial_registry_path(root)))
        fcntl.flock(registry_lock.fileno(), fcntl.LOCK_EX)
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
        root = repository_root()
        necessity_task_binding(args.plan, "admitting prospective execution under lock", root=root)
        observed_pointer = necessity_private_read(index_path) if index_path.exists() else None
        if observed_pointer != previous_pointer_bytes:
            raise StateError("prospective current execution changed before admission")
        # Re-check the trial registry while holding the admission
        # locks: trial admission takes the same record lock before
        # reserving, so a trial admitted between the first check and
        # this one is seen here.
        trial_require_no_active_reservation(root=root)
        if previous_pointer_bytes is not None:
            if maintenance_pending(previous_state):
                raise StateError("maintenance effect was claimed before this source admission; retain the stopped source")
        if independent_input:
            retained_source = read_state(Path(state["prior_execution"]["state_path"]))
            necessity_independent_reference(state["prior_execution"]["transition"], retained_source, state,
                                            admission=True, root=root)
        if timeout_input:
            retained_source = read_state(Path(state["prior_execution"]["state_path"]))
            necessity_parent_timeout_reference(state["prior_execution"]["transition"], retained_source, state,
                                                 admission=True, root=root)
            if (current_head(root) != args.source_head or necessity_published(args.plan, root=root) != text.encode()
                    or necessity_published("docs/plan/plan.md", root=root).decode().splitlines() != active_index):
                raise StateError("parent-timeout published admission context changed under lock")
            necessity_context(state, runnable=True, root=root)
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


def necessity_validate_commands(state: dict[str, Any], evidence: dict[str, Any], stage: str,
                                *, root: Path | None = None) -> None:
    field = "focused_validation" if stage == "focused_validation" else "validation"
    expected = plan_list_field(state, field, root=root)
    captures = evidence.get("commands", [])
    actual = [command.get("command") for command in captures]
    if actual != expected[:len(actual)] or not actual:
        raise StateError("validation does not capture the unchanged declared command prefix")
    if captures[-1].get("exit_status") == 0 and actual != expected:
        raise StateError("passing validation omits a declared required command")


def necessity_operation(args: argparse.Namespace, state: dict[str, Any],
                        *, root: Path | None = None) -> None:
    root = repository_root() if root is None else root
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
            and (command != "recover-state" or necessity_index(root).exists())):
        pointer = necessity_pointer(root)
        if pointer["genesis_digest"] != state["genesis_digest"] or pointer["state_path"] != str(path):
            raise StateError("this prospective execution is retained history, not the current write owner")
    authority_revalidation = command == "record" and args.event_type == "authority_revalidated"
    non_product_record = command == "record" and (args.event_type in NECESSITY_REPLAN_EVENTS or authority_revalidation)
    runnable = (command == "check" and args.operation == "execution" or
                state["state"] == "active" and command not in {"check", "recover-state"} and not non_product_record)
    target = necessity_context(state, target=command not in {"review-route-check", "recover-state"}
                               and not non_product_record
                               and not (command == "check" and args.operation == "execution"), runnable=runnable,
                               stopped_read=command == "check" and args.operation in {"repair_plan", "diagnosis_read"},
                               root=root)
    if command == "recover-state":
        retained_lifecycle = ("checked" if state["state"] == "accepted" else
                              "replanned" if state["state"] == "replan_required" else None)
        necessity_task_binding(state["plan_path"], "recovering prospective execution state",
                               retained_lifecycle=retained_lifecycle, root=root)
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
            require_predecessor_ancestry(accepted, current_head(root), root=root)
            committed = git_output(root, "diff", "--binary", "--full-index",
                                   state["source_head"], accepted, "--", *plan_write_scope(state, root=root))
            if digest(committed) != target or state["accepted_candidate_digest"] != target:
                raise StateError("accepted commit no longer binds the exact reviewed product")
        elif args.operation != "diagnosis_read":
            raise StateError("prospective boundary reconstruction requires its own requirement-preserving plan transition")
        if args.operation != "diagnosis_read":
            necessity_task_binding(state["plan_path"], "authorizing prospective " + args.operation,
                                   retained_lifecycle="checked" if state["state"] == "accepted"
                                   and args.operation in {"completion", "archive"} else None, root=root)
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
        if evidence["applicable_specification_digests"] != applicable_specification_digests(state,
                                                                                              root=root):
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
                or receipt["applicable_specification_digests"] != applicable_specification_digests(state,
                                                                                                      root=root)
                or review_route_manifest_digest(manifest) != manifest_digest):
            raise StateError("actual reviewer verdict, target, specs or manifest disagree")
        evidence = {"receipt": receipt, "receipt_digest": canonical_digest(receipt), "manifest_digest": manifest_digest,
                    "manifest_reference": necessity_manifest_reference(manifest, root),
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
        necessity_task_binding(state["plan_path"], "admitting prospective reviewer evidence",
                               root=root)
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
            check_authoritative(evidence.get("repair_validation") if isinstance(evidence, dict) else None)
        if kind in {"focused_validation", "authoritative_validation"}:
            necessity_validate_commands(state, evidence, kind, root=root)
        if kind == "implementation_accepted":
            head = current_head(root)
            committed = git_output(root, "diff", "--binary", "--full-index", state["source_head"], head, "--", *plan_write_scope(state, root=root))
            if (evidence.get("accepted_source_head") != head or head == state["source_head"]
                    or digest(committed) != target):
                raise StateError("accepted commit must contain the exact reviewed product target")
    else:
        raise StateError("this historical operation does not admit prospective execution")
    event = necessity_new_event(state, args, kind, target, evidence)
    necessity_append(path, state, event, root=root)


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
    rows = necessity_active_rows(necessity_published("docs/plan/plan.md", root=root).decode())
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
            "acceptance": plan_list_field(identity, "acceptance", root=root),
            "write_scope": plan_write_scope(identity, root=root),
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


def necessity_resolve_manifest(reference: Any, expected: str, state: dict[str, Any],
                               *, root: Path | None = None) -> Path:
    cloud_exact(reference, {"path", "retired_task"}, "maintained review locator")
    relative = Path(reference["path"])
    slug = reference["retired_task"]
    if (relative.is_absolute() or ".." in relative.parts
            or not reference["path"].startswith(".agent-logs/")
            or not isinstance(slug, str) or not ID_RE.fullmatch(slug)):
        raise StateError("maintained review locator is unsafe")
    root = repository_root() if root is None else root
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
    for retained in (state, *necessity_prior_states(state, root=root)):
        plan_path = retained["plan_path"]
        if plan_path in seen:
            continue
        seen.add(plan_path)
        if retained["state"] not in {"accepted", "replan_required"} or plan_path not in manifest.get("plans", []):
            continue
        if (root / plan_path).exists():
            continue
        necessity_context(retained, historical=True, root=root)
        if retained["state"] == "replan_required":
            transition = necessity_replan_transition(retained, root=root)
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
    checker = necessity_manifest_checker(root=root)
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




def necessity_current_work(args: argparse.Namespace, *, root: Path | None = None) -> None:
    root = repository_root() if root is None else root
    policy_file = root / "docs/agent/delegation-policy.json"
    index = necessity_index(root)
    if not policy_file.exists():
        if index.exists():
            raise StateError("current execution policy is missing; retained work grants no new authority")
        print("{}")
        return
    policy = necessity_policy("docs/agent/delegation-policy.json", None, adopted=False, root=root)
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
            root = repository_root()
            state = read_state(selected)
            if state["schema_version"] != NECESSITY_SCHEMA_VERSION:
                raise StateError("current work points at history, not prospective authority")
            if not args.state and state["genesis_digest"] != pointer["genesis_digest"]:
                raise StateError("current-work execution was replaced")
            necessity_context(state, historical=state["state"] == "accepted", runnable=state["state"] == "active",
                              stopped_read=state["state"] == "repair_required", root=root)
            evidence_locator = None
            if state["current_work"]["review"]:
                review_evidence = state["current_work"]["review"]["evidence"]
                manifest_path = necessity_resolve_manifest(review_evidence["manifest_reference"], review_evidence["manifest_digest"], state,
                                                           root=root)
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
                  "acceptance": plan_list_field(state, "acceptance", root=root),
                  "write_scope": plan_write_scope(state, root=root),
                  "safety": policy["value"]["safety"], "current_work": work,
                  "observed_consumption": {k: work[k] + (state["prior_execution"]["cumulative_known"][k]
                      if state["prior_execution"] else 0) for k in NECESSITY_COUNTERS},
                  "prior_execution": state["prior_execution"],
                  "review_evidence": evidence_locator,
                  "retained_obligations": [row[1] for row in necessity_active_rows((root / "docs/plan/plan.md").read_text()) if row[2] == "deferred"],
                  "remaining_tasks": [line[6:] for line in task_text.splitlines() if line.startswith("- [ ] ")],
                  "unknown_historical_consumption": policy["value"]["unknown_historical_consumption"],
                  "historical_references": policy["value"]["historical_references"], "next_action": next_action}
        retained_unfinished = necessity_retained_unfinished(state, root=root)
        if retained_unfinished:
            result["retained_unfinished_executions"] = retained_unfinished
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


# Schema 9 is the delegated-write trial execution form. It exists only
# under a necessity-2 policy whose write_delegation item carries the
# canonical trial permission, it is carried by a work-item Issue plus a
# committed acceptance record instead of a numbered plan, and it never
# weakens the schema 8 parent-direct machinery above: the two forms share
# no current-execution record, and each admission refuses while the other
# form has an unfinished execution.
# --- Execution control record -------------------------------------------
# One control record per repository holds the state that must outlive any
# single clone or VM: the trial approval reservations, the confirmed
# position of every schema 9 execution, and the formal migration records.
# Its location is fixed by this controller: the operator home that
# persists across VM replacements on the Muse VM (/home/hatch), outside
# every workspace and repository, in a dedicated private directory. The
# location is never taken from an environment variable, the working
# directory or a command argument, and no caller falls back to another
# location when it cannot be reached. An executor whose account home is
# the ephemeral /root is redirected to the persistent operator home; any
# other environment resolves the same fixed rule against the executing
# account's own home.
CONTROL_RECORD_SCHEMA_VERSION = 2
CONTROL_RECORD_DIRECTORY_NAME = ".project-agent-workflow-control"
CONTROL_RECORD_GENERATION = "v1"
CONTROL_RECORD_PERSISTENT_HOME = Path("/home/hatch")
CONTROL_RECORD_KEYS = {
    "schema_version", "record_type", "repository_identity",
    "repository_host", "repository_id", "repository_full_name",
    "update_counter", "registration", "clone_identities", "reservations",
    "executions", "current_trial", "migrations", "history",
}
# The record body and each history unit share one size limit, judged
# on the canonical bytes actually written: a record the writer
# accepted is always readable back, and accumulated history moves
# into new units instead of inflating the body toward the limit.
CONTROL_RECORD_MAX_BYTES = MAX_BYTES
# A pending operation's payload is either one event (bounded by the
# event limit) or a trial genesis state (bounded by the state limit);
# the larger bound covers both.
CONTROL_PAYLOAD_MAX_BYTES = EXECUTION_STATE_MAX_BYTES
CONTROL_HISTORY_KEYS = {"units", "tip_digest"}
CONTROL_HISTORY_UNIT_KEYS = {
    "record_type", "sequence", "previous_digest", "reservations",
    "executions", "unit_digest",
}
CONTROL_HISTORY_UNIT_TYPE = "execution-control-history"
CONTROL_POINTER_NAME = "execution-control-registration.json"
CONTROL_POINTER_TYPE = "execution-control-registration"
CONTROL_POINTER_KEYS = {"record_type", "repository_identity", "clone_identity"}
CONTROL_REGISTRATION_KEYS = {"basis", "at", "origin_observed"}
CONTROL_CLONE_IDENTITY_KEYS = {"common_dir", "origin_full_name"}
CONTROL_EXECUTION_KEYS = {
    "schema_version", "approval_id", "state_path", "journal_path",
    "genesis_digest", "genesis_header_digest", "event_count",
    "event_chain_digest", "initial_reservations", "correction_reservations",
    "closed", "accepted_commit", "physical", "pending_operation",
    "environment_history",
}
CONTROL_PHYSICAL_KEYS = {"boot_id", "device", "inode"}
CONTROL_PENDING_KEYS = {
    "operation_id", "kind", "from_event_count", "expected_event_count",
    "expected_event_chain_digest", "payload_digest",
}
CONTROL_ENVIRONMENT_KEYS = {
    "at", "from_boot_id", "to_boot_id", "from_device", "from_inode",
    "to_device", "to_inode", "event_count", "event_chain_digest",
}
CONTROL_MIGRATION_KEYS = {
    "migration_id", "stage", "run_id", "approval_id", "basis",
    "controller_commit", "started_at", "completed_at",
    "cross_check_digest", "permission_repairs", "candidate", "confirmed",
}
CONTROL_CROSS_CHECK_KEYS = {
    "clones_examined", "duplicate_reservation_found", "unexamined",
    "github_state_checked", "review_residue_checked", "notes",
}
BOOT_ID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
REPOSITORY_FULL_NAME_RE = re.compile(r"[^/\s]+/[^/\s]+")


def utc_now_text() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def current_boot_id() -> str:
    """The identity of the current boot generation of this machine.

    A changed boot_id only signals that the environment may have been
    replaced; it never proves identity by itself. When it cannot be
    read, normal trial operation stops instead of guessing.
    """
    try:
        raw = Path("/proc/sys/kernel/random/boot_id").read_bytes()
    except OSError as error:
        raise StateError(
            "the environment identity (boot_id) is unavailable; "
            "normal trial operation stops") from error
    boot_id = raw.decode("ascii", "strict").strip()
    if not BOOT_ID_RE.fullmatch(boot_id):
        raise StateError("the environment identity (boot_id) is malformed")
    return boot_id


def control_directory() -> Path:
    """The fixed directory holding the execution control records."""
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    if home == Path("/root") and CONTROL_RECORD_PERSISTENT_HOME.is_dir():
        home = CONTROL_RECORD_PERSISTENT_HOME
    return home / CONTROL_RECORD_DIRECTORY_NAME / CONTROL_RECORD_GENERATION


def control_require_directory(path: Path) -> None:
    """Create the control directories when missing and verify them.

    Each level must be a real directory owned by the executing account
    with mode exactly 0700; a setgid bit inherited from a parent is
    cleared and re-verified. Anything else stops the operation.
    """
    reject_symlink_ancestors(path.parent, include_target=False)
    for level in (path.parent, path):
        try:
            info = level.lstat()
        except FileNotFoundError:
            os.mkdir(level, 0o700)
            info = level.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise StateError("execution control location is not a directory")
        if info.st_uid != os.getuid():
            raise StateError("execution control directory has another owner")
        if stat.S_IMODE(info.st_mode) != 0o700:
            os.chmod(level, 0o700)
            info = level.lstat()
            if stat.S_IMODE(info.st_mode) != 0o700:
                raise StateError(
                    "execution control directory permissions cannot be fixed")


def control_repository_identity(host: str, repository_id: int) -> str:
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", host) or "/" in host:
        raise StateError("repository host is malformed")
    if not isinstance(repository_id, int) or isinstance(repository_id, bool) \
            or repository_id <= 0:
        raise StateError("repository id must be a positive integer")
    return f"{host}/{repository_id}"


def control_record_stem(identity: str) -> Path:
    filename = digest(identity).removeprefix("sha256:")
    return control_directory() / filename


def control_origin_binding(root: Path) -> tuple[str, str] | None:
    """The (host, owner/name) pair of the clone's origin, when it has one."""
    origin = subprocess.run(
        ["git", "config", "--get", "remote.origin.url"], cwd=root,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env=sanitized_git_environment())
    if origin.returncode != 0:
        return None
    url = origin.stdout.decode("utf-8", "strict").strip()
    host = ""
    remainder = ""
    service = re.fullmatch(r"(?:https?|ssh|git)://(?:[^@/]+@)?([^/]+)/(.+)", url)
    if service is not None:
        host, remainder = service.group(1), service.group(2)
    else:
        scp_like = re.fullmatch(r"[^@/]+@([^:/]+):(.+)", url)
        if scp_like is None:
            raise StateError(
                "origin URL form is not supported for the control record identity")
        host, remainder = scp_like.group(1), scp_like.group(2)
    full_name = remainder.removesuffix(".git").strip("/")
    if not REPOSITORY_FULL_NAME_RE.fullmatch(full_name):
        raise StateError(
            "origin URL does not name an owner/repository pair")
    return host.lower(), full_name


def control_validate_record(record: Any) -> dict:
    cloud_exact(record, CONTROL_RECORD_KEYS, "execution control record")
    if record["schema_version"] != CONTROL_RECORD_SCHEMA_VERSION \
            or record["record_type"] != "execution-control":
        raise StateError("execution control record header does not match")
    identity = control_repository_identity(
        record["repository_host"], record["repository_id"])
    if record["repository_identity"] != identity:
        raise StateError("execution control record identity does not match")
    if not REPOSITORY_FULL_NAME_RE.fullmatch(record["repository_full_name"]):
        raise StateError("execution control record repository name is malformed")
    if not isinstance(record["update_counter"], int) \
            or isinstance(record["update_counter"], bool) \
            or record["update_counter"] < 1:
        raise StateError("execution control record update counter is malformed")
    cloud_exact(record["registration"], CONTROL_REGISTRATION_KEYS,
                "execution control record registration")
    if not isinstance(record["clone_identities"], dict) \
            or not isinstance(record["reservations"], dict) \
            or not isinstance(record["executions"], dict) \
            or not isinstance(record["migrations"], list):
        raise StateError("execution control record sections are malformed")
    for clone in record["clone_identities"].values():
        cloud_exact(clone, CONTROL_CLONE_IDENTITY_KEYS,
                    "execution control record clone identity")
    for reservation in record["reservations"].values():
        cloud_exact(reservation, TRIAL_REGISTRY_ENTRY_KEYS,
                    "execution control record reservation")
    for entry in record["executions"].values():
        control_validate_execution_entry(entry)
    for migration in record["migrations"]:
        if not isinstance(migration, dict) \
                or not CONTROL_MIGRATION_KEYS.issubset(migration.keys()):
            raise StateError("execution control record migration is malformed")
    history = record["history"]
    cloud_exact(history, CONTROL_HISTORY_KEYS,
                "execution control record history position")
    if not isinstance(history["units"], int) \
            or isinstance(history["units"], bool) or history["units"] < 0:
        raise StateError("execution control record history position is malformed")
    if history["units"] == 0:
        if history["tip_digest"] is not None:
            raise StateError("execution control record history position is malformed")
    elif not isinstance(history["tip_digest"], str) or not re.fullmatch(
            r"sha256:[0-9a-f]{64}", history["tip_digest"]):
        raise StateError("execution control record history position is malformed")
    if record["current_trial"] is not None and (
            not isinstance(record["current_trial"], str)
            or record["current_trial"] not in record["executions"]):
        raise StateError("execution control record current trial is malformed")
    return record


def control_validate_execution_entry(entry: Any) -> dict:
    cloud_exact(entry, CONTROL_EXECUTION_KEYS, "execution control entry")
    if entry["schema_version"] != TRIAL_SCHEMA_VERSION:
        raise StateError("execution control entry schema does not match")
    for key in ("event_count", "initial_reservations", "correction_reservations"):
        if not isinstance(entry[key], int) or isinstance(entry[key], bool) \
                or entry[key] < 0:
            raise StateError("execution control entry counters are malformed")
    if not isinstance(entry["closed"], bool):
        raise StateError("execution control entry closed flag is malformed")
    if entry["genesis_header_digest"] is not None and not re.fullmatch(
            r"sha256:[0-9a-f]{64}", entry["genesis_header_digest"]):
        raise StateError("execution control entry header digest is malformed")
    physical = entry["physical"]
    if physical is not None:
        cloud_exact(physical, CONTROL_PHYSICAL_KEYS,
                    "execution control entry physical identity")
        if not BOOT_ID_RE.fullmatch(physical["boot_id"]) or any(
                not isinstance(physical[key], int)
                or isinstance(physical[key], bool) or physical[key] < 0
                for key in ("device", "inode")):
            raise StateError("execution control entry physical identity is malformed")
    pending = entry["pending_operation"]
    if pending is not None:
        cloud_exact(pending, CONTROL_PENDING_KEYS,
                    "execution control entry pending operation")
    if not isinstance(entry["environment_history"], list):
        raise StateError("execution control entry environment history is malformed")
    for change in entry["environment_history"]:
        cloud_exact(change, CONTROL_ENVIRONMENT_KEYS,
                    "execution control entry environment change")
    return entry


def control_pointer_path(root: Path) -> Path:
    """The registration pointer inside the clone's Git common directory.

    The dedicated registration writes it; it names the repository
    identity this clone was registered under, so normal operation
    finds the repository's one control record directly instead of
    scanning every repository's record.
    """
    common = git_output(root, "rev-parse", "--git-common-dir").decode().strip()
    return (root / common).resolve() / CONTROL_POINTER_NAME


def control_write_pointer(root: Path, identity: str) -> None:
    pointer = {
        "record_type": CONTROL_POINTER_TYPE,
        "repository_identity": identity,
        "clone_identity": necessity_common_identity(root),
    }
    path = control_pointer_path(root)
    if path.exists():
        existing = cloud_json(necessity_private_read(path))
        if existing != pointer:
            raise StateError(
                "the clone's control registration pointer names a "
                "different repository")
        return
    atomic_write_private_bytes(path, necessity_bytes(pointer), create_new=True)


def control_read_pointer(root: Path) -> dict | None:
    path = control_pointer_path(root)
    if not path.exists():
        return None
    if path.is_symlink() or not path.is_file():
        raise StateError(
            "the clone's control registration pointer is not a regular file")
    pointer = cloud_json(necessity_private_read(path))
    cloud_exact(pointer, CONTROL_POINTER_KEYS,
                "execution control registration pointer")
    if pointer["record_type"] != CONTROL_POINTER_TYPE:
        raise StateError("the clone's control registration pointer does not match")
    if pointer["clone_identity"] != necessity_common_identity(root):
        raise StateError(
            "the clone's control registration pointer names another clone")
    return pointer


def control_history_directory(stem: Path) -> Path:
    return Path(str(stem) + ".history")


def control_history_unit_path(stem: Path, sequence: int) -> Path:
    return control_history_directory(stem) / f"{sequence:08d}.json"


def control_validate_history_unit(unit: Any, *, sequence: int,
                                  previous_digest: str | None) -> dict:
    cloud_exact(unit, CONTROL_HISTORY_UNIT_KEYS, "execution control history unit")
    if unit["record_type"] != CONTROL_HISTORY_UNIT_TYPE \
            or unit["sequence"] != sequence \
            or unit["previous_digest"] != previous_digest:
        raise StateError("execution control history unit does not continue the chain")
    body = {key: unit[key] for key in unit if key != "unit_digest"}
    if canonical_digest(body) != unit["unit_digest"]:
        raise StateError("execution control history unit digest does not match")
    if not isinstance(unit["reservations"], dict) \
            or not isinstance(unit["executions"], dict):
        raise StateError("execution control history unit sections are malformed")
    for reservation in unit["reservations"].values():
        cloud_exact(reservation, TRIAL_REGISTRY_ENTRY_KEYS,
                    "execution control history reservation")
        if not reservation["closed"]:
            raise StateError("execution control history holds an unclosed reservation")
    for entry in unit["executions"].values():
        control_validate_execution_entry(entry)
        if not entry["closed"]:
            raise StateError("execution control history holds an unclosed execution")
    return unit


def control_read_history(stem: Path, body: dict) -> tuple[dict, dict]:
    """Load and verify the record's history units in chain order and
    return the (reservations, executions) they hold."""
    history = body["history"]
    reservations: dict = {}
    executions: dict = {}
    previous = None
    for sequence in range(1, history["units"] + 1):
        unit_path = control_history_unit_path(stem, sequence)
        if not unit_path.is_file():
            raise StateError("execution control history unit is missing")
        unit = control_validate_history_unit(
            cloud_json(necessity_private_read(unit_path, CONTROL_RECORD_MAX_BYTES)),
            sequence=sequence, previous_digest=previous)
        for key, value in unit["reservations"].items():
            if key in reservations:
                raise StateError(
                    "execution control history repeats a reservation")
            reservations[key] = value
        for key, value in unit["executions"].items():
            if key in executions:
                raise StateError("execution control history repeats an execution")
            executions[key] = value
        previous = unit["unit_digest"]
    if previous != history["tip_digest"]:
        raise StateError(
            "execution control history tip does not match the record body")
    return reservations, executions


def control_read_body(path: Path) -> dict:
    """Read and validate one control record body, without its history.

    The dedicated reader enforces the same size limit the writer
    enforces, so a body is never readable at one size and writable at
    another.
    """
    return control_validate_record(
        cloud_json(necessity_private_read(path, CONTROL_RECORD_MAX_BYTES)))


def control_read_record_file(path: Path) -> dict:
    """The logical control record held at a known body path: the body
    merged with its verified history, so callers see every reservation
    and execution the record has ever confirmed."""
    body = control_read_body(path)
    history_reservations, history_executions = control_read_history(
        path.with_suffix(""), body)
    record = dict(body)
    reservations = dict(history_reservations)
    for key, value in body["reservations"].items():
        if key in reservations:
            raise StateError(
                "execution control record holds a reservation in both "
                "its body and its history")
        reservations[key] = value
    executions = dict(history_executions)
    for key, value in body["executions"].items():
        if key in executions:
            # A body entry for an archived execution is the overlay
            # that carries only the entry's environment position
            # (physical identity and its change history): history
            # units are never rewritten, so a boot change confirmed
            # after the execution closed is preserved here instead.
            # Anything beyond those two fields in the overlay is a
            # disagreement with the archived entry, not an update.
            archived = executions[key]
            if any(value[field] != archived[field] for field in archived
                   if field not in ("physical", "environment_history")):
                raise StateError(
                    "execution control record holds an execution in both "
                    "its body and its history")
            merged = dict(archived)
            merged["physical"] = value["physical"]
            merged["environment_history"] = value["environment_history"]
            executions[key] = merged
            continue
        executions[key] = value
    record["reservations"] = reservations
    record["executions"] = executions
    return record


def control_find_record(root: Path, *, for_registration: bool = False
                        ) -> tuple[Path, dict] | None:
    """The control record this clone belongs to, when one is registered.

    The registration pointer names the record directly; no other
    repository's record is read. A pointer whose record is gone is a
    stop for normal operation — a lost record is never read as an
    unregistered repository — while the dedicated registration and the
    formal migration pass for_registration to re-register after such
    a loss.
    """
    pointer = control_read_pointer(root)
    if pointer is None:
        return None
    path = control_record_stem(
        pointer["repository_identity"]).with_suffix(".json")
    if not path.is_file():
        if for_registration:
            return None
        raise StateError(
            "the clone's control registration names a missing execution "
            "control record")
    record = control_read_record_file(path)
    if necessity_common_identity(root) not in record["clone_identities"]:
        raise StateError(
            "the clone is not mapped in the execution control record "
            "its registration names")
    return path, record


def control_read_record(root: Path) -> tuple[Path, dict]:
    """Read the repository's control record, refusing when unregistered.

    A missing record stops normal operation: the initial registration
    and the formal migration are the only ways a record comes into
    existence. The record's repository binding is cross-checked
    against the clone's current origin, and an origin the record
    registered but the clone no longer presents stops the read
    instead of skipping the check.
    """
    found = control_find_record(root)
    if found is None:
        raise StateError(
            "no execution control record is registered for this repository; "
            "normal operation stops until the dedicated registration runs")
    path, record = found
    binding = control_origin_binding(root)
    if binding is not None and binding != (
            record["repository_host"], record["repository_full_name"]):
        raise StateError(
            "the clone origin does not match the execution control record")
    clone = record["clone_identities"].get(necessity_common_identity(root))
    if clone is None:
        raise StateError(
            "the clone is not registered in the execution control record")
    if binding is None and clone["origin_full_name"] is not None:
        raise StateError(
            "the clone origin cannot be read, so the execution control "
            "record cannot be confirmed for this clone")
    return path, record


def control_write_record(path: Path, record: dict) -> None:
    """Persist a logical control record, splitting closed history out.

    The body on disk holds only the live sections: the unclosed
    reservation and execution, the current trial, the migrations and
    the clone map. Closed reservations and executions move into the
    next history unit, which is written before the body that first
    references it, so the body's replacement stays the operation's
    single commit point. The history position the caller based its
    change on must still be the position on disk, and a body is never
    written larger than the limit the reader enforces.
    """
    control_validate_record(record)
    stem = path.with_suffix("")
    environment_overlays: set[str] = set()
    if path.is_file():
        current_body = control_read_body(path)
        archived_reservations, archived_executions = control_read_history(
            stem, current_body)
        if record["history"] != current_body["history"]:
            raise StateError(
                "the execution control record history moved under "
                "this operation")
        for key, value in archived_reservations.items():
            if key in record["reservations"] \
                    and record["reservations"][key] != value:
                raise StateError(
                    "the execution control record history disagrees "
                    "with this operation")
        for key, value in archived_executions.items():
            if key in record["executions"] \
                    and record["executions"][key] != value:
                differing = {
                    field for field in value
                    if record["executions"][key].get(field) != value[field]}
                if differing - {"physical", "environment_history"}:
                    raise StateError(
                        "the execution control record history disagrees "
                        "with this operation")
                # Only the environment position moved: the archived
                # entry stays as history wrote it, and the updated
                # position is carried as the body's overlay for this
                # execution (see the body construction below).
                environment_overlays.add(key)
    else:
        if record["history"] != {"units": 0, "tip_digest": None}:
            raise StateError(
                "a new execution control record cannot claim existing history")
        history_directory = control_history_directory(stem)
        if history_directory.is_dir() and any(history_directory.iterdir()):
            raise StateError(
                "execution control history units remain without their "
                "record body; the record is incomplete, not absent")
        archived_reservations, archived_executions = {}, {}
    new_reservations = {
        key: value for key, value in record["reservations"].items()
        if key not in archived_reservations and value["closed"]}
    new_executions = {
        key: value for key, value in record["executions"].items()
        if key not in archived_executions and value["closed"]}
    history = dict(record["history"])
    if new_reservations or new_executions:
        sequence = history["units"] + 1
        unit = {
            "record_type": CONTROL_HISTORY_UNIT_TYPE,
            "sequence": sequence,
            "previous_digest": history["tip_digest"],
            "reservations": new_reservations,
            "executions": new_executions,
        }
        unit["unit_digest"] = canonical_digest(unit)
        unit_bytes = necessity_bytes(unit)
        if len(unit_bytes) > CONTROL_RECORD_MAX_BYTES:
            raise StateError(
                "an execution control history unit exceeds the size limit")
        control_require_directory(control_history_directory(stem))
        unit_path = control_history_unit_path(stem, sequence)
        if unit_path.is_file() and not unit_path.is_symlink():
            # A previous attempt of this same operation created the
            # unit and was interrupted before the body replacement
            # that first references it: the body still holds the old
            # history position, so the retry computes the identical
            # unit for the identical sequence. Verify the retained
            # unit is exactly that unit and reuse it; a different unit
            # under the sequence this operation would claim is a stop.
            if necessity_private_read(unit_path, CONTROL_RECORD_MAX_BYTES) \
                    != unit_bytes:
                raise StateError(
                    "an execution control history unit already exists "
                    "with different content for this sequence")
        else:
            atomic_write_private_bytes(unit_path, unit_bytes, create_new=True)
        history = {"units": sequence, "tip_digest": unit["unit_digest"]}
    body = dict(record)
    body["reservations"] = {
        key: value for key, value in record["reservations"].items()
        if key not in archived_reservations and not value["closed"]}
    body["executions"] = {
        key: value for key, value in record["executions"].items()
        if (key not in archived_executions and not value["closed"])
        or key in environment_overlays}
    body["history"] = history
    body["update_counter"] = record["update_counter"] + 1
    control_validate_record(body)
    raw = necessity_bytes(body)
    if len(raw) > CONTROL_RECORD_MAX_BYTES:
        raise StateError(
            "the execution control record body exceeds the size limit; "
            "the write is refused before it can become unreadable")
    atomic_write_private_bytes(path, raw, create_new=False)
    record["history"] = history
    record["update_counter"] = body["update_counter"]


def control_pending_payload_path(record_path: Path, operation_id: str) -> Path:
    """The immutable payload file a pending operation fixed before its
    marker: the verified bytes the operation will install, held beside
    the record body and named from the operation identity alone."""
    stem = record_path.with_suffix("")
    return Path(str(stem) + ".pending-" + digest(operation_id).removeprefix("sha256:"))


def control_write_pending_payload(record_path: Path, operation_id: str,
                                  payload: bytes) -> str:
    """Fix a pending operation's payload before its marker is recorded.

    The file is created once and never rewritten: a retry of the same
    operation finds the identical bytes already fixed, and different
    bytes under the same operation identity stop the operation.
    Returns the payload digest the marker records.
    """
    path = control_pending_payload_path(record_path, operation_id)
    if path.exists():
        if path.is_symlink() or not path.is_file():
            raise StateError("the pending operation payload is not a regular file")
        existing = necessity_private_read(path, CONTROL_PAYLOAD_MAX_BYTES)
        if digest(existing) != digest(payload):
            raise StateError(
                "a different payload is already fixed for this operation")
        return digest(payload)
    atomic_write_private_bytes(path, payload, create_new=True)
    return digest(payload)


def control_retained_pending_payload(record_path: Path,
                                     operation_id: str) -> bytes | None:
    """The payload already fixed for an operation, when one is retained.

    A pending operation's payload is written before the marker that
    references it, so an interruption in that interval leaves the
    payload with no marker in the record. The retry of the same
    operation finds the retained bytes here and validates and reuses
    them instead of regenerating the operation's content; no marker
    means no other state has been fixed for the operation yet.
    """
    path = control_pending_payload_path(record_path, operation_id)
    if path.is_symlink():
        raise StateError("the pending operation payload is not a regular file")
    if not path.exists():
        return None
    if not path.is_file():
        raise StateError("the pending operation payload is not a regular file")
    return necessity_private_read(path, CONTROL_PAYLOAD_MAX_BYTES)


def control_read_pending_payload(record_path: Path, pending: dict) -> bytes:
    path = control_pending_payload_path(record_path, pending["operation_id"])
    if not path.is_file() or path.is_symlink():
        raise StateError("the pending operation payload is missing")
    payload = necessity_private_read(path, CONTROL_PAYLOAD_MAX_BYTES)
    if digest(payload) != pending["payload_digest"]:
        raise StateError("the pending operation payload does not match its marker")
    return payload


def control_delete_pending_payload(record_path: Path, operation_id: str) -> None:
    control_pending_payload_path(record_path, operation_id).unlink(missing_ok=True)


TRIAL_SCHEMA_VERSION = 9
TRIAL_REGISTRY_ENTRY_KEYS = {"run_id", "state_path", "genesis_digest", "closed"}
TRIAL_ACCEPTANCE_PATH_RE = re.compile(
    r"docs/agent/delegated-write-trials/([0-9]+)-[a-z0-9][a-z0-9-]*\.json")
TRIAL_ACCEPTANCE_KEYS = {
    "work_reference", "trial_approval_id", "source_head", "invariant",
    "acceptance", "write_scope", "risk", "ambiguity", "tier", "validation",
    "validation_authority", "backend", "profile", "profile_config_digest",
    "validation_route", "candidate_attempts",
}
TRIAL_BINDING_KEYS = {
    "approval_id", "acceptance_path", "acceptance_record_digest",
    "acceptance_publication_commit", "acceptance_source_head", "invariant_digest",
    "acceptance_condition_digest", "write_scope_digest",
    "validation_authority_rule_id", "validation_authority_scope_digest",
    "validation_authority_floor_digest",
    "validation_commands", "backend", "profile", "profile_config_digest",
    "validation_route",
}
TRIAL_IDENTITY_KEYS = (
    "schema_version", "run_id", "work_reference", "source_head",
    "implementation_mode", "execution_policy", "trial",
)
TRIAL_STATE_KEYS = {
    "schema_version", "run_id", "state", "work_reference", "source_head",
    "implementation_mode", "execution_policy", "trial", "journal",
    "current_work", "genesis_digest", "event_chain_digest",
    "last_monotonic_ns",
}
TRIAL_WORK_KEYS = {
    "reservations", "open_attempt", "candidate", "review",
    "validation_handoff", "environment_retries", "ready_to_apply", "closed", "accepted_commit",
    "diagnosis_hold", "diagnosis_outcome", "diagnosis",
}
TRIAL_EVENT_TYPES = {
    "delegated_attempt_reserved", "delegated_attempt_started",
    "delegated_worker_finished", "delegated_attempt_reservation_cancelled",
    "candidate_received", "parent_review",
    "validation_handoff_recorded", "failure_diagnosis", "candidate_ready_to_apply",
    "delegated_attempt_closed", "implementation_accepted",
}
TRIAL_HANDOFF_ATTESTATION_KEYS = {
    "schema_version", "run_id", "approval_id", "handoff_id", "runner",
    "candidate_diff_digest", "base_head", "preflight_passed",
    "commands", "failure_classification",
}
TRIAL_HANDOFF_COMMAND_KEYS = {"command", "exit_code", "output_digest"}
TRIAL_PROFILES = set(NECESSITY_WRITE_DELEGATION["profiles"])
TRIAL_REVIEW_RECEIPT_KEYS = {
    "schema_version", "run_id", "approval_id", "attempt_id",
    "candidate_diff_digest", "reviewer_session_digest", "packet_digest",
    "inheritance_evidence_digest", "inherited_turns",
}
TRIAL_REVIEW_PACKET_KEYS = (
    "run_id", "approval_id", "attempt_id", "candidate_diff_digest",
    "reviewer_session_digest",
)
# A diagnosis review's packet carries three further fields binding it
# to the diagnosis purpose, to the exact validation handoff whose
# content failure latched the diagnosis hold, and to the basis receipt
# the diagnosis dispatch chained from. The packet digest covers those
# fields, so a receipt issued for an ordinary review — whose packet
# carries none of them — can never be presented as a diagnosis, and a
# diagnosis receipt names the exact failure it diagnosed.
TRIAL_DIAGNOSIS_PACKET_KEYS = TRIAL_REVIEW_PACKET_KEYS + (
    "purpose", "failed_handoff_digest", "basis_receipt_digest",
)
TRIAL_DIAGNOSIS_RECEIPT_KEYS = TRIAL_REVIEW_RECEIPT_KEYS | {
    "purpose", "failed_handoff_digest", "basis_receipt_digest",
}
TRIAL_DIAGNOSIS_EVIDENCE_KEYS = {
    "handoff_digest", "receipt_digest", "reproduction_digest",
    "diagnosis_result", "classification", "invariant_affected",
}

# The one validation-authority rule the adopted controller implements
# for delegated-write trials. The protected range comes from the
# adopted rules, never from the acceptance record's declaration alone:
# the record's declared scope may only add protected paths. The range
# is the fixed selector classification below, which mirrors the common
# validation-authority selectors (test, manifest, dependency, hook,
# Git/CI and validation selectors). No reachability scan runs: the
# genesis binding fixes a digest of the classification's definition
# itself, so the range a trial is judged against is exactly the range
# the adopted controller defines, whatever tree the trial runs on.
TRIAL_AUTHORITY_RULE_ID = "mandatory-validation-fixed-scope-v1"
TRIAL_AUTHORITY_SCOPE = (
    ".codex/",
    ".codex/hooks/",
    ".github/",
    ".project-agent-workflow/",
    "template/",
    "docs/agent/",
    "scripts/",
    "tests/",
    "AGENTS.md",
    "Makefile",
    "Cargo.toml",
    "Cargo.lock",
    "Gemfile",
    "Gemfile.lock",
    "go.mod",
    "go.sum",
    "package.json",
    "package-lock.json",
    ".node-version",
    "pnpm-lock.yaml",
    "yarn.lock",
    "pyproject.toml",
    "poetry.lock",
    "uv.lock",
    "requirements.txt",
    "requirements-dev.txt",
    "setup.cfg",
    "pytest.ini",
    "noxfile.py",
    "tox.ini",
)
TRIAL_AUTHORITY_BASENAMES = frozenset({
    "conftest.py",
    "sitecustomize.py",
    "usercustomize.py",
    "build.rs",
    "jest.config.js",
    "jest.config.cjs",
    "jest.config.mjs",
    "jest.config.ts",
    "vitest.config.js",
    "vitest.config.mjs",
    "vitest.config.ts",
    "vite.config.js",
    "vite.config.ts",
    "eslint.config.js",
    "eslint.config.mjs",
    "tsconfig.json",
})
TRIAL_AUTHORITY_MANIFEST_BASENAMES = frozenset(
    PurePosixPath(entry).name for entry in TRIAL_AUTHORITY_SCOPE if not entry.endswith("/"))
TRIAL_AUTHORITY_TEST_NAME = re.compile(r"(?:^|/)(?:test_[^/]+|[^/]+[._-](?:test|spec))\.[^/]+$")
TRIAL_AUTHORITY_CONFIG_NAME = re.compile(
    r"(?:^|/)(?:[^/]+\.config\.[^/]+|tsconfig[^/]*\.json|[^/]*(?:rc|rc\.[^/]+))$")


def trial_authority_fixed_scope_digest() -> str:
    """The digest fixed into a trial's genesis binding for the
    validation-authority range: a digest of the fixed classification's
    definition itself — its target list, its basenames and its name
    patterns — under the current rule identifier. The binding field
    keeps its historical name (validation_authority_floor_digest);
    what it binds is no longer a computed floor but the definition
    every admitted trial is judged against."""
    return canonical_digest({
        "rule_id": TRIAL_AUTHORITY_RULE_ID,
        "scope": list(TRIAL_AUTHORITY_SCOPE),
        "basenames": sorted(TRIAL_AUTHORITY_BASENAMES),
        "manifest_basenames": sorted(TRIAL_AUTHORITY_MANIFEST_BASENAMES),
        "test_name_pattern": TRIAL_AUTHORITY_TEST_NAME.pattern,
        "config_name_pattern": TRIAL_AUTHORITY_CONFIG_NAME.pattern,
    })


def trial_authority_classified(path: str) -> bool:
    """Whether the common selectors protect this path, whatever any
    acceptance record declares."""
    for entry in TRIAL_AUTHORITY_SCOPE:
        if entry.endswith("/"):
            if path.startswith(entry):
                return True
        elif path == entry:
            return True
    name = PurePosixPath(path).name
    if name in TRIAL_AUTHORITY_BASENAMES or name in TRIAL_AUTHORITY_MANIFEST_BASENAMES:
        return True
    parts = PurePosixPath(path).parts
    if parts and parts[0].startswith("."):
        return True
    return (TRIAL_AUTHORITY_TEST_NAME.search(path) is not None
            or TRIAL_AUTHORITY_CONFIG_NAME.search(path) is not None)


def trial_canonical_paths(value: Any, label: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise StateError(label + " must be a nonempty path list")
    for path in value:
        if (not isinstance(path, str) or not path or path.startswith("/")
                or "\\" in path or ".." in Path(path).parts
                or Path(path).as_posix() != path):
            raise StateError(label + " must hold canonical relative paths")
    if value != sorted(set(value)):
        raise StateError(label + " must be sorted and unique")
    return value


def validate_trial_acceptance(value: Any) -> dict[str, Any]:
    record = cloud_exact(value, TRIAL_ACCEPTANCE_KEYS, "delegated-write trial acceptance record")
    reference = cloud_exact(record["work_reference"], {"type", "issue_number", "issue_url"},
                            "trial work reference")
    if reference["type"] != "issue_trial":
        raise StateError("trial work reference must be an issue trial")
    if type(reference["issue_number"]) is not int or reference["issue_number"] <= 0:
        raise StateError("trial work reference needs a positive issue number")
    cloud_text(reference["issue_url"], "trial issue URL", 400)
    if not ID_RE.fullmatch(record["trial_approval_id"]):
        raise StateError("trial approval identity is invalid")
    if not re.fullmatch(r"[0-9a-f]{40}", record["source_head"]):
        raise StateError("trial source head must be one exact commit")
    cloud_text(record["invariant"], "trial invariant", 4000)
    cloud_text(record["acceptance"], "trial acceptance condition", 4000)
    trial_canonical_paths(record["write_scope"], "trial write scope")
    if record["risk"] not in {"low", "medium"} or record["ambiguity"] not in {"low", "medium"}:
        raise StateError("trial risk and ambiguity must both stay below high")
    if type(record["tier"]) is not int or record["tier"] != 1:
        raise StateError("delegated-write trials are Tier 1 only")
    validation = cloud_exact(record["validation"], {"focused", "authoritative"},
                             "trial validation commands")
    for stage in ("focused", "authoritative"):
        commands = validation[stage]
        if not isinstance(commands, list) or not commands:
            raise StateError("trial validation commands must be nonempty per stage")
        for command in commands:
            cloud_text(command, "trial validation command", 1000)
    authority = cloud_exact(record["validation_authority"], {"rule_id", "scope", "scope_digest"},
                            "trial validation authority")
    cloud_text(authority["rule_id"], "validation authority rule", 400)
    if authority["rule_id"] != TRIAL_AUTHORITY_RULE_ID:
        raise StateError("trial validation authority rule is not the rule the adopted "
                         "controller implements")
    trial_canonical_paths(authority["scope"], "validation authority scope")
    require_digest(authority["scope_digest"], "validation authority scope")
    if authority["scope_digest"] != canonical_digest(
            {"rule_id": authority["rule_id"], "scope": authority["scope"]}):
        raise StateError("validation authority scope digest differs from its recorded scope")
    if record["backend"] != "codex" or record["profile"] not in TRIAL_PROFILES:
        raise StateError("trial backend/profile is outside the admitted trial permission")
    require_digest(record["profile_config_digest"], "trial profile configuration")
    if record["validation_route"] != NECESSITY_WRITE_DELEGATION["validation_route"]:
        raise StateError("trial validation route is outside the admitted trial permission")
    if record["candidate_attempts"] != NECESSITY_WRITE_DELEGATION["candidate_attempts"]:
        raise StateError("trial candidate attempts are outside the admitted trial permission")
    return record


def trial_initial_work() -> dict[str, Any]:
    return {"reservations": {"initial": 0, "correction": 0}, "open_attempt": None,
            "candidate": None, "review": None, "validation_handoff": None,
            "environment_retries": 0,
            "ready_to_apply": False, "closed": None, "accepted_commit": None,
            "diagnosis_hold": False, "diagnosis_outcome": None, "diagnosis": None}


def trial_projection(value: Any) -> dict[str, Any]:
    cloud_exact(value, TRIAL_STATE_KEYS, "delegated-write trial projection")
    if (type(value["schema_version"]) is not int or value["schema_version"] != TRIAL_SCHEMA_VERSION
            or value["implementation_mode"] != "candidate"
            or value["state"] not in {"active", "accepted"}):
        raise StateError("invalid delegated-write trial mode or state")
    if not ID_RE.fullmatch(value["run_id"]):
        raise StateError("invalid delegated-write trial run identity")
    if not re.fullmatch(r"[0-9a-f]{40}", value["source_head"]):
        raise StateError("invalid delegated-write trial source commit")
    reference = cloud_exact(value["work_reference"], {"type", "issue_number", "issue_url"},
                            "trial work reference")
    if reference["type"] != "issue_trial" or type(reference["issue_number"]) is not int \
            or reference["issue_number"] <= 0:
        raise StateError("invalid delegated-write trial work reference")
    cloud_exact(value["execution_policy"], {"path", "commit", "digest", "value", "repository_digest"},
                "trial bound policy")
    require_digest(value["execution_policy"]["digest"], "trial bound policy digest")
    if value["execution_policy"]["value"].get("policy_version") != NECESSITY_POLICY_VERSION_2:
        raise StateError("delegated-write trial requires the necessity-2 policy")
    validate_write_delegation(value["execution_policy"]["value"].get("write_delegation"))
    binding = cloud_exact(value["trial"], TRIAL_BINDING_KEYS, "trial binding")
    if not ID_RE.fullmatch(binding["approval_id"]):
        raise StateError("invalid trial approval identity")
    if not TRIAL_ACCEPTANCE_PATH_RE.fullmatch(binding["acceptance_path"]):
        raise StateError("invalid trial acceptance record path")
    require_digest(binding["acceptance_record_digest"], "trial acceptance record")
    if not re.fullmatch(r"[0-9a-f]{40}", binding["acceptance_publication_commit"]):
        raise StateError("invalid trial acceptance publication commit")
    if not re.fullmatch(r"[0-9a-f]{40}", binding["acceptance_source_head"]):
        raise StateError("invalid trial acceptance source head")
    for key in ("invariant_digest", "acceptance_condition_digest", "write_scope_digest",
                "validation_authority_scope_digest", "validation_authority_floor_digest",
                "profile_config_digest"):
        require_digest(binding[key], key)
    cloud_exact(binding["validation_commands"], {"focused", "authoritative"}, "trial validation commands")
    if binding["profile"] not in TRIAL_PROFILES or binding["backend"] != "codex" \
            or binding["validation_route"] != NECESSITY_WRITE_DELEGATION["validation_route"]:
        raise StateError("trial binding is outside the admitted trial permission")
    cloud_exact(value["journal"], {"path", "path_digest", "store_id", "device", "inode", "event_count"},
                "trial journal")
    require_digest(value["journal"]["path_digest"], "trial journal path")
    require_digest(value["journal"]["store_id"], "trial journal store")
    for key in ("device", "inode", "event_count"):
        if type(value["journal"][key]) is not int or value["journal"][key] < 0:
            raise StateError("trial journal identity/count must be nonnegative integers")
    work = cloud_exact(value["current_work"], TRIAL_WORK_KEYS, "trial current work")
    cloud_exact(work["reservations"], {"initial", "correction"}, "trial reservations")
    for key in ("initial", "correction"):
        if type(work["reservations"][key]) is not int or work["reservations"][key] not in (0, 1):
            raise StateError("trial reservations are bounded single slots")
    if type(work["environment_retries"]) is not int or work["environment_retries"] < 0:
        raise StateError("trial environment retry count must be a nonnegative integer")
    if type(work["ready_to_apply"]) is not bool:
        raise StateError("trial ready flag must be boolean")
    if type(work["diagnosis_hold"]) is not bool:
        raise StateError("trial diagnosis hold must be boolean")
    if work["diagnosis_outcome"] not in {None, "repair_required", "replan_required"}:
        raise StateError("trial diagnosis outcome is unsupported")
    if work["diagnosis_hold"] and work["diagnosis_outcome"] is not None:
        raise StateError("trial diagnosis hold and outcome cannot both be set")
    if work["accepted_commit"] is not None and not re.fullmatch(r"[0-9a-f]{40}", work["accepted_commit"]):
        raise StateError("trial accepted commit must be one exact commit")
    require_digest(value["genesis_digest"], "trial genesis")
    require_digest(value["event_chain_digest"], "trial event chain")
    if type(value["last_monotonic_ns"]) is not int or value["last_monotonic_ns"] < 0:
        raise StateError("trial monotonic observation must be a nonnegative integer")
    return value


def trial_fold(state: dict[str, Any], event: dict[str, Any]) -> None:
    cloud_exact(event, NECESSITY_EVENT_KEYS, "delegated-write trial event")
    journal = state["journal"]
    if (type(event["schema_version"]) is not int or event["schema_version"] != TRIAL_SCHEMA_VERSION
            or type(event["sequence"]) is not int or event["sequence"] != journal["event_count"] + 1
            or not ID_RE.fullmatch(event["event_id"])
            or event["event_type"] not in TRIAL_EVENT_TYPES
            or event["previous_event_digest"] != state["event_chain_digest"]
            or type(event["monotonic_ns"]) is not int or event["monotonic_ns"] <= state["last_monotonic_ns"]):
        raise StateError("trial event identity, order or hash predecessor is invalid")
    require_digest(event["target_digest"], "trial target", allow_empty=True)
    if (type(event["elapsed_seconds"]) not in (int, float)
            or not math.isfinite(event["elapsed_seconds"]) or event["elapsed_seconds"] < 0):
        raise StateError("trial elapsed observation must be finite and nonnegative")
    if event["event_digest"] != canonical_digest({key: item for key, item in event.items()
                                                  if key != "event_digest"}):
        raise StateError("trial event digest differs from its actual bytes")
    work = state["current_work"]
    if work["accepted_commit"] is not None:
        raise StateError("accepted delegated-write trial is closed")
    kind, evidence = event["event_type"], event["evidence"]
    reference = {"event_digest": event["event_digest"], "target_digest": event["target_digest"],
                 "sequence": event["sequence"], "evidence": evidence}
    if kind == "delegated_attempt_reserved":
        cloud_exact(evidence, {"attempt_id", "kind", "basis_digest"}, "trial attempt reservation")
        if not ID_RE.fullmatch(evidence["attempt_id"]):
            raise StateError("trial attempt identity is invalid")
        if work["open_attempt"] is not None or (work["closed"] is not None
                and work["closed"]["evidence"]["outcome"] != "correction_requested"):
            raise StateError("trial already holds an open or finally closed attempt")
        if evidence["kind"] == "initial":
            if work["reservations"]["initial"] or evidence["basis_digest"] != "":
                raise StateError("initial trial attempt is already reserved or carries a basis")
            work["reservations"]["initial"] = 1
        elif evidence["kind"] == "correction":
            if (work["reservations"]["correction"] or work["candidate"] is None
                    or work["closed"] is None
                    or evidence["basis_digest"] != work["closed"]["event_digest"]):
                raise StateError("correction attempt needs the closed correction request it answers")
            if work["diagnosis_hold"] or work["diagnosis_outcome"] == "replan_required":
                raise StateError("correction waits for a confirmed diagnosis that "
                                 "classifies the failure as repairable")
            work["reservations"]["correction"] = 1
            # A correction supersedes the previous candidate: its review,
            # handoff and ready decision no longer apply, so the previous
            # candidate cannot be applied or accepted while the
            # correction attempt is live or after it lands.
            work["review"] = None
            work["validation_handoff"] = None
            work["ready_to_apply"] = False
        else:
            raise StateError("unsupported trial attempt kind")
        work["open_attempt"] = {"attempt_id": evidence["attempt_id"], "kind": evidence["kind"],
                                "stage": "reserved", "completion_digest": None}
        work["closed"] = None
    elif kind == "delegated_attempt_started":
        cloud_exact(evidence, {"attempt_id"}, "trial attempt start")
        attempt = work["open_attempt"]
        if not attempt or attempt["attempt_id"] != evidence["attempt_id"] or attempt["stage"] != "reserved":
            raise StateError("trial attempt start does not match the reserved attempt")
        attempt["stage"] = "started"
    elif kind == "delegated_worker_finished":
        cloud_exact(evidence, {"attempt_id", "completion_digest"}, "trial worker completion")
        require_digest(evidence["completion_digest"], "trial worker completion")
        attempt = work["open_attempt"]
        if not attempt or attempt["attempt_id"] != evidence["attempt_id"] or attempt["stage"] != "started":
            raise StateError("trial worker completion does not match the started attempt")
        attempt["stage"] = "finished"
        attempt["completion_digest"] = evidence["completion_digest"]
    elif kind == "delegated_attempt_reservation_cancelled":
        cloud_exact(evidence, {"attempt_id", "reason"},
                    "trial attempt reservation cancellation")
        cloud_text(evidence["reason"], "trial attempt reservation cancellation reason", 4000)
        attempt = work["open_attempt"]
        if not attempt or attempt["attempt_id"] != evidence["attempt_id"] \
                or attempt["stage"] != "reserved":
            raise StateError("trial reservation cancellation does not match "
                             "the reserved attempt")
        # The cancellation ends an attempt whose worker never started:
        # the parent records it only after confirming the launch failed
        # or was aborted, never from the recorded stage alone, because
        # a worker may already be running without a start record. The
        # reservation stays consumed — the approval it spent is not
        # returned — and the diagnosis record and the environment retry
        # count are untouched. A correction attempt's cancellation also
        # drops the superseded candidate it left standing, together with
        # its review, handoff and ready decision, so the replaced
        # candidate cannot be reviewed, validated or applied after the
        # correction that replaced it is gone; the invalidation lives
        # only in this event, so replaying a correction reservation
        # recorded before this event type existed is unchanged.
        work["open_attempt"] = None
        work["candidate"] = None
        work["review"] = None
        work["validation_handoff"] = None
        work["ready_to_apply"] = False
    elif kind == "candidate_received":
        cloud_exact(evidence, {"attempt_id", "paths", "diff_digest", "result_state_digest"},
                    "trial candidate")
        attempt = work["open_attempt"]
        if not attempt or attempt["attempt_id"] != evidence["attempt_id"] or attempt["stage"] != "finished":
            raise StateError("trial candidate does not match the finished attempt")
        trial_canonical_paths(evidence["paths"], "trial candidate paths")
        require_digest(evidence["diff_digest"], "trial candidate diff")
        require_digest(evidence["result_state_digest"], "trial candidate result state")
        work["candidate"] = {"attempt_id": evidence["attempt_id"], "paths": evidence["paths"],
                             "diff_digest": evidence["diff_digest"],
                             "result_state_digest": evidence["result_state_digest"]}
        work["open_attempt"] = None
        work["review"] = None
        work["validation_handoff"] = None
        work["environment_retries"] = 0
        work["ready_to_apply"] = False
        work["diagnosis_hold"] = False
        work["diagnosis_outcome"] = None
        work["diagnosis"] = None
    elif kind == "parent_review":
        cloud_exact(evidence, {"receipt_digest", "manifest_digest", "finding_severities"},
                    "trial parent review")
        require_digest(evidence["receipt_digest"], "trial review receipt")
        require_digest(evidence["manifest_digest"], "trial review manifest")
        findings = evidence["finding_severities"]
        if (not isinstance(findings, list)
                or findings != [item for item in REVIEW_VERDICT_SEVERITIES if item in findings]
                or any(item not in REVIEW_VERDICT_SEVERITIES for item in findings)):
            raise StateError("invalid trial review findings")
        if work["candidate"] is None or work["review"] is not None:
            raise StateError("trial review requires one unreviewed candidate")
        if work["diagnosis_hold"] or work["diagnosis_outcome"] is not None:
            raise StateError("trial is stopped for diagnosis; review waits for its outcome")
        work["review"] = reference
    elif kind == "validation_handoff_recorded":
        cloud_exact(evidence, {"handoff_id", "runner", "diff_digest", "base_head", "preflight_passed",
                               "commands", "failure_classification", "attestation_digest"},
                    "trial validation handoff")
        if not ID_RE.fullmatch(evidence["handoff_id"]):
            raise StateError("trial handoff identity is invalid")
        cloud_text(evidence["runner"], "trial validation runner", 400)
        require_digest(evidence["attestation_digest"], "trial handoff attestation")
        candidate = work["candidate"]
        if candidate is None or evidence["diff_digest"] != candidate["diff_digest"]:
            raise StateError("trial handoff does not bind the current candidate")
        if work["closed"] is not None:
            # A closure ends handoff recording for this candidate: a
            # failure arriving after the applied closure cannot latch
            # the diagnosis hold behind the closure's back, and no
            # handoff replaces the one an application was based on.
            # A correction candidate reopens recording only after its
            # reservation clears the previous closure.
            raise StateError("trial handoff requires an unclosed trial")
        if work["diagnosis_hold"] or work["diagnosis_outcome"] is not None:
            raise StateError("trial is stopped for diagnosis; a content-failed candidate "
                             "cannot be revalidated or replaced by a later handoff")
        if evidence["base_head"] != state["source_head"]:
            raise StateError("trial handoff base differs from the trial source head")
        if type(evidence["preflight_passed"]) is not bool:
            raise StateError("trial handoff preflight result must be boolean")
        commands = evidence["commands"]
        if not isinstance(commands, list) or (not commands and evidence["preflight_passed"]):
            raise StateError("trial handoff must record its validation commands")
        for command in commands:
            cloud_exact(command, {"command", "exit_code", "output_digest"}, "trial handoff command")
            cloud_text(command["command"], "trial handoff command", 1000)
            if type(command["exit_code"]) is not int:
                raise StateError("trial handoff exit code must be an integer")
            require_digest(command["output_digest"], "trial handoff command output")
        expected = state["trial"]["validation_commands"]
        admitted = expected["focused"] + expected["authoritative"]
        actual = [item["command"] for item in commands]
        if actual != admitted[:len(actual)]:
            raise StateError("trial handoff commands are not the admitted validation prefix")
        if commands and commands[-1]["exit_code"] == 0 and actual != admitted:
            raise StateError("trial handoff stops early after a passing command")
        if evidence["failure_classification"] not in {"none", "content", "environment"}:
            raise StateError("trial handoff failure classification is unsupported")
        if evidence["failure_classification"] == "none" and (
                actual != admitted or any(item["exit_code"] != 0 for item in commands)):
            raise StateError("trial handoff records no failure but its commands did not all pass")
        # An environment failure permits exactly one retry from the
        # preflight for the same candidate: the first environment
        # failure and its single retry may each be recorded, and once
        # both are spent no further handoff is recorded for this
        # candidate, so validation cannot continue past the allowance
        # by replacing the latest handoff. The counter therefore
        # counts both slots: the environment failure itself, and the
        # one retry that follows it, whatever the retry's outcome —
        # a passing retry has still spent the allowance.
        if work["environment_retries"] >= 2:
            raise StateError("trial environment validation retry allowance is exhausted")
        if evidence["failure_classification"] == "environment" or work["environment_retries"]:
            work["environment_retries"] += 1
        if evidence["failure_classification"] == "content":
            # An authoritative content failure latches the diagnosis
            # hold: until a confirmed diagnosis classifies the failure,
            # no further handoff, review, correction or application is
            # recorded for this candidate, so a later passing handoff
            # cannot replace the failure without diagnosis.
            work["diagnosis_hold"] = True
        work["validation_handoff"] = reference
        # A newly recorded handoff supersedes the one the ready
        # decision was based on: the candidate is not applicable
        # again until a fresh ready decision follows this handoff.
        work["ready_to_apply"] = False
    elif kind == "failure_diagnosis":
        # The evidence either carries the basis receipt digest the
        # diagnosis packet bound, or — for a diagnosis recorded
        # before that binding existed — carries no basis field at
        # all; the earlier shape folds exactly as it did when it was
        # recorded, so a retained history replays unchanged. When
        # the field is present the fold verifies it against the
        # basis the folded work records at this point, which is the
        # same value the recording checked the receipt's packet
        # against, so replay re-verifies the diagnosis binding.
        if set(evidence) == TRIAL_DIAGNOSIS_EVIDENCE_KEYS | {"basis_receipt_digest"}:
            require_digest(evidence["basis_receipt_digest"],
                           "trial diagnosis basis receipt", allow_empty=True)
            if evidence["basis_receipt_digest"] != trial_diagnosis_basis_digest(work):
                raise StateError(
                    "trial diagnosis does not bind the diagnosis basis receipt")
        else:
            cloud_exact(evidence, TRIAL_DIAGNOSIS_EVIDENCE_KEYS,
                        "trial failure diagnosis")
        if not work["diagnosis_hold"] or work["validation_handoff"] is None:
            raise StateError("trial diagnosis requires a latched content failure")
        if work["closed"] is not None:
            raise StateError("trial diagnosis requires an unclosed trial")
        if evidence["handoff_digest"] != work["validation_handoff"]["event_digest"]:
            raise StateError("trial diagnosis does not bind the recorded failing handoff")
        require_digest(evidence["receipt_digest"], "trial diagnosis review receipt")
        # The diagnosis must come from a fresh independent review run
        # after the failure: reusing the pre-failure parent review's
        # receipt, or an earlier diagnosis's receipt, releases nothing,
        # mirroring the retained-diagnosis receipt freshness rule of
        # the schema 8 cloud fold.
        if (work["review"] is not None
                and evidence["receipt_digest"] == work["review"]["evidence"]["receipt_digest"]):
            raise StateError("trial diagnosis reuses the pre-failure parent review receipt")
        if work["diagnosis"] is not None:
            # The comparison covers every diagnosis receipt already
            # consumed for this candidate, not only the latest: the
            # diagnosis reference accumulates the earlier receipts as
            # each diagnosis is folded (see the end of this branch),
            # so replaying the journal reproduces the same set.
            consumed = {work["diagnosis"]["evidence"]["receipt_digest"]}
            consumed.update(work["diagnosis"].get("prior_receipt_digests", []))
            if evidence["receipt_digest"] in consumed:
                raise StateError("trial diagnosis reuses an earlier diagnosis receipt")
        require_digest(evidence["reproduction_digest"], "trial diagnosis reproduction")
        if evidence["diagnosis_result"] not in {"confirmed", "inconclusive", "disputed"}:
            raise StateError("trial diagnosis result is unsupported")
        if type(evidence["invariant_affected"]) is not bool:
            raise StateError("trial diagnosis invariant finding must be boolean")
        if evidence["diagnosis_result"] == "confirmed":
            if not evidence["invariant_affected"]:
                raise StateError("confirmed trial diagnosis must identify the affected invariant")
            if evidence["classification"] not in {"repair_required", "replan_required"}:
                raise StateError("confirmed trial diagnosis must classify the failure")
            work["diagnosis_hold"] = False
            work["diagnosis_outcome"] = evidence["classification"]
        else:
            if evidence["invariant_affected"] or evidence["classification"] != "none":
                raise StateError("unconfirmed trial diagnosis cannot claim an invariant "
                                 "or a classification")
        if work["diagnosis"] is not None:
            # Accumulate the superseded diagnosis's receipt into the
            # new reference, so the freshness check above compares a
            # later diagnosis against every earlier one. The list is
            # added only when an earlier diagnosis exists, so a first
            # diagnosis folds to exactly the reference the earlier
            # form produced and a history with at most one diagnosis
            # replays unchanged.
            reference["prior_receipt_digests"] = [
                *work["diagnosis"].get("prior_receipt_digests", []),
                work["diagnosis"]["evidence"]["receipt_digest"]]
        work["diagnosis"] = reference
    elif kind == "candidate_ready_to_apply":
        cloud_exact(evidence, {"diff_digest"}, "trial ready decision")
        if work["diagnosis_hold"] or work["diagnosis_outcome"] is not None:
            raise StateError("trial is stopped for diagnosis; no ready decision follows "
                             "a content failure without a correction candidate")
        candidate, review, handoff = work["candidate"], work["review"], work["validation_handoff"]
        if candidate is None or evidence["diff_digest"] != candidate["diff_digest"]:
            raise StateError("ready decision does not bind the current candidate")
        if review is None or review["evidence"]["finding_severities"] != []:
            raise StateError("ready decision requires a finding-free parent review")
        if (handoff is None or handoff["evidence"]["failure_classification"] != "none"
                or not handoff["evidence"]["preflight_passed"]
                or any(item["exit_code"] != 0 for item in handoff["evidence"]["commands"])):
            raise StateError("ready decision requires a passing recorded validation handoff")
        work["ready_to_apply"] = True
    elif kind == "delegated_attempt_closed":
        if isinstance(evidence, dict) and evidence.get("outcome") == "aborted_scheme_redesign":
            # A scheme-redesign closure carries its reason as text:
            # the closure records why the admitted scheme was retired,
            # so a later reader can tell a redesign stop from a
            # rejection of the candidate itself.
            cloud_exact(evidence, {"outcome", "reason"}, "trial attempt closure")
            cloud_text(evidence["reason"], "trial scheme-redesign closure reason", 4000)
        else:
            cloud_exact(evidence, {"outcome"}, "trial attempt closure")
        if evidence["outcome"] not in {"rejected", "correction_requested", "applied",
                                        "aborted_scheme_redesign"}:
            raise StateError("unsupported trial closure outcome")
        if work["closed"] is not None:
            raise StateError("trial attempt is already closed")
        if evidence["outcome"] == "correction_requested":
            if work["candidate"] is None or work["reservations"]["correction"]:
                raise StateError("correction request requires a candidate and an unused correction slot")
            if work["open_attempt"] is not None:
                raise StateError("correction request requires no live attempt")
            if work["diagnosis_hold"] or work["diagnosis_outcome"] == "replan_required":
                raise StateError("correction request waits for a confirmed diagnosis that "
                                 "classifies the failure as repairable")
        elif evidence["outcome"] == "applied":
            if work["open_attempt"] is not None:
                raise StateError("application requires no live attempt")
            if work["diagnosis_hold"] or work["diagnosis_outcome"] is not None:
                raise StateError("application is stopped while a content failure "
                                 "awaits or follows diagnosis")
            if not work["ready_to_apply"]:
                raise StateError("application requires the ready decision")
        elif evidence["outcome"] == "aborted_scheme_redesign":
            if work["open_attempt"] is not None and work["open_attempt"]["stage"] != "finished":
                raise StateError("scheme-redesign closure requires no live attempt")
            if work["diagnosis_hold"] or work["diagnosis_outcome"] is not None:
                raise StateError("scheme-redesign closure is stopped while a content failure "
                                 "awaits or follows diagnosis")
        elif work["open_attempt"] is not None and work["open_attempt"]["stage"] != "finished":
            raise StateError("rejection requires no live attempt")
        work["open_attempt"] = None
        work["closed"] = reference
    elif kind == "implementation_accepted":
        cloud_exact(evidence, {"commit"}, "trial implementation acceptance")
        if not re.fullmatch(r"[0-9a-f]{40}", evidence["commit"]):
            raise StateError("trial acceptance must bind one exact commit")
        if work["closed"] is None or work["closed"]["evidence"]["outcome"] != "applied":
            raise StateError("trial acceptance requires the applied closure")
        # Acceptance rechecks the gates as they stand now, not only
        # as they stood at the applied closure: a diagnosis hold
        # latched, a diagnosis outcome recorded, a ready decision
        # superseded or a non-passing latest handoff each refuse
        # acceptance, so an authoritative failure recorded after
        # application cannot be followed by successful completion.
        if work["diagnosis_hold"] or work["diagnosis_outcome"] is not None:
            raise StateError("trial acceptance is stopped while a content failure "
                             "awaits or follows diagnosis")
        if not work["ready_to_apply"]:
            raise StateError("trial acceptance requires the standing ready decision")
        handoff = work["validation_handoff"]
        if (handoff is None or handoff["evidence"]["failure_classification"] != "none"
                or not handoff["evidence"]["preflight_passed"]
                or any(item["exit_code"] != 0 for item in handoff["evidence"]["commands"])):
            raise StateError("trial acceptance requires a passing recorded validation handoff")
        work["accepted_commit"] = evidence["commit"]
        state["state"] = "accepted"
    state["journal"]["event_count"] += 1
    state["event_chain_digest"] = event["event_digest"]
    state["last_monotonic_ns"] = event["monotonic_ns"]


def control_confirm_trial_position(root: Path, path: Path, state: dict[str, Any], *,
                                   header_raw: bytes) -> None:
    """Confirm a replayed trial against the control record (layer 2).

    The replay itself (layer 1) has already proven that the journal is
    one unbroken execution history whose prefix equals the published
    state. This layer binds that history to the repository's control
    record: the genesis, the event position, the reservation counters
    and the closure must all agree with the record. The binding rests
    on the content and the confirmed position alone. The entry's
    physical field keeps the journal identity observed at genesis as
    a record; no read judges it, so a journal whose environment has
    changed, or whose file was replaced by a same-content copy, is
    accepted on the strength of the replay and this position. The
    protection against a rolled-back or replaced history is the
    record's own location outside every workspace, together with a
    missing record stopping normal operation.
    """
    _record_path, record = control_read_record(root)
    entry = record["executions"].get(state["run_id"])
    if entry is None:
        raise StateError(
            "trial execution is not registered in the execution control record")
    work = state["current_work"]
    reservations = work["reservations"]
    closed = trial_terminal(state)
    if (entry["approval_id"] != state["trial"]["approval_id"]
            or entry["state_path"] != str(path)
            or entry["journal_path"] != state["journal"]["path"]
            or entry["genesis_digest"] != state["genesis_digest"]
            or entry["genesis_header_digest"] != digest(header_raw)
            or entry["event_count"] != state["journal"]["event_count"]
            or entry["event_chain_digest"] != state["event_chain_digest"]
            or entry["initial_reservations"] != reservations["initial"]
            or entry["correction_reservations"] != reservations["correction"]
            or entry["accepted_commit"] != work["accepted_commit"]):
        raise StateError(
            "trial position disagrees with the execution control record; "
            "the record may have been rolled back or the journal replaced")
    reservation = record["reservations"].get(entry["approval_id"])
    if (reservation is None or reservation["run_id"] != state["run_id"]
            or reservation["state_path"] != str(path)
            or reservation["genesis_digest"] != state["genesis_digest"]
            or (reservation["closed"] and not closed)
            or (entry["closed"] and not closed)):
        raise StateError(
            "trial reservation disagrees with the execution control record")


def trial_registry_path(root: Path) -> Path:
    # The trial registry lives in the repository's execution control
    # record. This returns the record's lock stem: the path whose
    # sibling "<stem>.lock" file serializes every registry reader and
    # writer, so replacing the record keeps the same lock. An
    # unregistered repository stops here, as designed: normal operation
    # never creates the record implicitly.
    record_path, _record = control_read_record(root)
    return record_path.with_suffix("")


def control_refuse_prepared_migration(record: dict[str, Any]) -> None:
    """Refuse normal operations while a migration is only prepared.

    A migration writes its control record with the migration still at
    the prepared stage before the legacy history is imported and the
    target execution is registered. Until the migration completes,
    that record's reservations do not yet carry the consumption it
    exists to preserve, so every normal operation (a new reservation,
    an event recording, a reservation closure, a registry read that
    gates another start or a publication) must stop: the only
    operations allowed are the migration's own confirmation and
    resumption, which do not pass through here.
    """
    if any(item["stage"] == "prepared" for item in record["migrations"]):
        raise StateError(
            "an execution control migration is prepared but not completed; "
            "normal operations are refused until the migration completes")


def trial_read_registry(root: Path) -> dict[str, Any]:
    _path, record = control_read_record(root)
    control_refuse_prepared_migration(record)
    return {"schema_version": 1, "reservations": record["reservations"]}


def trial_legacy_registry_path(root: Path) -> Path:
    # Before the control record existed, the reservation registry sat
    # beside the current-execution index under the index's
    # repository-scoped name. The formal migration reads that file to
    # carry its history into the control record; nothing else reads
    # it, and no operation writes it any more.
    index = necessity_index(root)
    return index.with_name(index.stem + ".trial-reservations.json")


def trial_read_legacy_registry(root: Path) -> dict[str, Any]:
    path = trial_legacy_registry_path(root)
    if not path.exists():
        return {"schema_version": 1, "reservations": {}}
    registry = cloud_exact(cloud_json(necessity_private_read(path)),
                           {"schema_version", "reservations"},
                           "delegated-write trial legacy registry")
    if registry["schema_version"] != 1 or not isinstance(registry["reservations"], dict):
        raise StateError("delegated-write trial legacy registry is unsupported")
    for approval_id, entry in registry["reservations"].items():
        if not ID_RE.fullmatch(approval_id):
            raise StateError(
                "delegated-write trial legacy registry holds an invalid approval identity")
        cloud_exact(entry, TRIAL_REGISTRY_ENTRY_KEYS,
                    "delegated-write trial legacy reservation")
        if type(entry["closed"]) is not bool:
            raise StateError(
                "delegated-write trial legacy reservation closure must be boolean")
    return registry


def trial_terminal(state: dict[str, Any]) -> bool:
    """Whether a trial state records a terminal outcome.

    The state value itself only ever reads active or accepted, so a
    closure outcome is read from the recorded attempt closure:
    acceptance, a rejected closure and a scheme-redesign closure are
    the terminal outcomes. A scheme-redesign closure consumes the
    approval like any terminal outcome: the reservation closes with
    it and the trial leaves the current execution.
    """
    if state["state"] == "accepted":
        return True
    closed = state["current_work"]["closed"]
    return closed is not None and closed["evidence"]["outcome"] in {
        "rejected", "aborted_scheme_redesign"}


def trial_require_no_active_reservation(*, root: Path | None = None) -> None:
    root = repository_root() if root is None else root
    registry = trial_read_registry(root)
    if any(not entry["closed"] for entry in registry["reservations"].values()):
        raise StateError("a delegated-write trial remains active; no other execution may start")


def trial_clone_index_paths(identity: str, clone: dict[str, Any]) -> list[Path]:
    """One registered clone's possible current-execution indexes, in
    the two shapes necessity_index resolves for the local clone: a
    clone with an origin keeps its index in the account's shared
    state directory under its own clone identity, and a clone without
    one keeps it beside its Git common directory.

    Both shapes are returned regardless of the origin the record
    captured at registration: necessity_index resolves from the
    clone's live origin, and a clone registered without an origin
    that later gains the matching one keeps its recorded
    origin_full_name as None (re-running registration is a no-op for
    an already mapped clone), so its live index moves to the shared
    directory while the record still names the other shape. Checking
    only the recorded shape would read that live index as absence."""
    import pwd
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    shared = home / ".local/state/project-agent-workflow/current-executions" / (
        identity.removeprefix("sha256:") + ".json")
    beside = Path(clone["common_dir"]) / "project-agent-workflow-current-execution.json"
    return [shared, beside] if shared != beside else [shared]


def trial_require_no_active_execution_in_any_clone(record: dict[str, Any]) -> None:
    """Refuse a trial start while any registered clone holds an
    unfinished schema 8 execution.

    The current-execution index is per clone, so the local check in
    trial admission cannot see an execution another clone admitted,
    however long ago it started: the repository-wide rule that a
    trial excludes every other execution is judged against every
    clone the control record maps, under the same exclusion the
    local check applies (a schema 8 state that is not accepted).
    A clone with no index has no current execution. An index that
    is present but cannot be read, a pointer that does not bind
    its own clone, or a pointed state that cannot be read stops
    the start instead of reading as absence: a damaged or stale
    registration must not silently reopen the exclusion. At
    admission this runs under the record lock, which schema 8
    admission also holds from its final check through its index
    installation, so no admission of either form can interleave
    with the reading.
    """
    for identity, clone in sorted(record["clone_identities"].items()):
        for index in trial_clone_index_paths(identity, clone):
            if not index.exists() and not index.is_symlink():
                continue
            try:
                pointer = necessity_pointer_at(index, identity)
                previous = read_state(Path(pointer["state_path"]))
            except OSError as error:
                raise StateError(
                    "a registered clone's current execution cannot be read; "
                    "trial admission stops") from error
            if previous.get("schema_version") == NECESSITY_SCHEMA_VERSION \
                    and previous["state"] != "accepted":
                raise StateError(
                    "complete the current parent-direct execution before admitting a trial")


def trial_write_registry(root: Path, registry: dict[str, Any]) -> None:
    # Compatibility writer for the reservation view: the reservations
    # are written back into the control record, and the execution
    # entries' closure flags and the current-trial pointer are kept in
    # agreement with them.
    path, record = control_read_record(root)
    control_refuse_prepared_migration(record)
    reservations = registry["reservations"]
    for approval_id, entry in reservations.items():
        if not ID_RE.fullmatch(approval_id):
            raise StateError("delegated-write trial registry holds an invalid approval identity")
        cloud_exact(entry, TRIAL_REGISTRY_ENTRY_KEYS,
                    "delegated-write trial reservation")
        if type(entry["closed"]) is not bool:
            raise StateError("delegated-write trial reservation closure must be boolean")
    record["reservations"] = reservations
    for run_id, entry in record["executions"].items():
        reservation = reservations.get(entry["approval_id"])
        if reservation is not None and reservation["run_id"] == run_id:
            entry["closed"] = reservation["closed"]
    open_runs = [
        run_id for run_id, entry in record["executions"].items()
        if not entry["closed"]
    ]
    record["current_trial"] = open_runs[0] if len(open_runs) == 1 else None
    control_write_record(path, record)


def trial_reserve_approval(root: Path, approval_id: str, *, run_id: str, state_path: str,
                           genesis_digest: str, start_payload: bytes | None = None) -> None:
    path, record = control_read_record(root)
    control_refuse_prepared_migration(record)
    if run_id in record["executions"]:
        raise StateError("trial run identity is already registered; "
                         "execution records are never replaced")
    if approval_id in record["reservations"]:
        raise StateError("trial approval identity is already consumed; trial slots never reopen")
    if any(not entry["closed"] for entry in record["reservations"].values()):
        raise StateError("another delegated-write trial remains active")
    pending = None
    if start_payload is not None:
        # The start's fixed content is saved before the marker that
        # references it: an interruption after the reservation then
        # leaves a designated start-pending state whose completion
        # re-runs trial-init against the saved genesis, never an
        # unrecoverable half-registered execution.
        operation_id = "trial-start:" + run_id
        payload_digest = control_write_pending_payload(
            path, operation_id, start_payload)
        pending = {
            "operation_id": operation_id,
            "kind": "trial_start",
            "from_event_count": 0,
            "expected_event_count": 0,
            "expected_event_chain_digest": genesis_digest,
            "payload_digest": payload_digest,
        }
    record["reservations"][approval_id] = {"run_id": run_id, "state_path": state_path,
                                           "genesis_digest": genesis_digest, "closed": False}
    record["executions"][run_id] = {
        "schema_version": TRIAL_SCHEMA_VERSION,
        "approval_id": approval_id,
        "state_path": state_path,
        "journal_path": str(Path(state_path).with_name(
            Path(state_path).name + ".events.jsonl")),
        "genesis_digest": genesis_digest,
        "genesis_header_digest": None,
        "event_count": 0,
        "event_chain_digest": genesis_digest,
        "initial_reservations": 0,
        "correction_reservations": 0,
        "closed": False,
        "accepted_commit": None,
        "physical": None,
        "pending_operation": pending,
        "environment_history": [],
    }
    record["current_trial"] = run_id
    control_write_record(path, record)


def trial_close_reservation(root: Path, approval_id: str) -> None:
    path, record = control_read_record(root)
    control_refuse_prepared_migration(record)
    entry = record["reservations"].get(approval_id)
    if entry is None:
        raise StateError("trial reservation to close is missing")
    entry["closed"] = True
    execution = record["executions"].get(entry["run_id"])
    if execution is not None:
        execution["closed"] = True
    if record["current_trial"] == entry["run_id"]:
        record["current_trial"] = None
    control_write_record(path, record)


def control_confirm_trial_genesis(root: Path, state: dict[str, Any], *,
                                  header_raw: bytes, journal_info: os.stat_result) -> None:
    """Fix a fresh trial's genesis binding into the control record.

    Runs once, at the end of trial initialisation, after the journal
    and the published state exist. Until it runs, the execution entry
    carries no physical identity and every confirmed read stops.
    """
    path, record = control_read_record(root)
    entry = record["executions"].get(state["run_id"])
    if entry is None:
        raise StateError("trial execution is missing from the control record")
    if entry["physical"] is not None or entry["genesis_header_digest"] is not None:
        raise StateError("trial genesis is already confirmed in the control record")
    entry["genesis_header_digest"] = digest(header_raw)
    entry["physical"] = {
        "boot_id": current_boot_id(),
        "device": journal_info.st_dev,
        "inode": journal_info.st_ino,
    }
    entry["event_count"] = state["journal"]["event_count"]
    entry["event_chain_digest"] = state["event_chain_digest"]
    pending = entry["pending_operation"]
    entry["pending_operation"] = None
    control_write_record(path, record)
    if pending is not None:
        control_delete_pending_payload(path, pending["operation_id"])


def control_sync_execution(record: dict[str, Any], state: dict[str, Any]) -> dict[str, Any]:
    """Refresh one execution entry from a fully replayed trial state."""
    entry = record["executions"].get(state["run_id"])
    if entry is None:
        raise StateError("trial execution is missing from the control record")
    work = state["current_work"]
    entry["event_count"] = state["journal"]["event_count"]
    entry["event_chain_digest"] = state["event_chain_digest"]
    reservations = work["reservations"]
    entry["initial_reservations"] = reservations["initial"]
    entry["correction_reservations"] = reservations["correction"]
    entry["accepted_commit"] = work["accepted_commit"]
    entry["closed"] = trial_terminal(state)
    return entry


def control_close_terminal_reservation(record: dict[str, Any],
                                       state: dict[str, Any]) -> None:
    """Close a terminal trial's reservation inside the same commit.

    The reservation's closure is derived from the replayed state the
    commit is confirming — never from the request that happened to
    trigger it — and lands in the same record write as the confirmed
    position, so no separate closing write can be lost between the
    terminal event and the closure. The dedicated recovery operation
    remains only for interruptions left by the earlier two-write
    form.
    """
    if not trial_terminal(state):
        return
    reservation = record["reservations"].get(state["trial"]["approval_id"])
    if reservation is not None:
        reservation["closed"] = True
    if record["current_trial"] == state["run_id"]:
        record["current_trial"] = None


def control_accepted_run(root: Path, accepted_commit: str) -> str | None:
    """The run whose confirmed acceptance binds this commit, if any.

    The binding is read from the control record — the body's live
    execution and the archived history alike — never from a closed
    trial's state file, whose claim the record has not confirmed.
    """
    _path, record = control_read_record(root)
    matches = [run_id for run_id, entry in record["executions"].items()
               if entry["accepted_commit"] == accepted_commit]
    if len(matches) > 1:
        raise StateError(
            "more than one trial execution binds the accepted commit")
    return matches[0] if matches else None


def trial_prefix_matches_stored(prefix: dict[str, Any] | None,
                                stored: dict[str, Any]) -> bool:
    """Whether a replayed journal prefix matches the retained projection.

    The comparison is exact, with one bounded exception for the shape a
    projection published before the diagnosis receipt accumulation
    (Issue #268) took: that projection's current diagnosis reference
    carries no ``prior_receipt_digests``, while replaying its journal
    under the current fold adds the accumulated earlier receipts. The
    exception applies only when the stored reference lacks the key,
    the replayed reference carries a nonempty list of digests under
    it, and removing that one key from a copy of the replayed prefix
    makes the two projections identical as canonical bytes — so a
    stored value of any other shape, a difference anywhere else, and
    type differences the Python equality would hide all still refuse.
    The stored projection itself is never modified here: the state a
    successful read returns is the replayed one, accumulation
    included, so the consumed-receipt check keeps its full set and
    the next append publishes the current shape.
    """
    if prefix is None:
        return False
    if necessity_bytes(prefix) == necessity_bytes(stored):
        return True
    replayed = prefix["current_work"].get("diagnosis")
    retained = stored["current_work"].get("diagnosis")
    if not isinstance(replayed, dict) or not isinstance(retained, dict):
        return False
    if "prior_receipt_digests" in retained:
        return False
    accumulated = replayed.get("prior_receipt_digests")
    if not isinstance(accumulated, list) or not accumulated:
        return False
    try:
        for item in accumulated:
            require_digest(item, "trial diagnosis prior receipt")
    except StateError:
        return False
    adjusted = json.loads(json.dumps(prefix))
    del adjusted["current_work"]["diagnosis"]["prior_receipt_digests"]
    return necessity_bytes(adjusted) == necessity_bytes(stored)


def trial_publish(path: Path, state: dict[str, Any]) -> None:
    trial_projection(state)
    raw = necessity_bytes(state)
    if len(raw) > EXECUTION_STATE_MAX_BYTES:
        raise StateError("delegated-write trial projection exceeds its bound")
    atomic_write_private_bytes(path, raw, create_new=False)


def trial_read_state(path: Path, stored: dict[str, Any], *, root: Path | None = None,
                     pending_event_id: str | None = None,
                     published_may_be_missing: bool = False,
                     snapshot_event_count: int | None = None) -> tuple[dict[str, Any], str]:
    trial_projection(stored)
    journal_path = Path(stored["journal"]["path"])
    if (str(journal_path) != str(path.with_name(path.name + ".events.jsonl").absolute())
            or stored["journal"]["path_digest"] != digest(str(journal_path))):
        raise StateError("trial journal is relocated or unbound")
    reject_symlink_ancestors(journal_path, include_target=True)
    descriptor = os.open(journal_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or before.st_nlink != 1
                or stat.S_IMODE(before.st_mode) != 0o600):
            raise StateError("trial journal identity or permissions changed")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            first = handle.readline(NECESSITY_EVENT_MAX_BYTES + 1)
            if len(first) > NECESSITY_EVENT_MAX_BYTES or not first.endswith(b"\n"):
                raise StateError("trial journal header is truncated or oversized")
            header = cloud_exact(cloud_json(first), {"record_type", "genesis"}, "trial journal header")
            if header["record_type"] != "delegated_write_trial_journal" or necessity_bytes(header) != first:
                raise StateError("trial journal header is noncanonical")
            state = trial_projection(header["genesis"])
            if (state["journal"]["event_count"] != 0 or state["current_work"] != trial_initial_work()
                    or {k: state[k] for k in TRIAL_IDENTITY_KEYS} != {k: stored[k] for k in TRIAL_IDENTITY_KEYS}
                    or state["genesis_digest"] != canonical_digest(
                        {k: state[k] for k in TRIAL_IDENTITY_KEYS}
                        | {"store_id": state["journal"]["store_id"]})):
                raise StateError("trial journal genesis differs from its bound execution")
            published = stored["journal"]["event_count"]
            # The snapshot position is bounded by the journal this
            # read actually replays, not by the published count: an
            # append interrupted before publication leaves the
            # journal ahead of the published state, and a confirmed
            # position may sit in that ahead part. Reachability
            # during the replay below is what refuses a position
            # outside the journal.
            if snapshot_event_count is not None and (
                    not isinstance(snapshot_event_count, int)
                    or isinstance(snapshot_event_count, bool)
                    or snapshot_event_count < 0):
                raise StateError("trial journal snapshot position is outside the journal")
            snapshot = json.loads(json.dumps(state)) if snapshot_event_count == 0 else None
            prefix = json.loads(json.dumps(state)) if published == 0 else None
            record_directory = journal_path.with_name(journal_path.name + ".records")
            reject_symlink_ancestors(record_directory, include_target=True)
            if not record_directory.is_dir() or stat.S_IMODE(record_directory.stat().st_mode) != 0o700:
                raise StateError("trial event identity directory is unsafe")
            record_keys: set[str] = set()
            while True:
                raw = handle.readline(NECESSITY_EVENT_MAX_BYTES + 1)
                if not raw:
                    break
                if len(raw) > NECESSITY_EVENT_MAX_BYTES or not raw.endswith(b"\n"):
                    raise StateError("trial journal tail is truncated or oversized; preserve it")
                event = cloud_json(raw)
                if necessity_bytes(event) != raw:
                    raise StateError("trial journal event is noncanonical")
                key = digest(event.get("event_id", "")).removeprefix("sha256:") + ".json"
                if necessity_private_read(record_directory / key, NECESSITY_EVENT_MAX_BYTES) != raw:
                    raise StateError("trial event identity was replayed or replaced")
                record_keys.add(key)
                trial_fold(state, event)
                if state["journal"]["event_count"] == snapshot_event_count:
                    snapshot = json.loads(json.dumps(state))
                if state["journal"]["event_count"] == published:
                    prefix = json.loads(json.dumps(state))
            if not trial_prefix_matches_stored(prefix, stored):
                raise StateError("trial projection diverged from its retained journal prefix")
            extras = {item.name for item in record_directory.iterdir()} - record_keys
            if extras:
                # An append interrupted after creating its per-event
                # record file but before writing the journal line
                # leaves exactly that one file ahead of the journal.
                # Only the recovery replay may pass it, and only for
                # the operation the control record specifically
                # recorded as pending: the file must be that event,
                # canonical, and fold cleanly onto the replayed tip.
                # Ordinary reads keep refusing every extra file.
                pending_key = None if pending_event_id is None else (
                    digest(pending_event_id).removeprefix("sha256:") + ".json")
                if pending_key is None or extras != {pending_key}:
                    raise StateError("unpublished trial event reservation remains held")
                pending_raw = necessity_private_read(
                    record_directory / pending_key, NECESSITY_EVENT_MAX_BYTES)
                pending_event = cloud_json(pending_raw)
                if (not isinstance(pending_event, dict)
                        or necessity_bytes(pending_event) != pending_raw
                        or pending_event.get("event_id") != pending_event_id):
                    raise StateError("unpublished trial event reservation remains held")
                trial_fold(json.loads(json.dumps(state)), pending_event)
        after = os.fstat(descriptor)
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise StateError("trial journal changed while being read")
    finally:
        os.close(descriptor)
    if published_may_be_missing and not path.exists() and not path.is_symlink():
        # The pending-start completion replays the journal against
        # its genesis before the published state exists: an
        # interrupted start that wrote the journal header but never
        # the state file is exactly the state this read must verify,
        # and the caller recreates the file from the replayed state
        # once this read has bound it. Any other missing-file read
        # keeps the ordinary comparison below. The replay above has
        # already refused any divergence between the stored genesis
        # and the journal's retained prefix.
        pass
    elif necessity_private_read(path) != necessity_bytes(stored):
        raise StateError("trial projection changed while being read")
    if root is not None:
        control_confirm_trial_position(root, path, state, header_raw=first)
    if snapshot_event_count is not None:
        if snapshot is None:
            raise StateError("trial journal snapshot position was not reached")
        state = snapshot
    evidence_digest = canonical_digest({"genesis": state["genesis_digest"],
                                      "leaf": state["event_chain_digest"]})
    return state, evidence_digest


def trial_append(path: Path, state: dict[str, Any], event: dict[str, Any], *,
                 root: Path | None = None) -> dict[str, Any]:
    """Append one event on a single open journal handle (layer 3).

    The per-event record file is created first; an identical record
    file left by an interrupted append is resumed, a different one
    stops the operation. The journal is then opened once, its recorded
    content — the header, the event count and the chain tip — is
    verified on that handle against the control record's confirmed
    position, and the event is appended through the same handle, so
    no replacement can slip between the check and the write.
    """
    raw = necessity_bytes(event)
    if len(raw) > NECESSITY_EVENT_MAX_BYTES:
        raise StateError("trial individual event exceeds its bound")
    trial = json.loads(json.dumps(state))
    trial_fold(trial, event)
    if len(necessity_bytes(trial)) > EXECUTION_STATE_MAX_BYTES:
        raise StateError("trial current-work projection exceeds its per-record bound")
    journal = Path(state["journal"]["path"])
    records = journal.with_name(journal.name + ".records")
    index = records / (digest(event["event_id"]).removeprefix("sha256:") + ".json")
    if index.exists() or index.is_symlink():
        if necessity_private_read(index, NECESSITY_EVENT_MAX_BYTES) != raw:
            raise StateError("trial event identity is already consumed")
    else:
        atomic_write_private_bytes(index, raw, create_new=True)
    descriptor = os.open(journal, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        if root is not None:
            _record_path, record = control_read_record(root)
            entry = record["executions"].get(state["run_id"])
            if entry is None or entry["physical"] is None:
                raise StateError(
                    "trial genesis is not confirmed in the execution control record")
            content = b""
            while True:
                chunk = os.read(descriptor, 65536)
                if not chunk:
                    break
                content += chunk
                if len(content) > (state["journal"]["event_count"] + 2) \
                        * (NECESSITY_EVENT_MAX_BYTES + 1):
                    raise StateError("trial journal exceeds its recorded bound")
            lines = content.split(b"\n")
            if lines.pop() != b"" or len(lines) != state["journal"]["event_count"] + 1:
                raise StateError("trial journal length disagrees with its recorded position")
            if digest(lines[0] + b"\n") != entry["genesis_header_digest"]:
                raise StateError("trial journal header disagrees with the control record")
            if state["journal"]["event_count"] > 0:
                tip = cloud_json(lines[-1] + b"\n")
                if tip.get("event_digest") != state["event_chain_digest"]:
                    raise StateError("trial journal tip disagrees with its recorded position")
        os.lseek(descriptor, 0, os.SEEK_END)
        view = memoryview(raw)
        while view:
            written = os.write(descriptor, view)
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    trial_publish(path, trial)
    return trial


def trial_new_event(state: dict[str, Any], args: argparse.Namespace, kind: str,
                    target: str, evidence: dict[str, Any]) -> dict[str, Any]:
    event = {"schema_version": TRIAL_SCHEMA_VERSION,
             "sequence": state["journal"]["event_count"] + 1,
             "event_id": args.event_id, "event_type": kind, "target_digest": target,
             "evidence": evidence, "elapsed_seconds": getattr(args, "elapsed_seconds", 0.0),
             "monotonic_ns": max(time.monotonic_ns(), state["last_monotonic_ns"] + 1),
             "previous_event_digest": state["event_chain_digest"]}
    event["event_digest"] = canonical_digest(event)
    return event


def trial_ensure_records_directory(records: Path) -> None:
    """Create a trial's per-event record directory, or reuse the one an
    interrupted start left behind.

    A start interrupted after creating the directory but before
    opening the journal leaves exactly this directory behind, and its
    completion re-enters the same creation step. An existing directory
    is reused only when it is the directory itself (no symlink in the
    path or at the target), owned by the executing account, mode
    exactly 0700, and still empty: no event has been recorded yet, so
    any content is a stop rather than something to adopt.
    """
    if records.is_symlink():
        raise StateError("trial event identity directory is unsafe")
    if records.exists():
        if not records.is_dir():
            raise StateError("trial event identity directory is unsafe")
        reject_symlink_ancestors(records, include_target=True)
        info = records.lstat()
        if info.st_uid != os.getuid() \
                or stat.S_IMODE(info.st_mode) != 0o700:
            raise StateError("trial event identity directory is unsafe")
        if any(records.iterdir()):
            raise StateError(
                "trial event identity directory is not empty; the "
                "interrupted start cannot reuse it")
        return
    records.mkdir(mode=0o700)


def trial_complete_pending_start(args: argparse.Namespace, *, root: Path, path: Path,
                                 binding: dict, record_path: Path, record: dict) -> None:
    """Complete a trial start interrupted after its reservation.

    The start's genesis was fixed as the pending operation's payload
    before the reservation was recorded, so the interrupted start is a
    designated state with exactly one recovery: this re-run of
    trial-init. The saved genesis is verified against the freshly
    derived admission binding and the reservation, whichever of the
    journal and the published state the interruption never wrote is
    recreated from the saved genesis, and the ordinary genesis
    confirmation then fixes the position. No event is appended and
    the approval is never re-reserved.
    """
    entry = record["executions"][args.run_id]
    pending = entry["pending_operation"]
    reservation = record["reservations"].get(binding["approval_id"])
    if (reservation is None or reservation["run_id"] != args.run_id
            or reservation["state_path"] != str(path)
            or entry["approval_id"] != binding["approval_id"]
            or entry["state_path"] != str(path)):
        raise StateError("the pending trial start does not bind this trial")
    payload = control_read_pending_payload(record_path, pending)
    saved = cloud_json(payload)
    if not isinstance(saved, dict) or saved.get("schema_version") != TRIAL_SCHEMA_VERSION:
        raise StateError("the pending trial start payload is not a trial state")
    journal = path.with_name(path.name + ".events.jsonl")
    if (saved["run_id"] != args.run_id or saved["trial"] != binding
            or saved["genesis_digest"] != pending["expected_event_chain_digest"]
            or saved["genesis_digest"] != reservation["genesis_digest"]
            or saved["journal"]["path"] != str(journal)
            or saved["journal"]["event_count"] != 0):
        raise StateError("the pending trial start payload does not bind this trial")
    index_path = necessity_index(root)
    registry_path = trial_registry_path(root)
    with with_lock(registry_path) as registry_lock, with_lock(index_path) as index_lock, \
            with_lock(path) as state_lock:
        fcntl.flock(registry_lock.fileno(), fcntl.LOCK_EX)
        fcntl.flock(index_lock.fileno(), fcntl.LOCK_EX)
        fcntl.flock(state_lock.fileno(), fcntl.LOCK_EX)
        record_path, record = control_read_record(root)
        entry = record["executions"].get(args.run_id)
        if entry is None or entry["pending_operation"] != pending:
            raise StateError("the pending trial start changed during its completion")
        # The reservation predates this completion, so the cross-clone
        # schema 8 check runs here as well: an execution another clone
        # admitted before the reservation was recorded must not be
        # joined by the trial this completion installs.
        trial_require_no_active_execution_in_any_clone(record)
        if journal.exists() or journal.is_symlink():
            if journal.is_symlink() or not journal.is_file():
                raise StateError("the interrupted trial journal is not a regular file")
            if journal.lstat().st_size == 0:
                # A start interrupted after creating the journal file
                # but before writing its header leaves an empty file:
                # no genesis was ever published in it, so the header
                # is rebuilt from the saved genesis into that same
                # file, after the file itself and the retained record
                # directory are verified. A state file beside an empty
                # journal cannot come from this start (the state is
                # written only after the header), so its presence is a
                # stop rather than something to adopt.
                if path.exists() or path.is_symlink():
                    raise StateError(
                        "the trial state exists with an empty journal; "
                        "the interrupted start cannot be completed")
                reject_symlink_ancestors(journal, include_target=True)
                info = journal.lstat()
                if (not stat.S_ISREG(info.st_mode)
                        or info.st_uid != os.getuid() or info.st_nlink != 1
                        or stat.S_IMODE(info.st_mode) != 0o600):
                    raise StateError(
                        "the interrupted empty trial journal is unsafe")
                records = journal.with_name(journal.name + ".records")
                trial_ensure_records_directory(records)
                state = saved
                descriptor = os.open(
                    journal, os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
                try:
                    metadata = os.fstat(descriptor)
                    if (metadata.st_dev, metadata.st_ino) != (
                            info.st_dev, info.st_ino) \
                            or metadata.st_size != 0:
                        raise StateError(
                            "the interrupted empty trial journal changed "
                            "during its completion")
                    state["journal"].update(
                        {"device": metadata.st_dev, "inode": metadata.st_ino})
                    header_raw = necessity_bytes({
                        "record_type": "delegated_write_trial_journal",
                        "genesis": state})
                    if len(header_raw) > NECESSITY_EVENT_MAX_BYTES:
                        raise StateError(
                            "trial genesis exceeds its individual bound")
                    with os.fdopen(descriptor, "wb", closefd=False) as handle:
                        handle.write(header_raw)
                        handle.flush()
                        os.fsync(handle.fileno())
                finally:
                    os.close(descriptor)
                atomic_write_private_bytes(
                    path, necessity_bytes(state), create_new=True)
            else:
                with open(journal, "rb") as handle:
                    header_raw = handle.readline(NECESSITY_EVENT_MAX_BYTES + 1)
                header = cloud_json(header_raw)
                genesis = header.get("genesis") if isinstance(header, dict) else None
                if not isinstance(genesis, dict) \
                        or genesis.get("genesis_digest") != saved["genesis_digest"]:
                    raise StateError(
                        "the interrupted trial journal does not bind the pending start")
                if path.exists() or path.is_symlink():
                    stored = cloud_json(necessity_private_read(path))
                    state, _evidence = trial_read_state(path, stored)
                else:
                    state, _evidence = trial_read_state(
                        path, genesis, published_may_be_missing=True)
                    atomic_write_private_bytes(
                        path, necessity_bytes(state), create_new=True)
        else:
            if path.exists() or path.is_symlink():
                raise StateError(
                    "the trial state exists without its journal; the "
                    "interrupted start cannot be completed")
            state = saved
            reject_symlink_ancestors(journal, include_target=True)
            journal.parent.mkdir(parents=True, exist_ok=True)
            records = journal.with_name(journal.name + ".records")
            trial_ensure_records_directory(records)
            descriptor = os.open(
                journal, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
                | os.O_NOFOLLOW, 0o600)
            try:
                metadata = os.fstat(descriptor)
                state["journal"].update(
                    {"device": metadata.st_dev, "inode": metadata.st_ino})
                header_raw = necessity_bytes({
                    "record_type": "delegated_write_trial_journal",
                    "genesis": state})
                if len(header_raw) > NECESSITY_EVENT_MAX_BYTES:
                    raise StateError("trial genesis exceeds its individual bound")
                with os.fdopen(descriptor, "wb", closefd=False) as handle:
                    handle.write(header_raw)
                    handle.flush()
                    os.fsync(handle.fileno())
            finally:
                os.close(descriptor)
            atomic_write_private_bytes(
                path, necessity_bytes(state), create_new=True)
        control_confirm_trial_genesis(
            root, state, header_raw=header_raw, journal_info=os.stat(journal))


def trial_init(args: argparse.Namespace, *, root: Path | None = None) -> None:
    root = repository_root() if root is None else root
    if not ID_RE.fullmatch(args.run_id):
        raise StateError("invalid delegated-write trial run identity")
    policy = necessity_policy(args.execution_policy, args.execution_policy_commit, adopted=True,
                              root=root)
    if policy["value"]["policy_version"] != NECESSITY_POLICY_VERSION_2:
        raise StateError("delegated-write trial admission requires the adopted necessity-2 policy")
    necessity_verify_control(policy, root=root)
    index_path = necessity_index(root)
    match = TRIAL_ACCEPTANCE_PATH_RE.fullmatch(args.acceptance_record)
    if not match:
        raise StateError("trial acceptance record must live under docs/agent/delegated-write-trials/")
    if current_head(root) != args.source_head:
        raise StateError("trial admission requires the exact current source head")
    raw = git_output(root, "show", f"{args.source_head}:{args.acceptance_record}")
    if git_output(root, "show", f"{args.acceptance_publication_commit}:{args.acceptance_record}") != raw:
        raise StateError("trial acceptance record differs from its publication commit")
    require_predecessor_ancestry(args.acceptance_publication_commit, args.source_head, root=root)
    record = validate_trial_acceptance(cloud_json(raw))
    require_predecessor_ancestry(record["source_head"], args.source_head, root=root)
    if record["work_reference"]["issue_number"] != int(match.group(1)):
        raise StateError("trial acceptance record path and issue number differ")
    # The protected range comes from the adopted rules, not from the
    # record's declaration: the declared scope may only add protected
    # paths, and the admitted write scope may not touch the fixed
    # selector classification or the declared scope.
    for scope_path in record["write_scope"]:
        if (trial_authority_classified(scope_path)
                or scope_path in record["validation_authority"]["scope"]):
            raise StateError("trial write scope touches a validation-authority path; "
                             "route it to the parent")
    path = necessity_private_destination(str(Path(args.state).absolute()), "delegated-write trial state")
    binding = {
        "approval_id": record["trial_approval_id"],
        "acceptance_path": args.acceptance_record,
        "acceptance_record_digest": digest(raw),
        "acceptance_publication_commit": args.acceptance_publication_commit,
        "acceptance_source_head": record["source_head"],
        "invariant_digest": digest(record["invariant"]),
        "acceptance_condition_digest": digest(record["acceptance"]),
        "write_scope_digest": canonical_digest(record["write_scope"]),
        "validation_authority_rule_id": record["validation_authority"]["rule_id"],
        "validation_authority_scope_digest": record["validation_authority"]["scope_digest"],
        "validation_authority_floor_digest": trial_authority_fixed_scope_digest(),
        "validation_commands": record["validation"],
        "backend": record["backend"],
        "profile": record["profile"],
        "profile_config_digest": record["profile_config_digest"],
        "validation_route": record["validation_route"],
    }
    # A start interrupted after its reservation is a designated
    # pending state, and re-running trial-init with the same admission
    # is its only recovery: the saved genesis is verified against this
    # call's freshly derived binding and the files on disk, and the
    # start is completed without re-reserving the approval.
    record_path, control_record = control_read_record(root)
    existing_entry = control_record["executions"].get(args.run_id)
    if existing_entry is not None \
            and existing_entry["pending_operation"] is not None \
            and existing_entry["pending_operation"]["kind"] == "trial_start":
        trial_complete_pending_start(
            args, root=root, path=path, binding=binding,
            record_path=record_path, record=control_record)
        return
    # A start interrupted after its payload was fixed but before the
    # reservation marker was recorded leaves the payload retained with
    # no execution entry: the identical retry validates and reuses the
    # saved genesis (its random store identity included) instead of
    # generating a new start whose bytes could never match it.
    retained_start = control_retained_pending_payload(
        record_path, "trial-start:" + args.run_id)
    retained_state = None
    if retained_start is not None:
        saved_start = cloud_json(retained_start)
        journal_candidate = path.with_name(path.name + ".events.jsonl")
        if (not isinstance(saved_start, dict)
                or necessity_bytes(saved_start) != retained_start
                or saved_start.get("schema_version") != TRIAL_SCHEMA_VERSION
                or saved_start.get("run_id") != args.run_id
                or saved_start.get("state") != "active"
                or saved_start.get("work_reference") != record["work_reference"]
                or saved_start.get("source_head") != args.source_head
                or saved_start.get("implementation_mode") != "candidate"
                or saved_start.get("execution_policy") != policy
                or saved_start.get("trial") != binding
                or saved_start.get("current_work") != trial_initial_work()
                or saved_start.get("last_monotonic_ns") != 0
                or not isinstance(saved_start.get("journal"), dict)
                or saved_start["journal"].get("path") != str(journal_candidate)
                or saved_start["journal"].get("event_count") != 0
                or saved_start["journal"].get("device") != 0
                or saved_start["journal"].get("inode") != 0
                or saved_start.get("genesis_digest") != canonical_digest(
                    {k: saved_start[k] for k in TRIAL_IDENTITY_KEYS}
                    | {"store_id": saved_start["journal"]["store_id"]})
                or saved_start.get("event_chain_digest")
                != saved_start.get("genesis_digest")):
            raise StateError(
                "the retained trial start payload does not bind this trial start")
        retained_state = saved_start
    trial_require_no_active_reservation(root=root)
    if index_path.exists():
        pointer = necessity_pointer(root)
        previous = read_state(Path(pointer["state_path"]))
        if previous.get("schema_version") == NECESSITY_SCHEMA_VERSION and previous["state"] != "accepted":
            raise StateError("complete the current parent-direct execution before admitting a trial")
    trial_require_no_active_execution_in_any_clone(control_record)
    state = {"schema_version": TRIAL_SCHEMA_VERSION, "run_id": args.run_id, "state": "active",
             "work_reference": record["work_reference"], "source_head": args.source_head,
             "implementation_mode": "candidate", "execution_policy": policy, "trial": binding,
             "current_work": trial_initial_work(),
             "genesis_digest": "", "event_chain_digest": "", "last_monotonic_ns": 0}
    journal = path.with_name(path.name + ".events.jsonl")
    state["journal"] = {"path": str(journal), "path_digest": digest(str(journal)),
                        "store_id": digest(secrets.token_hex(32)), "device": 0, "inode": 0,
                        "event_count": 0}
    state["genesis_digest"] = canonical_digest({k: state[k] for k in TRIAL_IDENTITY_KEYS}
                                               | {"store_id": state["journal"]["store_id"]})
    state["event_chain_digest"] = state["genesis_digest"]
    if retained_state is not None:
        state = retained_state
    trial_projection(state)
    if len(necessity_bytes({"record_type": "delegated_write_trial_journal", "genesis": state})) \
            > NECESSITY_EVENT_MAX_BYTES:
        raise StateError("trial genesis exceeds its individual bound")
    registry_path = trial_registry_path(root)
    control_require_directory(control_directory())
    with with_lock(registry_path) as registry_lock, with_lock(index_path) as index_lock, \
            with_lock(path) as state_lock:
        fcntl.flock(registry_lock.fileno(), fcntl.LOCK_EX)
        fcntl.flock(index_lock.fileno(), fcntl.LOCK_EX)
        fcntl.flock(state_lock.fileno(), fcntl.LOCK_EX)
        # Admission is serialized with parent-direct admission through
        # the shared index lock: re-check both registries under it, so
        # a concurrent schema 8 init and trial-init cannot both pass.
        trial_require_no_active_reservation(root=root)
        if index_path.exists():
            pointer = necessity_pointer(root)
            previous = read_state(Path(pointer["state_path"]))
            if previous.get("schema_version") == NECESSITY_SCHEMA_VERSION \
                    and previous["state"] != "accepted":
                raise StateError("complete the current parent-direct execution before admitting a trial")
        _current_path, current_record = control_read_record(root)
        trial_require_no_active_execution_in_any_clone(current_record)
        if path.exists() or path.is_symlink() or journal.exists() or journal.is_symlink():
            raise StateError("delegated-write trial destination already exists")
        trial_reserve_approval(root, binding["approval_id"], run_id=args.run_id,
                               state_path=str(path), genesis_digest=state["genesis_digest"],
                               start_payload=necessity_bytes(state))
        reject_symlink_ancestors(journal, include_target=True)
        journal.parent.mkdir(parents=True, exist_ok=True)
        records = journal.with_name(journal.name + ".records")
        records.mkdir(mode=0o700)
        descriptor = os.open(journal, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
                             | os.O_NOFOLLOW, 0o600)
        try:
            metadata = os.fstat(descriptor)
            state["journal"].update({"device": metadata.st_dev, "inode": metadata.st_ino})
            raw_header = necessity_bytes({"record_type": "delegated_write_trial_journal",
                                          "genesis": state})
            if len(raw_header) > NECESSITY_EVENT_MAX_BYTES:
                raise StateError("trial genesis exceeds its individual bound")
            with os.fdopen(descriptor, "wb", closefd=False) as handle:
                handle.write(raw_header)
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            os.close(descriptor)
        atomic_write_private_bytes(path, necessity_bytes(state), create_new=True)
        control_confirm_trial_genesis(root, state, header_raw=raw_header,
                                      journal_info=metadata)


def trial_diagnosis_basis_digest(work: dict[str, Any]) -> str:
    """The basis receipt a trial diagnosis chains from, as the folded
    work records it: the recorded diagnosis's receipt when one exists,
    otherwise the recorded parent review's receipt, otherwise the
    empty string. Dispatch, preparation and recording all derive the
    basis from this one definition, so the value a diagnosis packet
    binds is the value the recording checks it against."""
    if work["diagnosis"] is not None:
        return work["diagnosis"]["evidence"]["receipt_digest"]
    if work["review"] is not None:
        return work["review"]["evidence"]["receipt_digest"]
    return ""


def validate_trial_review_receipt(value: Any, state: dict[str, Any]) -> dict[str, Any]:
    """Validate the actual trial review receipt the parent read from
    disk: it must bind this trial, the current candidate and the
    reviewer session, and its packet digest must cover those bindings,
    mirroring the schema 8 review receipt's self-consistency rules.
    A receipt whose packet carries the diagnosis binding must in
    addition name the diagnosis purpose, the exact failed handoff the
    trial's diagnosis hold is latched on, and the basis receipt the
    diagnosis chained from, each as the folded state records them."""
    if isinstance(value, dict) and set(value) == TRIAL_DIAGNOSIS_RECEIPT_KEYS:
        receipt = cloud_exact(value, TRIAL_DIAGNOSIS_RECEIPT_KEYS,
                              "trial diagnosis review receipt")
        packet_keys = TRIAL_DIAGNOSIS_PACKET_KEYS
    else:
        receipt = cloud_exact(value, TRIAL_REVIEW_RECEIPT_KEYS, "trial review receipt")
        packet_keys = TRIAL_REVIEW_PACKET_KEYS
    if type(receipt["schema_version"]) is not int or receipt["schema_version"] != 1:
        raise StateError("trial review receipt schema is unsupported")
    candidate = state["current_work"]["candidate"]
    if candidate is None:
        raise StateError("trial review requires a received candidate")
    for field in ("run_id", "approval_id", "attempt_id"):
        if not isinstance(receipt[field], str) or not ID_RE.fullmatch(receipt[field]):
            raise StateError("trial review receipt identity is invalid")
    if (receipt["run_id"] != state["run_id"]
            or receipt["approval_id"] != state["trial"]["approval_id"]):
        raise StateError("trial review receipt does not bind this trial")
    if (receipt["attempt_id"] != candidate["attempt_id"]
            or receipt["candidate_diff_digest"] != candidate["diff_digest"]):
        raise StateError("trial review receipt does not bind the current candidate")
    for field in ("reviewer_session_digest", "packet_digest", "inheritance_evidence_digest"):
        require_digest(receipt[field], field)
    if type(receipt["inherited_turns"]) is not int or receipt["inherited_turns"] != 0:
        raise StateError("trial review requires observed turn-zero inheritance")
    if packet_keys is TRIAL_DIAGNOSIS_PACKET_KEYS:
        if receipt["purpose"] != "diagnosis":
            raise StateError("trial diagnosis receipt does not bind the diagnosis purpose")
        require_digest(receipt["failed_handoff_digest"], "trial diagnosis failed handoff")
        require_digest(receipt["basis_receipt_digest"], "trial diagnosis basis receipt",
                       allow_empty=True)
        work = state["current_work"]
        handoff = work["validation_handoff"]
        if handoff is None or receipt["failed_handoff_digest"] != handoff["event_digest"]:
            raise StateError(
                "trial diagnosis receipt does not bind the recorded failing handoff")
        if receipt["basis_receipt_digest"] != trial_diagnosis_basis_digest(work):
            raise StateError(
                "trial diagnosis receipt does not bind the diagnosis basis receipt")
    packet = {key: receipt[key] for key in packet_keys}
    if canonical_digest(packet) != receipt["packet_digest"]:
        raise StateError("trial review packet digest mismatch")
    return receipt


def validate_trial_handoff_attestation(value: Any, state: dict[str, Any]) -> dict[str, Any]:
    """Validate the actual VPS handoff attestation the parent read
    from the approved route: it must bind this trial and the current
    candidate, and carry the runner identity and the recorded command
    results the event evidence claims. A digest-shaped string alone
    proves nothing; the attestation document itself is read and its
    canonical digest must equal the digest the evidence records."""
    attestation = cloud_exact(value, TRIAL_HANDOFF_ATTESTATION_KEYS,
                              "trial handoff attestation")
    if type(attestation["schema_version"]) is not int or attestation["schema_version"] != 1:
        raise StateError("trial handoff attestation schema is unsupported")
    candidate = state["current_work"]["candidate"]
    if candidate is None:
        raise StateError("trial handoff requires a received candidate")
    for field in ("run_id", "approval_id", "handoff_id"):
        if not isinstance(attestation[field], str) or not ID_RE.fullmatch(attestation[field]):
            raise StateError("trial handoff attestation identity is invalid")
    if (attestation["run_id"] != state["run_id"]
            or attestation["approval_id"] != state["trial"]["approval_id"]):
        raise StateError("trial handoff attestation does not bind this trial")
    if attestation["candidate_diff_digest"] != candidate["diff_digest"]:
        raise StateError("trial handoff attestation does not bind the current candidate")
    if attestation["base_head"] != state["source_head"]:
        raise StateError("trial handoff attestation base differs from the trial source head")
    cloud_text(attestation["runner"], "trial handoff attestation runner", 400)
    if type(attestation["preflight_passed"]) is not bool:
        raise StateError("trial handoff attestation preflight result must be boolean")
    commands = attestation["commands"]
    if not isinstance(commands, list) or (not commands and attestation["preflight_passed"]):
        raise StateError("trial handoff attestation must record its validation commands")
    for command in commands:
        cloud_exact(command, TRIAL_HANDOFF_COMMAND_KEYS, "trial handoff attestation command")
        cloud_text(command["command"], "trial handoff attestation command", 1000)
        if type(command["exit_code"]) is not int:
            raise StateError("trial handoff attestation exit code must be an integer")
        require_digest(command["output_digest"], "trial handoff attestation command output")
    if attestation["failure_classification"] not in {"none", "content", "environment"}:
        raise StateError("trial handoff attestation failure classification is unsupported")
    return attestation


def trial_operation(args: argparse.Namespace, *, root: Path | None = None) -> None:
    root = repository_root() if root is None else root
    path = necessity_private_destination(str(Path(args.state).absolute()), "delegated-write trial state")
    stored = cloud_json(necessity_private_read(path))
    if not isinstance(stored, dict) or stored.get("schema_version") != TRIAL_SCHEMA_VERSION:
        raise StateError("trial operation requires a schema 9 trial state")
    with with_lock(trial_registry_path(root)) as registry_lock, with_lock(path) as lock:
        fcntl.flock(registry_lock.fileno(), fcntl.LOCK_EX)
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        record_path, record = control_read_record(root)
        control_refuse_prepared_migration(record)
        entry = record["executions"].get(stored["run_id"])
        if entry is None:
            raise StateError(
                "trial execution is not registered in the execution control record")
        pending = entry["pending_operation"]
        resume_event = None
        retained_payload = None
        if pending is None and getattr(args, "event_id", None):
            # The payload is fixed before its marker, so an append
            # interrupted in that interval leaves the payload retained
            # with no marker: the identical retry reuses the retained
            # event below instead of generating a new one whose
            # monotonic value could never match the retained bytes.
            retained_payload = control_retained_pending_payload(
                record_path, args.event_id)
        if pending is not None and pending["kind"] == "trial_start":
            raise StateError(
                "the trial start is still pending; complete it by "
                "re-running trial-init with the same admission")
        if pending is None:
            state, _evidence = trial_read_state(path, stored, root=root)
        else:
            # A previous append was interrupted between fixing the
            # operation in the control record and confirming it. The
            # confirmed read refuses that lag by design, so resolve the
            # pending operation against the layer 1 replay first. The
            # replay may carry the pending operation's own record
            # file, created before the journal line it never reached.
            state, _evidence = trial_read_state(
                path, stored, pending_event_id=pending["operation_id"])
        if state["execution_policy"]["repository_digest"] != necessity_common_identity(root):
            raise StateError("trial state belongs to a different repository")
        if args.run_id != state["run_id"]:
            raise StateError("trial run identity mismatch")
        if pending is not None:
            # Only the pending operation itself may proceed, and only
            # as the operation the record fixed: the saved payload is
            # the operation's verified content, and a request naming
            # the same operation with different content is refused
            # rather than resolved against the new request.
            if args.event_id != pending["operation_id"] \
                    or args.event_type != pending["kind"]:
                raise StateError(
                    "a different operation is requested while a trial "
                    "append is pending; only the pending operation "
                    "itself may be retried")
            payload = control_read_pending_payload(record_path, pending)
            saved_event = cloud_json(payload)
            if (not isinstance(saved_event, dict)
                    or saved_event.get("event_id") != pending["operation_id"]
                    or saved_event.get("event_type") != pending["kind"]
                    or saved_event.get("sequence")
                    != pending["from_event_count"] + 1):
                raise StateError(
                    "the pending operation payload does not bind the "
                    "pending operation")
            # The retry must carry the pending operation's own
            # content, whether or not its append already landed: a
            # request with different evidence or a different target
            # digest is refused here, before either resolution branch,
            # so a landed append is never confirmed against content
            # the journal does not carry.
            request_evidence = cloud_json(necessity_private_read(
                necessity_private_destination(
                    str(Path(args.evidence_file).absolute()),
                    "trial event evidence")))
            if request_evidence != saved_event.get("evidence") \
                    or (getattr(args, "target_digest", "") or "") \
                    != saved_event.get("target_digest"):
                raise StateError(
                    "the retried operation carries different content "
                    "from the pending operation")
            landed = (
                state["journal"]["event_count"] == pending["expected_event_count"]
                and state["event_chain_digest"]
                == pending["expected_event_chain_digest"])
            if landed:
                # The append already landed; the saved payload must be
                # the very event the journal carries, which its
                # retained per-event record file proves.
                journal = Path(state["journal"]["path"])
                index = journal.with_name(journal.name + ".records") / (
                    digest(pending["operation_id"]).removeprefix("sha256:") + ".json")
                if not index.is_file() or index.is_symlink() \
                        or necessity_private_read(
                            index, NECESSITY_EVENT_MAX_BYTES) != payload:
                    raise StateError(
                        "the landed trial event does not match the "
                        "pending operation payload")
                entry = control_sync_execution(record, state)
                entry["pending_operation"] = None
                control_close_terminal_reservation(record, state)
                control_write_record(record_path, record)
                control_delete_pending_payload(
                    record_path, pending["operation_id"])
                return
            elif state["journal"]["event_count"] == pending["from_event_count"]:
                if saved_event.get("previous_event_digest") \
                        != state["event_chain_digest"]:
                    raise StateError(
                        "the pending operation payload does not continue "
                        "the trial journal")
                resume_event = saved_event
                # The pending marker stays in the control record
                # until the resumed append below has landed and the
                # entry has been synced: it is the only designation
                # under which the retained record file may be read,
                # so clearing it here would make any later failure
                # (an unreadable evidence file, an interruption)
                # unrecoverable. The append path re-records the same
                # pending operation before it writes, and clears the
                # marker only after the sync.
                # The pending operation's record file still sits ahead
                # of the journal until the resumed append below lands
                # it, so the confirmed re-read permits that one file
                # for the operation being resolved here.
                state, _evidence = trial_read_state(
                    path, stored, root=root,
                    pending_event_id=pending["operation_id"])
            else:
                raise StateError(
                    "trial control record holds an unresolved interrupted operation")
        evidence_path = necessity_private_destination(
            str(Path(args.evidence_file).absolute()), "trial event evidence")
        evidence = cloud_json(necessity_private_read(evidence_path))
        if not isinstance(evidence, dict):
            raise StateError("trial event evidence must be an object")
        if args.event_type == "candidate_received":
            # The parent derives the candidate's changed paths from Git;
            # before recording them, bind them to the committed acceptance
            # record: every path must sit inside the admitted write scope
            # and none may touch the validation-authority range. That
            # range is the fixed selector classification the adopted
            # rules define, and the record's declared scope, which may
            # only add paths.
            raw = git_output(root, "show",
                             f"{state['source_head']}:{state['trial']['acceptance_path']}")
            if digest(raw) != state["trial"]["acceptance_record_digest"]:
                raise StateError("trial acceptance record differs from its bound bytes")
            record = validate_trial_acceptance(cloud_json(raw))
            paths = evidence.get("paths")
            if not isinstance(paths, list) or not set(paths) <= set(record["write_scope"]):
                raise StateError("candidate changes a path outside the admitted write scope")
            if any(trial_authority_classified(item)
                   or item in record["validation_authority"]["scope"] for item in paths):
                raise StateError("candidate changes a validation-authority path; route it to the parent")
        if args.event_type == "validation_handoff_recorded":
            # The parent records a handoff only from the actual
            # attestation the approved VPS route issued: the document
            # is read from a parent-held file outside the repository,
            # it must bind this trial and the current candidate, and
            # every result the event evidence reports must equal the
            # attested result, whose canonical digest is the digest
            # the evidence records. Declared runner text and a
            # digest-shaped string alone record nothing.
            attestation_file = getattr(args, "handoff_attestation", None)
            if not attestation_file:
                raise StateError("trial validation handoff requires the actual "
                                 "approved-route attestation")
            attestation = validate_trial_handoff_attestation(
                read_bounded_json(Path(attestation_file), "trial handoff attestation",
                                  outside_repository=True), state)
            if (evidence.get("handoff_id") != attestation["handoff_id"]
                    or evidence.get("runner") != attestation["runner"]
                    or evidence.get("diff_digest") != attestation["candidate_diff_digest"]
                    or evidence.get("base_head") != attestation["base_head"]
                    or evidence.get("preflight_passed") != attestation["preflight_passed"]
                    or evidence.get("commands") != attestation["commands"]
                    or evidence.get("failure_classification")
                    != attestation["failure_classification"]
                    or evidence.get("attestation_digest") != canonical_digest(attestation)):
                raise StateError("trial handoff evidence disagrees with the actual "
                                 "approved-route attestation")
        if args.event_type == "parent_review":
            # Like the schema 8 review command, the parent reads the
            # actual review artifacts instead of trusting declared
            # digests: the receipt must bind this trial and the current
            # candidate, the resource manifest's digest is computed
            # from the file itself, its turn-zero observation must
            # carry the receipt's packet, and the finding severities
            # are derived from the manifest-bound transcript verdict.
            receipt_file = getattr(args, "review_receipt", None)
            manifest_file = getattr(args, "review_resource_manifest", None)
            if not receipt_file or not manifest_file:
                raise StateError("trial parent review requires the actual review receipt "
                                 "and resource manifest")
            receipt = validate_trial_review_receipt(
                read_bounded_json(Path(receipt_file), "trial review receipt",
                                  outside_repository=True), state)
            if "purpose" in receipt:
                raise StateError("trial parent review requires the plain review receipt; "
                                 "a diagnosis-bound receipt records no parent review")
            manifest = Path(manifest_file)
            manifest_digest = review_route_manifest_digest(manifest)
            review_turn_zero_from_manifest(manifest, receipt["reviewer_session_digest"],
                                           receipt["packet_digest"],
                                           receipt["inheritance_evidence_digest"])
            findings = list(review_verdict_from_manifest(
                manifest, receipt["reviewer_session_digest"]))
            if (review_route_manifest_digest(manifest) != manifest_digest
                    or evidence.get("receipt_digest") != canonical_digest(receipt)
                    or evidence.get("manifest_digest") != manifest_digest
                    or evidence.get("finding_severities") != findings):
                raise StateError("trial review evidence disagrees with the actual receipt, "
                                 "manifest or verdict")
        if args.event_type == "failure_diagnosis":
            # The parent records a diagnosis only from the actual
            # artifacts of a fresh independent review run after the
            # content failure, exactly as for a parent review: the
            # receipt and the resource manifest are read from
            # parent-held files outside the repository, the receipt
            # must bind this trial and the failed candidate, the
            # manifest's turn-zero observation must carry the
            # receipt's packet, and the receipt digest the event
            # evidence claims must be the receipt document's own
            # canonical digest. The receipt's packet must also bind
            # the diagnosis purpose, the failed handoff and the basis
            # receipt, and the event evidence must reproduce the
            # handoff and basis digests the packet binds, so an
            # ordinary review receipt collected before the failure —
            # or the pre-failure parent review's own receipt —
            # releases nothing: the fold also refuses a receipt digest
            # equal to the recorded parent review's or an earlier
            # diagnosis's, and verifies the basis digest the evidence
            # carries against the folded basis.
            receipt_file = getattr(args, "review_receipt", None)
            manifest_file = getattr(args, "review_resource_manifest", None)
            if not receipt_file or not manifest_file:
                raise StateError("trial failure diagnosis requires the actual independent "
                                 "review receipt and resource manifest")
            receipt = validate_trial_review_receipt(
                read_bounded_json(Path(receipt_file), "trial diagnosis review receipt",
                                  outside_repository=True), state)
            if "purpose" not in receipt:
                raise StateError("trial failure diagnosis requires a receipt whose packet "
                                 "binds the diagnosis purpose and the failed handoff; "
                                 "an ordinary review receipt records no diagnosis")
            manifest = Path(manifest_file)
            manifest_digest = review_route_manifest_digest(manifest)
            review_turn_zero_from_manifest(manifest, receipt["reviewer_session_digest"],
                                           receipt["packet_digest"],
                                           receipt["inheritance_evidence_digest"])
            if (review_route_manifest_digest(manifest) != manifest_digest
                    or evidence.get("receipt_digest") != canonical_digest(receipt)
                    or evidence.get("handoff_digest")
                    != receipt["failed_handoff_digest"]
                    or evidence.get("basis_receipt_digest")
                    != receipt["basis_receipt_digest"]):
                raise StateError("trial diagnosis evidence disagrees with the actual "
                                 "independent review receipt or manifest")
        if args.event_type == "implementation_accepted":
            # The parent independently verifies the accepted commit
            # against the reviewed candidate instead of trusting the
            # reported hash: the commit must exist, descend from the
            # admitted source HEAD, change exactly the candidate paths
            # and reproduce the candidate diff digest.
            candidate = state["current_work"]["candidate"]
            if candidate is None:
                raise StateError("trial acceptance needs a received candidate")
            commit = evidence.get("commit")
            if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
                raise StateError("trial acceptance commit is malformed")
            if git_output(root, "cat-file", "-t", commit).strip() != b"commit":
                raise StateError("trial acceptance commit does not exist")
            require_predecessor_ancestry(state["source_head"], commit, root=root)
            # Enumerate without rename coalescing: a rename reports
            # both its source deletion and its destination addition,
            # so a source outside the candidate paths cannot escape
            # the scope comparison by being renamed into one.
            changed = [
                item for item in git_output(
                    root, "diff", "--no-renames", "--name-only", "-z", state["source_head"], commit,
                ).decode("utf-8").split("\0") if item
            ]
            if sorted(changed) != sorted(candidate["paths"]):
                raise StateError("accepted commit paths differ from the candidate")
            committed = git_output(
                root, "diff", "--binary", "--full-index",
                state["source_head"], commit, "--", *candidate["paths"],
            )
            if digest(committed) != candidate["diff_digest"]:
                raise StateError("accepted commit differs from the reviewed candidate")
        if resume_event is not None:
            event = resume_event
        elif retained_payload is not None:
            saved_event = cloud_json(retained_payload)
            if (not isinstance(saved_event, dict)
                    or necessity_bytes(saved_event) != retained_payload
                    or saved_event.get("event_id") != args.event_id
                    or saved_event.get("event_type") != args.event_type
                    or saved_event.get("sequence")
                    != state["journal"]["event_count"] + 1
                    or saved_event.get("previous_event_digest")
                    != state["event_chain_digest"]
                    or saved_event.get("evidence") != evidence
                    or saved_event.get("target_digest")
                    != (getattr(args, "target_digest", "") or "")):
                raise StateError(
                    "a different payload is already fixed for this operation")
            event = saved_event
        else:
            event = trial_new_event(state, args, args.event_type,
                                    getattr(args, "target_digest", "") or "", evidence)
        record_path, record = control_read_record(root)
        entry = record["executions"].get(state["run_id"])
        if entry is None:
            raise StateError(
                "trial execution is not registered in the execution control record")
        preview = json.loads(json.dumps(state))
        trial_fold(preview, event)
        entry["pending_operation"] = {
            "operation_id": event["event_id"],
            "kind": event["event_type"],
            "from_event_count": state["journal"]["event_count"],
            "expected_event_count": state["journal"]["event_count"] + 1,
            "expected_event_chain_digest": preview["event_chain_digest"],
            "payload_digest": control_write_pending_payload(
                record_path, event["event_id"], necessity_bytes(event)),
        }
        control_write_record(record_path, record)
        folded = trial_append(path, state, event, root=root)
        record_path, record = control_read_record(root)
        entry = control_sync_execution(record, folded)
        entry["pending_operation"] = None
        control_close_terminal_reservation(record, folded)
        control_write_record(record_path, record)
        control_delete_pending_payload(record_path, event["event_id"])


def trial_recover_reservation(args: argparse.Namespace, *, root: Path | None = None) -> None:
    """Resume only the reservation closure of a trial whose terminal
    outcome is already recorded.

    Appends now close the reservation in the same record commit that
    confirms the terminal position, so this operation remains for
    interruptions left by the earlier two-write form, where recording
    acceptance (or a rejected closure) appended the event and closed
    the registry reservation as a separate step: an interruption
    between the two leaves an accepted state whose reservation still
    blocks every other start, and the fold refuses any further event
    on a closed trial. This operation re-binds the retained journal
    to the registry entry and closes the reservation alone: it
    appends no event and repeats no candidate or commit work, and it
    is idempotent once the entry is closed."""
    root = repository_root() if root is None else root
    path = necessity_private_destination(str(Path(args.state).absolute()), "delegated-write trial state")
    stored = cloud_json(necessity_private_read(path))
    if not isinstance(stored, dict) or stored.get("schema_version") != TRIAL_SCHEMA_VERSION:
        raise StateError("trial reservation recovery requires a schema 9 trial state")
    with with_lock(trial_registry_path(root)) as registry_lock, with_lock(path) as lock:
        fcntl.flock(registry_lock.fileno(), fcntl.LOCK_EX)
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        state, _evidence = trial_read_state(path, stored, root=root)
        if state["execution_policy"]["repository_digest"] != necessity_common_identity(root):
            raise StateError("trial state belongs to a different repository")
        if args.run_id != state["run_id"]:
            raise StateError("trial run identity mismatch")
        work = state["current_work"]
        accepted = state["state"] == "accepted" and work["accepted_commit"] is not None
        rejected = (work["closed"] is not None
                    and work["closed"]["evidence"]["outcome"] == "rejected")
        if not (accepted or rejected):
            raise StateError("trial has no recorded terminal outcome to close against")
        registry = trial_read_registry(root)
        entry = registry["reservations"].get(state["trial"]["approval_id"])
        if entry is None:
            raise StateError("trial reservation to close is missing")
        if (entry["run_id"] != state["run_id"] or entry["state_path"] != str(path)
                or entry["genesis_digest"] != state["genesis_digest"]):
            raise StateError("trial registry entry does not bind this trial state")
        already_closed = entry["closed"]
        if not already_closed:
            entry["closed"] = True
            trial_write_registry(root, registry)
        print(json.dumps({"schema_version": 1,
                          "record_type": "delegated_write_trial_reservation_recovery",
                          "run_id": state["run_id"],
                          "approval_id": state["trial"]["approval_id"],
                          "closed": True, "already_closed": already_closed},
                         sort_keys=True, separators=(",", ":")))


def control_new_record(root: Path, *, identity: str, host: str, repository_id: int,
                       full_name: str, basis: str, origin_observed: bool) -> dict:
    common = git_output(root, "rev-parse", "--git-common-dir").decode().strip()
    return {
        "schema_version": CONTROL_RECORD_SCHEMA_VERSION,
        "record_type": "execution-control",
        "repository_identity": identity,
        "repository_host": host,
        "repository_id": repository_id,
        "repository_full_name": full_name,
        "update_counter": 1,
        "registration": {"basis": basis, "at": utc_now_text(),
                         "origin_observed": origin_observed},
        "clone_identities": {
            necessity_common_identity(root): {
                "common_dir": str((root / common).resolve()),
                "origin_full_name": full_name if origin_observed else None,
            },
        },
        "reservations": {},
        "executions": {},
        "current_trial": None,
        "migrations": [],
        "history": {"units": 0, "tip_digest": None},
    }


def control_clone_mapping(root: Path, *, origin_observed: bool,
                          full_name: str) -> tuple[str, dict]:
    common = git_output(root, "rev-parse", "--git-common-dir").decode().strip()
    return necessity_common_identity(root), {
        "common_dir": str((root / common).resolve()),
        "origin_full_name": full_name if origin_observed else None,
    }


def control_reservation_carries(record_entry: dict[str, Any] | None,
                                legacy_entry: dict[str, Any]) -> bool:
    """Whether a control-record reservation carries a legacy entry.

    The binding — the run identity, the state path and the genesis —
    is fixed when the history is adopted and never changes afterwards,
    so it must agree exactly. The closure flag is not part of the
    binding: the legacy registry is never written again, so a trial
    the record has since confirmed closed legitimately stands closed
    in the record while its legacy entry still reads open. The
    reverse never holds: a closure the legacy registry records must
    stand closed in the record, or the record has lost a closure the
    history adopted. This mirrors the confirmed read, which likewise
    refuses a record reservation closed over a trial that is not
    terminal, never the other way around.
    """
    if record_entry is None:
        return False
    return (record_entry["run_id"] == legacy_entry["run_id"]
            and record_entry["state_path"] == legacy_entry["state_path"]
            and record_entry["genesis_digest"] == legacy_entry["genesis_digest"]
            and (record_entry["closed"] or not legacy_entry["closed"]))


def control_closed_only_legacy_refusal(scope: str) -> StateError:
    """The refusal for a legacy registry holding only closed trials.

    Closed legacy history is adopted only as part of a formal
    migration whose target is an unclosed trial; no path imports it
    on its own. A registry whose trials are all closed therefore
    leaves the clone outside the supported registration and
    migration range, whether a control record already exists or none
    exists yet — an absent record carries no reservations. The
    refusal names that unsupported state instead of directing the
    operator to a migration that cannot accept the history, and it
    asks for the evidence to be preserved for recovery assessment.
    """
    return StateError(
        "the legacy reservation registry holds only closed trial "
        f"history for {scope}, and no execution control record "
        "carries it; closed-only legacy history cannot be imported "
        "by any current path — formal migration requires an "
        "unclosed legacy trial. Preserve the legacy reservation "
        "registry, the execution states and the journals, and report "
        "the affected clone for recovery assessment")


def execution_control_init(args: argparse.Namespace) -> None:
    """The dedicated initial registration of a repository's control record.

    This is the only operation that creates a control record outside a
    formal migration. It binds the record to the repository identity
    the operator names (the GitHub host and numeric repository id),
    cross-checked against the clone's origin whenever the clone has
    one, and maps this clone into the record. Running it again for an
    already mapped clone is a no-op; running it from another clone of
    the same repository adds that clone's mapping. A clone whose
    legacy reservation registry holds only closed trials that no
    record carries is outside the supported registration and
    migration range: the registration refuses it without creating or
    modifying the record.
    """
    root = repository_root()
    host = args.repository_host.lower()
    full_name = args.repository_full_name
    if not REPOSITORY_FULL_NAME_RE.fullmatch(full_name):
        raise StateError("repository full name must be an owner/repository pair")
    identity = control_repository_identity(host, args.repository_id)
    binding = control_origin_binding(root)
    if binding is not None and binding != (host, full_name):
        raise StateError("the clone origin does not match the named repository")
    control_require_directory(control_directory())
    stem = control_record_stem(identity)
    record_file = stem.with_suffix(".json")
    with with_lock(stem) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        clone_id, mapping = control_clone_mapping(
            root, origin_observed=binding is not None, full_name=full_name)
        if record_file.exists():
            record = control_read_record_file(record_file)
            if (record["repository_identity"] != identity
                    or record["repository_host"] != host
                    or record["repository_id"] != args.repository_id
                    or record["repository_full_name"] != full_name):
                raise StateError(
                    "an execution control record with a different repository "
                    "binding already exists")
            # The legacy reservation registry beside this clone's
            # current-execution index is the only record of trials
            # this clone ran before the control record existed. The
            # fresh-record path below refuses to register over it;
            # adding this clone to an existing record needs the same
            # protection, because a later start consults the control
            # record alone: history left outside the record would let
            # a consumed approval be reserved again and would let
            # another execution start over an unclosed trial. History
            # the formal migration already carried into the record
            # passes: the comparison binds the reservation's identity,
            # not its closure flag, because the legacy registry is
            # never written again and a closure the record has since
            # confirmed cannot appear in it. Anything else stops the
            # registration and leaves the clone to the formal
            # migration, which adopts the history — unless the
            # registry holds only closed trials: the migration
            # requires an unclosed target, so that history has no
            # import path at all and the refusal names the
            # unsupported state instead of directing the clone to a
            # migration that cannot accept it.
            legacy = trial_read_legacy_registry(root)
            if any(not control_reservation_carries(
                    record["reservations"].get(approval_id), entry)
                   for approval_id, entry
                   in legacy["reservations"].items()):
                if all(entry["closed"]
                       for entry in legacy["reservations"].values()):
                    raise control_closed_only_legacy_refusal("this clone")
                raise StateError(
                    "the legacy reservation registry holds trial history "
                    "for this clone that the execution control record "
                    "does not carry; registering the clone would discard "
                    "it — use the formal migration")
            if clone_id in record["clone_identities"]:
                control_write_pointer(root, identity)
                print(json.dumps({
                    "schema_version": 1,
                    "record_type": "execution_control_registration",
                    "repository_identity": identity,
                    "record_path": str(record_file),
                    "clone_registered": False,
                    "already_registered": True,
                }, sort_keys=True, separators=(",", ":")))
                return
            record["clone_identities"][clone_id] = mapping
            control_write_record(record_file, record)
            control_write_pointer(root, identity)
            print(json.dumps({
                "schema_version": 1,
                "record_type": "execution_control_registration",
                "repository_identity": identity,
                "record_path": str(record_file),
                "clone_registered": True,
                "already_registered": False,
            }, sort_keys=True, separators=(",", ":")))
            return
        if control_find_record(root, for_registration=True) is not None:
            raise StateError(
                "this clone is already registered in another execution "
                "control record")
        # The legacy reservation registry beside the current-execution
        # index is the only record of trials run before the control
        # record existed. Registering a fresh empty record here would
        # discard that history: consumed approvals could be reserved
        # again and an unclosed trial would lose the reservation that
        # keeps other executions from starting. A repository with
        # legacy trial history enters the control record only through
        # the formal migration, which adopts the history — unless the
        # registry holds only closed trials: the migration requires
        # an unclosed target, so that history has no import path at
        # all and the refusal names the unsupported state instead of
        # directing the repository to a migration that cannot accept
        # it. An absent record carries no reservations, so the
        # closed-only exclusion applies here exactly as it does when
        # a record already exists.
        legacy = trial_read_legacy_registry(root)
        if legacy["reservations"]:
            if all(entry["closed"]
                   for entry in legacy["reservations"].values()):
                raise control_closed_only_legacy_refusal("this repository")
            raise StateError(
                "the legacy reservation registry holds trial history for "
                "this repository; initial registration would discard it — "
                "use the formal migration")
        record = control_new_record(
            root, identity=identity, host=host,
            repository_id=args.repository_id, full_name=full_name,
            basis=args.basis, origin_observed=binding is not None)
        control_write_record(record_file, record)
        control_write_pointer(root, identity)
        print(json.dumps({
            "schema_version": 1,
            "record_type": "execution_control_registration",
            "repository_identity": identity,
            "record_path": str(record_file),
            "clone_registered": True,
            "already_registered": False,
        }, sort_keys=True, separators=(",", ":")))


def migrate_restore_candidate(root: Path, state: dict[str, Any], worktree: Path,
                              diff_path: Path | None) -> dict:
    """Restore the frozen trial's candidate worktree and verify it.

    The clone-side registration and index survive a VM replacement;
    only the working directory is gone. Restoration recreates the
    directory and its .git file from the registration and rebuilds
    the working files: from the retained index when it survives,
    because it already carries the candidate staged and applying
    the saved candidate diff on top of it would fail; otherwise
    from the HEAD files with the saved candidate diff applied into
    a fresh index. Verification compares the worktree HEAD and the
    staged diff against the candidate the trial recorded.
    """
    candidate = state["current_work"]["candidate"]
    if candidate is None:
        raise StateError("migration candidate verification requires a received candidate")
    common = Path(git_output(root, "rev-parse", "--git-common-dir").decode().strip())
    if not common.is_absolute():
        common = (root / common).resolve()
    restored = False
    if not worktree.exists():
        admin = None
        worktrees_dir = common / "worktrees"
        if worktrees_dir.is_dir():
            for entry_dir in sorted(worktrees_dir.iterdir()):
                gitdir_file = entry_dir / "gitdir"
                if gitdir_file.is_file() and \
                        gitdir_file.read_text().strip() == str(worktree / ".git"):
                    admin = entry_dir
                    break
        if admin is None:
            raise StateError("candidate worktree registration is missing")
        if diff_path is None:
            raise StateError(
                "candidate worktree restoration requires the saved candidate diff")
        diff_bytes = diff_path.read_bytes()
        if digest(diff_bytes) != candidate["diff_digest"]:
            raise StateError("saved candidate diff differs from the recorded candidate")
        worktree.mkdir(parents=True)
        (worktree / ".git").write_text(f"gitdir: {admin}\n")
        if (admin / "index").is_file():
            git_output(worktree, "checkout-index", "-f", "-a")
        else:
            # Rebuild the index from HEAD and materialise its files;
            # the refresh records their stat information, without
            # which applying into the index refuses files it cannot
            # yet trust as matching.
            git_output(worktree, "read-tree", "HEAD")
            git_output(worktree, "checkout-index", "-f", "-a")
            git_output(worktree, "update-index", "--refresh")
            with tempfile.NamedTemporaryFile(
                    dir="/tmp", prefix="migration-candidate-", suffix=".diff",
                    delete=False) as handle:
                handle.write(diff_bytes)
                temporary = Path(handle.name)
            try:
                git_output(worktree, "apply", "--index", str(temporary))
            finally:
                temporary.unlink(missing_ok=True)
        restored = True
    head = git_output(worktree, "rev-parse", "HEAD").decode().strip()
    if head != state["source_head"]:
        raise StateError("candidate worktree head differs from the trial source head")
    staged = git_output(worktree, "diff", "--cached", "--binary", "--full-index")
    if digest(staged) != candidate["diff_digest"]:
        raise StateError(
            "candidate worktree staged diff differs from the recorded candidate")
    status = git_output(worktree, "status", "--porcelain").decode("utf-8")
    for line in status.splitlines():
        if len(line) < 2 or line[1] != " " or line.startswith("??"):
            raise StateError("candidate worktree holds unstaged or untracked changes")
    return {"worktree": str(worktree), "head": head,
            "diff_digest": candidate["diff_digest"], "restored": restored}


def execution_control_migrate(args: argparse.Namespace) -> None:
    """The formal migration of an existing unclosed trial.

    Registers the trial, created before the control record existed,
    into a new control record under the adopted controller. The
    migration is one explicit operation with a deterministic identity:
    it verifies the adopted control code, replays the journal with
    layer 1 alone, binds the operator's cross-check evidence, repairs
    the state folder permissions, restores and verifies the candidate
    worktree, and only then fixes the execution's confirmed position
    into the record. When the trial holds a received candidate, naming
    the candidate worktree and verifying the candidate are conditions
    of completion: omitting the worktree stops the migration at the
    prepared stage instead of completing it unverified. Re-running it
    after completion reports the completed migration, except that a
    migration completed without verifying a candidate already
    received at the position it confirmed — possible only under the
    earlier form — is not reported as completed until the worktree
    is named and that candidate verifies, which the re-run then
    records; a prepared migration resumes. Whether the completed
    migration still owes that verification is judged at its saved
    confirmed position, never from the trial's later state: a
    candidate received after that position is handled by the
    trial's ordinary verification path and is never written back
    into the migration record.
    """
    root = repository_root()
    path = necessity_private_destination(
        str(Path(args.state).absolute()), "delegated-write trial state")
    stored = cloud_json(necessity_private_read(path))
    if not isinstance(stored, dict) or stored.get("schema_version") != TRIAL_SCHEMA_VERSION:
        raise StateError("migration requires a schema 9 trial state")
    if stored["run_id"] != args.run_id:
        raise StateError("migration run identity mismatch")
    policy = necessity_policy(args.execution_policy, args.execution_policy_commit,
                              adopted=True, root=root)
    if policy["value"]["policy_version"] != NECESSITY_POLICY_VERSION_2:
        raise StateError("migration requires the adopted necessity-2 policy")
    if policy["value"]["controller_adoption_commit"] != args.controller_commit:
        raise StateError(
            "migration must run under the adopted controller it names")
    necessity_verify_control(policy, root=root)
    state, _evidence = trial_read_state(path, stored)
    if state["state"] != "active":
        raise StateError("migration target must be an unclosed trial")
    if state["execution_policy"]["repository_digest"] != necessity_common_identity(root):
        raise StateError("trial state belongs to a different repository")
    # The legacy reservation registry beside the current-execution
    # index is the only record of approvals consumed before the
    # control record existed. Its entry for the migration target must
    # bind this trial, and every other entry must be closed: an
    # unclosed one is another trial still in force, whose consumption
    # migration cannot adopt or drop.
    legacy = trial_read_legacy_registry(root)
    legacy_target = legacy["reservations"].get(state["trial"]["approval_id"])
    if legacy_target is not None and (
            legacy_target["run_id"] != args.run_id
            or legacy_target["state_path"] != str(path)
            or legacy_target["genesis_digest"] != state["genesis_digest"]
            or legacy_target["closed"]):
        raise StateError(
            "the legacy reservation registry does not bind the migration target")
    legacy_history = {
        approval_id: entry for approval_id, entry
        in legacy["reservations"].items()
        if approval_id != state["trial"]["approval_id"]}
    if any(not entry["closed"] for entry in legacy_history.values()):
        raise StateError(
            "the legacy reservation registry holds another unclosed trial; "
            "migration cannot adopt its unknown consumption")
    host = args.repository_host.lower()
    full_name = args.repository_full_name
    if not REPOSITORY_FULL_NAME_RE.fullmatch(full_name):
        raise StateError("repository full name must be an owner/repository pair")
    identity = control_repository_identity(host, args.repository_id)
    binding = control_origin_binding(root)
    if binding is not None and binding != (host, full_name):
        raise StateError("the clone origin does not match the named repository")
    cross = cloud_exact(
        cloud_json(necessity_private_read(Path(args.cross_check_file))),
        CONTROL_CROSS_CHECK_KEYS, "migration cross-check evidence")
    if (not isinstance(cross["clones_examined"], int)
            or isinstance(cross["clones_examined"], bool)
            or cross["clones_examined"] < 1
            or cross["duplicate_reservation_found"] is not False
            or cross["github_state_checked"] is not True
            or cross["review_residue_checked"] is not True
            or not isinstance(cross["unexamined"], list)
            or not all(isinstance(item, str) for item in cross["unexamined"])
            or not isinstance(cross["notes"], str)):
        raise StateError(
            "migration cross-check evidence does not establish the required checks")
    cross_digest = canonical_digest(cross)
    journal = Path(state["journal"]["path"])
    with open(journal, "rb") as handle:
        header_raw = handle.readline(NECESSITY_EVENT_MAX_BYTES + 1)
    genesis_header_digest = digest(header_raw)
    migration_id = "migration-" + canonical_digest({
        "repository_identity": identity,
        "run_id": args.run_id,
        "genesis_digest": state["genesis_digest"],
        "target": "execution-control-record-v1",
    }).removeprefix("sha256:")[:24]
    control_require_directory(control_directory())
    stem = control_record_stem(identity)
    record_file = stem.with_suffix(".json")
    with with_lock(stem) as lock, with_lock(path) as state_lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        fcntl.flock(state_lock.fileno(), fcntl.LOCK_EX)
        if record_file.exists():
            record = control_read_record_file(record_file)
            if (record["repository_identity"] != identity
                    or record["repository_host"] != host
                    or record["repository_id"] != args.repository_id
                    or record["repository_full_name"] != full_name):
                raise StateError(
                    "an execution control record with a different repository "
                    "binding already exists")
            clone_id, mapping = control_clone_mapping(
                root, origin_observed=binding is not None,
                full_name=full_name)
            if clone_id not in record["clone_identities"]:
                # The dedicated registration refuses a clone whose
                # legacy trial history the record does not carry, so
                # such a clone can enter an existing record only
                # through this migration. The migration maps the
                # clone in the same record write that prepares the
                # migration, and a prepared migration refuses every
                # normal operation until it completes, so the clone
                # is never observable as registered while its history
                # is still outside the record: the mapping takes
                # effect together with the history adopted here.
                record["clone_identities"][clone_id] = mapping
            migration = next(
                (item for item in record["migrations"]
                 if item["migration_id"] == migration_id), None)
            existing = record["executions"].get(args.run_id)
            if existing is not None:
                if migration is not None and migration["stage"] == "completed":
                    confirmed = migration["confirmed"]
                    if confirmed is None:
                        raise StateError(
                            "the completed migration records no confirmed "
                            "trial position")
                    migration_state, _evidence = trial_read_state(
                        path, stored,
                        snapshot_event_count=confirmed["event_count"])
                    if migration_state["event_chain_digest"] \
                            != confirmed["event_chain_digest"]:
                        raise StateError(
                            "the completed migration's confirmed trial "
                            "position does not match the trial journal")
                    if migration_state["current_work"]["candidate"] is not None \
                            and migration["candidate"] is None:
                        # A migration completed under the earlier form
                        # could leave unverified a candidate that had
                        # already been received when the migration
                        # completed: its record names no verified
                        # candidate even though the trial held one at
                        # the position the migration confirmed.
                        # Reporting it as completed would keep that
                        # candidate beyond verification forever, so
                        # the re-run must restore and verify the
                        # candidate as of that position now and record
                        # the result before the completed report is
                        # made. A candidate received only after that
                        # position is not the migration's to verify:
                        # it belongs to the trial's ordinary
                        # verification path, and the re-run leaves the
                        # migration record untouched for it.
                        if not args.candidate_worktree:
                            raise StateError(
                                "the completed migration did not verify "
                                "the candidate received by its confirmed "
                                "position; re-run with "
                                "--candidate-worktree so the candidate "
                                "is restored and verified")
                        migration["candidate"] = migrate_restore_candidate(
                            root, migration_state,
                            Path(args.candidate_worktree),
                            Path(args.candidate_diff)
                            if args.candidate_diff else None)
                        control_write_record(record_file, record)
                    control_write_pointer(root, identity)
                    print(json.dumps({
                        "schema_version": 1,
                        "record_type": "execution_control_migration",
                        "migration_id": migration_id,
                        "run_id": args.run_id,
                        "stage": "completed",
                        "already_migrated": True,
                    }, sort_keys=True, separators=(",", ":")))
                    return
                raise StateError(
                    "the execution is already registered without a prepared "
                    "migration")
            # The migration fixes the target as the record's current
            # trial when it completes. A normal start refuses to run
            # while another trial is unclosed, and migration is held
            # to the same rule: an existing record holding another
            # unclosed reservation, or naming another current trial,
            # stops the migration before anything is written, instead
            # of displacing the trial already in force. A reservation
            # already held for the target's own approval must bind
            # this trial, or completing would silently replace it.
            target_reservation = record["reservations"].get(
                state["trial"]["approval_id"])
            if target_reservation is not None and (
                    target_reservation["run_id"] != args.run_id
                    or target_reservation["state_path"] != str(path)
                    or target_reservation["genesis_digest"]
                    != state["genesis_digest"]):
                raise StateError(
                    "the control record already holds a different "
                    "reservation for the migration target's approval")
            if (any(not entry["closed"]
                    for approval_id, entry in record["reservations"].items()
                    if approval_id != state["trial"]["approval_id"])
                    or (record["current_trial"] is not None
                        and record["current_trial"] != args.run_id)):
                raise StateError(
                    "the control record already holds another unclosed "
                    "trial; migration cannot displace it")
            if migration is None:
                migration = {
                    "migration_id": migration_id, "stage": "prepared",
                    "run_id": args.run_id,
                    "approval_id": state["trial"]["approval_id"],
                    "basis": args.basis,
                    "controller_commit": args.controller_commit,
                    "started_at": utc_now_text(), "completed_at": None,
                    "cross_check_digest": cross_digest,
                    "permission_repairs": [], "candidate": None,
                    "confirmed": None,
                }
                record["migrations"].append(migration)
                control_write_record(record_file, record)
                control_write_pointer(root, identity)
        else:
            if control_find_record(root, for_registration=True) is not None:
                raise StateError(
                    "this clone is already registered in another execution "
                    "control record")
            record = control_new_record(
                root, identity=identity, host=host,
                repository_id=args.repository_id, full_name=full_name,
                basis="formal migration: " + args.basis,
                origin_observed=binding is not None)
            migration = {
                "migration_id": migration_id, "stage": "prepared",
                "run_id": args.run_id,
                "approval_id": state["trial"]["approval_id"],
                "basis": args.basis,
                "controller_commit": args.controller_commit,
                "started_at": utc_now_text(), "completed_at": None,
                "cross_check_digest": cross_digest,
                "permission_repairs": [], "candidate": None,
                "confirmed": None,
            }
            record["migrations"].append(migration)
            control_write_record(record_file, record)
            # The pointer is written with the prepared record, not
            # only at completion: a migration that stops midway leaves
            # a record normal operation must find and refuse against,
            # not a record it cannot see at all.
            control_write_pointer(root, identity)
        # Carry the legacy registry's closed history into the control
        # record before the migration completes: each consumed
        # approval keeps its reservation, and each closed trial keeps
        # a confirmed execution entry fixed by replaying its journal,
        # so its history stays readable and its approval stays
        # consumed. A history entry whose state is missing, does not
        # replay, or records no terminal outcome stops the migration
        # instead of being silently dropped.
        for approval_id, legacy_entry in legacy_history.items():
            existing_reservation = record["reservations"].get(approval_id)
            if existing_reservation is not None:
                if existing_reservation != legacy_entry:
                    raise StateError(
                        "the control record already holds a different "
                        "reservation for a legacy approval")
                continue
            if legacy_entry["run_id"] in record["executions"]:
                raise StateError(
                    "the control record already holds a different "
                    "execution for a legacy run identity")
            history_path = necessity_private_destination(
                legacy_entry["state_path"], "legacy trial state")
            history_stored = cloud_json(necessity_private_read(history_path))
            if not isinstance(history_stored, dict) \
                    or history_stored.get("schema_version") != TRIAL_SCHEMA_VERSION:
                raise StateError(
                    "legacy trial history requires a schema 9 trial state")
            history_state, _evidence = trial_read_state(
                history_path, history_stored)
            history_work = history_state["current_work"]
            if (history_state["run_id"] != legacy_entry["run_id"]
                    or history_state["genesis_digest"]
                    != legacy_entry["genesis_digest"]
                    or history_state["trial"]["approval_id"] != approval_id):
                raise StateError(
                    "legacy trial history does not bind its registry entry")
            if not trial_terminal(history_state):
                raise StateError(
                    "legacy trial history is closed in the registry but "
                    "its state records no terminal outcome")
            history_journal = Path(history_state["journal"]["path"])
            with open(history_journal, "rb") as handle:
                history_header_raw = handle.readline(
                    NECESSITY_EVENT_MAX_BYTES + 1)
            history_info = os.stat(history_journal)
            history_counts = history_work["reservations"]
            record["executions"][legacy_entry["run_id"]] = {
                "schema_version": TRIAL_SCHEMA_VERSION,
                "approval_id": approval_id,
                "state_path": legacy_entry["state_path"],
                "journal_path": str(history_journal),
                "genesis_digest": history_state["genesis_digest"],
                "genesis_header_digest": digest(history_header_raw),
                "event_count": history_state["journal"]["event_count"],
                "event_chain_digest": history_state["event_chain_digest"],
                "initial_reservations": history_counts["initial"],
                "correction_reservations": history_counts["correction"],
                "closed": True,
                "accepted_commit": history_work["accepted_commit"],
                "physical": {
                    "boot_id": current_boot_id(),
                    "device": history_info.st_dev,
                    "inode": history_info.st_ino,
                },
                "pending_operation": None,
                "environment_history": [],
            }
            record["reservations"][approval_id] = dict(legacy_entry)
        repaired = {item["path"] for item in migration["permission_repairs"]}
        for folder in (path.parent, path.parent / "evidence"):
            if not folder.exists() or str(folder) in repaired:
                continue
            info = folder.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise StateError("trial state folder is not a directory")
            if stat.S_IMODE(info.st_mode) != 0o700:
                os.chmod(folder, 0o700)
            after = folder.lstat()
            if stat.S_IMODE(after.st_mode) != 0o700:
                raise StateError("trial state folder permissions cannot be fixed")
            migration["permission_repairs"].append({
                "path": str(folder),
                "before_mode": oct(stat.S_IMODE(info.st_mode)),
                "after_mode": oct(stat.S_IMODE(after.st_mode)),
                "uid": after.st_uid, "device": after.st_dev,
                "inode": after.st_ino,
            })
        if state["current_work"]["candidate"] is not None \
                and not args.candidate_worktree:
            raise StateError(
                "migration requires --candidate-worktree when the trial "
                "holds a received candidate; the candidate must be "
                "restored and verified before the migration can complete")
        if args.candidate_worktree:
            migration["candidate"] = migrate_restore_candidate(
                root, state, Path(args.candidate_worktree),
                Path(args.candidate_diff) if args.candidate_diff else None)
        if state["current_work"]["candidate"] is not None \
                and migration["candidate"] is None:
            raise StateError(
                "migration cannot complete while the trial's received "
                "candidate is unverified")
        replayed, _evidence = trial_read_state(path, stored)
        if replayed != state:
            raise StateError("trial state changed during migration")
        work = state["current_work"]
        counts = work["reservations"]
        journal_info = os.stat(journal)
        record["executions"][args.run_id] = {
            "schema_version": TRIAL_SCHEMA_VERSION,
            "approval_id": state["trial"]["approval_id"],
            "state_path": str(path),
            "journal_path": str(journal),
            "genesis_digest": state["genesis_digest"],
            "genesis_header_digest": genesis_header_digest,
            "event_count": state["journal"]["event_count"],
            "event_chain_digest": state["event_chain_digest"],
            "initial_reservations": counts["initial"],
            "correction_reservations": counts["correction"],
            "closed": False,
            "accepted_commit": work["accepted_commit"],
            "physical": {
                "boot_id": current_boot_id(),
                "device": journal_info.st_dev,
                "inode": journal_info.st_ino,
            },
            "pending_operation": None,
            "environment_history": [],
        }
        record["reservations"][state["trial"]["approval_id"]] = {
            "run_id": args.run_id, "state_path": str(path),
            "genesis_digest": state["genesis_digest"], "closed": False,
        }
        record["current_trial"] = args.run_id
        migration["stage"] = "completed"
        migration["completed_at"] = utc_now_text()
        migration["confirmed"] = {
            "genesis_header_digest": genesis_header_digest,
            "event_count": state["journal"]["event_count"],
            "event_chain_digest": state["event_chain_digest"],
            "state_digest": digest(necessity_bytes(stored)),
            "journal_digest": file_digest(journal),
            "cross_check_digest": cross_digest,
        }
        control_write_record(record_file, record)
        control_write_pointer(root, identity)
    state_after, _evidence = trial_read_state(path, stored, root=root)
    if state_after["journal"]["event_count"] != state["journal"]["event_count"]:
        raise StateError("post-migration confirmed read disagrees with the migration")
    print(json.dumps({
        "schema_version": 1,
        "record_type": "execution_control_migration",
        "migration_id": migration_id,
        "run_id": args.run_id,
        "stage": "completed",
        "already_migrated": False,
        "event_count": state["journal"]["event_count"],
        "event_chain_digest": state["event_chain_digest"],
    }, sort_keys=True, separators=(",", ":")))


def necessity_dispatch(args: argparse.Namespace) -> bool:
    if args.command == "execution-control-init":
        execution_control_init(args)
        return True
    if args.command == "execution-control-migrate":
        sys.dont_write_bytecode = True
        os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
        sys.pycache_prefix = os.devnull
        os.environ["PYTHONPYCACHEPREFIX"] = os.devnull
        execution_control_migrate(args)
        return True
    if args.command == "trial-init":
        sys.dont_write_bytecode = True
        os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
        sys.pycache_prefix = os.devnull
        os.environ["PYTHONPYCACHEPREFIX"] = os.devnull
        trial_init(args)
        return True
    if args.command == "trial-record":
        sys.dont_write_bytecode = True
        os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
        sys.pycache_prefix = os.devnull
        os.environ["PYTHONPYCACHEPREFIX"] = os.devnull
        trial_operation(args)
        return True
    if args.command == "trial-close-reservation":
        sys.dont_write_bytecode = True
        os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
        sys.pycache_prefix = os.devnull
        os.environ["PYTHONPYCACHEPREFIX"] = os.devnull
        trial_recover_reservation(args)
        return True
    if args.command == "current-work":
        sys.dont_write_bytecode = True
        os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
        sys.pycache_prefix = os.devnull
        os.environ["PYTHONPYCACHEPREFIX"] = os.devnull
        necessity_current_work(args)
        return True
    if args.command in {"init", "prepare-parent-direct"}:
        policy_path = getattr(args, "execution_policy", None)
        root = repository_root()
        default = root / "docs/agent/delegation-policy.json"
        if not policy_path and default.exists():
            default_policy = necessity_policy("docs/agent/delegation-policy.json", None, adopted=False,
                                              root=root)
            if default_policy["value"]["owner_instruction"]:
                policy_path = "docs/agent/delegation-policy.json"
                args.execution_policy = policy_path
                args.execution_policy_commit = current_head(root)
        if policy_path:
            sys.dont_write_bytecode = True
            os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
            sys.pycache_prefix = os.devnull
            os.environ["PYTHONPYCACHEPREFIX"] = os.devnull
            if args.command == "prepare-parent-direct":
                if not ID_RE.fullmatch(args.run_id):
                    raise StateError("invalid prospective run identity")
                policy = necessity_policy(args.execution_policy, args.execution_policy_commit, adopted=True,
                                          root=root)
                necessity_verify_control(policy, root=root)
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
                necessity_task_binding(args.plan, "preparing prospective execution", root=root)
                if (getattr(args, "independent_work_evidence", None)
                        or getattr(args, "parent_timeout_evidence", None)) and not destinations[2].exists():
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
                necessity_init(converted, root=root)
                print(json.dumps({"schema_version": 2, "record_type": "parent_direct_execution_preparation",
                                  "ready": True, "run_id": args.run_id, "plan_path": args.plan,
                                  "execution_state": args.state, "reviewer_registry": args.reviewer_registry,
                                  "execution_policy_digest": policy["digest"], "legacy_epoch_created": False}, sort_keys=True))
                return True
            necessity_init(args, root=root)
            return True
        if (getattr(args, "independent_work_evidence", None) or getattr(args, "parent_timeout_evidence", None)):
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
    readonly = args.command in {"check", "review-route-packet"}
    lock_op = necessity_read_lock if readonly else with_lock
    root = repository_root()
    with lock_op(necessity_index(root)) as index_lock, lock_op(Path(state_path)) as lock:
        fcntl.flock(index_lock.fileno(), fcntl.LOCK_SH if args.command in {"check", "review-route-packet"} else fcntl.LOCK_EX)
        fcntl.flock(lock.fileno(), fcntl.LOCK_SH if args.command in {"check", "review-route-packet"} else fcntl.LOCK_EX)
        necessity_operation(args, read_state(Path(state_path)), root=root)
    return True

def core_parser() -> argparse.ArgumentParser:
    """Parse the subcommands the core serves directly.

    The core is the standalone necessity-state CLI since the wrapper
    retired (stage D-5R B5): it serves exactly the command set
    ``necessity_dispatch`` and ``necessity_operation`` implement, with
    the argument shapes the retired wrapper's parser defined, plus
    ``registry-init`` for the reviewer registry. Native review records
    its route checks and reviews through this entry point, and the
    semantic guard reads ``current-work`` from it.
    """
    root = argparse.ArgumentParser()
    sub = root.add_subparsers(dest="command", required=True)
    registry_init = sub.add_parser("registry-init")
    registry_init.add_argument("--output", required=True)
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
    record = sub.add_parser("record")
    record.add_argument("state")
    record.add_argument("--run-id", required=True)
    record.add_argument("--event-id", required=True)
    record.add_argument("--event-type", choices=sorted(NECESSITY_ALLOWED_EVENTS | {"authority_revalidated"}), required=True)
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
    probe = sub.add_parser("review-route-packet")
    probe.add_argument("state")
    probe.add_argument("--run-id", required=True)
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
    recover = sub.add_parser("recover-state")
    recover.add_argument("state")
    recover.add_argument("--run-id", required=True)
    route = sub.add_parser("review-route-check")
    route.add_argument("state")
    route.add_argument("--run-id", required=True)
    route.add_argument("--event-id", required=True)
    route.add_argument("--group-permit")
    route.add_argument("--group-state")
    route.add_argument("--probe-manifest", required=True)
    route.add_argument("--inheritance-evidence-digest", required=True)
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
    current_work = sub.add_parser("current-work")
    current_work.add_argument("--state")
    trial_init_parser = sub.add_parser("trial-init")
    trial_init_parser.add_argument("state")
    trial_init_parser.add_argument("--run-id", required=True)
    trial_init_parser.add_argument("--execution-policy", required=True)
    trial_init_parser.add_argument("--execution-policy-commit", required=True)
    trial_init_parser.add_argument("--acceptance-record", required=True)
    trial_init_parser.add_argument("--acceptance-publication-commit", required=True)
    trial_init_parser.add_argument("--source-head", required=True)
    trial_record_parser = sub.add_parser("trial-record")
    trial_record_parser.add_argument("state")
    trial_record_parser.add_argument("--run-id", required=True)
    trial_record_parser.add_argument("--event-id", required=True)
    trial_record_parser.add_argument("--event-type", choices=sorted(TRIAL_EVENT_TYPES), required=True)
    trial_record_parser.add_argument("--evidence-file", required=True)
    trial_record_parser.add_argument("--target-digest", default="")
    trial_record_parser.add_argument("--elapsed-seconds", type=float, default=0.0)
    trial_record_parser.add_argument("--review-receipt")
    trial_record_parser.add_argument("--review-resource-manifest")
    trial_record_parser.add_argument("--handoff-attestation")
    trial_close_parser = sub.add_parser("trial-close-reservation")
    trial_close_parser.add_argument("state")
    trial_close_parser.add_argument("--run-id", required=True)
    control_init_parser = sub.add_parser("execution-control-init")
    control_init_parser.add_argument("--repository-id", type=int, required=True)
    control_init_parser.add_argument("--repository-full-name", required=True)
    control_init_parser.add_argument("--repository-host", default="github.com")
    control_init_parser.add_argument("--basis", required=True)
    control_migrate_parser = sub.add_parser("execution-control-migrate")
    control_migrate_parser.add_argument("state")
    control_migrate_parser.add_argument("--run-id", required=True)
    control_migrate_parser.add_argument("--execution-policy", required=True)
    control_migrate_parser.add_argument("--execution-policy-commit", required=True)
    control_migrate_parser.add_argument("--controller-commit", required=True)
    control_migrate_parser.add_argument("--repository-id", type=int, required=True)
    control_migrate_parser.add_argument("--repository-full-name", required=True)
    control_migrate_parser.add_argument("--repository-host", default="github.com")
    control_migrate_parser.add_argument("--basis", required=True)
    control_migrate_parser.add_argument("--cross-check-file", required=True)
    control_migrate_parser.add_argument("--candidate-worktree")
    control_migrate_parser.add_argument("--candidate-diff")
    return root


def main() -> int:
    args = core_parser().parse_args()
    try:
        if args.command == "registry-init":
            initialize_reviewer_registry(args)
        elif not necessity_dispatch(args):
            raise StateError("the execution state core serves only necessity states")
    except (OSError, UnicodeError, StateError) as exc:
        print(f"execution state core failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
