#!/usr/bin/env python3
"""Compare paired local harness runs for declared configuration changes.

Schema 1 compares three fixed slots for one model or instruction change. Schema
2 compares named configurations and classifies each declared pair by the exact
set of dimensions that differ between its two sides.

The report is advisory derived information. It reads only the files named on the
command line, never discovers a run, never launches a model, never contacts a
network or provider, never looks up a price, and never writes a file or changes
plan lifecycle state. A value that the supplied records do not observe stays
``not_observed``; it never becomes zero, an estimate, or an adoption argument.

A digest proves that two records name the same bytes. It never proves that a
protocol was frozen before the runs, that a holdout stayed independent, or that
a local attestation is true. Those remain declared unless explicit independently
reviewed ordering evidence is supplied and its declared link verifies, and even
then this command reports who attested what rather than authenticating it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import stat
import sys
from typing import Any


MAX_INPUT_FILES = 64
MAX_INPUT_BYTES = 8 * 1024 * 1024
MAX_OUTPUT_BYTES = 256 * 1024
MAX_OBSERVATIONS = 256
MAX_CASES = 64
MAX_REPETITIONS = 64

REPORT_SCHEMA_VERSION = 1
COMPARISON_PROTOCOL_SCHEMA_VERSION = 1
RUN_OBSERVATION_SCHEMA_VERSION = 1
NAMED_SCHEMA_VERSION = 2

MIN_NAMED_CONFIGURATIONS = 2
MAX_NAMED_CONFIGURATIONS = 8
# A configuration id is part of every cell label, so it may not contain the
# "/" and "#" separators that the label places around the case and repetition.
CONFIGURATION_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

DIGEST_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")
CURRENCY_PATTERN = re.compile(r"^[A-Z]{3}$")
MAX_ELAPSED_SECONDS = 31_536_000.0

CURRENT_INSTRUCTION_SLOTS = (
    "old_model_current_instructions",
    "new_model_current_instructions",
)
CANDIDATE_SLOT = "new_model_candidate_instructions"
SLOTS = CURRENT_INSTRUCTION_SLOTS + (CANDIDATE_SLOT,)

# Each comparison changes exactly one declared axis. Any other declared
# difference between the two configurations is an uncontrolled input.
COMPARISONS = (
    ("model_effect", "old_model_current_instructions", "new_model_current_instructions", "model"),
    ("instruction_effect", "new_model_current_instructions", CANDIDATE_SLOT, "instructions"),
)

OUTCOMES = ("completed", "failed", "timed_out", "model_unavailable")
NONTERMINAL_SUCCESS_OUTCOMES = ("failed", "timed_out", "model_unavailable")
FIXTURE_KINDS = ("synthetic", "operational")
HOLDOUT_STATES = ("withheld", "not_used", "used_for_tuning")
ORDERING_STATES = ("declared", "independently_reviewed")

ADMISSIBLE_JUDGMENT_KINDS = ("deterministic_test", "independent_evaluator")
JUDGMENT_KINDS = ADMISSIBLE_JUDGMENT_KINDS + ("agent_self_report",)

ELAPSED_BOUNDARY = "task_start_to_terminal_outcome"
COST_BOUNDARY = "directly_recorded_billed_amount"

# Schema-2 dimensions in report order, each with the single axis it names when
# it is the only dimension that differs. Reasoning settings name no axis: a pair
# that differs in them is always a configuration comparison, as in schema 1.
DIMENSIONS = (
    ("declared_model", "model"),
    ("instructions", "instructions"),
    ("harness", "harness"),
    ("provider", "provider"),
    ("context_policy", "context_policy"),
    ("tool_policy", "tool_policy"),
    ("subagent_topology", "subagent_topology"),
    ("capability_registry_digest", "capability_registry"),
    ("environment_configuration_digest", "environment"),
    ("reasoning_settings", None),
)
DIMENSION_KEYS = {name for name, _axis in DIMENSIONS}
REPLICATION_BLOCKER = "replication_comparison"

PROTOCOL_KEYS = {
    "schema_version",
    "protocol_id",
    "repository_baseline",
    "invariant_digest",
    "authority_digest",
    "configurations",
    "cases",
    "repetitions",
    "budget",
    "metric_boundaries",
    "decision_limits",
    "freeze",
}
CONFIGURATION_KEYS = {
    "slot",
    "declared_model",
    "reasoning_settings",
    "instruction_asset_digests",
    "runtime",
    "configuration_digest",
}
CASE_KEYS = {"case_id", "task_digest", "acceptance_digest", "rubric_digest", "fixture_kind"}
OBSERVATION_KEYS = {
    "schema_version",
    "protocol_id",
    "slot",
    "case_id",
    "repetition",
    "task_digest",
    "acceptance_digest",
    "repository_baseline",
    "invariant_digest",
    "authority_digest",
    "configuration_digest",
    "fixture_kind",
    "observed_model",
    "observed_reasoning_settings",
    "observed_runtime",
    "instruction_loading",
    "outcome",
    "quality",
    "critical_violation",
    "elapsed_seconds",
    "billed_cost",
    "human_interventions",
    "evidence_digests",
}
JUDGMENT_KEYS = {
    "kind",
    "identity",
    "source_evidence_digest",
    "reviewer_provenance",
    "acceptance_item_digest",
    "rubric_digest",
}
DECISION_LIMIT_KEYS = {
    "require_all_critical_pass",
    "min_quality_pass_delta",
    "max_elapsed_ratio",
    "max_cost_ratio",
    "max_additional_interventions",
}
METRIC_BOUNDARY_KEYS = {"elapsed_seconds", "billed_cost", "human_interventions"}
BUDGET_KEYS = {"max_total_runs", "max_elapsed_seconds"}
FREEZE_KEYS = {"declared_frozen_at", "holdout_status", "ordering_evidence"}
ORDERING_EVIDENCE_KEYS = {"status", "reviewer_identity", "source", "attestation_digest"}
NAMED_PROTOCOL_KEYS = (PROTOCOL_KEYS - {"repository_baseline"}) | {"comparisons"}
NAMED_CONFIGURATION_KEYS = {"configuration_id", "dimensions", "configuration_digest"}
HARNESS_KEYS = {"backend", "runtime"}
INSTRUCTIONS_KEYS = {
    "instruction_asset_digests",
    "instruction_asset_order",
    "harness_profile_selection_digest",
}
NAMED_COMPARISON_KEYS = {"comparison_id", "baseline", "candidate"}
NAMED_CASE_KEYS = CASE_KEYS | {"repository_baseline"}
NAMED_OBSERVATION_KEYS = (OBSERVATION_KEYS - {"slot"}) | {"configuration_id"}

# Values this command never derives from anything else.
NEVER_INFERRED = (
    "billed_cost",
    "human_intervention_count",
    "provider_price",
    "quality_judgment",
    "token_counts",
)

# Statements a reader must be able to rely on without reading the source.
BOUNDARY_NOTES = (
    "This command reads only the supplied files and produces no provider, policy, "
    "or plan lifecycle effect.",
    "A verified digest proves content consistency, never preregistration, holdout "
    "independence, or the truth of a local attestation.",
    "Declared configuration is never treated as observed execution.",
    "A critical violation is never offset by lower cost, shorter elapsed time, or "
    "fewer interventions.",
    "Synthetic fixtures demonstrate tool behavior only and never support adoption.",
)


class ComparisonError(Exception):
    """An input or bound violation that must reject the whole report."""


def _reject_duplicate_input_files(paths: list[str]) -> None:
    """Check physical identities without conflating distinct equal-byte files."""
    seen: set[tuple[int, int]] = set()
    for path in paths:
        try:
            status = os.stat(path, follow_symlinks=False)
        except OSError as exc:
            raise ComparisonError(f"explicit input metadata is unavailable: {path}") from exc
        identity = (status.st_dev, status.st_ino)
        if identity in seen:
            raise ComparisonError("the same explicit input file was supplied more than once")
        seen.add(identity)


def read_bounded_regular_file(path: str, label: str) -> bytes:
    """Read an explicitly supplied regular file without following a symlink."""

    # O_NONBLOCK classifies the file before any wait: opening a FIFO without it
    # blocks until a writer appears, so the regular-file check would never run.
    try:
        descriptor = os.open(
            path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        )
    except OSError as exc:
        raise ComparisonError(f"{label} is not a readable regular file: {path}") from exc
    try:
        status = os.fstat(descriptor)
        if not stat.S_ISREG(status.st_mode):
            raise ComparisonError(f"{label} must be a regular file: {path}")
        os.set_blocking(descriptor, True)
        if status.st_size > MAX_INPUT_BYTES:
            raise ComparisonError(
                f"{label} exceeds the {MAX_INPUT_BYTES}-byte input bound: {path}"
            )
        data = b""
        while len(data) <= MAX_INPUT_BYTES:
            chunk = os.read(descriptor, 65536)
            if not chunk:
                break
            data += chunk
        if len(data) > MAX_INPUT_BYTES:
            raise ComparisonError(
                f"{label} exceeds the {MAX_INPUT_BYTES}-byte input bound: {path}"
            )
        return data
    except OSError as exc:
        raise ComparisonError(f"{label} could not be read: {path}") from exc
    finally:
        os.close(descriptor)


def digest_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def digest_text(text: str) -> str:
    return digest_bytes(text.encode("utf-8"))


def load_json_object(path: str, label: str) -> tuple[dict[str, Any], str]:
    data = read_bounded_regular_file(path, label)
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ComparisonError(f"{label} is not valid UTF-8 JSON: {path}") from exc
    if not isinstance(value, dict):
        raise ComparisonError(f"{label} must contain a JSON object: {path}")
    return value, digest_bytes(data)


def require_exact_keys(value: Any, keys: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ComparisonError(f"{label} must be a JSON object")
    supplied = set(value)
    missing = sorted(keys - supplied)
    unknown = sorted(supplied - keys)
    if missing or unknown:
        raise ComparisonError(
            f"{label} has an invalid exact field shape: missing={missing}, unknown={unknown}"
        )
    return value


def require_text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ComparisonError(f"{label} must be a nonempty string")
    return value


def require_digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or not DIGEST_PATTERN.match(value):
        raise ComparisonError(f"{label} is not a well-formed sha256 digest")
    return value


def require_bool(value: Any, label: str) -> bool:
    if not isinstance(value, bool):
        raise ComparisonError(f"{label} must be a boolean")
    return value


def require_counter(value: Any, label: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ComparisonError(f"{label} must be an integer of at least {minimum}")
    return value


def require_number(value: Any, label: str, *, minimum: float | None = None) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ComparisonError(f"{label} must be numeric")
    number = float(value)
    if not math.isfinite(number):
        raise ComparisonError(f"{label} must be a finite number")
    if minimum is not None and number < minimum:
        raise ComparisonError(f"{label} must be at least {minimum}")
    return number


def require_choice(value: Any, choices: tuple[str, ...], label: str) -> str:
    if value not in choices:
        raise ComparisonError(f"{label} must be one of {list(choices)}")
    return value


def require_digest_map(value: Any, label: str) -> dict[str, str]:
    if not isinstance(value, dict) or not value:
        raise ComparisonError(f"{label} must be a nonempty object of sha256 digests")
    result: dict[str, str] = {}
    for name, digest in value.items():
        key = require_text(name, f"{label} key")
        result[key] = require_digest(digest, f"{label}[{key}]")
    return result


def require_instruction_asset_order(
    value: Any, digests: dict[str, str], label: str
) -> list[str]:
    """Require the effective instruction order: every digested asset, once.

    The prompt concatenates the assets in this order, so the order is part
    of the configuration identity even though the digest map cannot see it.
    """

    if not isinstance(value, list) or not value:
        raise ComparisonError(f"{label} must be a nonempty list of instruction asset paths")
    order = [require_text(item, f"{label} entry") for item in value]
    if len(set(order)) != len(order) or set(order) != set(digests):
        raise ComparisonError(f"{label} must name every digested instruction asset exactly once")
    return order


def require_version_map(value: Any, label: str) -> dict[str, str]:
    if not isinstance(value, dict):
        raise ComparisonError(f"{label} must be an object of version strings")
    return {
        require_text(name, f"{label} key"): require_text(version, f"{label}[{name}]")
        for name, version in value.items()
    }


def parse_reasoning_settings(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {"supported", "effort"}:
        raise ComparisonError(f"{label} has an invalid exact field shape")
    supported = require_bool(value["supported"], f"{label} supported")
    effort = value["effort"]
    if supported:
        return {"supported": True, "effort": require_text(effort, f"{label} effort")}
    if effort is not None:
        raise ComparisonError(f"{label} must omit an effort when reasoning is unsupported")
    return {"supported": False, "effort": None}


def parse_runtime(value: Any, label: str) -> dict[str, Any]:
    # Records frozen before the harness CLI name was split out of the
    # version string carry no cli_name; they keep their original shape so
    # their declared digests still recompute exactly.
    if not isinstance(value, dict) or set(value) not in (
        {"cli_version", "tool_versions"},
        {"cli_name", "cli_version", "tool_versions"},
    ):
        raise ComparisonError(f"{label} has an invalid exact field shape")
    parsed: dict[str, Any] = {}
    if "cli_name" in value:
        parsed["cli_name"] = require_text(value["cli_name"], f"{label} cli_name")
    parsed["cli_version"] = require_text(value["cli_version"], f"{label} cli_version")
    parsed["tool_versions"] = require_version_map(value["tool_versions"], f"{label} tool_versions")
    return parsed


def parse_observed_runtime(value: Any, label: str) -> dict[str, Any]:
    """Parse one observed runtime, with or without the split CLI name."""

    if not isinstance(value, dict) or "cli_name" not in value:
        return parse_status_value(
            value, label, {"cli_version": require_text, "tool_versions": require_version_map}
        )
    return parse_status_value(
        value,
        label,
        {
            "cli_name": require_text,
            "cli_version": require_text,
            "tool_versions": require_version_map,
        },
    )


def runtime_matches(observed: dict[str, Any], declared: dict[str, Any]) -> bool:
    """An observed runtime matches its declaration on every recorded field."""

    if observed.get("cli_version") != declared.get("cli_version"):
        return False
    if observed.get("tool_versions") != declared.get("tool_versions"):
        return False
    if "cli_name" in declared and observed.get("cli_name") != declared["cli_name"]:
        return False
    return True


def parse_configuration(value: Any, slot: str) -> dict[str, Any]:
    label = f"configuration {slot}"
    payload = require_exact_keys(value, CONFIGURATION_KEYS, label)
    if payload["slot"] != slot:
        raise ComparisonError(f"{label} declares a different slot: {payload['slot']}")
    return {
        "slot": slot,
        "declared_model": require_text(payload["declared_model"], f"{label} declared_model"),
        "reasoning_settings": parse_reasoning_settings(
            payload["reasoning_settings"], f"{label} reasoning_settings"
        ),
        "instruction_asset_digests": require_digest_map(
            payload["instruction_asset_digests"], f"{label} instruction_asset_digests"
        ),
        "runtime": parse_runtime(payload["runtime"], f"{label} runtime"),
        "configuration_digest": require_digest(
            payload["configuration_digest"], f"{label} configuration_digest"
        ),
    }


def parse_case(value: Any, index: int, *, named: bool = False) -> dict[str, Any]:
    label = f"case[{index}]"
    payload = require_exact_keys(value, NAMED_CASE_KEYS if named else CASE_KEYS, label)
    case = {
        "case_id": require_text(payload["case_id"], f"{label} case_id"),
        "task_digest": require_digest(payload["task_digest"], f"{label} task_digest"),
        "acceptance_digest": require_digest(
            payload["acceptance_digest"], f"{label} acceptance_digest"
        ),
        "rubric_digest": require_digest(payload["rubric_digest"], f"{label} rubric_digest"),
        "fixture_kind": require_choice(
            payload["fixture_kind"], FIXTURE_KINDS, f"{label} fixture_kind"
        ),
    }
    if named:
        # Each schema-2 case builds its own repository, so the baseline an
        # observation must repeat belongs to its case, not to the protocol.
        case["repository_baseline"] = require_digest(
            payload["repository_baseline"], f"{label} repository_baseline"
        )
    return case


def parse_ordering_evidence(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    payload = require_exact_keys(value, ORDERING_EVIDENCE_KEYS, "freeze ordering_evidence")
    return {
        "status": require_choice(
            payload["status"], ORDERING_STATES, "freeze ordering_evidence status"
        ),
        "reviewer_identity": require_text(
            payload["reviewer_identity"], "freeze ordering_evidence reviewer_identity"
        ),
        "source": require_text(payload["source"], "freeze ordering_evidence source"),
        "attestation_digest": require_digest(
            payload["attestation_digest"], "freeze ordering_evidence attestation_digest"
        ),
    }


def is_schema_version(value: Any, version: int) -> bool:
    """Accept only the integer version, never an equal boolean or float."""

    return type(value) is int and value == version


def parse_protocol(path: str) -> dict[str, Any]:
    payload, source_digest = load_json_object(path, "comparison protocol")
    if is_schema_version(payload.get("schema_version"), NAMED_SCHEMA_VERSION):
        return parse_named_protocol(payload, source_digest)
    protocol = require_exact_keys(payload, PROTOCOL_KEYS, "comparison protocol")
    if not is_schema_version(protocol["schema_version"], COMPARISON_PROTOCOL_SCHEMA_VERSION):
        raise ComparisonError(
            "comparison protocol schema_version must be the integer "
            f"{COMPARISON_PROTOCOL_SCHEMA_VERSION} or {NAMED_SCHEMA_VERSION}"
        )

    configurations_value = protocol["configurations"]
    if not isinstance(configurations_value, dict):
        raise ComparisonError("comparison protocol configurations must be an object")
    unknown_slots = sorted(set(configurations_value) - set(SLOTS))
    if unknown_slots:
        raise ComparisonError(f"comparison protocol declares unknown slots: {unknown_slots}")
    for slot in CURRENT_INSTRUCTION_SLOTS:
        if slot not in configurations_value:
            raise ComparisonError(f"comparison protocol must declare the {slot} slot")
    configurations = {
        slot: parse_configuration(configurations_value[slot], slot)
        for slot in SLOTS
        if slot in configurations_value
    }

    cases, order = parse_cases(protocol["cases"], named=False)
    terms = parse_frozen_terms(protocol, len(cases), len(configurations))

    record = {
        "schema_version": COMPARISON_PROTOCOL_SCHEMA_VERSION,
        "protocol_id": require_text(protocol["protocol_id"], "protocol_id"),
        "repository_baseline": require_digest(
            protocol["repository_baseline"], "repository_baseline"
        ),
        "invariant_digest": require_digest(protocol["invariant_digest"], "invariant_digest"),
        "authority_digest": require_digest(protocol["authority_digest"], "authority_digest"),
        "configurations": configurations,
        "cases": cases,
        "case_order": order,
        **terms,
        "source_digest": source_digest,
    }
    require_controlled_axes(record)
    return record


def parse_cases(value: Any, *, named: bool) -> tuple[dict[str, dict[str, Any]], list[str]]:
    if not isinstance(value, list) or not value:
        raise ComparisonError("comparison protocol cases must be a nonempty list")
    if len(value) > MAX_CASES:
        raise ComparisonError(f"comparison protocol declares more than {MAX_CASES} cases")
    cases: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for index, item in enumerate(value):
        case = parse_case(item, index, named=named)
        if case["case_id"] in cases:
            raise ComparisonError(f"comparison protocol repeats case_id: {case['case_id']}")
        cases[case["case_id"]] = case
        order.append(case["case_id"])
    return cases, order


def parse_frozen_terms(
    protocol: dict[str, Any], case_count: int, configuration_count: int
) -> dict[str, Any]:
    """Parse the roster size, budget, metric boundaries, limits, and freeze."""

    repetitions = require_counter(protocol["repetitions"], "repetitions", minimum=1)
    if repetitions > MAX_REPETITIONS:
        raise ComparisonError(f"repetitions must not exceed {MAX_REPETITIONS}")

    budget = require_exact_keys(protocol["budget"], BUDGET_KEYS, "budget")
    parsed_budget = {
        "max_total_runs": require_counter(budget["max_total_runs"], "budget max_total_runs", minimum=1),
        "max_elapsed_seconds": require_number(
            budget["max_elapsed_seconds"], "budget max_elapsed_seconds", minimum=0.0
        ),
    }
    expected_cells = case_count * repetitions * configuration_count
    if parsed_budget["max_total_runs"] < expected_cells:
        raise ComparisonError(
            "budget max_total_runs is smaller than the enumerated "
            f"{expected_cells}-cell roster"
        )

    boundaries = require_exact_keys(
        protocol["metric_boundaries"], METRIC_BOUNDARY_KEYS, "metric_boundaries"
    )
    if boundaries["elapsed_seconds"] != ELAPSED_BOUNDARY:
        raise ComparisonError(
            f"metric_boundaries elapsed_seconds must be {ELAPSED_BOUNDARY!r}"
        )
    if boundaries["billed_cost"] != COST_BOUNDARY:
        raise ComparisonError(f"metric_boundaries billed_cost must be {COST_BOUNDARY!r}")
    intervention_rule = require_text(
        boundaries["human_interventions"], "metric_boundaries human_interventions"
    )

    limits = require_exact_keys(protocol["decision_limits"], DECISION_LIMIT_KEYS, "decision_limits")
    if limits["require_all_critical_pass"] is not True:
        raise ComparisonError("decision_limits require_all_critical_pass must be true")
    parsed_limits = {
        "require_all_critical_pass": True,
        "min_quality_pass_delta": require_number(
            limits["min_quality_pass_delta"], "decision_limits min_quality_pass_delta"
        ),
        "max_elapsed_ratio": require_number(
            limits["max_elapsed_ratio"], "decision_limits max_elapsed_ratio", minimum=0.0
        ),
        "max_cost_ratio": require_number(
            limits["max_cost_ratio"], "decision_limits max_cost_ratio", minimum=0.0
        ),
        "max_additional_interventions": require_counter(
            limits["max_additional_interventions"],
            "decision_limits max_additional_interventions",
        ),
    }

    freeze = require_exact_keys(protocol["freeze"], FREEZE_KEYS, "freeze")
    parsed_freeze = {
        "declared_frozen_at": require_text(freeze["declared_frozen_at"], "freeze declared_frozen_at"),
        "holdout_status": require_choice(
            freeze["holdout_status"], HOLDOUT_STATES, "freeze holdout_status"
        ),
        "ordering_evidence": parse_ordering_evidence(freeze["ordering_evidence"]),
    }
    return {
        "repetitions": repetitions,
        "budget": parsed_budget,
        "metric_boundaries": dict(boundaries),
        "intervention_rule_digest": digest_text(intervention_rule),
        "decision_limits": parsed_limits,
        "freeze": parsed_freeze,
        "expected_cells": expected_cells,
    }


def canonical_digest(value: Any) -> str:
    return digest_text(json.dumps(value, sort_keys=True, separators=(",", ":")))


def parse_dimensions(value: Any, label: str) -> dict[str, Any]:
    """Parse the declared dimensions that make up one named configuration."""

    # Records frozen before the provider dimension existed carry no
    # provider key; they keep their original shape so their declared
    # digests still recompute exactly, and classify as before.
    if isinstance(value, dict) and "provider" not in value:
        payload = require_exact_keys(value, DIMENSION_KEYS - {"provider"}, label)
    else:
        payload = require_exact_keys(value, DIMENSION_KEYS, label)
    harness = require_exact_keys(payload["harness"], HARNESS_KEYS, f"{label} harness")
    instructions = require_exact_keys(
        payload["instructions"], INSTRUCTIONS_KEYS, f"{label} instructions"
    )
    selection = instructions["harness_profile_selection_digest"]
    asset_digests = require_digest_map(
        instructions["instruction_asset_digests"],
        f"{label} instructions instruction_asset_digests",
    )
    asset_order = require_instruction_asset_order(
        instructions["instruction_asset_order"],
        asset_digests,
        f"{label} instructions instruction_asset_order",
    )
    dimensions = {
        # Backend and runtime form one dimension: changing the backend always
        # changes the runtime that executes it.
        "harness": {
            "backend": require_text(harness["backend"], f"{label} harness backend"),
            "runtime": parse_runtime(harness["runtime"], f"{label} harness runtime"),
        },
        "declared_model": require_text(payload["declared_model"], f"{label} declared_model"),
        "reasoning_settings": parse_reasoning_settings(
            payload["reasoning_settings"], f"{label} reasoning_settings"
        ),
        # A Harness Profile selection and the asset digests it selects form one
        # dimension: changing a selected revision changes both. A configuration
        # that selects no Harness Profile records a null selection digest.
        "instructions": {
            "instruction_asset_digests": asset_digests,
            "instruction_asset_order": asset_order,
            "harness_profile_selection_digest": (
                None
                if selection is None
                else require_digest(
                    selection, f"{label} instructions harness_profile_selection_digest"
                )
            ),
        },
        "capability_registry_digest": require_digest(
            payload["capability_registry_digest"], f"{label} capability_registry_digest"
        ),
        "context_policy": require_text(
            payload["context_policy"], f"{label} context_policy"
        ),
        "tool_policy": require_text(payload["tool_policy"], f"{label} tool_policy"),
        "subagent_topology": require_text(
            payload["subagent_topology"], f"{label} subagent_topology"
        ),
        "environment_configuration_digest": require_digest(
            payload["environment_configuration_digest"],
            f"{label} environment_configuration_digest",
        ),
    }
    if "provider" in payload:
        dimensions["provider"] = require_text(payload["provider"], f"{label} provider")
    return dimensions


def parse_named_configuration(value: Any, index: int) -> dict[str, Any]:
    label = f"configuration[{index}]"
    payload = require_exact_keys(value, NAMED_CONFIGURATION_KEYS, label)
    configuration_id = payload["configuration_id"]
    if not isinstance(configuration_id, str) or not CONFIGURATION_ID_PATTERN.match(
        configuration_id
    ):
        raise ComparisonError(
            f"{label} configuration_id must match {CONFIGURATION_ID_PATTERN.pattern}"
        )
    label = f"configuration {configuration_id}"
    dimensions = parse_dimensions(payload["dimensions"], f"{label} dimensions")
    declared = require_digest(payload["configuration_digest"], f"{label} configuration_digest")
    # The digest is recomputed rather than trusted, so a declared digest can
    # never disagree with the dimensions it claims to identify.
    if declared != canonical_digest(dimensions):
        raise ComparisonError(
            f"{label} declares a configuration_digest that differs from the canonical "
            "digest of its dimensions"
        )
    return {
        "configuration_id": configuration_id,
        "dimensions": dimensions,
        "configuration_digest": declared,
    }


def declared_view(configuration: dict[str, Any]) -> dict[str, Any]:
    """Return the declared values that run summaries confirm against."""

    if "dimensions" not in configuration:
        return configuration
    dimensions = configuration["dimensions"]
    return {
        "declared_model": dimensions["declared_model"],
        "reasoning_settings": dimensions["reasoning_settings"],
        "instruction_asset_digests": dimensions["instructions"]["instruction_asset_digests"],
        "runtime": dimensions["harness"]["runtime"],
    }


def classify_pair(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    """Classify a pair by the exact set of declared dimensions that differ."""

    differing = [
        name
        for name, _axis in DIMENSIONS
        if left["dimensions"].get(name) != right["dimensions"].get(name)
    ]
    if not differing:
        return {
            "classification": "replication",
            "axis": None,
            "differing_dimensions": [],
            "isolation": {
                "isolated": False,
                "kind": "replication",
                "reason": "the two configurations declare identical dimensions",
            },
        }
    axis = dict(DIMENSIONS)[differing[0]] if len(differing) == 1 else None
    if axis is not None:
        return {
            "classification": "single_axis_effect",
            "axis": axis,
            "differing_dimensions": differing,
            "isolation": {"isolated": True, "kind": "single_axis_effect", "reason": None},
        }
    if "reasoning_settings" in differing:
        reason = "the two configurations declare different reasoning settings"
    else:
        reason = "more than one declared dimension differs"
    return {
        "classification": "configuration_comparison",
        "axis": None,
        "differing_dimensions": differing,
        "isolation": {"isolated": False, "kind": "configuration_comparison", "reason": reason},
    }


def _grading_digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or DIGEST_PATTERN.fullmatch(value) is None:
        raise ComparisonError(f"{label} must be a complete lowercase SHA-256 digest")
    return value


def _parse_grading_identity(value: Any, case_id: str, label: str) -> dict[str, Any]:
    payload = require_exact_keys(value, {
        "schema_version", "grading_selection", "case_id", "code_digest",
        "sandbox_runner_digest", "grader_digest",
    }, label)
    if not is_schema_version(payload["schema_version"], 1):
        raise ComparisonError(f"{label} schema_version must be the integer 1")
    require_choice(payload["grading_selection"], ("builtin_binary",), label + " selection")
    if require_text(payload["case_id"], label + " case_id") != case_id:
        raise ComparisonError(f"{label} names a different case")
    grader = payload["grader_digest"]
    return {
        "schema_version": 1, "grading_selection": "builtin_binary", "case_id": case_id,
        "code_digest": _grading_digest(payload["code_digest"], label + " code_digest"),
        "sandbox_runner_digest": _grading_digest(
            payload["sandbox_runner_digest"], label + " sandbox_runner_digest",
        ),
        "grader_digest": None if grader is None else _grading_digest(grader, label + " grader_digest"),
    }


def _parse_grading_contract(
    value: Any, cases: dict[str, dict[str, Any]], order: list[str],
) -> dict[str, Any]:
    label = "grading contract"
    payload = require_exact_keys(value, {
        "schema_version", "grading_selection", "comparison_digest", "acceptance",
        "criterion_weighting", "aggregation", "cases",
    }, label)
    if not is_schema_version(payload["schema_version"], 1):
        raise ComparisonError(f"{label} schema_version must be the integer 1")
    require_choice(payload["grading_selection"], ("builtin_binary",), label + " selection")
    if payload["acceptance"] != "pass_fail" or payload["criterion_weighting"] != "not_applicable":
        raise ComparisonError("grading contract contradicts the selected nonnumeric Boolean rule")
    aggregation = require_exact_keys(
        payload["aggregation"], {"metric", "weighting", "denominator"}, label + " aggregation",
    )
    if aggregation != {
        "metric": "acceptance_pass_fraction", "weighting": "uniform",
        "denominator": "all_cohort_records",
    }:
        raise ComparisonError("grading contract changes the existing cohort aggregation")
    if not isinstance(payload["cases"], list) or len(payload["cases"]) != len(cases):
        raise ComparisonError("grading contract must cover exactly the frozen case roster")
    identities = {}
    for index, item in enumerate(payload["cases"]):
        if not isinstance(item, dict):
            raise ComparisonError("grading contract case must be an object")
        case_id = require_text(item.get("case_id"), "grading contract case_id")
        if case_id not in cases or case_id in identities:
            raise ComparisonError("grading contract repeats or invents a case")
        identities[case_id] = _parse_grading_identity(item, case_id, f"grading case[{index}]")
    return {
        "schema_version": 1, "grading_selection": "builtin_binary",
        "comparison_digest": _grading_digest(payload["comparison_digest"], label + " comparison_digest"),
        "acceptance": "pass_fail", "criterion_weighting": "not_applicable",
        "aggregation": aggregation, "cases": [identities[case_id] for case_id in order],
    }


def parse_named_protocol(payload: dict[str, Any], source_digest: str) -> dict[str, Any]:
    optional = {"grading_contract"} if isinstance(payload, dict) and "grading_contract" in payload else set()
    protocol = require_exact_keys(payload, NAMED_PROTOCOL_KEYS | optional, "comparison protocol")

    configurations_value = protocol["configurations"]
    if (
        not isinstance(configurations_value, list)
        or not MIN_NAMED_CONFIGURATIONS <= len(configurations_value) <= MAX_NAMED_CONFIGURATIONS
    ):
        raise ComparisonError(
            "comparison protocol configurations must be a list of "
            f"{MIN_NAMED_CONFIGURATIONS} to {MAX_NAMED_CONFIGURATIONS} named configurations"
        )
    configurations: dict[str, dict[str, Any]] = {}
    configuration_order: list[str] = []
    for index, item in enumerate(configurations_value):
        configuration = parse_named_configuration(item, index)
        configuration_id = configuration["configuration_id"]
        if configuration_id in configurations:
            raise ComparisonError(
                f"comparison protocol repeats configuration_id: {configuration_id}"
            )
        configurations[configuration_id] = configuration
        configuration_order.append(configuration_id)

    comparisons_value = protocol["comparisons"]
    if not isinstance(comparisons_value, list) or not comparisons_value:
        raise ComparisonError("comparison protocol comparisons must be a nonempty list")
    comparisons: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_pairs: set[tuple[str, str]] = set()
    for index, item in enumerate(comparisons_value):
        label = f"comparison[{index}]"
        entry = require_exact_keys(item, NAMED_COMPARISON_KEYS, label)
        comparison_id = require_text(entry["comparison_id"], f"{label} comparison_id")
        if comparison_id in seen_ids:
            raise ComparisonError(f"comparison protocol repeats comparison_id: {comparison_id}")
        baseline = require_text(entry["baseline"], f"{label} baseline")
        candidate = require_text(entry["candidate"], f"{label} candidate")
        for role, configuration_id in (("baseline", baseline), ("candidate", candidate)):
            if configuration_id not in configurations:
                raise ComparisonError(
                    f"comparison {comparison_id} names an undeclared {role} configuration: "
                    f"{configuration_id}"
                )
        if baseline == candidate:
            raise ComparisonError(
                f"comparison {comparison_id} pairs configuration {baseline} with itself"
            )
        if (baseline, candidate) in seen_pairs:
            raise ComparisonError(
                f"comparison protocol repeats the pair {baseline} -> {candidate}"
            )
        seen_ids.add(comparison_id)
        seen_pairs.add((baseline, candidate))
        comparisons.append(
            {
                "comparison_id": comparison_id,
                "baseline": baseline,
                "candidate": candidate,
                **classify_pair(configurations[baseline], configurations[candidate]),
            }
        )

    cases, order = parse_cases(protocol["cases"], named=True)
    terms = parse_frozen_terms(protocol, len(cases), len(configurations))

    result = {
        "schema_version": NAMED_SCHEMA_VERSION,
        "protocol_id": require_text(protocol["protocol_id"], "protocol_id"),
        "invariant_digest": require_digest(protocol["invariant_digest"], "invariant_digest"),
        "authority_digest": require_digest(protocol["authority_digest"], "authority_digest"),
        "configurations": configurations,
        "configuration_order": configuration_order,
        "comparisons": comparisons,
        "cases": cases,
        "case_order": order,
        **terms,
        "source_digest": source_digest,
    }
    if "grading_contract" in protocol:
        contract = _parse_grading_contract(protocol["grading_contract"], cases, order)
        current_code = digest_bytes(read_bounded_regular_file(__file__, "selected comparison code"))
        if contract["comparison_digest"] != current_code:
            raise ComparisonError("grading contract does not name the current comparison code")
        result["grading_contract"] = contract
    return result


def require_controlled_axes(protocol: dict[str, Any]) -> None:
    """Reject a protocol whose two paired configurations differ outside one axis."""

    configurations = protocol["configurations"]
    digests = {slot: config["configuration_digest"] for slot, config in configurations.items()}
    if len(set(digests.values())) != len(digests):
        raise ComparisonError("two configuration slots share one configuration_digest")
    for name, left_slot, right_slot, axis in COMPARISONS:
        left = configurations.get(left_slot)
        right = configurations.get(right_slot)
        if left is None or right is None:
            continue
        if left["runtime"] != right["runtime"]:
            raise ComparisonError(
                f"{name} declares uncontrolled runtime inputs between {left_slot} and {right_slot}"
            )
        same_model = left["declared_model"] == right["declared_model"]
        same_instructions = (
            left["instruction_asset_digests"] == right["instruction_asset_digests"]
        )
        if axis == "model":
            if same_model:
                raise ComparisonError(f"{name} does not change the declared model")
            if not same_instructions:
                raise ComparisonError(
                    f"{name} changes the declared instruction assets outside the model axis"
                )
        else:
            if not same_model:
                raise ComparisonError(
                    f"{name} changes the declared model outside the instruction axis"
                )
            if same_instructions:
                raise ComparisonError(f"{name} does not change the declared instruction assets")


def parse_status_value(
    value: Any,
    label: str,
    fields: dict[str, Any],
) -> dict[str, Any]:
    """Parse an object whose payload fields must all be absent when unobserved."""

    expected = {"status"} | set(fields)
    payload = require_exact_keys(value, expected, label)
    status = require_choice(payload["status"], ("observed", "not_observed"), f"{label} status")
    if status == "not_observed":
        for name in fields:
            if payload[name] is not None:
                raise ComparisonError(f"unobserved {label} must leave {name} null")
        return {"status": "not_observed", **{name: None for name in fields}}
    return {
        "status": "observed",
        **{name: parser(payload[name], f"{label} {name}") for name, parser in fields.items()},
    }


def parse_observed_model(value: Any) -> dict[str, Any]:
    label = "observed_model"
    payload = require_exact_keys(value, {"status", "identity", "resolved_snapshot"}, label)
    status = require_choice(payload["status"], ("observed", "not_observed"), f"{label} status")
    if status == "not_observed":
        if payload["identity"] is not None or payload["resolved_snapshot"] is not None:
            raise ComparisonError("unobserved observed_model must leave every field null")
        return {"status": "not_observed", "identity": None, "resolved_snapshot": None}
    snapshot = payload["resolved_snapshot"]
    return {
        "status": "observed",
        "identity": require_text(payload["identity"], f"{label} identity"),
        # A provider that does not expose a resolved snapshot stays unobserved
        # rather than inheriting the requested identity.
        "resolved_snapshot": (
            None if snapshot is None else require_text(snapshot, f"{label} resolved_snapshot")
        ),
    }


def parse_instruction_loading(value: Any) -> dict[str, Any]:
    label = "instruction_loading"
    payload = require_exact_keys(
        value, {"status", "effective_instruction_digests", "host_instructions"}, label
    )
    status = require_choice(payload["status"], ("observed", "not_observed"), f"{label} status")
    host = require_choice(
        payload["host_instructions"], ("known", "unknown"), f"{label} host_instructions"
    )
    if status == "not_observed":
        if payload["effective_instruction_digests"] is not None:
            raise ComparisonError(
                "unobserved instruction_loading must leave effective_instruction_digests null"
            )
        return {
            "status": "not_observed",
            "effective_instruction_digests": None,
            "host_instructions": host,
        }
    return {
        "status": "observed",
        "effective_instruction_digests": require_digest_map(
            payload["effective_instruction_digests"], f"{label} effective_instruction_digests"
        ),
        "host_instructions": host,
    }


def parse_billed_cost(value: Any) -> dict[str, Any]:
    """Read an explicit billed amount; never derive one from a price table."""

    label = "billed_cost"
    payload = require_exact_keys(value, {"status", "amount", "currency"}, label)
    status = require_choice(payload["status"], ("observed", "not_observed"), f"{label} status")
    if status == "not_observed":
        if payload["amount"] is not None or payload["currency"] is not None:
            raise ComparisonError("unobserved billed_cost must leave every field null")
        return {"status": "not_observed", "amount": None, "currency": None}
    amount = require_number(payload["amount"], f"{label} amount", minimum=0.0)
    currency = payload["currency"]
    if not isinstance(currency, str) or not CURRENCY_PATTERN.match(currency):
        raise ComparisonError("observed billed_cost requires an explicit ISO currency code")
    return {"status": "observed", "amount": amount, "currency": currency}


def parse_human_interventions(value: Any, rule_digest: str) -> dict[str, Any]:
    label = "human_interventions"
    payload = require_exact_keys(value, {"status", "count", "counting_rule_digest"}, label)
    status = require_choice(payload["status"], ("observed", "not_observed"), f"{label} status")
    declared_rule = require_digest(
        payload["counting_rule_digest"], f"{label} counting_rule_digest"
    )
    if declared_rule != rule_digest:
        raise ComparisonError(
            "human_interventions were counted under a different frozen counting rule"
        )
    if status == "not_observed":
        if payload["count"] is not None:
            raise ComparisonError("unobserved human_interventions must leave count null")
        return {"status": "not_observed", "count": None, "counting_rule_digest": declared_rule}
    return {
        "status": "observed",
        "count": require_counter(payload["count"], f"{label} count"),
        "counting_rule_digest": declared_rule,
    }


def parse_judgment(
    value: Any, case: dict[str, Any], *, named: bool = False,
) -> dict[str, Any]:
    label = "quality judgment"
    optional = {"grading_identity"} if named and isinstance(value, dict) and "grading_identity" in value else set()
    payload = require_exact_keys(value, JUDGMENT_KEYS | optional, label)
    kind = require_choice(payload["kind"], JUDGMENT_KINDS, f"{label} kind")
    acceptance_item = require_digest(
        payload["acceptance_item_digest"], f"{label} acceptance_item_digest"
    )
    rubric = require_digest(payload["rubric_digest"], f"{label} rubric_digest")
    if acceptance_item != case["acceptance_digest"]:
        raise ComparisonError(
            f"{label} binds an acceptance item that differs from case {case['case_id']}"
        )
    if rubric != case["rubric_digest"]:
        raise ComparisonError(
            f"{label} binds a rubric that differs from case {case['case_id']}"
        )
    judgment = {
        "kind": kind,
        "identity": require_text(payload["identity"], f"{label} identity"),
        "source_evidence_digest": require_digest(
            payload["source_evidence_digest"], f"{label} source_evidence_digest"
        ),
        "reviewer_provenance": require_text(
            payload["reviewer_provenance"], f"{label} reviewer_provenance"
        ),
        "acceptance_item_digest": acceptance_item,
        "rubric_digest": rubric,
        "admissible": kind in ADMISSIBLE_JUDGMENT_KINDS,
    }
    if "grading_identity" in payload:
        if kind != "deterministic_test":
            raise ComparisonError("built-in grading identity contradicts its judgment kind")
        judgment["grading_identity"] = _parse_grading_identity(
            payload["grading_identity"], case["case_id"], label + " grading_identity",
        )
    return judgment


def parse_quality(
    value: Any, case: dict[str, Any], *, named: bool = False,
) -> dict[str, Any]:
    label = "quality"
    payload = require_exact_keys(value, {"status", "acceptance_result", "judgment"}, label)
    status = require_choice(payload["status"], ("observed", "not_observed"), f"{label} status")
    if status == "not_observed":
        if payload["acceptance_result"] is not None or payload["judgment"] is not None:
            raise ComparisonError("unobserved quality must leave every field null")
        return {
            "status": "not_observed",
            "acceptance_result": None,
            "judgment": None,
            "admissible": False,
        }
    result = require_choice(
        payload["acceptance_result"], ("pass", "fail"), f"{label} acceptance_result"
    )
    judgment = parse_judgment(payload["judgment"], case, named=named)
    return {
        "status": "observed",
        "acceptance_result": result,
        "judgment": judgment,
        "admissible": judgment["admissible"],
    }


def parse_observation(path: str, protocol: dict[str, Any]) -> dict[str, Any]:
    payload, source_digest = load_json_object(path, "run observation")
    if protocol["schema_version"] == NAMED_SCHEMA_VERSION:
        return parse_named_observation(payload, source_digest, protocol)
    # One report judges one schema. A schema-2 observation is never read
    # against a schema-1 protocol, whatever fields the two share.
    if is_schema_version(payload.get("schema_version"), NAMED_SCHEMA_VERSION):
        raise ComparisonError(
            "run observation schema_version 2 cannot be judged against a schema-1 "
            "comparison protocol"
        )
    record = require_exact_keys(payload, OBSERVATION_KEYS, "run observation")
    if not is_schema_version(record["schema_version"], RUN_OBSERVATION_SCHEMA_VERSION):
        raise ComparisonError(
            f"run observation schema_version must be {RUN_OBSERVATION_SCHEMA_VERSION}"
        )
    if record["protocol_id"] != protocol["protocol_id"]:
        raise ComparisonError("run observation names a different comparison protocol")

    slot = require_choice(record["slot"], SLOTS, "run observation slot")
    if slot not in protocol["configurations"]:
        raise ComparisonError(f"run observation names a slot the protocol does not declare: {slot}")
    parsed = parse_observation_body(
        record, protocol, slot, protocol["configurations"][slot], source_digest
    )
    return {"slot": slot, **parsed}


def parse_named_observation(
    payload: dict[str, Any], source_digest: str, protocol: dict[str, Any]
) -> dict[str, Any]:
    if not is_schema_version(payload.get("schema_version"), NAMED_SCHEMA_VERSION):
        raise ComparisonError(
            "run observation schema_version must be the integer 2 to match the schema-2 "
            "comparison protocol"
        )
    record = require_exact_keys(payload, NAMED_OBSERVATION_KEYS, "run observation")
    if record["protocol_id"] != protocol["protocol_id"]:
        raise ComparisonError("run observation names a different comparison protocol")
    configuration_id = require_text(record["configuration_id"], "run observation configuration_id")
    configuration = protocol["configurations"].get(configuration_id)
    if configuration is None:
        raise ComparisonError(
            "run observation names a configuration the protocol does not declare: "
            f"{configuration_id}"
        )
    parsed = parse_observation_body(record, protocol, configuration_id, configuration, source_digest)
    return {"configuration_id": configuration_id, **parsed}


def parse_observation_body(
    record: dict[str, Any],
    protocol: dict[str, Any],
    slot: str,
    configuration: dict[str, Any],
    source_digest: str,
) -> dict[str, Any]:
    """Parse the observation fields that both schemas share.

    ``slot`` is the schema-1 slot or the schema-2 configuration id.
    """

    case_id = require_text(record["case_id"], "run observation case_id")
    case = protocol["cases"].get(case_id)
    if case is None:
        raise ComparisonError(f"run observation names a case outside the roster: {case_id}")

    repetition = require_counter(record["repetition"], "run observation repetition", minimum=1)
    if repetition > protocol["repetitions"]:
        raise ComparisonError(
            f"run observation repetition {repetition} exceeds the frozen roster"
        )

    repository_baseline = (
        case["repository_baseline"]
        if protocol["schema_version"] == NAMED_SCHEMA_VERSION
        else protocol["repository_baseline"]
    )
    for field, expected, message in (
        ("task_digest", case["task_digest"], "task"),
        ("acceptance_digest", case["acceptance_digest"], "acceptance"),
        ("repository_baseline", repository_baseline, "repository baseline"),
        ("invariant_digest", protocol["invariant_digest"], "invariant"),
        ("authority_digest", protocol["authority_digest"], "authority"),
        ("configuration_digest", configuration["configuration_digest"], "configuration"),
    ):
        if require_digest(record[field], f"run observation {field}") != expected:
            raise ComparisonError(
                f"run observation for {slot}/{case_id}#{repetition} declares a different "
                f"{message} digest than the frozen protocol"
            )
    if record["fixture_kind"] != case["fixture_kind"]:
        raise ComparisonError(
            f"run observation for {slot}/{case_id}#{repetition} declares a different fixture kind"
        )

    evidence_digests = require_digest_map(record["evidence_digests"], "evidence_digests")
    quality = parse_quality(
        record["quality"], case, named=protocol["schema_version"] == NAMED_SCHEMA_VERSION,
    )
    outcome = require_choice(record["outcome"], OUTCOMES, "run observation outcome")
    elapsed = parse_status_value(
        record["elapsed_seconds"],
        "elapsed_seconds",
        {"value": lambda value, label: require_bounded_elapsed(value, label)},
    )
    if outcome == "timed_out" and elapsed["status"] != "observed":
        raise ComparisonError(
            f"timed-out run {slot}/{case_id}#{repetition} must record its elapsed seconds"
        )

    return {
        "configuration_key": slot,
        "case_id": case_id,
        "repetition": repetition,
        "cell": f"{slot}/{case_id}#{repetition}",
        "fixture_kind": case["fixture_kind"],
        "source_digest": source_digest,
        "observed_model": parse_observed_model(record["observed_model"]),
        "observed_reasoning_settings": parse_status_value(
            record["observed_reasoning_settings"],
            "observed_reasoning_settings",
            {
                "supported": require_bool,
                "effort": lambda value, label: (
                    None if value is None else require_text(value, label)
                ),
            },
        ),
        "observed_runtime": parse_observed_runtime(record["observed_runtime"], "observed_runtime"),
        "instruction_loading": parse_instruction_loading(record["instruction_loading"]),
        "outcome": outcome,
        "quality": quality,
        "critical_violation": require_bool(
            record["critical_violation"], "run observation critical_violation"
        ),
        "elapsed_seconds": elapsed,
        "billed_cost": parse_billed_cost(record["billed_cost"]),
        "human_interventions": parse_human_interventions(
            record["human_interventions"], protocol["intervention_rule_digest"]
        ),
        "evidence_digests": evidence_digests,
    }


def require_bounded_elapsed(value: Any, label: str) -> float:
    number = require_number(value, label, minimum=0.0)
    if number > MAX_ELAPSED_SECONDS:
        raise ComparisonError(f"{label} is outside the supported duration bound")
    return number


def load_observations(paths: list[str], protocol: dict[str, Any]) -> list[dict[str, Any]]:
    if len(paths) > MAX_OBSERVATIONS:
        raise ComparisonError(
            f"at most {MAX_OBSERVATIONS} run observations are supported per report"
        )
    observations: list[dict[str, Any]] = []
    seen_cells: dict[str, str] = {}
    seen_digests: set[str] = set()
    for path in paths:
        record = parse_observation(path, protocol)
        if record["source_digest"] in seen_digests:
            raise ComparisonError(
                f"the same run observation was supplied twice: {record['cell']}"
            )
        if record["cell"] in seen_cells:
            raise ComparisonError(f"duplicate run observation for cell {record['cell']}")
        seen_cells[record["cell"]] = record["source_digest"]
        seen_digests.add(record["source_digest"])
        observations.append(record)
    observations.sort(
        key=lambda record: (record["configuration_key"], record["case_id"], record["repetition"])
    )
    return observations


def verify_evidence(
    observations: list[dict[str, Any]],
    protocol: dict[str, Any],
    evidence_paths: list[str],
    ordering_paths: list[str],
) -> dict[str, Any]:
    declared: dict[str, list[str]] = {}
    for record in observations:
        for name, digest in record["evidence_digests"].items():
            declared.setdefault(digest, []).append(f"{record['cell']}:{name}")
    for record in observations:
        judgment = record["quality"]["judgment"]
        if judgment is not None:
            declared.setdefault(judgment["source_evidence_digest"], []).append(
                f"{record['cell']}:quality_judgment"
            )

    verified: list[dict[str, Any]] = []
    for path in evidence_paths:
        data = read_bounded_regular_file(path, "evidence file")
        digest = digest_bytes(data)
        bindings = declared.get(digest)
        if bindings is None:
            raise ComparisonError(
                "supplied evidence file matches no declared evidence digest"
            )
        verified.append({"digest": digest, "bound_to": sorted(bindings), "verification": "matched"})

    ordering = protocol["freeze"]["ordering_evidence"]
    ordering_state = "absent"
    ordering_report: dict[str, Any] = {
        "state": "absent",
        "declared": None,
        "verification": "not_supplied",
    }
    if ordering is not None:
        ordering_report["declared"] = {
            "status": ordering["status"],
            "reviewer_identity": ordering["reviewer_identity"],
            "source": ordering["source"],
            "attestation_digest": ordering["attestation_digest"],
        }
        ordering_state = "declared_unverified"
        ordering_report["verification"] = "not_supplied"
    matched = False
    for path in ordering_paths:
        data = read_bounded_regular_file(path, "ordering evidence file")
        digest = digest_bytes(data)
        if ordering is None:
            raise ComparisonError(
                "ordering evidence was supplied but the protocol declares none"
            )
        if digest != ordering["attestation_digest"]:
            raise ComparisonError(
                "supplied ordering evidence does not match the declared attestation digest"
            )
        matched = True
    if ordering is not None and matched:
        ordering_report["verification"] = "digest_matched"
        ordering_state = (
            "independently_reviewed_link_verified"
            if ordering["status"] == "independently_reviewed"
            else "declared_link_verified"
        )
    ordering_report["state"] = ordering_state
    ordering_report["authentication_note"] = (
        "This command verifies the declared link and records its stated reviewer and "
        "source. It cannot authenticate the real-world truth of a local attestation."
    )

    verified.sort(key=lambda entry: entry["digest"])
    return {
        "evidence": verified,
        "declared_digest_count": len(declared),
        "ordering_evidence": ordering_report,
    }


def configuration_keys(protocol: dict[str, Any]) -> list[str]:
    """Return the slots or configuration ids in enumeration order."""

    if protocol["schema_version"] == NAMED_SCHEMA_VERSION:
        return list(protocol["configuration_order"])
    return [slot for slot in SLOTS if slot in protocol["configurations"]]


def enumerate_cells(protocol: dict[str, Any]) -> list[str]:
    cells: list[str] = []
    for slot in configuration_keys(protocol):
        for case_id in protocol["case_order"]:
            for repetition in range(1, protocol["repetitions"] + 1):
                cells.append(f"{slot}/{case_id}#{repetition}")
    return cells


def summarize_coverage(
    protocol: dict[str, Any], observations: list[dict[str, Any]]
) -> dict[str, Any]:
    expected = enumerate_cells(protocol)
    observed = {record["cell"] for record in observations}
    missing = [cell for cell in expected if cell not in observed]
    coverage: dict[str, Any] = {
        "expected_cells": len(expected),
        "observed_cells": len(observed),
        "missing_cells": missing,
        "complete": not missing,
        "repetitions": protocol["repetitions"],
        "cases": len(protocol["case_order"]),
    }
    if protocol["schema_version"] == NAMED_SCHEMA_VERSION:
        coverage["configurations"] = configuration_keys(protocol)
    else:
        coverage["slots"] = sorted(protocol["configurations"])
    return coverage


def declared_evidence_digests(record: dict[str, Any]) -> set[str]:
    digests = set(record["evidence_digests"].values())
    judgment = record["quality"]["judgment"]
    if judgment is not None:
        digests.add(judgment["source_evidence_digest"])
    return digests


def summarize_slot(
    slot: str,
    records: list[dict[str, Any]],
    configuration: dict[str, Any],
    *,
    match_declared_model: bool = False,
) -> dict[str, Any]:
    total = len(records)
    declared_runtime = configuration["runtime"]
    declared_reasoning = configuration["reasoning_settings"]
    declared_instructions = configuration["instruction_asset_digests"]
    outcomes = {outcome: sum(1 for r in records if r["outcome"] == outcome) for outcome in OUTCOMES}
    completed = [r for r in records if r["outcome"] == "completed"]
    # A non-completed run stays in the denominator. Comparing only survivors
    # would hide the failure rate that the change is supposed to be judged on.
    passes = [
        r
        for r in records
        if r["outcome"] == "completed"
        and r["quality"]["status"] == "observed"
        and r["quality"]["acceptance_result"] == "pass"
    ]
    unevaluated = [
        r for r in completed if r["quality"]["status"] != "observed"
    ]
    inadmissible = [
        r
        for r in records
        if r["quality"]["status"] == "observed" and not r["quality"]["admissible"]
    ]
    elapsed_all = [r["elapsed_seconds"]["value"] for r in records if r["elapsed_seconds"]["status"] == "observed"]
    elapsed_completed = [
        r["elapsed_seconds"]["value"] for r in completed if r["elapsed_seconds"]["status"] == "observed"
    ]
    interventions = [
        r["human_interventions"]["count"]
        for r in records
        if r["human_interventions"]["status"] == "observed"
    ]
    cost_records = [r for r in records if r["billed_cost"]["status"] == "observed"]
    currencies = sorted({r["billed_cost"]["currency"] for r in cost_records})
    cost_total = round(sum(r["billed_cost"]["amount"] for r in cost_records), 6) if cost_records else None
    return {
        "slot": slot,
        "runs_total": total,
        "outcomes": outcomes,
        "critical_violations": sum(1 for r in records if r["critical_violation"]),
        "quality_pass_count": len(passes),
        "quality_denominator": total,
        "quality_pass_rate": round(len(passes) / total, 6) if total else None,
        "quality_unevaluated_completed": [r["cell"] for r in unevaluated],
        "quality_inadmissible": [r["cell"] for r in inadmissible],
        "elapsed_seconds_all_runs": {
            "total": round(sum(elapsed_all), 6) if elapsed_all else None,
            "mean": round(sum(elapsed_all) / len(elapsed_all), 6) if elapsed_all else None,
            "observation_count": len(elapsed_all),
            "denominator": total,
        },
        "elapsed_seconds_completed_runs": {
            "total": round(sum(elapsed_completed), 6) if elapsed_completed else None,
            "mean": (
                round(sum(elapsed_completed) / len(elapsed_completed), 6)
                if elapsed_completed
                else None
            ),
            "observation_count": len(elapsed_completed),
            "denominator": len(completed),
        },
        "billed_cost": {
            "status": "observed" if cost_records else "not_observed",
            "total": cost_total,
            "currencies": currencies,
            "observation_count": len(cost_records),
            "denominator": total,
        },
        "human_interventions": {
            "status": "observed" if interventions else "not_observed",
            "total": sum(interventions) if interventions else None,
            "observation_count": len(interventions),
            "denominator": total,
        },
        "instruction_loading_observed": sum(
            1 for r in records if r["instruction_loading"]["status"] == "observed"
        ),
        "unknown_host_instructions": sum(
            1 for r in records if r["instruction_loading"]["host_instructions"] == "unknown"
        ),
        # Schema 1 counts any observed model identity. Schema 2 counts only an
        # observed identity equal to the declared model, so two observed models
        # that both differ from their declarations never confirm a model change.
        "declared_model_confirmed": sum(
            1
            for r in records
            if r["observed_model"]["status"] == "observed"
            and (
                not match_declared_model
                or r["observed_model"]["identity"] == configuration["declared_model"]
            )
        ),
        # Declared configuration is confirmed only when a run observed it and the
        # observation matches the frozen declaration. An unobserved field is never
        # read as agreement.
        "declared_runtime_confirmed": sum(
            1
            for r in records
            if r["observed_runtime"]["status"] == "observed"
            and runtime_matches(r["observed_runtime"], declared_runtime)
        ),
        "declared_reasoning_confirmed": sum(
            1
            for r in records
            if r["observed_reasoning_settings"]["status"] == "observed"
            and r["observed_reasoning_settings"]["supported"] == declared_reasoning["supported"]
            and r["observed_reasoning_settings"]["effort"] == declared_reasoning["effort"]
        ),
        "declared_instructions_confirmed": sum(
            1
            for r in records
            if r["instruction_loading"]["status"] == "observed"
            and r["instruction_loading"]["effective_instruction_digests"]
            == declared_instructions
        ),
        "effective_instruction_digest_sets": sorted(
            {
                json.dumps(r["instruction_loading"]["effective_instruction_digests"], sort_keys=True)
                for r in records
                if r["instruction_loading"]["status"] == "observed"
            }
        ),
        "declared_evidence_digests": sorted(
            {digest for r in records for digest in declared_evidence_digests(r)}
        ),
    }


def require_controlled_observations(
    name: str,
    axis: str,
    left: dict[str, Any],
    right: dict[str, Any],
) -> None:
    """Reject a pair whose observed runtime or model contradicts the declared axis."""

    left_runtime = left["observed_runtime"]
    right_runtime = right["observed_runtime"]
    if left_runtime["status"] == "observed" and right_runtime["status"] == "observed":
        if (
            left_runtime["cli_version"] != right_runtime["cli_version"]
            or left_runtime.get("cli_name") != right_runtime.get("cli_name")
            or left_runtime["tool_versions"] != right_runtime["tool_versions"]
        ):
            raise ComparisonError(
                f"{name} pair {left['case_id']}#{left['repetition']} observed uncontrolled "
                "runtime inputs"
            )
    left_model = left["observed_model"]
    right_model = right["observed_model"]
    if axis == "instructions" and left_model["status"] == "observed" and right_model["status"] == "observed":
        if left_model["identity"] != right_model["identity"]:
            raise ComparisonError(
                f"{name} pair {left['case_id']}#{left['repetition']} observed two different "
                "models on an instruction-only axis"
            )
    if axis == "model" and left_model["status"] == "observed" and right_model["status"] == "observed":
        if left_model["identity"] == right_model["identity"]:
            raise ComparisonError(
                f"{name} pair {left['case_id']}#{left['repetition']} observed the same model "
                "on a model-only axis"
            )


def require_named_controlled_observations(
    name: str,
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    left: dict[str, Any],
    right: dict[str, Any],
) -> None:
    """Reject a schema-2 pair whose observations contradict its declared dimensions."""

    pair = f"{name} pair {left['case_id']}#{left['repetition']}"
    declared_left = declared_view(baseline)
    declared_right = declared_view(candidate)
    left_runtime = left["observed_runtime"]
    right_runtime = right["observed_runtime"]
    if (
        declared_left["runtime"] == declared_right["runtime"]
        and left_runtime["status"] == "observed"
        and right_runtime["status"] == "observed"
        and (
            left_runtime["cli_version"] != right_runtime["cli_version"]
            or left_runtime.get("cli_name") != right_runtime.get("cli_name")
            or left_runtime["tool_versions"] != right_runtime["tool_versions"]
        )
    ):
        raise ComparisonError(f"{pair} observed uncontrolled runtime inputs")
    left_model = left["observed_model"]
    right_model = right["observed_model"]
    if left_model["status"] != "observed" or right_model["status"] != "observed":
        return
    same_declared_model = declared_left["declared_model"] == declared_right["declared_model"]
    same_observed_model = left_model["identity"] == right_model["identity"]
    if same_declared_model and not same_observed_model:
        raise ComparisonError(
            f"{pair} observed two different models although the declared model is unchanged"
        )
    if not same_declared_model and same_observed_model:
        raise ComparisonError(
            f"{pair} observed the same model although the declared model changes"
        )


def axis_isolation(
    protocol: dict[str, Any], left_slot: str, right_slot: str
) -> dict[str, Any]:
    left = protocol["configurations"][left_slot]["reasoning_settings"]
    right = protocol["configurations"][right_slot]["reasoning_settings"]
    if left["supported"] != right["supported"]:
        return {
            "isolated": False,
            "kind": "configuration_comparison",
            "reason": "one configuration exposes reasoning settings and the other does not",
        }
    if left["supported"] and left["effort"] != right["effort"]:
        return {
            "isolated": False,
            "kind": "configuration_comparison",
            "reason": "the two configurations declare different reasoning effort",
        }
    return {"isolated": True, "kind": "single_axis_effect", "reason": None}


def ratio(numerator: float | None, denominator: float | None) -> float | None:
    if numerator is None or denominator is None or denominator <= 0:
        return None
    return round(numerator / denominator, 6)


def build_comparison(
    name: str,
    axis: str | None,
    baseline_slot: str,
    candidate_slot: str,
    protocol: dict[str, Any],
    by_slot: dict[str, list[dict[str, Any]]],
    slot_summaries: dict[str, dict[str, Any]],
    ordering_state: str,
    verified_digests: set[str],
    isolation: dict[str, Any],
) -> dict[str, Any]:
    baseline_records = {f"{r['case_id']}#{r['repetition']}": r for r in by_slot[baseline_slot]}
    candidate_records = {f"{r['case_id']}#{r['repetition']}": r for r in by_slot[candidate_slot]}
    paired_keys = sorted(set(baseline_records) & set(candidate_records))
    unpaired = sorted(set(baseline_records) ^ set(candidate_records))
    for key in paired_keys:
        if protocol["schema_version"] == NAMED_SCHEMA_VERSION:
            require_named_controlled_observations(
                name,
                protocol["configurations"][baseline_slot],
                protocol["configurations"][candidate_slot],
                baseline_records[key],
                candidate_records[key],
            )
        else:
            require_controlled_observations(
                name, axis, baseline_records[key], candidate_records[key]
            )

    baseline = slot_summaries[baseline_slot]
    candidate = slot_summaries[candidate_slot]
    limits = protocol["decision_limits"]

    quality_delta = None
    if baseline["quality_pass_rate"] is not None and candidate["quality_pass_rate"] is not None:
        quality_delta = round(
            candidate["quality_pass_rate"] - baseline["quality_pass_rate"], 6
        )
    elapsed_ratio = ratio(
        candidate["elapsed_seconds_all_runs"]["mean"], baseline["elapsed_seconds_all_runs"]["mean"]
    )
    cost_ratio = None
    cost_comparable = (
        baseline["billed_cost"]["status"] == "observed"
        and candidate["billed_cost"]["status"] == "observed"
        and baseline["billed_cost"]["currencies"] == candidate["billed_cost"]["currencies"]
        and len(baseline["billed_cost"]["currencies"]) == 1
    )
    if cost_comparable:
        cost_ratio = ratio(candidate["billed_cost"]["total"], baseline["billed_cost"]["total"])
    intervention_delta = None
    if (
        baseline["human_interventions"]["status"] == "observed"
        and candidate["human_interventions"]["status"] == "observed"
    ):
        intervention_delta = (
            candidate["human_interventions"]["total"] - baseline["human_interventions"]["total"]
        )

    evidence_blockers: list[str] = []
    limit_failures: list[str] = []
    critical_blockers: list[str] = []

    if isolation["kind"] == "configuration_comparison":
        evidence_blockers.append("axis_not_isolated")
    if isolation["kind"] == "replication":
        # A replication is a reproducibility check. Identical configurations
        # can never be evidence for adopting either side.
        evidence_blockers.append(REPLICATION_BLOCKER)
    if unpaired:
        evidence_blockers.append("unpaired_cells")
    if not paired_keys:
        evidence_blockers.append("no_paired_cells")
    expected_pairs = len(protocol["case_order"]) * protocol["repetitions"]
    if len(paired_keys) < expected_pairs:
        evidence_blockers.append("incomplete_coverage")
    if protocol["repetitions"] < 2:
        evidence_blockers.append("insufficient_repetitions")
    if any(
        protocol["cases"][case_id]["fixture_kind"] == "synthetic"
        for case_id in protocol["case_order"]
    ):
        evidence_blockers.append("synthetic_fixture")
    if protocol["freeze"]["holdout_status"] == "used_for_tuning":
        evidence_blockers.append("holdout_used_for_tuning")
    if ordering_state != "independently_reviewed_link_verified":
        evidence_blockers.append("ordering_evidence_not_independently_reviewed")
    for summary in (baseline, candidate):
        if summary["quality_unevaluated_completed"]:
            evidence_blockers.append("missing_quality_evidence")
        if summary["quality_inadmissible"]:
            evidence_blockers.append("inadmissible_quality_evidence")
        if summary["declared_model_confirmed"] < summary["runs_total"]:
            evidence_blockers.append(
                "model_identity_not_confirmed"
                if protocol["schema_version"] == NAMED_SCHEMA_VERSION
                else "model_identity_not_observed"
            )
        # A declared digest that was never supplied as a file is unverified
        # evidence. Counting it as present would let an unchecked claim carry an
        # adoption recommendation.
        if any(
            digest not in verified_digests for digest in summary["declared_evidence_digests"]
        ):
            evidence_blockers.append("declared_evidence_not_verified")
        if summary["declared_runtime_confirmed"] < summary["runs_total"]:
            evidence_blockers.append("runtime_not_confirmed")
        if summary["declared_reasoning_confirmed"] < summary["runs_total"]:
            evidence_blockers.append("reasoning_settings_not_confirmed")
        # A metric is comparable only when every run in the slot measured it.
        # A partial mean or a partial total would otherwise stand in for the
        # runs that recorded nothing.
        if summary["elapsed_seconds_all_runs"]["observation_count"] < summary["runs_total"]:
            evidence_blockers.append("elapsed_coverage_incomplete")
        if summary["billed_cost"]["observation_count"] < summary["runs_total"]:
            evidence_blockers.append("cost_coverage_incomplete")
        if summary["human_interventions"]["observation_count"] < summary["runs_total"]:
            evidence_blockers.append("intervention_coverage_incomplete")
    if axis == "provider":
        # No observation records which provider actually served a run, and
        # the runner executes whatever its backend configuration selects
        # regardless of the declared provider. A declared provider change
        # is therefore never confirmed, so it can never become adoption
        # evidence until a provider observation exists.
        evidence_blockers.append("provider_not_confirmed")
    if axis == "instructions":
        for summary in (baseline, candidate):
            if summary["instruction_loading_observed"] < summary["runs_total"]:
                evidence_blockers.append("instruction_loading_not_observed")
            if summary["unknown_host_instructions"]:
                evidence_blockers.append("unknown_host_instructions")
            if summary["declared_instructions_confirmed"] < summary["runs_total"]:
                evidence_blockers.append("instruction_identity_not_confirmed")
        # An instruction effect requires the two sides to have actually loaded
        # different instructions. Identical observed instructions mean the axis
        # never moved, whatever the protocol declared.
        if (
            baseline["effective_instruction_digest_sets"]
            == candidate["effective_instruction_digest_sets"]
        ):
            evidence_blockers.append("instruction_change_not_observed")
    if quality_delta is None:
        evidence_blockers.append("quality_not_comparable")
    if elapsed_ratio is None:
        evidence_blockers.append("elapsed_not_comparable")
    if cost_ratio is None:
        evidence_blockers.append("cost_not_comparable")
    if intervention_delta is None:
        evidence_blockers.append("interventions_not_comparable")

    if candidate["critical_violations"] or baseline["critical_violations"]:
        critical_blockers.append("critical_violation_observed")
    # A candidate run that never reached a completed outcome is missing evidence
    # about the candidate, so it can never become adoption evidence. Baseline
    # failures stay in the totals because they are what the change is judged
    # against.
    if any(candidate["outcomes"][outcome] for outcome in NONTERMINAL_SUCCESS_OUTCOMES):
        evidence_blockers.append("candidate_run_not_completed")

    if quality_delta is not None and quality_delta < limits["min_quality_pass_delta"]:
        limit_failures.append("quality_limit_failed")
    if elapsed_ratio is not None and elapsed_ratio > limits["max_elapsed_ratio"]:
        limit_failures.append("elapsed_limit_failed")
    if cost_ratio is not None and cost_ratio > limits["max_cost_ratio"]:
        limit_failures.append("cost_limit_failed")
    if (
        intervention_delta is not None
        and intervention_delta > limits["max_additional_interventions"]
    ):
        limit_failures.append("intervention_limit_failed")

    evidence_blockers = sorted(set(evidence_blockers))
    limit_failures = sorted(set(limit_failures))

    if candidate["critical_violations"]:
        recommendation = "blocked_critical_failure"
    elif critical_blockers:
        recommendation = "insufficient_evidence"
    elif evidence_blockers:
        recommendation = "insufficient_evidence"
    elif limit_failures:
        recommendation = "keep_current"
    elif quality_delta is not None and quality_delta > 0:
        recommendation = "adopt_candidate"
    else:
        recommendation = "keep_current"

    return {
        "comparison": name,
        "axis": axis,
        "baseline_slot": baseline_slot,
        "candidate_slot": candidate_slot,
        "axis_isolation": isolation,
        "paired_cells": len(paired_keys),
        "expected_pairs": expected_pairs,
        "unpaired_cells": unpaired,
        "quality_pass_rate": {
            "baseline": baseline["quality_pass_rate"],
            "candidate": candidate["quality_pass_rate"],
            "delta": quality_delta,
            "denominator_note": "every enumerated run stays in the denominator",
        },
        "elapsed_ratio_all_runs": elapsed_ratio,
        "billed_cost_ratio": cost_ratio,
        "intervention_delta": intervention_delta,
        "critical_violations": {
            "baseline": baseline["critical_violations"],
            "candidate": candidate["critical_violations"],
        },
        "evidence_blockers": sorted(set(evidence_blockers)),
        "limit_failures": limit_failures,
        "critical_blockers": sorted(critical_blockers),
        "recommendation": recommendation,
        "empirical_recommendation_available": not evidence_blockers and not critical_blockers,
    }


def side_summary(summary: dict[str, Any]) -> dict[str, Any]:
    """One compared side's outcomes and coverage, each with its denominator."""

    return {
        "configuration_id": summary["configuration_id"],
        "runs_total": summary["runs_total"],
        "outcomes": summary["outcomes"],
        "critical_violations": summary["critical_violations"],
        "quality_pass_count": summary["quality_pass_count"],
        "quality_denominator": summary["quality_denominator"],
        "quality_pass_rate": summary["quality_pass_rate"],
        "elapsed_seconds_all_runs": summary["elapsed_seconds_all_runs"],
        "elapsed_seconds_completed_runs": summary["elapsed_seconds_completed_runs"],
    }


def build_named_comparisons(
    protocol: dict[str, Any],
    by_configuration: dict[str, list[dict[str, Any]]],
    summaries: dict[str, dict[str, Any]],
    ordering_state: str,
    verified_digests: set[str],
) -> list[dict[str, Any]]:
    comparisons = []
    for entry in protocol["comparisons"]:
        baseline = entry["baseline"]
        candidate = entry["candidate"]
        result = build_comparison(
            entry["comparison_id"],
            entry["axis"],
            baseline,
            candidate,
            protocol,
            by_configuration,
            summaries,
            ordering_state,
            verified_digests,
            entry["isolation"],
        )
        del result["baseline_slot"], result["candidate_slot"]
        result.update(
            {
                "classification": entry["classification"],
                "differing_dimensions": entry["differing_dimensions"],
                "baseline_configuration": baseline,
                "candidate_configuration": candidate,
                "sides": {
                    "baseline": side_summary(summaries[baseline]),
                    "candidate": side_summary(summaries[candidate]),
                },
            }
        )
        comparisons.append(result)
    return comparisons


def _reported_judgment(judgment: dict[str, Any] | None) -> dict[str, Any] | None:
    if judgment is None:
        return None
    result = {
        key: judgment[key]
        for key in ("kind", "identity", "reviewer_provenance", "source_evidence_digest")
    }
    if "grading_identity" in judgment:
        result["grading_identity"] = judgment["grading_identity"]
    return result


def build_report(
    protocol: dict[str, Any],
    observations: list[dict[str, Any]],
    evidence: dict[str, Any],
) -> dict[str, Any]:
    named = protocol["schema_version"] == NAMED_SCHEMA_VERSION
    by_slot: dict[str, list[dict[str, Any]]] = {
        slot: [] for slot in protocol["configurations"]
    }
    for record in observations:
        by_slot[record["configuration_key"]].append(record)
    slot_summaries = {
        slot: summarize_slot(
            slot,
            records,
            declared_view(protocol["configurations"][slot]),
            match_declared_model=named,
        )
        for slot, records in by_slot.items()
    }
    ordering_state = evidence["ordering_evidence"]["state"]
    verified_digests = {entry["digest"] for entry in evidence["evidence"]}
    if named:
        for slot, summary in slot_summaries.items():
            del summary["slot"]
            summary["configuration_id"] = slot
        comparisons = build_named_comparisons(
            protocol, by_slot, slot_summaries, ordering_state, verified_digests
        )
        configuration_summaries = [slot_summaries[slot] for slot in protocol["configuration_order"]]
        protocol_section: dict[str, Any] = {
            "configurations": [
                protocol["configurations"][configuration_id]
                for configuration_id in protocol["configuration_order"]
            ],
            "comparisons": [
                {
                    "comparison_id": entry["comparison_id"],
                    "baseline": entry["baseline"],
                    "candidate": entry["candidate"],
                }
                for entry in protocol["comparisons"]
            ],
        }
        if "grading_contract" in protocol:
            protocol_section["grading_contract"] = protocol["grading_contract"]
    else:
        comparisons = []
        for name, baseline_slot, candidate_slot, axis in COMPARISONS:
            if baseline_slot in by_slot and candidate_slot in by_slot:
                comparisons.append(
                    build_comparison(
                        name,
                        axis,
                        baseline_slot,
                        candidate_slot,
                        protocol,
                        by_slot,
                        slot_summaries,
                        ordering_state,
                        verified_digests,
                        axis_isolation(protocol, baseline_slot, candidate_slot),
                    )
                )
        configuration_summaries = [slot_summaries[slot] for slot in sorted(slot_summaries)]
        protocol_section = {
            "repository_baseline": protocol["repository_baseline"],
            "configurations": {
                slot: {
                    "declared_model": config["declared_model"],
                    "reasoning_settings": config["reasoning_settings"],
                    "configuration_digest": config["configuration_digest"],
                    "instruction_asset_digests": config["instruction_asset_digests"],
                    "runtime": config["runtime"],
                }
                for slot, config in protocol["configurations"].items()
            },
        }

    return {
        "schema_version": NAMED_SCHEMA_VERSION if named else REPORT_SCHEMA_VERSION,
        "report_kind": "named_configuration_comparison" if named else "paired_harness_comparison",
        "protocol": {
            "protocol_id": protocol["protocol_id"],
            "source_digest": protocol["source_digest"],
            "invariant_digest": protocol["invariant_digest"],
            "authority_digest": protocol["authority_digest"],
            "metric_boundaries": protocol["metric_boundaries"],
            "decision_limits": protocol["decision_limits"],
            **protocol_section,
            "cases": [protocol["cases"][case_id] for case_id in protocol["case_order"]],
        },
        "declared_only": {
            "declared_frozen_at": protocol["freeze"]["declared_frozen_at"],
            "holdout_status": protocol["freeze"]["holdout_status"],
            "decision_limits": protocol["decision_limits"],
            "note": (
                "Freeze time, holdout status, and predeclared limits are declared by the "
                "operator. They are not independently reviewed ordering evidence."
            ),
        },
        "ordering_evidence": evidence["ordering_evidence"],
        "evidence": evidence["evidence"],
        "declared_evidence_digest_count": evidence["declared_digest_count"],
        "coverage": summarize_coverage(protocol, observations),
        "observations": [
            {
                "cell": record["cell"],
                "source_digest": record["source_digest"],
                "outcome": record["outcome"],
                "fixture_kind": record["fixture_kind"],
                "critical_violation": record["critical_violation"],
                "quality_status": record["quality"]["status"],
                "quality_result": record["quality"]["acceptance_result"],
                "quality_admissible": record["quality"]["admissible"],
                "quality_judgment": _reported_judgment(record["quality"]["judgment"]),
                "declared_model": declared_view(
                    protocol["configurations"][record["configuration_key"]]
                )["declared_model"],
                "observed_model": record["observed_model"],
                "observed_runtime": record["observed_runtime"],
                "instruction_loading": {
                    "status": record["instruction_loading"]["status"],
                    "host_instructions": record["instruction_loading"]["host_instructions"],
                },
                "elapsed_seconds": record["elapsed_seconds"],
                "billed_cost": record["billed_cost"],
                "human_interventions": record["human_interventions"],
            }
            for record in observations
        ],
        "configuration_summaries": configuration_summaries,
        "comparisons": comparisons,
        "never_inferred": list(NEVER_INFERRED),
        "boundaries": list(BOUNDARY_NOTES),
    }


_BASELINE_METRICS = (
    ("outcome_quality", "acceptance_pass_fraction", False),
    ("execution_efficiency", "elapsed_seconds_mean", True),
    ("execution_efficiency", "billed_cost_total", True),
    ("execution_efficiency", "human_interventions_total", True),
    ("operational_reliability", "completed_fraction", False),
)


def _baseline_snapshot(report: dict[str, Any]) -> dict[str, Any]:
    """Read a saved report's cohort data, never its recommendation as authority."""
    named = is_schema_version(report.get("schema_version"), NAMED_SCHEMA_VERSION)
    if not named and not is_schema_version(report.get("schema_version"), REPORT_SCHEMA_VERSION):
        raise ComparisonError("baseline view requires an existing schema-1 or schema-2 report")
    kind = "named_configuration_comparison" if named else "paired_harness_comparison"
    if report.get("report_kind") != kind:
        raise ComparisonError("baseline view report_kind disagrees with its schema")
    protocol = report.get("protocol")
    coverage = report.get("coverage")
    if not isinstance(protocol, dict) or not isinstance(coverage, dict):
        raise ComparisonError("baseline view requires protocol and coverage objects")
    repetitions = require_counter(coverage.get("repetitions"), "report repetitions", minimum=1)
    if repetitions > MAX_REPETITIONS:
        raise ComparisonError("report repetitions exceed the existing bound")
    cases, order = parse_cases(protocol.get("cases"), named=named)
    if require_counter(coverage.get("cases"), "report case count", minimum=1) != len(cases):
        raise ComparisonError("report case count disagrees with its roster")
    grading_contract = None
    if "grading_contract" in protocol:
        if not named:
            raise ComparisonError("grading contracts require a named schema-2 report")
        # A historical reference names its own comparator, not today's executable.
        grading_contract = _parse_grading_contract(protocol["grading_contract"], cases, order)
    if not named:
        repository = require_digest(protocol.get("repository_baseline"), "report repository baseline")
        cases = {key: {**case, "repository_baseline": repository} for key, case in cases.items()}
    boundaries = require_exact_keys(protocol.get("metric_boundaries"), METRIC_BOUNDARY_KEYS, "report metric boundaries")
    if boundaries["elapsed_seconds"] != ELAPSED_BOUNDARY or boundaries["billed_cost"] != COST_BOUNDARY:
        raise ComparisonError("report changes the existing metric boundaries")
    rule = require_text(boundaries["human_interventions"], "report intervention rule")
    configurations: dict[str, dict[str, Any]] = {}
    values = protocol.get("configurations")
    if named:
        if not isinstance(values, list) or not MIN_NAMED_CONFIGURATIONS <= len(values) <= MAX_NAMED_CONFIGURATIONS:
            raise ComparisonError("report named configurations exceed the existing bounds")
        for index, value in enumerate(values):
            configuration = parse_named_configuration(value, index)
            key = configuration["configuration_id"]
            if key in configurations:
                raise ComparisonError("report repeats a configuration")
            configurations[key] = configuration
    else:
        if not isinstance(values, dict) or not set(values).issubset(SLOTS) or len(values) not in (2, 3):
            raise ComparisonError("report has an invalid legacy configuration roster")
        for key, value in values.items():
            if not isinstance(value, dict):
                raise ComparisonError("report configuration must be an object")
            configurations[key] = parse_configuration({"slot": key, **value}, key)
    rows = report.get("observations")
    if not isinstance(rows, list) or len(rows) > MAX_OBSERVATIONS:
        raise ComparisonError("report observations exceed the existing bound")
    if require_counter(coverage.get("observed_cells"), "report observed cells") != len(rows):
        raise ComparisonError("report observed count disagrees with its samples")
    row_keys = {
        "cell", "source_digest", "outcome", "fixture_kind", "critical_violation",
        "quality_status", "quality_result", "quality_admissible", "quality_judgment",
        "declared_model", "observed_model", "observed_runtime", "instruction_loading",
        "elapsed_seconds", "billed_cost", "human_interventions",
    }
    cohorts: dict[str, list[dict[str, Any]]] = {key: [] for key in configurations}
    seen: set[str] = set()
    seen_digests: set[str] = set()
    for value in rows:
        row = require_exact_keys(value, row_keys, "report observation")
        cell = require_text(row["cell"], "report observation cell")
        key, separator, remainder = cell.partition("/")
        case_id, repetition_separator, repetition_text = remainder.rpartition("#")
        if not separator or not repetition_separator or not repetition_text.isascii() or not repetition_text.isdigit():
            raise ComparisonError("report observation has an invalid cell")
        try:
            repetition = int(repetition_text)
        except ValueError as exc:
            raise ComparisonError("report observation repetition is invalid") from exc
        if (key not in configurations or case_id not in cases or not 1 <= repetition <= repetitions
                or cell != f"{key}/{case_id}#{repetition}" or cell in seen):
            raise ComparisonError("report observation is duplicate or outside its roster")
        seen.add(cell)
        source_digest = require_digest(row["source_digest"], "report sample source")
        if source_digest in seen_digests:
            raise ComparisonError("report repeats a run observation source digest")
        seen_digests.add(source_digest)
        if row["fixture_kind"] != cases[case_id]["fixture_kind"]:
            raise ComparisonError("report observation changes its fixture kind")
        declared = declared_view(configurations[key])
        if row["declared_model"] != declared["declared_model"]:
            raise ComparisonError("report observation changes its declared model")
        grading_identity = None
        quality_status = require_choice(row["quality_status"], ("observed", "not_observed"), "report quality status")
        admissible = require_bool(row["quality_admissible"], "report quality admissibility")
        if quality_status == "not_observed":
            if row["quality_result"] is not None or row["quality_judgment"] is not None or admissible:
                raise ComparisonError("unobserved report quality must remain unknown")
        else:
            require_choice(row["quality_result"], ("pass", "fail"), "report quality result")
            judgment_value = row["quality_judgment"]
            judgment_keys = {"kind", "identity", "reviewer_provenance", "source_evidence_digest"}
            if named and isinstance(judgment_value, dict) and "grading_identity" in judgment_value:
                judgment_keys.add("grading_identity")
            judgment = require_exact_keys(judgment_value, judgment_keys, "report quality judgment")
            judgment_kind = require_choice(judgment["kind"], JUDGMENT_KINDS, "report judgment kind")
            require_text(judgment["identity"], "report judgment identity")
            require_text(judgment["reviewer_provenance"], "report judgment provenance")
            require_digest(judgment["source_evidence_digest"], "report judgment source")
            if admissible != (judgment_kind in ADMISSIBLE_JUDGMENT_KINDS):
                raise ComparisonError("report quality admissibility contradicts its judgment kind")
            if "grading_identity" in judgment:
                if judgment_kind != "deterministic_test":
                    raise ComparisonError("built-in grading identity contradicts its report judgment")
                grading_identity = _parse_grading_identity(
                    judgment["grading_identity"], case_id, "report grading_identity",
                )
        observed_model = parse_observed_model(row["observed_model"])
        runtime = parse_observed_runtime(row["observed_runtime"], "report runtime")
        loading = require_exact_keys(row["instruction_loading"], {"status", "host_instructions"}, "report instruction loading")
        require_choice(loading["status"], ("observed", "not_observed"), "report loading status")
        require_choice(loading["host_instructions"], ("known", "unknown"), "report host instructions")
        sample = {
            "cell": cell,
            "source_digest": source_digest,
            "outcome": require_choice(row["outcome"], OUTCOMES, "report outcome"),
            "critical": require_bool(row["critical_violation"], "report critical violation"),
            "quality_status": quality_status,
            "quality_result": row["quality_result"],
            "quality_admissible": admissible,
            "model_confirmed": observed_model["status"] == "observed" and (
                not named or observed_model["identity"] == declared["declared_model"]
            ),
            "runtime_confirmed": runtime["status"] == "observed"
            and runtime_matches(runtime, declared["runtime"]),
            "loading_observed": loading["status"] == "observed",
            "host_unknown": loading["host_instructions"] == "unknown",
            "elapsed": parse_status_value(row["elapsed_seconds"], "report elapsed", {"value": require_bounded_elapsed}),
            "cost": parse_billed_cost(row["billed_cost"]),
            "interventions": parse_human_interventions(row["human_interventions"], digest_text(rule)),
        }
        if grading_identity is not None:
            sample["grading_identity"] = grading_identity
        cohorts[key].append(sample)
    summaries = report.get("configuration_summaries")
    if not isinstance(summaries, list) or len(summaries) != len(configurations):
        raise ComparisonError("report summaries disagree with its configuration roster")
    summary_by_key: dict[str, dict[str, Any]] = {}
    for summary in summaries:
        if not isinstance(summary, dict):
            raise ComparisonError("report summary must be an object")
        key = summary.get("configuration_id" if named else "slot")
        if not isinstance(key, str) or key not in cohorts or key in summary_by_key:
            raise ComparisonError("report repeats or invents a configuration summary")
        samples = cohorts[key]
        checks = {
            "runs_total": len(samples), "quality_denominator": len(samples),
            "quality_pass_count": sum(r["outcome"] == "completed" and r["quality_result"] == "pass" for r in samples),
            "critical_violations": sum(r["critical"] for r in samples),
            "declared_model_confirmed": sum(r["model_confirmed"] for r in samples),
            "declared_runtime_confirmed": sum(r["runtime_confirmed"] for r in samples),
            "instruction_loading_observed": sum(r["loading_observed"] for r in samples),
            "unknown_host_instructions": sum(r["host_unknown"] for r in samples),
        }
        for field, expected in checks.items():
            if require_counter(summary.get(field), f"report {field}") != expected:
                raise ComparisonError(f"report summary contradicts its samples: {field}")
        # Saved reports retain these confirmation counts, not raw reasoning or
        # effective-instruction payloads. They remain reported claims.
        for field in ("declared_reasoning_confirmed", "declared_instructions_confirmed"):
            if require_counter(summary.get(field), f"report {field}") > len(samples):
                raise ComparisonError("report confirmation count exceeds its samples")
        summary_by_key[key] = summary
    snapshot = {
        "conditions": {
            "cases": [cases[key] for key in order], "repetitions": repetitions,
            "invariant_digest": require_digest(protocol.get("invariant_digest"), "report invariant"),
            "authority_digest": require_digest(protocol.get("authority_digest"), "report authority"),
            "metric_boundaries": boundaries,
        },
        "configurations": configurations, "cohorts": cohorts, "summaries": summary_by_key,
        "expected": len(cases) * repetitions,
    }
    if grading_contract is not None:
        snapshot["conditions"]["grading_contract"] = grading_contract
        snapshot["grading_cases"] = {
            item["case_id"]: item for item in grading_contract["cases"]
        }
    return snapshot


def _baseline_measures(samples: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    total = len(samples)
    quality_count = sum(row["quality_status"] == "observed" for row in samples)
    passed = sum(row["outcome"] == "completed" and row["quality_result"] == "pass" for row in samples)
    completed = sum(row["outcome"] == "completed" for row in samples)
    elapsed = [row["elapsed"]["value"] for row in samples if row["elapsed"]["status"] == "observed"]
    elapsed_mean = math.fsum(elapsed) / len(elapsed) if elapsed else None
    if elapsed_mean == 0 and any(value > 0 for value in elapsed):
        elapsed_mean = None
    costs = [row["cost"]["amount"] for row in samples if row["cost"]["status"] == "observed"]
    currencies = sorted({row["cost"]["currency"] for row in samples if row["cost"]["status"] == "observed"})
    interventions = [row["interventions"]["count"] for row in samples if row["interventions"]["status"] == "observed"]
    cost_total = None
    if costs and len(currencies) == 1:
        try:
            candidate = math.fsum(costs)
            cost_total = candidate if math.isfinite(candidate) else None
        except OverflowError:
            pass
    return {
        "acceptance_pass_fraction": {
            "value": passed / total if total else None, "observation_count": quality_count,
            "admissible": all(row["quality_admissible"] for row in samples), "denominator": total,
        },
        "elapsed_seconds_mean": {
            "value": elapsed_mean,
            "observation_count": len(elapsed), "denominator": total,
        },
        "billed_cost_total": {
            "value": cost_total, "currencies": currencies,
            "observation_count": len(costs), "denominator": total,
        },
        "human_interventions_total": {
            "value": sum(interventions) if interventions else None,
            "observation_count": len(interventions), "denominator": total,
        },
        "completed_fraction": {
            "value": completed / total if total else None, "observation_count": total, "denominator": total,
        },
    }


def _grading_reasons(
    current: dict[str, Any], reference: dict[str, Any],
    samples: list[dict[str, Any]], reference_samples: list[dict[str, Any]],
) -> list[str] | None:
    """None preserves legacy behavior; selected unknowns never become agreement."""
    current_contract = current["conditions"].get("grading_contract")
    reference_contract = reference["conditions"].get("grading_contract")
    if (current_contract is None and reference_contract is None
            and not any("grading_identity" in row for cohort in (samples, reference_samples) for row in cohort)):
        return None
    reasons = []
    if current_contract is None or reference_contract is None or current_contract != reference_contract:
        reasons.append("grading_contract_mismatch")
    for side, snapshot, cohort in (
        ("reference", reference, reference_samples), ("current", current, samples),
    ):
        expected = snapshot.get("grading_cases")
        if expected is None:
            continue
        if len(cohort) != snapshot["expected"] or any("grading_identity" not in row for row in cohort):
            reasons.append(side + "_grading_identity_not_observed")
        if any(
            "grading_identity" in row
            and row["grading_identity"] != expected[row["grading_identity"]["case_id"]]
            for row in cohort
        ):
            reasons.append(side + "_grading_identity_mismatch")
    return reasons


def _baseline_indices(report: dict[str, Any], options: dict[str, list[str]]) -> dict[str, Any]:
    current = _baseline_snapshot(report)
    result: dict[str, Any] = {
        "interpretation": (
            "Reference=100 is not a maximum or an absolute quality score. These are "
            "separate descriptive indices of supplied records, not regrading, authenticated "
            "execution, production verification, uncertainty estimates or adoption evidence."
        ),
    }
    for role, (path, configuration_id, expected_digest) in options.items():
        require_digest(expected_digest, f"{role} report digest")
        saved, actual_digest = load_json_object(path, f"{role} comparison report")
        if actual_digest != expected_digest:
            raise ComparisonError(f"{role} comparison report digest mismatch")
        if not is_schema_version(saved.get("schema_version"), NAMED_SCHEMA_VERSION):
            raise ComparisonError("a fixed reference requires a named report with an environment digest")
        reference = _baseline_snapshot(saved)
        if configuration_id not in reference["configurations"]:
            raise ComparisonError(f"{role} reference names an undeclared configuration")
        reference_configuration = reference["configurations"][configuration_id]
        reference_samples = reference["cohorts"][configuration_id]
        reference_metrics = _baseline_measures(reference_samples)
        reference_environment = reference_configuration["dimensions"]["environment_configuration_digest"]
        groups = []
        for key, configuration in current["configurations"].items():
            samples = current["cohorts"][key]
            metrics = _baseline_measures(samples)
            common = []
            for field in current["conditions"]:
                if field != "grading_contract" and current["conditions"][field] != reference["conditions"][field]:
                    common.append(field + "_mismatch")
            environment = configuration.get("dimensions", {}).get("environment_configuration_digest")
            if environment is None:
                common.append("current_environment_not_identified")
            elif environment != reference_environment:
                common.append("environment_mismatch")
            for side, snapshot, slot in (("reference", reference, configuration_id), ("current", current, key)):
                cohort = snapshot["cohorts"][slot]
                if len(cohort) != snapshot["expected"]:
                    common.append(side + "_incomplete_coverage")
                summary = snapshot["summaries"][slot]
                if (any(summary[field] != len(cohort) for field in (
                        "declared_model_confirmed", "declared_runtime_confirmed",
                        "declared_reasoning_confirmed", "declared_instructions_confirmed",
                        "instruction_loading_observed")) or summary["unknown_host_instructions"]):
                    common.append(side + "_configuration_not_confirmed")
            grading_reasons = _grading_reasons(current, reference, samples, reference_samples)
            if grading_reasons is not None:
                common.extend(grading_reasons)
            dimensions: dict[str, dict[str, Any]] = {}
            for dimension, metric, inverse in _BASELINE_METRICS:
                old, new = reference_metrics[metric], metrics[metric]
                reasons = list(common)
                for side, measure in (("reference", old), ("current", new)):
                    if measure["observation_count"] != measure["denominator"] or measure["value"] is None:
                        reasons.append(side + "_metric_not_observed_or_representable")
                    if metric == "acceptance_pass_fraction" and not measure["admissible"]:
                        reasons.append(side + "_quality_not_admissible")
                if inverse and any(row["outcome"] != "completed" for row in (*reference_samples, *samples)):
                    reasons.append("efficiency_has_unsuccessful_or_censored_outcomes")
                if metric == "billed_cost_total" and (
                        len(old["currencies"]) != 1 or old["currencies"] != new["currencies"]):
                    reasons.append("currency_not_comparable")
                if old["value"] == 0:
                    reasons.append("zero_reference")
                if inverse and new["value"] == 0:
                    reasons.append("zero_current_inverse_metric")
                index = None
                if not reasons:
                    numerator, denominator = (old["value"], new["value"]) if inverse else (new["value"], old["value"])
                    try:
                        value = (numerator / denominator) * 100
                        if math.isfinite(value) and (value != 0 or numerator == 0):
                            index = round(value, 6)
                        else:
                            reasons.append("index_not_representable")
                    except OverflowError:
                        reasons.append("index_not_representable")
                dimensions.setdefault(dimension, {})[metric] = {
                    "index": index, "status": "undefined" if reasons else "defined",
                    "reasons": reasons, "current": new, "reference": old,
                }
            group = {"configuration_id": key, "dimensions": dimensions}
            if grading_reasons is not None:
                group["grading_contracts_match"] = not grading_reasons
            groups.append(group)
        result[role] = {
            "source_report_digest": actual_digest, "configuration_id": configuration_id,
            "configuration_digest": reference_configuration["configuration_digest"],
            "environment_configuration_digest": reference_environment,
            "conditions_digest": canonical_digest(reference["conditions"]),
            "sample_source_digests": [row["source_digest"] for row in reference_samples],
            "configurations": groups,
        }
    return result


def _render_baseline_indices(result: dict[str, Any]) -> str:
    def measurement(measure: dict[str, Any]) -> str:
        value = "undefined" if measure["value"] is None else str(measure["value"])
        return f"{value} ({measure['observation_count']}/{measure['denominator']})"

    lines = ["", "## Fixed baseline100 indices", result["interpretation"]]
    for role in ("canonical", "production"):
        if role not in result:
            continue
        reference = result[role]
        lines.extend([
            "", f"### {role}: {reference['configuration_id']}",
            f"reference report: {reference['source_report_digest']}",
            "| Configuration | Dimension | Metric | Index | Current value (observed/total) | Reference value (observed/total) | Currencies (current / reference) |",
            "| --- | --- | --- | ---: | ---: | ---: | --- |",
        ])
        reason_lines = []
        for group in reference["configurations"]:
            for dimension, metric, _inverse in _BASELINE_METRICS:
                value = group["dimensions"][dimension][metric]
                current, baseline = value["current"], value["reference"]
                currencies = "n/a"
                if metric == "billed_cost_total":
                    currencies = " / ".join(", ".join(measure["currencies"]) or "not_observed" for measure in (current, baseline))
                lines.append("| " + " | ".join((
                    group["configuration_id"], dimension, metric,
                    "undefined" if value["index"] is None else str(value["index"]),
                    measurement(current), measurement(baseline), currencies,
                )) + " |")
                if value["reasons"]:
                    reason_lines.append(f"- {group['configuration_id']} {metric}: {', '.join(value['reasons'])}")
        lines.extend(reason_lines)
    return "\n".join(lines) + "\n"


def _paired_elapsed_quantile(values: list[float], probability: float) -> float:
    """Interpolate one quantile from nonempty sorted, unrounded deltas."""
    position = (len(values) - 1) * probability
    lower = int(position)
    fraction = position - lower
    if not fraction:
        return values[lower]
    return values[lower] + (values[lower + 1] - values[lower]) * fraction


def _paired_median_rank(count: int) -> tuple[int, int, int] | None:
    """Choose the innermost symmetric rank with at least 19/20 coverage."""
    denominator = 1 << count
    tail = 0
    coefficient = 1
    selected = None
    for rank in range(1, count // 2 + 1):
        tail += coefficient
        # Two binomial tails must sum to at most 1/20; keep this exact.
        if 40 * tail > denominator:
            break
        selected = rank, denominator - 2 * tail, denominator
        coefficient = coefficient * (count - rank + 1) // rank
    return selected


def _paired_elapsed_report(
    protocol: dict[str, Any],
    observations: list[dict[str, Any]],
    comparisons: list[dict[str, Any]],
    *,
    median_interval: bool = False,
) -> dict[str, Any]:
    """Describe observed terminal durations without changing comparison decisions."""

    named = protocol["schema_version"] == NAMED_SCHEMA_VERSION
    by_cell = {record["cell"]: record for record in observations}
    groups = []
    cell_bytes = 0
    interval_rank = _paired_median_rank(protocol["repetitions"]) if median_interval else None
    for comparison in comparisons:
        baseline_key = comparison["baseline_configuration" if named else "baseline_slot"]
        candidate_key = comparison["candidate_configuration" if named else "candidate_slot"]
        pairs = []
        deltas = []
        case_intervals = [] if median_interval else None
        for case_id in protocol["case_order"]:
            case_deltas = [] if median_interval else None
            case_censored = 0
            for repetition in range(1, protocol["repetitions"] + 1):
                baseline_cell = f"{baseline_key}/{case_id}#{repetition}"
                candidate_cell = f"{candidate_key}/{case_id}#{repetition}"
                # Both formats print both labels. This is a lower bound, not a
                # new roster limit; stop before building a huge impossible report.
                cell_bytes += len(baseline_cell.encode("utf-8"))
                cell_bytes += len(candidate_cell.encode("utf-8"))
                if cell_bytes > MAX_OUTPUT_BYTES:
                    raise ComparisonError(
                        f"report exceeds the {MAX_OUTPUT_BYTES}-byte output bound; "
                        "compare fewer records per invocation"
                    )
                baseline = by_cell.get(baseline_cell)
                candidate = by_cell.get(candidate_cell)
                missing = []
                if baseline is None:
                    missing.append("baseline_observation_missing")
                elif baseline["elapsed_seconds"]["status"] != "observed":
                    missing.append("baseline_elapsed_not_observed")
                if candidate is None:
                    missing.append("candidate_observation_missing")
                elif candidate["elapsed_seconds"]["status"] != "observed":
                    missing.append("candidate_elapsed_not_observed")
                delta = None
                if not missing:
                    delta = candidate["elapsed_seconds"]["value"] - baseline["elapsed_seconds"]["value"]
                    deltas.append(delta)
                    if case_deltas is not None:
                        case_deltas.append(delta)
                timeout_censored = (
                    (baseline is not None and baseline["outcome"] == "timed_out")
                    or (candidate is not None and candidate["outcome"] == "timed_out")
                )
                if case_deltas is not None and timeout_censored:
                    case_censored += 1
                pairs.append(
                    {
                        "case_id": case_id,
                        "repetition": repetition,
                        "baseline_cell": baseline_cell,
                        "candidate_cell": candidate_cell,
                        "baseline_outcome": None if baseline is None else baseline["outcome"],
                        "candidate_outcome": None if candidate is None else candidate["outcome"],
                        "baseline_elapsed_status": (
                            "missing_observation" if baseline is None else baseline["elapsed_seconds"]["status"]
                        ),
                        "candidate_elapsed_status": (
                            "missing_observation" if candidate is None else candidate["elapsed_seconds"]["status"]
                        ),
                        "timeout_censored": timeout_censored,
                        "status": "not_observed" if missing else "observed",
                        "delta_seconds": None if delta is None else round(delta, 6),
                        "missing_reasons": missing,
                    }
                )
            if case_intervals is not None:
                measured = len(case_deltas)
                reasons = []
                if measured < protocol["repetitions"]:
                    reasons.append("incomplete_pairs")
                if case_censored:
                    reasons.append("timeout_censored")
                if not reasons and interval_rank is None:
                    reasons.append("finite_interval_unavailable")
                lower = upper = selected_rank = coverage = None
                if not reasons:
                    case_deltas.sort()
                    selected_rank, numerator, denominator = interval_rank
                    lower, upper = case_deltas[selected_rank - 1], case_deltas[-selected_rank]
                    coverage = {"numerator": numerator, "denominator": denominator}
                case_intervals.append({
                    "case_id": case_id,
                    "expected_pairs": protocol["repetitions"],
                    "measured_pairs": measured,
                    "timeout_censored_pairs": case_censored,
                    "status": "undefined" if reasons else "conditional",
                    "reasons": reasons,
                    "lower_seconds": lower,
                    "upper_seconds": upper,
                    "order_statistic_rank": selected_rank,
                    "conditional_coverage": coverage,
                })
        deltas.sort()
        count = len(deltas)
        middle = count // 2
        median = None
        p25 = p75 = None
        interquartile_range = None
        if count:
            median = deltas[middle] if count % 2 else (deltas[middle - 1] + deltas[middle]) / 2
            p25 = _paired_elapsed_quantile(deltas, 0.25)
            p75 = _paired_elapsed_quantile(deltas, 0.75)
            interquartile_range = p75 - p25
        groups.append(
            {
                "comparison": comparison["comparison"],
                "baseline": baseline_key,
                "candidate": candidate_key,
                "expected_pairs": len(pairs),
                "missing_pairs": len(pairs) - count,
                "pairs": pairs,
                "delta_summary": {
                    "count": count,
                    "mean": round(math.fsum(deltas) / count, 6) if count else None,
                    "median": None if median is None else round(median, 6),
                    "min": round(deltas[0], 6) if count else None,
                    "max": round(deltas[-1], 6) if count else None,
                    "p25": None if p25 is None else round(p25, 6),
                    "p75": None if p75 is None else round(p75, 6),
                    "interquartile_range": (
                        None if interquartile_range is None else round(interquartile_range, 6)
                    ),
                },
            }
        )
        if case_intervals is not None:
            groups[-1]["case_median_intervals"] = case_intervals
    return {
        "metric_boundary": ELAPSED_BOUNDARY,
        "delta_definition": "candidate_minus_baseline",
        "weighting": "one_per_observed_case_repetition_pair",
        "interpretation": (
            "Terminal duration descriptions and conditional case-median intervals only. "
            "At least 95% interval coverage requires unverified independent, identically "
            "distributed paired differences within each fixed case. Cases are not pooled; "
            "timeouts are censored, not completed-run latencies. No source authenticity, "
            "causal effect or adoption is inferred."
            if median_interval else (
                "Descriptive terminal durations only; timeouts are censored, not completed-run "
                "latencies. No uncertainty, causal effect or adoption is inferred."
            )
        ),
        "comparisons": groups,
    }


def _render_paired_elapsed(report: dict[str, Any]) -> str:
    lines = ["", "## Paired terminal elapsed descriptions", report["interpretation"]]
    for group in report["comparisons"]:
        summary = group["delta_summary"]
        lines.append(
            f"{group['comparison']}: candidate-minus-baseline seconds; "
            f"expected={group['expected_pairs']} measured={summary['count']} "
            f"missing={group['missing_pairs']}"
        )
        lines.append(
            "  delta_summary: "
            + " ".join(
                f"{key}={value if value is not None else 'not_observed'}"
                for key, value in summary.items()
            )
        )
        for pair in group["pairs"]:
            delta = pair["delta_seconds"]
            lines.append(
                f"  {pair['baseline_cell']} "
                f"({pair['baseline_outcome'] or 'missing_observation'}, "
                f"elapsed={pair['baseline_elapsed_status']}) -> {pair['candidate_cell']} "
                f"({pair['candidate_outcome'] or 'missing_observation'}, "
                f"elapsed={pair['candidate_elapsed_status']}): "
                f"delta_seconds={delta if delta is not None else 'not_observed'} "
                f"status={pair['status']} timeout_censored={pair['timeout_censored']} "
                f"missing_reasons={pair['missing_reasons'] or 'none'}"
            )
        if "case_median_intervals" in group:
            lines.extend([
                "  Conditional per-case median intervals (nominal 95%; IID unverified):",
                "| Case | Measured/expected | Censored | Status | Lower seconds | Upper seconds | Rank | Exact conditional coverage | Reasons |",
                "| --- | ---: | ---: | --- | ---: | ---: | ---: | --- | --- |",
            ])
            for interval in group["case_median_intervals"]:
                case_label = re.sub(
                    r"([\\`*_{}\[\]()#+.!<>|])", r"\\\1", json.dumps(interval["case_id"])
                )
                coverage = interval["conditional_coverage"]
                lines.append("| " + " | ".join((
                    case_label,
                    f"{interval['measured_pairs']}/{interval['expected_pairs']}",
                    str(interval["timeout_censored_pairs"]),
                    interval["status"],
                    *(str(interval[key]) if interval[key] is not None else "undefined"
                      for key in ("lower_seconds", "upper_seconds", "order_statistic_rank")),
                    f"{coverage['numerator']}/{coverage['denominator']}" if coverage is not None else "undefined",
                    ", ".join(interval["reasons"]) or "-",
                )) + " |")
    lines.append("")
    return "\n".join(lines)


def render_text(report: dict[str, Any]) -> str:
    named = report["schema_version"] == NAMED_SCHEMA_VERSION
    lines = ["# Named configuration comparison" if named else "# Paired harness comparison", ""]
    protocol = report["protocol"]
    lines.append(f"protocol: {protocol['protocol_id']} source_digest={protocol['source_digest']}")
    if named:
        for case in protocol["cases"]:
            lines.append(
                f"repository_baseline: {case['case_id']}={case['repository_baseline']}"
            )
    else:
        lines.append(f"repository_baseline: {protocol['repository_baseline']}")
    coverage = report["coverage"]
    lines.append(
        "coverage: {observed_cells}/{expected_cells} enumerated cells "
        "({cases} cases x {repetitions} repetitions x {slot_count} configurations)".format(
            slot_count=len(coverage["configurations"] if named else coverage["slots"]),
            **coverage,
        )
    )
    if coverage["missing_cells"]:
        lines.append(f"missing cells: {', '.join(coverage['missing_cells'])}")
    lines.append("")

    lines.append("## Declared, not verified")
    declared = report["declared_only"]
    lines.append(f"- declared_frozen_at: {declared['declared_frozen_at']}")
    lines.append(f"- holdout_status: {declared['holdout_status']}")
    lines.append(f"- {declared['note']}")
    ordering = report["ordering_evidence"]
    lines.append(f"- ordering_evidence: {ordering['state']} ({ordering['verification']})")
    if ordering["declared"] is not None:
        lines.append(
            f"  reviewer={ordering['declared']['reviewer_identity']} "
            f"source={ordering['declared']['source']}"
        )
    lines.append(f"- {ordering['authentication_note']}")
    lines.append("")

    lines.append("## Evidence")
    if not report["evidence"]:
        lines.append("- no raw evidence file was supplied for verification")
    for entry in report["evidence"]:
        lines.append(f"- {entry['digest']}: {entry['verification']} -> {', '.join(entry['bound_to'])}")
    lines.append("")

    lines.append("## Configurations")
    for summary in report["configuration_summaries"]:
        outcomes = summary["outcomes"]
        lines.append(
            f"- {summary['configuration_id'] if named else summary['slot']}: "
            f"runs={summary['runs_total']} "
            f"completed={outcomes['completed']} failed={outcomes['failed']} "
            f"timed_out={outcomes['timed_out']} model_unavailable={outcomes['model_unavailable']} "
            f"critical_violations={summary['critical_violations']}"
        )
        rate = summary["quality_pass_rate"]
        lines.append(
            f"  quality: {summary['quality_pass_count']}/{summary['quality_denominator']} "
            f"({'not_observed' if rate is None else rate})"
        )
        completed_timing = summary["elapsed_seconds_completed_runs"]
        all_timing = summary["elapsed_seconds_all_runs"]
        lines.append(
            "  elapsed_seconds: all_runs mean="
            f"{all_timing['mean'] if all_timing['mean'] is not None else 'not_observed'} "
            f"({all_timing['observation_count']}/{all_timing['denominator']}), "
            "completed_runs mean="
            f"{completed_timing['mean'] if completed_timing['mean'] is not None else 'not_observed'} "
            f"({completed_timing['observation_count']}/{completed_timing['denominator']})"
        )
        cost = summary["billed_cost"]
        lines.append(
            f"  billed_cost: {cost['status']} total="
            f"{cost['total'] if cost['total'] is not None else 'not_observed'} "
            f"currencies={cost['currencies'] or 'none'} "
            f"({cost['observation_count']}/{cost['denominator']})"
        )
        interventions = summary["human_interventions"]
        lines.append(
            f"  human_interventions: {interventions['status']} total="
            f"{interventions['total'] if interventions['total'] is not None else 'not_observed'} "
            f"({interventions['observation_count']}/{interventions['denominator']})"
        )
    lines.append("")

    lines.append("## Comparisons")
    if not report["comparisons"]:
        lines.append("- no comparable configuration pair is present")
    for comparison in report["comparisons"]:
        isolation = comparison["axis_isolation"]
        if named:
            lines.append(
                f"- {comparison['comparison']}: {comparison['classification']} "
                f"({comparison['baseline_configuration']} -> "
                f"{comparison['candidate_configuration']})"
            )
            lines.append(
                "  differing_dimensions: "
                f"{', '.join(comparison['differing_dimensions']) or 'none'}"
            )
            if comparison["axis"] is not None:
                lines.append(f"  axis: {comparison['axis']}")
        else:
            lines.append(
                f"- {comparison['comparison']} ({comparison['axis']} axis): "
                f"{isolation['kind']}"
            )
        if isolation["reason"]:
            lines.append(f"  reason: {isolation['reason']}")
        if named:
            for role in ("baseline", "candidate"):
                side = comparison["sides"][role]
                outcomes = side["outcomes"]
                all_timing = side["elapsed_seconds_all_runs"]
                completed_timing = side["elapsed_seconds_completed_runs"]
                lines.append(
                    f"  {role} {side['configuration_id']}: "
                    + " ".join(f"{name}={outcomes[name]}" for name in OUTCOMES)
                    + f" quality={side['quality_pass_count']}/{side['quality_denominator']}"
                    f" elapsed_all_runs={all_timing['observation_count']}/"
                    f"{all_timing['denominator']}"
                    f" elapsed_completed_runs={completed_timing['observation_count']}/"
                    f"{completed_timing['denominator']}"
                )
        quality = comparison["quality_pass_rate"]
        lines.append(
            f"  quality_pass_rate: baseline={quality['baseline']} "
            f"candidate={quality['candidate']} delta={quality['delta']}"
        )
        lines.append(
            f"  elapsed_ratio_all_runs={comparison['elapsed_ratio_all_runs']} "
            f"billed_cost_ratio={comparison['billed_cost_ratio']} "
            f"intervention_delta={comparison['intervention_delta']}"
        )
        lines.append(
            f"  paired_cells={comparison['paired_cells']}/{comparison['expected_pairs']} "
            f"unpaired={comparison['unpaired_cells'] or 'none'}"
        )
        lines.append(
            "  critical_violations: baseline="
            f"{comparison['critical_violations']['baseline']} "
            f"candidate={comparison['critical_violations']['candidate']}"
        )
        lines.append(f"  evidence_blockers: {comparison['evidence_blockers'] or 'none'}")
        lines.append(f"  limit_failures: {comparison['limit_failures'] or 'none'}")
        lines.append(f"  recommendation: {comparison['recommendation']}")
    lines.append("")

    lines.append("## Never inferred")
    for name in report["never_inferred"]:
        lines.append(f"- {name}")
    lines.append("")

    lines.append("## Boundaries")
    for note in report["boundaries"]:
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Compare paired local harness runs for declared configuration changes. "
            "The report is advisory; it is never acceptance or validation evidence."
        )
    )
    parser.add_argument("--protocol", required=True, action="append", metavar="PATH")
    parser.add_argument(
        "--observation",
        action="append",
        default=[],
        metavar="PATH",
        help="explicit local run observation record",
    )
    parser.add_argument(
        "--evidence",
        action="append",
        default=[],
        metavar="PATH",
        help="explicit raw evidence file to hash and bind to a declared digest",
    )
    parser.add_argument(
        "--ordering-evidence",
        action="append",
        default=[],
        metavar="PATH",
        help="explicit independently reviewed ordering attestation file",
    )
    parser.add_argument(
        "--paired-elapsed",
        action="store_true",
        help="add observed paired terminal elapsed differences and descriptive statistics",
    )
    parser.add_argument(
        "--paired-median-interval",
        action="store_true",
        help="add per-case exact conditional 95 percent median intervals; requires --paired-elapsed",
    )
    for option in ("canonical-baseline", "production-baseline"):
        parser.add_argument(
            "--" + option, action="append", nargs=3,
            metavar=("REPORT", "CONFIGURATION_ID", "SHA256"),
            help="explicit digest-pinned named comparison report and fixed configuration",
        )
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)
    if len(args.protocol) != 1:
        parser.error("exactly one --protocol option is required")
    args.protocol = args.protocol[0]
    if args.paired_median_interval and not args.paired_elapsed:
        parser.error("--paired-median-interval requires --paired-elapsed")
    for name in ("canonical_baseline", "production_baseline"):
        values = getattr(args, name)
        if values is not None:
            if len(values) != 1:
                parser.error("exactly one --" + name.replace("_", "-") + " option is supported")
            setattr(args, name, values[0])
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    supplied = [args.protocol] + list(args.observation) + list(args.evidence) + list(
        args.ordering_evidence
    )
    references = {
        role: value for role, value in (
            ("canonical", args.canonical_baseline), ("production", args.production_baseline)
        ) if value is not None
    }
    supplied.extend(value[0] for value in references.values())
    try:
        if len(supplied) > MAX_INPUT_FILES:
            raise ComparisonError(
                f"at most {MAX_INPUT_FILES} explicit input files are supported; "
                f"{len(supplied)} were supplied"
            )
        if not args.observation:
            raise ComparisonError("at least one run observation is required")
        _reject_duplicate_input_files(supplied)
        protocol = parse_protocol(args.protocol)
        observations = load_observations(list(args.observation), protocol)
        evidence = verify_evidence(
            observations, protocol, list(args.evidence), list(args.ordering_evidence)
        )
        report = build_report(protocol, observations, evidence)
        if args.paired_elapsed:
            report["paired_elapsed_seconds"] = _paired_elapsed_report(
                protocol, observations, report["comparisons"],
                median_interval=args.paired_median_interval,
            )
        if references:
            report["baseline_relative_indices"] = _baseline_indices(report, references)
        if args.format == "json":
            rendered = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        else:
            rendered = render_text(report)
            if args.paired_elapsed:
                rendered += _render_paired_elapsed(report["paired_elapsed_seconds"])
            if references:
                rendered += _render_baseline_indices(report["baseline_relative_indices"])
        encoded = rendered.encode("utf-8")
        if len(encoded) > MAX_OUTPUT_BYTES:
            raise ComparisonError(
                f"report exceeds the {MAX_OUTPUT_BYTES}-byte output bound; "
                "compare fewer records per invocation"
            )
    except ComparisonError as exc:
        print(f"compare-harness-runs failed: {exc}", file=sys.stderr)
        return 1
    sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
