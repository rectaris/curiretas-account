"""Assemble parsed execution rows and observe selected schema-8 journals without authority."""
from __future__ import annotations

from collections import Counter, deque
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
from typing import Any

import observation_inputs as sources

MAX_BYTES = 8 * 1024 * 1024
MAX_LINE_BYTES = 65_536
MAX_DETAILS = 20
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
EVENT_KEYS = {
    "schema_version", "sequence", "event_id", "event_type", "target_digest",
    "evidence", "elapsed_seconds", "monotonic_ns", "previous_event_digest", "event_digest",
}
EVENT_TYPES = frozenset({
    "continuation_assessed", "correction_started", "correction_completed",
    "review_started", "review_failed", "authority_revalidated", "repair_classification",
    "scope_drift", "spec_drift", "security_boundary_drift", "multiple_independent_invariants",
    "post_authoritative_design_change", "review_route_checked", "adversarial_preflight",
    "parent_review", "focused_validation", "authoritative_validation", "failure_diagnosis",
    "elapsed_checkpoint", "implementation_accepted",
})


def canonical_digest(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def is_digest(value: Any, *, empty: bool = False) -> bool:
    return isinstance(value, str) and ((empty and value == "") or DIGEST.fullmatch(value) is not None)


def decode(raw: bytes) -> Any:
    return json.loads(raw.decode("utf-8"), object_pairs_hook=sources.unique_object,
                      parse_constant=sources.reject_constant,
                      parse_int=int, parse_float=sources.bounded_number)


def _declared_reconstruction(initial: dict[str, Any]) -> dict[str, Any]:
    unknown = {"declaration": "not_observed"}
    absent = {"declaration": "no_reconstruction_declared"}
    if "prior_execution" not in initial:
        return unknown
    prior = initial["prior_execution"]
    if prior is None:
        return absent
    if not isinstance(prior, dict):
        raise ValueError("malformed_reconstruction")
    if "transition" not in prior:
        return unknown
    transition = prior["transition"]
    if transition is None:
        return absent
    if not isinstance(transition, dict):
        raise ValueError("malformed_reconstruction")
    if transition.get("kind") != "reconstruction":
        return unknown
    identities = [prior.get("genesis_digest"), prior.get("event_chain_digest"),
                  transition.get("source_genesis_digest"), transition.get("source_event_chain_digest")]
    if any(value is not None and not is_digest(value) for value in identities):
        raise ValueError("malformed_reconstruction")
    source, chain, declared_source, declared_chain = identities
    if ((source is not None and declared_source is not None and source != declared_source)
            or (chain is not None and declared_chain is not None and chain != declared_chain)
            or source == initial["genesis_digest"] or declared_source == initial["genesis_digest"]):
        raise ValueError("conflicting_reconstruction")
    if any(value is None for value in identities):
        return unknown
    return {"declaration": "reconstruction", "source_genesis_digest": source,
            "source_event_chain_digest": chain}


def _declared_prior_execution(initial: dict[str, Any]) -> dict[str, Any]:
    unknown = {"declaration": "not_observed"}
    if "prior_execution" not in initial:
        return unknown
    prior = initial["prior_execution"]
    if prior is None:
        return {"declaration": "no_prior_execution_declared"}
    if not isinstance(prior, dict):
        raise ValueError("malformed_prior_execution")
    source, chain = prior.get("genesis_digest"), prior.get("event_chain_digest")
    if any(value is not None and not is_digest(value) for value in (source, chain)):
        raise ValueError("malformed_prior_execution")
    if source == initial["genesis_digest"]:
        raise ValueError("conflicting_prior_execution")
    if (prior.get("state") != "accepted" or "transition" not in prior
            or prior["transition"] is not None or source is None or chain is None):
        return unknown
    return {"declaration": "prior_execution", "source_genesis_digest": source,
            "source_event_chain_digest": chain}


def _declared_parent_timeout(initial: dict[str, Any]) -> dict[str, Any]:
    unknown = {"declaration": "not_observed"}
    absent = {"declaration": "no_parent_timeout_declared"}
    if "prior_execution" not in initial:
        return unknown
    prior = initial["prior_execution"]
    if prior is None:
        return absent
    if not isinstance(prior, dict):
        raise ValueError("malformed_parent_timeout")
    source, chain = prior.get("genesis_digest"), prior.get("event_chain_digest")
    if any(value is not None and not is_digest(value) for value in (source, chain)):
        raise ValueError("malformed_parent_timeout")
    if source == initial["genesis_digest"]:
        raise ValueError("conflicting_parent_timeout")
    if "transition" not in prior:
        return unknown
    transition = prior["transition"]
    if transition is None:
        return absent
    if not isinstance(transition, dict):
        raise ValueError("malformed_parent_timeout")
    if (prior.get("state") != "diagnosis_required"
            or transition.get("kind") != "parent_validation_timeout"
            or source is None or chain is None):
        return unknown
    return {"declaration": "parent_validation_timeout", "source_genesis_digest": source,
            "source_event_chain_digest": chain}


def _is_commit(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) is not None


def _declared_checked_repair(initial: dict[str, Any]) -> dict[str, Any]:
    unknown = {"declaration": "not_observed"}
    absent = {"declaration": "no_checked_repair_declared"}
    if "prior_execution" not in initial:
        return unknown
    prior = initial["prior_execution"]
    if prior is None:
        return absent
    if not isinstance(prior, dict):
        raise ValueError("malformed_checked_repair")
    repair, chain = prior.get("genesis_digest"), prior.get("event_chain_digest")
    if any(value is not None and not is_digest(value) for value in (repair, chain)):
        raise ValueError("malformed_checked_repair")
    if repair == initial["genesis_digest"]:
        raise ValueError("conflicting_checked_repair")
    if "transition" not in prior:
        return unknown
    transition = prior["transition"]
    if transition is None:
        return absent
    if not isinstance(transition, dict):
        raise ValueError("malformed_checked_repair")
    if transition.get("kind") != "checked_repair_resume":
        return unknown
    identities = {key: transition.get(key) for key in (
        "source_genesis_digest", "failure_digest", "diagnosis_digest",
        "classification_digest", "repair_genesis_digest",
    )}
    commit = transition.get("repair_accepted_commit")
    if (any(value is not None and not is_digest(value) for value in identities.values())
            or (commit is not None and not _is_commit(commit))):
        raise ValueError("malformed_checked_repair")
    source, declared_repair = identities["source_genesis_digest"], identities["repair_genesis_digest"]
    if (source == initial["genesis_digest"] or declared_repair == initial["genesis_digest"]
            or (source is not None and (source == repair or source == declared_repair))
            or (repair is not None and declared_repair is not None and repair != declared_repair)):
        raise ValueError("conflicting_checked_repair")
    if (prior.get("state") != "accepted" or repair is None or chain is None or commit is None
            or any(value is None for value in identities.values())):
        return unknown
    return {"declaration": "checked_repair_resume", **identities,
            "repair_event_chain_digest": chain, "repair_accepted_commit": commit}


def _review_reference(event: dict[str, Any]) -> dict[str, Any]:
    return {key: event[key] for key in ("sequence", "source_line", "event_digest", "target_digest")}


def _review_closure(
    row: dict[str, Any], number: int, genesis: str,
    prefixes: dict[str, int], observed: dict[int, dict[str, Any]],
) -> dict[str, Any]:
    evidence = row["evidence"]
    reason = None
    if row["event_type"] == "review_failed":
        reservation = evidence.get("reservation_digest")
        reason = evidence.get("reason")
        if reason is not None and (
            not isinstance(reason, str) or reason not in {"timeout", "failed", "refused", "capacity", "unknown"}
        ):
            raise ValueError("unsupported_event_shape")
    else:
        receipt = evidence.get("receipt")
        if receipt is not None and not isinstance(receipt, dict):
            raise ValueError("unsupported_event_shape")
        reservation = receipt.get("review_reservation_digest") if receipt is not None else None
    if reservation is not None and not is_digest(reservation):
        raise ValueError("unsupported_event_shape")
    sequence = prefixes.get(reservation) if reservation is not None else None
    request = observed.get(sequence) if sequence is not None else None
    if request is not None and request["event_type"] != "review_started":
        request = None
    identity = ("not_observed" if sequence is None else
                "matching_metadata" if request is not None else "conflicting_metadata")
    target = "not_observed"
    if request is not None and request["target_digest"] and row["target_digest"]:
        target = ("matching_metadata" if request["target_digest"] == row["target_digest"]
                  else "conflicting_metadata")
    link = {
        "input_number": number, "genesis_digest": genesis, "event_type": row["event_type"],
        "closure": _review_reference(row), "reservation_digest": reservation,
        "referenced_sequence": sequence,
        "request": _review_reference(request) if request is not None else None,
        "request_correspondence": identity, "target_correspondence": target,
    }
    if row["event_type"] == "review_failed":
        link["failure_reason"] = reason
    return link


def observe(
    path: str, number: int, snapshots: list[dict[str, Any]], *, reconstruction_links: bool = False,
    prior_execution_links: bool = False, parent_timeout_links: bool = False,
    review_request_links: bool = False, review_request_byte_limit: int | None = None,
    checked_repair_links: bool = False,
) -> dict[str, Any]:
    source = Path(path).absolute()
    if ".." in source.parts:
        raise sources.ObservationError(f"journal input {number} contains path traversal")
    source_hash = hashlib.sha256()
    details: deque[dict[str, Any]] = deque(maxlen=MAX_DETAILS)
    counts: Counter[str] = Counter()
    diagnostics: list[dict[str, Any]] = []
    observed: dict[int, dict[str, Any]] = {}
    seen_ids: set[str] = set()
    byte_count = count = lines = monotonic = 0
    previous = genesis = None
    related: list[dict[str, Any]] = []
    wanted: set[int] = set()
    prefixes: dict[str, int] | None = (
        {} if (reconstruction_links or prior_execution_links or parent_timeout_links
               or review_request_links or checked_repair_links) else None
    )
    declarations: dict[str, dict[str, Any]] = {}
    review_links: list[dict[str, Any]] | None = [] if review_request_links else None
    unclosed: set[int] | None = set() if review_request_links else None
    repair_commits: dict[int, str | None] | None = {} if checked_repair_links else None
    review_bytes = 0
    with sources.acquire_source(source, number) as descriptor:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_BYTES:
            raise sources.ObservationError(f"journal input {number} is not a bounded regular file")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            while raw := stream.readline(MAX_LINE_BYTES + 1):
                lines += 1
                byte_count += len(raw)
                if byte_count > MAX_BYTES or len(raw) > MAX_LINE_BYTES:
                    raise sources.ObservationError(f"journal input {number} exceeds its byte or line bound")
                source_hash.update(raw)
                # Hash the entire bounded source, but never resume after a broken prefix.
                if diagnostics:
                    continue
                try:
                    if not raw.endswith(b"\n"):
                        raise ValueError("unterminated_line")
                    row = decode(raw)
                    if lines == 1:
                        if (not isinstance(row, dict) or set(row) != {"record_type", "genesis"}
                                or row["record_type"] != "prospective_execution_journal"):
                            raise ValueError("malformed_genesis")
                        initial = row["genesis"]
                        if (not isinstance(initial, dict) or type(initial.get("schema_version")) is not int
                                or initial["schema_version"] != 8 or initial.get("events") != []
                                or not is_digest(initial.get("genesis_digest"))
                                or not isinstance(initial.get("journal"), dict)
                                or type(initial["journal"].get("event_count")) is not int
                                or initial["journal"]["event_count"] != 0):
                            raise ValueError("malformed_genesis")
                        previous = genesis = initial["genesis_digest"]
                        related = [s for s in snapshots if s["projection"]["genesis_digest"] == genesis]
                        wanted = {r["sequence"] for s in related
                                  for r in s["projection"]["retained_references"]}
                        if prefixes is not None:
                            prefixes[genesis] = 0
                            if reconstruction_links:
                                declarations["reconstruction"] = _declared_reconstruction(initial)
                            if prior_execution_links:
                                declarations["prior_execution"] = _declared_prior_execution(initial)
                            if parent_timeout_links:
                                declarations["parent_timeout"] = _declared_parent_timeout(initial)
                            if checked_repair_links:
                                declarations["checked_repair"] = _declared_checked_repair(initial)
                        continue
                    if (not isinstance(row, dict) or set(row) != EVENT_KEYS
                            or type(row["schema_version"]) is not int or row["schema_version"] != 8
                            or not isinstance(row["evidence"], dict)):
                        raise ValueError("unsupported_event_shape")
                    if not isinstance(row["event_type"], str) or row["event_type"] not in EVENT_TYPES:
                        raise ValueError("unsupported_event_type")
                    identity = row["event_id"]
                    if (not isinstance(identity, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", identity)
                            or identity in seen_ids):
                        raise ValueError("invalid_or_duplicate_event_id")
                    if type(row["sequence"]) is not int or row["sequence"] != count + 1:
                        raise ValueError("noncontiguous_sequence")
                    tick, elapsed = row["monotonic_ns"], row["elapsed_seconds"]
                    if (type(tick) is not int or tick <= monotonic
                            or type(elapsed) not in (int, float) or not math.isfinite(elapsed)
                            or elapsed < 0):
                        raise ValueError("invalid_recorded_time")
                    if (not is_digest(row["target_digest"], empty=True)
                            or not is_digest(row["event_digest"])
                            or row["previous_event_digest"] != previous
                            or canonical_digest({k: v for k, v in row.items() if k != "event_digest"}) != row["event_digest"]):
                        raise ValueError("inconsistent_recorded_hashes")
                    selected = {key: row[key] for key in (
                        "sequence", "event_type", "target_digest", "event_digest", "monotonic_ns", "elapsed_seconds")}
                    selected["source_line"] = lines
                    if repair_commits is not None and row["event_type"] == "implementation_accepted":
                        commit = row["evidence"].get("accepted_source_head")
                        if commit is not None and not _is_commit(commit):
                            raise ValueError("unsupported_event_shape")
                        repair_commits[row["sequence"]] = commit
                    if review_links is not None:
                        kind = row["event_type"]
                        if kind in {"parent_review", "review_failed"}:
                            link = _review_closure(selected | {"evidence": row["evidence"]},
                                                   number, genesis, prefixes, observed)
                            review_links.append(link)
                            if link["request"] is not None:
                                unclosed.discard(link["referenced_sequence"])
                        elif kind == "review_started":
                            unclosed.add(row["sequence"])
                        if kind in {"review_started", "parent_review", "review_failed"}:
                            # Each displayed record contributes its own digest even after a later closure.
                            review_bytes += len(row["event_digest"])
                    details.append(selected)
                    count += 1
                    counts[row["event_type"]] += 1
                    seen_ids.add(identity)
                    previous, monotonic = row["event_digest"], tick
                    if prefixes is not None:
                        prefixes[row["event_digest"]] = count
                    if (checked_repair_links or count in wanted
                            or (review_links is not None and row["event_type"] == "review_started")):
                        observed[count] = selected
                except (ValueError, OverflowError, RecursionError) as exc:
                    if lines == 1:
                        if str(exc) == "conflicting_reconstruction":
                            raise sources.ObservationError(
                                f"journal input {number} has conflicting reconstruction metadata"
                            ) from exc
                        if str(exc) == "conflicting_prior_execution":
                            raise sources.ObservationError(
                                f"journal input {number} has conflicting prior-execution metadata"
                            ) from exc
                        if str(exc) == "conflicting_checked_repair":
                            raise sources.ObservationError(
                                f"journal input {number} has conflicting checked-repair metadata"
                            ) from exc
                        raise sources.ObservationError(f"journal input {number} has an unsupported genesis") from exc
                    known_codes = {
                        "unterminated_line", "unsupported_event_shape", "unsupported_event_type",
                        "invalid_or_duplicate_event_id", "noncontiguous_sequence", "invalid_recorded_time",
                        "inconsistent_recorded_hashes",
                    }
                    diagnostics.append({"source_line": lines,
                                        "code": str(exc) if str(exc) in known_codes else "malformed_json"})
                if review_request_byte_limit is not None and review_bytes > review_request_byte_limit:
                    raise sources.ObservationError("requested review correspondence exceeds the report byte bound")
    if genesis is None:
        raise sources.ObservationError(f"journal input {number} has no genesis")
    correspondences = []
    for snapshot in related:
        projection = snapshot["projection"]
        references = []
        for reference in projection["retained_references"]:
            event = observed.get(reference["sequence"])
            match = ("not_observed" if event is None else
                     "matching_metadata" if all(event[k] == reference[k]
                                                for k in ("event_digest", "target_digest")) else
                     "conflicting_metadata")
            references.append({**{k: reference[k] for k in
                                  ("pointer", "sequence", "event_digest", "target_digest")},
                               "correspondence": match})
        covered = projection["journal_event_count"] <= count
        correspondences.append({"snapshot_source_digest": snapshot["source_digest"],
                                "declared_event_count": projection["journal_event_count"],
                                "declared_prefix_observed": covered,
                                "retained_references": references,
                                "complete_metadata_correspondence": covered and all(
                                    r["correspondence"] == "matching_metadata" for r in references)})
    report = {
        "input_number": number, "source_digest": "sha256:" + source_hash.hexdigest(),
        "source_bytes": byte_count, "source_lines": lines, "genesis_digest": genesis,
        "complete_jsonl_input": not diagnostics, "diagnostics": diagnostics,
        "observed_event_count": count, "event_type_counts": dict(sorted(counts.items())),
        "events": list(details), "event_details_omitted": count - len(details),
        "latest_observed_event": details[-1] if details else None,
        "snapshot_correspondence": correspondences,
        "complete": not diagnostics and all(c["complete_metadata_correspondence"] for c in correspondences),
    }
    if reconstruction_links or prior_execution_links or parent_timeout_links or checked_repair_links:
        report["_link_observations"] = {"declarations": declarations, "prefixes": prefixes}
        if checked_repair_links:
            report["_link_observations"].update(records=observed, accepted_commits=repair_commits)
    if review_links is not None:
        report["_review_request_observations"] = {
            "links": review_links,
            "requests_without_observed_closure": [
                {"input_number": number, "genesis_digest": genesis, **_review_reference(event)}
                for sequence, event in observed.items() if sequence in unclosed
            ],
            "minimum_output_bytes": review_bytes,
        }
    return report


def _source_links(
    selected: dict[str, tuple[dict[str, Any], dict[str, Any]]], kind: str,
) -> list[dict[str, Any]]:
    links = []
    for journal, observation in selected.values():
        link = {"child_input_number": journal["input_number"],
                "child_genesis_digest": journal["genesis_digest"],
                **observation["declarations"][kind]}
        if "source_genesis_digest" in link:
            source = selected.get(link["source_genesis_digest"])
            if source is None:
                link["correspondence"] = "source_not_supplied"
            else:
                source_journal, source_observation = source
                link["source_input_number"] = source_journal["input_number"]
                sequence = source_observation["prefixes"].get(link["source_event_chain_digest"])
                if sequence is not None:
                    link.update(correspondence="matching_metadata", source_sequence=sequence,
                                source_line=sequence + 1)
                else:
                    link["correspondence"] = "not_observed"
        links.append(link)
    return links


def _checked_repair_reference(
    selected: dict[str, tuple[dict[str, Any], dict[str, Any]]],
    genesis: str, digest: str, expected: set[str],
) -> dict[str, Any]:
    result = {"event_digest": digest, "source_input_number": None, "reference": None,
              "correspondence": "source_not_supplied"}
    if genesis not in selected:
        return result
    journal, observation = selected[genesis]
    result["source_input_number"] = journal["input_number"]
    sequence = observation["prefixes"].get(digest)
    if sequence is None:
        result["correspondence"] = "not_observed"
        return result
    if sequence == 0:
        result["reference"] = {"sequence": 0, "source_line": 1, "event_digest": digest,
                               "target_digest": None, "event_type": None}
        result["correspondence"] = "conflicting_metadata"
        return result
    record = observation["records"][sequence]
    result["reference"] = {key: record[key] for key in (
        "sequence", "source_line", "event_digest", "target_digest", "event_type",
    )}
    result["correspondence"] = (
        "matching_metadata" if record["event_type"] in expected else "conflicting_metadata"
    )
    return result


def _checked_repair_links(
    selected: dict[str, tuple[dict[str, Any], dict[str, Any]]],
) -> list[dict[str, Any]]:
    links = []
    for child, observation in selected.values():
        declaration = observation["declarations"]["checked_repair"]
        link = {"child_input_number": child["input_number"],
                "child_genesis_digest": child["genesis_digest"],
                "declaration": declaration["declaration"]}
        if declaration["declaration"] == "checked_repair_resume":
            source, repair = declaration["source_genesis_digest"], declaration["repair_genesis_digest"]
            link["source_genesis_digest"], link["repair_genesis_digest"] = source, repair
            for name, expected in (
                ("failure", {"focused_validation", "authoritative_validation"}),
                ("diagnosis", {"failure_diagnosis"}), ("classification", {"repair_classification"}),
            ):
                link[name] = _checked_repair_reference(selected, source, declaration[name + "_digest"], expected)
            accepted = _checked_repair_reference(
                selected, repair, declaration["repair_event_chain_digest"], {"implementation_accepted"},
            )
            accepted.update(declared_accepted_commit=declaration["repair_accepted_commit"],
                            observed_accepted_commit=None, commit_correspondence="not_observed")
            if accepted["correspondence"] == "matching_metadata":
                commit = selected[repair][1]["accepted_commits"][accepted["reference"]["sequence"]]
                accepted["observed_accepted_commit"] = commit
                if commit is not None:
                    accepted["commit_correspondence"] = (
                        "matching_metadata" if commit == declaration["repair_accepted_commit"]
                        else "conflicting_metadata"
                    )
            link["repair"] = accepted
        links.append(link)
    return links


def build_execution_run(
    record: dict[str, Any], manifests: set[str], *,
    review_receipts: list[dict[str, Any]] | None = None,
    command_output_numbers: dict[str, list[int]] | None = None,
) -> dict[str, Any]:
    run = {
        "run_id": record["identity"], "source_digest": record["source_digest"],
        "plan_path": record["plan_path"], "state": record["state"],
        "event_count": record["event_count"], "counters": record["counters"],
        "reason_codes": record["reason_codes"],
    }
    if "projection" in record:
        projection = record["projection"]
        references = []
        for reference in projection["retained_references"]:
            manifest = reference.get("manifest_digest")
            row = {
                **reference,
                "manifest_input_match": (
                    "not_observed" if manifest is None else
                    "matching_bytes" if manifest in manifests else "no_matching_bytes"
                ),
            }
            if review_receipts is not None and "receipt_digest" in reference:
                receipt = reference["receipt_digest"]
                numbers = [
                    source["input_number"] for source in review_receipts
                    if source["source_digest"] == receipt
                ] if receipt is not None else []
                row.update(
                    receipt_input_match=(
                        "not_observed" if receipt is None else
                        "matching_bytes" if numbers else "no_matching_bytes"
                    ),
                    receipt_input_numbers=numbers,
                )
            if command_output_numbers is not None and reference.get("command_outputs") is not None:
                outputs = []
                for command in reference["command_outputs"]:
                    output = command["output_digest"]
                    numbers = command_output_numbers.get(output, []) if output is not None else []
                    outputs.append({
                        **command,
                        "output_input_match": (
                            "not_observed" if output is None else
                            "matching_bytes" if numbers else "no_matching_bytes"
                        ),
                        "output_input_numbers": numbers,
                    })
                row["command_outputs"] = outputs
            references.append(row)
        run["projection"] = {**projection, "retained_references": references}
        if review_receipts is not None:
            run["projection"]["receipt_verified"] = "not_observed"
    return run


def summarize(
    paths: list[str], snapshots: list[dict[str, Any]], *, reconstruction_links: bool = False,
    prior_execution_links: bool = False, parent_timeout_links: bool = False,
    review_request_links: bool = False, review_request_byte_limit: int | None = None,
    checked_repair_links: bool = False,
) -> dict[str, Any]:
    projections = [s for s in snapshots if "projection" in s]
    journals: list[dict[str, Any]] = []
    seen: dict[str, str] = {}
    duplicates = 0
    review_bytes = 0
    for number, path in enumerate(paths, 1):
        journal = observe(path, number, projections, reconstruction_links=reconstruction_links,
                          prior_execution_links=prior_execution_links,
                          parent_timeout_links=parent_timeout_links,
                          review_request_links=review_request_links,
                          review_request_byte_limit=review_request_byte_limit,
                          checked_repair_links=checked_repair_links)
        genesis, source = journal["genesis_digest"], journal["source_digest"]
        if genesis in seen:
            if seen[genesis] != source:
                raise sources.ObservationError("selected journals conflict for one declared genesis")
            duplicates += 1
            continue
        seen[genesis] = source
        if review_request_links:
            review_bytes += journal["_review_request_observations"]["minimum_output_bytes"]
            if review_request_byte_limit is not None and review_bytes > review_request_byte_limit:
                raise sources.ObservationError("requested review correspondence exceeds the report byte bound")
        journals.append(journal)
    report = {"journals": journals, "duplicate_inputs_ignored": duplicates,
            "complete": all(j["complete"] for j in journals),
            "unmatched_snapshot_digests": [s["source_digest"] for s in projections
                                           if s["projection"]["genesis_digest"] not in seen],
            "observation_scope": "selected_source_prefix_only",
            "hash_relations": "local_metadata_only", "journal_verified": "not_observed",
            "causal_attribution": "not_observed", "execution_authority": "not_observed"}
    if reconstruction_links or prior_execution_links or parent_timeout_links or checked_repair_links:
        # One optional prefix index per source, removed from every public journal.
        selected = {j["genesis_digest"]: (j, j.pop("_link_observations")) for j in journals}
        if reconstruction_links:
            report["reconstruction_links"] = _source_links(selected, "reconstruction")
        if prior_execution_links:
            report["prior_execution_links"] = _source_links(selected, "prior_execution")
        if parent_timeout_links:
            report["parent_timeout_links"] = _source_links(selected, "parent_timeout")
        if checked_repair_links:
            report["checked_repair_links"] = _checked_repair_links(selected)
    if review_request_links:
        links, requests = [], []
        for journal in journals:
            observation = journal.pop("_review_request_observations")
            links.extend(observation["links"])
            requests.extend(observation["requests_without_observed_closure"])
        report["review_request_links"] = {
            "links": links, "requests_without_observed_closure": requests,
        }
    return report


def render(report: dict[str, Any]) -> str:
    lines = ["## Explicit execution journal observations (advisory only)",
             "selected_source_prefix_only; journal_verified=not_observed; "
             "causal_attribution=not_observed; execution_authority=not_observed"]
    for journal in report["journals"]:
        lines.append(f"- input={journal['input_number']} source_digest={journal['source_digest']} "
                     f"genesis_digest={journal['genesis_digest']} observed_events={journal['observed_event_count']} "
                     f"source_bytes={journal['source_bytes']} source_lines={journal['source_lines']} "
                     f"complete_jsonl_input={journal['complete_jsonl_input']} complete={journal['complete']} "
                     f"event_details_omitted={journal['event_details_omitted']}")
        lines.append(f"  observed event_type_counts: {journal['event_type_counts']}")
        for event in journal["events"]:
            lines.append("  event: " + json.dumps(event, sort_keys=True))
        for diagnostic in journal["diagnostics"]:
            lines.append("  prefix diagnostic: " + json.dumps(diagnostic, sort_keys=True))
        for correspondence in journal["snapshot_correspondence"]:
            lines.append("  supplied snapshot metadata correspondence: " + json.dumps(correspondence, sort_keys=True))
    if "reconstruction_links" in report:
        lines.append("### Declared reconstruction source correspondence (metadata only)")
        for link in report["reconstruction_links"]:
            lines.append("  reconstruction: " + json.dumps(link, sort_keys=True))
    if "prior_execution_links" in report:
        lines.append("### Declared accepted prior-execution source correspondence (metadata only)")
        for link in report["prior_execution_links"]:
            lines.append("  prior execution: " + json.dumps(link, sort_keys=True))
    if "parent_timeout_links" in report:
        lines.append("### Declared parent-validation-timeout source correspondence (metadata only)")
        for link in report["parent_timeout_links"]:
            lines.append("  parent timeout: " + json.dumps(link, sort_keys=True))
    if "checked_repair_links" in report:
        lines.append("### Declared checked-repair source correspondence (metadata only)")
        for link in report["checked_repair_links"]:
            lines.append("  checked repair: " + json.dumps(link, sort_keys=True))
    if "review_request_links" in report:
        lines.append("### Declared review-request correspondence (metadata only)")
        for link in report["review_request_links"]["links"]:
            lines.append("  review request link: " + json.dumps(link, sort_keys=True))
        for request in report["review_request_links"]["requests_without_observed_closure"]:
            lines.append("  request without observed closure: " + json.dumps(request, sort_keys=True))
    lines.append(f"- duplicate_inputs_ignored={report['duplicate_inputs_ignored']} "
                 f"unmatched_snapshot_digests={report['unmatched_snapshot_digests']}")
    return "\n".join(lines)
