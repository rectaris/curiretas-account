"""Metadata-only observations of explicitly selected OMP version-3 session logs.

This module reads no configuration, discovers no sessions and grants no authority.
Intervals measure recorded model responses and tool requests/replies, not background
process lifetimes. Private bodies, arguments and identifiers never enter the report.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import observation_inputs

MAX_BYTES = 64 * 1024 * 1024
MAX_LINE_BYTES = 8 * 1024 * 1024
MAX_RECORDS = 200_000
MAX_DETAILS = 20
TOOLS = frozenset(("read", "write", "edit", "bash", "eval", "find", "grep", "glob",
                   "task", "wait", "todo", "ask", "web_search"))


def fingerprint(value: bytes | str) -> str:
    if isinstance(value, str):
        value = json.dumps(value, ensure_ascii=True).encode("ascii")
    return "sha256:" + hashlib.sha256(value).hexdigest()


def timestamp(value: Any) -> float | None:
    try:
        if isinstance(value, str):
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                return None
            result = parsed.timestamp()
        elif type(value) in (int, float) and math.isfinite(value):
            result = value / 1000
        else:
            return None
        datetime.fromtimestamp(result, timezone.utc)
        return result if math.isfinite(result) else None
    except (ValueError, OverflowError, OSError):
        return None


def iso(value: float | None) -> str | None:
    return datetime.fromtimestamp(value, timezone.utc).isoformat() if value is not None else None


def elapsed(value: Any) -> float | None:
    if type(value) not in (int, float):
        return None
    try:
        number = float(value)
    except (ValueError, OverflowError):
        return None
    return number / 1000 if math.isfinite(number) and number >= 0 else None


def union_seconds(intervals: list[tuple[float, float]]) -> float:
    total = 0.0
    start = end = None
    for left, right in sorted(intervals):
        if start is None:
            start, end = left, right
        elif left > end:
            total += end - start
            start, end = left, right
        else:
            end = max(end, right)
    return total + (end - start if start is not None else 0.0)


def statistics(values: list[float], records: int) -> dict[str, Any]:
    try:
        total = math.fsum(values) if values else None
    except OverflowError as exc:
        raise observation_inputs.ObservationError("OMP duration aggregate exceeds numeric representation") from exc
    return {"unit": "seconds", "observed": len(values), "not_observed": records - len(values),
            "sum": total, "minimum": min(values) if values else None,
            "maximum": max(values) if values else None,
            "mean": total / len(values) if values else None}



def error_observation(message: dict[str, Any], line: int, at: float | None, outcome: str) -> dict[str, Any]:
    # The observed v3 errorId is an opaque driver identifier, not an HTTP
    # status or service code. Do not infer a category from private prose.
    error_id = message.get("errorId")
    recovery = message.get("retryRecovery")
    recovery = recovery if isinstance(recovery, dict) else {}
    kind, status_value, attempt = recovery.get("kind"), recovery.get("status"), recovery.get("attempt")
    return {"line": line, "timestamp": iso(at), "outcome": outcome,
            "recorded_error_id": error_id if type(error_id) is int and 0 <= error_id <= 2**32 - 1 else None,
            "service_error_code": "not_observed", "service_error_category": "not_observed",
            "reported_recovery": {
                "kind": kind if isinstance(kind, str) and kind in {"auto-retry", "manual-retry"} else "not_observed",
                "status": status_value if isinstance(status_value, str) and status_value in
                    {"recovered", "pending", "failed", "aborted"} else "not_observed",
                "attempt": attempt if type(attempt) is int and 0 <= attempt <= 2**32 - 1 else None,
                "recorded_at": iso(timestamp(recovery.get("recoveredAt")))}}


def observe(path: str, input_number: int) -> tuple[dict[str, Any], list[tuple[float, float]]]:
    source = Path(path).absolute()
    if any(component in {".", ".."} for component in source.parts):
        raise observation_inputs.ObservationError(f"OMP input {input_number} contains path traversal")
    model: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    diagnostics: list[dict[str, Any]] = []
    starts: dict[str, list[dict[str, Any]]] = {}
    replies: dict[str, list[dict[str, Any]]] = {}
    uncorrelated_starts = uncorrelated_replies = 0
    uncorrelated_reply_errors = uncorrelated_reply_error_unknown = 0
    seen: dict[str, str] = {}
    source_hash = hashlib.sha256()
    session = None
    session_count = duplicates = lines = byte_count = 0
    invalid = False
    times: list[float] = []
    latest = None

    def diagnose(line: int, reason: str) -> None:
        diagnostics.append({"line": line, "reason": reason})

    with observation_inputs.acquire_source(source, input_number) as descriptor:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_BYTES:
            raise observation_inputs.ObservationError(f"OMP input {input_number} is not a regular file within the byte bound")
        os.set_blocking(descriptor, True)
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            while raw := stream.readline(MAX_LINE_BYTES + 1):
                lines += 1
                byte_count += len(raw)
                if byte_count > MAX_BYTES or len(raw) > MAX_LINE_BYTES or lines > MAX_RECORDS:
                    raise observation_inputs.ObservationError(f"OMP input {input_number} exceeds a parser resource bound")
                source_hash.update(raw)
                if not raw.endswith(b"\n"):
                    invalid = True
                    diagnose(lines, "unterminated_last_record")
                if not raw.strip():
                    continue
                try:
                    record = json.loads(raw.decode("utf-8"), object_pairs_hook=observation_inputs.unique_object,
                                        parse_constant=observation_inputs.reject_constant,
                                        parse_int=observation_inputs.bounded_number, parse_float=observation_inputs.bounded_number)
                    if not isinstance(record, dict):
                        raise ValueError("non-object record")
                except (UnicodeError, ValueError, OverflowError, RecursionError):
                    invalid = True
                    diagnose(lines, "invalid_json_record")
                    continue
                identifier = record.get("id")
                record_type = record.get("type")
                recognized = (record_type in ("session", "message") or
                              record_type == "custom" and record.get("customType") == "tool_execution_start")
                if recognized and (not isinstance(identifier, str) or not identifier.strip()):
                    if not raw.endswith(b"\n"):
                        diagnose(lines, "record_identity_not_observed")
                        continue
                    raise observation_inputs.ObservationError(f"OMP input {input_number} has a recognized record without an identity")
                if isinstance(identifier, str) and identifier.strip():
                    key = fingerprint(identifier)
                    content = fingerprint(json.dumps(record, sort_keys=True, separators=(",", ":")))
                    if key in seen:
                        if seen[key] != content:
                            raise observation_inputs.ObservationError(f"OMP input {input_number} has a conflicting record identity")
                        duplicates += 1
                        continue
                    seen[key] = content
                if session is None and record_type != "session":
                    if recognized:
                        raise observation_inputs.ObservationError(f"OMP input {input_number} has observations before its session header")
                    diagnose(lines, "preheader_metadata_not_attributed")
                    continue
                at = timestamp(record.get("timestamp"))
                bound_activity = False
                if record.get("type") == "session":
                    session_count += 1
                    if (type(record.get("version")) is not int or record["version"] != 3
                            or not isinstance(identifier, str) or not identifier):
                        raise observation_inputs.ObservationError(f"OMP input {input_number} has an unsupported session header")
                    session = fingerprint(identifier)
                    latest = {"line": lines, "timestamp": iso(at), "event": "session"}
                    bound_activity = True
                elif record.get("type") == "custom" and record.get("customType") == "tool_execution_start":
                    data = record.get("data")
                    data = data if isinstance(data, dict) else {}
                    call = data.get("toolCallId")
                    start = timestamp(data.get("startedAt"))
                    if start is not None:
                        times.append(start)
                    name = data.get("toolName")
                    item = {"line": lines, "time": start,
                            "tool": name if isinstance(name, str) and name in TOOLS else "not_observed"}
                    if not isinstance(call, str) or not call.strip():
                        diagnose(lines, "tool_start_identity_not_observed")
                        uncorrelated_starts += 1
                    else:
                        starts.setdefault(fingerprint(call), []).append(item)
                    latest = {"line": lines, "timestamp": iso(start if start is not None else at),
                              "event": "tool_request", "tool": item["tool"]}
                    bound_activity = True
                elif record.get("type") == "message":
                    message = record.get("message")
                    if not isinstance(message, dict):
                        diagnose(lines, "message_shape_not_observed")
                        continue
                    if message.get("role") == "assistant":
                        start, finish = timestamp(message.get("timestamp")), timestamp(message.get("completedAt"))
                        times.extend(point for point in (start, finish) if point is not None)
                        duration, ttft = elapsed(message.get("duration")), elapsed(message.get("ttft"))
                        outcome = message.get("stopReason")
                        if not isinstance(outcome, str) or outcome not in {"toolUse", "stop", "error", "aborted"}:
                            outcome = "not_observed"
                        if outcome == "not_observed":
                            diagnose(lines, "model_outcome_not_observed")
                        item = {"line": lines, "timestamp": iso(at), "duration_seconds": duration,
                                "ttft_seconds": ttft, "outcome": outcome, "start": start, "finish": finish}
                        model.append(item)
                        if duration is None or start is None or finish is None or finish < start:
                            diagnose(lines, "model_timing_incomplete")
                        if ttft is not None and duration is not None and ttft > duration:
                            diagnose(lines, "reported_ttft_exceeds_reported_duration")
                        if outcome in {"error", "aborted"}:
                            errors.append(error_observation(message, lines, at, outcome))
                        latest = {"line": lines, "timestamp": iso(at), "event": "model_response", "outcome": outcome}
                        bound_activity = True
                    elif message.get("role") == "toolResult":
                        call = message.get("toolCallId")
                        error = message.get("isError")
                        item = {"line": lines, "time": at, "reply_error": error if type(error) is bool else None}
                        if not isinstance(call, str) or not call.strip():
                            diagnose(lines, "tool_reply_identity_not_observed")
                            uncorrelated_replies += 1
                            uncorrelated_reply_errors += item["reply_error"] is True
                            uncorrelated_reply_error_unknown += item["reply_error"] is None
                        else:
                            replies.setdefault(fingerprint(call), []).append(item)
                        latest = {"line": lines, "timestamp": iso(at), "event": "tool_reply", "reply_error": item["reply_error"]}
                        bound_activity = True
                    elif message.get("role") == "user":
                        latest = {"line": lines, "timestamp": iso(at), "event": "user_message"}
                        bound_activity = True
                    else:
                        diagnose(lines, "message_role_not_observed")
                else:
                    diagnose(lines, "unrecognized_record_timing_not_attributed")
                if bound_activity:
                    if at is not None:
                        times.append(at)
                    else:
                        diagnose(lines, "record_timing_not_observed")
        after = os.fstat(descriptor)
        if observation_inputs.source_identity(before) != observation_inputs.source_identity(after):
            raise observation_inputs.ObservationError(f"OMP input {input_number} changed during acquisition")
    if session_count != 1 or session is None:
        raise observation_inputs.ObservationError(f"OMP input {input_number} requires exactly one version-3 session header")
    intervals = [(row["start"], row["finish"]) for row in model
                 if row["start"] is not None and row["finish"] is not None and row["finish"] >= row["start"]]
    tool_times: list[float] = []
    tool_details: list[dict[str, Any]] = []
    incomplete_tools = 0
    reply_errors = sum(row["reply_error"] is True for group in replies.values() for row in group)
    unknown_reply_errors = sum(row["reply_error"] is None for group in replies.values() for row in group)
    reply_errors += uncorrelated_reply_errors
    unknown_reply_errors += uncorrelated_reply_error_unknown
    for call in sorted(starts.keys() | replies.keys()):
        left, right = starts.get(call, []), replies.get(call, [])
        if len(left) != 1 or len(right) != 1:
            incomplete_tools += 1
            diagnose((left or right)[0]["line"], "tool_pair_missing_or_ambiguous")
            continue
        start, finish = left[0]["time"], right[0]["time"]
        if start is None or finish is None or finish < start:
            incomplete_tools += 1
            diagnose(right[0]["line"], "tool_pair_timing_incomplete")
            continue
        intervals.append((start, finish))
        duration = finish - start
        tool_times.append(duration)
        tool_details.append({"request_line": left[0]["line"], "reply_line": right[0]["line"],
                             "timestamp": iso(start), "duration_seconds": duration,
                             "tool": left[0]["tool"], "reply_error": right[0]["reply_error"]})
    response_times = [row["duration_seconds"] for row in model if row["duration_seconds"] is not None]
    first_tokens = [row["ttft_seconds"] for row in model if row["ttft_seconds"] is not None]
    covered = union_seconds(intervals) if intervals else None
    points = times + [point for interval in intervals for point in interval]
    wall = max(points) - min(points) if points else None
    slow_models = sorted(model, key=lambda row: row["duration_seconds"] if row["duration_seconds"] is not None else -1,
                         reverse=True)[:MAX_DETAILS]
    slow_models = [{key: value for key, value in row.items() if key not in {"start", "finish"}} for row in slow_models]
    result = {"input_number": input_number, "source_digest": "sha256:" + source_hash.hexdigest(),
              "session_digest": session, "format_version": 3, "source_bytes": byte_count, "source_lines": lines,
              "parse_status": "incomplete" if invalid else "parsed", "duplicate_records_ignored": duplicates,
              "model_responses": len(model), "reported_response_duration": statistics(response_times, len(model)),
              "model_outcome_not_observed": sum(row["outcome"] == "not_observed" for row in model),
              "reported_ttft": statistics(first_tokens, len(model)),
              "tool_requests": sum(map(len, starts.values())) + uncorrelated_starts,
              "tool_replies": sum(map(len, replies.values())) + uncorrelated_replies,
              "uncorrelated_tool_requests": uncorrelated_starts,
              "uncorrelated_tool_replies": uncorrelated_replies,
              "tool_request_reply_duration": statistics(
                  tool_times, len(starts.keys() | replies.keys()) + uncorrelated_starts + uncorrelated_replies),
              "incomplete_tool_pairs": incomplete_tools, "tool_reply_errors": reply_errors,
              "tool_reply_error_not_observed": unknown_reply_errors,
              "timing": {"unit": "seconds", "recorded_interval_sum": math.fsum(b - a for a, b in intervals) if intervals else None,
                         "recorded_interval_union": covered, "wall_span": wall,
                         "uncovered_recorded_span": max(0.0, wall - covered) if wall is not None and covered is not None else None,
                         "intervals_observed": len(intervals), "span_start": iso(min(points)) if points else None,
                         "span_end": iso(max(points)) if points else None},
              "retained_errors": errors[:MAX_DETAILS], "retained_error_count": len(errors),
              "error_details_omitted": max(0, len(errors) - MAX_DETAILS),
              "diagnostics": diagnostics[:MAX_DETAILS], "diagnostic_count": len(diagnostics),
              "diagnostics_omitted": max(0, len(diagnostics) - MAX_DETAILS),
              "slow_model_responses": slow_models, "model_details_omitted": max(0, len(model) - MAX_DETAILS),
              "slow_tool_replies": sorted(tool_details, key=lambda row: row["duration_seconds"], reverse=True)[:MAX_DETAILS],
              "tool_details_omitted": max(0, len(tool_details) - MAX_DETAILS), "last_recorded_activity": latest,
              "not_observed": ["billed_cost", "provider_tokens", "internal_reasoning", "delay_cause",
                               "background_process_duration", "formal_review_or_correction_state", "execution_authority"]}
    return result, intervals


def summarize(paths: list[str]) -> dict[str, Any]:
    sessions: list[dict[str, Any]] = []
    inventory: list[dict[str, Any]] = []
    seen: dict[str, str] = {}
    intervals: list[tuple[float, float]] = []
    for number, path in enumerate(paths, 1):
        report, observed = observe(path, number)
        identity, content = report["session_digest"], report["source_digest"]
        previous = seen.get(identity)
        if previous is not None and previous != content:
            raise observation_inputs.ObservationError("OMP inputs contain conflicting snapshots of one session")
        inventory.append({"input_number": number, "source_digest": content,
                          "status": "duplicate_ignored" if previous is not None else "included"})
        if previous is not None:
            continue
        seen[identity] = content
        sessions.append(report)
        intervals.extend(observed)
    return {"authority": "advisory_only", "inputs": inventory, "sessions": sessions,
            "recorded_interval_sum_seconds": math.fsum(b - a for a, b in intervals) if intervals else None,
            "recorded_interval_union_seconds": union_seconds(intervals) if intervals else None,
            "complete_jsonl_inputs": all(row["parse_status"] == "parsed" for row in sessions),
            "workflow_acceptance": "not_observed"}


def render(report: dict[str, Any]) -> str:
    lines = ["# Explicit OMP session observations (advisory only)",
             "Recorded tool request/reply intervals are not background process lifetimes.",
             "No log bodies, arguments, credential values or inferred causes are reported."]
    lines.extend((
        "Input inventory: " + json.dumps(report["inputs"], sort_keys=True),
        "All-session intervals: " + json.dumps({key: report[key] for key in
            ("recorded_interval_sum_seconds", "recorded_interval_union_seconds",
             "complete_jsonl_inputs", "workflow_acceptance")}, sort_keys=True)))
    for session in report["sessions"]:
        timing = session["timing"]
        lines.extend((f"Input {session['input_number']}: {session['source_digest']} ({session['parse_status']})",
                      f"  Responses: {session['model_responses']}; reported duration: {session['reported_response_duration']}",
                      f"  Reported TTFT: {session['reported_ttft']}",
                      f"  Tool request/reply duration: {session['tool_request_reply_duration']}",
                      f"  Recorded intervals: sum={timing['recorded_interval_sum']}s; union={timing['recorded_interval_union']}s; wall span={timing['wall_span']}s; uncovered span={timing['uncovered_recorded_span']}s",
                      f"  Incomplete tools={session['incomplete_tool_pairs']}; retained errors={session['retained_error_count']}; diagnostics={session['diagnostic_count']}",
                      f"  Unknown model outcomes={session['model_outcome_not_observed']}",
                      "  Observation counts: " + json.dumps({key: session[key] for key in
                          ("duplicate_records_ignored", "tool_requests", "tool_replies",
                           "uncorrelated_tool_requests", "uncorrelated_tool_replies",
                           "tool_reply_errors", "tool_reply_error_not_observed")}, sort_keys=True),
                      "  Omitted source references: " + json.dumps({key: session[key] for key in
                          ("model_details_omitted", "tool_details_omitted", "error_details_omitted",
                           "diagnostics_omitted")}, sort_keys=True),
                      "  Source references: " + json.dumps({key: session[key] for key in
                          ("slow_model_responses", "slow_tool_replies", "retained_errors",
                           "diagnostics", "last_recorded_activity")}, sort_keys=True)))
    return "\n".join(lines)
