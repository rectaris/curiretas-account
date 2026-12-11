#!/usr/bin/env python3
"""Normalize an external Codex session transcript into agent log format."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import agent_log_manifest


SECRET_KEY_RE = re.compile(r"(token|secret|password|passwd|api[_-]?key|authorization|credential|private[_-]?key)", re.I)
SECRET_VALUE_RE = re.compile(r"(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{16,}|xox[baprs]-[A-Za-z0-9-]{16,})")
MAX_STRING = 12000
TRANSCRIPT_REL = "raw/transcript.jsonl"


class ImportErrorWithContext(Exception):
    """Raised when transcript import cannot be completed."""


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def repo_root() -> Path:
    current = Path.cwd().resolve()
    for candidate in (current, *current.parents):
        if (candidate / ".git").exists():
            return candidate
    return current


def safe_name(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "-", value.strip())
    return cleaned.strip("-")[:120] or "codex-run"


def default_run_id(source: Path) -> str:
    existing = os.environ.get("CODEX_AGENT_LOG_RUN_ID") or os.environ.get("AGENT_LOG_RUN_ID")
    if existing:
        return safe_name(existing)
    session = os.environ.get("CODEX_SESSION_ID") or os.environ.get("CODEX_THREAD_ID")
    if session:
        date_prefix = datetime.now(timezone.utc).strftime("%Y%m%d")
        digest = hashlib.sha256(f"{repo_root()}:{session}".encode("utf-8", errors="replace")).hexdigest()[:10]
        return f"{date_prefix}-codex-{digest}"
    return safe_name(source.stem)


def redact(value: Any, key: str = "") -> Any:
    if SECRET_KEY_RE.search(key):
        return "[REDACTED]"
    if isinstance(value, str):
        redacted = SECRET_VALUE_RE.sub("[REDACTED]", value)
        if len(redacted) > MAX_STRING:
            return {
                "truncated": True,
                "length": len(redacted),
                "sha256": hashlib.sha256(redacted.encode("utf-8", errors="replace")).hexdigest(),
                "head": redacted[:MAX_STRING],
            }
        return redacted
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, dict):
        return {str(item_key): redact(item_value, str(item_key)) for item_key, item_value in value.items()}
    return value


def content_text(value: Any) -> str:
    redacted = redact(value)
    if isinstance(redacted, str):
        return redacted
    return json.dumps(redacted, ensure_ascii=False, sort_keys=True)


def extract_message_content(content: Any) -> str:
    if isinstance(content, str):
        return content_text(content)
    if not isinstance(content, list):
        return content_text(content)
    parts: list[str] = []
    for item in content:
        if isinstance(item, dict):
            item_type = item.get("type")
            if item_type in {"reasoning", "redacted_reasoning"}:
                continue
            for key in ("text", "input_text", "output_text"):
                if isinstance(item.get(key), str):
                    parts.append(content_text(item[key]))
                    break
            else:
                parts.append(content_text(item))
        else:
            parts.append(content_text(item))
    return "\n".join(part for part in parts if part)


def nested_turn_id(raw: dict[str, Any], line_number: int) -> str:
    payload = raw.get("payload")
    if isinstance(payload, dict):
        metadata = payload.get("internal_chat_message_metadata_passthrough")
        if isinstance(metadata, dict) and metadata.get("turn_id"):
            return str(metadata["turn_id"])
        if payload.get("turn_id"):
            return str(payload["turn_id"])
    if raw.get("turn_id"):
        return str(raw["turn_id"])
    return f"source-line-{line_number}"


def model_context_payloads(
    raw: dict[str, Any], payload: dict[str, Any], top_type: str, payload_type: str
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Locate the turn-context and session-meta objects a record reports.

    A shape is read only when the record's own type names it, and the nested
    object of that name is preferred when the record carries one. Binding the
    shape to the record type is what keeps an observation from claiming a
    shape the record never reported: the type is written by the source and
    read by unrelated parts of this importer, so it is not something a
    forged observation can grant itself.
    """

    turn_context: dict[str, Any] | None = None
    session_meta: dict[str, Any] | None = None
    record_types = {top_type, payload_type}
    if "turn_context" in record_types:
        nested = payload.get("turn_context")
        turn_context = nested if isinstance(nested, dict) else (payload or raw)
    if "session_meta" in record_types:
        nested = payload.get("session_meta")
        session_meta = nested if isinstance(nested, dict) else (payload or raw)
    return turn_context, session_meta


def transcript_model_observation(
    raw: dict[str, Any],
    payload: dict[str, Any],
    top_type: str,
    payload_type: str,
    session_id: Any,
) -> dict[str, Any] | None:
    """Build the record's model observation from allowlisted source fields.

    A record reports one source shape, named by its own record type, and the
    observation stays inside what that shape can observe. A turn reports what
    the runtime used for that turn; it is not a request the caller made, not
    proof that a provider resolved the identifier, and not the session's
    provider context. A session reports the provider context and the session
    identity, and makes no statement about any turn.
    """

    turn_context, session_meta = model_context_payloads(raw, payload, top_type, payload_type)
    if turn_context is not None:
        return agent_log_manifest.build_model_observation(
            "transcript_turn_context",
            runtime_model=turn_context.get("model"),
            runtime_effort=turn_context.get("effort"),
            session_id=session_id,
            turn_id=turn_context.get("turn_id"),
            root_turn_id=turn_context.get("root_turn_id"),
        )
    if session_meta is not None:
        if not isinstance(session_id, str):
            session_id = session_meta.get("id")
        return agent_log_manifest.build_model_observation(
            "transcript_session_meta",
            model_provider=session_meta.get("model_provider"),
            cli_version=session_meta.get("cli_version"),
            session_id=session_id,
        )
    return None


def normalize_record(raw: dict[str, Any], run_id: str, line_number: int) -> dict[str, Any]:
    payload = raw.get("payload") if isinstance(raw.get("payload"), dict) else {}
    assert isinstance(payload, dict)
    top_type = str(raw.get("type") or "unknown")
    payload_type = str(payload.get("type") or top_type)
    custom_tool_record = top_type == "response_item" and payload_type in {
        "custom_tool_call", "custom_tool_call_output",
    }
    created_at = str(raw.get("timestamp") or payload.get("created_at") or utc_now())
    metadata = {
        "source_line": line_number,
        "source_type": top_type,
        "payload_type": payload_type,
    }
    if payload.get("call_id"):
        call_id = str(payload["call_id"])
        metadata["call_id"] = redact(call_id) if custom_tool_record else call_id
    if payload.get("id"):
        metadata["item_id"] = str(payload["id"])
    for candidate in (raw.get("session_id"), payload.get("session_id")):
        if isinstance(candidate, str) and candidate:
            metadata["session_id"] = candidate
    passthrough = payload.get("internal_chat_message_metadata_passthrough")
    if isinstance(passthrough, dict) and isinstance(passthrough.get("session_id"), str):
        metadata["session_id"] = passthrough["session_id"]
    provider_keys = {
        "provider_input_tokens": {"input_tokens"},
        "provider_cached_input_tokens": {"cached_input_tokens", "cached_tokens"},
        "provider_output_tokens": {"output_tokens"},
        "provider_reasoning_tokens": {"reasoning_tokens", "reasoning_output_tokens"},
    }
    usage_containers = [] if custom_tool_record else provider_usage_containers(payload)
    if payload_type == "token_count" and isinstance(payload.get("info"), dict):
        usage_containers.append(payload["info"])
    provider_usage = {
        metric: max(values)
        for metric, names in provider_keys.items()
        if (values := [
            number
            for usage in usage_containers
            for number in find_numeric_values(usage, names)
        ])
    }
    if provider_usage:
        metadata["provider_usage"] = provider_usage
    model_observation = transcript_model_observation(
        raw, payload, top_type, payload_type, metadata.get("session_id")
    )
    if model_observation is not None:
        metadata["model_observation"] = model_observation
    if payload_type == "review_packet_start":
        packet_digest = payload.get("review_packet_digest")
        inherited_turns = payload.get("inherited_turns")
        session_id = payload.get("session_id")
        if (
            isinstance(packet_digest, str)
            and re.fullmatch(r"sha256:[0-9a-f]{64}", packet_digest)
            and isinstance(inherited_turns, int)
            and not isinstance(inherited_turns, bool)
            and inherited_turns >= 0
            and isinstance(session_id, str)
            and session_id
        ):
            metadata.update({
                "review_packet_digest": packet_digest,
                "inherited_turns": inherited_turns,
                "session_id": session_id,
            })

    if top_type == "response_item" and payload_type == "message":
        role = str(payload.get("role") or "system_event")
        if role not in {"user", "assistant"}:
            role = "system_event"
        content = extract_message_content(payload.get("content"))
        record_type = "message"
    elif top_type == "response_item" and payload_type == "function_call":
        role = "tool"
        record_type = "tool_call"
        content = content_text(
            {
                "name": payload.get("name"),
                "arguments": payload.get("arguments"),
                "call_id": payload.get("call_id"),
            }
        )
    elif top_type == "response_item" and payload_type == "custom_tool_call":
        role = "tool"
        record_type = "tool_call"
        call = {
            "name": payload.get("name"),
            "input": payload.get("input"),
            "call_id": payload.get("call_id"),
        }
        if "namespace" in payload:
            call["namespace"] = payload["namespace"]
        content = content_text(call)
    elif top_type == "response_item" and payload_type in {"function_call_output", "custom_tool_call_output"}:
        role = "tool"
        record_type = "tool_result"
        content = content_text(payload.get("output", ""))
        if payload_type == "custom_tool_call_output" and "name" in payload:
            metadata["tool_name"] = redact(payload["name"])
    elif top_type == "event_msg" and payload_type == "user_message":
        role = "user"
        record_type = "message"
        content = content_text(payload.get("message", ""))
    elif payload_type == "review_packet_start":
        role = "system_event"
        record_type = "review_packet_start"
        content = ""
    else:
        role = "system_event"
        record_type = "system_event"
        content = content_text({"type": payload_type, "message": payload.get("message")})

    return {
        "schema_version": 1,
        "record_type": record_type,
        "created_at": created_at,
        "run_id": run_id,
        "turn_id": nested_turn_id(raw, line_number),
        "role": role,
        "content": content,
        "metadata": metadata,
    }


def load_source_records(source: Path, run_id: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for line_number, line in enumerate(source.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
        except Exception as exc:
            raise ImportErrorWithContext(f"{source}: line {line_number} is not valid JSON: {exc}") from exc
        if not isinstance(raw, dict):
            raise ImportErrorWithContext(f"{source}: line {line_number} must be a JSON object")
        records.append(normalize_record(raw, run_id, line_number))
    if not records:
        raise ImportErrorWithContext(f"{source}: no transcript records found")
    return records


def find_numeric_values(value: Any, names: set[str]) -> list[int]:
    found: list[int] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if key in names and isinstance(item, int) and not isinstance(item, bool) and item >= 0:
                found.append(item)
            found.extend(find_numeric_values(item, names))
    elif isinstance(value, list):
        for item in value:
            found.extend(find_numeric_values(item, names))
    return found


def provider_usage_containers(payload: dict[str, Any]) -> list[Any]:
    containers: list[Any] = []
    stack: list[Any] = [payload]
    while stack:
        value = stack.pop()
        if isinstance(value, dict):
            for key, item in value.items():
                if key in {"usage", "token_usage", "total_token_usage", "last_token_usage"}:
                    containers.append(item)
                elif isinstance(item, (dict, list)):
                    stack.append(item)
        elif isinstance(value, list):
            stack.extend(value)
    return containers


def source_resource_observations(source: Path) -> dict[str, Any]:
    observations = agent_log_manifest.not_observed_resource_observations()
    session_id: str | None = None
    model_response_count = 0
    compaction_count = 0
    tool_call_count = 0
    provider_keys = {
        "provider_input_tokens": {"input_tokens"},
        "provider_cached_input_tokens": {"cached_input_tokens", "cached_tokens"},
        "provider_output_tokens": {"output_tokens"},
        "provider_reasoning_tokens": {"reasoning_tokens", "reasoning_output_tokens"},
    }
    provider_values: dict[str, list[int]] = {key: [] for key in provider_keys}
    for line in source.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        raw = json.loads(line)
        if not isinstance(raw, dict):
            continue
        if "record_type" in raw:
            metadata = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
            if isinstance(metadata.get("session_id"), str):
                session_id = metadata["session_id"]
            if raw.get("role") == "assistant" and raw.get("record_type") == "message":
                model_response_count += 1
            if raw.get("record_type") == "tool_call":
                tool_call_count += 1
            if metadata.get("payload_type") in {"context_compacted", "compacted", "compact"}:
                compaction_count += 1
            usage = metadata.get("provider_usage")
            if isinstance(usage, dict):
                for metric in provider_keys:
                    value = usage.get(metric)
                    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                        provider_values[metric].append(value)
            continue
        payload = raw.get("payload") if isinstance(raw.get("payload"), dict) else {}
        assert isinstance(payload, dict)
        metadata = payload.get("internal_chat_message_metadata_passthrough")
        if isinstance(metadata, dict) and isinstance(metadata.get("session_id"), str):
            session_id = metadata["session_id"]
        for candidate in (raw.get("session_id"), payload.get("session_id")):
            if isinstance(candidate, str) and candidate:
                session_id = candidate
        top_type = str(raw.get("type") or "")
        payload_type = str(payload.get("type") or top_type)
        if top_type == "response_item" and payload_type == "message" and payload.get("role") == "assistant":
            model_response_count += 1
        if top_type == "response_item" and payload_type in {"function_call", "custom_tool_call"}:
            tool_call_count += 1
        if payload_type in {"context_compacted", "compacted", "compact"}:
            compaction_count += 1
        usage_containers = (
            []
            if top_type == "response_item" and payload_type in {"custom_tool_call", "custom_tool_call_output"}
            else provider_usage_containers(payload)
        )
        if payload_type == "token_count" and isinstance(payload.get("info"), dict):
            usage_containers.append(payload["info"])
        for metric, names in provider_keys.items():
            for usage in usage_containers:
                provider_values[metric].extend(find_numeric_values(usage, names))
    observations["root_session_identity"] = agent_log_manifest.observed_session_identity(session_id)
    observations["evidence_digests"]["external_transcript"] = agent_log_manifest.file_digest(source)
    for metric, values in provider_values.items():
        observations["metrics"][metric] = agent_log_manifest.observed_metric(
            max(values) if values else None,
            "provider",
        )
    observations["metrics"]["model_response_count"] = agent_log_manifest.observed_metric(
        model_response_count, "deterministic_proxy"
    )
    observations["metrics"]["compaction_count"] = agent_log_manifest.observed_metric(
        compaction_count, "deterministic_proxy"
    )
    observations["metrics"]["tool_call_count"] = agent_log_manifest.observed_metric(
        tool_call_count, "deterministic_proxy"
    )
    return observations


def write_json(path: Path, value: Any) -> None:
    write_text_atomic(path, json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n")


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    write_text_atomic(
        path,
        "".join(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n" for record in records),
    )


def write_text_atomic(path: Path, content: str) -> None:
    descriptor, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(content)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def update_redaction_report(run_dir: Path, redaction_status: str) -> None:
    report = run_dir / "redaction-report.md"
    section = "\n".join(
        [
            "## External Transcript Import",
            "",
            "- created_by: .project-agent-workflow/scripts/import-codex-transcript.py",
            "- scope: external Codex session transcript normalized into raw/transcript.jsonl.",
            f"- redaction_status: {redaction_status}",
            "- redaction: obvious secret-like keys and common token patterns are replaced with [REDACTED]; reasoning content items are excluded.",
            "",
        ]
    )
    if not report.exists():
        report.write_text("# Redaction Report\n\n" + section, encoding="utf-8")
        return
    text = report.read_text(encoding="utf-8")
    if "## External Transcript Import" not in text:
        report.write_text(text.rstrip() + "\n\n" + section, encoding="utf-8")


def import_transcript(source: Path, run_dir: Path, run_id: str, redaction_status: str, overwrite: bool) -> Path:
    if not source.is_file():
        raise ImportErrorWithContext(f"transcript source does not exist: {source}")
    raw_dir = run_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    target = run_dir / TRANSCRIPT_REL
    if target.exists() and not overwrite:
        agent_log_manifest.record_transcript(
            run_dir,
            run_id,
            redaction_status,
            source_resource_observations(target),
        )
        update_redaction_report(run_dir, redaction_status)
        return target
    records = load_source_records(source, run_id)
    write_jsonl(target, records)
    agent_log_manifest.record_transcript(
        run_dir,
        run_id,
        redaction_status,
        source_resource_observations(target),
    )
    update_redaction_report(run_dir, redaction_status)
    return target


def self_test() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source = root / "session.jsonl"
        source.write_text(
            "\n".join(
                [
                    json.dumps(
                        {
                            "timestamp": "2026-07-05T00:00:00Z",
                            "type": "response_item",
                            "payload": {
                                "type": "message",
                                "role": "user",
                                "content": [{"type": "input_text", "text": "hello"}],
                                "internal_chat_message_metadata_passthrough": {"turn_id": "turn-1"},
                            },
                        }
                    ),
                    json.dumps(
                        {
                            "timestamp": "2026-07-05T00:00:01Z",
                            "type": "response_item",
                            "payload": {
                                "type": "message",
                                "role": "assistant",
                                "content": [{"type": "output_text", "text": "done"}],
                                "internal_chat_message_metadata_passthrough": {"turn_id": "turn-1"},
                            },
                        }
                    ),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        run_dir = root / ".agent-logs/self-test"
        target = import_transcript(source, run_dir, "self-test", "redacted", overwrite=False)
        records = [json.loads(line) for line in target.read_text(encoding="utf-8").splitlines()]
        if [record["role"] for record in records] != ["user", "assistant"]:
            raise AssertionError("self-test roles did not match")
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        if manifest["coverage"]["external_transcript"]["status"] != "present":
            raise AssertionError("self-test manifest did not record transcript coverage")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", nargs="?")
    parser.add_argument("--run-id")
    parser.add_argument("--run-dir")
    parser.add_argument("--redaction-status", choices=("redacted", "pending_review"), default="pending_review")
    parser.add_argument("--overwrite", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        try:
            self_test()
        except Exception as exc:
            print(f"codex transcript import self-test failed: {exc}", file=sys.stderr)
            return 1
        print("codex transcript import self-test passed")
        return 0

    if not args.source:
        parser.error("source is required unless --self-test is used")
    source = Path(args.source).expanduser().resolve()
    run_id = safe_name(args.run_id) if args.run_id else default_run_id(source)
    run_dir = Path(args.run_dir).expanduser().resolve() if args.run_dir else repo_root() / ".agent-logs" / run_id
    try:
        target = import_transcript(source, run_dir, run_id, args.redaction_status, args.overwrite)
    except ImportErrorWithContext as exc:
        print(f"codex transcript import failed: {exc}", file=sys.stderr)
        return 1
    print(target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
