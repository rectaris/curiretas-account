#!/usr/bin/env python3
"""Run one read-only capability request through an isolated OpenCode Go process.

Everything specific to OpenCode lives here: the backend configuration, the
fail-closed runtime probe, the Bubblewrap argv, the relay binding, the JSON
event parser and the classification of every way a run can end. The generic
invocation hands this backend a validated request and a snapshot copy of the
admitted files and receives one backend-neutral evidence artifact back.

Host confinement comes from the sandbox. The parent must separately review and
approve the exact CLI executable, supplied as an expected SHA-256: a malicious
runtime can interpret any source it can read. Only the approved CLI's tool
policy prevents model-requested code execution. The sandbox has no
network namespace shared with the host; the only way out is the Unix socket of
the parent-owned relay in `opencode_go_transport.py`, which holds the
credential, forwards only the admitted model and stops at the first refusal,
rate limit or server error. The snapshot is mounted read-only. HOME, XDG
configuration/state and /tmp are fresh tmpfs scratch. XDG cache is empty by
default; optional admitted parent bytes populate a new private writable copy
for this request, never a host cache directory or a previous request's copy.
A private authenticated V2 server supplies both
live execution events and durable message history; CLI presentation output is
not completion evidence. Project configuration and model fetching are disabled.

OpenCode 2 sends its own `x-opencode-session` header, which the relay refuses
because a child must never choose its session identity. The in-sandbox bridge
therefore drops that one header before handing the bytes to the unchanged
transport bridge, and the relay attaches the parent-selected session itself.

The module is written for two layouts. It loads its siblings from its own
directory, so the root and generated copies stay byte-identical.

When no configuration is supplied, the backend reads the project's
docs/agent/opencode-go.json, seeded with enabled_capabilities empty. The generic
invocation accepts this file through --backend-config; it does not infer
provider authorization or executable approval from configuration enablement.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import http.server
import importlib.util
import json
import math
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any, Callable


def _load_sibling(file_name: str, module_name: str, *, expected_digest: str | None = None) -> ModuleType:
    """Reuse ordinary siblings; execute pinned resource code from checked bytes."""
    path = Path(__file__).resolve().with_name(file_name)
    source = None
    if expected_digest is not None:
        if not isinstance(expected_digest, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", expected_digest) is None:
            raise ImportError("the resource controller needs its frozen source digest")
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(descriptor, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 128 * 1024:
                raise ImportError("the resource controller is not a bounded regular source file")
            source = stream.read(128 * 1024 + 1)
        if len(source) > 128 * 1024 or "sha256:" + hashlib.sha256(source).hexdigest() != expected_digest:
            raise ImportError("the resource controller differs from its frozen source")
    existing = sys.modules.get(module_name)
    if (existing is not None and Path(getattr(existing, "__file__", "")).resolve() == path
            and (source is None or getattr(existing, "LOADED_SOURCE_DIGEST", None) == expected_digest)):
        return existing
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {file_name} beside {Path(__file__).name}")
    module = importlib.util.module_from_spec(spec)
    if source is None:
        sys.modules[module_name] = module
        spec.loader.exec_module(module)
    else:
        module._CHECKED_SOURCE_DIGEST = expected_digest
        exec(compile(source, str(path), "exec", dont_inherit=True), module.__dict__)
        sys.modules[module_name] = module
    return module


TRANSPORT = _load_sibling("opencode_go_transport.py", "project_agent_workflow_opencode_go_transport")
BACKENDS = _load_sibling("worker_backends.py", "project_agent_workflow_worker_backends")

BACKEND_ID = BACKENDS.OPENCODE_GO_BACKEND_ID
PROVIDER_ID = "opencode-go"
CONFIGURATION_SCHEMA_VERSION = 1
CONFIGURATION_MAX_BYTES = 65_536
MAX_MODELS = 32
REQUIRED_MAJOR_VERSION = 2
VERSION_PATTERN = re.compile(r"\A(?:opencode\s+)?v?(\d+)\.(\d+)\.(\d+)\s*\Z")
# Probe server startup flags before opening the authenticated native API.
REQUIRED_SERVE_FLAGS = ("--stdio", "--hostname", "--port")
REQUIRED_ENVIRONMENT_SWITCHES = (
    "OPENCODE_CONFIG_CONTENT",
    "OPENCODE_DISABLE_PROJECT_CONFIG",
    "OPENCODE_DISABLE_MODELS_FETCH",
)
MAX_BINARY_SCAN_BYTES = 1024 * 1024 * 1024
PROBE_TIMEOUT_SECONDS = 60.0
MAX_PROBE_OUTPUT_BYTES = 64 * 1024
MAX_STDOUT_BYTES = 4 * 1024 * 1024
MAX_EVENT_BYTES = 1024 * 1024
MAX_STDERR_BYTES = 64 * 1024
POLL_SECONDS = 0.05
ALLOWED_TOOLS = ("read", "glob", "grep")
# Every other tool OpenCode knows is switched off and denied by name, so a
# future default cannot quietly add one back.
DENIED_TOOLS = (
    "bash",
    "shell",
    "execute",
    "edit",
    "write",
    "patch",
    "multiedit",
    "list",
    "lsp",
    "webfetch",
    "websearch",
    "codesearch",
    "task",
    "subagent",
    "skill",
    "question",
    "todowrite",
    "todoread",
)
EVENT_TYPES = frozenset({"completed", "error"})
API_FAILURE_CODES = frozenset({
    "sandbox_failed", "error_event", "tool_error", "malformed_stream",
    "truncated_stream", "oversized_stream", "empty_stream", "missing_answer",
    "model_drift", "nonzero_exit", "timeout",
})
_V2_EVENT_TYPES = frozenset({
    "server.connected", "project.updated", "integration.updated", "provider.updated",
    "model.updated", "agent.updated", "command.updated", "skill.updated", "catalog.updated",
    "websearch.updated", "reference.updated", "plugin.updated",
    "session.created", "session.inbox.enqueued", "session.inbox.delivered",
    "session.execution.started", "session.execution.succeeded", "session.execution.failed",
    "session.execution.interrupted", "session.instructions.updated", "session.synthetic",
    "session.step.started", "session.step.streamed", "session.step.ended",
    "session.step.failed", "session.step.retrying", "session.text.started",
    "session.text.delta", "session.text.ended", "session.reasoning.started",
    "session.reasoning.delta", "session.reasoning.ended", "session.tool.input.started",
    "session.tool.input.delta", "session.tool.input.ended", "session.tool.called",
    "session.tool.success", "session.tool.failed", "session.usage.updated",
    "session.usage.recorded", "permission.asked", "form.created",
})
SANDBOX_BINARY = "/opt/opencode/bin/opencode"
SANDBOX_LAUNCHER = "/opt/project-agent-workflow/launcher.py"
SANDBOX_TRANSPORT = "/opt/project-agent-workflow/opencode_go_transport.py"
SANDBOX_BACKEND = "/opt/project-agent-workflow/opencode_go_backend.py"
SANDBOX_BACKENDS = "/opt/project-agent-workflow/worker_backends.py"
SANDBOX_WORKSPACE = "/workspace"
SANDBOX_SOCKET_DIRECTORY = "/run/opencode-go"
SANDBOX_SOCKET = f"{SANDBOX_SOCKET_DIRECTORY}/relay.sock"
SANDBOX_HOME = "/scratch/home"
BRIDGE_PORT_PLACEHOLDER = "__PROJECT_AGENT_WORKFLOW_BRIDGE_PORT__"
CONFIG_TEMPLATE_VARIABLE = "PROJECT_AGENT_WORKFLOW_OPENCODE_CONFIG"
# Bubblewrap itself starts with this environment and no other. `--clearenv`
# clears only the sandboxed command's environment; the Bubblewrap process that
# becomes PID 1 inside the sandbox keeps the one it was started with, and the
# child can read it through /proc/1/environ, so the parent's variables,
# including a credential variable, must never reach it.
BWRAP_ENVIRONMENT = {"PATH": "/usr/bin:/bin"}
SYSTEM_DIRECTORIES = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64")
SYSTEM_FILES = ("/etc/passwd", "/etc/group")
# The relay's terminal verdicts, named in the artifact's failure vocabulary.
TRANSPORT_FAILURES = {
    TRANSPORT.STATUS_UPSTREAM_RATE_LIMITED: "rate_limited",
    TRANSPORT.STATUS_UPSTREAM_STATUS_ERROR: "upstream_error",
    TRANSPORT.STATUS_UPSTREAM_UNAVAILABLE: "upstream_unavailable",
    TRANSPORT.STATUS_UPSTREAM_STREAM_TRUNCATED: "truncated_stream",
    TRANSPORT.STATUS_MODEL_REJECTED: "model_drift",
    TRANSPORT.STATUS_DEADLINE_EXCEEDED: "timeout",
    TRANSPORT.STATUS_CANCELLED: "cancelled",
}

LAUNCHER_SOURCE = f'''
"""Enter the trusted native API driver, not repository-provided Python."""
import sys
sys.path.insert(0, {os.path.dirname(SANDBOX_TRANSPORT)!r})
import opencode_go_backend as backend
sys.exit(backend.run_private_api(sys.argv[1], sys.argv[2]))
'''


class NativeAPIError(ValueError):
    """A bounded refusal; never expose runtime error text or control credentials."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _native_json(raw: bytes) -> Any:
    def reject_constant(_value: str) -> None:
        raise ValueError("nonfinite JSON")

    def finite_float(value: str) -> float:
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("nonfinite JSON")
        return number

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicates,
                          parse_constant=reject_constant, parse_float=finite_float)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise NativeAPIError("malformed_stream") from exc


def _require_native(condition: bool, code: str = "malformed_stream") -> None:
    if not condition:
        raise NativeAPIError(code)


def _audit_v2_history(
    messages: list[dict[str, Any]], events: list[dict[str, Any]],
    session_id: str, metadata: dict[str, Any],
) -> str:
    """Bind a fresh input to settled tools, final text and its durable terminal.

    In native V2, wait discards execution failures, and neither HTTP 204 nor
    an assistant-only query establishes completion. Completion rests on the
    unfiltered timeline's durable terminal event alone: exactly one
    session.execution.succeeded in an unbroken durable sequence. The
    installed server's message list carries no record projected from that
    event, so the audit must not require one there.
    """
    model = {"providerID": PROVIDER_ID, "id": metadata["model"], "variant": "default"}
    terminals = []
    delivered = []
    started = 0
    last_sequence = -1
    event_ids: set[str] = set()
    step_models: dict[str, Any] = {}
    step_finishes: dict[str, Any] = {}
    for event in events:
        kind, data = event["type"], event["data"]
        if not kind.startswith("session."):
            continue
        _require_native(data.get("sessionID") == session_id)
        identifier = event.get("id")
        _require_native(isinstance(identifier, str) and
                        re.fullmatch(r"evt_[A-Za-z0-9_-]{1,128}", identifier) is not None
                        and identifier not in event_ids)
        event_ids.add(identifier)
        durable = event.get("durable")
        if durable is not None:
            _require_native(isinstance(durable, dict))
            sequence = durable.get("seq")
            _require_native(durable.get("aggregateID") == session_id and
                            type(sequence) is int)
            # This session is created after subscription, not forked or resumed.
            _require_native(sequence == last_sequence + 1 and
                            (last_sequence != -1 or kind == "session.created"),
                            "truncated_stream")
            last_sequence = sequence
        if kind == "session.execution.started":
            started += 1
        elif kind.startswith("session.execution."):
            terminals.append(event)
        elif kind == "session.inbox.delivered":
            delivered.append(data.get("inboxID"))
        elif kind in ("session.step.started", "session.step.ended"):
            assistant_id = data.get("assistantMessageID")
            _require_native(isinstance(assistant_id, str))
            collection = step_models if kind == "session.step.started" else step_finishes
            _require_native(assistant_id not in collection, "error_event")
            collection[assistant_id] = data.get("model" if kind == "session.step.started" else "finish")
    _require_native(started == 1 and delivered == [metadata["user_id"]])
    _require_native(len(terminals) == 1 and
                    terminals[0]["type"] == "session.execution.succeeded", "truncated_stream")
    _require_native(isinstance(terminals[0].get("durable"), dict))
    users = [message for message in messages if message.get("type") == "user"]
    _require_native(len(users) == 1 and users[0].get("id") == metadata["user_id"] and
                    users[0].get("text") == metadata["prompt"] and
                    not users[0].get("files") and not users[0].get("agents") and
                    not users[0].get("skills"))
    position = messages.index(users[0])
    _require_native(position == 0)
    interval = messages[position + 1:]
    _require_native(len(interval) >= 1, "truncated_stream")
    assistant_ids = {message["id"] for message in interval}
    _require_native(set(step_models) == assistant_ids and set(step_finishes) == assistant_ids,
                    "truncated_stream")
    for assistant in interval:
        _require_native(assistant.get("type") == "assistant", "tool_error")
        _require_native(assistant.get("model") == model, "model_drift")
        _require_native(step_models[assistant["id"]] == model, "model_drift")
        _require_native(step_finishes[assistant["id"]] == assistant.get("finish"), "truncated_stream")
        _require_native(not assistant.get("error") and not assistant.get("retry"), "error_event")
        timing = assistant.get("time")
        _require_native(isinstance(timing, dict) and
                        type(timing.get("completed")) in (int, float), "truncated_stream")
        _require_native(assistant.get("finish") in ("stop", "tool-calls"), "truncated_stream")
        content = assistant.get("content")
        _require_native(isinstance(content, list))
        for part in content:
            _require_native(isinstance(part, dict))
            kind = part.get("type")
            _require_native(kind in ("text", "reasoning", "tool"))
            if kind in ("text", "reasoning"):
                _require_native(isinstance(part.get("text"), str))
                continue
            _require_native(part.get("name") in ALLOWED_TOOLS, "tool_error")
            state, timing = part.get("state"), part.get("time")
            _require_native(isinstance(state, dict) and state.get("status") == "completed"
                            and isinstance(state.get("input"), dict)
                            and isinstance(state.get("content"), list) and bool(state["content"])
                            and isinstance(timing, dict)
                            and type(timing.get("completed")) in (int, float), "tool_error")
    final = interval[-1]
    _require_native(final["finish"] == "stop", "truncated_stream")
    answer = "".join(part["text"] for part in final["content"] if part["type"] == "text")
    # Evaluation observes a structurally audited completion before its semantic
    # answer check. Ordinary workers retain the existing missing-answer refusal.
    if metadata.get("observe_raw_answer") is not True:
        _require_native(bool(answer.strip()), "missing_answer")
    return answer


class _V2Client:
    """One authenticated loopback origin, one fresh session, no reconnect/retry."""

    def __init__(self, origin: str, password: str, process: Any, metadata: dict[str, Any]) -> None:
        parsed = urllib.parse.urlsplit(origin)
        _require_native(parsed.scheme == "http" and parsed.hostname == "127.0.0.1"
                        and parsed.port is not None and parsed.port > 0
                        and not parsed.username and not parsed.password
                        and parsed.path in ("", "/") and not parsed.query and not parsed.fragment)
        self.port = parsed.port
        self.authorization = "Basic " + base64.b64encode(("opencode:" + password).encode()).decode()
        self.process = process
        self.metadata = metadata
        self.deadline = time.monotonic() + metadata["deadline_seconds"]
        self.events: list[dict[str, Any]] = []
        self.connected = threading.Event()
        self.terminal = threading.Event()
        self.failure: str | None = None
        self.session_id: str | None = None
        self.http_bytes = 0
        self.reader: threading.Thread | None = None

    def remaining(self) -> float:
        if self.failure is not None:
            raise NativeAPIError(self.failure)
        remaining = self.deadline - time.monotonic()
        _require_native(remaining > 0, "timeout")
        return remaining

    def request(self, method: str, path: str, body: Any = None, expected: int = 200) -> Any:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.remaining())
        headers = {"Authorization": self.authorization, "Accept": "application/json"}
        payload = None
        if body is not None:
            payload = json.dumps(body)
            headers["Content-Type"] = "application/json"
        try:
            connection.request(method, path, payload, headers)
            response = connection.getresponse()
            _require_native(response.status == expected, "error_event")
            chunks = bytearray()
            while True:
                self.remaining()
                chunk = response.read1(min(65536, MAX_STDOUT_BYTES + 1 - self.http_bytes))
                if not chunk:
                    break
                self.http_bytes += len(chunk)
                _require_native(self.http_bytes <= MAX_STDOUT_BYTES, "oversized_stream")
                chunks.extend(chunk)
            if expected == 204:
                _require_native(not chunks)
                return None
            return _native_json(bytes(chunks))
        finally:
            connection.close()

    def consume_events(self) -> None:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.remaining())
        try:
            connection.request("GET", "/api/event", headers={
                "Authorization": self.authorization, "Accept": "text/event-stream",
            })
            response = connection.getresponse()
            _require_native(response.status == 200 and
                            response.getheader("Content-Type", "").startswith("text/event-stream"))
            frame: list[bytes] = []
            frame_bytes = total = 0
            while True:
                self.remaining()
                line = response.readline(MAX_EVENT_BYTES + 1)
                _require_native(len(line) <= MAX_EVENT_BYTES, "oversized_stream")
                _require_native(bool(line) and line.endswith(b"\n"), "truncated_stream")
                total += len(line)
                frame_bytes += len(line)
                _require_native(total <= MAX_STDOUT_BYTES and frame_bytes <= MAX_EVENT_BYTES,
                                "oversized_stream")
                stripped = line.rstrip(b"\r\n")
                if stripped.startswith(b"data:"):
                    value = stripped[5:]
                    frame.append(value[1:] if value.startswith(b" ") else value)
                elif not stripped:
                    frame_bytes = 0
                    if not frame:
                        continue
                    event = _native_json(b"\n".join(frame))
                    frame.clear()
                    _require_native(isinstance(event, dict) and isinstance(event.get("type"), str)
                                    and isinstance(event.get("data"), dict))
                    _require_native(len(self.events) < 4096, "oversized_stream")
                    self.events.append(event)
                    kind, data = event["type"], event["data"]
                    _require_native(kind in _V2_EVENT_TYPES)
                    if kind == "server.connected":
                        _require_native(len(self.events) == 1)
                        self.connected.set()
                    else:
                        _require_native(self.connected.is_set())
                    if kind in ("permission.asked", "form.created", "session.tool.failed"):
                        raise NativeAPIError("tool_error")
                    if kind in ("session.step.failed", "session.step.retrying",
                                "session.execution.failed", "session.execution.interrupted"):
                        raise NativeAPIError("error_event")
                    if kind.startswith(("session.shell.", "session.skill.")) or kind == "session.synthetic":
                        raise NativeAPIError("tool_error")
                    if kind == "session.instructions.updated":
                        delta = data.get("delta")
                        _require_native(isinstance(delta, dict) and
                                        set(delta) <= {"core/environment", "core/date"} and
                                        data.get("text") is None, "tool_error")
                    if kind == "session.tool.input.started":
                        _require_native(data.get("name") in ALLOWED_TOOLS, "tool_error")
                    if kind == "session.step.ended":
                        _require_native(data.get("finish") in ("stop", "tool-calls"), "truncated_stream")
                    if kind == "session.execution.succeeded":
                        _require_native(self.session_id is not None and
                                        data.get("sessionID") == self.session_id)
                        self.terminal.set()
                        return
        except (OSError, ValueError, TypeError, KeyError, http.client.HTTPException) as exc:
            code = exc.code if isinstance(exc, NativeAPIError) else "truncated_stream"
            # Publish the cause before teardown can truncate an in-flight relay response.
            print(json.dumps({"type": "error", "code": code}), flush=True)
            self.failure = code
            self.connected.set()
            self.terminal.set()
            self.process.terminate()
        finally:
            connection.close()

    def run(self) -> str:
        health = self.request("GET", "/api/health")
        _require_native(isinstance(health, dict) and health.get("healthy") is True
                        and health.get("version") == self.metadata["version"],
                        "model_drift")
        self.reader = threading.Thread(target=self.consume_events, daemon=True)
        self.reader.start()
        _require_native(self.connected.wait(self.remaining()), "timeout")
        self.remaining()
        model = {"providerID": PROVIDER_ID, "id": self.metadata["model"], "variant": "default"}
        permissions = [{"action": "*", "resource": "*", "effect": "deny"}]
        permissions.extend({"action": name, "resource": "*", "effect": "allow"} for name in ALLOWED_TOOLS)
        permissions.append({"action": "external_directory", "resource": "*", "effect": "deny"})
        created = self.request("POST", "/api/session", {
            "location": {"directory": SANDBOX_WORKSPACE}, "agent": "build", "model": model,
            "permissions": permissions, "title": "Bounded read-only capability",
        })
        _require_native(isinstance(created, dict) and isinstance(created.get("data"), dict))
        session = created["data"]
        identifier = session.get("id")
        _require_native(isinstance(identifier, str) and
                        re.fullmatch(r"ses_[A-Za-z0-9_-]{1,128}", identifier) is not None)
        _require_native(not any(key in session for key in ("parentID", "fork", "outcome"))
                        and session.get("location") == {"directory": SANDBOX_WORKSPACE})
        self.session_id = identifier
        prefix = "/api/session/" + identifier
        admitted = self.request("POST", prefix + "/prompt", {
            "id": self.metadata["user_id"], "text": self.metadata["prompt"], "files": [], "delivery": "steer",
        })
        _require_native(isinstance(admitted, dict) and isinstance(admitted.get("data"), dict))
        item = admitted["data"]
        _require_native(item.get("id") == self.metadata["user_id"] and item.get("sessionID") == identifier
                        and item.get("type") == "user" and item.get("delivery") == "steer"
                        and isinstance(item.get("payload"), dict)
                        and item["payload"].get("text") == self.metadata["prompt"])
        self.request("POST", prefix + "/wait", expected=204)
        _require_native(self.terminal.wait(self.remaining()), "timeout")
        self.remaining()
        messages: list[dict[str, Any]] = []
        cursors: set[str] = set()
        identifiers: set[str] = set()
        path = prefix + "/message?order=asc&limit=200"
        for _ in range(22):
            page = self.request("GET", path)
            _require_native(isinstance(page, dict) and isinstance(page.get("data"), list))
            rows = page["data"]
            _require_native(len(rows) <= 200 and len(messages) + len(rows) <= 4096, "oversized_stream")
            if not rows:
                break
            for row in rows:
                _require_native(isinstance(row, dict) and isinstance(row.get("id"), str)
                                and row["id"] not in identifiers)
                identifiers.add(row["id"])
            messages.extend(rows)
            cursor = page.get("cursor")
            _require_native(isinstance(cursor, dict))
            next_cursor = cursor.get("next")
            _require_native(isinstance(next_cursor, str) and 0 < len(next_cursor) <= 4096
                            and next_cursor not in cursors)
            cursors.add(next_cursor)
            path = prefix + "/message?cursor=" + urllib.parse.quote(next_cursor, safe="") + "&limit=200"
        else:
            raise NativeAPIError("oversized_stream")
        return _audit_v2_history(messages, self.events, identifier, self.metadata)


def run_private_api(binary: str, request_json: str) -> int:
    """Run only inside the sandbox; emit one audited result or bounded refusal."""
    class Handler(TRANSPORT._BridgeHandler):
        def do_POST(self) -> None:
            del self.headers[TRANSPORT.SESSION_HEADER]
            super().do_POST()

    bridge = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    bridge.daemon_threads = True
    bridge.relay_socket = SANDBOX_SOCKET
    threading.Thread(target=bridge.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
    process = None
    client = None
    failure = None
    answer = None
    try:
        metadata = _native_json(request_json.encode("utf-8"))
        environment = dict(os.environ)
        template = environment.pop(CONFIG_TEMPLATE_VARIABLE)
        environment["OPENCODE_CONFIG_CONTENT"] = template.replace(
            BRIDGE_PORT_PLACEHOLDER, str(bridge.server_address[1]))
        password = secrets.token_urlsafe(32)
        environment["OPENCODE_PASSWORD"] = password
        process = subprocess.Popen(
            [binary, "serve", "--stdio", "--hostname", "127.0.0.1", "--port", "0"],
            env=environment, cwd=SANDBOX_WORKSPACE, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        threading.Thread(target=_collect, args=(process.stderr, bytearray(), MAX_STDERR_BYTES), daemon=True).start()
        ready = process.stdout.readline(MAX_PROBE_OUTPUT_BYTES + 1)
        if not ready:
            code = process.wait(timeout=1)
            raise NativeAPIError("nonzero_exit" if code != 0 else "empty_stream")
        _require_native(len(ready) <= MAX_PROBE_OUTPUT_BYTES, "oversized_stream")
        _require_native(ready.endswith(b"\n"), "truncated_stream")
        record = _native_json(ready)
        _require_native(isinstance(record, dict) and set(record) == {"url"}
                        and isinstance(record["url"], str))
        threading.Thread(target=_collect, args=(process.stdout, bytearray(), MAX_PROBE_OUTPUT_BYTES), daemon=True).start()
        client = _V2Client(record["url"], password, process, metadata)
        answer = client.run()
    except (OSError, ValueError, TypeError, KeyError, http.client.HTTPException) as exc:
        failure = client.failure if client is not None else None
        if failure is None:
            failure = exc.code if isinstance(exc, NativeAPIError) else (
                "timeout" if isinstance(exc, TimeoutError) else "malformed_stream")
    finally:
        if process is not None:
            try:
                process.stdin.close()
            except OSError:
                pass
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
                failure = failure or "nonzero_exit"
            if process.returncode != 0:
                failure = failure or "nonzero_exit"
            if client is not None and client.reader is not None:
                client.reader.join(timeout=1)
            _close_streams(process)
        bridge.shutdown()
        bridge.server_close()
    if client is None or client.failure is None:
        record = {"type": "error", "code": failure} if failure else {"type": "completed", "text": answer}
        print(json.dumps(record), flush=True)
    return 1 if failure else 0


class ConfigurationError(ValueError):
    """Raised when the OpenCode Go backend configuration is not admissible."""


class BackendUnavailable(RuntimeError):
    """Raised when the runtime, sandbox or binary cannot be admitted."""


def _validated_cache_files(value: Any) -> tuple[tuple[str, bytes, bool], ...]:
    """Admit immutable parent bytes, never a host cache directory.

    Entries are (path, bytes) pairs or (path, bytes, executable) triples; a
    pair means not executable. The result is normalized to triples.
    """
    if type(value) is not tuple or not 1 <= len(value) <= BACKENDS.MAX_INPUT_PATHS:
        raise ConfigurationError("cache snapshot must contain between 1 and 64 files")
    names: set[str] = set()
    directories: set[str] = set()
    total = 0
    normalized: list[tuple[str, bytes, bool]] = []
    for item in value:
        if type(item) is not tuple or len(item) not in (2, 3):
            raise ConfigurationError("cache snapshot entries must be path/bytes pairs or triples")
        name, data = item[0], item[1]
        executable = item[2] if len(item) == 3 else False
        if type(executable) is not bool:
            raise ConfigurationError("cache snapshot executable flag must be a boolean")
        try:
            BACKENDS.normalize_input_path(name)
        except BACKENDS.ReadOnlyInputError as exc:
            raise ConfigurationError(f"cache snapshot path is inadmissible: {exc}") from exc
        if len(name.encode("utf-8")) > 400:
            raise ConfigurationError("cache snapshot path exceeds 400 bytes")
        if name in names:
            raise ConfigurationError("cache snapshot repeats a path")
        parts = name.split("/")
        if len(parts) > 17:
            raise ConfigurationError("cache snapshot exceeds 16 directory levels")
        if type(data) is not bytes or len(data) > BACKENDS.MAX_SNAPSHOT_FILE_BYTES:
            raise ConfigurationError("cache snapshot file must be bytes within the file limit")
        total += len(data)
        if total > BACKENDS.MAX_SNAPSHOT_BYTES:
            raise ConfigurationError("cache snapshot exceeds the total byte limit")
        names.add(name)
        directories.update("/".join(parts[:end]) for end in range(1, len(parts)))
        if len(names) + len(directories) > 512:
            raise ConfigurationError("cache snapshot exceeds 512 entries")
        normalized.append((name, data, executable))
    if any(name in directories for name in names):
        raise ConfigurationError("cache snapshot has conflicting file/directory paths")
    return tuple(normalized)


def _remove_private_tree(path: Path) -> bool:
    """Dispose runtime-modified scratch without following links or recursing."""
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        if not os.path.lexists(path):
            return True
        if os.path.islink(path) or not stat.S_ISDIR(os.lstat(path).st_mode):
            os.unlink(path)
            return not os.path.lexists(path)
        os.chmod(path, 0o700)
        descriptor = os.open(path, directory_flags)
        names: list[str] = []
        try:
            while True:
                with os.scandir(descriptor) as iterator:
                    batch = []
                    for entry in iterator:
                        batch.append((entry.name, entry.is_dir(follow_symlinks=False)))
                        if len(batch) >= 1024:
                            break
                if not batch:
                    if not names:
                        break
                    parent = os.open("..", directory_flags, dir_fd=descriptor)
                    os.close(descriptor)
                    descriptor = parent
                    os.rmdir(names.pop(), dir_fd=descriptor)
                    continue
                child_name = None
                for name, is_directory in batch:
                    if is_directory:
                        child_name = child_name or name
                    else:
                        os.unlink(name, dir_fd=descriptor)
                if child_name is not None:
                    os.chmod(child_name, 0o700, dir_fd=descriptor)
                    child = os.open(child_name, directory_flags, dir_fd=descriptor)
                    os.close(descriptor)
                    descriptor = child
                    names.append(child_name)
        finally:
            os.close(descriptor)
        os.rmdir(path)
    except (OSError, ValueError):
        return False
    return not os.path.lexists(path)


@dataclass(frozen=True)
class BackendConfiguration:
    """The project's OpenCode Go settings. It never holds a credential."""

    enabled_capabilities: tuple[str, ...]
    protocol: str
    models: dict[str, str]
    limits: Any

    def upstream_model(self, requested: str) -> str:
        if requested not in self.models:
            raise ConfigurationError(f"model {requested!r} is not in the backend model map")
        return self.models[requested]


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ConfigurationError(f"backend configuration repeats the key {key!r}")
        result[key] = value
    return result


def parse_configuration(raw: bytes) -> BackendConfiguration:
    if len(raw) > CONFIGURATION_MAX_BYTES:
        raise ConfigurationError(f"backend configuration exceeds {CONFIGURATION_MAX_BYTES} bytes")
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicates)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ConfigurationError("backend configuration is not bounded UTF-8 JSON") from exc
    keys = {"schema_version", "backend", "enabled_capabilities", "protocol", "models", "limits"}
    if not isinstance(document, dict) or set(document) != keys:
        raise ConfigurationError(
            "backend configuration must hold exactly " + ", ".join(sorted(keys))
        )
    version = document["schema_version"]
    if type(version) is not int or version != CONFIGURATION_SCHEMA_VERSION:
        raise ConfigurationError(f"backend configuration schema_version must be {CONFIGURATION_SCHEMA_VERSION}")
    if document["backend"] != BACKEND_ID:
        raise ConfigurationError(f"backend configuration must name backend {BACKEND_ID}")
    enabled = document["enabled_capabilities"]
    if (
        not isinstance(enabled, list)
        or any(not isinstance(item, str) for item in enabled)
        or len(set(enabled)) != len(enabled)
        or len(enabled) > len(BACKENDS.CAPABILITY_ACCESS)
    ):
        raise ConfigurationError("enabled_capabilities must be a list of unique capability names")
    try:
        protocol = TRANSPORT.validate_protocol(document["protocol"])
    except TRANSPORT.TransportError as exc:
        raise ConfigurationError(str(exc)) from exc
    models = document["models"]
    if not isinstance(models, dict) or not 1 <= len(models) <= MAX_MODELS:
        raise ConfigurationError(f"models must map between 1 and {MAX_MODELS} exact model ids")
    for requested, upstream in models.items():
        try:
            TRANSPORT.validate_model(requested)
            TRANSPORT.validate_model(upstream)
        except TRANSPORT.TransportError as exc:
            raise ConfigurationError(f"model map entry {requested!r} is not exact: {exc}") from exc
    limits = document["limits"]
    limit_keys = {"wall_deadline_seconds", "max_upstream_requests", "max_request_bytes", "max_response_bytes"}
    if not isinstance(limits, dict) or set(limits) != limit_keys:
        raise ConfigurationError("limits must hold exactly " + ", ".join(sorted(limit_keys)))
    if isinstance(limits["wall_deadline_seconds"], bool):
        raise ConfigurationError("wall_deadline_seconds must be a number")
    try:
        transport_limits = TRANSPORT.TransportLimits(**limits)
    except TRANSPORT.TransportError as exc:
        raise ConfigurationError(str(exc)) from exc
    except (OverflowError, ValueError) as exc:
        raise ConfigurationError("transport limits contain an unusable numeric value") from exc
    return BackendConfiguration(
        enabled_capabilities=tuple(enabled),
        protocol=protocol,
        models=dict(models),
        limits=transport_limits,
    )


def read_configuration(path: Path | None = None) -> BackendConfiguration:
    """Read the project-owned default or one explicit configuration safely."""

    if path is None:
        path = Path(__file__).resolve().parents[2] / "docs/agent/opencode-go.json"
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        raise ConfigurationError(f"backend configuration cannot be opened safely: {path}: {exc.strerror}") from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise ConfigurationError(f"backend configuration is not a regular file: {path}")
        raw = os.read(descriptor, CONFIGURATION_MAX_BYTES + 1)
    finally:
        os.close(descriptor)
    return parse_configuration(raw)


MAX_CREDENTIAL_FILE_BYTES = 8192


@dataclass(frozen=True)
class _BoundedCredentialSource(TRANSPORT.CredentialSource):
    """Read at most 8 KiB in the parent, retaining the relay's credential rules."""

    cancel: threading.Event | None = None

    def _check_cancel(self) -> None:
        if self.cancel is not None and self.cancel.is_set():
            raise TRANSPORT.TransportError(
                "credential initialization was cancelled", code=TRANSPORT.STATUS_CANCELLED,
            )

    def load(self) -> Any:
        self._check_cancel()
        if self.kind == TRANSPORT.CREDENTIAL_SOURCE_ENVIRONMENT:
            secret = super().load()
            self._check_cancel()
            return secret
        descriptor = os.open(self.locator, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            metadata = os.fstat(descriptor)
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                    or metadata.st_mode & (stat.S_IRWXG | stat.S_IRWXO)
                    or metadata.st_size > MAX_CREDENTIAL_FILE_BYTES):
                raise TRANSPORT.TransportError(
                    "credential file must be owner-only, regular and at most 8192 bytes",
                    code=TRANSPORT.STATUS_CREDENTIAL_UNAVAILABLE,
                )
            raw = bytearray()
            while len(raw) <= MAX_CREDENTIAL_FILE_BYTES:
                self._check_cancel()
                chunk = os.read(descriptor, min(4096, MAX_CREDENTIAL_FILE_BYTES + 1 - len(raw)))
                self._check_cancel()
                if not chunk:
                    break
                raw.extend(chunk)
            if len(raw) > MAX_CREDENTIAL_FILE_BYTES:
                raise TRANSPORT.TransportError(
                    "credential file exceeds 8192 bytes", code=TRANSPORT.STATUS_CREDENTIAL_UNAVAILABLE,
                )
        finally:
            os.close(descriptor)
        value = raw.decode("utf-8", errors="strict").strip()
        if not TRANSPORT.CREDENTIAL_PATTERN.fullmatch(value):
            raise TRANSPORT.TransportError(
                "credential file does not contain an admissible HTTP credential",
                code=TRANSPORT.STATUS_CREDENTIAL_UNAVAILABLE,
            )
        return TRANSPORT._Secret(value)


def credential_source(*, environment_name: str | None, file_path: Path | None) -> Any:
    """Name where the parent reads the provider key; the key itself is never read here."""

    if (environment_name is None) == (file_path is None):
        raise ConfigurationError("name exactly one credential source: an environment variable or a file")
    try:
        if environment_name is not None:
            return TRANSPORT.CredentialSource(TRANSPORT.CREDENTIAL_SOURCE_ENVIRONMENT, environment_name)
        return TRANSPORT.CredentialSource(TRANSPORT.CREDENTIAL_SOURCE_FILE, str(file_path))
    except TRANSPORT.TransportError as exc:
        raise ConfigurationError(str(exc)) from exc


def default_binary() -> Path | None:
    """Return the OpenCode binary on PATH or at its installer location, if any."""

    found = shutil.which("opencode")
    candidates = [Path(found)] if found else []
    candidates.append(Path.home() / ".opencode/bin/opencode")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def copy_approved_binary(
    binary: Path, expected_sha256: str, destination: Path, cancel: threading.Event | None = None,
) -> Path:
    """Copy approved executable bytes once; never probe an unverified path."""

    if not isinstance(expected_sha256, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", expected_sha256):
        raise BackendUnavailable("the parent must supply the approved executable SHA-256 as sha256:<64 lowercase hex digits>")
    try:
        descriptor = os.open(binary.resolve(strict=True), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as source:
            metadata = os.fstat(source.fileno())
            if not stat.S_ISREG(metadata.st_mode) or not metadata.st_mode & 0o111:
                raise BackendUnavailable("the OpenCode binary must be a regular executable file")
            if not 0 < metadata.st_size <= MAX_BINARY_SCAN_BYTES:
                raise BackendUnavailable("the OpenCode executable exceeds its size bound")
            digest = hashlib.sha256()
            total = 0
            with destination.open("xb") as output:
                while chunk := source.read(min(1024 * 1024, MAX_BINARY_SCAN_BYTES + 1 - total)):
                    if cancel is not None and cancel.is_set():
                        raise BackendUnavailable("the parent cancelled executable preparation")
                    total += len(chunk)
                    if total > MAX_BINARY_SCAN_BYTES:
                        raise BackendUnavailable("the OpenCode executable exceeds its size bound")
                    digest.update(chunk)
                    output.write(chunk)
            if "sha256:" + digest.hexdigest() != expected_sha256:
                raise BackendUnavailable("the OpenCode executable differs from the parent-approved SHA-256")
            destination.chmod(0o500)
    except OSError as exc:
        raise BackendUnavailable("the approved OpenCode executable cannot be copied safely") from exc
    return destination


def binary_mentions(
    binary: Path, names: tuple[str, ...], cancel: threading.Event | None = None,
) -> set[str]:
    """Return which names appear in the binary, scanning a bounded prefix once."""

    needles = [name.encode("ascii") for name in names]
    overlap = max(len(needle) for needle in needles)
    found: set[str] = set()
    tail = b""
    read = 0
    with open(binary, "rb") as handle:
        while read < MAX_BINARY_SCAN_BYTES and len(found) < len(names):
            if cancel is not None and cancel.is_set():
                raise BackendUnavailable("runtime preparation was cancelled")
            chunk = handle.read(8 * 1024 * 1024)
            if not chunk:
                break
            read += len(chunk)
            window = tail + chunk
            for name, needle in zip(names, needles):
                if name not in found and needle in window:
                    found.add(name)
            tail = window[-overlap:]
    return found


@dataclass(frozen=True)
class RuntimeProbe:
    version: str


def system_bubblewrap(binary: str) -> str:
    """Admit only the root-owned system launcher before unsandboxed execution."""

    try:
        executable = Path(binary).resolve(strict=True)
        system = Path("/usr/bin/bwrap").resolve(strict=True)
        if not Path(binary).is_absolute() or executable != system:
            raise BackendUnavailable("Bubblewrap must be the trusted /usr/bin/bwrap")
        for path in (system, *system.parents):
            metadata = path.stat()
            if metadata.st_uid != 0 or metadata.st_mode & 0o022:
                raise BackendUnavailable("Bubblewrap and its directories must be root-owned and not writable by others")
        if not system.is_file() or not os.access(system, os.X_OK):
            raise BackendUnavailable("system Bubblewrap is not executable")
    except OSError as exc:
        raise BackendUnavailable("trusted system Bubblewrap is required") from exc
    return str(system)


def python_runtime() -> str:
    """Use system Python only; never expose the caller's home-based runtime."""

    try:
        executable = Path("/usr/bin/python3").resolve(strict=True)
    except OSError as exc:
        raise BackendUnavailable("system Python is required for the relay launcher") from exc
    if not executable.is_file() or not os.access(executable, os.X_OK) or not any(
        executable.is_relative_to(directory) for directory in SYSTEM_DIRECTORIES
    ):
        raise BackendUnavailable("the relay launcher requires Python inside the system mounts")
    return str(executable)


def opencode_configuration(upstream_model: str) -> dict[str, Any]:
    """Build the one configuration OpenCode receives: one provider, three tools."""

    permission: dict[str, str] = {"*": "deny"}
    permission.update({tool: "allow" for tool in ALLOWED_TOOLS})
    permission.update({tool: "deny" for tool in DENIED_TOOLS})
    permission["external_directory"] = "deny"
    return {
        "provider": {
            PROVIDER_ID: {
                "npm": "@ai-sdk/openai-compatible",
                "name": "OpenCode Go",
                "options": {
                    "baseURL": f"http://{TRANSPORT.BRIDGE_HOST}:{BRIDGE_PORT_PLACEHOLDER}{TRANSPORT.BRIDGE_BASE_PATH}",
                    "apiKey": TRANSPORT.PLACEHOLDER_API_KEY,
                },
                "models": {upstream_model: {"name": upstream_model}},
            }
        },
        "enabled_providers": [PROVIDER_ID],
        "model": f"{PROVIDER_ID}/{upstream_model}",
        "small_model": f"{PROVIDER_ID}/{upstream_model}",
        "autoupdate": False,
        "share": "disabled",
        "plugin": [],
        "mcp": {},
        "instructions": [],
        "tools": {**{tool: True for tool in ALLOWED_TOOLS}, **{tool: False for tool in DENIED_TOOLS}},
        "permission": permission,
    }


def sandbox_environment(config_template: str | None) -> dict[str, str]:
    environment = {
        "PATH": "/usr/bin:/bin",
        "HOME": SANDBOX_HOME,
        "XDG_CONFIG_HOME": f"{SANDBOX_HOME}/.config",
        "XDG_DATA_HOME": f"{SANDBOX_HOME}/.local/share",
        "XDG_CACHE_HOME": f"{SANDBOX_HOME}/.cache",
        "XDG_STATE_HOME": f"{SANDBOX_HOME}/.local/state",
        "TMPDIR": "/tmp",
        "OPENCODE_DISABLE_PROJECT_CONFIG": "1",
        "OPENCODE_DISABLE_MODELS_FETCH": "1",
        "OPENCODE_DISABLE_AUTOUPDATE": "1",
        "OPENCODE_DISABLE_FILEWATCHER": "1",
    }
    if config_template is not None:
        environment[CONFIG_TEMPLATE_VARIABLE] = config_template
    return environment


def sandbox_argv(
    *,
    bwrap: str,
    binary: Path,
    command: list[str],
    environment: dict[str, str],
    snapshot_root: Path | None = None,
    relay_socket: Path | None = None,
    launcher: Path | None = None,
    transport_module: Path | None = None,
    python: str | None = None,
) -> list[str]:
    """Build the Bubblewrap argv for one probe or one request.

    The sandbox starts from an empty tmpfs root. It receives the system
    directories read-only, the OpenCode binary read-only, and for a request
    the snapshot read-only, the launcher and transport read-only, the relay
    socket and fresh tmpfs scratch for HOME, XDG and /tmp. Nothing from the
    caller's home, repository or environment is mounted or inherited.
    """

    argv = [
        bwrap,
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--new-session",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--tmpfs",
        "/",
    ]
    for directory in SYSTEM_DIRECTORIES:
        host = Path(directory)
        if host.is_symlink():
            argv.extend(("--symlink", os.readlink(host), directory))
        elif host.is_dir():
            argv.extend(("--ro-bind", directory, directory))
    argv.extend(("--dir", "/etc"))
    for system_file in SYSTEM_FILES:
        if Path(system_file).is_file():
            argv.extend(("--ro-bind", system_file, system_file))
    argv.extend(("--ro-bind", str(binary), SANDBOX_BINARY))
    request = snapshot_root is not None
    if request:
        assert relay_socket is not None and launcher is not None and transport_module is not None
        assert python is not None
        argv.extend(
            (
                "--ro-bind",
                str(launcher),
                SANDBOX_LAUNCHER,
                "--ro-bind",
                str(transport_module),
                SANDBOX_TRANSPORT,
                "--ro-bind",
                str(Path(__file__).resolve()),
                SANDBOX_BACKEND,
                "--ro-bind",
                str(Path(BACKENDS.__file__).resolve()),
                SANDBOX_BACKENDS,
                "--ro-bind",
                str(snapshot_root),
                SANDBOX_WORKSPACE,
                "--dir",
                SANDBOX_SOCKET_DIRECTORY,
                "--bind",
                str(relay_socket),
                SANDBOX_SOCKET,
            )
        )
    argv.extend(
        (
            "--tmpfs",
            "/scratch",
            "--dir",
            SANDBOX_HOME,
            "--tmpfs",
            "/tmp",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--chdir",
            SANDBOX_WORKSPACE if request else "/tmp",
        )
    )
    for name, value in environment.items():
        argv.extend(("--setenv", name, value))
    argv.append("--")
    if request:
        assert python is not None
        argv.extend((python, "-I", "-S", "-B", SANDBOX_LAUNCHER))
    argv.extend(command)
    return argv


def run_bounded(
    argv: list[str], timeout: float, limit: int, cancel: threading.Event | None = None,
) -> tuple[int | None, bytes]:
    """Run one cancellable probe with bounded time, output and owned teardown."""

    if cancel is not None and cancel.is_set():
        raise BackendUnavailable("the parent cancelled the runtime probe")
    try:
        process = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=BWRAP_ENVIRONMENT,
            start_new_session=True,
        )
    except OSError as exc:
        raise BackendUnavailable("the runtime probe could not start its sandbox") from exc
    collected = bytearray()
    reader = threading.Thread(target=_collect, args=(process.stdout, collected, limit), daemon=True)
    reader.start()
    deadline = time.monotonic() + timeout
    try:
        while process.poll() is None:
            if cancel is not None and cancel.is_set():
                raise BackendUnavailable("the parent cancelled the runtime probe")
            if time.monotonic() >= deadline:
                break
            time.sleep(POLL_SECONDS)
        returncode = process.poll()
    finally:
        if process.poll() is None:
            _kill_group(process)
        reader.join(timeout=5)
        _close_streams(process)
    return returncode, bytes(collected[:limit])


def _collect(stream: Any, sink: bytearray, limit: int, overflow: threading.Event | None = None) -> None:
    try:
        while True:
            chunk = stream.read1(65536) if hasattr(stream, "read1") else stream.read(65536)
            if not chunk:
                break
            if len(sink) < limit + 1:
                sink.extend(chunk[: limit + 1 - len(sink)])
            if len(sink) > limit and overflow is not None:
                overflow.set()
    except (OSError, ValueError):
        pass


def _close_streams(process: subprocess.Popen[Any]) -> None:
    for stream in (process.stdout, process.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _kill_group(process: subprocess.Popen[Any]) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass


def parse_events(stdout: bytes) -> tuple[list[dict[str, Any]], str | None]:
    """Parse the trusted API driver's result records, or explain their refusal."""

    if not stdout.strip():
        return [], "empty_stream"
    if len(stdout) > MAX_STDOUT_BYTES:
        return [], "oversized_stream"
    if not stdout.endswith(b"\n"):
        return [], "truncated_stream"
    events: list[dict[str, Any]] = []
    for line in stdout.split(b"\n")[:-1]:
        if not line.strip():
            continue
        if len(line) > MAX_EVENT_BYTES:
            return [], "oversized_stream"
        try:
            event = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return [], "malformed_stream"
        if not isinstance(event, dict) or not isinstance(event.get("type"), str) or event["type"] not in EVENT_TYPES:
            return [], "malformed_stream"
        events.append(event)
    return events, None


def classify_events(events: list[dict[str, Any]]) -> tuple[str | None, str, str | None]:
    """Classify the trusted API driver's bounded result, not CLI text events."""

    for event in events:
        if event["type"] == "error":
            code = event.get("code")
            if not isinstance(code, str) or code not in API_FAILURE_CODES:
                return "malformed_stream", "the API driver returned an invalid refusal", None
            return code, f"the native API request failed with {code}", None
    if len(events) != 1 or events[0]["type"] != "completed":
        return "truncated_stream", "the API driver produced no unique completion", None
    text = events[0].get("text")
    if not isinstance(text, str):
        return "malformed_stream", "the API completion carries no text", None
    if not text.strip():
        return "missing_answer", "OpenCode produced no final answer", None
    return None, "", text


def request_prompt(task: str, paths: tuple[str, ...]) -> str:
    listing = "\n".join(f"- {path}" for path in paths)
    return (
        "You are a read-only repository explorer. The workspace holds only these files:\n"
        f"{listing}\n"
        "Use only the read, glob and grep tools, and only on those files. "
        "Do not attempt to run, edit or fetch anything.\n\n"
        f"Task:\n{task}\n\n{BACKENDS.ANSWER_INSTRUCTIONS}"
    )


class OpenCodeGoBackend(BACKENDS.ReadOnlyBackend):
    """Dispatch one read-only request to one fresh OpenCode 2 process."""

    backend_id = BACKEND_ID

    def __init__(
        self,
        *,
        configuration: BackendConfiguration | None = None,
        binary: Path,
        expected_binary_sha256: str,
        bwrap: str,
        credential_source: Any,
        authorize: Callable[[Any], bool],
        target: Any = None,
        cancel: threading.Event | None = None,
        evaluation_observer: Callable[[dict[str, Any]], None] | None = None,
        max_answer_bytes: int = BACKENDS.MAX_ANSWER_BYTES,
    ) -> None:
        if type(max_answer_bytes) is not int or not 1 <= max_answer_bytes <= BACKENDS.MAX_ANSWER_BYTES:
            raise ConfigurationError("answer bound must be a positive bounded integer")
        if evaluation_observer is None and max_answer_bytes != BACKENDS.MAX_ANSWER_BYTES:
            raise ConfigurationError("a stricter answer bound requires a parent observer")
        self.evaluation_observer = evaluation_observer
        self.max_answer_bytes = max_answer_bytes
        self.configuration = configuration if configuration is not None else read_configuration()
        module_directory = Path(__file__).resolve().parent
        registry_root = (
            module_directory.parent
            if module_directory.parent.name == ".project-agent-workflow"
            else module_directory.parents[1]
        )
        try:
            registry = BACKENDS.load_registry(registry_root / "docs/agent/capability-registry.json")
            for capability in self.configuration.enabled_capabilities:
                declared = registry.get(capability)
                if declared is None or not any(
                    implementation.backend == BACKEND_ID
                    for implementation in declared.implementations
                ):
                    raise ConfigurationError(
                        f"backend {BACKEND_ID} enables {capability!r}, which the registry does not map to it"
                    )
        except BACKENDS.RegistryError as exc:
            raise ConfigurationError(str(exc)) from exc
        self._registry = registry
        bwrap = system_bubblewrap(bwrap)
        self._preparation_cancel = cancel
        self._binary_directory = tempfile.TemporaryDirectory(prefix="paw-approved-opencode-")
        try:
            self._binary = copy_approved_binary(
                binary, expected_binary_sha256, Path(self._binary_directory.name) / "opencode", cancel,
            )
        except BaseException:
            self._binary_directory.cleanup()
            raise
        self.binary_sha256 = expected_binary_sha256
        self.bwrap = bwrap
        self.credential_source = credential_source
        self.authorize = authorize
        self.target = target
        self._probe: RuntimeProbe | None = None

    @property
    def binary(self) -> Path:
        return self._binary

    def close(self) -> None:
        """Release the private approved executable after probes and execution."""
        self._binary_directory.cleanup()

    def probe(self) -> RuntimeProbe:
        """Admit the runtime by its features inside the sandbox, never by version alone."""

        if self._probe is not None:
            return self._probe
        python_runtime()
        environment = sandbox_environment(None)

        def sandboxed(command: list[str]) -> str:
            returncode, output = run_bounded(
                sandbox_argv(bwrap=self.bwrap, binary=self.binary, command=command, environment=environment),
                PROBE_TIMEOUT_SECONDS,
                MAX_PROBE_OUTPUT_BYTES,
                self._preparation_cancel,
            )
            if returncode != 0:
                raise BackendUnavailable(f"the OpenCode runtime probe {' '.join(command[1:])} failed")
            return output.decode("utf-8", "replace")

        version_text = sandboxed([SANDBOX_BINARY, "--version"]).strip()
        match = VERSION_PATTERN.fullmatch(version_text)
        if match is None or int(match.group(1)) != REQUIRED_MAJOR_VERSION:
            raise BackendUnavailable(f"the OpenCode runtime is not version {REQUIRED_MAJOR_VERSION}.x")
        help_text = sandboxed([SANDBOX_BINARY, "serve", "--help"])
        missing = [flag for flag in REQUIRED_SERVE_FLAGS if re.search(rf"(?<![\w-]){re.escape(flag)}(?![\w-])", help_text) is None]
        missing.extend(
            sorted(set(REQUIRED_ENVIRONMENT_SWITCHES) - binary_mentions(
                self.binary, REQUIRED_ENVIRONMENT_SWITCHES, self._preparation_cancel,
            ))
        )
        if missing:
            raise BackendUnavailable("the OpenCode runtime lacks required features: " + ", ".join(missing))
        self._probe = RuntimeProbe(version=".".join(match.groups()))
        return self._probe

    def run(
        self,
        request: Any,
        snapshot: Any,
        *,
        cancel: threading.Event | None = None,
        cache_files: tuple[tuple[str, bytes] | tuple[str, bytes, bool], ...] | None = None,
        resource_limits: dict[str, int] | None = None,
        resource_controller_digest: str | None = None,
    ) -> dict[str, Any]:
        if request.capability not in self.configuration.enabled_capabilities:
            raise ConfigurationError(f"capability {request.capability!r} is not enabled for {BACKEND_ID}")
        try:
            implementation = BACKENDS.resolve_read_only(
                self._registry, request.capability,
                {BACKEND_ID: self.configuration.enabled_capabilities},
            )
        except BACKENDS.RegistryError as exc:
            raise ConfigurationError(str(exc)) from exc
        if implementation.backend != BACKEND_ID:
            raise ConfigurationError("the requested capability does not resolve to this backend")
        upstream_model = self.configuration.upstream_model(request.model)
        try:
            TRANSPORT.validate_protocol(self.configuration.protocol)
        except TRANSPORT.TransportError as exc:
            raise ConfigurationError(str(exc)) from exc
        cache_entries = None if cache_files is None else _validated_cache_files(cache_files)
        resource_module = None
        if resource_limits is None and resource_controller_digest is not None:
            raise ConfigurationError("a resource source pin requires explicit resource limits")
        if resource_limits is not None:
            if self.evaluation_observer is None:
                raise ConfigurationError("requested resource controls require a parent evaluation observer")
            if not isinstance(resource_controller_digest, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", resource_controller_digest) is None:
                raise ConfigurationError("requested resource controls require a frozen controller source digest")
            try:
                resource_module = _load_sibling("cgroup_resources.py", "project_agent_workflow_cgroup_resources", expected_digest=resource_controller_digest)
                resource_limits = resource_module.parse_limits(resource_limits)
            except (ImportError, OSError, ValueError) as exc:
                raise ConfigurationError("requested resource controls are invalid or unavailable") from exc
        probe = self.probe()
        limits = self.configuration.limits
        private = Path(tempfile.mkdtemp(prefix="paw-opencode-go-"))
        resource_scope = None
        resource_record = None
        relay_refused = False
        try:
            os.chmod(private, 0o700)
            if cache_entries is not None:
                cache = private / "cache"
                cache.mkdir(mode=0o700)
                for name, data, executable in cache_entries:
                    target = cache / name
                    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    descriptor = os.open(
                        target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                        0o700 if executable else 0o600,
                    )
                    with os.fdopen(descriptor, "wb") as stream:
                        stream.write(data)
            socket_directory = private / "relay"
            socket_directory.mkdir(mode=0o700)
            socket_path = socket_directory / "relay.sock"
            launcher = private / "launcher.py"
            launcher.write_text(LAUNCHER_SOURCE, encoding="utf-8")
            os.chmod(launcher, 0o444)
            config_template = json.dumps(opencode_configuration(upstream_model), sort_keys=True)
            command = [SANDBOX_BINARY, json.dumps({
                "model": upstream_model,
                "version": probe.version,
                "prompt": request_prompt(request.task, snapshot.paths),
                "user_id": "msg_" + uuid.uuid4().hex,
                "deadline_seconds": limits.wall_deadline_seconds,
                **({"observe_raw_answer": True} if self.evaluation_observer is not None else {}),
            })]
            argv = sandbox_argv(
                bwrap=self.bwrap,
                binary=self.binary,
                command=command,
                environment=sandbox_environment(config_template),
                snapshot_root=snapshot.root,
                relay_socket=socket_path,
                launcher=launcher,
                transport_module=Path(TRANSPORT.__file__).resolve(),
                python=python_runtime(),
            )
            if cache_entries is not None:
                # The fixed target receives this request's own writable copy.
                separator = argv.index("--")
                argv[separator:separator] = ["--bind", str(cache), f"{SANDBOX_HOME}/.cache"]
            if resource_module is not None:
                resource_scope = resource_module.RunCgroup(resource_limits, limits.wall_deadline_seconds)
            try:
                transport = TRANSPORT.create_transport(
                    socket_path=socket_path,
                    model=upstream_model,
                    credential_source=_BoundedCredentialSource(
                        self.credential_source.kind, self.credential_source.locator, cancel,
                    ),
                    authorize=self.authorize,
                    protocol=self.configuration.protocol,
                    limits=limits,
                    target=self.target,
                )
            except (TRANSPORT.TransportError, OSError, UnicodeError) as exc:
                relay_refused = True
                return BACKENDS.evidence_record(
                    request=request, backend_id=self.backend_id, snapshot=snapshot,
                    observed=BACKENDS.observed_identity(
                        runtime_name="opencode", runtime_version=probe.version,
                        transport_status=None, forwarded_model=None, upstream_request_count=0,
                    ),
                    failure_code="cancelled" if getattr(exc, "code", None) == TRANSPORT.STATUS_CANCELLED else "relay_refused",
                    failure_detail="the credential or relay could not be initialized",
                )
            try:
                if resource_scope is None:
                    outcome, returncode, stdout = self._supervise(argv, transport, limits, cancel)
                else:
                    outcome, returncode, stdout = self._supervise(argv, transport, limits, cancel, resources=resource_scope)
            finally:
                result = transport.close()
        except Exception as exc:
            if resource_module is not None and isinstance(exc, resource_module.ResourceError):
                raise BackendUnavailable("requested resource confinement could not be proved") from exc
            raise
        finally:
            try:
                if resource_scope is not None:
                    try:
                        resource_record = resource_scope.finish()
                    except resource_module.ResourceError as exc:
                        raise BackendUnavailable("complete owned resource teardown could not be proved") from exc
            finally:
                if cache_entries is None and resource_scope is None:
                    shutil.rmtree(private, ignore_errors=True)
                elif not _remove_private_tree(private):
                    raise BackendUnavailable("the OpenCode request scratch teardown failed")
            if relay_refused and resource_record is not None:
                self.evaluation_observer(self.evaluation_process_record("not_started", None, b"") | {"resources": resource_record})
        observed = BACKENDS.observed_identity(
            runtime_name="opencode",
            runtime_version=probe.version,
            transport_status=result.status,
            forwarded_model=result.model if result.upstream_response_bytes > 0 else None,
            upstream_request_count=result.upstream_request_count,
        )
        if self.evaluation_observer is not None:
            receipt = self.evaluation_process_record(outcome, returncode, stdout)
            if resource_record is not None:
                receipt["resources"] = resource_record
            if result.request_timings:
                # The relay's per-request offsets, for the evaluation
                # timeline. Offsets only: no request or response content
                # ever crosses this boundary.
                receipt["request_timings"] = [list(timing) for timing in result.request_timings]
            self.evaluation_observer(receipt)
        code, detail, answer = self._classify(outcome, returncode, stdout, result, snapshot)
        return BACKENDS.evidence_record(
            request=request,
            backend_id=self.backend_id,
            snapshot=snapshot,
            observed=observed,
            answer=answer,
            failure_code=code,
            failure_detail=detail,
        )

    def evaluation_process_record(self, outcome: str | None, returncode: int | None, stdout: bytes) -> dict[str, Any]:
        """Observe trusted driver output before the generic answer parser changes it."""
        events, failure = parse_events(stdout)
        text = None
        if failure is None and len(events) == 1 and events[0]["type"] == "completed":
            value = events[0].get("text")
            if isinstance(value, str):
                text = value
        raw = b""
        status = "unavailable"
        if text is not None:
            try:
                encoded = text.encode("utf-8")
            except UnicodeError:
                encoded = None
            if encoded is not None and len(encoded) <= self.max_answer_bytes:
                raw, status = encoded, "collected"
        return {"process_outcome": outcome, "exit_status": returncode, "answer_status": status, "answer": raw}

    def _supervise(
        self,
        argv: list[str],
        transport: Any,
        limits: Any,
        cancel: threading.Event | None,
        *,
        resources: Any = None,
    ) -> tuple[str | None, int | None, bytes]:
        """Run the sandbox once and stop it at the first terminal condition."""

        if cancel is not None and cancel.is_set():
            transport.cancel()
            return "cancelled", None, b""
        started = time.monotonic() if resources is not None else None
        try:
            process = subprocess.Popen(
                argv if resources is None else resources.command(argv),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=BWRAP_ENVIRONMENT,
                start_new_session=True,
                **({"pass_fds": resources.pass_fds} if resources is not None else {}),
            )
        except OSError:
            return "sandbox_failed", None, b""
        if resources is not None:
            try:
                resources.confirm_process(process, limits.wall_deadline_seconds)
            except BaseException:
                try:
                    resources.kill()
                finally:
                    _kill_group(process)
                    _close_streams(process)
                raise
        stdout = bytearray()
        stderr = bytearray()
        overflow = threading.Event()
        readers = [
            threading.Thread(target=_collect, args=(process.stdout, stdout, MAX_STDOUT_BYTES, overflow), daemon=True),
            threading.Thread(target=_collect, args=(process.stderr, stderr, MAX_STDERR_BYTES), daemon=True),
        ]
        for reader in readers:
            reader.start()
        deadline = (time.monotonic() if started is None else started) + float(limits.wall_deadline_seconds)
        outcome: str | None = None
        parsed_offset = 0
        try:
            while process.poll() is None:
                if cancel is not None and cancel.is_set():
                    outcome = "cancelled"
                elif time.monotonic() >= deadline:
                    outcome = "timeout"
                elif overflow.is_set():
                    outcome = "oversized_stream"
                else:
                    # Inspect each complete event once, before waiting for process exit.
                    end = stdout.rfind(b"\n")
                    if end >= parsed_offset:
                        events, malformed = parse_events(bytes(stdout[parsed_offset : end + 1]))
                        parsed_offset = end + 1
                        event_failure = malformed or classify_events(events)[0]
                        if event_failure not in (None, "missing_answer"):
                            outcome = event_failure
                if outcome is None:
                    status = transport.result().status
                    if status != TRANSPORT.STATUS_OK and status in TRANSPORT.TERMINAL_STATUSES:
                        outcome = "transport"
                if outcome is not None:
                    if outcome == "cancelled":
                        transport.cancel()
                    break
                time.sleep(POLL_SECONDS)
        finally:
            try:
                if resources is not None:
                    resources.kill()
            finally:
                if process.poll() is None:
                    _kill_group(process)
                for reader in readers:
                    reader.join(timeout=5)
                _close_streams(process)
        if resources is not None and process.returncode is None:
            raise BackendUnavailable("the owned workload exit could not be confirmed after termination")
        if outcome is None and cancel is not None and cancel.is_set():
            transport.cancel()
            outcome = "cancelled"
        return outcome, process.returncode, bytes(stdout)

    def _classify(
        self,
        outcome: str | None,
        returncode: int | None,
        stdout: bytes,
        result: Any,
        snapshot: Any,
    ) -> tuple[str | None, str, dict[str, Any] | None]:
        if result.status not in (
            TRANSPORT.STATUS_OK, TRANSPORT.STATUS_NOT_STARTED,
            TRANSPORT.STATUS_CANCELLED, TRANSPORT.STATUS_UPSTREAM_STREAM_TRUNCATED,
        ):
            relay_code = TRANSPORT_FAILURES.get(result.status, "relay_refused")
            return relay_code, f"the relay stopped the request with {result.status}", None
        events, stream_failure = parse_events(stdout)
        code, detail, final_text = classify_events(events)
        if (stream_failure is None and code in API_FAILURE_CODES
                and any(event.get("type") == "error" for event in events)):
            return code, detail, None
        if result.status == TRANSPORT.STATUS_UPSTREAM_STREAM_TRUNCATED:
            return "truncated_stream", "the relay response was truncated", None
        if outcome == "cancelled":
            return "cancelled", "the parent cancelled the request", None
        if outcome == "timeout":
            return "timeout", "the request reached the backend wall-clock deadline", None
        if outcome == "oversized_stream":
            return "oversized_stream", "the runtime/API stream exceeded its configured bound", None
        if outcome in API_FAILURE_CODES:
            return outcome, f"the backend stopped the request with {outcome}", None
        if stream_failure is not None:
            return stream_failure, f"OpenCode output was unusable: {stream_failure}", None
        if code is not None:
            return code, detail, None
        if result.status == TRANSPORT.STATUS_CANCELLED:
            return "cancelled", "the relay was cancelled before completion", None
        if returncode != 0:
            return "nonzero_exit", f"the sandboxed OpenCode process exited with {returncode}", None
        if result.upstream_request_count == 0:
            return "no_provider_response", "the answer did not come through the relay", None
        assert final_text is not None
        if self.evaluation_observer is not None:
            try:
                size = len(final_text.encode("utf-8"))
            except UnicodeError:
                return "invalid_answer", "the final answer is not UTF-8", None
            if size > self.max_answer_bytes:
                return "invalid_answer", "the final answer exceeds the evaluation byte bound", None
        try:
            answer = BACKENDS.parse_answer(final_text, snapshot)
        except BACKENDS.AnswerError as exc:
            return "invalid_answer", str(exc), None
        return None, "", answer


def create_backend(**kwargs: Any) -> OpenCodeGoBackend:
    """Construct the backend the generic invocation dispatches to."""

    return OpenCodeGoBackend(**kwargs)
