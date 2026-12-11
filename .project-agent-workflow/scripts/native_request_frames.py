"""Bounded, effect-free observations for plan439; NOT a native/write gate.

Five APIs: parse_payload, decode_frame, new_state, observe and finish. This
freezes prospective_offline_contract_v1 from API-CONTRACT.json and the N/J/P/H/
D/E/S cases in COUNTEREXAMPLES.json (2026-10-05). Frames have zero-based source
indices. Only caller-owned collector memory changes; import and calls perform
no I/O, callbacks, replies, transport startup, config discovery or edits.

Arguments must be a decoded top-level string whose JSON has exactly version,
nonce, operationId, request. The request object stays opaque. SHA-256 binds the
EXACT decoded UTF-8 string, with no normalization or canonicalization. Native
Value conversion has already lost original outer spelling/duplicates; neither
this parser nor a string-schema claim proves genuine provider admission.

A finite, locally fresh root context fixes generation/process/connection,
session/thread/turn, one tool, all synchronous hooks and operation/nonce pairs.
Every operation requires ALL started/completed receipts before its dynamic
request. Full run.id equals the fixed prefix + ':' + receipt.toolUseId; no
suffix splitting, RPC/callId conflation, single-request or latest-event rule.
Independent hooks and operations can interleave. Missing, duplicate, foreign,
conflicting, late or locally reversed observations poison the entire interval.

finish requires all declared closure fields, complete counts, source index and
SHA-256 of EVERY raw frame, including unrelated notifications/responses. Caller
closure facts remain unauthenticated claims, even when all are true. Reports
contain matching_observations only: never permission, a candidate, capability,
response sender or executable operation. Actual native hook body/registration,
aggregate block/rewrite verdict, producer stop/descendant/descriptor drain,
worker product RO and parent target/API revalidation remain separate plan438
requirements. Synthetic timeout/exit1/badJSON frames prove only local rejection.

Limits: frame 1048576, payload 262144, receipt 8192, stream 16777216 bytes;
4096 frames, 64 operations, 8 hooks; JSON depth 32, lexical values (including
object keys) 16384; ASCII ids 128, source paths 4096 bytes; deadline 60000ms;
integer magnitude <=9007199254740991. Operation IDs admit printable ASCII
32..126, including spaces; other identifier fields retain 33..126.
No floats, duplicate decoded keys,
malformed Unicode, extra/missing envelope fields or exception-based acceptance.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields
import hashlib
import json
import re


class Reject(ValueError):
    """A bounded terminal diagnostic, never an authorization decision."""


@dataclass(frozen=True)
class Limits:
    line_bytes: int = 1048576
    payload_utf8_bytes: int = 262144
    receipt_utf8_bytes: int = 8192
    stream_bytes: int = 16777216
    frames: int = 4096
    operations: int = 64
    hooks: int = 8
    json_depth: int = 32
    json_values: int = 16384
    identifier_ascii_bytes: int = 128
    source_path_utf8_bytes: int = 4096
    deadline_ms: int = 60000
    integer_abs_max: int = 9007199254740991


DEFAULT_LIMITS = Limits()
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_NONCE = re.compile(r"[0-9a-f]{32}\Z")
_TOKENS = re.compile(r'"(?:[^"\\]|\\.)*"|[{}\[\]]|true|false|null|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|[:,]|\s+|.', re.DOTALL)
_SOURCES = frozenset(("system", "user", "project", "mdm", "sessionFlags", "plugin", "cloudRequirements", "cloudManagedConfig", "legacyManagedConfigFile", "legacyManagedConfigMdm", "unknown"))
_RUN_KEYS = frozenset(("id", "eventName", "handlerType", "executionMode", "scope", "sourcePath", "source", "displayOrder", "status", "statusMessage", "startedAt", "completedAt", "durationMs", "entries"))
_RECEIPT_KEYS = frozenset(("version", "sessionId", "turnId", "toolUseId", "toolName", "nonce", "operationId", "finalInputDigest", "verdict", "rewrote"))
_END_KEYS = frozenset(("generation", "threadId", "turnId", "receptionStopped", "producerQuiescent", "transportEof", "queuesDrained", "lastSourceIndex", "streamSha256"))


@dataclass(frozen=True)
class ObjectValue:
    """Immutable opaque JSON object; arrays become tuples."""
    items: tuple


@dataclass(frozen=True)
class Payload:
    operation_id: str
    nonce: str
    request: ObjectValue
    input_digest: str


@dataclass(frozen=True)
class Frame:
    kind: str
    rpc_id: tuple | None
    method: str | None
    body: ObjectValue


@dataclass(frozen=True)
class FixedHook:
    source_path: str
    source: str
    display_order: int
    scope: str
    run_prefix: str
    status_message: str | None = None


@dataclass(frozen=True)
class Operation:
    operation_id: str
    nonce: str


@dataclass(frozen=True)
class Context:
    generation: str
    process_id: str
    connection_id: str
    session_id: str
    thread_id: str
    turn_id: str
    tool: str
    hooks: tuple[FixedHook, ...]
    operations: tuple[Operation, ...]
    fresh_root: bool = True
    parent_thread_id: None = None
    forked_from_id: None = None


@dataclass(frozen=True)
class MatchedOperation:
    operation_id: str
    nonce: str
    call_id: str
    rpc_id: tuple
    input_digest: str
    run_ids: tuple[str, ...]
    verdict: str = "allow"
    rewrote: bool = False


@dataclass(frozen=True)
class ObservationReport:
    status: str
    context: Context
    operations: tuple[MatchedOperation, ...]
    frame_count: int
    stream_digest: str


@dataclass
class _State:
    """Local collector memory; no external authority or transport handles."""
    context: Context
    limits: Limits
    raw: list[bytes] = field(default_factory=list)
    byte_count: int = 0
    elapsed_ms: int = 0
    runs: dict = field(default_factory=dict)
    receipts: dict = field(default_factory=dict)
    requests: dict = field(default_factory=dict)
    rpc_ids: set = field(default_factory=set)
    call_ids: set = field(default_factory=set)
    closed: bool = False
    failed: bool = False


def _limits(limits: Limits) -> None:
    if type(limits) is not Limits:
        raise Reject("limits_type")
    for item in fields(Limits):
        n = getattr(limits, item.name)
        if type(n) is not int or not 1 <= n <= getattr(DEFAULT_LIMITS, item.name):
            raise Reject("limits_range")


def _text(value: object, maximum: int, *, nonempty: bool = False) -> bytes:
    if type(value) is not str or len(value) > maximum or (nonempty and not value):
        raise Reject("string_type_or_limit")
    try:
        data = value.encode("utf-8", errors="strict")
    except UnicodeError:
        raise Reject("unicode") from None
    if len(data) > maximum:
        raise Reject("string_limit")
    return data


def _identifier(value: object, limits: Limits, *, allow_space: bool = False) -> None:
    data = _text(value, limits.identifier_ascii_bytes, nonempty=True)
    if any(b < (32 if allow_space else 33) or b > 126 for b in data):
        raise Reject("identifier")


def _integer(value: object, limits: Limits, *, nonnegative: bool = False) -> None:
    if type(value) is not int or abs(value) > limits.integer_abs_max or (nonnegative and value < 0):
        raise Reject("integer")


def _keys(value: object, required: frozenset | set, optional: frozenset | set = frozenset()) -> None:
    if (type(value) is not dict or len(value) > len(required) + len(optional)
            or any(type(k) is not str for k in value)
            or not required <= value.keys() or value.keys() - required - optional):
        raise Reject("fields")


def _freeze(value: object) -> object:
    if type(value) is dict:
        return ObjectValue(tuple((k, _freeze(v)) for k, v in value.items()))
    if type(value) is list:
        return tuple(_freeze(v) for v in value)
    return value


def _thaw(value: object) -> object:
    if type(value) is ObjectValue:
        return {k: _thaw(v) for k, v in value.items}
    if type(value) is tuple:
        return [_thaw(v) for v in value]
    return value


def _json(text: str, limits: Limits) -> object:
    # Bound nesting and lexical allocations BEFORE recursive json decoding.
    depth = count = 0
    for match in _TOKENS.finditer(text):
        token = match.group()
        if token in ("{", "["):
            depth += 1
            count += 1
            if depth > limits.json_depth:
                raise Reject("depth_limit")
        elif token in ("}", "]"):
            depth -= 1
        elif token[0] == '"' or token[0] in "-0123456789" or token in ("true", "false", "null"):
            count += 1
        if count > limits.json_values:
            raise Reject("value_limit")

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise Reject("duplicate_key")
            result[key] = value
        return result

    def integer(token):
        if len(token.lstrip("-")) > 16:
            raise Reject("number")
        value = int(token)
        _integer(value, limits)
        return value

    def number(_token):
        raise Reject("number")

    try:
        result = json.loads(text, object_pairs_hook=pairs, parse_int=integer,
                            parse_float=number, parse_constant=number)
    except (json.JSONDecodeError, RecursionError, UnicodeError):
        raise Reject("json") from None

    def strings(value):
        if type(value) is str:
            _text(value, limits.line_bytes)
        elif type(value) is dict:
            for key, item in value.items():
                _text(key, limits.line_bytes)
                strings(item)
        elif type(value) is list:
            for item in value:
                strings(item)
    strings(result)
    return result


def parse_payload(arguments: str, limits: Limits = DEFAULT_LIMITS) -> Payload:
    """Parse only a decoded string, retaining its exact UTF-8 digest."""
    _limits(limits)
    data = _text(arguments, limits.payload_utf8_bytes)
    value = _json(arguments, limits)
    _keys(value, {"version", "nonce", "operationId", "request"})
    if type(value["version"]) is not int or value["version"] != 1:
        raise Reject("payload_version")
    _identifier(value["operationId"], limits, allow_space=True)
    if type(value["nonce"]) is not str or not _NONCE.fullmatch(value["nonce"]):
        raise Reject("nonce")
    if type(value["request"]) is not dict:
        raise Reject("request_object")
    return Payload(value["operationId"], value["nonce"], _freeze(value["request"]),
                   "sha256:" + hashlib.sha256(data).hexdigest())


def _rpc_id(value: object, limits: Limits) -> tuple:
    if type(value) is str:
        _identifier(value, limits)
        return ("string", value)
    _integer(value, limits)
    return ("integer", value)


def _correlation_shape(kind: str, method: str, params: dict, limits: Limits) -> None:
    """Refuse unsupported correlation wire types before yielding a Frame."""
    if ((method == "item/tool/call" and kind != "request")
            or (method in ("hook/started", "hook/completed") and kind != "notification")):
        raise Reject("correlation_envelope")
    if kind == "request":
        if method != "item/tool/call":
            raise Reject("unknown_request")
        _keys(params, {"threadId", "turnId", "callId", "namespace", "tool", "arguments"})
        for key in ("threadId", "turnId", "callId", "tool"):
            _identifier(params[key], limits)
        if params["namespace"] is not None:
            raise Reject("dynamic_namespace")
        parse_payload(params["arguments"], limits)
    elif method in ("hook/started", "hook/completed"):
        _keys(params, {"threadId", "turnId", "run"})
        for key in ("threadId", "turnId"):
            _identifier(params[key], limits)
        run = params["run"]
        _keys(run, _RUN_KEYS)
        _text(run["id"], limits.source_path_utf8_bytes + 2 * limits.identifier_ascii_bytes, nonempty=True)
        _text(run["sourcePath"], limits.source_path_utf8_bytes, nonempty=True)
        for key in ("displayOrder", "startedAt"):
            _integer(run[key], limits, nonnegative=True)
        if run["statusMessage"] is not None:
            _text(run["statusMessage"], limits.receipt_utf8_bytes)
        if (run["eventName"], run["handlerType"], run["executionMode"]) != ("preToolUse", "command", "sync") or run["scope"] not in ("thread", "turn") or type(run["source"]) is not str or run["source"] not in _SOURCES:
            raise Reject("hook_metadata")
        if method == "hook/started":
            if run["status"] != "running" or run["entries"] != [] or run["completedAt"] is not None or run["durationMs"] is not None:
                raise Reject("started_shape")
        else:
            if run["status"] != "completed":
                raise Reject("hook_failure")
            for key in ("completedAt", "durationMs"):
                _integer(run[key], limits, nonnegative=True)
            entries = run["entries"]
            if type(entries) is not list or len(entries) != 1:
                raise Reject("receipt_count")
            _keys(entries[0], {"kind", "text"})
            if entries[0]["kind"] != "warning":
                raise Reject("receipt_kind")
            _text(entries[0]["text"], limits.receipt_utf8_bytes)
            receipt = _json(entries[0]["text"], limits)
            _keys(receipt, _RECEIPT_KEYS)
            if type(receipt["version"]) is not int or receipt["version"] != 1 or receipt["verdict"] != "allow" or receipt["rewrote"] is not False:
                raise Reject("receipt_verdict")
            for key in ("sessionId", "turnId", "toolUseId", "toolName", "operationId"):
                _identifier(receipt[key], limits, allow_space=(key == "operationId"))
            if type(receipt["nonce"]) is not str or not _NONCE.fullmatch(receipt["nonce"]):
                raise Reject("receipt_nonce")
            if type(receipt["finalInputDigest"]) is not str or not _DIGEST.fullmatch(receipt["finalInputDigest"]):
                raise Reject("receipt_digest")


def decode_frame(raw: bytes, limits: Limits = DEFAULT_LIMITS) -> Frame:
    """Decode one complete native envelope, including its final LF/CRLF."""
    _limits(limits)
    if type(raw) is not bytes or not 0 < len(raw) <= limits.line_bytes or not raw.endswith(b"\n"):
        raise Reject("frame_size_or_lf")
    data = raw[:-1]
    if data.endswith(b"\r"):
        data = data[:-1]
    if b"\n" in data or b"\r" in data:
        raise Reject("multiple_frame_lines")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeError:
        raise Reject("frame_utf8") from None
    value = _json(text, limits)
    if type(value) is not dict:
        raise Reject("frame_object")
    if "method" in value:
        method = value["method"]
        _identifier(method, limits)
        if "id" in value:
            _keys(value, {"id", "method", "params"}, {"trace"})
            kind, identity = "request", _rpc_id(value["id"], limits)
            if "trace" in value and type(value["trace"]) is not dict:
                raise Reject("trace_object")
        else:
            _keys(value, {"method", "params"}, {"emittedAtMs"})
            kind, identity = "notification", None
            if "emittedAtMs" in value:
                _integer(value["emittedAtMs"], limits, nonnegative=True)
        if type(value["params"]) is not dict:
            raise Reject("params_object")
        _correlation_shape(kind, method, value["params"], limits)
        return Frame(kind, identity, method, _freeze(value["params"]))
    if "result" in value:
        _keys(value, {"id", "result"})
        kind = "response"
    else:
        _keys(value, {"id", "error"})
        _keys(value["error"], {"code", "message"}, {"data"})
        _integer(value["error"]["code"], limits)
        _text(value["error"]["message"], limits.line_bytes)
        kind = "error"
    return Frame(kind, _rpc_id(value["id"], limits), None, _freeze(value))


def new_state(context: Context, limits: Limits = DEFAULT_LIMITS) -> _State:
    """Validate a fixed root context locally; do not authenticate its claims."""
    _limits(limits)
    if type(context) is not Context or context.fresh_root is not True or context.parent_thread_id is not None or context.forked_from_id is not None:
        raise Reject("root_context")
    for value in (context.generation, context.process_id, context.connection_id,
                  context.session_id, context.thread_id, context.turn_id, context.tool):
        _identifier(value, limits)
    if context.session_id != context.thread_id:
        raise Reject("root_session")
    if type(context.hooks) is not tuple or not 1 <= len(context.hooks) <= limits.hooks:
        raise Reject("hooks_context")
    prefixes = set()
    for hook in context.hooks:
        if type(hook) is not FixedHook:
            raise Reject("hook_context_type")
        _text(hook.source_path, limits.source_path_utf8_bytes, nonempty=True)
        _integer(hook.display_order, limits, nonnegative=True)
        if type(hook.source) is not str or hook.source not in _SOURCES or type(hook.scope) is not str or hook.scope not in ("thread", "turn"):
            raise Reject("hook_context_metadata")
        if hook.status_message is not None:
            _text(hook.status_message, limits.receipt_utf8_bytes)
        expected = f"pre-tool-use:{hook.display_order}:{hook.source_path}"
        if type(hook.run_prefix) is not str or hook.run_prefix != expected or expected in prefixes:
            raise Reject("hook_context_prefix")
        prefixes.add(expected)
    if type(context.operations) is not tuple or not 1 <= len(context.operations) <= limits.operations:
        raise Reject("operations_context")
    ids, nonces = set(), set()
    for operation in context.operations:
        if type(operation) is not Operation:
            raise Reject("operation_context_type")
        _identifier(operation.operation_id, limits, allow_space=True)
        if type(operation.nonce) is not str or not _NONCE.fullmatch(operation.nonce) or operation.operation_id in ids or operation.nonce in nonces:
            raise Reject("operation_context_binding")
        ids.add(operation.operation_id)
        nonces.add(operation.nonce)
    return _State(context, limits)


def _operation(state: _State, operation_id: str, nonce: str) -> None:
    if not any(o.operation_id == operation_id and o.nonce == nonce for o in state.context.operations):
        raise Reject("unadmitted_operation")


def _binding(state: _State, params: dict) -> None:
    if params["threadId"] != state.context.thread_id or params["turnId"] != state.context.turn_id:
        raise Reject("foreign_context")


def _hook(state: _State, frame: Frame, params: dict) -> None:
    _keys(params, {"threadId", "turnId", "run"})
    _binding(state, params)
    run = params["run"]
    _keys(run, _RUN_KEYS)
    limits = state.limits
    _text(run["id"], limits.source_path_utf8_bytes + 2 * limits.identifier_ascii_bytes, nonempty=True)
    _integer(run["displayOrder"], limits, nonnegative=True)
    _integer(run["startedAt"], limits, nonnegative=True)
    if (run["eventName"], run["handlerType"], run["executionMode"]) != ("preToolUse", "command", "sync"):
        raise Reject("hook_mode")
    matches = [(i, h) for i, h in enumerate(state.context.hooks)
               if (h.source_path, h.source, h.display_order, h.scope, h.status_message) ==
               (run["sourcePath"], run["source"], run["displayOrder"], run["scope"], run["statusMessage"])]
    if len(matches) != 1:
        raise Reject("hook_metadata")
    index, hook = matches[0]
    key = (index, run["id"])
    if frame.method == "hook/started":
        if key in state.runs:
            raise Reject("duplicate_started")
        if run["status"] != "running" or run["entries"] != [] or run["completedAt"] is not None or run["durationMs"] is not None:
            raise Reject("started_shape")
        if len(state.runs) >= len(state.context.operations) * len(state.context.hooks):
            raise Reject("run_count")
        state.runs[key] = (run["startedAt"], False)
        return
    if run["status"] != "completed":
        raise Reject("hook_failure")
    if key not in state.runs:
        raise Reject("completed_before_started")
    start, complete = state.runs[key]
    if complete:
        raise Reject("duplicate_completed")
    _integer(run["completedAt"], limits, nonnegative=True)
    _integer(run["durationMs"], limits, nonnegative=True)
    if run["startedAt"] != start or run["completedAt"] < start:
        raise Reject("hook_time")
    entries = run["entries"]
    if type(entries) is not list or len(entries) != 1:
        raise Reject("receipt_count")
    _keys(entries[0], {"kind", "text"})
    if entries[0]["kind"] != "warning":
        raise Reject("receipt_kind")
    _text(entries[0]["text"], limits.receipt_utf8_bytes)
    receipt = _json(entries[0]["text"], limits)
    _keys(receipt, _RECEIPT_KEYS)
    if type(receipt["version"]) is not int or receipt["version"] != 1 or receipt["verdict"] != "allow" or receipt["rewrote"] is not False:
        raise Reject("receipt_verdict")
    for name in ("sessionId", "turnId", "toolUseId", "toolName", "operationId"):
        _identifier(receipt[name], limits, allow_space=(name == "operationId"))
    if receipt["sessionId"] != state.context.session_id or receipt["turnId"] != state.context.turn_id or receipt["toolName"] != state.context.tool:
        raise Reject("receipt_binding")
    if type(receipt["nonce"]) is not str or not _NONCE.fullmatch(receipt["nonce"]):
        raise Reject("receipt_nonce")
    _operation(state, receipt["operationId"], receipt["nonce"])
    if type(receipt["finalInputDigest"]) is not str or not _DIGEST.fullmatch(receipt["finalInputDigest"]):
        raise Reject("receipt_digest")
    if run["id"] != hook.run_prefix + ":" + receipt["toolUseId"]:
        raise Reject("full_run_id")
    receipt_key = (receipt["operationId"], index)
    if receipt_key in state.receipts:
        raise Reject("duplicate_receipt")
    state.receipts[receipt_key] = (receipt["toolUseId"], receipt["finalInputDigest"], run["id"])
    state.runs[key] = (start, True)


def _request(state: _State, frame: Frame, params: dict) -> None:
    _keys(params, {"threadId", "turnId", "callId", "namespace", "tool", "arguments"})
    _binding(state, params)
    if params["namespace"] is not None or params["tool"] != state.context.tool:
        raise Reject("dynamic_tool")
    _identifier(params["callId"], state.limits)
    payload = parse_payload(params["arguments"], state.limits)
    _operation(state, payload.operation_id, payload.nonce)
    if payload.operation_id in state.requests or params["callId"] in state.call_ids:
        raise Reject("duplicate_request_or_call")
    runs = []
    for index in range(len(state.context.hooks)):
        receipt = state.receipts.get((payload.operation_id, index))
        if receipt is None:
            raise Reject("request_before_receipts")
        if receipt[:2] != (params["callId"], payload.input_digest):
            raise Reject("request_receipt_binding")
        runs.append(receipt[2])
    state.requests[payload.operation_id] = MatchedOperation(payload.operation_id, payload.nonce,
        params["callId"], frame.rpc_id, payload.input_digest, tuple(runs))
    state.call_ids.add(params["callId"])


def _open(state: _State) -> None:
    if type(state) is not _State:
        raise Reject("state_type")
    if state.closed or state.failed:
        raise Reject("terminal_state")


def observe(state: _State, source_index: int, elapsed_ms: int, raw: bytes) -> _State:
    """Consume one frame; any Reject permanently poisons this local state."""
    _open(state)
    try:
        _integer(source_index, state.limits, nonnegative=True)
        _integer(elapsed_ms, state.limits, nonnegative=True)
        if source_index != len(state.raw) or elapsed_ms < state.elapsed_ms or elapsed_ms > state.limits.deadline_ms:
            raise Reject("source_order_or_deadline")
        if len(state.raw) >= state.limits.frames or type(raw) is not bytes or state.byte_count + len(raw) > state.limits.stream_bytes:
            raise Reject("stream_limit")
        frame = decode_frame(raw, state.limits)
        if frame.rpc_id is not None:
            if frame.rpc_id in state.rpc_ids:
                raise Reject("duplicate_rpc_id")
            state.rpc_ids.add(frame.rpc_id)
        params = _thaw(frame.body)
        if frame.kind == "error":
            raise Reject("rpc_error")
        if frame.method in ("hook/started", "hook/completed"):
            if frame.kind != "notification":
                raise Reject("hook_envelope")
            _hook(state, frame, params)
        elif frame.method == "item/tool/call":
            if frame.kind != "request":
                raise Reject("dynamic_envelope")
            _request(state, frame, params)
        elif frame.kind == "request":
            raise Reject("unknown_request")
        state.raw.append(raw)
        state.byte_count += len(raw)
        state.elapsed_ms = elapsed_ms
        return state
    except Reject:
        state.failed = True
        raise


def finish(state: _State, end: dict) -> ObservationReport:
    """Close once with complete local observations; closure is NOT authentic."""
    _open(state)
    state.closed = True
    try:
        _keys(end, _END_KEYS)
        context = state.context
        for name in ("generation", "threadId", "turnId"):
            _identifier(end[name], state.limits)
        if (end["generation"], end["threadId"], end["turnId"]) != (context.generation, context.thread_id, context.turn_id):
            raise Reject("end_context")
        if any(end[k] is not True for k in ("receptionStopped", "producerQuiescent", "transportEof", "queuesDrained")):
            raise Reject("end_closure")
        _integer(end["lastSourceIndex"], state.limits, nonnegative=True)
        if end["lastSourceIndex"] != len(state.raw) - 1:
            raise Reject("end_index")
        hasher = hashlib.sha256()
        for raw in state.raw:
            hasher.update(raw)
        digest = "sha256:" + hasher.hexdigest()
        if type(end["streamSha256"]) is not str or end["streamSha256"] != digest:
            raise Reject("end_digest")
        expected = len(context.operations) * len(context.hooks)
        if len(state.requests) != len(context.operations) or len(state.receipts) != expected or len(state.runs) != expected or not all(complete for _, complete in state.runs.values()):
            raise Reject("incomplete_interval")
        return ObservationReport("matching_observations", context,
            tuple(state.requests[o.operation_id] for o in context.operations), len(state.raw), digest)
    except Reject:
        state.failed = True
        raise
