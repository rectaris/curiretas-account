"""Parent-owned native effects and receipt candidates, never controller admission."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
import grp
import hashlib
import pwd
import selectors
import secrets
import signal
import stat
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import tomllib
from typing import Any
from urllib.parse import urlsplit

MAX_PROCESS_RECORD_BYTES = 64 * 1024
# The one native capture bound per output kind. A capture that reaches either
# bound ends as an output limit, never as a completed run, and acceptance of
# the same evidence uses the controller's identical per-kind bounds.
STDOUT_MAX_BYTES = 16 * 1024 * 1024
STDERR_MAX_BYTES = 4 * 1024 * 1024
NATIVE_RUN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_-]{0,118}[A-Za-z0-9])?")


class ExecutionError(Exception):
    """The requested native effect or evidence comparison cannot proceed."""


def packet_from_request(controller: Any, request: str) -> dict[str, Any]:
    lines = request.splitlines()
    if len(lines) < 2:
        raise ExecutionError("prepared native request has no canonical packet")
    packet = controller.cloud_json(lines[-1].encode())
    marker = "ReviewPacket: " + controller.canonical_digest(packet)
    if lines[-2] != marker or sum(line.startswith("ReviewPacket: ") for line in lines) != 1:
        raise ExecutionError("prepared native packet marker is missing or ambiguous")
    return packet


def native_profile(reader: Any, root: Path, source_head: str) -> tuple[dict[str, str], str]:
    relative = ".codex/agents/change_reviewer.toml"
    entry = reader.git(root, "ls-tree", "-lz", source_head, "--", relative)
    metadata, separator, name = entry.partition(b"\t")
    fields = metadata.split()
    if (not separator or name != relative.encode() + b"\0" or len(fields) != 4
            or fields[0] not in {b"100644", b"100755"} or fields[1] != b"blob"
            or not fields[3].isdigit() or int(fields[3]) > 16 * 1024):
        raise ExecutionError("the adopted public review profile is not a bounded regular source blob")
    raw = reader.git(root, "cat-file", "blob", fields[2].decode("ascii"))
    if len(raw) != int(fields[3]):
        raise ExecutionError("the adopted public review profile source changed")
    profile = tomllib.loads(raw.decode("utf-8"))
    fields = ("name", "model", "model_reasoning_effort", "sandbox_mode")
    if any(not isinstance(profile.get(key), str) or not profile[key].strip() for key in fields):
        raise ExecutionError("the existing native review profile is unavailable")
    if profile["name"] != "change_reviewer" or profile["sandbox_mode"] != "read-only":
        raise ExecutionError("the existing profile is not the native read-only reviewer")
    return {key: profile[key] for key in fields}, reader.digest(raw)


def binding(controller: Any, state: dict[str, Any], purpose: str,
            state_path: str, lifecycle_state: str | None, packet: dict[str, Any]) -> dict[str, Any]:
    failure = state["current_work"]["failure"]
    return {"repository_root": str(controller.repository_root()),
            "state_path": str(Path(state_path).absolute()), "run_id": state["run_id"],
            "lifecycle_state": str(Path(lifecycle_state).absolute()) if lifecycle_state else None,
            "purpose": purpose, "execution_genesis_digest": state["genesis_digest"],
            "packet": packet, "packet_digest": controller.canonical_digest(packet),
            "failure_digest": failure["event_digest"] if purpose == "diagnosis" else None}


def trial_diagnosis_link(state: dict[str, Any]) -> dict[str, Any]:
    """The diagnosis binding a trial diagnosis dispatch fixes.

    Mirrors the preparation module's link: the recorded validation
    handoff whose content failure latched the diagnosis hold, and the
    basis receipt — the recorded diagnosis's receipt when one exists,
    otherwise the pre-failure parent review's receipt, otherwise the
    empty string.
    """
    work = state["current_work"]
    handoff = work["validation_handoff"]
    failed = handoff["event_digest"] if handoff is not None else ""
    if work["diagnosis"] is not None:
        basis = work["diagnosis"]["evidence"]["receipt_digest"]
    elif work["review"] is not None:
        basis = work["review"]["evidence"]["receipt_digest"]
    else:
        basis = ""
    return {"failed_handoff_digest": failed, "basis_receipt_digest": basis}


def require_fresh_trial_diagnosis_receipt(state: dict[str, Any], receipt_digest: str) -> None:
    """Refuse a diagnosis receipt that reuses a recorded receipt.

    The receipt must differ from both the pre-failure parent review's
    receipt and any earlier diagnosis's receipt. The trial fold makes
    the same check when the diagnosis is recorded; collection makes it
    first, so a reused receipt fails closed here instead of producing
    a parent command that cannot record anything.
    """
    work = state["current_work"]
    recorded = [work[slot]["evidence"]["receipt_digest"]
                for slot in ("review", "diagnosis") if work[slot] is not None]
    if work["diagnosis"] is not None:
        # The diagnosis reference accumulates the receipts of every
        # earlier diagnosis for this candidate as each diagnosis is
        # folded; the freshness check covers all of them, not only
        # the latest diagnosis.
        recorded += list(work["diagnosis"].get("prior_receipt_digests", []))
    if receipt_digest in recorded:
        raise ExecutionError(
            "trial diagnosis receipt reuses a recorded parent review or diagnosis receipt")


def trial_binding(controller: Any, state: dict[str, Any],
                  state_path: str, packet: dict[str, Any],
                  purpose: str = "review") -> dict[str, Any]:
    """Bind one native effect to a delegated-write trial review.

    A trial has no lifecycle state and no failure event: its native
    purposes are the parent review of the received candidate and, while
    a diagnosis hold is latched, a diagnosis review of that candidate,
    so the binding carries the same fields as the plan binding with
    those two slots empty, records the purpose it was asked for, and
    the packet itself carries the trial identities.
    """
    return {"repository_root": str(controller.repository_root()),
            "state_path": str(Path(state_path).absolute()), "run_id": state["run_id"],
            "lifecycle_state": None, "purpose": purpose,
            "execution_genesis_digest": state["genesis_digest"],
            "packet": packet, "packet_digest": controller.canonical_digest(packet),
            "failure_digest": None}


PROXY_ENVIRONMENT_NAMES = ("http_proxy", "https_proxy", "all_proxy",
                           "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                           "no_proxy", "NO_PROXY")


def process_environment(native_run_id: str, account_home: str | None = None) -> dict[str, str]:
    account = pwd.getpwuid(os.getuid())
    default = Path(account.pw_dir) / ".codex"
    configured = Path(os.environ.get("CODEX_HOME", str(default)))
    selected = Path(account_home) if account_home is not None else default
    if (os.environ.get("HOME", account.pw_dir) != account.pw_dir
            or not configured.is_absolute() or not selected.is_absolute() or selected != configured
            or any(os.environ.get(key) for key in ("OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL"))):
        raise ExecutionError("supply only the original configured account home; account/provider switching is refused")
    environment = {"HOME": account.pw_dir, "CODEX_HOME": str(selected),
                   "USER": account.pw_name, "LOGNAME": account.pw_name,
                   "PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TMPDIR": "/var/tmp",
                   "PYTHONDONTWRITEBYTECODE": "1", "GIT_OPTIONAL_LOCKS": "0",
                   "AGENT_LOG_RUN_ID": native_run_id, "CODEX_AGENT_LOG_RUN_ID": native_run_id}
    # The route and account checks above need network egress from the
    # app-server child. On a host whose egress only works through a
    # proxy, the fixed environment must carry the proxy settings or the
    # session cannot be created at all. Only the standard proxy names
    # are forwarded, and only when the parent environment sets them to
    # a non-empty value; the values go to the child process environment
    # alone and are never recorded (this route's records hold digests,
    # not environment values), so a credential inside a proxy value
    # cannot reach a record or a log through this environment.
    for name in PROXY_ENVIRONMENT_NAMES:
        value = os.environ.get(name)
        if value:
            environment[name] = value
    return environment


def _trusted_write_authority(info: os.stat_result) -> bool:
    trusted = {0, os.getuid()}
    if info.st_uid not in trusted or info.st_mode & stat.S_IWOTH:
        return False
    if not info.st_mode & stat.S_IWGRP:
        return True
    group = grp.getgrgid(info.st_gid)
    writers = {entry.pw_uid for entry in pwd.getpwall() if entry.pw_gid == info.st_gid}
    writers.update(pwd.getpwnam(name).pw_uid for name in group.gr_mem)
    return bool(writers) and writers <= trusted


def _account_identity(reader: Any, value: str) -> dict[str, Any]:
    path = reader.plain_path(Path(value))
    info = path.stat(follow_symlinks=False)
    if not stat.S_ISDIR(info.st_mode) or not _trusted_write_authority(info):
        raise ExecutionError("original account-home ownership or write authority is unavailable")
    return {"path": str(path), "stat": {name: getattr(info, name) for name in (
        "st_dev", "st_ino", "st_mode", "st_uid", "st_gid")}}


def _runtime_stat(info: os.stat_result) -> dict[str, int]:
    return {name: getattr(info, name) for name in (
        "st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")}


@contextmanager
def _authorized_runtime(reader: Any, value: str | None, expected_digest: str | None):
    if (not isinstance(value, str) or not Path(value).is_absolute()
            or not isinstance(expected_digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", expected_digest)):
        raise ExecutionError("parent must name the existing absolute native Codex executable and its authorized SHA-256")
    path = reader.plain_path(Path(value))
    fd = reader.open_regular(path)
    try:
        before = os.fstat(fd)
        if (not _trusted_write_authority(before) or before.st_nlink != 1
                or not os.access(path, os.X_OK) or not 0 < before.st_size <= 512 * 1024 * 1024):
            raise ExecutionError("native executable ownership, execution permission or byte bound is unavailable")
        if os.pread(fd, 4, 0) != b"\x7fELF":
            raise ExecutionError("name the existing native ELF, not a PATH launcher or interpreter script")
        hasher = hashlib.sha256()
        total = 0
        while chunk := os.read(fd, min(1024 * 1024, 512 * 1024 * 1024 + 1 - total)):
            total += len(chunk)
            if total > 512 * 1024 * 1024:
                raise ExecutionError("native executable grew beyond its byte bound")
            hasher.update(chunk)
        identity = {"path": str(path), "digest": "sha256:" + hasher.hexdigest(), "stat": _runtime_stat(before)}
        if (identity["digest"] != expected_digest or total != before.st_size
                or _runtime_stat(os.fstat(fd)) != identity["stat"]
                or _runtime_stat(path.stat(follow_symlinks=False)) != identity["stat"]):
            raise ExecutionError("native executable differs from its parent-authorized stable identity")
        yield fd, identity
    finally:
        os.close(fd)


def _configured_route(reader: Any, runtime_fd: int, runtime: dict[str, Any],
                      environment: dict[str, str], root: Path, model: str) -> dict[str, Any]:
    """Resolve the existing subscription route locally; never start a model turn."""
    if (_runtime_stat(os.fstat(runtime_fd)) != runtime["stat"]
            or _runtime_stat(Path(runtime["path"]).stat(follow_symlinks=False)) != runtime["stat"]
            or _account_identity(reader, environment["CODEX_HOME"]) != runtime["account_home"]):
        raise ExecutionError("native runtime or original account changed before route resolution")
    process = None
    selector = None
    buffer = bytearray()
    received = 0
    next_id = 0
    deadline = time.monotonic() + 30
    old_handlers = {}
    def interrupted(_number, _frame):
        raise KeyboardInterrupt
    def send(value):
        process.stdin.write((json.dumps(value) + "\n").encode())
        process.stdin.flush()
    def rpc(method, params):
        nonlocal next_id, received
        request_id = f"{next_id}:{secrets.token_hex(16)}"
        next_id += 1
        send({"id": request_id, "method": method, "params": params})
        while time.monotonic() < deadline and selector.get_map():
            for key, _ in selector.select(max(0, min(0.5, deadline - time.monotonic()))):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                received += len(chunk)
                if received > 1024 * 1024:
                    raise ExecutionError("native route metadata exceeds its byte bound")
                if key.data == "stderr":
                    continue  # No full configuration, account body or diagnostic is persisted.
                buffer.extend(chunk)
                while b"\n" in buffer:
                    line, _, remaining = buffer.partition(b"\n")
                    buffer[:] = remaining
                    value = reader.parse_record(bytes(line))
                    if "id" not in value:
                        if (isinstance(value.get("method"), str)
                                and "result" not in value and "error" not in value):
                            continue
                        raise ExecutionError("native route metadata has no response identity")
                    if type(value["id"]) is not str or value["id"] != request_id:
                        raise ExecutionError("native route metadata does not match its outstanding request")
                    if ("method" in value or "error" in value
                            or not isinstance(value.get("result"), dict)):
                        raise ExecutionError("native route metadata request was refused")
                    return value["result"]
        raise ExecutionError("native route metadata is unavailable within its deadline")
    try:
        process = subprocess.Popen(
            [runtime["path"], "app-server", "--listen", "stdio://"],
            executable="/proc/self/fd/" + str(runtime_fd), pass_fds=(runtime_fd,),
            cwd=root, env=environment, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, start_new_session=True, umask=0o077)
        selector = selectors.DefaultSelector()
        for number in (signal.SIGINT, signal.SIGTERM):
            old_handlers[number] = signal.signal(number, interrupted)
        for stream, name in ((process.stdout, "stdout"), (process.stderr, "stderr")):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, name)
        rpc("initialize", {"clientInfo": {"name": "project-native-route-preflight", "version": "1"},
                           "capabilities": {"experimentalApi": True}})
        send({"method": "initialized"})
        config = rpc("config/read", {"includeLayers": False, "cwd": str(root)}).get("config")
        if not isinstance(config, dict) or config.get("model_provider") not in (None, "openai"):
            raise ExecutionError("the existing native OpenAI route is not established; no override is permitted")
        endpoint = config.get("chatgpt_base_url")
        url = urlsplit(endpoint) if isinstance(endpoint, str) else None
        if (url is None or url.scheme != "https" or url.hostname != "chatgpt.com"
                or url.port not in (None, 443) or url.username or url.password or url.query or url.fragment):
            raise ExecutionError("the existing subscription endpoint is not established; no override is permitted")
        providers = config.get("model_providers") or {}
        if not isinstance(providers, dict) or providers.get("openai"):
            raise ExecutionError("a custom provider definition needs separate route evidence; no override is permitted")
        resolved = rpc("thread/start", {"cwd": str(root), "ephemeral": True, "model": model,
                                        "allowProviderModelFallback": False, "sandbox": "read-only"})
        thread = resolved.get("thread", {})
        if (resolved.get("modelProvider") != "openai" or resolved.get("model") != model
                or thread.get("modelProvider") != "openai" or thread.get("ephemeral") is not True
                or thread.get("path") is not None or thread.get("turns") != []):
            raise ExecutionError("native provider resolution changed the route, model or nonpersistent contract")
        authentication = rpc("account/read", {"refreshToken": False})
        account = authentication.get("account")
        if (not isinstance(account, dict) or account.get("type") != "chatgpt"
                or authentication.get("requiresOpenaiAuth") is not True):
            raise ExecutionError("the existing subscription account route is not established")
        return {"provider_id": "openai", "declared_provider_id": config.get("model_provider"),
                "model_metadata": model, "account_type": "chatgpt",
                "endpoint_digest": reader.digest(endpoint.encode("utf-8")),
                "account_metadata_digest": reader.digest(reader.canonical(account)),
                "model_turns_started": 0, "ephemeral": True}
    except (OSError, ValueError, reader.AuthorityError) as error:
        raise ExecutionError("native route metadata is unavailable; no model request was sent") from error
    finally:
        try:
            if process is not None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=5)
        finally:
            try:
                if selector is not None:
                    selector.close()
            finally:
                try:
                    if process is not None:
                        for stream in (process.stdin, process.stdout, process.stderr):
                            stream.close()
                finally:
                    for number, handler in old_handlers.items():
                        signal.signal(number, handler)


def _start_review_session(reader: Any, runtime_fd: int, runtime: dict[str, Any],
                          environment: dict[str, str], root: Path, model: str) -> tuple[str, dict[str, Any]]:
    """Create the persistent reviewer thread locally; never start a model turn.

    The trial review receipt's packet covers the reviewer session
    digest, so the session must exist before preparation names it.
    Creation applies the same route resolution as the route probe:
    the existing subscription route and account are verified locally,
    no provider or account override is permitted, and no model turn is
    started. The returned thread has no turns; the dispatch below
    resumes it with the prepared request as its first turn.
    """
    if (_runtime_stat(os.fstat(runtime_fd)) != runtime["stat"]
            or _runtime_stat(Path(runtime["path"]).stat(follow_symlinks=False)) != runtime["stat"]
            or _account_identity(reader, environment["CODEX_HOME"]) != runtime["account_home"]):
        raise ExecutionError("native runtime or original account changed before session creation")
    process = None
    selector = None
    buffer = bytearray()
    received = 0
    next_id = 0
    deadline = time.monotonic() + 30
    old_handlers = {}
    def interrupted(_number, _frame):
        raise KeyboardInterrupt
    def send(value):
        process.stdin.write((json.dumps(value) + "\n").encode())
        process.stdin.flush()
    def rpc(method, params):
        nonlocal next_id, received
        request_id = f"{next_id}:{secrets.token_hex(16)}"
        next_id += 1
        send({"id": request_id, "method": method, "params": params})
        while time.monotonic() < deadline and selector.get_map():
            for key, _ in selector.select(max(0, min(0.5, deadline - time.monotonic()))):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                received += len(chunk)
                if received > 1024 * 1024:
                    raise ExecutionError("native session metadata exceeds its byte bound")
                if key.data == "stderr":
                    continue  # No full configuration, account body or diagnostic is persisted.
                buffer.extend(chunk)
                while b"\n" in buffer:
                    line, _, remaining = buffer.partition(b"\n")
                    buffer[:] = remaining
                    value = reader.parse_record(bytes(line))
                    if "id" not in value:
                        if (isinstance(value.get("method"), str)
                                and "result" not in value and "error" not in value):
                            continue
                        raise ExecutionError("native session metadata has no response identity")
                    if type(value["id"]) is not str or value["id"] != request_id:
                        raise ExecutionError("native session metadata does not match its outstanding request")
                    if ("method" in value or "error" in value
                            or not isinstance(value.get("result"), dict)):
                        raise ExecutionError("native session metadata request was refused")
                    return value["result"]
        raise ExecutionError("native session metadata is unavailable within its deadline")
    try:
        process = subprocess.Popen(
            [runtime["path"], "app-server", "--listen", "stdio://"],
            executable="/proc/self/fd/" + str(runtime_fd), pass_fds=(runtime_fd,),
            cwd=root, env=environment, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, start_new_session=True, umask=0o077)
        selector = selectors.DefaultSelector()
        for number in (signal.SIGINT, signal.SIGTERM):
            old_handlers[number] = signal.signal(number, interrupted)
        for stream, name in ((process.stdout, "stdout"), (process.stderr, "stderr")):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, name)
        rpc("initialize", {"clientInfo": {"name": "project-native-trial-session", "version": "1"},
                           "capabilities": {"experimentalApi": True}})
        send({"method": "initialized"})
        config = rpc("config/read", {"includeLayers": False, "cwd": str(root)}).get("config")
        if not isinstance(config, dict) or config.get("model_provider") not in (None, "openai"):
            raise ExecutionError("the existing native OpenAI route is not established; no override is permitted")
        endpoint = config.get("chatgpt_base_url")
        url = urlsplit(endpoint) if isinstance(endpoint, str) else None
        if (url is None or url.scheme != "https" or url.hostname != "chatgpt.com"
                or url.port not in (None, 443) or url.username or url.password or url.query or url.fragment):
            raise ExecutionError("the existing subscription endpoint is not established; no override is permitted")
        providers = config.get("model_providers") or {}
        if not isinstance(providers, dict) or providers.get("openai"):
            raise ExecutionError("a custom provider definition needs separate route evidence; no override is permitted")
        resolved = rpc("thread/start", {"cwd": str(root), "ephemeral": False, "model": model,
                                        "allowProviderModelFallback": False, "sandbox": "read-only"})
        thread = resolved.get("thread", {})
        thread_id = thread.get("id")
        if (resolved.get("modelProvider") != "openai" or resolved.get("model") != model
                or thread.get("modelProvider") != "openai" or thread.get("ephemeral") is not False
                or thread.get("turns") != [] or not isinstance(thread_id, str) or not thread_id):
            raise ExecutionError("native session creation changed the route, model or persistent contract")
        authentication = rpc("account/read", {"refreshToken": False})
        account = authentication.get("account")
        if (not isinstance(account, dict) or account.get("type") != "chatgpt"
                or authentication.get("requiresOpenaiAuth") is not True):
            raise ExecutionError("the existing subscription account route is not established")
        return thread_id, {"provider_id": "openai", "declared_provider_id": config.get("model_provider"),
                           "model_metadata": model, "account_type": "chatgpt",
                           "endpoint_digest": reader.digest(endpoint.encode("utf-8")),
                           "account_metadata_digest": reader.digest(reader.canonical(account)),
                           "model_turns_started": 0, "ephemeral": False}
    except (OSError, ValueError, reader.AuthorityError) as error:
        raise ExecutionError("native session metadata is unavailable; no model request was sent") from error
    finally:
        try:
            if process is not None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=5)
        finally:
            try:
                if selector is not None:
                    selector.close()
            finally:
                try:
                    if process is not None:
                        for stream in (process.stdin, process.stdout, process.stderr):
                            stream.close()
                finally:
                    for number, handler in old_handlers.items():
                        signal.signal(number, handler)


def _claim_record(controller: Any, state: dict[str, Any], record: dict[str, Any], directory: Path):
    reservation = record["packet"].get("review_reservation_digest")
    if "trial" in record:
        # A trial has no review reservation to key the claim by. The
        # claim identity is the run, approval, attempt and candidate the
        # packet binds, without the reviewer session: dispatch creates a
        # fresh session every time, so a key covering the session would
        # name a new claim on each dispatch and the one-shot protection
        # the reservation key gives a plan review would never engage.
        # The session stays in the claim contents through the packet
        # digest the claim itself carries.
        packet = record["packet"]
        identity = {"run_id": packet["run_id"], "approval_id": packet["approval_id"],
                    "attempt_id": packet["attempt_id"],
                    "candidate_diff_digest": packet["candidate_diff_digest"]}
        diagnosis = record["trial"].get("diagnosis") if isinstance(record.get("trial"), dict) else None
        if diagnosis is not None:
            # A diagnosis claim is keyed by the same trial identity
            # plus the diagnosis purpose and the diagnosis binding the
            # dispatch record saved: the failed handoff and the basis
            # receipt. Recomputing the key from those saved values
            # alone keeps collection stable even if the trial state
            # has moved on since dispatch, while a recorded diagnosis
            # changes the basis and therefore the next diagnosis key.
            identity.update(purpose="diagnosis",
                            failed_handoff_digest=diagnosis["failed_handoff_digest"],
                            basis_receipt_digest=diagnosis["basis_receipt_digest"])
        key = {"trial_identity_digest": controller.canonical_digest(identity)}
    elif record["purpose"] == "route":
        key = {"route_packet_digest": record["packet_digest"]}
    else:
        key = {"review_reservation_digest": reservation}
    if "trial" not in record and record["purpose"] != "route" and not isinstance(reservation, str):
        raise ExecutionError("native effect has no exact existing review reservation")
    key.update(execution_genesis_digest=state["genesis_digest"])
    path = Path(record["state_path"]).parent / ("native-dispatch-" + controller.canonical_digest(key)[7:] + ".json")
    claim = {"schema_version": 1, "record_type": "native_dispatch_claim", **key,
             "state_path": record["state_path"], "run_id": record["run_id"], "purpose": record["purpose"],
             "native_run_id": record["native_run_id"], "evidence_directory": str(directory),
             "packet_digest": record["packet_digest"], "request_digest": record["request_digest"],
             "preparation_digest": record["preparation_digest"], "runtime": record["runtime"]}
    return path, claim


def _claim_dispatch(reader: Any, controller: Any, state: dict[str, Any], record: dict[str, Any], directory: Path):
    path, claim = _claim_record(controller, state, record, directory)
    reader.owned_directory(path.parent)
    log_root = Path(record["repository_root"]) / ".agent-logs"
    reader.plain_path(log_root, exists=False)
    log_root.mkdir(mode=0o700, exist_ok=True)
    run_directory = log_root / record["native_run_id"]
    run_directory.mkdir(mode=0o700)
    reader.sync_directory(log_root)
    reader.write_new(path, reader.canonical(claim))
    reader.sync_directory(path.parent)
    return path, controller.canonical_digest(claim), run_directory


def _run_native(reader: Any, argv: list[str], *, runtime_fd: int, runtime: dict[str, Any],
                directory: Path, claim_digest: str, env: dict[str, str], payload: bytes, cwd: Path,
                timeout_seconds: float = 3600, stdout_limit: int = STDOUT_MAX_BYTES,
                stderr_limit: int = STDERR_MAX_BYTES) -> dict[str, Any]:
    process = None
    reaped = False
    reason = None
    error_type = None
    output = {"stdout": hashlib.sha256(), "stderr": hashlib.sha256()}
    sizes = {"stdout": 0, "stderr": 0}
    limits = {"stdout": stdout_limit, "stderr": stderr_limit}
    old_handlers = {}
    started = time.monotonic()
    def interrupted(_number, _frame):
        raise KeyboardInterrupt
    with ExitStack() as stack:
        files = {}
        for key, name in (("stdout", "stdout.jsonl"), ("stderr", "stderr.txt")):
            fd = os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            files[key] = stack.enter_context(os.fdopen(fd, "wb"))
        try:
            for number in (signal.SIGINT, signal.SIGTERM):
                old_handlers[number] = signal.signal(number, interrupted)
            if (_runtime_stat(os.fstat(runtime_fd)) != runtime["stat"]
                    or _runtime_stat(Path(runtime["path"]).stat(follow_symlinks=False)) != runtime["stat"]):
                raise ExecutionError("authorized executable changed immediately before invocation")
            if (runtime.get("account_home") is not None
                    and _account_identity(reader, env["CODEX_HOME"]) != runtime["account_home"]):
                raise ExecutionError("original configured account-home identity changed before invocation")
            route = runtime.get("provider_route")
            if route is not None and _configured_route(
                    reader, runtime_fd, runtime, env, cwd, route["model_metadata"]) != route:
                raise ExecutionError("configured provider or subscription account changed before invocation")
            process = subprocess.Popen(argv, executable="/proc/self/fd/" + str(runtime_fd),
                                       pass_fds=(runtime_fd,), cwd=cwd, env=env, stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True, umask=0o077)
            reader.write_new(directory / "started.json", reader.canonical({
                "schema_version": 1, "claim_digest": claim_digest, "runtime_digest": reader.digest(reader.canonical(runtime)),
                "pid": process.pid, "pgid": process.pid, "started_unix_ns": time.time_ns()}))
            reader.sync_directory(directory)
            selector = stack.enter_context(selectors.DefaultSelector())
            for stream, key in ((process.stdout, "stdout"), (process.stderr, "stderr")):
                stack.callback(stream.close)
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, key)
            stack.callback(process.stdin.close)
            if payload:
                os.set_blocking(process.stdin.fileno(), False)
                selector.register(process.stdin, selectors.EVENT_WRITE, "stdin")
            else:
                process.stdin.close()
            pending = memoryview(payload)
            deadline = started + timeout_seconds
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    reason = "timeout"
                    break
                if not selector.get_map():
                    exited = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    if exited is not None:
                        break
                for key, _ in selector.select(min(remaining, 0.1)):
                    if key.data == "stdin":
                        try:
                            count = os.write(key.fileobj.fileno(), pending[:65536])
                            pending = pending[count:]
                        except BrokenPipeError:
                            pending = pending[:0]
                        if not pending:
                            selector.unregister(key.fileobj)
                            key.fileobj.close()
                        continue
                    chunk = os.read(key.fileobj.fileno(), 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    room = limits[key.data] - sizes[key.data]
                    retained = chunk[:room]
                    files[key.data].write(retained)
                    output[key.data].update(retained)
                    sizes[key.data] += len(retained)
                    if len(chunk) > room:
                        reason = "output_limit"
                        break
                if reason:
                    break
        except BaseException as error:
            reason = "interrupted" if isinstance(error, KeyboardInterrupt) else "supervision_failed"
            error_type = type(error).__name__
        finally:
            if process is not None:
                # Never reap the leader before signalling its still-owned group.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=5)
                reaped = True
            for number, handler in old_handlers.items():
                signal.signal(number, handler)
            for stream in files.values():
                stream.flush()
                os.fsync(stream.fileno())
    status = process.returncode if process is not None and reaped else None
    return {"exit_status": status, "outcome": reason or ("completed" if status == 0 else "failed"),
            "process_started": process is not None, "error_type": error_type,
            "stdout_digest": "sha256:" + output["stdout"].hexdigest(),
            "stderr_digest": "sha256:" + output["stderr"].hexdigest(),
            "stdout_bytes": sizes["stdout"], "stderr_bytes": sizes["stderr"],
            "elapsed_seconds": time.monotonic() - started}



def _local_python(processes: Any, argv: list[str], root: Path):
    try:
        return processes.capture(
            [sys.executable, "-I", "-S", "-B", *argv], cwd=root,
            env=processes.local_environment(), timeout=60, keep_stderr=False)
    except (OSError, RuntimeError) as error:
        raise ExecutionError("native-review local prerequisite could not finish") from error


def dispatch(args: Any, inputs: Any) -> int:
    if not args.provider_configured or not args.task_authorized:
        raise ExecutionError("existing provider configuration and task authorization must be explicit")
    if not NATIVE_RUN.fullmatch(args.native_run_id):
        raise ExecutionError("native run id must preserve the existing hook's exact identifier")
    if args.previous_inputs is not None and not args.read_guidance:
        raise ExecutionError("an explicit prior for native dispatch requires reading guidance")
    if args.diagnosis_observations is not None and args.diagnosis_observations_digest is None:
        raise ExecutionError("dispatch requires the parent-inspected diagnosis report SHA-256")
    environment = process_environment(args.native_run_id, args.native_account_home)
    reader = inputs.shared_module(inputs.scripts_directory(), "parent_authority.py", "native_execution_owned_io")
    local_processes = inputs.shared_module(
        inputs.scripts_directory(), "process_runtime.py", "native_execution_local_processes")
    trial = False
    session_id = None
    with _authorized_runtime(reader, args.native_executable, args.native_executable_digest) as (runtime_fd, runtime):
        runtime["account_home"] = _account_identity(reader, environment["CODEX_HOME"])
        with inputs.current_inputs(state_path=args.plan_execution_state,
                                   run_id=args.orchestration_run_id,
                                   lifecycle_state=args.lifecycle_state,
                                   purpose=args.purpose) as current:
            controller, state, _, _, _, purpose = current
            root = controller.repository_root()
            trial = state.get("schema_version") == controller.TRIAL_SCHEMA_VERSION
            candidate_worktree = getattr(args, "trial_candidate_worktree", None)
            if trial:
                if (purpose not in ("review", "diagnosis") or args.lifecycle_state is not None
                        or args.before_evidence or args.after_evidence
                        or args.authoring_input is not None or args.read_guidance
                        or args.previous_inputs is not None
                        or args.diagnosis_observations is not None):
                    raise ExecutionError("delegated-write trial dispatch is the plain review or diagnosis purpose only")
                if not isinstance(candidate_worktree, str) or not candidate_worktree:
                    raise ExecutionError("trial dispatch requires the candidate worktree the parent staged")
            else:
                controller.necessity_task_binding(state["plan_path"], "dispatching parent-owned native evidence")
            profile, profile_digest = native_profile(reader, root, state["source_head"])
            if trial:
                # The trial receipt's packet covers the reviewer session
                # digest, so the session is created and its route and
                # account verified before preparation names it; the run
                # below resumes this exact session for its first turn,
                # which is what makes the packet producible at all.
                session_id, session_route = _start_review_session(
                    reader, runtime_fd, runtime, environment, root, profile["model"])
                runtime["trial_route"] = session_route
                prepared = inputs.prepare(state_path=args.plan_execution_state,
                                          run_id=args.orchestration_run_id,
                                          lifecycle_state=None, purpose=purpose,
                                          reviewer_session_digest=controller.digest(session_id),
                                          candidate_worktree=candidate_worktree)
            else:
                prepared = inputs.prepare(state_path=args.plan_execution_state,
                                          run_id=args.orchestration_run_id,
                                          lifecycle_state=args.lifecycle_state, purpose=purpose,
                                          before_evidence=args.before_evidence,
                                          after_evidence=args.after_evidence,
                                          authoring_input=args.authoring_input,
                                          read_guidance=args.read_guidance, previous_inputs=args.previous_inputs,
                                          diagnosis_observations=args.diagnosis_observations,
                                          diagnosis_observations_digest=args.diagnosis_observations_digest)
            prefix = ("Independent read-only native source task. Parent owns all execution, diagnosis, validation, acceptance and publication decisions. "
                      "Do not execute repository code, tests, scripts, builds, formatters, network calls or extra agents; do not write. "
                      "Read the admitted plan, required specifications and complete exact scoped diff directly. "
                      "Do not inspect credentials, runtime configuration, private settings, symlinks, untracked files or raw logs. "
                      "Automatically loaded governing context remains governing. Named-profile and provider-resolved execution are not inferred.\n\n")
            request = (prefix + prepared).encode("utf-8")
            if len(request) > inputs.MAX_REQUEST_BYTES:
                raise ExecutionError("native request exceeds its bound; no required source is omitted")
            packet = packet_from_request(controller, request.decode("utf-8"))
            expected = trial_binding(controller, state, args.plan_execution_state, packet, purpose) if trial \
                else binding(controller, state, purpose, args.plan_execution_state, args.lifecycle_state, packet)
            scripts = inputs.scripts_directory()
            task = "Read-only native route probe only." if purpose == "route" else "Independently inspect the admitted exact native source request; no execution or writes."
            resolution = _local_python(
                local_processes, [str(scripts / "run-read-only-worker.py"), "deep_review",
                                  "--task", task, "--model", profile["model"], "--task-authorized",
                                  "--input", state["trial"]["acceptance_path"] if trial else state["plan_path"]], root)
            if resolution.returncode:
                raise ExecutionError("existing native capability selection refused")
            selected = controller.cloud_json(resolution.stdout)
            if (selected.get("record_type") != "read_only_resolution" or selected.get("backend") != "codex"
                    or selected.get("process_started") is not False or selected.get("profiles") != ["change_reviewer"]):
                raise ExecutionError("existing native capability did not resolve to its unchanged review profile")
            # The route probe runs for a trial as well: it verifies the
            # route and account again here, and _run_native re-verifies
            # them immediately before invocation, exactly as for a plan
            # review. The trial's own session route stays recorded
            # separately under trial_route.
            runtime["provider_route"] = _configured_route(
                reader, runtime_fd, runtime, environment, root, profile["model"])
            request_digest = controller.digest(request)
            runtime_digest = controller.canonical_digest(runtime)
            operation = "inference.native_route" if purpose == "route" else "inference.native_review"
            target = f"codex-native:{profile['model']}:{profile['model_reasoning_effort']}:{args.native_run_id}:packet:{expected['packet_digest']}:payload:{request_digest}:runtime:{runtime_digest}"
            gate = _local_python(
                local_processes, [str(scripts / "check-external-service-policy.py"), "authorize",
                                  "openai", "read", operation, "--provider-configured", "--task-authorized",
                                  "--target", target, "--effect", "ordinary"], root)
            if gate.returncode:
                raise ExecutionError("existing ordinary external-effect policy refused")
            destination = Path(args.evidence_directory)
            if not destination.is_absolute():
                raise ExecutionError("new private evidence directory must be an explicit absolute path")
            reader.review_evidence_destination(root, destination)
            destination.mkdir(mode=0o700)
            reader.write_new(destination / "request.txt", request)
            reader.write_new(destination / "selection.json", resolution.stdout)
            reader.write_new(destination / "authorization.json", gate.stdout)
            record = {"schema_version": 1, **expected, "request_digest": request_digest,
                      "native_run_id": args.native_run_id, "profile": profile, "profile_digest": profile_digest,
                      "runtime": runtime, "authorization_target": target,
                      "preparation_digest": controller.digest(prepared.encode()),
                      "before_evidence": list(args.before_evidence), "after_evidence": list(args.after_evidence),
                      "authoring_input": args.authoring_input,
                      "started_unix_ns": time.time_ns(), "finished_unix_ns": None,
                      "exit_status": None, "outcome": "not_started", "manifest_path": None,
                      "named_profile_execution": "not_observed", "provider_resolved_model": "not_observed"}
            if args.diagnosis_observations is not None:
                record["diagnosis_observations"] = args.diagnosis_observations
                record["diagnosis_observations_digest"] = args.diagnosis_observations_digest
            if args.read_guidance:
                record.update(read_guidance=True, previous_inputs=args.previous_inputs)
            if trial:
                candidate = state["current_work"]["candidate"]
                record["trial"] = {"approval_id": state["trial"]["approval_id"],
                                   "attempt_id": candidate["attempt_id"],
                                   "candidate_diff_digest": candidate["diff_digest"],
                                   "reviewer_session_id": session_id,
                                   "candidate_worktree": candidate_worktree}
                if purpose == "diagnosis":
                    # Fix the diagnosis binding into the dispatch
                    # record: collection recomputes the claim key
                    # from these saved values alone and never
                    # re-selects a basis from the later state.
                    record["trial"]["diagnosis"] = trial_diagnosis_link(state)
            claim_path, claim_digest, run_directory = _claim_dispatch(reader, controller, state, record, destination)
            record.update(claim_path=str(claim_path), claim_digest=claim_digest)
        if trial:
            # Resume the session created above: its first turn is this
            # request, the thread already carries the read-only sandbox,
            # and the model and effort are restated for the turn.
            argv = [runtime["path"], "exec", "resume", session_id, "--model", profile["model"],
                    "-c", "model_reasoning_effort=" + json.dumps(profile["model_reasoning_effort"]),
                    "--json", "-"]
        else:
            argv = [runtime["path"], "exec", "--sandbox", profile["sandbox_mode"],
                    "--model", profile["model"], "-c",
                    "model_reasoning_effort=" + json.dumps(profile["model_reasoning_effort"]),
                    "--json", "--cd", str(root), "-"]
        record.update(_run_native(reader, argv,
                                  runtime_fd=runtime_fd, runtime=runtime, directory=destination,
                                  claim_digest=claim_digest, env=environment, payload=request, cwd=root))
        record["finished_unix_ns"] = time.time_ns()
        manifest = run_directory / "manifest.json"
        if manifest.is_file() and not manifest.is_symlink():
            record["manifest_path"] = str(manifest)
        reader.write_new(destination / "process.json", reader.canonical(record))
        reader.sync_directory(destination)
    print(json.dumps({"purpose": purpose, "outcome": record["outcome"], "native_exit_status": record["exit_status"],
                      "evidence_directory": str(destination), "manifest_path": record["manifest_path"],
                      "receipt_admitted": False, "diagnosis_confirmed": False, "product_accepted": False}, sort_keys=True))
    return 0 if record["outcome"] == "completed" and record["exit_status"] == 0 else 1



def collect(args: Any, inputs: Any) -> int:
    directory = Path(args.evidence_directory)
    scripts = inputs.scripts_directory()
    reader = inputs.shared_module(scripts, "parent_authority.py", "native_intake_owned_io")
    reader.owned_directory(directory)
    raw = reader.read_owned(directory / "process.json", limit=MAX_PROCESS_RECORD_BYTES)
    record = reader.parse_record(raw)
    if (type(record.get("schema_version")) is not int or record["schema_version"] != 1
            or record.get("outcome") != "completed"
            or record.get("process_started") is not True
            or type(record.get("exit_status")) is not int or record["exit_status"] != 0):
        raise ExecutionError("native process was not observed successfully completed; retain its actual failure")
    request = reader.read_owned(directory / "request.txt", limit=inputs.MAX_REQUEST_BYTES)
    if reader.digest(request) != record.get("request_digest"):
        raise ExecutionError("native request bytes changed")
    for name, field in (("stdout.jsonl", "stdout_digest"), ("stderr.txt", "stderr_digest")):
        if reader.digest(reader.read_owned(directory / name)) != record.get(field):
            raise ExecutionError("native process evidence bytes changed")
    if record.get("diagnosis_observations") is not None and record.get("diagnosis_observations_digest") is None:
        raise ExecutionError("selected diagnosis report has no parent-inspected digest")
    read_guidance, previous_inputs = False, None
    selection = {"read_guidance", "previous_inputs"} & record.keys()
    if selection:
        if (selection != {"read_guidance", "previous_inputs"} or record["read_guidance"] is not True
                or record["previous_inputs"] is not None
                and (not isinstance(record["previous_inputs"], str) or not record["previous_inputs"])):
            raise ExecutionError("selected reading-guidance inputs are incomplete or invalid")
        read_guidance, previous_inputs = True, record["previous_inputs"]
    with inputs.current_inputs(state_path=record["state_path"], run_id=record["run_id"],
                               lifecycle_state=record["lifecycle_state"], purpose=record["purpose"]) as current:
        controller, state, _, _, _, purpose = current
        trial = "trial" in record
        if trial:
            if (record["lifecycle_state"] is not None or record["purpose"] not in ("review", "diagnosis")
                    or state.get("schema_version") != controller.TRIAL_SCHEMA_VERSION):
                raise ExecutionError("native trial process does not bind a delegated-write trial review")
        else:
            controller.necessity_task_binding(state["plan_path"], "comparing parent-owned native evidence")
        if not directory.is_absolute():
            raise ExecutionError("native evidence directory must retain its explicit absolute identity")
        reader.review_evidence_destination(controller.repository_root(), directory)
        packet = packet_from_request(controller, request.decode("utf-8"))
        expected = trial_binding(controller, state, record["state_path"], packet, record["purpose"]) if trial \
            else binding(controller, state, purpose, record["state_path"], record["lifecycle_state"], packet)
        if any(record.get(key) != value for key, value in expected.items()):
            raise ExecutionError("native process no longer binds the exact current state and purpose")
        if trial:
            prepared = inputs.prepare(state_path=record["state_path"], run_id=record["run_id"],
                                      lifecycle_state=None, purpose=record["purpose"],
                                      reviewer_session_digest=packet["reviewer_session_digest"],
                                      candidate_worktree=record["trial"]["candidate_worktree"])
        else:
            prepared = inputs.prepare(state_path=record["state_path"], run_id=record["run_id"],
                                      lifecycle_state=record["lifecycle_state"], purpose=purpose,
                                      before_evidence=record["before_evidence"],
                                      after_evidence=record["after_evidence"],
                                      authoring_input=record["authoring_input"],
                                      read_guidance=read_guidance, previous_inputs=previous_inputs,
                                      diagnosis_observations=record.get("diagnosis_observations"),
                                      diagnosis_observations_digest=record.get("diagnosis_observations_digest"))
        if (packet_from_request(controller, prepared) != packet
                or controller.digest(prepared.encode()) != record.get("preparation_digest")):
            raise ExecutionError("current canonical packet or original evidence differs from the native request")
        claim_path, claim = _claim_record(controller, state, record, directory)
        claim_raw = reader.read_owned(claim_path, limit=MAX_PROCESS_RECORD_BYTES)
        claim_digest = controller.canonical_digest(claim)
        if (record.get("claim_path") != str(claim_path) or record.get("claim_digest") != claim_digest
                or reader.parse_record(claim_raw) != claim):
            raise ExecutionError("immutable dispatch claim differs from this exact reservation and runtime")
        started_raw = reader.read_owned(directory / "started.json", limit=MAX_PROCESS_RECORD_BYTES)
        observed_start = reader.parse_record(started_raw)
        if (observed_start.get("claim_digest") != claim_digest
                or observed_start.get("runtime_digest") != controller.canonical_digest(record["runtime"])
                or type(observed_start.get("pid")) is not int or observed_start["pid"] <= 0
                or observed_start.get("pgid") != observed_start["pid"]
                or any(type(value) is not int for value in (
                    record["started_unix_ns"], observed_start.get("started_unix_ns"), record["finished_unix_ns"]))
                or not 0 < record["started_unix_ns"] <= observed_start["started_unix_ns"] <= record["finished_unix_ns"]):
            raise ExecutionError("actual process start is missing or differs from the immutable dispatch claim")
        if not isinstance(record.get("manifest_path"), str):
            raise ExecutionError("actual runtime manifest is missing; no substitute is synthesized")
        manifest = Path(record["manifest_path"])
        if manifest != controller.repository_root() / ".agent-logs" / record["native_run_id"] / "manifest.json":
            raise ExecutionError("runtime manifest differs from the recorded native run")
        manifest_digest = controller.review_route_manifest_digest(manifest)
        observations = controller.resource_observations_from_manifest(manifest)
        identity = observations["root_session_identity"]
        if identity.get("status") != "observed":
            raise ExecutionError("native reviewer session is not observed")
        session = identity["digest"]
        inheritance = observations["evidence_digests"]["codex_hooks"]
        if inheritance is None:
            raise ExecutionError("native turn-zero hook evidence is missing")
        controller.review_turn_zero_from_manifest(manifest, session, record["packet_digest"], inheritance)
        command = [sys.executable, str(scripts / "execution-state-core.py")]
        if trial:
            if session != packet["reviewer_session_digest"]:
                raise ExecutionError("native reviewer session differs from the trial packet session")
            findings = controller.review_verdict_from_manifest(manifest, session)
            receipt = {"schema_version": 1, **packet, "packet_digest": record["packet_digest"],
                       "inheritance_evidence_digest": inheritance, "inherited_turns": 0}
            controller.validate_trial_review_receipt(receipt, state)
            receipt_digest = controller.canonical_digest(receipt)
            name = "receipt.json"
            if purpose == "diagnosis":
                # A diagnosis receipt must be fresh against both
                # recorded receipts, not only against the basis the
                # dispatch was chained from: resubmitting the older
                # parent review receipt differs from a diagnosis basis
                # yet is still the pre-failure review. The fold's own
                # freshness check remains the final word; this is its
                # early, fail-closed counterpart.
                require_fresh_trial_diagnosis_receipt(state, receipt_digest)
                diagnosis = record["trial"].get("diagnosis")
                if not isinstance(diagnosis, dict):
                    raise ExecutionError("trial diagnosis process has no saved diagnosis binding")
                # The packet the reviewer actually received must carry
                # the diagnosis binding the dispatch record saved: the
                # diagnosis purpose, the failed handoff and the basis
                # receipt. A packet without them is an ordinary review
                # packet, and its receipt records no diagnosis however
                # fresh it is.
                if (packet.get("purpose") != "diagnosis"
                        or packet.get("failed_handoff_digest")
                        != diagnosis["failed_handoff_digest"]
                        or packet.get("basis_receipt_digest")
                        != diagnosis["basis_receipt_digest"]):
                    raise ExecutionError(
                        "trial diagnosis packet does not bind the saved diagnosis purpose, "
                        "failed handoff and basis receipt")
                # The diagnosis evidence file carries only the event
                # fields collection can fill: the failure_diagnosis
                # event evidence is exact-shaped, so a file that also
                # carried the manifest digest and the finding
                # severities could never be completed by the parent
                # into a recordable event. Those two values are
                # collection information for the parent's own
                # diagnosis work and are written to a separate file
                # that is never recorded as event evidence.
                evidence = {"handoff_digest": diagnosis["failed_handoff_digest"],
                            "receipt_digest": receipt_digest,
                            "basis_receipt_digest": diagnosis["basis_receipt_digest"]}
                evidence_name = "trial-diagnosis-evidence.json"
                collection = {"manifest_digest": manifest_digest,
                              "finding_severities": list(findings)}
                collection_name = "trial-diagnosis-collection.json"
                command.extend(["trial-record", record["state_path"], "--run-id", record["run_id"],
                                "--event-id", args.event_id, "--event-type", "failure_diagnosis",
                                "--evidence-file", str(directory / evidence_name),
                                "--review-receipt", str(directory / name),
                                "--review-resource-manifest", str(manifest)])
            else:
                evidence = {"receipt_digest": receipt_digest,
                            "manifest_digest": manifest_digest,
                            "finding_severities": list(findings)}
                evidence_name = "trial-review-evidence.json"
                command.extend(["trial-record", record["state_path"], "--run-id", record["run_id"],
                                "--event-id", args.event_id, "--event-type", "parent_review",
                                "--evidence-file", str(directory / evidence_name),
                                "--review-receipt", str(directory / name),
                                "--review-resource-manifest", str(manifest)])
            if controller.review_route_manifest_digest(manifest) != manifest_digest:
                raise ExecutionError("runtime manifest changed during result comparison")
            if reader.read_owned(directory / "process.json", limit=MAX_PROCESS_RECORD_BYTES) != raw:
                raise ExecutionError("native process record changed during comparison")
            if (reader.read_owned(claim_path, limit=MAX_PROCESS_RECORD_BYTES) != claim_raw
                    or reader.read_owned(directory / "started.json", limit=MAX_PROCESS_RECORD_BYTES) != started_raw):
                raise ExecutionError("dispatch claim or process-start evidence changed during comparison")
            reader.write_new(directory / name, reader.canonical(receipt))
            reader.write_new(directory / evidence_name, reader.canonical(evidence))
            if purpose == "diagnosis":
                reader.write_new(directory / collection_name, reader.canonical(collection))
            reader.sync_directory(directory)
            print(json.dumps({"purpose": purpose, "evidence_path": str(directory / name),
                              "parent_command": command, "receipt_admitted": False,
                              "diagnosis_confirmed": False, "product_accepted": False}, sort_keys=True))
            return 0
        if purpose == "route":
            evidence = {"schema_version": 1, "probe_packet_digest": record["packet_digest"],
                        "manifest_digest": manifest_digest, "reviewer_session_digest": session,
                        "inheritance_evidence_digest": inheritance, "inherited_turns": 0,
                        "tool_call_count": observations["metrics"]["tool_call_count"]["value"]}
            controller.validate_review_route_evidence(evidence, state)
            command.extend(["review-route-check", record["state_path"], "--run-id", record["run_id"],
                            "--event-id", args.event_id, "--probe-manifest", str(manifest),
                            "--inheritance-evidence-digest", inheritance])
            name = "route-evidence.json"
        else:
            findings = controller.review_verdict_from_manifest(manifest, session)
            evidence = {**packet, "schema_version": 2,
                        "review_round": state["current_work"]["formal_reviews"] + 1,
                        "reviewer_session_digest": session, "packet_digest": record["packet_digest"],
                        "inheritance_evidence": "observed", "inherited_turns": 0,
                        "inheritance_evidence_digest": inheritance}
            controller.validate_review_receipt(evidence, state["plan_digest"], prospective_state=state)
            name = "receipt.json"
            command.extend(["review", record["state_path"], "--run-id", record["run_id"],
                            "--event-id", args.event_id, "--implementation-mode", "parent_direct",
                            "--lifecycle-state", record["lifecycle_state"], "--reviewer-registry", state["reviewer_registry_path"],
                            "--review-receipt", str(directory / name), "--review-resource-manifest", str(manifest),
                            "--invariant-digest", state["primary_invariant_digest"]])
            for severity in findings:
                command.extend(["--finding-severity", severity])
        if controller.review_route_manifest_digest(manifest) != manifest_digest:
            raise ExecutionError("runtime manifest changed during result comparison")
        if reader.read_owned(directory / "process.json", limit=MAX_PROCESS_RECORD_BYTES) != raw:
            raise ExecutionError("native process record changed during comparison")
        if (reader.read_owned(claim_path, limit=MAX_PROCESS_RECORD_BYTES) != claim_raw
                or reader.read_owned(directory / "started.json", limit=MAX_PROCESS_RECORD_BYTES) != started_raw):
            raise ExecutionError("dispatch claim or process-start evidence changed during comparison")
        reader.write_new(directory / name, reader.canonical(evidence))
        reader.sync_directory(directory)
    print(json.dumps({"purpose": purpose, "evidence_path": str(directory / name),
                      "parent_command": command, "receipt_admitted": False,
                      "diagnosis_confirmed": False, "product_accepted": False}, sort_keys=True))
    return 0
