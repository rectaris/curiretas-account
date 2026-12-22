#!/usr/bin/env python3
"""Resolve abstract worker capabilities to the backend that implements them.

The parent orchestrator asks for a capability, such as `plan_implementation`
or `repository_exploration`, instead of naming a provider. The managed
Capability Registry maps each capability to an ordered list of
implementations, and the first entry is the default resolution. Every default
is Codex: `plan_implementation` resolves to the sandboxed plan runner and every
other capability to an existing `.codex/agents` profile. A read-only capability
may also list an optional process implementation, which is selected only when
that backend's configuration explicitly enables the capability.

The registry names profiles only. It never stores a model, a reasoning value or
an instruction, and it never writes a profile, because those files stay
project-owned.

`WorkerBackend` is the launch boundary below the runner. The runner keeps its
sandbox, environment, fallback, receipt, manifest and validation code and asks
the resolved backend only for the command of one attempt. `CodexBackend` builds
exactly the Codex command the runner built before this boundary existed.

`ReadOnlyBackend` is the boundary below the read-only invocation. The
invocation validates the parent-listed inputs, copies them into a snapshot and
hands that snapshot to the resolved backend, which returns one
backend-neutral read-only evidence artifact. The artifact is advisory: it never
satisfies validation, review, authorization or lifecycle requirements.

The module is written for two layouts, so it imports nothing from its siblings
and the root and generated copies stay byte-identical.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence


REGISTRY_SCHEMA_VERSION = 1
REGISTRY_MAX_BYTES = 65_536
REGISTRY_RELATIVE_PATH = "docs/agent/capability-registry.json"
READ_ONLY = "read_only"
WRITABLE = "writable"
CAPABILITY_ACCESS = (
    ("repository_exploration", READ_ONLY),
    ("bounded_implementation", WRITABLE),
    ("plan_implementation", WRITABLE),
    ("evidence_synthesis", READ_ONLY),
    ("documentation_research", READ_ONLY),
    ("deep_review", READ_ONLY),
)
PLAN_IMPLEMENTATION = "plan_implementation"
CODEX_BACKEND_ID = "codex"
OPENCODE_GO_BACKEND_ID = "opencode-go"
SANDBOXED_RUNNER = "sandboxed_runner"
NATIVE_PROFILE = "native_profile"
READ_ONLY_PROCESS = "read_only_process"
# Each backend implements exactly these kinds, so a registry entry can never
# pair a provider with a launch mechanism it does not own.
BACKEND_KINDS = {
    CODEX_BACKEND_ID: frozenset({SANDBOXED_RUNNER, NATIVE_PROFILE}),
    OPENCODE_GO_BACKEND_ID: frozenset({READ_ONLY_PROCESS}),
}
MAX_IMPLEMENTATIONS = 8
MAX_PROFILES = 8
PROFILE_PATTERN = re.compile(r"[a-z][a-z0-9_]{0,63}")
O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


class RegistryError(ValueError):
    """Raised when the Capability Registry cannot be read, parsed or resolved."""


@dataclass(frozen=True)
class Implementation:
    """One way to perform a capability."""

    backend: str
    kind: str
    profiles: tuple[str, ...] = ()

    def as_record(self) -> dict[str, Any]:
        record: dict[str, Any] = {"backend": self.backend, "kind": self.kind}
        if self.kind == NATIVE_PROFILE:
            record["profiles"] = list(self.profiles)
        return record


# Schema version 1 admits exactly one implementation table. Each read-only
# capability names only read-only profiles and each writable capability only
# its own writers, so a registry edit can never widen what a capability may do.
# The OpenCode Go process is an optional second implementation of
# repository_exploration only: the native profile stays first, so it remains
# the resolution until a backend configuration enables the process backend.
SCHEMA_V1_IMPLEMENTATIONS = {
    "repository_exploration": (
        Implementation(CODEX_BACKEND_ID, NATIVE_PROFILE, ("repo_explorer",)),
        Implementation(OPENCODE_GO_BACKEND_ID, READ_ONLY_PROCESS),
    ),
    "bounded_implementation": (
        Implementation(CODEX_BACKEND_ID, NATIVE_PROFILE, ("fast_scoped_worker", "scoped_worker")),
    ),
    "plan_implementation": (Implementation(CODEX_BACKEND_ID, SANDBOXED_RUNNER),),
    "evidence_synthesis": (
        Implementation(CODEX_BACKEND_ID, NATIVE_PROFILE, ("evidence_synthesizer",)),
    ),
    "documentation_research": (
        Implementation(CODEX_BACKEND_ID, NATIVE_PROFILE, ("docs_researcher",)),
    ),
    "deep_review": (
        Implementation(CODEX_BACKEND_ID, NATIVE_PROFILE, ("change_reviewer",)),
    ),
}


@dataclass(frozen=True)
class Capability:
    """One abstract capability and its ordered implementations."""

    identifier: str
    access: str
    implementations: tuple[Implementation, ...]


def exact_keys(value: Any, keys: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise RegistryError(f"{label} must be a JSON object")
    if set(value) != keys:
        missing = sorted(keys - set(value))
        unknown = sorted(set(value) - keys)
        detail = []
        if missing:
            detail.append("missing " + ", ".join(missing))
        if unknown:
            detail.append("unknown " + ", ".join(unknown))
        raise RegistryError(f"{label} has invalid keys: {'; '.join(detail)}")
    return value


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise RegistryError(f"capability registry repeats the key {key!r}")
        result[key] = value
    return result


def parse_implementation(value: Any, capability: str, index: int) -> Implementation:
    label = f"capability {capability} implementation {index}"
    if not isinstance(value, dict):
        raise RegistryError(f"{label} must be a JSON object")
    kind = value.get("kind")
    if kind in (SANDBOXED_RUNNER, READ_ONLY_PROCESS):
        record = exact_keys(value, {"backend", "kind"}, label)
        profiles: tuple[str, ...] = ()
    elif kind == NATIVE_PROFILE:
        record = exact_keys(value, {"backend", "kind", "profiles"}, label)
        raw_profiles = record["profiles"]
        if (
            not isinstance(raw_profiles, list)
            or not raw_profiles
            or len(raw_profiles) > MAX_PROFILES
        ):
            raise RegistryError(f"{label} profiles must be a non-empty bounded list")
        if any(
            not isinstance(profile, str) or PROFILE_PATTERN.fullmatch(profile) is None
            for profile in raw_profiles
        ):
            raise RegistryError(f"{label} names a malformed profile")
        if len(set(raw_profiles)) != len(raw_profiles):
            raise RegistryError(f"{label} repeats a profile")
        profiles = tuple(raw_profiles)
    else:
        raise RegistryError(f"{label} declares an unknown kind: {kind!r}")
    backend = record["backend"]
    if not isinstance(backend, str) or backend not in BACKEND_KINDS:
        raise RegistryError(f"{label} declares an unknown backend: {backend!r}")
    if kind not in BACKEND_KINDS[backend]:
        raise RegistryError(f"{label}: backend {backend} does not implement {kind}")
    if kind == READ_ONLY_PROCESS and dict(CAPABILITY_ACCESS)[capability] != READ_ONLY:
        raise RegistryError(f"{label}: a read-only process may implement only a read-only capability")
    if (kind == SANDBOXED_RUNNER) != (capability == PLAN_IMPLEMENTATION):
        raise RegistryError(
            f"{label}: only {PLAN_IMPLEMENTATION} runs through the sandboxed runner, "
            "and it runs through nothing else"
        )
    return Implementation(backend=backend, kind=kind, profiles=profiles)


def parse_registry(raw: bytes) -> dict[str, Capability]:
    """Return the capabilities of one exact registry document, in registry order."""

    if len(raw) > REGISTRY_MAX_BYTES:
        raise RegistryError(f"capability registry exceeds {REGISTRY_MAX_BYTES} bytes")
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RegistryError(f"capability registry is not UTF-8 JSON: {exc}") from exc
    document = exact_keys(document, {"schema_version", "capabilities"}, "capability registry")
    version = document["schema_version"]
    if type(version) is not int or version != REGISTRY_SCHEMA_VERSION:
        raise RegistryError(
            f"capability registry schema_version must be {REGISTRY_SCHEMA_VERSION}"
        )
    entries = document["capabilities"]
    if not isinstance(entries, list):
        raise RegistryError("capability registry capabilities must be a list")
    expected = [identifier for identifier, _ in CAPABILITY_ACCESS]
    actual = [entry.get("id") if isinstance(entry, dict) else None for entry in entries]
    if actual != expected:
        raise RegistryError(
            "capability registry must declare exactly these capabilities in order: "
            + ", ".join(expected)
        )
    capabilities: dict[str, Capability] = {}
    for entry, (identifier, access) in zip(entries, CAPABILITY_ACCESS):
        label = f"capability {identifier}"
        record = exact_keys(entry, {"id", "access", "implementations"}, label)
        if record["access"] != access:
            raise RegistryError(f"{label} access must be {access}")
        raw_implementations = record["implementations"]
        if (
            not isinstance(raw_implementations, list)
            or not raw_implementations
            or len(raw_implementations) > MAX_IMPLEMENTATIONS
        ):
            raise RegistryError(f"{label} implementations must be a non-empty bounded list")
        implementations = tuple(
            parse_implementation(item, identifier, index)
            for index, item in enumerate(raw_implementations, start=1)
        )
        if len(set(implementations)) != len(implementations):
            raise RegistryError(f"{label} repeats an implementation")
        if implementations != SCHEMA_V1_IMPLEMENTATIONS[identifier]:
            raise RegistryError(
                f"{label} implementations differ from the schema-version "
                f"{REGISTRY_SCHEMA_VERSION} table"
            )
        capabilities[identifier] = Capability(
            identifier=identifier, access=access, implementations=implementations
        )
    return capabilities


def read_registry_bytes(path: Path) -> bytes:
    """Read one bounded regular registry file through no symlink and no special file.

    Every path component is opened relative to its parent directory without
    following a symlink, and the final component is opened without blocking,
    so a symlinked ancestor, a FIFO or a device refuses instead of redirecting
    or stalling the read.
    """

    parts = Path(os.path.abspath(path)).parts
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | O_CLOEXEC
    try:
        directory = os.open(parts[0], directory_flags)
    except OSError as exc:
        raise RegistryError(f"capability registry cannot be opened safely: {path}: {exc}") from exc
    try:
        for part in parts[1:-1]:
            try:
                child = os.open(part, directory_flags, dir_fd=directory)
            except FileNotFoundError as exc:
                raise RegistryError(f"capability registry is missing: {path}") from exc
            except OSError as exc:
                raise RegistryError(
                    f"capability registry cannot be opened safely: {path}: {exc}"
                ) from exc
            os.close(directory)
            directory = child
        try:
            descriptor = os.open(
                parts[-1],
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | O_CLOEXEC,
                dir_fd=directory,
            )
        except FileNotFoundError as exc:
            raise RegistryError(f"capability registry is missing: {path}") from exc
        except OSError as exc:
            raise RegistryError(
                f"capability registry cannot be opened safely: {path}: {exc}"
            ) from exc
    finally:
        os.close(directory)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise RegistryError(f"capability registry is not a regular file: {path}")
        if metadata.st_size > REGISTRY_MAX_BYTES:
            raise RegistryError(f"capability registry exceeds {REGISTRY_MAX_BYTES} bytes")
        chunks: list[bytes] = []
        remaining = REGISTRY_MAX_BYTES + 1
        while remaining > 0:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(descriptor)
    return b"".join(chunks)


def load_registry(path: Path) -> dict[str, Capability]:
    return parse_registry(read_registry_bytes(path))


def resolve(registry: dict[str, Capability], capability: str) -> Implementation:
    """Return the implementation that performs one declared capability."""

    entry = registry.get(capability)
    if entry is None:
        raise RegistryError(f"unknown capability: {capability!r}")
    return entry.implementations[0]


def dispatch_backend(registry_snapshot: Any) -> WorkerBackend:
    """Resolve the parent-captured registry through the installed adapter boundary."""
    if not isinstance(registry_snapshot, dict):
        raise RegistryError("managed dispatch requires a parent registry snapshot")
    raw = json.dumps(registry_snapshot, separators=(",", ":"), ensure_ascii=True).encode()
    return runner_backend(resolve(parse_registry(raw), PLAN_IMPLEMENTATION))


def build_dispatch_record(
    *, backend_id: str, model: str | None, reasoning: str | None,
    attempt_id: str, attempt_label: str, orchestration_run_id: str,
    plan_execution_attempt_id: str, source_head: str, plan_path: str,
    plan_digest: str, attempt_lineage: Mapping[str, Any], command: Sequence[str],
    backend_registry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Describe one parent-selected dispatch; never consume worker claims.

    The runner writes this before launch outside every worker mount and binds
    its bytes to the candidate manifest. The adapter digest names the exact
    managed command-building code the parent loaded.
    """
    if not isinstance(backend_id, str) or re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", backend_id) is None:
        raise RegistryError("dispatch requires a bounded backend identifier")
    for label, value in (("model", model), ("reasoning", reasoning)):
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise RegistryError(f"dispatch requested {label} must be nonblank text or unset")
    if backend_id == "custom_command":
        if model is not None or reasoning is not None or backend_registry is not None:
            raise RegistryError("custom dispatch cannot claim model settings or a registry")
    elif dispatch_backend(backend_registry).backend_id != backend_id:
        raise RegistryError("dispatch backend differs from the parent registry resolution")
    if not command or any(not isinstance(item, str) for item in command):
        raise RegistryError("dispatch requires a command argv")
    encoded = json.dumps(list(command), separators=(",", ":"), ensure_ascii=True).encode()
    return {
        "schema_version": 1,
        "capability": "plan_implementation",
        "backend_id": backend_id,
        "backend_registry": backend_registry,
        "requested_model": model,
        "requested_reasoning": reasoning,
        "adapter_digest": "sha256:" + hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "attempt_id": attempt_id,
        "attempt_label": attempt_label,
        "orchestration_run_id": orchestration_run_id,
        "plan_execution_attempt_id": plan_execution_attempt_id,
        "source_head": source_head,
        "plan_path": plan_path,
        "plan_digest": plan_digest,
        "attempt_lineage": dict(attempt_lineage),
        "command_digest": "sha256:" + hashlib.sha256(encoded).hexdigest(),
    }


class WorkerBackend:
    """The common backend identity and sandboxed plan-runner command boundary."""

    backend_id = ""

    def command(
        self,
        *,
        executable: str,
        clone_dir: Path,
        last_message_path: Path,
        model: str,
        reasoning: str,
        json_events: bool = False,
    ) -> list[str]:
        raise NotImplementedError


class CodexBackend(WorkerBackend):
    """Build the Codex CLI command the sandboxed runner executes inside Bubblewrap.

    Bubblewrap supplies the isolation, so Codex's own sandbox and approvals
    are bypassed and user configuration is ignored. The launch is not
    ephemeral: the session rollout Codex writes into the staged CODEX_HOME
    is how the evaluation runner observes the model and reasoning effort
    the CLI resolved, and the scratch holding it is removed at teardown.
    """

    backend_id = CODEX_BACKEND_ID

    def command(
        self,
        *,
        executable: str,
        clone_dir: Path,
        last_message_path: Path,
        model: str,
        reasoning: str,
        json_events: bool = False,
    ) -> list[str]:
        """Return the exact Codex argv; json_events adds --json before the prompt."""

        argv = [
            executable,
            "exec",
            "--dangerously-bypass-approvals-and-sandbox",
            "--ignore-user-config",
            "--model",
            model,
            "--skip-git-repo-check",
            "--color",
            "never",
            "--cd",
            str(clone_dir),
            "--config",
            f'model_reasoning_effort="{reasoning}"',
            "--output-last-message",
            str(last_message_path),
        ]
        if json_events:
            argv.append("--json")
        argv.append("-")
        return argv


RUNNER_BACKENDS: dict[str, type[WorkerBackend]] = {CODEX_BACKEND_ID: CodexBackend}


def runner_backend(implementation: Implementation) -> WorkerBackend:
    """Return the sandboxed-runner backend for one resolved implementation."""

    if implementation.kind != SANDBOXED_RUNNER:
        raise RegistryError(
            f"{PLAN_IMPLEMENTATION} must resolve to the sandboxed runner, not {implementation.kind}"
        )
    backend = RUNNER_BACKENDS.get(implementation.backend)
    if backend is None:
        raise RegistryError(f"no sandboxed-runner backend is available for {implementation.backend!r}")
    return backend()


def resolve_plan_implementation(registry_path: Path) -> WorkerBackend:
    """Resolve plan_implementation from one registry file to its runner backend."""

    return runner_backend(resolve(load_registry(registry_path), PLAN_IMPLEMENTATION))


# Read-only capabilities ------------------------------------------------------
#
# The parent names a capability, a bounded task, an exact model and the
# repository files it wants read. Resolution picks the default native profile
# unless a backend configuration explicitly enables a registered process
# implementation; only then does a process start, over a snapshot copy of the
# listed files, and it returns one evidence artifact of the shape below.

READ_ONLY_RECORD_SCHEMA_VERSION = 1
READ_ONLY_RESOLUTION_RECORD = "read_only_resolution"
READ_ONLY_EVIDENCE_RECORD = "read_only_evidence"
EVIDENCE_COMPLETED = "completed"
EVIDENCE_FAILED = "failed"
MAX_INPUT_PATHS = 64
MAX_INPUT_PATH_BYTES = 512
MAX_INPUT_FILE_BYTES = 1024 * 1024
MAX_NATIVE_UI_BYTES = 32 * 1024
MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024
MAX_SNAPSHOT_FILE_BYTES = 8 * 1024 * 1024
MAX_TASK_CHARACTERS = 8000
MAX_FINDINGS = 32
MAX_FINDING_SUMMARY = 2000
MAX_REFERENCES = 16
MAX_SYMBOL = 200
MAX_LINE = 10_000_000
MAX_QUESTIONS = 16
MAX_QUESTION = 1000
MAX_ESCALATION = 1000
MAX_FAILURE_DETAIL = 400
MAX_OBSERVED_TEXT = 128
MAX_ANSWER_BYTES = 256 * 1024
MAX_EVIDENCE_BYTES = 512 * 1024
CONFIDENCE_LEVELS = ("low", "medium", "high")
# Every way a dispatched read-only request can fail. A failure is terminal:
# the invocation never retries it and never falls back to another backend.
FAILURE_CODES = frozenset(
    {
        "cancelled",
        "empty_stream",
        "error_event",
        "invalid_answer",
        "malformed_stream",
        "missing_answer",
        "model_drift",
        "no_provider_response",
        "nonzero_exit",
        "oversized_stream",
        "rate_limited",
        "relay_refused",
        "sandbox_failed",
        "timeout",
        "tool_error",
        "truncated_stream",
        "upstream_error",
        "upstream_unavailable",
    }
)
# Inputs are the parent's explicit choice, but a few classes are never
# delegated: version-control internals, agent and tool configuration that a
# process backend could load as instructions or plugins, local logs, and files
# that conventionally hold credentials. Names compare case-insensitively.
DENIED_INPUT_COMPONENTS = frozenset(
    {
        ".agent-artifacts",
        ".agent-logs",
        ".agents",
        ".aws",
        ".azure",
        ".claude",
        ".codex",
        ".config",
        ".docker",
        ".git",
        ".gnupg",
        ".kube",
        ".local",
        ".opencode",
        ".ssh",
        ".venv",
        "node_modules",
    }
)
DENIED_INPUT_NAMES = frozenset(
    {
        ".dockercfg",
        ".env",
        ".envrc",
        ".git-credentials",
        ".gitconfig",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "agents.md",
        "auth.json",
        "claude.md",
        "credentials",
        "credentials.json",
        "opencode.json",
        "opencode.jsonc",
    }
)
DENIED_INPUT_NAME_PATTERNS = (
    re.compile(r"\.env\..*"),
    re.compile(r"id_(rsa|dsa|ecdsa|ed25519)(\.pub)?"),
    re.compile(r".*\.(pem|key|p12|pfx|keystore|jks|kdbx|gpg|asc)"),
    re.compile(r"secrets?(\..*)?"),
)
CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")
GIT_MODE_REGULAR = ("100644", "100755")


class ReadOnlyInputError(ValueError):
    """Raised when a parent-listed input or task cannot be delegated."""


class AnswerError(ValueError):
    """Raised when a backend's final answer is not one exact bounded answer."""


class EvidenceError(ValueError):
    """Raised when an evidence artifact does not have the bounded shape."""


@dataclass(frozen=True)
class ReadOnlyRequest:
    """One parent request for a read-only capability."""

    capability: str
    task: str
    model: str


@dataclass(frozen=True)
class SnapshotFile:
    path: str
    sha256: str
    size: int


@dataclass(frozen=True)
class ReadOnlySnapshot:
    """A private copy of exactly the admitted files, with no link of any kind."""

    root: Path
    files: tuple[SnapshotFile, ...]

    @property
    def paths(self) -> tuple[str, ...]:
        return tuple(item.path for item in self.files)

    def source_digests(self) -> list[dict[str, str]]:
        return [{"path": item.path, "sha256": item.sha256} for item in self.files]


class ReadOnlyBackend(WorkerBackend):
    """The dispatch boundary for one read-only process request.

    A backend receives an already validated request and snapshot and returns
    one evidence artifact built by `evidence_record`. It never retries and
    never hands the request to another backend.
    """

    backend_id = ""

    def run(
        self,
        request: ReadOnlyRequest,
        snapshot: ReadOnlySnapshot,
        *,
        cancel: threading.Event | None = None,
    ) -> dict[str, Any]:
        raise NotImplementedError

    def close(self) -> None:
        """Release resources retained between runtime admission and dispatch."""
        raise NotImplementedError


def validate_task(task: Any) -> str:
    bounded_text(task, MAX_TASK_CHARACTERS, "task", ReadOnlyInputError)
    return task


def _input_path_parts(raw: Any) -> list[str]:
    """Validate exact repository-relative syntax before inspecting any input."""

    if not isinstance(raw, str) or not raw:
        raise ReadOnlyInputError("an input path must be a non-empty string")
    try:
        encoded = raw.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ReadOnlyInputError("an input path must be valid UTF-8") from exc
    if len(encoded) > MAX_INPUT_PATH_BYTES:
        raise ReadOnlyInputError(f"an input path exceeds {MAX_INPUT_PATH_BYTES} bytes")
    if CONTROL_CHARACTERS.search(raw) or "\\" in raw:
        raise ReadOnlyInputError(f"input path contains a control character or backslash: {raw!r}")
    if raw.startswith("/"):
        raise ReadOnlyInputError(f"input path is absolute: {raw}")
    parts = raw.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ReadOnlyInputError(f"input path is not a plain relative path: {raw}")
    return parts


def _refuse_private_input_parts(raw: str, parts: Sequence[str]) -> None:
    """Apply the common private/credential exclusions to the selected parts."""

    lowered = [part.lower() for part in parts]
    if any(part in DENIED_INPUT_COMPONENTS for part in lowered):
        raise ReadOnlyInputError(f"input path names private configuration: {raw}")
    name = lowered[-1]
    if name in DENIED_INPUT_NAMES or any(
        pattern.fullmatch(name) for pattern in DENIED_INPUT_NAME_PATTERNS
    ):
        raise ReadOnlyInputError(f"input path names a credential or secret file: {raw}")


def normalize_input_path(raw: Any) -> str:
    """Return one process-safe repository-relative path before any input read."""

    parts = _input_path_parts(raw)
    _refuse_private_input_parts(raw, parts)
    return raw


def normalize_native_input_path(raw: Any, *, task_authorized: bool) -> str:
    """Allow only expressly authorized skill source data beyond common inputs.

    This is syntax/authority admission only. The caller must check tracking and
    safely read each admitted skill file before returning native resolution.
    """

    parts = _input_path_parts(raw)
    skill_markdown = (
        len(parts) >= 4
        and parts[0] == ".codex"
        and parts[1] == "skills"
        and (
            (len(parts) == 4 and parts[3] == "SKILL.md")
            or (
                len(parts) >= 5
                and parts[3] == "references"
                and parts[-1].lower().endswith(".md")
            )
        )
    )
    skill_ui = (
        len(parts) == 5 and parts[:2] == [".codex", "skills"]
        and parts[3:] == ["agents", "openai.yaml"]
    )
    if not (skill_markdown or skill_ui):
        _refuse_private_input_parts(raw, parts)
        return raw
    if not task_authorized:
        kind = "UI metadata" if skill_ui else "Markdown"
        raise ReadOnlyInputError(f"native skill {kind} requires --task-authorized")
    # Exempt only the literal managed prefix, never private descendants/names.
    _refuse_private_input_parts(raw, parts[2:])
    return raw


def validate_native_skill_ui(data: bytes) -> None:
    """Verify inert UI nodes, never construct or adopt YAML configuration."""

    if len(data) > MAX_NATIVE_UI_BYTES:
        raise ReadOnlyInputError("native skill UI metadata exceeds its byte bound")
    try:
        import yaml
    except ImportError as exc:
        raise ReadOnlyInputError("native skill UI metadata needs the existing locked YAML environment") from exc
    try:
        document = yaml.compose(data.decode("utf-8"), Loader=yaml.SafeLoader)
    except (UnicodeError, yaml.YAMLError, RecursionError) as exc:
        raise ReadOnlyInputError("native skill UI metadata is not valid bounded YAML") from exc
    mapping_tag = "tag:yaml.org,2002:map"
    string_tag = "tag:yaml.org,2002:str"
    if not isinstance(document, yaml.MappingNode) or document.tag != mapping_tag or len(document.value) != 1:
        raise ReadOnlyInputError("native skill UI metadata requires only the interface mapping")
    name, interface = document.value[0]
    if not (
        isinstance(name, yaml.ScalarNode) and name.tag == string_tag and name.value == "interface"
        and isinstance(interface, yaml.MappingNode) and interface.tag == mapping_tag
    ):
        raise ReadOnlyInputError("native skill UI metadata requires only the interface mapping")
    required = {"display_name", "short_description", "default_prompt"}
    seen: set[str] = set()
    for key, value in interface.value:
        if not (
            isinstance(key, yaml.ScalarNode) and key.tag == string_tag
            and key.value in required and key.value not in seen
            and isinstance(value, yaml.ScalarNode) and value.tag == string_tag and value.value.strip()
        ):
            raise ReadOnlyInputError("native skill UI metadata has duplicate, unknown or non-string UI fields")
        seen.add(key.value)
    if seen != required:
        raise ReadOnlyInputError("native skill UI metadata is missing required UI fields")


def git_environment() -> dict[str, str]:
    """Keep credentials, caller Git overrides and host configuration out of Git."""

    return {
        "PATH": os.defpath,
        "LANG": "C.UTF-8",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }


def tracked_regular_paths(repo_root: Path, paths: Sequence[str]) -> set[str]:
    """Return the listed paths the index tracks as ordinary files.

    Untracked and ignored files are where local credentials usually live, so an
    input must be a tracked regular blob. The query disables fsmonitor, because
    a repository could otherwise name a program for Git to run.
    """

    completed = subprocess.run(
        [
            "git",
            "-c",
            "core.fsmonitor=false",
            "-C",
            str(repo_root),
            "ls-files",
            "-z",
            "--stage",
            "--full-name",
            "--",
            *[f":(literal){path}" for path in paths],
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=git_environment(),
        timeout=60,
        check=False,
    )
    if completed.returncode != 0:
        raise ReadOnlyInputError("the repository index could not be read")
    tracked: set[str] = set()
    for entry in completed.stdout.split(b"\0"):
        if not entry:
            continue
        header, _, name = entry.partition(b"\t")
        fields = header.split(b" ")
        if len(fields) != 3:
            raise ReadOnlyInputError("the repository index returned an unexpected entry")
        mode, _object, stage = (field.decode("ascii") for field in fields)
        path = name.decode("utf-8", "surrogateescape")
        if stage != "0" or mode not in GIT_MODE_REGULAR:
            continue
        tracked.add(path)
    return tracked


def read_input_bytes(repo_root: Path, relative: str) -> bytes:
    """Read one input through no symlink, no special file and no size surprise."""

    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | O_CLOEXEC
    parts = relative.split("/")
    directory = os.open(repo_root, os.O_RDONLY | os.O_DIRECTORY | O_CLOEXEC)
    try:
        for part in parts[:-1]:
            try:
                child = os.open(part, directory_flags, dir_fd=directory)
            except OSError as exc:
                raise ReadOnlyInputError(
                    f"input path has a symlinked or missing directory: {relative}"
                ) from exc
            os.close(directory)
            directory = child
        try:
            descriptor = os.open(
                parts[-1],
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | O_CLOEXEC,
                dir_fd=directory,
            )
        except OSError as exc:
            raise ReadOnlyInputError(f"input path is symlinked or missing: {relative}") from exc
    finally:
        os.close(directory)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise ReadOnlyInputError(f"input path is not a regular file: {relative}")
        if metadata.st_size > MAX_INPUT_FILE_BYTES:
            raise ReadOnlyInputError(f"input file exceeds {MAX_INPUT_FILE_BYTES} bytes: {relative}")
        chunks: list[bytes] = []
        remaining = MAX_INPUT_FILE_BYTES + 1
        while remaining > 0:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(descriptor)
    data = b"".join(chunks)
    if len(data) > MAX_INPUT_FILE_BYTES:
        raise ReadOnlyInputError(f"input file exceeds {MAX_INPUT_FILE_BYTES} bytes: {relative}")
    return data


def build_snapshot(repo_root: Path, raw_paths: Sequence[Any], destination: Path) -> ReadOnlySnapshot:
    """Copy exactly the admitted files into an empty private directory.

    Every path is validated before the first read, the copy holds only regular
    files and directories, and the result is made read-only, so a backend that
    follows links or writes files has nothing to follow and nowhere to write.
    """

    if not isinstance(raw_paths, (list, tuple)) or not raw_paths:
        raise ReadOnlyInputError("at least one input path is required")
    if len(raw_paths) > MAX_INPUT_PATHS:
        raise ReadOnlyInputError(f"at most {MAX_INPUT_PATHS} input paths are admitted")
    paths = [normalize_input_path(raw) for raw in raw_paths]
    if len(set(paths)) != len(paths):
        raise ReadOnlyInputError("an input path is listed twice")
    listed = set(paths)
    for path in paths:
        parts = path.split("/")
        for index in range(1, len(parts)):
            if "/".join(parts[:index]) in listed:
                raise ReadOnlyInputError(f"input path lies below another listed file: {path}")
    root = Path(os.path.realpath(repo_root))
    tracked = tracked_regular_paths(root, paths)
    untracked = [path for path in paths if path not in tracked]
    if untracked:
        raise ReadOnlyInputError(
            "input path is not a tracked regular file: " + ", ".join(sorted(untracked))
        )
    if not destination.is_dir() or destination.is_symlink() or any(destination.iterdir()):
        raise ReadOnlyInputError("the snapshot destination must be an empty directory")
    contents: list[tuple[str, bytes]] = []
    total = 0
    for path in paths:
        data = read_input_bytes(root, path)
        total += len(data)
        if total > MAX_SNAPSHOT_BYTES:
            raise ReadOnlyInputError(f"the inputs exceed {MAX_SNAPSHOT_BYTES} bytes in total")
        contents.append((path, data))
    files: list[SnapshotFile] = []
    directories: set[Path] = set()
    for path, data in contents:
        target = destination.joinpath(*path.split("/"))
        for parent in reversed(target.relative_to(destination).parents):
            if str(parent) == ".":
                continue
            directory = destination / parent
            if directory not in directories:
                directory.mkdir(mode=0o700)
                directories.add(directory)
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_CLOEXEC, 0o600)
        try:
            remaining = memoryview(data)
            while remaining:
                written = os.write(descriptor, remaining)
                if written <= 0:
                    raise ReadOnlyInputError("the snapshot write made no progress")
                remaining = remaining[written:]
        except OSError as exc:
            raise ReadOnlyInputError("the snapshot could not be written completely") from exc
        finally:
            os.close(descriptor)
        os.chmod(target, 0o400)
        files.append(
            SnapshotFile(path=path, sha256="sha256:" + hashlib.sha256(data).hexdigest(), size=len(data))
        )
    for directory in sorted(directories, key=lambda item: len(item.parts), reverse=True):
        os.chmod(directory, 0o500)
    os.chmod(destination, 0o500)
    return ReadOnlySnapshot(root=destination, files=tuple(sorted(files, key=lambda item: item.path)))


def release_snapshot(snapshot_root: Path) -> None:
    """Make a read-only snapshot tree writable again so its owner can delete it."""

    for directory, subdirectories, _names in os.walk(snapshot_root, followlinks=False):
        os.chmod(directory, 0o700)
        for name in subdirectories:
            os.chmod(os.path.join(directory, name), 0o700)


def resolve_read_only(
    registry: dict[str, Capability],
    capability: str,
    enabled_capabilities: Mapping[str, Sequence[str]],
) -> Implementation:
    """Resolve one read-only capability under explicit backend enablement.

    `enabled_capabilities` maps a backend id to the capabilities its
    configuration enables. A process implementation is selected only through
    that enablement, and every enabled capability must be one the registry maps
    to that backend, so a configuration can switch on only what the registry
    already declares.
    """

    entry = registry.get(capability)
    if entry is None:
        raise RegistryError(f"unknown capability: {capability!r}")
    if entry.access != READ_ONLY:
        raise RegistryError(f"{capability} is not a read-only capability")
    for backend_id, capabilities in enabled_capabilities.items():
        for enabled in capabilities:
            declared = registry.get(enabled)
            if declared is None or not any(
                implementation.backend == backend_id and implementation.kind == READ_ONLY_PROCESS
                for implementation in declared.implementations
            ):
                raise RegistryError(
                    f"backend {backend_id} enables {enabled!r}, which the registry does not map to it"
                )
    selected = [
        implementation
        for implementation in entry.implementations
        if implementation.kind == READ_ONLY_PROCESS
        and capability in enabled_capabilities.get(implementation.backend, ())
    ]
    if len(selected) > 1:
        raise RegistryError(f"more than one backend is enabled for {capability}")
    if selected:
        return selected[0]
    default = entry.implementations[0]
    if default.kind == READ_ONLY_PROCESS:
        raise RegistryError(
            f"{capability} resolves to the disabled {default.backend} implementation"
        )
    return default


def native_resolution_record(capability: str, implementation: Implementation) -> dict[str, Any]:
    """Describe a native-profile resolution; the parent spawns that profile itself."""

    if implementation.kind != NATIVE_PROFILE:
        raise RegistryError(f"{capability} does not resolve to a native profile")
    return {
        "schema_version": READ_ONLY_RECORD_SCHEMA_VERSION,
        "record_type": READ_ONLY_RESOLUTION_RECORD,
        "capability": capability,
        "backend": implementation.backend,
        "kind": implementation.kind,
        "profiles": list(implementation.profiles),
        "process_started": False,
    }


ANSWER_INSTRUCTIONS = (
    "Reply with exactly one JSON object and nothing else. Its keys are exactly "
    '"findings", "unresolved_questions", "confidence" and "escalation_reason". '
    '"findings" is a list of at most 32 objects with keys "summary" (text) and '
    '"references" (a list of at most 16 objects with keys "path", "symbol" and '
    '"line"); every "path" is one of the listed files, "symbol" is a name in that '
    'file or null, and "line" is a positive line number or null. '
    '"unresolved_questions" is a list of at most 16 texts. "confidence" is "low", '
    '"medium" or "high". "escalation_reason" is null or a text explaining why a '
    "stronger reviewer should look."
)


def bounded_text(value: Any, limit: int, label: str, error: type[ValueError]) -> str:
    if not isinstance(value, str) or not value.strip():
        raise error(f"{label} must be non-empty text")
    if len(value) > limit:
        raise error(f"{label} exceeds {limit} characters")
    if "\x00" in value:
        raise error(f"{label} contains a NUL character")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise error(f"{label} must be valid UTF-8") from exc
    return value


def exact_record(value: Any, keys: set[str], label: str, error: type[ValueError]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise error(f"{label} must be an object with exactly the keys {', '.join(sorted(keys))}")
    return value


def validate_answer_body(value: Any, paths: Sequence[str], error: type[ValueError]) -> dict[str, Any]:
    body = exact_record(
        value, {"findings", "unresolved_questions", "confidence", "escalation_reason"}, "answer", error
    )
    findings = body["findings"]
    if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
        raise error(f"findings must be a list of at most {MAX_FINDINGS}")
    admitted = set(paths)
    checked_findings = []
    for index, finding in enumerate(findings, start=1):
        record = exact_record(finding, {"summary", "references"}, f"finding {index}", error)
        summary = bounded_text(record["summary"], MAX_FINDING_SUMMARY, f"finding {index} summary", error)
        references = record["references"]
        if not isinstance(references, list) or len(references) > MAX_REFERENCES:
            raise error(f"finding {index} references must be a list of at most {MAX_REFERENCES}")
        checked_references = []
        for position, reference in enumerate(references, start=1):
            label = f"finding {index} reference {position}"
            item = exact_record(reference, {"path", "symbol", "line"}, label, error)
            if not isinstance(item["path"], str) or item["path"] not in admitted:
                raise error(f"{label} names a file that was not an input")
            symbol = item["symbol"]
            if symbol is not None:
                symbol = bounded_text(symbol, MAX_SYMBOL, f"{label} symbol", error)
                if CONTROL_CHARACTERS.search(symbol):
                    raise error(f"{label} symbol contains a control character")
            line = item["line"]
            if line is not None and (type(line) is not int or not 1 <= line <= MAX_LINE):
                raise error(f"{label} line must be a positive integer or null")
            checked_references.append({"path": item["path"], "symbol": symbol, "line": line})
        checked_findings.append({"summary": summary, "references": checked_references})
    questions = body["unresolved_questions"]
    if not isinstance(questions, list) or len(questions) > MAX_QUESTIONS:
        raise error(f"unresolved_questions must be a list of at most {MAX_QUESTIONS}")
    checked_questions = [
        bounded_text(question, MAX_QUESTION, f"question {index}", error)
        for index, question in enumerate(questions, start=1)
    ]
    if body["confidence"] not in CONFIDENCE_LEVELS:
        raise error("confidence must be low, medium or high")
    escalation = body["escalation_reason"]
    if escalation is not None:
        escalation = bounded_text(escalation, MAX_ESCALATION, "escalation_reason", error)
    return {
        "findings": checked_findings,
        "unresolved_questions": checked_questions,
        "confidence": body["confidence"],
        "escalation_reason": escalation,
    }


def _reject_answer_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AnswerError(f"the answer repeats the key {key!r}")
        result[key] = value
    return result


def parse_answer(text: str, snapshot: ReadOnlySnapshot) -> dict[str, Any]:
    """Parse one backend's final text as exactly one bounded answer object.

    One enclosing Markdown code fence is tolerated because models add it
    unasked; anything else around the object is refused.
    """

    if len(text.encode("utf-8", "surrogatepass")) > MAX_ANSWER_BYTES:
        raise AnswerError(f"the answer exceeds {MAX_ANSWER_BYTES} bytes")
    body = text.strip()
    fence = re.fullmatch(r"```(?:json)?\n(.*)\n```", body, flags=re.DOTALL)
    if fence is not None:
        body = fence.group(1).strip()
    try:
        value = json.loads(body, object_pairs_hook=_reject_answer_duplicates)
    except (ValueError, RecursionError) as exc:
        raise AnswerError("the answer is not one bounded JSON object") from exc
    return validate_answer_body(value, snapshot.paths, AnswerError)


OBSERVED_KEYS = {
    "runtime_name",
    "runtime_version",
    "transport_status",
    "forwarded_model",
    "upstream_request_count",
    "provider_model",
}


def observed_identity(
    *,
    runtime_name: str | None,
    runtime_version: str | None,
    transport_status: str | None,
    forwarded_model: str | None,
    upstream_request_count: int,
) -> dict[str, Any]:
    """Record only what the parent observed itself.

    Callers supply a forwarded model only with direct response evidence; a
    reserved request count alone does not prove any bytes reached upstream.
    Which model the provider actually ran is always `not_observed`.
    """

    return {
        "runtime_name": runtime_name,
        "runtime_version": runtime_version,
        "transport_status": transport_status,
        "forwarded_model": forwarded_model if upstream_request_count > 0 else None,
        "upstream_request_count": upstream_request_count,
        "provider_model": "not_observed",
    }


def evidence_record(
    *,
    request: ReadOnlyRequest,
    backend_id: str,
    snapshot: ReadOnlySnapshot,
    observed: dict[str, Any],
    answer: dict[str, Any] | None = None,
    failure_code: str | None = None,
    failure_detail: str = "",
) -> dict[str, Any]:
    """Build and validate one evidence artifact; a failure carries no findings."""

    if (answer is None) == (failure_code is None):
        raise EvidenceError("an evidence artifact carries either an answer or a failure")
    record: dict[str, Any] = {
        "schema_version": READ_ONLY_RECORD_SCHEMA_VERSION,
        "record_type": READ_ONLY_EVIDENCE_RECORD,
        "authority": "advisory",
        "capability": request.capability,
        "status": EVIDENCE_COMPLETED if answer is not None else EVIDENCE_FAILED,
        "failure": None,
        "findings": [],
        "unresolved_questions": [],
        "confidence": None,
        "escalation_reason": None,
        "source_digests": snapshot.source_digests(),
        "requested": {"backend": backend_id, "model": request.model},
        "observed": observed,
        "coverage": {"transcript": "not_retained", "hook_events": "not_observed"},
    }
    if answer is not None:
        record.update(answer)
    else:
        detail = CONTROL_CHARACTERS.sub(" ", failure_detail or failure_code or "")[:MAX_FAILURE_DETAIL]
        record["failure"] = {"code": failure_code, "detail": detail.strip() or str(failure_code)}
    return validate_evidence(record)


def validate_evidence(record: Any) -> dict[str, Any]:
    """Refuse any artifact outside the bounded backend-neutral shape."""

    keys = {
        "schema_version",
        "record_type",
        "authority",
        "capability",
        "status",
        "failure",
        "findings",
        "unresolved_questions",
        "confidence",
        "escalation_reason",
        "source_digests",
        "requested",
        "observed",
        "coverage",
    }
    exact_record(record, keys, "evidence", EvidenceError)
    if (
        record["schema_version"] != READ_ONLY_RECORD_SCHEMA_VERSION
        or type(record["schema_version"]) is not int
        or record["record_type"] != READ_ONLY_EVIDENCE_RECORD
        or record["authority"] != "advisory"
    ):
        raise EvidenceError("evidence has an unexpected version, type or authority")
    if not isinstance(record["capability"], str) or dict(CAPABILITY_ACCESS).get(record["capability"]) != READ_ONLY:
        raise EvidenceError("evidence names a capability that is not read-only")
    digests = record["source_digests"]
    if not isinstance(digests, list) or not 1 <= len(digests) <= MAX_INPUT_PATHS:
        raise EvidenceError("evidence must carry one digest per input")
    paths: list[str] = []
    for item in digests:
        exact_record(item, {"path", "sha256"}, "source digest", EvidenceError)
        try:
            normalize_input_path(item["path"])
        except ReadOnlyInputError as exc:
            raise EvidenceError(f"a source digest names an invalid path: {exc}") from exc
        if not isinstance(item["sha256"], str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", item["sha256"]):
            raise EvidenceError("a source digest is malformed")
        paths.append(item["path"])
    if paths != sorted(set(paths)):
        raise EvidenceError("source digests must be unique and sorted by path")
    requested = exact_record(record["requested"], {"backend", "model"}, "requested", EvidenceError)
    for key in ("backend", "model"):
        bounded_text(requested[key], MAX_OBSERVED_TEXT, f"requested {key}", EvidenceError)
    observed = exact_record(record["observed"], OBSERVED_KEYS, "observed", EvidenceError)
    for key in ("runtime_name", "runtime_version", "transport_status", "forwarded_model"):
        if observed[key] is not None:
            bounded_text(observed[key], MAX_OBSERVED_TEXT, f"observed {key}", EvidenceError)
    count = observed["upstream_request_count"]
    if type(count) is not int or count < 0:
        raise EvidenceError("observed upstream_request_count must be a non-negative integer")
    if observed["provider_model"] != "not_observed":
        raise EvidenceError("the provider-side model is never observed by the parent")
    if count == 0 and observed["forwarded_model"] is not None:
        raise EvidenceError("a forwarded model requires a forwarded request")
    if record["coverage"] != {"transcript": "not_retained", "hook_events": "not_observed"}:
        raise EvidenceError("evidence coverage must state the missing transcript and hooks")
    status = record["status"]
    if status == EVIDENCE_COMPLETED:
        if record["failure"] is not None:
            raise EvidenceError("completed evidence carries no failure")
        validate_answer_body(
            {
                key: record[key]
                for key in ("findings", "unresolved_questions", "confidence", "escalation_reason")
            },
            paths,
            EvidenceError,
        )
    elif status == EVIDENCE_FAILED:
        failure = exact_record(record["failure"], {"code", "detail"}, "failure", EvidenceError)
        if not isinstance(failure["code"], str) or failure["code"] not in FAILURE_CODES:
            raise EvidenceError("unknown failure code")
        bounded_text(failure["detail"], MAX_FAILURE_DETAIL, "failure detail", EvidenceError)
        if (
            record["findings"] != []
            or record["unresolved_questions"] != []
            or record["confidence"] is not None
            or record["escalation_reason"] is not None
        ):
            raise EvidenceError("failed evidence carries no findings")
    else:
        raise EvidenceError(f"unknown evidence status: {status!r}")
    if len(json.dumps(record, ensure_ascii=False).encode("utf-8")) > MAX_EVIDENCE_BYTES:
        raise EvidenceError(f"evidence exceeds {MAX_EVIDENCE_BYTES} bytes")
    return record


def default_registry_path() -> Path:
    """Return the registry beside this module in the root or the generated layout."""

    here = Path(__file__).resolve().parent
    if here.name == "project_workflow":
        return here.parent.parent / REGISTRY_RELATIVE_PATH
    return here.parent / REGISTRY_RELATIVE_PATH


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    subcommands = parser.add_subparsers(dest="command", required=True)
    resolve_parser = subcommands.add_parser(
        "resolve", help="print the resolution of one capability as JSON"
    )
    resolve_parser.add_argument("capability")
    args = parser.parse_args(argv)
    try:
        registry = load_registry(default_registry_path())
        implementation = resolve(registry, args.capability)
    except RegistryError as exc:
        print(f"capability resolution failed: {exc}", file=sys.stderr)
        return 1
    print(
        json.dumps(
            {
                "capability": args.capability,
                "access": registry[args.capability].access,
                "implementation": implementation.as_record(),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
