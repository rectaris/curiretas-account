#!/usr/bin/env python3
"""Request one read-only capability and print its resolution or evidence.

The parent names a capability, never a provider. The Capability Registry
resolves it: a native Codex profile resolution starts no process and prints a
bounded record naming the profile, so the parent spawns that helper through its
existing native mechanism; a process implementation that a backend
configuration explicitly enables receives a read-only snapshot of the listed
repository files and returns one advisory evidence artifact.

The artifact never satisfies validation, review, authorization or lifecycle
requirements. The parent verifies any important claim before relying on it.
Process dispatch also requires --backend-sha256 sha256:<64 lowercase hex digits>
for an executable independently reviewed and approved by the parent. Computing
a digest alone is not an audit. The backend executes a verified private copy.
The sandbox protects host state; it cannot stop a malicious runtime from
interpreting source bytes it can read.
OpenCode requests use a fresh authenticated V2 server inside the sandbox.
Completion requires both its live execution-success event and matching durable
history with a final stop; text, HTTP success and process exit alone do not
qualify. Automatically loaded instruction/configuration files are refused as
inputs. Every provider call still passes the parent's external-service policy.

Exit status: 0 for a native resolution or completed evidence, 1 for failed
evidence, 2 for an admission or preparation refusal before inference starts.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from types import ModuleType
from typing import Any, Sequence

REGISTRY_RELATIVE_PATH = "docs/agent/capability-registry.json"
POLICY_CHECKER = "check-external-service-policy.py"
AUTHORIZATION_TIMEOUT_SECONDS = 30
EXIT_REFUSED = 2


class Refusal(RuntimeError):
    """Raised when admission or preparation refuses a request before inference."""


def load_managed_module(file_name: str, module_name: str) -> ModuleType:
    """Load the layout's exact managed path, never a discovered alternate."""

    script_dir = Path(__file__).resolve().parent
    module_dir = script_dir if script_dir.parent.name == ".project-agent-workflow" else script_dir / "project_workflow"
    candidate = module_dir / file_name
    if not candidate.is_file():
        raise Refusal(f"could not locate managed {file_name}")
    existing = sys.modules.get(module_name)
    if existing is not None and Path(getattr(existing, "__file__", "")).resolve() == candidate:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, candidate)
    if spec is None or spec.loader is None:
        raise Refusal(f"could not load managed {file_name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def load_backends() -> ModuleType:
    return load_managed_module("worker_backends.py", "project_agent_workflow_worker_backends")


# Every process backend the invocation can dispatch, by registry backend id.
# A registry implementation whose backend is absent here is refused.
PROCESS_BACKEND_MODULES = {"opencode-go": ("opencode_go_backend.py", "project_agent_workflow_opencode_go_backend")}


def registry_path() -> Path:
    return Path(__file__).resolve().parent.parent / REGISTRY_RELATIVE_PATH


def repository_root() -> Path:
    completed = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        env=load_backends().git_environment(),
        timeout=30,
        check=False,
    )
    if completed.returncode != 0 or not completed.stdout.strip():
        raise Refusal("the current directory is not inside a Git repository")
    return Path(completed.stdout.strip())


def read_backend_header(path: Path) -> str:
    """Name the backend a configuration file belongs to, without trusting the rest."""

    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise Refusal(f"backend configuration cannot be opened safely: {path}: {exc.strerror}") from exc
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise Refusal("backend configuration must be a regular file")
        raw = os.read(descriptor, 65_537)
    finally:
        os.close(descriptor)
    if len(raw) > 65_536:
        raise Refusal("backend configuration exceeds 65536 bytes")
    try:
        backend = json.loads(raw.decode("utf-8")).get("backend")
    except (UnicodeDecodeError, ValueError, RecursionError, AttributeError) as exc:
        raise Refusal(f"backend configuration is not a JSON object: {path}") from exc
    if not isinstance(backend, str) or not 1 <= len(backend) <= 64 or not backend.isascii():
        raise Refusal("backend configuration names no bounded backend identifier")
    return backend


def policy_authorizer(checker: Path) -> Any:
    """Authorize each relayed request through the project's per-call gate."""

    processes = load_managed_module("process_runtime.py", "project_agent_workflow_local_processes")

    def authorize(request: Any) -> bool:
        try:
            completed = processes.capture(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    str(checker),
                    "authorize",
                    request.service,
                    request.access,
                    request.operation,
                    "--provider-configured",
                    "--task-authorized",
                    "--target",
                    request.target,
                    "--effect",
                    request.effect,
                ],
                cwd=None,
                env=processes.local_environment(),
                timeout=AUTHORIZATION_TIMEOUT_SECONDS,
                keep_stderr=False,
            )
        except (OSError, RuntimeError):
            return False
        return completed.returncode == 0

    return authorize


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__.splitlines()[0], allow_abbrev=False
    )
    parser.add_argument("capability", help="a read-only capability from the Capability Registry")
    parser.add_argument("--task", required=True, help="the bounded task text")
    parser.add_argument("--model", required=True, help="an exact model from the backend model map")
    parser.add_argument(
        "--input", action="append", required=True, dest="inputs", metavar="PATH",
        help="a tracked repository-relative file to admit; repeat for each file",
    )
    parser.add_argument(
        "--backend-config", action="append", default=[], type=Path, metavar="PATH",
        help="a backend configuration; only a capability it enables may start a process",
    )
    parser.add_argument("--backend-binary", type=Path, help="the backend runtime executable")
    parser.add_argument("--backend-sha256", help="sha256:<digest> of the executable independently reviewed and approved by the parent")
    credential = parser.add_mutually_exclusive_group()
    credential.add_argument("--credential-env", metavar="NAME", help="the environment variable holding the provider key")
    credential.add_argument("--credential-file", type=Path, metavar="PATH", help="an owner-only file holding the provider key")
    parser.add_argument(
        "--provider-configured", action="store_true",
        help="the parent confirmed the provider is configured and authenticated",
    )
    parser.add_argument(
        "--task-authorized", action="store_true",
        help="the current user request authorizes this exact provider operation or native skill-data read",
    )
    return parser


def main(argv: Sequence[str] | None = None, *, upstream_target: Any = None) -> int:
    args = build_parser().parse_args(argv)
    # Loading an updated installed module must not rewrite repository caches.
    previous_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        return dispatch(args, upstream_target=upstream_target)
    except Refusal as exc:
        print(f"read-only request refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    finally:
        sys.dont_write_bytecode = previous_bytecode


def dispatch(args: argparse.Namespace, *, upstream_target: Any) -> int:
    backends = load_backends()
    try:
        registry = backends.load_registry(registry_path())
        task = backends.validate_task(args.task)
        configurations: dict[str, Any] = {}
        for path in args.backend_config:
            backend_id = read_backend_header(path)
            if backend_id in configurations:
                raise Refusal(f"two configurations name backend {backend_id}")
            if backend_id not in PROCESS_BACKEND_MODULES:
                raise Refusal(f"backend {backend_id!r} is not a registered process backend")
            module = load_managed_module(*PROCESS_BACKEND_MODULES[backend_id])
            try:
                configurations[backend_id] = (module, module.read_configuration(path))
            except module.ConfigurationError as exc:
                raise Refusal(str(exc)) from exc
        implementation = backends.resolve_read_only(
            registry,
            args.capability,
            {backend_id: entry[1].enabled_capabilities for backend_id, entry in configurations.items()},
        )
        if implementation.kind == backends.NATIVE_PROFILE:
            inputs = [
                backends.normalize_native_input_path(path, task_authorized=args.task_authorized)
                for path in args.inputs
            ]
            skill_inputs = [path for path in inputs if path.startswith(".codex/skills/")]
            if skill_inputs:
                root = repository_root()
                tracked = backends.tracked_regular_paths(root, skill_inputs)
                for path in skill_inputs:
                    if path not in tracked:
                        raise backends.ReadOnlyInputError(f"native skill input is not a tracked regular file: {path}")
                    data = backends.read_input_bytes(root, path)
                    if path.endswith("/agents/openai.yaml"):
                        backends.validate_native_skill_ui(data)
        else:
            inputs = [backends.normalize_input_path(path) for path in args.inputs]
    except (backends.RegistryError, backends.ReadOnlyInputError) as exc:
        raise Refusal(str(exc)) from exc
    if implementation.kind == backends.NATIVE_PROFILE:
        print(json.dumps(backends.native_resolution_record(args.capability, implementation), sort_keys=True))
        return 0
    if implementation.kind != backends.READ_ONLY_PROCESS or implementation.backend not in configurations:
        raise Refusal(f"{args.capability} resolves to an unregistered or disabled backend")
    module, configuration = configurations[implementation.backend]
    try:
        configuration.upstream_model(args.model)
        credential = module.credential_source(
            environment_name=args.credential_env,
            file_path=args.credential_file,
        )
    except module.ConfigurationError as exc:
        raise Refusal(str(exc)) from exc
    if not (args.provider_configured and args.task_authorized):
        raise Refusal("a process backend requires --provider-configured and --task-authorized")
    if not credential.available():
        raise Refusal(f"the selected {credential.kind} credential source is not available")
    # The sandbox launcher is part of the trusted OS, not a PATH-discovered tool.
    bwrap = "/usr/bin/bwrap"
    binary = args.backend_binary or module.default_binary()
    if binary is None:
        raise Refusal("no backend runtime executable was found")
    if args.backend_sha256 is None:
        raise Refusal("a process backend requires --backend-sha256 for its approved executable")
    checker = Path(__file__).resolve().parent / POLICY_CHECKER
    if not checker.is_file():
        raise Refusal(f"the external-service policy entrypoint is missing: {checker.name}")
    request = backends.ReadOnlyRequest(capability=args.capability, task=task, model=args.model)
    cancel = threading.Event()
    with contextlib.ExitStack() as cleanup:
        for number in (signal.SIGINT, signal.SIGTERM):
            previous = signal.signal(number, lambda _signum, _frame: cancel.set())
            cleanup.callback(signal.signal, number, previous)
        root = repository_root()
        snapshot_root = Path(tempfile.mkdtemp(prefix="paw-read-only-snapshot-"))
        cleanup.callback(shutil.rmtree, snapshot_root, ignore_errors=True)
        cleanup.callback(backends.release_snapshot, snapshot_root)
        try:
            os.chmod(snapshot_root, 0o700)
            if cancel.is_set():
                raise Refusal("the parent cancelled snapshot preparation")
            snapshot = backends.build_snapshot(root, inputs, snapshot_root)
            if cancel.is_set():
                raise Refusal("the parent cancelled snapshot preparation")
            backend = module.create_backend(
                configuration=configuration,
                binary=binary,
                expected_binary_sha256=args.backend_sha256,
                bwrap=bwrap,
                credential_source=credential,
                authorize=policy_authorizer(checker),
                target=upstream_target,
                cancel=cancel,
            )
            cleanup.callback(backend.close)
            backend.probe()
            if cancel.is_set():
                raise Refusal("the parent cancelled runtime preparation")
        except (backends.ReadOnlyInputError, module.BackendUnavailable) as exc:
            raise Refusal(str(exc)) from exc
        evidence = backend.run(request, snapshot, cancel=cancel)
    print(json.dumps(evidence, sort_keys=True, ensure_ascii=False))
    return 0 if evidence["status"] == backends.EVIDENCE_COMPLETED else 1


if __name__ == "__main__":
    raise SystemExit(main())
