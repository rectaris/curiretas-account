#!/usr/bin/env python3
"""Create, inspect, prepare, resume, and retire parent-owned task worktrees.

Every repository-changing task performs its writes in one exact task-bound
linked worktree. This command owns the mutating half of that boundary. The
read-only assertion every other supported surface shares lives in the
worktree guard module this command imports.

A task identity is exactly one of a committed numbered plan or a bounded
direct task. The two variants never share ownership-record key material, so
a direct task can never impersonate a plan.
"""

from __future__ import annotations

import argparse
import fcntl
import importlib.util
import inspect
import os
import json
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import time
from contextlib import ExitStack, chdir, contextmanager, nullcontext
from pathlib import Path, PurePosixPath
from types import ModuleType, SimpleNamespace
from typing import Any


def load_worktree_guard():
    """Load the shared guard from either supported layout.

    The root repository keeps imported modules under a package directory and
    a generated project keeps them beside this command. Probing both keeps
    the root and generated copies of this command byte-identical.
    """

    cached = sys.modules.get("worktree_guard")
    if cached is not None:
        return cached
    base = Path(__file__).resolve().parent
    for candidate in ("worktree_guard.py", "project_workflow/worktree_guard.py"):
        path = base / candidate
        if not path.is_file():
            continue
        spec = importlib.util.spec_from_file_location("worktree_guard", path)
        if spec is None or spec.loader is None:
            break
        module = importlib.util.module_from_spec(spec)
        sys.modules["worktree_guard"] = module
        spec.loader.exec_module(module)
        return module
    raise SystemExit("manage plan worktrees failed: the shared worktree guard is missing")


guard = load_worktree_guard()

WorktreeError = guard.WorktreeError
GuardError = guard.GuardError
SCHEMA_VERSION = guard.SCHEMA_VERSION
MAX_RECORD_BYTES = guard.MAX_RECORD_BYTES
MAX_LEASE_SECONDS = guard.MAX_LEASE_SECONDS
OWNER_RE = guard.OWNER_RE
OID_RE = guard.OID_RE
DIGEST_RE = guard.DIGEST_RE
BRANCH_REF_RE = guard.BRANCH_REF_RE
RECORD_KEYS = guard.RECORD_KEYS
REPOSITORY_KEYS = guard.REPOSITORY_KEYS
TASK_KEYS = guard.TASK_KEYS
OWNER_KEYS = guard.OWNER_KEYS
WORKTREE_IDENTITY_KEYS = guard.WORKTREE_IDENTITY_KEYS
PLAN_TASK = guard.PLAN_TASK
DIRECT_TASK = guard.DIRECT_TASK

canonical_json = guard.canonical_json
digest_bytes = guard.digest_bytes
git_environment = guard.git_environment
git = guard.git
git_text = guard.git_text
has_symlink_component = guard.has_symlink_component
canonical_directory = guard.canonical_directory
require_owned_directory = guard.require_owned_directory
directory_identity = guard.directory_identity
path_is_strict_descendant = guard.path_is_strict_descendant
account_home = guard.account_home
normalize_plan_path = guard.normalize_plan_path
normalize_direct_task = guard.normalize_direct_task
plan_task = guard.plan_task
direct_task = guard.direct_task
task_label = guard.task_label
task_selector = guard.task_selector
canonical_origin = guard.canonical_origin
repository_root = guard.repository_root
repository_identity = guard.repository_identity
metadata_paths = guard.metadata_paths
ensure_metadata_directory = guard.ensure_metadata_directory
locked_file = guard.locked_file
add_content_digest = guard.add_content_digest
atomic_write = guard.atomic_write
read_record = guard.read_record
validate_record = guard.validate_record
parse_worktrees = guard.parse_worktrees
registered_worktree_path = guard.registered_worktree_path
find_registered_worktree = guard.find_registered_worktree
primary_worktree = guard.primary_worktree
worktree_identity = guard.worktree_identity
target_directory_identity = guard.target_directory_identity
exact_ref_tip = guard.exact_ref_tip
is_ancestor = guard.is_ancestor

ROOT_PRE_COMMIT_HOOK = PurePosixPath(".githooks/pre-commit")
SOURCE_TEMPLATE_PRE_COMMIT_HOOK = PurePosixPath("template/.githooks/pre-commit")
SUPPORTED_PROFILE_MARKERS = (
    PurePosixPath("scripts/check-copier-template.py"),
    PurePosixPath(".project-agent-workflow/docs/agent/SPEC_PRESERVED_PLANS.md"),
)

# A new task worktree of a uv-locked project gets its own environment synced
# exactly to the lock file before it is reported. The sync never downloads an
# interpreter, runs with the worktree as its working directory, ignores an
# inherited environment, project or cache selection, and names the default user
# cache explicitly, so no variable or configuration file can move its
# persistent writes away from the worktree's .venv and that cache.
UV_PROJECT_FILES = ("pyproject.toml", "uv.lock")
UV_SYNC_ARGUMENTS = ("sync", "--locked", "--no-python-downloads")
UV_CHECK_ARGUMENTS = ("sync", "--locked", "--check", "--no-python-downloads")
UV_ISOLATED_VARIABLES = (
    "VIRTUAL_ENV", "UV_PROJECT_ENVIRONMENT", "UV_PROJECT", "UV_CACHE_DIR", "UV_NO_CACHE",
)
# The default user cache is what uv reports with every configuration file and
# every cache-selecting variable ignored.
UV_CACHE_RESOLUTION_ARGUMENTS = ("--no-config", "cache", "dir")
UV_CACHE_RESOLUTION_EXCLUDED = ("UV_CONFIG_FILE",)
UV_CACHE_RESOLUTION_TIMEOUT_SECONDS = 30
SESSION_MEMBER_ENVIRONMENT_REASON = (
    "schema-2 member worktree is not provisioned, because member retirement "
    "refuses ignored files such as .venv"
)
UV_SYNC_TIMEOUT_SECONDS = 600


def validate_allowed_root(raw: str, repository: Path) -> Path:
    allowed_root = require_owned_directory(Path(raw), label="allowed root")
    worktrees = parse_worktrees(repository)
    if not worktrees:
        raise WorktreeError("Git reported no registered worktrees")
    primary = canonical_directory(str(worktrees[0].get("worktree", "")), label="primary worktree")
    forbidden = {
        Path("/").resolve(),
        account_home().resolve(),
        primary,
    }
    if (
        allowed_root in forbidden
        or path_is_strict_descendant(allowed_root, primary)
        or path_is_strict_descendant(primary, allowed_root)
    ):
        raise WorktreeError("allowed root is a forbidden broad or repository path")
    for record in worktrees:
        registered = registered_worktree_path(record)
        if allowed_root == registered or path_is_strict_descendant(allowed_root, registered):
            raise WorktreeError("allowed root must not be a registered worktree or its descendant")
    return allowed_root


def ensure_default_allowed_root(repository: Path) -> Path:
    """Create the account-home default placement root without a further prompt."""

    root = guard.default_allowed_root()
    if has_symlink_component(root):
        raise WorktreeError("default allowed root contains a symlink component")
    if not root.exists():
        root.mkdir(mode=0o700, parents=True)
    root.chmod(0o700)
    require_owned_directory(root, label="default allowed root", private=True)
    return validate_allowed_root(str(root), repository)


def resolve_allowed_root(repository: Path, raw: str | None) -> Path:
    if raw is None:
        return ensure_default_allowed_root(repository)
    return validate_allowed_root(raw, repository)


def normalize_branch(raw: str, repository: Path) -> tuple[str, str]:
    if raw.startswith("refs/heads/"):
        short = raw.removeprefix("refs/heads/")
    else:
        short = raw
    if not short or git(repository, "check-ref-format", "--branch", short, check=False).returncode:
        raise WorktreeError("branch name is not a valid exact local branch")
    branch_ref = f"refs/heads/{short}"
    if BRANCH_REF_RE.fullmatch(branch_ref) is None:
        raise WorktreeError("branch name is not a valid exact local branch")
    return short, branch_ref


def current_source_ref(repository: Path, raw: str | None) -> str:
    """Resolve the exact local branch a finished task publishes to."""

    if raw is not None:
        return normalize_branch(raw, repository)[1]
    primary = primary_worktree(repository)
    head = git_text(primary, "symbolic-ref", "--quiet", "HEAD", check=False)
    if not head or BRANCH_REF_RE.fullmatch(head) is None:
        raise WorktreeError(
            "the pre-existing checkout is not on a branch; pass --source-ref explicitly"
        )
    return head


def committed_plan(repository: Path, raw_plan: str, start_commit: str) -> dict[str, str]:
    plan = normalize_plan_path(raw_plan)
    plan_path = repository / plan
    if has_symlink_component(plan_path) or plan_path.is_symlink() or not plan_path.is_file():
        raise WorktreeError("plan must be a regular non-symlink file")
    committed = plan_identity_at_commit(repository, plan, start_commit)
    if committed["digest"] != digest_bytes(plan_path.read_bytes()):
        raise WorktreeError("plan must match its committed bytes at the selected start commit")
    return committed


def plan_identity_at_commit(repository: Path, plan: str, start_commit: str) -> dict[str, str]:
    blob_oid = git_text(repository, "rev-parse", f"{start_commit}:{plan}")
    if not OID_RE.fullmatch(blob_oid):
        raise WorktreeError("committed plan blob is unavailable")
    blob = git(repository, "cat-file", "blob", blob_oid).stdout
    return {
        "path": plan,
        "digest": digest_bytes(blob),
        "blob_oid": blob_oid,
    }


def resolve_task(repository: Path, args: argparse.Namespace, start_commit: str) -> dict[str, Any]:
    """Accept exactly one of a committed plan or a bounded direct task."""

    plan_selected = getattr(args, "plan", None)
    direct_selected = getattr(args, "direct_task", None)
    if bool(plan_selected) == bool(direct_selected):
        raise WorktreeError(
            "select exactly one of a committed active plan or --direct-task <id>"
        )
    if plan_selected:
        return plan_task(committed_plan(repository, plan_selected, start_commit))
    purpose = getattr(args, "purpose", None) or "bounded direct task"
    task = direct_task(direct_selected, purpose)
    guard.validate_task(task)
    return task


def task_at_commit(repository: Path, task: dict[str, Any], start_commit: str) -> dict[str, Any]:
    if task["kind"] != PLAN_TASK:
        return task
    return plan_task(plan_identity_at_commit(repository, task["identity"]["path"], start_commit))


def default_placement(task: dict[str, Any], allowed_root: Path) -> tuple[Path, str]:
    """Derive one stable directory and branch name from the task identity."""

    if task["kind"] == PLAN_TASK:
        slug = PurePosixPath(task["identity"]["path"]).stem
        return allowed_root / slug, f"plan/{slug}"
    identifier = task["identity"]["id"]
    return allowed_root / f"direct-{identifier}", f"task/{identifier}"


def validate_target(
    raw: str,
    allowed_root: Path,
    *,
    must_exist: bool,
    allow_existing: bool = False,
) -> Path:
    target = Path(raw)
    if not target.is_absolute():
        raise WorktreeError("worktree path must be absolute")
    normalized = Path(os.path.normpath(str(target)))
    if normalized != target or has_symlink_component(target):
        raise WorktreeError("worktree path must be normalized and symlink-free")
    if not path_is_strict_descendant(target, allowed_root):
        raise WorktreeError("worktree path must be a strict descendant of the allowed root")
    if must_exist:
        return canonical_directory(str(target), label="managed worktree")
    if target.exists() or target.is_symlink():
        if not allow_existing:
            raise WorktreeError("new worktree path already exists")
        existing = canonical_directory(str(target), label="interrupted worktree")
        if existing != target:
            raise WorktreeError("interrupted worktree path is not canonical")
    parent = canonical_directory(str(target.parent), label="worktree parent")
    if not path_is_strict_descendant(parent, allowed_root) and parent != allowed_root:
        raise WorktreeError("worktree parent is outside the allowed root")
    current = parent
    while True:
        require_owned_directory(current, label="worktree parent")
        if current == allowed_root:
            break
        current = current.parent
    return target


def reject_registered_worktree_ancestry(records: list[dict[str, Any]], target: Path) -> None:
    for record in records:
        registered = registered_worktree_path(record)
        if target == registered or path_is_strict_descendant(target, registered):
            raise WorktreeError(
                "worktree path must not be a registered worktree or its descendant"
            )


def status_digest(worktree: Path) -> str:
    index_path = Path(
        git_text(worktree, "rev-parse", "--path-format=absolute", "--git-path", "index")
    )
    return digest_bytes(index_path.read_bytes() + b"\0" + raw_worktree_digest(worktree))


def reject_checkout_filters(repository: Path, start_commit: str) -> None:
    if git_text(repository, "rev-parse", "--is-shallow-repository") != "false":
        raise WorktreeError("managed worktree creation rejects shallow repositories")
    common = Path(
        git_text(repository, "rev-parse", "--path-format=absolute", "--git-common-dir")
    ).resolve(strict=True)
    if (common / "info/grafts").exists():
        raise WorktreeError("managed worktree creation rejects grafted history")
    tree_paths = git(repository, "ls-tree", "-r", "--name-only", "-z", start_commit).stdout
    if not tree_paths:
        return
    attributes = subprocess.run(
        [
            "git",
            "-c",
            "core.fsmonitor=false",
            "-c",
            f"core.hooksPath={os.devnull}",
            "-C",
            str(repository),
            "check-attr",
            "-z",
            f"--source={start_commit}",
            "--stdin",
            "filter",
        ],
        input=tree_paths,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=git_environment(),
    )
    if attributes.returncode != 0:
        raise WorktreeError("Git could not inspect checkout filter attributes")
    fields = attributes.stdout.split(b"\0")
    for index in range(0, len(fields) - 2, 3):
        value = fields[index + 2]
        if value not in {b"", b"unspecified", b"unset"}:
            raise WorktreeError("managed worktree creation rejects checkout filters")


def validate_accepted_base(
    repository: Path,
    start: str,
    tip: str,
    ref: str | None,
    commit: str | None,
) -> dict[str, str] | None:
    """Check a parent-selected source; never accept or fetch it."""

    if ref is None and commit is None:
        return None
    if (
        not isinstance(ref, str)
        or not isinstance(commit, str)
        or not ref.startswith("refs/remotes/origin/")
        or ref == "refs/remotes/origin/HEAD"
        or OID_RE.fullmatch(commit) is None
        or git(repository, "check-ref-format", ref, check=False).returncode != 0
    ):
        raise WorktreeError("accepted base requires a full origin branch ref and commit")
    if git(repository, "symbolic-ref", "--quiet", ref, check=False).returncode != 1:
        raise WorktreeError("accepted base ref must be direct, not symbolic")
    observed = git(repository, "show-ref", "--verify", "--hash", ref, check=False)
    if observed.returncode != 0 or observed.stdout.decode("ascii", "strict").strip() != commit:
        raise WorktreeError("accepted base ref no longer matches the selected commit")
    if git_text(repository, "cat-file", "-t", commit) != "commit":
        raise WorktreeError("accepted base must identify a commit object")
    if not is_ancestor(repository, commit, tip):
        raise WorktreeError("managed tip does not contain the accepted base")
    if git(repository, "merge-base", start, commit, check=False).returncode != 0:
        raise WorktreeError("accepted base does not share the bound task history")
    return {"ref": ref, "commit": commit}


def verify_history(
    repository: Path,
    start: str,
    accepted: str,
    tip: str,
    accepted_base: dict[str, str] | None = None,
) -> None:
    if not is_ancestor(repository, start, accepted) or not is_ancestor(repository, accepted, tip):
        raise WorktreeError("managed branch history no longer contains the bound commits")
    lower = start if accepted_base is not None else accepted
    payload = git_text(repository, "rev-list", "--parents", f"{lower}..{tip}")
    additional_history = False
    for line in payload.splitlines():
        fields = line.split()
        for parent in fields[1:]:
            if not is_ancestor(repository, start, parent):
                if accepted_base is None or not is_ancestor(
                    repository, parent, accepted_base["commit"]
                ):
                    raise WorktreeError("managed branch contains unrelated merged history")
                additional_history = True
    if accepted_base is not None and not additional_history:
        raise WorktreeError("managed history does not need an accepted base allowance")


def validate_lease(owner: dict[str, Any], requested_owner: str, now: int) -> None:
    if owner["id"] != requested_owner and owner["lease_expires_at"] > now:
        raise WorktreeError("managed worktree already has a different active owner")


def verify_record_context(
    repository: Path,
    allowed_root: Path,
    record: dict[str, Any],
) -> tuple[Path, str]:
    identity = repository_identity(repository)
    if record["repository_identity"] != identity:
        raise WorktreeError("ownership record belongs to another repository or clone")
    if record["allowed_root"] != str(allowed_root):
        raise WorktreeError("ownership record allowed root changed or mismatched")
    target = validate_target(record["worktree_path"], allowed_root, must_exist=True)
    records = parse_worktrees(repository)
    registered = find_registered_worktree(records, target)
    if registered is None:
        raise WorktreeError("managed worktree is no longer registered")
    if registered.get("branch") != record["branch_ref"]:
        raise WorktreeError("managed worktree branch changed or became detached")
    tip = exact_ref_tip(repository, record["branch_ref"])
    if tip is None or registered.get("HEAD") != tip:
        raise WorktreeError("managed branch tip is unavailable or ambiguous")
    if git_text(target, "rev-parse", "--show-toplevel") != str(target):
        raise WorktreeError("managed worktree root changed or mismatched")
    if record["worktree_identity"] != worktree_identity(target):
        raise WorktreeError("managed worktree registration was replaced")
    return target, tip


def create_record(
    repository: Path,
    allowed_root: Path,
    target: Path,
    task: dict[str, Any],
    branch_ref: str,
    source_ref: str,
    start_commit: str,
    owner_id: str,
    lease_seconds: int,
    bound_worktree_identity: dict[str, Any],
) -> dict[str, Any]:
    return add_content_digest(
        {
            "schema_version": SCHEMA_VERSION,
            "repository_identity": repository_identity(repository),
            "task": task,
            "start_commit": start_commit,
            "accepted_tip": start_commit,
            "source_ref": source_ref,
            "branch_ref": branch_ref,
            "allowed_root": str(allowed_root),
            "worktree_path": str(target),
            "worktree_identity": bound_worktree_identity,
            "owner": {
                "id": owner_id,
                "lease_expires_at": int(time.time()) + lease_seconds,
            },
        }
    )


def raw_path_digest(path: Path) -> bytes:
    import hashlib

    metadata = path.lstat()
    hasher = hashlib.sha256()
    hasher.update(str(stat.S_IFMT(metadata.st_mode)).encode("ascii"))
    hasher.update(b"\0")
    hasher.update(str(stat.S_IMODE(metadata.st_mode)).encode("ascii"))
    hasher.update(b"\0")
    if stat.S_ISREG(metadata.st_mode):
        with path.open("rb") as handle:
            while chunk := handle.read(1024 * 1024):
                hasher.update(chunk)
    elif stat.S_ISLNK(metadata.st_mode):
        hasher.update(os.readlink(path).encode("utf-8", "surrogateescape"))
    elif stat.S_ISDIR(metadata.st_mode):
        if (path / ".git").exists():
            index_digest, worktree_digest = snapshot_source(path)
            hasher.update(b"git-worktree\0")
            hasher.update(index_digest)
            hasher.update(b"\0")
            hasher.update(worktree_digest)
        else:
            hasher.update(b"directory")
    else:
        raise WorktreeError("tracked or untracked source path has an unsupported file type")
    return hasher.digest()


def raw_worktree_digest(repository: Path) -> bytes:
    import hashlib

    payload = git(
        repository,
        "ls-files",
        "-z",
        "--cached",
        "--others",
        "--exclude-standard",
    ).stdout
    hasher = hashlib.sha256()
    for raw in sorted(item for item in payload.split(b"\0") if item):
        relative = raw.decode("utf-8", "surrogateescape")
        candidate = PurePosixPath(relative)
        if candidate.is_absolute() or any(part in {"", ".", ".."} for part in candidate.parts):
            raise WorktreeError("Git reported an unsafe source path")
        path = repository / relative
        hasher.update(raw)
        hasher.update(b"\0")
        if path.exists() or path.is_symlink():
            hasher.update(raw_path_digest(path))
        else:
            hasher.update(b"missing")
        hasher.update(b"\0")
    return hasher.digest()


def snapshot_source(repository: Path) -> tuple[bytes, bytes]:
    index_path = Path(
        git_text(repository, "rev-parse", "--path-format=absolute", "--git-path", "index")
    )
    index_digest = digest_bytes(index_path.read_bytes()).encode("ascii")
    return (index_digest, raw_worktree_digest(repository))


def tracked_at_commit(repository: Path, start_commit: str, relative: PurePosixPath) -> bool:
    """Report whether one exact repository-relative path is tracked at a commit."""

    encoded = relative.as_posix().encode("utf-8")
    listing = git(
        repository,
        "ls-tree",
        "--name-only",
        "-z",
        start_commit,
        "--",
        relative.as_posix(),
    ).stdout
    names = [item for item in listing.split(b"\0") if item]
    if any(item != encoded for item in names) or len(names) > 1:
        raise WorktreeError("Git reported an ambiguous required hook path")
    return names == [encoded]


def required_worktree_hooks(
    repository: Path, start_commit: str
) -> tuple[PurePosixPath, ...]:
    """Return the completion-gate hooks required by the bound repository profile."""

    root_tracked = tracked_at_commit(repository, start_commit, ROOT_PRE_COMMIT_HOOK)
    supported_profile = any(
        tracked_at_commit(repository, start_commit, marker)
        for marker in SUPPORTED_PROFILE_MARKERS
    )
    if supported_profile and not root_tracked:
        raise WorktreeError("supported repository is missing its required root hook")
    # Minimal third-party harnesses that copy only the optional manager and
    # guard ship no project-workflow profile and keep their previous behavior.
    if not root_tracked:
        return ()
    hooks = [ROOT_PRE_COMMIT_HOOK]
    if tracked_at_commit(repository, start_commit, SOURCE_TEMPLATE_PRE_COMMIT_HOOK):
        hooks.append(SOURCE_TEMPLATE_PRE_COMMIT_HOOK)
    return tuple(hooks)


def normalize_hook_mode(worktree: Path, relative: PurePosixPath) -> None:
    """Normalize one required hook through single-linked, no-follow descriptors."""

    descriptors: list[int] = []
    try:
        current = os.open(
            worktree,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
        )
        descriptors.append(current)
        for component in relative.parts[:-1]:
            current = os.open(
                component,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=current,
            )
            descriptors.append(current)
        hook = os.open(
            relative.parts[-1],
            os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=current,
        )
        descriptors.append(hook)
        metadata = os.fstat(hook)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise WorktreeError(
                f"required worktree hook must be a single-linked regular file: {relative}"
            )
        os.fchmod(hook, 0o755)
        normalized = os.fstat(hook)
        visible = os.stat(relative.parts[-1], dir_fd=current, follow_symlinks=False)
        if (
            not stat.S_ISREG(normalized.st_mode)
            or normalized.st_nlink != 1
            or stat.S_IMODE(normalized.st_mode) != 0o755
            or (visible.st_dev, visible.st_ino) != (normalized.st_dev, normalized.st_ino)
            or not stat.S_ISREG(visible.st_mode)
            or visible.st_nlink != 1
            or stat.S_IMODE(visible.st_mode) != 0o755
        ):
            raise WorktreeError(f"required worktree hook changed during normalization: {relative}")
    except OSError as exc:
        raise WorktreeError(f"required worktree hook is missing or unsafe: {relative}") from exc
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def normalize_required_hook_modes(
    worktree: Path, required_hooks: tuple[PurePosixPath, ...]
) -> None:
    """Normalize the required hooks validated before creation began."""

    for relative in required_hooks:
        normalize_hook_mode(worktree, relative)


def environment_retry_command(worktree: Path) -> str:
    """The exact command that repeats the locked sync for a kept worktree.

    It refuses a .venv symbolic link before uv can write through it, so
    following it never writes outside the worktree's own .venv.
    """

    unset = " ".join(f"-u {name}" for name in UV_ISOLATED_VARIABLES)
    resolution_unset = " ".join(
        f"-u {name}" for name in (*UV_ISOLATED_VARIABLES, *UV_CACHE_RESOLUTION_EXCLUDED)
    )
    return (
        f"cd {shlex.quote(str(worktree))} && test ! -L .venv && "
        f'cache="$(env {resolution_unset} uv {" ".join(UV_CACHE_RESOLUTION_ARGUMENTS)})" && '
        f'env {unset} uv {" ".join(UV_SYNC_ARGUMENTS)} --cache-dir "$cache"'
    )


def absent_project_files(worktree: Path) -> dict[str, Any] | None:
    """The skip outcome for a checkout that is not a uv-locked project."""

    absent = [name for name in UV_PROJECT_FILES if not os.path.lexists(worktree / name)]
    if not absent:
        return None
    return {"status": "skipped", "reason": " and ".join(absent) + " absent from the checkout"}


def environment_failure(worktree: Path, reason: str) -> dict[str, Any]:
    return {
        "status": "failed",
        "reason": reason,
        "retry_command": environment_retry_command(worktree),
    }


def default_user_cache(
    uv: str, worktree: Path, environment: dict[str, str]
) -> tuple[str | None, str | None]:
    """Resolve the default user uv cache; return it or why it could not be resolved."""

    command = "uv " + " ".join(UV_CACHE_RESOLUTION_ARGUMENTS)
    try:
        resolved = subprocess.run(
            [uv, *UV_CACHE_RESOLUTION_ARGUMENTS],
            cwd=worktree,
            env={
                name: value
                for name, value in environment.items()
                if name not in UV_CACHE_RESOLUTION_EXCLUDED
            },
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=UV_CACHE_RESOLUTION_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, (
            f"{command} did not finish within {UV_CACHE_RESOLUTION_TIMEOUT_SECONDS} seconds"
        )
    except OSError as exc:
        return None, f"uv could not be started: {exc}"
    cache = resolved.stdout.strip()
    if resolved.returncode != 0 or "\n" in cache or not os.path.isabs(cache):
        return None, f"{command} did not report an absolute default user cache"
    return cache, None


def run_isolated_uv(worktree: Path, arguments: tuple[str, ...]) -> str | None:
    """Run one bounded uv command in the worktree; return why it failed, if it did."""

    uv = shutil.which("uv")
    if uv is None:
        return "uv is not installed or not on PATH"
    command = "uv " + " ".join(arguments)
    environment = {
        name: value for name, value in os.environ.items() if name not in UV_ISOLATED_VARIABLES
    }
    cache, failure = default_user_cache(uv, worktree, environment)
    if cache is None:
        return failure
    try:
        # uv progress goes to descriptor 2 so the JSON report stays the only
        # stdout, whatever object currently stands in for sys.stderr.
        process = subprocess.Popen(
            [uv, *arguments, "--cache-dir", cache],
            cwd=worktree,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=2,
            start_new_session=True,
        )
    except OSError as exc:
        return f"uv could not be started: {exc}"
    try:
        returncode = process.wait(timeout=UV_SYNC_TIMEOUT_SECONDS)
    except BaseException as exc:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()
        if isinstance(exc, subprocess.TimeoutExpired):
            return f"{command} did not finish within {UV_SYNC_TIMEOUT_SECONDS} seconds"
        raise
    if returncode != 0:
        return f"{command} exited with status {returncode}"
    return None


def provision_environment(worktree: Path) -> dict[str, Any]:
    """Sync a newly created worktree's .venv exactly to its committed uv.lock.

    A checkout without both project files is left exactly as before. Every
    other outcome that is not a completed sync is reported as a failure with
    the retry command, so an unprovisioned worktree is never silently used.
    """

    skipped = absent_project_files(worktree)
    if skipped is not None:
        return skipped
    venv = worktree / ".venv"
    if os.path.lexists(venv):
        return environment_failure(worktree, ".venv already exists in the new checkout")
    failure = run_isolated_uv(worktree, UV_SYNC_ARGUMENTS)
    if failure is not None:
        return environment_failure(worktree, failure)
    if venv.is_symlink() or not venv.is_dir():
        return environment_failure(
            worktree, "uv sync --locked did not create the worktree's .venv directory"
        )
    return {
        "status": "synced",
        "command": "uv " + " ".join(UV_SYNC_ARGUMENTS),
        "environment": str(venv),
    }


def resumed_environment(worktree: Path) -> dict[str, Any]:
    """Refuse to resume a uv-locked worktree whose .venv does not match uv.lock.

    Resuming never re-syncs, so a creation whose sync failed, timed out or was
    killed would otherwise hand back a missing or partial environment as if it
    were ready. uv's own read-only check decides instead of the mere presence
    of a .venv directory, and the retry command clears the refusal.
    """

    skipped = absent_project_files(worktree)
    if skipped is not None:
        return skipped
    if (worktree / ".venv").is_symlink():
        return environment_failure(
            worktree, "the worktree's .venv is a symbolic link; remove it before retrying"
        )
    failure = run_isolated_uv(worktree, UV_CHECK_ARGUMENTS)
    if failure is not None:
        return environment_failure(
            worktree, f"resumed worktree's .venv is not synced to uv.lock: {failure}"
        )
    return {
        "status": "skipped",
        "reason": "resumed worktree is not re-synced; uv sync --locked --check confirmed its .venv",
    }


def session_member_worktree(repository: Path, args: argparse.Namespace) -> bool:
    group = guard.parallel_group_module()
    if group is None:
        return False
    try:
        return group.session_enrolment(repository, getattr(args, "plan", None)) is not None
    except group.GroupError as exc:
        raise WorktreeError(str(exc)) from exc


def report_environment_failure(result: dict[str, Any]) -> None:
    """Refuse a worktree whose locked environment could not be synced."""

    environment = result["environment"]
    if environment["status"] != "failed":
        return
    raise WorktreeError(
        f"task worktree environment provisioning failed: {environment['reason']}. "
        f"The worktree {result['worktree']} and its ownership record were kept; "
        f"retry the locked sync with: {environment['retry_command']}"
    )


def create_worktree(
    repository: Path,
    allowed_root: Path,
    target: Path,
    task: dict[str, Any],
    branch_short: str,
    branch_ref: str,
    source_ref: str,
    start_commit: str,
    owner_id: str,
    lease_seconds: int,
    paths: dict[str, Path],
    identity: dict[str, Any],
) -> dict[str, Any]:
    """Create one linked checkout under an exclusive ownership lock."""

    required_hooks = required_worktree_hooks(repository, start_commit)
    allowed_identity = directory_identity(allowed_root)
    parent_identity = directory_identity(target.parent)
    if paths["record"].exists():
        raise WorktreeError("an ownership record already exists for this task")
    # A publication journal only ever describes an in-flight publication for a
    # live record. No record exists here, so any journal left under this key is
    # the residue of a publication that already lost its record and would
    # otherwise refuse the next publication of this same task identity forever.
    paths["publication"].unlink(missing_ok=True)
    journal = add_content_digest(
        {
            "schema_version": SCHEMA_VERSION,
            "repository_identity": identity,
            "task": task,
            "start_commit": start_commit,
            "accepted_tip": start_commit,
            "source_ref": source_ref,
            "branch_ref": branch_ref,
            "allowed_root": str(allowed_root),
            "worktree_path": str(target),
            "worktree_identity": {
                "git_dir": None,
                "git_dir_device": None,
                "git_dir_inode": None,
                "worktree_device": None,
                "worktree_inode": None,
                "worktree_owner": None,
                "worktree_mode": None,
            },
            "owner": {
                "id": owner_id,
                "lease_expires_at": int(time.time()) + lease_seconds,
            },
        }
    )
    existing_journal: dict[str, Any] | None = None
    if paths["journal"].exists():
        existing_journal = read_record(paths["journal"])
        old_target = Path(existing_journal["worktree_path"])
        old_registered = find_registered_worktree(parse_worktrees(repository), old_target)
        if (
            existing_journal["owner"]["lease_expires_at"] <= int(time.time())
            and all(value is None for value in existing_journal["worktree_identity"].values())
            and not old_target.exists()
            and not old_target.is_symlink()
            and old_registered is None
        ):
            paths["journal"].unlink()
            existing_journal = None
    if existing_journal is not None:
        immutable_fields = (
            "schema_version",
            "repository_identity",
            "task",
            "start_commit",
            "accepted_tip",
            "source_ref",
            "branch_ref",
            "allowed_root",
            "worktree_path",
        )
        if (
            any(existing_journal[field] != journal[field] for field in immutable_fields)
            or existing_journal["owner"]["id"] != owner_id
        ):
            raise WorktreeError("an interrupted create journal has different bound facts")
    else:
        if target.exists() or target.is_symlink():
            raise WorktreeError("new worktree path already exists")
        existing_journal = journal
    records = parse_worktrees(repository)
    registered = find_registered_worktree(records, target)
    existing_identity = existing_journal["worktree_identity"]
    target_already_bound = target.exists() or target.is_symlink()
    bind_existing_target = False
    if target_already_bound:
        target = require_owned_directory(target, label="interrupted worktree", private=True)
        if all(value is None for value in existing_identity.values()):
            if any(target.iterdir()):
                raise WorktreeError(
                    "interrupted create journal does not bind the nonempty worktree"
                )
            bind_existing_target = True
        elif any(
            existing_identity[key] != value
            for key, value in target_directory_identity(target).items()
        ):
            raise WorktreeError("interrupted worktree identity changed")
    elif any(value is not None for value in existing_identity.values()):
        raise WorktreeError("interrupted worktree disappeared")
    if registered is not None:
        recovered_identity = worktree_identity(target)
        reject_registered_worktree_ancestry(
            [item for item in records if registered_worktree_path(item) != target],
            target,
        )
        if (
            not target_already_bound
            or registered.get("branch") != branch_ref
            or registered.get("HEAD") != start_commit
            or exact_ref_tip(repository, branch_ref) != start_commit
            or (
                existing_identity["git_dir"] is not None
                and recovered_identity != existing_identity
            )
        ):
            raise WorktreeError("interrupted worktree registration is inconsistent")
        normalize_required_hook_modes(target, required_hooks)
        record = create_record(
            repository,
            allowed_root,
            target,
            task,
            branch_ref,
            source_ref,
            start_commit,
            owner_id,
            lease_seconds,
            recovered_identity,
        )
        atomic_write(paths["journal"], record)
        atomic_write(paths["record"], record)
        paths["journal"].unlink()
        return record
    if existing_identity["git_dir"] is not None:
        raise WorktreeError("interrupted worktree registration disappeared")
    if exact_ref_tip(repository, branch_ref) is not None:
        raise WorktreeError("requested branch already exists")
    reject_registered_worktree_ancestry(records, target)
    if (
        directory_identity(allowed_root) != allowed_identity
        or directory_identity(target.parent) != parent_identity
        or has_symlink_component(target)
    ):
        raise WorktreeError("allowed root or worktree parent changed before creation")
    if not paths["journal"].exists():
        atomic_write(paths["journal"], existing_journal)
    parent_descriptor = os.open(
        target.parent,
        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    target_descriptor = -1
    try:
        parent_metadata = os.fstat(parent_descriptor)
        if (parent_metadata.st_dev, parent_metadata.st_ino) != parent_identity:
            raise WorktreeError("worktree parent changed before creation")
        if not target_already_bound:
            os.mkdir(target.name, mode=0o700, dir_fd=parent_descriptor)
        target_descriptor = os.open(
            target.name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=parent_descriptor,
        )
        os.fchmod(target_descriptor, 0o700)
        target_metadata = os.fstat(target_descriptor)
        if (
            target_metadata.st_uid != os.getuid()
            or stat.S_IMODE(target_metadata.st_mode) != 0o700
        ):
            raise WorktreeError("new worktree must be an owner-private directory")
        target_identity = (target_metadata.st_dev, target_metadata.st_ino)
        bound_identity = {
            "git_dir": None,
            "git_dir_device": None,
            "git_dir_inode": None,
            "worktree_device": target_metadata.st_dev,
            "worktree_inode": target_metadata.st_ino,
            "worktree_owner": target_metadata.st_uid,
            "worktree_mode": stat.S_IMODE(target_metadata.st_mode),
        }
        if not target_already_bound or bind_existing_target:
            journal["worktree_identity"] = bound_identity
            journal = add_content_digest(journal)
            atomic_write(paths["journal"], journal)
        before = snapshot_source(repository)
        git(
            repository,
            "worktree",
            "add",
            "-b",
            branch_short,
            f"/proc/self/fd/{target_descriptor}",
            start_commit,
            pass_fds=(target_descriptor,),
        )
    finally:
        if target_descriptor >= 0:
            os.close(target_descriptor)
        os.close(parent_descriptor)
    if snapshot_source(repository) != before:
        raise WorktreeError("ordinary checkout state changed during worktree creation")
    if (
        directory_identity(allowed_root) != allowed_identity
        or directory_identity(target.parent) != parent_identity
        or directory_identity(target) != target_identity
        or has_symlink_component(target)
    ):
        raise WorktreeError("allowed root, worktree parent or target changed during creation")
    reject_registered_worktree_ancestry(
        [
            record
            for record in parse_worktrees(repository)
            if Path(str(record.get("worktree", ""))).absolute() != target
        ],
        target,
    )
    normalize_required_hook_modes(target, required_hooks)
    record = create_record(
        repository,
        allowed_root,
        target,
        task,
        branch_ref,
        source_ref,
        start_commit,
        owner_id,
        lease_seconds,
        worktree_identity(target),
    )
    # The journal is rewritten from the final record before the record itself,
    # as `refresh_lease` already does. The journal was first written with a
    # pending worktree identity, so a crash between the record write and this
    # unlink would otherwise leave a journal that can never match its own
    # record on an immutable field, which every command refuses and only a
    # publication can clear.
    atomic_write(paths["journal"], record)
    atomic_write(paths["record"], record)
    paths["journal"].unlink()
    return record


def reject_retired_record(paths: dict[str, Path]) -> None:
    """Refuse to build a second record for a task whose record was retired.

    Creating one would hide the mistake and leave two records competing for a
    single task once the first is put back. It also covers the case where a new
    repository reuses the device and inode of a deleted one: the operator is
    told both ways out rather than silently given a duplicate.
    """

    if paths["retired_record"].exists():
        raise WorktreeError(
            "this task was retired as unreachable; its record is at "
            f"{paths['retired_record']}. Move it back to "
            f"{paths['directory']} to resume that task, or delete it to start over"
        )


def create(args: argparse.Namespace) -> None:
    refuse_session_operation(args, "create")
    repository = repository_root()
    allowed_root = resolve_allowed_root(repository, args.allowed_root)
    target = validate_target(args.worktree, allowed_root, must_exist=False, allow_existing=True)
    start_commit = git_text(repository, "rev-parse", "--verify", "HEAD^{commit}")
    task = resolve_task(repository, args, start_commit)
    source_ref = current_source_ref(repository, args.source_ref)
    reject_checkout_filters(repository, start_commit)
    branch_short, branch_ref = normalize_branch(args.branch, repository)
    if branch_ref == source_ref:
        raise WorktreeError("task branch must differ from the source ref")
    identity = repository_identity(repository)
    paths = metadata_paths(identity, task)
    ensure_metadata_directory(paths["directory"])
    with locked_file(paths["lock"]):
        reject_retired_record(paths)
        record = create_worktree(
            repository,
            allowed_root,
            target,
            task,
            branch_short,
            branch_ref,
            source_ref,
            start_commit,
            args.owner_id,
            args.lease_seconds,
            paths,
            identity,
        )
        environment = provision_environment(Path(record["worktree_path"]))
    result = {
        "operation": "create",
        "record": str(paths["record"]),
        **record,
        "worktree": record["worktree_path"],
        "environment": environment,
    }
    print(json.dumps(result, sort_keys=True))
    report_environment_failure(result)


def refresh_lease(
    repository: Path,
    allowed_root: Path,
    record: dict[str, Any],
    paths: dict[str, Path],
    owner_id: str,
    lease_seconds: int,
    *,
    accepted_base_ref: str | None = None,
    accepted_base_commit: str | None = None,
) -> tuple[dict[str, Any], Path, str]:
    """Rebind an existing task worktree to the requesting owner."""

    now = int(time.time())
    if paths["journal"].exists():
        pending = read_record(paths["journal"])
        immutable_keys = RECORD_KEYS - {"accepted_tip", "owner", "content_digest"}
        if any(pending[key] != record[key] for key in immutable_keys):
            raise WorktreeError("interrupted resume journal has different bound facts")
        if pending["owner"]["id"] != owner_id and record["owner"]["lease_expires_at"] > now:
            raise WorktreeError("interrupted resume belongs to a different owner")
    validate_lease(record["owner"], owner_id, now)
    target, tip = verify_record_context(repository, allowed_root, record)
    accepted_base = validate_accepted_base(
        repository, record["start_commit"], tip, accepted_base_ref, accepted_base_commit
    )
    verify_history(
        repository, record["start_commit"], record["accepted_tip"], tip, accepted_base
    )
    bound_task = task_at_commit(repository, record["task"], record["start_commit"])
    if bound_task != record["task"]:
        raise WorktreeError("bound task identity changed or mismatched")
    updated = dict(record)
    if accepted_base is None:
        updated["accepted_tip"] = tip
    updated["owner"] = {"id": owner_id, "lease_expires_at": now + lease_seconds}
    updated = add_content_digest(updated)
    atomic_write(paths["journal"], updated)
    atomic_write(paths["record"], updated)
    paths["journal"].unlink()
    return updated, target, tip


def read_task_record(paths: dict[str, Path]) -> dict:
    """Read the ownership record for this task, or explain why it cannot be used.

    An ownership record is parent-owned state outside the repository, so an
    unreadable or superseded one is never rewritten or removed automatically: a
    live worktree may still depend on it. The operator is told the exact record
    path instead, so the retirement workflow can settle the worktree it names
    before a new binding is created.
    """

    try:
        return read_record(paths["record"])
    except WorktreeError as exc:
        raise WorktreeError(
            f"{exc}: {paths['record']}. Settle the worktree this record names with the "
            "explicit retirement workflow, then remove the record before preparing again."
        ) from exc


def prepare_ungrouped(args: argparse.Namespace, *, emit: bool = True) -> dict[str, Any]:
    """Create or resume the task worktree without another owner prompt."""

    repository = repository_root()
    start_commit = git_text(repository, "rev-parse", "--verify", "HEAD^{commit}")
    task = resolve_task(repository, args, start_commit)
    source_ref = current_source_ref(repository, args.source_ref)
    identity = repository_identity(repository)
    paths = metadata_paths(identity, task)
    explicit_base = (
        getattr(args, "accepted_base_ref", None) is not None
        or getattr(args, "accepted_base_commit", None) is not None
    )
    if explicit_base and not paths["record"].exists():
        raise WorktreeError("accepted base requires an existing serial task record")
    allowed_root = resolve_allowed_root(repository, args.allowed_root)
    ensure_metadata_directory(paths["directory"])
    session_member = session_member_worktree(repository, args)
    with locked_file(paths["lock"]):
        if paths["record"].exists():
            record = read_task_record(paths)
            updated, target, tip = refresh_lease(
                repository,
                canonical_directory(record["allowed_root"], label="allowed root"),
                record,
                paths,
                args.owner_id,
                args.lease_seconds,
                accepted_base_ref=getattr(args, "accepted_base_ref", None),
                accepted_base_commit=getattr(args, "accepted_base_commit", None),
            )
            result = {
                        "operation": "prepare",
                        "outcome": "resumed",
                        "record": str(paths["record"]),
                        "worktree": updated["worktree_path"],
                        "branch_ref": updated["branch_ref"],
                        "source_ref": updated["source_ref"],
                        "task": task_label(updated["task"]),
                        "accepted_tip": updated["accepted_tip"],
                        "environment": (
                            {"status": "skipped", "reason": SESSION_MEMBER_ENVIRONMENT_REASON}
                            if session_member
                            else resumed_environment(target)
                        ),
                    }
            if explicit_base:
                result["current_tip"] = tip
            if emit:
                print(json.dumps(result, sort_keys=True))
            report_environment_failure(result)
            return result
        if explicit_base:
            raise WorktreeError("accepted base requires an existing serial task record")
        reject_retired_record(paths)
        default_target, default_branch = default_placement(task, allowed_root)
        target = validate_target(
            args.worktree or str(default_target),
            allowed_root,
            must_exist=False,
            allow_existing=True,
        )
        branch_short, branch_ref = normalize_branch(args.branch or default_branch, repository)
        if branch_ref == source_ref:
            raise WorktreeError("task branch must differ from the source ref")
        reject_checkout_filters(repository, start_commit)
        record = create_worktree(
            repository,
            allowed_root,
            target,
            task,
            branch_short,
            branch_ref,
            source_ref,
            start_commit,
            args.owner_id,
            args.lease_seconds,
            paths,
            identity,
        )
        environment = (
            {"status": "skipped", "reason": SESSION_MEMBER_ENVIRONMENT_REASON}
            if session_member
            else provision_environment(Path(record["worktree_path"]))
        )
    result = {
                "operation": "prepare",
                "outcome": "created",
                "record": str(paths["record"]),
                "worktree": record["worktree_path"],
                "branch_ref": record["branch_ref"],
                "source_ref": record["source_ref"],
                "task": task_label(record["task"]),
                "accepted_tip": record["accepted_tip"],
                "environment": environment,
            }
    if emit:
        print(json.dumps(result, sort_keys=True))
    report_environment_failure(result)
    return result


def prepare(args: argparse.Namespace) -> None:
    if not prepare_session_member(args, resume=False):
        prepare_ungrouped(args)


def prepare_session_member(args: argparse.Namespace, *, resume: bool) -> bool:
    group = guard.parallel_group_module()
    if group is None:
        return False
    try:
        return group.session_member_prepare(group.worktree_manager(), args, resume=resume)
    except group.GroupError as exc:
        raise WorktreeError(str(exc)) from exc


def refuse_session_operation(args: argparse.Namespace, operation: str) -> None:
    group = guard.parallel_group_module()
    if group is None:
        return
    try:
        enrolled = group.session_enrolment(repository_root(), args.plan)
    except group.GroupError as exc:
        raise WorktreeError(str(exc)) from exc
    if enrolled is not None:
        raise WorktreeError(
            f"schema-2 member {operation} is closed; a member session implements in "
            "its session-bound worktree and hands its frozen result to integration "
            "through the adapter member-ready operation. "
            "Members never publish, accept or retire their own result."
        )


def load_bound_record(
    repository: Path,
    args: argparse.Namespace,
    *,
    allow_resume_journal: bool = False,
) -> tuple[Path, dict[str, Any], dict[str, Path]]:
    identity = repository_identity(repository)
    plan_selected = getattr(args, "plan", None)
    direct_selected = getattr(args, "direct_task", None)
    if bool(plan_selected) == bool(direct_selected):
        raise WorktreeError(
            "select exactly one of a committed active plan or --direct-task <id>"
        )
    if plan_selected:
        selector_task = {
            "kind": PLAN_TASK,
            "identity": {"path": normalize_plan_path(plan_selected)},
        }
    else:
        selector_task = {
            "kind": DIRECT_TASK,
            "identity": {"id": normalize_direct_task(direct_selected)},
        }
    paths = metadata_paths(identity, selector_task)
    if paths["journal"].exists():
        if not paths["record"].exists():
            raise WorktreeError("managed worktree has an interrupted create journal")
        if not allow_resume_journal:
            raise WorktreeError("managed worktree has an interrupted resume journal")
    record = read_task_record(paths)
    if task_selector(record["task"]) != task_selector(selector_task):
        raise WorktreeError("ownership record task identity changed or mismatched")
    if task_at_commit(repository, record["task"], record["start_commit"]) != record["task"]:
        raise WorktreeError("ownership record task identity changed or mismatched")
    allowed_root = resolve_allowed_root(repository, args.allowed_root or record["allowed_root"])
    return allowed_root, record, paths


def inspect_record(args: argparse.Namespace) -> None:
    repository = repository_root()
    allowed_root, record, paths = load_bound_record(
        repository, args, allow_resume_journal=True
    )
    explicit_base = (
        getattr(args, "accepted_base_ref", None) is not None
        or getattr(args, "accepted_base_commit", None) is not None
    )
    with locked_file(paths["lock"]) if explicit_base else nullcontext():
        if explicit_base:
            record = read_task_record(paths)
        target, tip = verify_record_context(repository, allowed_root, record)
        accepted_base = validate_accepted_base(
            repository,
            record["start_commit"],
            tip,
            getattr(args, "accepted_base_ref", None),
            getattr(args, "accepted_base_commit", None),
        )
        verify_history(
            repository, record["start_commit"], record["accepted_tip"], tip, accepted_base
        )
        pending_resume = paths["journal"].exists()
        if pending_resume:
            pending = read_record(paths["journal"])
            immutable_keys = RECORD_KEYS - {"accepted_tip", "owner", "content_digest"}
            if any(pending[key] != record[key] for key in immutable_keys):
                raise WorktreeError("interrupted resume journal has different bound facts")
        print(
            json.dumps(
                {
                    "operation": "inspect",
                    "record": record,
                    "current_tip": tip,
                    "status_digest": status_digest(target),
                    "lease_active": record["owner"]["lease_expires_at"] > int(time.time()),
                    "pending_resume": pending_resume,
                },
                sort_keys=True,
            )
        )


def resume(args: argparse.Namespace) -> None:
    if prepare_session_member(args, resume=True):
        return
    repository = repository_root()
    allowed_root, record, paths = load_bound_record(
        repository, args, allow_resume_journal=True
    )
    with locked_file(paths["lock"]):
        record = read_task_record(paths)
        updated, target, tip = refresh_lease(
            repository, allowed_root, record, paths, args.owner_id, args.lease_seconds,
            accepted_base_ref=getattr(args, "accepted_base_ref", None),
            accepted_base_commit=getattr(args, "accepted_base_commit", None),
        )
    result = {
        "operation": "resume",
        "record": str(paths["record"]),
        "worktree": str(target),
        "branch_ref": updated["branch_ref"],
        "source_ref": updated["source_ref"],
        "accepted_tip": updated["accepted_tip"],
        "status_digest": status_digest(target),
        "environment": resumed_environment(target),
    }
    if getattr(args, "accepted_base_ref", None) is not None:
        result["current_tip"] = tip
    print(json.dumps(result, sort_keys=True))
    report_environment_failure(result)


EVIDENCE_DIRECTORIES = (".agent-logs", ".agent-artifacts")
PUBLICATION_KEYS = {
    "operation",
    "repository_identity",
    "task",
    "source_ref",
    "branch_ref",
    "worktree_path",
    "source_tip_before",
    "accepted_commit",
}


def worktree_is_clean(worktree: Path) -> bool:
    payload = git(worktree, "status", "--porcelain", "--untracked-files=all", "-z").stdout
    return payload.strip(b"\0") == b""


def require_frozen_result(worktree: Path, tree: str) -> None:
    """Require the worktree to still hold exactly one frozen result tree.

    A member session hands off staged and untracked work that its integration
    published without ever committing it here, so ordinary cleanliness would
    refuse a worktree whose content is already safe. Matching the frozen tree
    is the stronger fact: it proves nothing was added or changed after the
    freeze integration verified and published.

    Every comparison here is made total, because what this check admits is
    then destroyed. Ignored files are enumerated rather than excluded, since a
    local environment, credentials or an editor's state are exactly the
    unrecoverable bytes an exclusion would hide. Submodules are forced visible
    for the same reason: a dirty submodule is work, not noise.
    """

    index = git(
        worktree,
        "diff-index",
        "--cached",
        "--ignore-submodules=none",
        "--quiet",
        tree,
        check=False,
    )
    if index.returncode != 0:
        raise WorktreeError(
            "the member worktree index no longer matches its frozen result; the "
            "worktree is preserved"
        )
    working = git(
        worktree, "diff-files", "--ignore-submodules=none", "--quiet", check=False
    )
    if working.returncode != 0:
        raise WorktreeError(
            "the member worktree changed after its frozen result; the worktree "
            "is preserved"
        )
    untracked = git(worktree, "ls-files", "--others", "-z").stdout
    if untracked.strip(b"\0") != b"":
        raise WorktreeError(
            "the member worktree gained untracked or ignored work after its "
            "frozen result; the worktree is preserved"
        )
    nested = git(
        worktree,
        "submodule",
        "foreach",
        "--recursive",
        "git status --porcelain --ignored",
        check=False,
    )
    if nested.returncode != 0:
        raise WorktreeError(
            "the member worktree submodules cannot be inspected; the worktree "
            "is preserved"
        )
    for line in nested.stdout.decode("utf-8", "replace").splitlines():
        if line.strip() and not line.startswith("Entering "):
            raise WorktreeError(
                "a member worktree submodule holds work after its frozen "
                "result; the worktree is preserved"
            )


def load_restructure_module():
    path = Path(__file__).resolve().with_name("restructure-plan.py")
    spec = importlib.util.spec_from_file_location("managed_restructure_plan", path)
    if spec is None or spec.loader is None:
        raise WorktreeError("cannot load the restructuring validator")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_retained_replan_transition(
    target: Path,
    record: dict[str, Any],
    journal_path: Path,
    accepted_commit: str,
    source_tip: str,
) -> None:
    """Authorize publishing only the completed plan transition while retaining dirty bytes."""

    if record["task"]["kind"] != PLAN_TASK:
        raise WorktreeError("retained replan transition requires a numbered source plan")
    module = load_restructure_module()
    try:
        raw = json.loads(journal_path.read_text(encoding="utf-8"))
        journal_identity = raw["journal_identity"]
        journal_source_head = raw["source_head"]
        payload = module.load_journal(
            journal_path,
            journal_identity,
            expected_source_head=journal_source_head,
        )
    except (OSError, UnicodeError, KeyError, json.JSONDecodeError, module.RestructureError) as exc:
        raise WorktreeError(f"invalid retained-transition journal: {exc}") from exc
    if payload["phase"] != "complete":
        raise WorktreeError("retained replan transition requires a complete journal")
    snapshot = payload["dirty_product_snapshot"]
    dirty_paths = [entry["path"] for entry in snapshot]
    current_snapshot = module.dirty_product_snapshot(dirty_paths)

    def stable_snapshot(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
        stable: list[dict[str, Any]] = []
        for entry in entries:
            item = dict(entry)
            file_state = dict(item["file"])
            for field in ("device", "inode", "mtime_ns", "ctime_ns"):
                file_state.pop(field, None)
            item["file"] = file_state
            stable.append(item)
        return stable

    if (
        not dirty_paths
        or stable_snapshot(current_snapshot) != stable_snapshot(snapshot)
    ):
        raise WorktreeError("retained dirty product bytes differ from the journal")
    contract_path = payload["result_path"]
    contract_file = target / contract_path
    try:
        contract = json.loads(contract_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise WorktreeError(f"retained replan contract is unreadable: {exc}") from exc
    if (
        contract.get("schema_version") != 4
        or contract.get("dirty_product_paths") != dirty_paths
        or contract.get("promoted_dirty_paths") != dirty_paths
    ):
        raise WorktreeError(
            "retained replan transition must promote the complete dirty product snapshot"
        )
    successors = contract.get("successors")
    if not isinstance(successors, list) or len(successors) != 1:
        raise WorktreeError("retained replan transition requires exactly one successor")
    successor_content = successors[0].get("content")
    if (
        not isinstance(successor_content, str)
        or "\nimplementation_mode: parent_direct\n" not in f"\n{successor_content}"
    ):
        raise WorktreeError(
            "retained replan successor must require parent-direct implementation"
        )
    operation_paths = {operation["path"] for operation in payload["operations"]}
    if payload["source_head"] != source_tip:
        if not is_ancestor(target, payload["source_head"], source_tip):
            raise WorktreeError(
                "retained transition source is not a descendant of the journal baseline"
            )
        source_drift = {
            item.decode("utf-8", "surrogateescape")
            for item in git(
                target,
                "diff",
                "--name-only",
                "--no-renames",
                "-z",
                payload["source_head"],
                source_tip,
            ).stdout.split(b"\0")
            if item
        }
        protected = operation_paths | set(dirty_paths)
        if source_drift & protected:
            raise WorktreeError(
                "source advanced across retained transition paths after reconstruction"
            )
    changed = {
        item.decode("utf-8", "surrogateescape")
        for item in git(
            target,
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            source_tip,
            accepted_commit,
        ).stdout.split(b"\0")
        if item
    }
    if changed != operation_paths:
        raise WorktreeError(
            "retained transition commit does not exactly match the completed reconstruction"
        )
    if changed & set(dirty_paths):
        raise WorktreeError("retained transition commit includes promoted product bytes")
    operation_status = git(
        target,
        "status",
        "--porcelain",
        "--untracked-files=all",
        "-z",
        "--",
        *sorted(operation_paths),
    ).stdout
    if operation_status.strip(b"\0"):
        raise WorktreeError("retained transition operation paths differ from the accepted commit")
    for operation in payload["operations"]:
        relative = operation["path"]
        expected_content = operation["target_content"]
        probe = git(
            target,
            "cat-file",
            "-e",
            f"{accepted_commit}:{relative}",
            check=False,
        )
        if expected_content is None:
            if probe.returncode == 0:
                raise WorktreeError(
                    f"retained transition commit did not delete {relative}"
                )
            continue
        if probe.returncode != 0:
            raise WorktreeError(
                f"retained transition commit is missing {relative}"
            )
        committed = git(
            target,
            "show",
            f"{accepted_commit}:{relative}",
        ).stdout
        if committed != expected_content.encode("utf-8"):
            raise WorktreeError(
                f"retained transition commit bytes differ for {relative}"
            )
        tree = git(
            target,
            "ls-tree",
            "-z",
            accepted_commit,
            "--",
            relative,
        ).stdout
        rows = [row for row in tree.split(b"\0") if row]
        expected_mode = b"100755" if operation["target_mode"] & 0o111 else b"100644"
        if len(rows) != 1 or rows[0].split(b" ", 1)[0] != expected_mode:
            raise WorktreeError(
                f"retained transition commit mode differs for {relative}"
            )


def untracked_paths(worktree: Path) -> list[str]:
    payload = git(
        worktree, "ls-files", "-z", "--others", "--exclude-standard"
    ).stdout
    return [item.decode("utf-8", "surrogateescape") for item in payload.split(b"\0") if item]


def source_checkout(repository: Path, source_ref: str) -> Path:
    """Return the single registered checkout that holds the source branch."""

    matches = [
        registered_worktree_path(record)
        for record in parse_worktrees(repository)
        if record.get("branch") == source_ref
    ]
    if not matches:
        raise WorktreeError(
            f"no registered checkout has {source_ref} checked out; publication needs one"
        )
    if len(matches) > 1:
        raise WorktreeError(f"more than one registered checkout holds {source_ref}")
    return matches[0]


def relocate_evidence(target: Path, destination_root: Path, slug: str) -> list[str]:
    """Move ignored local evidence out of a worktree that is about to vanish."""

    import shutil

    relocated: list[str] = []
    for name in EVIDENCE_DIRECTORIES:
        source = target / name
        if not source.is_dir() or source.is_symlink() or not any(source.iterdir()):
            continue
        destination = destination_root / name / "retired-tasks" / slug
        if destination.exists():
            raise WorktreeError(f"relocated evidence already exists at {destination}")
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.move(str(source), str(destination))
        relocated.append(str(destination))
    return relocated


def publication_journal(
    record: dict[str, Any],
    accepted_commit: str,
    source_tip_before: str,
    accepted_base: dict[str, str] | None = None,
) -> dict[str, Any]:
    value = {
        "operation": "publish",
        "repository_identity": record["repository_identity"],
        "task": record["task"],
        "source_ref": record["source_ref"],
        "branch_ref": record["branch_ref"],
        "worktree_path": record["worktree_path"],
        "source_tip_before": source_tip_before,
        "accepted_commit": accepted_commit,
    }
    if accepted_base is not None:
        value["accepted_base"] = accepted_base
    return value


def read_publication_journal(path: Path) -> dict[str, Any]:
    if has_symlink_component(path) or path.is_symlink() or not path.is_file():
        raise WorktreeError("publication journal must be a regular non-symlink file")
    metadata = path.stat()
    if stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_nlink != 1:
        raise WorktreeError("publication journal must be single-linked mode 0600")
    data = path.read_bytes()
    if len(data) > MAX_RECORD_BYTES:
        raise WorktreeError("publication journal exceeds the size limit")
    value = json.loads(data.decode("utf-8"), object_pairs_hook=guard.reject_duplicate_json_keys)
    if not isinstance(value, dict):
        raise WorktreeError("publication journal schema is invalid")
    unsigned = dict(value)
    observed = unsigned.pop("content_digest", None)
    if set(unsigned) - {"accepted_base"} != PUBLICATION_KEYS:
        raise WorktreeError("publication journal schema is invalid")
    if observed != digest_bytes(canonical_json(unsigned)):
        raise WorktreeError("publication journal digest does not match its content")
    if "accepted_base" in unsigned:
        base = unsigned["accepted_base"]
        if (
            not isinstance(base, dict)
            or set(base) != {"ref", "commit"}
            or not isinstance(base["ref"], str)
            or not isinstance(base["commit"], str)
            or not base["ref"].startswith("refs/remotes/origin/")
            or base["ref"] == "refs/remotes/origin/HEAD"
            or OID_RE.fullmatch(base["commit"]) is None
            or git(path.parent, "check-ref-format", base["ref"], check=False).returncode != 0
        ):
            raise WorktreeError("publication journal accepted base is invalid")
    return unsigned


def quarantine_worktree(target: Path) -> Path:
    """Move one worktree to a private sibling path Git still resolves.

    Removal needs the worktree registered, so the quarantine stays inside the
    same parent and is re-registered by path. The name is private to this
    transaction, so a concurrent preparation for the same task finds the
    original path absent rather than usable.
    """

    quarantine = target.with_name(f".{target.name}.retiring-{os.getpid()}")
    if quarantine.exists() or quarantine.is_symlink():
        raise WorktreeError("a previous retirement quarantine is still present")
    target.rename(quarantine)
    moved = git(quarantine, "worktree", "repair", check=False)
    if moved.returncode != 0:
        release_quarantine(quarantine, target)
        raise WorktreeError(
            "the member worktree could not be quarantined for removal; the "
            "worktree is preserved"
        )
    return quarantine


def release_quarantine(quarantine: Path, target: Path) -> None:
    """Return a quarantined worktree to the exact path it was registered at.

    Preserving the directory is not enough: the quarantine re-registered it by
    its temporary path, so restoring the bytes without repairing that
    registration would leave the task unusable after a refusal.
    """

    quarantine.rename(target)
    repaired = git(target, "worktree", "repair", check=False)
    if repaired.returncode != 0:
        raise WorktreeError(
            "the preserved member worktree could not be re-registered at its "
            f"bound path {target}; repair it before retrying retirement"
        )


def retire_worktree(
    repository: Path,
    target: Path,
    branch_ref: str,
    branch_short: str,
    *,
    anchor: Path | None = None,
    published: bool = False,
    frozen_result_tree: str | None = None,
) -> None:
    """Remove the exact task worktree and its temporary local branch.

    Every command runs from a checkout that outlives the removal. Running them
    from the worktree being deleted leaves the transaction unable to prune its
    own registration or delete its branch, which strands the ownership record
    and blocks the next preparation for the same task.

    A publication passes the source checkout it already verified and sets
    ``published``. `git branch -d` measures merge status against the anchor's
    own HEAD, so a source branch checked out anywhere other than the anchor
    would refuse a branch this transaction proved reachable from the published
    source ref. That proof is the stronger fact, so publication deletes by
    reachability rather than by the anchor's HEAD.
    """

    anchor = guard.primary_worktree(repository) if anchor is None else anchor
    if anchor == target:
        raise WorktreeError("refusing to retire the pre-existing checkout")
    if target.exists():
        if frozen_result_tree is not None:
            # Checking and then forcing are two operations on a live path, and
            # only the second is destructive. Moving the exact checked
            # directory aside first closes that window: whatever arrives at the
            # original path afterwards is no longer what gets removed, and the
            # quarantined copy is rechecked where nothing else can reach it.
            quarantine = quarantine_worktree(target)
            try:
                require_frozen_result(quarantine, frozen_result_tree)
            except BaseException:
                release_quarantine(quarantine, target)
                raise
            # The frozen result is already published, so removal discards a
            # verified copy rather than unreviewed work.
            git(anchor, "worktree", "remove", "--force", str(quarantine))
            if quarantine.exists() or quarantine.is_symlink():
                raise WorktreeError("quarantined member worktree remains after removal")
        else:
            if not worktree_is_clean(target):
                raise WorktreeError(
                    "task worktree still holds uncommitted or untracked work"
                )
            git(anchor, "worktree", "remove", str(target))
    git(anchor, "worktree", "prune")
    if target.exists() or target.is_symlink():
        raise WorktreeError("task worktree directory remains after removal")
    if find_registered_worktree(parse_worktrees(anchor), target) is not None:
        raise WorktreeError("task worktree registration remains after removal")
    if exact_ref_tip(anchor, branch_ref) is not None:
        git(anchor, "branch", "-D" if published else "-d", branch_short)
    if exact_ref_tip(anchor, branch_ref) is not None:
        raise WorktreeError("temporary task branch remains after deletion")


def _trial_clone_identity(target: Path) -> str:
    """The publication gate's identity for this clone: the digest of
    its resolved Git common directory, as the adopted controller
    computes it for the current-execution index."""
    import hashlib

    common = git_text(target, "rev-parse", "--git-common-dir")
    common_path = (target / common).resolve()
    return "sha256:" + hashlib.sha256(str(common_path).encode()).hexdigest()


def _trial_control_directory() -> Path:
    """The fixed directory holding the execution control records:
    the persistent operator home's .project-agent-workflow-control/v1,
    with the ephemeral /root home redirected to the persistent
    operator home."""
    import pwd

    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    if home == Path("/root") and Path("/home/hatch").is_dir():
        home = Path("/home/hatch")
    return home / ".project-agent-workflow-control" / "v1"


def _trial_control_record_path(target: Path) -> Path | None:
    """Mirror the adopted controller's execution control record placement.

    One record per repository lives in the fixed control directory,
    is named by the digest of the repository identity,
    and maps every clone of the repository by the controller's clone
    identity (the digest of the resolved common directory). The
    publication gate reads it directly, without executing controller
    bytes. Returns None when no record plainly binds this clone,
    leaving the decision to the controller path.
    """
    identity = _trial_clone_identity(target)
    directory = _trial_control_directory()
    if not directory.is_dir():
        return None
    try:
        candidates = sorted(directory.glob("*.json"))
    except OSError:
        return None
    for candidate in candidates:
        try:
            record = json.loads(candidate.read_bytes())
        except (OSError, ValueError, UnicodeError):
            continue
        if isinstance(record, dict) and identity in (
                record.get("clone_identities") or {}):
            if not _trial_record_binds_current_origin(target, record, identity):
                return None
            return candidate
    return None


def _trial_record_binds_current_origin(target: Path, record: dict,
                                       identity: str) -> bool:
    """Whether the record plainly binds this clone under its current
    origin.

    Matching the clone identity alone is not enough: a clone whose
    origin was repointed at another repository after registration
    still carries the old record's clone identity, and the early
    publication pass must not act on that record. When the clone has
    an origin, the name it presents must equal the name the record
    registered for this clone (and the record's own repository name
    and host, when the record carries them); any mismatch, or an
    origin in a form this check cannot parse, defers the decision to
    the controller path. A clone with no origin presents nothing to
    contradict the record, so the plain reading stands.
    """
    import re

    url = git_text(target, "config", "--get", "remote.origin.url",
                   check=False)
    if not url:
        return True
    host = ""
    remainder = ""
    service = re.fullmatch(r"(?:https?|ssh|git)://(?:[^@/]+@)?([^/]+)/(.+)", url)
    if service is not None:
        host, remainder = service.group(1), service.group(2)
    else:
        scp_like = re.fullmatch(r"[^@/]+@([^:/]+):(.+)", url)
        if scp_like is None:
            return False
        host, remainder = scp_like.group(1), scp_like.group(2)
    full_name = remainder.removesuffix(".git").strip("/")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", full_name):
        return False
    expected = record.get("repository_full_name")
    if expected is None:
        # The record carries no registered repository name to judge
        # the origin against, so nothing here plainly contradicts it.
        return True
    if full_name != expected:
        return False
    registered_host = record.get("repository_host")
    if registered_host is not None and host.lower() != registered_host:
        return False
    return True


def _trial_applies_to_publication(record_path: Path, accepted_commit: str) -> bool | None:
    """Whether trial enforcement can apply to this publication.

    Returns False only when the control record plainly holds nothing
    that can bind this publication: no unclosed reservation, no
    migration still in its prepared stage, and no trial — live in the
    body or archived in its history — that accepted this commit. The
    accepted binding is read from the record itself, never from a
    closed trial's state file, whose claim the record has not
    confirmed. A prepared migration holds the record in transition,
    so it defers like anything else that cannot be read plainly:
    returns None and leaves the decision to the controller path,
    which re-reads the record under its own locks.
    """
    if not record_path.exists():
        return None
    try:
        registry = json.loads(record_path.read_bytes())
    except (OSError, ValueError, UnicodeError):
        return None
    if not isinstance(registry, dict) or not isinstance(registry.get("reservations"), dict):
        return None
    migrations = registry.get("migrations")
    if migrations is not None:
        if not isinstance(migrations, list):
            return None
        if any(isinstance(item, dict) and item.get("stage") == "prepared"
               for item in migrations):
            return None
    for entry in registry["reservations"].values():
        if not isinstance(entry, dict) or not isinstance(entry.get("closed"), bool):
            return None
        if not entry["closed"]:
            return True
    executions = registry.get("executions")
    if executions is not None and not isinstance(executions, dict):
        return None
    if isinstance(executions, dict) and any(
            isinstance(entry, dict)
            and entry.get("accepted_commit") == accepted_commit
            for entry in executions.values()):
        return True
    history = registry.get("history")
    if isinstance(history, dict) and isinstance(history.get("units"), int) \
            and history["units"] > 0:
        history_directory = record_path.with_suffix(".history")
        for sequence in range(1, history["units"] + 1):
            try:
                unit = json.loads(
                    (history_directory / f"{sequence:08d}.json").read_bytes())
            except (OSError, ValueError, UnicodeError):
                return None
            if not isinstance(unit, dict) \
                    or not isinstance(unit.get("executions"), dict):
                return None
            if any(isinstance(entry, dict)
                   and entry.get("accepted_commit") == accepted_commit
                   for entry in unit["executions"].values()):
                return True
    return False


def _trial_registration_plainly_absent(target: Path) -> bool:
    """Whether no execution control record can bind this clone.

    Stricter than the None result of _trial_control_record_path:
    that result also covers a record that names this clone under a
    conflicting origin, which is a conflict, not an absence. Here,
    any record file that cannot be read plainly, and any record
    that names this clone, makes the answer False; only a control
    directory holding no such record — or no control directory at
    all — is plain absence.
    """
    identity = _trial_clone_identity(target)
    directory = _trial_control_directory()
    if not directory.is_dir():
        return True
    try:
        candidates = sorted(directory.glob("*.json"))
    except OSError:
        return False
    for candidate in candidates:
        try:
            record = json.loads(candidate.read_bytes())
        except (OSError, ValueError, UnicodeError):
            return False
        if not isinstance(record, dict):
            return False
        identities = record.get("clone_identities")
        if identities is not None and not isinstance(identities, dict):
            return False
        if identity in (identities or {}):
            return False
    return True


# The released execution-state cores that predate the delegated-write
# trial machinery, identified by their Git blob identity. The set is
# finite: across releases v1.7.0 through v1.12.0 the managed core took
# only these three identities, and every later release carries the
# trial machinery. A pre-trial core with a different identity — a
# customized one — is not recognized here and keeps the existing
# authenticated controller path.
_PRE_TRIAL_CORE_BLOBS = frozenset({
    "b386a6a43aff0f00170578638a917c469f85c24b",  # v1.7.0 and v1.8.0
    "63da9940a35732f2c6a53a3ac40b1c491b16722a",  # v1.9.0
    "5b722ded74b7a0b6a045eb09a3994d62c2743c7b",  # v1.10.0 through v1.12.0
})


def _pre_trial_legacy_publication(target: Path, policy: dict,
                                  core_row: bytes) -> bool:
    """Whether this direct-task publication plainly belongs to a
    pre-trial installation.

    True only when the published policy is a necessity-1 adoption,
    the adopted execution-state core is one of the released cores
    that predate the trial machinery — identified by its Git blob
    identity in the adopted tree, never by searching its bytes —
    and no execution control record can bind this clone. Under a
    pre-trial controller no trial can be in force, so the legacy
    direct-task path holds without loading the controller and
    without enforcing its physical-core pin: the pin runs before
    the controller path's own pre-trial fallback, so a physical
    core that has moved on from the adopted bytes (ordinary
    controller maintenance included) would otherwise refuse a
    publication no trial can bind. Anything that cannot be read
    plainly keeps the existing authenticated path.
    """
    if policy.get("policy_version") != "necessity-1":
        return False
    fields = core_row.split(b"\t", 1)[0].split(b" ")
    if len(fields) != 3 or fields[1] != b"blob":
        return False
    try:
        blob = fields[2].decode("ascii")
    except UnicodeDecodeError:
        return False
    if blob not in _PRE_TRIAL_CORE_BLOBS:
        return False
    return _trial_registration_plainly_absent(target)


@contextmanager
def _non_trial_publication_lock(target: Path, accepted_commit: str):
    """Yield True, holding the control record's shared lock, when no
    delegated-write trial is in force for this publication.

    The shared lock is held through the yield so a trial admitted
    concurrently (its admission takes the same lock exclusively)
    cannot slip between this check and the source advance. Yield
    False when a trial may apply, when no control record binds this
    clone, or when the record cannot be read plainly; the controller
    path then decides.
    """
    try:
        registry_path = _trial_control_record_path(target)
        applies = (
            _trial_applies_to_publication(registry_path, accepted_commit)
            if registry_path is not None else None)
    except (OSError, ValueError, WorktreeError):
        applies = None
    if applies is not False:
        yield False
        return
    lock_path = registry_path.with_suffix(".lock")
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    except OSError:
        yield False
        return
    with os.fdopen(descriptor, "wb") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_SH)
        # The record read above ran before this lock was taken, so a
        # trial admitted in between (its admission takes the same lock
        # exclusively) would leave this publication acting on a stale
        # no-trial result. Re-read applicability under the shared lock
        # and yield that fresh result, still holding the lock through
        # the publication.
        try:
            registry_path = _trial_control_record_path(target)
            applies = (
                _trial_applies_to_publication(registry_path, accepted_commit)
                if registry_path is not None else None)
        except (OSError, ValueError, WorktreeError):
            applies = None
        yield applies is False


@contextmanager
def canonical_serial_publication(
    record: dict[str, Any], target: Path, checkout: Path,
    source_tip: str, accepted_commit: str,
):
    """Keep adopted serial acceptance current through the source-ref advance."""
    # Plan tasks bind publication to their schema 8 execution below. A
    # non-plan task passes unchecked unless a delegated-write trial is
    # in force for it: while a trial is active every non-plan
    # publication is refused, and a publication whose commit is a
    # closed trial's accepted commit is bound-checked against that
    # trial's schema 9 state. Unrelated non-plan tasks are never
    # gated by a closed trial, and the non-plan path never invokes
    # controller verification, which the adopted controller of a
    # legacy installation may be unable to serve.
    trial_bound = record["task"]["kind"] != PLAN_TASK
    policy_path = "docs/agent/delegation-policy.json"
    entries = git(checkout, "ls-tree", "-z", source_tip, "--", policy_path).stdout
    if not entries:
        yield
        return
    rows = [row for row in entries.split(b"\0") if row]
    if len(rows) != 1 or rows[0].split(b" ", 1)[0] not in {b"100644", b"100755"}:
        raise WorktreeError("published execution policy is not a regular Git file")
    try:
        policy = json.loads(git(checkout, "show", f"{source_tip}:{policy_path}").stdout)
    except (ValueError, UnicodeError) as exc:
        raise WorktreeError("published execution policy is invalid") from exc
    if not isinstance(policy, dict):
        raise WorktreeError("published execution policy is not an object")
    if "controller_adoption_commit" not in policy:
        if policy.get("policy_version") == "necessity-1":
            raise WorktreeError("published prospective policy omits controller adoption")
        yield
        return
    control = policy["controller_adoption_commit"]
    if control is None:
        # Seed/legacy installation retains its existing protocol, not a new
        # prospective acceptance guarantee.
        yield
        return
    if not isinstance(control, str) or len(control) != 40 or any(
        char not in "0123456789abcdef" for char in control
    ):
        raise WorktreeError("published controller adoption is not an exact commit")
    if trial_bound:
        # A non-plan task is gated only when a delegated-write trial
        # is in force for it. When plainly none is, preserve the
        # legacy direct-task path: publication proceeds without
        # loading the adopted controller, so the physical-core pin
        # below cannot refuse an unrelated direct task (controller
        # maintenance included) before any trial applies to it.
        with _non_trial_publication_lock(target, accepted_commit) as legacy:
            if legacy:
                yield
                return
    physical = Path(__file__).resolve()
    script_repository = Path(git_text(physical.parent, "rev-parse", "--show-toplevel"))
    relative = physical.relative_to(script_repository).as_posix()
    if relative not in {
        "scripts/manage-task-worktrees.py",
        ".project-agent-workflow/scripts/manage-task-worktrees.py",
    }:
        raise WorktreeError("publication has no supported physical script layout")
    controller_path = str(PurePosixPath(relative).with_name("plan-execution-state.py"))
    controller_rows = [row for row in git(checkout, "ls-tree", "-z", control, "--", controller_path).stdout.split(b"\0") if row]
    if not controller_rows:
        # Stage D-5R B5 (#136): a pin adopted after the wrapper retired
        # publishes only the extracted core, which is then the controller
        # itself; every name this gate calls is a core function.
        controller_path = str(PurePosixPath(relative).with_name("execution-state-core.py"))
    raw = git(checkout, "show", f"{control}:{controller_path}").stdout
    # Stage D-2 (#136): executing the adopted wrapper immediately loads the
    # adjacent extracted core, so authenticate the physical core against
    # the same adoption commit before the wrapper bytes run. A pin that
    # predates the extraction publishes no core and needs none.
    core_relative = str(PurePosixPath(relative).with_name("execution-state-core.py"))
    core_rows = [row for row in git(checkout, "ls-tree", "-z", control, "--", core_relative).stdout.split(b"\0") if row]
    if core_rows:
        if len(core_rows) != 1 or core_rows[0].split(b" ", 1)[0] not in {b"100644", b"100755"}:
            raise WorktreeError("adopted execution state core is not a regular Git file")
        if trial_bound and _pre_trial_legacy_publication(target, policy, core_rows[0]):
            # The adopted core is positively one of the released
            # pre-trial cores and no control record can bind this
            # clone, so no trial can be in force for this
            # publication: the legacy direct-task path holds here,
            # before the physical-core pin below could refuse it
            # ahead of the controller path's own pre-trial fallback.
            yield
            return
        core_file = target / core_relative
        if (not core_file.is_file()
                or core_file.read_bytes() != git(checkout, "show", f"{control}:{core_relative}").stdout):
            raise WorktreeError("physical execution state core differs from its adopted bytes")
    name = "_task_publication_controller"
    previous_module = sys.modules.get(name)
    previous_bytecode = sys.dont_write_bytecode
    controller = ModuleType(name)
    # Never execute candidate C or place an old copy elsewhere to evade its
    # physical-file pin. The approved Git bytes verify this actual path.
    controller.__file__ = str(target / controller_path)
    sys.modules[name] = controller
    sys.dont_write_bytecode = True
    try:
        exec(compile(raw, controller.__file__, "exec"), controller.__dict__)
        try:
            with chdir(checkout):
                published = controller.necessity_policy(policy_path, source_tip, adopted=True)
            with ExitStack() as locks:
                if trial_bound:
                    if not (hasattr(controller, "trial_read_registry")
                            and hasattr(controller, "trial_registry_path")
                            and hasattr(controller, "with_lock")):
                        # The adopted controller predates the trial
                        # machinery; no trial can be in force under it,
                        # and the legacy direct-task path never invokes
                        # verification the retired controller cannot
                        # serve.
                        yield
                        return
                    # Hold the registry's shared lock from the read
                    # through the source advance, so a trial admitted
                    # concurrently (its admission takes the exclusive
                    # lock) cannot slip between the check and the
                    # publication. The lock is held on the empty and
                    # missing registry paths as well.
                    with chdir(target):
                        registry_path = controller.trial_registry_path(target)
                    registry_lock = locks.enter_context(controller.with_lock(registry_path))
                    fcntl.flock(registry_lock.fileno(), fcntl.LOCK_SH)
                    with chdir(target):
                        registry = controller.trial_read_registry(target)
                    reservations = registry["reservations"]
                    if not reservations:
                        yield
                        return
                    if any(not entry["closed"] for entry in reservations.values()):
                        raise WorktreeError(
                            "publication is refused while a delegated-write trial is active")
                    accepted = []
                    binding_entries = list(reservations.values())
                    if hasattr(controller, "control_accepted_run"):
                        # The redesigned controller fixes the
                        # accepted-commit binding in the control
                        # record itself: only the bound trial's state
                        # is read, to verify its policy, and an unbound
                        # commit reads no trial state at all.
                        with chdir(target):
                            accepted_run = controller.control_accepted_run(
                                target, accepted_commit)
                        if accepted_run is None:
                            binding_entries = []
                        else:
                            binding_entries = [
                                entry for entry in binding_entries
                                if entry["run_id"] == accepted_run]
                            if not binding_entries:
                                raise WorktreeError(
                                    "the control record's accepted trial "
                                    "is missing from its reservations")
                    for entry in binding_entries:
                        state_file = Path(entry["state_path"])
                        stored_state = controller.cloud_json(
                            controller.necessity_private_read(state_file))
                        if "root" in inspect.signature(
                                controller.trial_read_state).parameters:
                            # The redesigned controller confirms the
                            # replayed position against the target
                            # repository's control record; called
                            # without the root, the read would carry
                            # neither the former physical-identity
                            # check nor the new confirmation.
                            trial_state, _evidence = controller.trial_read_state(
                                state_file, stored_state, root=target)
                        else:
                            trial_state, _evidence = controller.trial_read_state(
                                state_file, stored_state)
                        if trial_state["current_work"]["accepted_commit"] == accepted_commit:
                            accepted.append(trial_state)
                    if len(accepted) > 1:
                        raise WorktreeError(
                            "publication commit matches more than one delegated-write trial")
                    if accepted and accepted[0]["execution_policy"]["digest"] != published["digest"]:
                        raise WorktreeError(
                            "publication policy differs from the delegated-write trial")
                    # No match: an unrelated task publishing after
                    # every trial closed is not gated by the registry.
                    yield
                    return
                with chdir(checkout):
                    controller.necessity_verify_control(published)
                with chdir(target):
                    index_lock = locks.enter_context(
                        controller.necessity_read_lock(controller.necessity_index(target))
                    )
                    fcntl.flock(index_lock.fileno(), fcntl.LOCK_SH)
                    pointer = controller.necessity_pointer(target)
                    state_path = Path(pointer["state_path"])
                    state_lock = locks.enter_context(controller.necessity_read_lock(state_path))
                    fcntl.flock(state_lock.fileno(), fcntl.LOCK_SH)
                    state = controller.read_state(state_path)
                    if state["execution_policy"]["digest"] != published["digest"]:
                        raise controller.StateError("publication policy differs from the current execution")
                    controller.necessity_operation(
                        SimpleNamespace(command="check", state=str(state_path),
                            run_id=state["run_id"], operation="completion", plan=None,
                            implementation_mode="parent_direct"),
                        state,
                    )
                    committed = controller.git_output(
                        target, "diff", "--binary", "--full-index", state["source_head"],
                        accepted_commit, "--", *controller.plan_write_scope(state),
                    )
                    if controller.digest(committed) != state["accepted_candidate_digest"]:
                        raise controller.StateError("publication commit differs from the accepted product")
                if (git_text(target, "rev-parse", "HEAD") != accepted_commit
                        or exact_ref_tip(target, record["branch_ref"]) != accepted_commit
                        or not worktree_is_clean(target)):
                    raise WorktreeError("task candidate changed before its source advance")
                # Leave the producer cwd before yielding; later retirement can
                # remove that directory. Both canonical locks remain held.
                yield
        except controller.StateError as exc:
            raise WorktreeError(f"canonical serial publication refused: {exc}") from exc
    finally:
        sys.dont_write_bytecode = previous_bytecode
        if previous_module is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous_module


def publish(args: argparse.Namespace) -> None:
    """Publish the accepted commit, then retire this exact task worktree.

    The transaction journals its intent first, so an interrupted run resumes
    from the exact same bound facts instead of replaying a merge. It never
    touches a dirty or drifted source checkout, and it never removes a task
    worktree that still holds work.
    """

    refuse_session_operation(args, "publication")
    repository = repository_root()
    allowed_root, record, paths = load_bound_record(repository, args, allow_resume_journal=True)
    with locked_file(paths["lock"]):
        record = read_task_record(paths)
        now = int(time.time())
        validate_lease(record["owner"], args.owner_id, now)
        target, tip = verify_record_context(repository, allowed_root, record)
        accepted_base = validate_accepted_base(
            repository,
            record["start_commit"],
            tip,
            getattr(args, "accepted_base_ref", None),
            getattr(args, "accepted_base_commit", None),
        )
        verify_history(
            repository, record["start_commit"], record["accepted_tip"], tip, accepted_base
        )
        source_ref = record["source_ref"]
        branch_ref = record["branch_ref"]
        branch_short = branch_ref.removeprefix("refs/heads/")
        accepted_commit = args.accepted_commit or tip
        if accepted_commit != tip:
            raise WorktreeError("the accepted commit must be the exact task branch tip")
        if accepted_commit == record["start_commit"]:
            raise WorktreeError("the task branch holds no commit to publish")
        retaining_transition = bool(args.retain_worktree)
        if retaining_transition:
            if not args.transition_journal:
                raise WorktreeError(
                    "--retain-worktree requires --transition-journal"
                )
        elif args.transition_journal:
            raise WorktreeError(
                "--transition-journal requires --retain-worktree"
            )
        if not worktree_is_clean(target) and not retaining_transition:
            raise WorktreeError(
                "task worktree is dirty; commit or resolve its work before publication"
            )
        checkout = source_checkout(repository, source_ref)
        source_tip = exact_ref_tip(repository, source_ref)
        if source_tip is None:
            raise WorktreeError(f"source ref {source_ref} is unavailable")
        journal_path = paths["publication"]
        resumed = None
        if journal_path.exists():
            resumed = read_publication_journal(journal_path)
            if resumed["accepted_commit"] != accepted_commit or (
                resumed["branch_ref"] != branch_ref
                or resumed["source_ref"] != source_ref
                or resumed["worktree_path"] != record["worktree_path"]
                or resumed["repository_identity"] != record["repository_identity"]
                or resumed.get("accepted_base") != accepted_base
            ):
                raise WorktreeError("an interrupted publication has different bound facts")
        if accepted_base is not None:
            validate_accepted_base(
                repository, record["start_commit"], tip,
                accepted_base["ref"], accepted_base["commit"],
            )
        if retaining_transition:
            validate_retained_replan_transition(
                target,
                record,
                Path(args.transition_journal),
                accepted_commit,
                resumed["source_tip_before"] if resumed is not None else source_tip,
            )
        published_already = is_ancestor(repository, accepted_commit, source_tip)
        if not published_already:
            if not is_ancestor(repository, source_tip, accepted_commit):
                raise WorktreeError(
                    f"{source_ref} moved to unrelated history; this publication is not a "
                    "fast-forward and the source state is preserved unchanged"
                )
            if not worktree_is_clean(checkout):
                raise WorktreeError(
                    "the source checkout has uncommitted or untracked changes; "
                    "its state is preserved unchanged"
                )
            if git_text(checkout, "rev-parse", "HEAD") != source_tip:
                raise WorktreeError("the source checkout drifted from its branch tip")
            with (nullcontext() if retaining_transition else canonical_serial_publication(
                    record, target, checkout, source_tip, accepted_commit)):
                if resumed is None:
                    atomic_write(
                        journal_path,
                        add_content_digest(
                            publication_journal(record, accepted_commit, source_tip, accepted_base)
                        ),
                    )
                if accepted_base is not None:
                    validate_accepted_base(
                        repository, record["start_commit"], tip,
                        accepted_base["ref"], accepted_base["commit"],
                    )
                git(checkout, "merge", "--ff-only", accepted_commit)
        observed = exact_ref_tip(repository, source_ref)
        if observed != accepted_commit and not (
            observed is not None and is_ancestor(repository, accepted_commit, observed)
        ):
            raise WorktreeError("the source ref does not contain the accepted commit")
        if git_text(checkout, "rev-parse", "HEAD") != observed:
            raise WorktreeError("the source checkout does not reflect the published commit")
        if retaining_transition:
            guard.release_unwritten_plan_id_reservations(checkout, target)
            updated = dict(record)
            updated["accepted_tip"] = accepted_commit
            updated["owner"] = {
                "id": args.owner_id,
                "lease_expires_at": now + 14_400,
            }
            atomic_write(paths["record"], add_content_digest(updated))
            journal_path.unlink(missing_ok=True)
            print(
                json.dumps(
                    {
                        "operation": "publish-transition",
                        "task": task_label(record["task"]),
                        "source_ref": source_ref,
                        "published_commit": accepted_commit,
                        "worktree_removed": False,
                        "branch_removed": False,
                    },
                    sort_keys=True,
                )
            )
            return
        relocated = relocate_evidence(
            target, checkout, PurePosixPath(record["worktree_path"]).name
        )
        retire_worktree(
            repository, target, branch_ref, branch_short, anchor=checkout, published=True
        )
        guard.release_unwritten_plan_id_reservations(checkout, target)
        journal_path.unlink(missing_ok=True)
        # `publish` is the one command that runs with a resume journal present,
        # so it is also the one that can leave a journal behind with no record
        # to explain it. Nothing then clears it, and the next task with this
        # identity refuses on bound facts that no longer describe anything.
        paths["journal"].unlink(missing_ok=True)
        paths["record"].unlink(missing_ok=True)
    print(
        json.dumps(
            {
                "operation": "publish",
                "task": task_label(record["task"]),
                "source_ref": source_ref,
                "published_commit": accepted_commit,
                "relocated_evidence": relocated,
                "worktree_removed": True,
                "branch_removed": True,
            },
            sort_keys=True,
        )
    )


def recover_stranded_record(
    repository: Path,
    allowed_root: Path,
    record: dict[str, Any],
    paths: dict[str, Path],
    *,
    stopped: bool,
) -> None:
    """Finish a retirement whose task worktree is already gone.

    Retirement is not atomic. A crash after `git worktree remove` and before the
    record is unlinked leaves a record that names a directory no longer there.
    Every other command resolves that directory first, so `publish`, `retire`,
    `prepare`, `resume` and `inspect` all refuse it, while the completion gate
    keeps reporting the task as outstanding. Without this path the repository
    reaches a state no supported command can clear, which no crash should be
    able to produce.

    This finishes exactly the interrupted retirement and nothing more: it prunes
    the stale registration, deletes the temporary branch only once its commits
    are reachable from the source ref or the caller has acknowledged their loss,
    and removes the record and its journals.
    """

    raw = Path(record["worktree_path"])
    if not raw.is_absolute() or Path(os.path.normpath(str(raw))) != raw:
        raise WorktreeError("recorded worktree path is not absolute and normalized")
    if not path_is_strict_descendant(raw, allowed_root):
        raise WorktreeError("recorded worktree path is outside the allowed root")
    if raw.exists() or raw.is_symlink():
        raise WorktreeError("the recorded task worktree still exists")

    branch_ref = record["branch_ref"]
    branch_short = branch_ref.removeprefix("refs/heads/")
    anchor = guard.primary_worktree(repository)
    tip = exact_ref_tip(repository, branch_ref)
    source_tip = exact_ref_tip(repository, record["source_ref"])
    published = tip is None or (
        source_tip is not None and is_ancestor(repository, tip, source_tip)
    )
    if not published and not stopped:
        raise WorktreeError(
            f"the task worktree is gone but {branch_ref} is not reachable from "
            f"{record['source_ref']}; publish those commits from a fresh checkout of "
            "that branch, or pass --stopped to discard them explicitly"
        )

    git(anchor, "worktree", "prune")
    if find_registered_worktree(parse_worktrees(anchor), raw) is not None:
        raise WorktreeError("task worktree registration remains after pruning")
    if exact_ref_tip(anchor, branch_ref) is not None:
        # Reachability, or the caller's explicit acknowledgement, is the fact
        # that justifies the delete. `-d` would instead measure merge status
        # against the anchor's own HEAD, which this recovery cannot assume.
        git(anchor, "branch", "-D", branch_short)
    if exact_ref_tip(anchor, branch_ref) is not None:
        raise WorktreeError("temporary task branch remains after deletion")
    guard.release_unwritten_plan_id_reservations(anchor, raw)
    paths["journal"].unlink(missing_ok=True)
    paths["publication"].unlink(missing_ok=True)
    paths["record"].unlink(missing_ok=True)


INTEGRATION_AUTHORIZATION_SCHEMA_VERSION = 1
INTEGRATION_AUTHORIZATION_KIND = "parallel_group_member_retirement"
INTEGRATION_AUTHORIZATION_KEYS = (
    "adapter_version",
    "repository_identity",
    "group_id",
    "plan_path",
    "member_worktree_path",
    "member_branch_ref",
    "member_head",
    "member_result_tree",
    "target_ref",
    "published_commit",
    "assembly_record_digest",
    "assembled_patch_digest",
    "handoff_record_digest",
)


def canonical_digest(value: Any) -> str:
    """Digest one record exactly as the parallel-plan adapter digests it."""

    import hashlib

    payload = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def load_integration_authorization(args: argparse.Namespace) -> dict[str, Any] | None:
    """Read one integration-authored member retirement authorization.

    A member session never retires its own worktree. Integration proves, with
    bytes it verified itself, that this exact member result already reached the
    group target, and only that proof reopens retirement for the member.
    """

    selected = getattr(args, "integration_authorization", None)
    if not selected:
        return None
    path = Path(selected).expanduser().absolute()
    if path.is_symlink() or not path.is_file():
        raise WorktreeError("integration authorization must be a private regular file")
    stat_result = path.stat()
    if stat_result.st_uid != os.getuid():
        raise WorktreeError("integration authorization belongs to another account")
    if stat_result.st_mode & 0o077:
        raise WorktreeError("integration authorization is group or world accessible")
    try:
        authorization = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise WorktreeError("integration authorization is not valid UTF-8 JSON") from exc
    if not isinstance(authorization, dict):
        raise WorktreeError("integration authorization must contain a JSON object")
    if authorization.get("schema_version") != INTEGRATION_AUTHORIZATION_SCHEMA_VERSION:
        raise WorktreeError("integration authorization must declare schema_version 1")
    if authorization.get("authorization_kind") != INTEGRATION_AUTHORIZATION_KIND:
        raise WorktreeError("integration authorization names another authorization kind")
    missing = [
        key for key in INTEGRATION_AUTHORIZATION_KEYS if key not in authorization
    ]
    if missing:
        raise WorktreeError(
            "integration authorization omits " + ", ".join(sorted(missing))
        )
    expected = canonical_digest(
        {
            key: value
            for key, value in authorization.items()
            if key != "authorization_digest"
        }
    )
    if expected != authorization.get("authorization_digest"):
        raise WorktreeError("integration authorization digest verification failed")
    return authorization


def verify_integration_authorization(
    repository: Path,
    args: argparse.Namespace,
    record: dict[str, Any],
    tip: str,
    authorization: dict[str, Any],
) -> None:
    group = guard.parallel_group_module()
    if group is None:
        raise WorktreeError(
            "integration authorization requires the installed parallel group authority"
        )
    try:
        enrolled = group.session_enrolment(repository, args.plan)
    except group.GroupError as exc:
        raise WorktreeError(str(exc)) from exc
    if enrolled is None:
        raise WorktreeError(
            "integration authorization applies only to a committed schema-2 member"
        )
    if authorization["group_id"] != enrolled["group_id"]:
        raise WorktreeError("integration authorization names another execution group")
    if authorization["plan_path"] != args.plan:
        raise WorktreeError("integration authorization names another member plan")
    if authorization["repository_identity"] != repository_identity(repository):
        raise WorktreeError("integration authorization names another repository or clone")
    if authorization["member_worktree_path"] != record["worktree_path"]:
        raise WorktreeError("integration authorization names another member worktree")
    if authorization["member_branch_ref"] != record["branch_ref"]:
        raise WorktreeError("integration authorization names another member branch")
    if authorization["member_head"] != tip:
        # The member worktree moved after integration verified it, so the
        # published descendant no longer describes everything this branch holds.
        raise WorktreeError(
            "the member worktree advanced after integration verified its result; "
            "retirement is refused and the work is preserved"
        )
    published_commit = authorization["published_commit"]
    if not authorization["member_result_tree"]:
        raise WorktreeError("integration authorization names no frozen member result")
    # The authorization is a file, and a self-digest names no author. The
    # parent-owned group state is the fact that decides: it records this
    # member's publication only for the authenticated integration session.
    try:
        state_path = group.session_state_path(repository, enrolled["group_id"])
        state = group.read_state(state_path)
        group.require_session_state(repository, state_path, state)
        member = group.require_member(state, args.plan)
    except group.GroupError as exc:
        raise WorktreeError(
            f"integration authorization has no live group publication: {exc}"
        ) from exc
    if not member["publication"]["published"]:
        raise WorktreeError(
            "the group authority records no publication for this member; the "
            "member worktree is preserved"
        )
    if member["publication"]["commit"] != published_commit:
        raise WorktreeError(
            "integration authorization names another published commit than the "
            "group authority recorded"
        )
    if member["handoff"] is None or (
        member["handoff"]["record_digest"] != authorization["handoff_record_digest"]
    ):
        raise WorktreeError(
            "integration authorization names another member handoff than the "
            "group authority published"
        )
    # The authorization names the tree that retirement will approve for
    # removal, so a self-selected tree would let a member freeze extra work
    # after publication and have it deleted. The recorded handoff patch digest
    # is the authority's own description of the published bytes, so the named
    # tree must reproduce exactly that diff against the admitted baseline.
    frozen = git(
        repository,
        "-c", "core.abbrev=40", "diff", "--binary", "--full-index", "--no-color",
        "--no-ext-diff", "--src-prefix=a/", "--dst-prefix=b/",
        member["base_commit"], authorization["member_result_tree"],
        check=False,
    )
    if frozen.returncode != 0 or digest_bytes(frozen.stdout) != (
        member["handoff"]["patch_digest"]
    ):
        raise WorktreeError(
            "integration authorization names another member result than the "
            "group authority published; the worktree is preserved"
        )
    recorded = any(
        event["event_type"] == "member_published"
        and event["detail"].get("plan_path") == args.plan
        and event["detail"].get("assembly_digest")
        == authorization["assembly_record_digest"]
        for event in state["events"]
    )
    if not recorded:
        raise WorktreeError(
            "integration authorization names another assembled result than the "
            "group authority published"
        )
    if exact_ref_tip(repository, authorization["target_ref"]) is None:
        raise WorktreeError("integration authorization names an unknown target ref")
    if not is_ancestor(repository, published_commit, authorization["target_ref"]):
        raise WorktreeError(
            "the authorized publication is not reachable from the group target; "
            "the member worktree is preserved"
        )
    # A handoff records the binding as stopped the moment it proves the session
    # process live, so the recorded state alone says nothing about now. Forced
    # removal destroys whatever that process still holds open, so retirement
    # requires the exact recorded incarnation to be gone.
    binding = member["session_binding"]
    if binding is None:
        raise WorktreeError(
            "the group authority records no member session for this worktree; "
            "the worktree is preserved"
        )
    try:
        exited = group.session_process_has_exited(binding["process_identity"])
    except group.GroupError as exc:
        raise WorktreeError(
            f"the member session process cannot be verified: {exc}"
        ) from exc
    if not exited:
        raise WorktreeError(
            "the member session process is still running; stop it before "
            "retirement and the worktree is preserved"
        )


def retire(args: argparse.Namespace) -> None:
    authorization = load_integration_authorization(args)
    if authorization is None:
        refuse_session_operation(args, "retirement")
    """Retire a task worktree the current transaction did not publish.

    Retirement outside a successful publication stays explicit. A stopped
    task keeps its recoverable state unless its owner acknowledges the loss.
    """

    repository = repository_root()
    # A stranded record may also carry a leftover resume journal, and both are
    # ordinary interruptions. Refusing on the journal before the stranded case
    # is even considered would keep the exact lockout this recovery exists to
    # clear, so the journal is admitted here and re-refused below for every
    # task whose worktree is still present.
    allowed_root, record, paths = load_bound_record(
        repository, args, allow_resume_journal=True
    )
    with locked_file(paths["lock"]):
        record = read_task_record(paths)
        if authorization is None:
            validate_lease(record["owner"], args.owner_id, int(time.time()))
        # An integration-authorized retirement replaces the owner lease with
        # verified publication evidence: the member session owns this worktree
        # and never releases it, so the authorization is the only fact that may
        # remove it.
        if record["repository_identity"] != repository_identity(repository):
            raise WorktreeError("ownership record belongs to another repository or clone")
        if record["allowed_root"] != str(allowed_root):
            raise WorktreeError("ownership record allowed root changed or mismatched")
        stranded = not Path(record["worktree_path"]).exists()
        if not stranded and paths["journal"].exists():
            raise WorktreeError("managed worktree has an interrupted resume journal")
        if stranded:
            recover_stranded_record(
                repository, allowed_root, record, paths, stopped=args.stopped
            )
            print(
                json.dumps(
                    {
                        "operation": "retire",
                        "task": task_label(record["task"]),
                        "recovered": True,
                        "relocated_evidence": [],
                    },
                    sort_keys=True,
                )
            )
            return
        target, tip = verify_record_context(repository, allowed_root, record)
        branch_ref = record["branch_ref"]
        branch_short = branch_ref.removeprefix("refs/heads/")
        if authorization is not None:
            verify_integration_authorization(
                repository, args, record, tip, authorization
            )
            published = True
        else:
            source_tip = exact_ref_tip(repository, record["source_ref"])
            published = source_tip is not None and is_ancestor(repository, tip, source_tip)
        if not published and not args.stopped:
            raise WorktreeError(
                f"{branch_ref} is not reachable from {record['source_ref']}; publish it "
                "first, or pass --stopped to retire unpublished work explicitly"
            )
        if not published:
            if tip != record["start_commit"]:
                raise WorktreeError(
                    "a stopped task with unpublished commits keeps its recoverable "
                    "state; remove it with the explicit retirement workflow instead"
                )
            if not worktree_is_clean(target):
                raise WorktreeError("stopped task worktree still holds uncommitted work")
        checkout = source_checkout(repository, record["source_ref"])
        relocated = relocate_evidence(
            target, checkout, PurePosixPath(record["worktree_path"]).name
        )
        retire_worktree(
            repository,
            target,
            branch_ref,
            branch_short,
            frozen_result_tree=(
                authorization["member_result_tree"] if authorization else None
            ),
        )
        guard.release_unwritten_plan_id_reservations(checkout, target)
        paths["journal"].unlink(missing_ok=True)
        paths["publication"].unlink(missing_ok=True)
        paths["record"].unlink(missing_ok=True)
    print(
        json.dumps(
            {
                "operation": "retire",
                "task": task_label(record["task"]),
                "published": published,
                "relocated_evidence": relocated,
            },
            sort_keys=True,
        )
    )


def add_task_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("plan", nargs="?")
    parser.add_argument("--direct-task")
    parser.add_argument("--allowed-root")


def add_owner_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--owner-id", required=True)
    parser.add_argument("--lease-seconds", type=int, default=14_400)


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser()
    sub = root.add_subparsers(dest="command", required=True)

    create_parser = sub.add_parser("create")
    add_task_arguments(create_parser)
    add_owner_arguments(create_parser)
    create_parser.add_argument("--purpose")
    create_parser.add_argument("--source-ref")
    create_parser.add_argument("--worktree", required=True)
    create_parser.add_argument("--branch", required=True)
    create_parser.set_defaults(handler=create)

    prepare_parser = sub.add_parser("prepare")
    add_task_arguments(prepare_parser)
    prepare_parser.add_argument("--owner-id", default="parent")
    prepare_parser.add_argument("--lease-seconds", type=int, default=14_400)
    prepare_parser.add_argument("--purpose")
    prepare_parser.add_argument("--source-ref")
    prepare_parser.add_argument("--worktree")
    prepare_parser.add_argument("--branch")
    prepare_parser.add_argument("--session-id")
    prepare_parser.add_argument("--session-pid", type=int)
    prepare_parser.set_defaults(handler=prepare)

    inspect_parser = sub.add_parser("inspect")
    add_task_arguments(inspect_parser)
    inspect_parser.set_defaults(handler=inspect_record)

    resume_parser = sub.add_parser("resume")
    add_task_arguments(resume_parser)
    add_owner_arguments(resume_parser)
    resume_parser.add_argument("--session-id")
    resume_parser.add_argument("--session-pid", type=int)
    resume_parser.set_defaults(handler=resume)

    publish_parser = sub.add_parser("publish")
    add_task_arguments(publish_parser)
    publish_parser.add_argument("--owner-id", default="parent")
    publish_parser.add_argument("--accepted-commit")
    publish_parser.add_argument("--retain-worktree", action="store_true")
    publish_parser.add_argument("--transition-journal")
    publish_parser.set_defaults(handler=publish)
    for command_parser in (prepare_parser, inspect_parser, resume_parser, publish_parser):
        command_parser.add_argument(
            "--accepted-base-ref",
            help="Direct refs/remotes/origin/ branch already accepted by the parent; paired with --accepted-base-commit",
        )
        command_parser.add_argument(
            "--accepted-base-commit",
            help="Full parent-accepted base commit; existing ungrouped serial tasks only",
        )

    retire_parser = sub.add_parser("retire")
    add_task_arguments(retire_parser)
    retire_parser.add_argument("--owner-id", default="parent")
    retire_parser.add_argument("--stopped", action="store_true")
    retire_parser.add_argument("--integration-authorization")
    retire_parser.set_defaults(handler=retire)
    return root


def validate_arguments(args: argparse.Namespace) -> None:
    if getattr(args, "owner_id", None) is not None and OWNER_RE.fullmatch(args.owner_id) is None:
        raise WorktreeError("owner id is invalid")
    if hasattr(args, "lease_seconds") and not 60 <= args.lease_seconds <= MAX_LEASE_SECONDS:
        raise WorktreeError(f"lease seconds must be between 60 and {MAX_LEASE_SECONDS}")
    base_ref = getattr(args, "accepted_base_ref", None)
    base_commit = getattr(args, "accepted_base_commit", None)
    if base_ref is None and base_commit is None:
        return
    if base_ref is None or base_commit is None:
        raise WorktreeError("--accepted-base-ref and --accepted-base-commit must be paired")
    if (
        getattr(args, "session_id", None) is not None
        or getattr(args, "session_pid", None) is not None
        or getattr(args, "retain_worktree", False)
        or getattr(args, "transition_journal", None) is not None
    ):
        raise WorktreeError("accepted base is closed for session and retained transitions")
    if getattr(args, "plan", None) is not None:
        group = guard.parallel_group_module()
        if group is not None:
            try:
                enrolled = group.enrolled_member(repository_root(), args.plan)
            except group.GroupError as exc:
                raise WorktreeError(str(exc)) from exc
            if enrolled is not None:
                raise WorktreeError("accepted base is closed for grouped task members")


def main() -> int:
    args = parser().parse_args()
    try:
        validate_arguments(args)
        args.handler(args)
    except (OSError, UnicodeError, WorktreeError) as exc:
        print(f"manage plan worktrees failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
