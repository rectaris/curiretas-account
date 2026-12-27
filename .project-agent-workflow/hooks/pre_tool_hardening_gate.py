#!/usr/bin/env python3
"""Deterministic pre-tool gate for risky agent commands."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path


for script_dir in (
    Path(__file__).resolve().parents[1] / "scripts",
    Path(__file__).resolve().parents[2] / "scripts",
):
    if script_dir.is_dir():
        sys.path.insert(0, str(script_dir))
        break
import security_rules
import tool_command_context

RULES = (
    (re.compile(r"^\s*git\s+reset\s+--hard\b"), "hard reset discards work"),
    (re.compile(r"^\s*git\s+clean\b.*\s-f"), "git clean can delete untracked files"),
    (re.compile(r"^\s*git\s+push\b.*\s(--force|-f)(\s|$)"), "force push rewrites history"),
    (security_rules.SUDO_COMMAND, "privilege escalation is not autonomous work"),
    (security_rules.REMOTE_SCRIPT_PIPE, "remote script piped to shell"),
    (re.compile(r"\b(cat|less|more|head|tail|grep|rg|awk|sed)\b.*(\.env|id_rsa|id_ed25519|\.pem|\.key)", re.I), "secret-bearing file read"),
)

# Credential variable names this repository's service policy declares. The
# policy sits at a fixed place inside the repository that installed this hook,
# so the names do not depend on the directory a command happens to run in.
DECLARED_CREDENTIAL_NAMES = security_rules.DeclaredCredentialNames(
    Path(__file__).resolve().parents[2]
)

# Commands whose first repository effect is a write. The authoritative
# fail-closed surfaces are the lifecycle commands and the pre-commit hook; this
# gate reports the required worktree action before the effect happens rather
# than trying to classify every possible shell string.
WRITE_COMMANDS = (
    re.compile(r"^\s*git\s+(?:-[cC]\s+\S+\s+)*(?:commit|merge|rebase|cherry-pick|revert|am|apply|stash|update-ref|mv|rm|restore|switch|checkout)\b"),
    re.compile(r"^\s*git\s+(?:-[cC]\s+\S+\s+)*add\b"),
    re.compile(r"^\s*git\s+(?:-[cC]\s+\S+\s+)*(?:branch|tag)\s+(?!-{0,2}(?:l|list|show-current|contains)\b)"),
    re.compile(r"\b(?:create|complete|finalize|shelve|promote)-plan\.(?:sh|py)\b"),
    re.compile(r"\brestructure-plan\.py\b"),
    re.compile(r"\bplan_authoring\.py\s+write\b"),
)


class GuardUnavailable(RuntimeError):
    """A shipped task-worktree guard could not be loaded."""


GUARDS: dict = {}


def guard_module(cwd: Path):
    """Load the task-worktree guard of the repository that owns `cwd`.

    The guard is loaded for the directory the write actually runs in, so a
    command aimed at a governed repository is judged by that repository's guard
    rather than by whichever repository the hook process happens to sit in.
    Returns None when that directory belongs to no repository, or to one that
    ships no guard.
    """

    import importlib.util

    try:
        root = Path(
            subprocess.run(
                ["git", "rev-parse", "--show-toplevel"],
                cwd=cwd,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=True,
            ).stdout.strip()
        )
    except Exception:
        return None
    if root in GUARDS:
        return GUARDS[root]
    for candidate in (
        ".project-agent-workflow/scripts/worktree_guard.py",
        "scripts/project_workflow/worktree_guard.py",
    ):
        path = root / candidate
        if not path.is_file():
            continue
        # The guard is shipped here, so a load failure is a broken boundary
        # rather than an ungoverned repository. Raise it to the caller, which
        # blocks, instead of reporting the same None as "ships no guard".
        spec = importlib.util.spec_from_file_location("worktree_guard", path)
        if spec is None or spec.loader is None:
            raise GuardUnavailable(f"{candidate} could not be loaded")
        module = importlib.util.module_from_spec(spec)
        sys.modules[f"worktree_guard_{abs(hash(root))}"] = module
        spec.loader.exec_module(module)
        GUARDS[root] = module
        return module
    GUARDS[root] = None
    return None


def _file_edit_guard_module(cwd: Path):
    """Verify adopted serial edit startup before loading target callbacks."""
    import hashlib
    import os
    import pwd
    import stat
    from contextlib import chdir
    from types import ModuleType

    environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    environment.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
                       GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")

    def query(directory, *arguments, required=True):
        result = subprocess.run(
            ["git", "--no-replace-objects", "-c", "core.fsmonitor=false", "-c",
             "core.hooksPath=" + os.devnull, "-C", str(directory), *arguments],
            env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        if required and result.returncode:
            raise GuardUnavailable("published file-edit startup Git query failed: " + arguments[0])
        return result

    resolved = query(cwd, "rev-parse", "--show-toplevel", required=False)
    if resolved.returncode:
        return guard_module(cwd)
    root = Path(resolved.stdout.decode("utf-8").strip()).resolve()
    common = Path(query(root, "rev-parse", "--path-format=absolute", "--git-common-dir")
                  .stdout.decode("utf-8").strip()).resolve()
    directory = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".local/state/project-agent-workflow/parent-worktrees"
    records = []
    if directory.exists() or directory.is_symlink():
        if directory.resolve() != directory or not directory.is_dir():
            raise GuardUnavailable("parent custody directory is not canonical")
        metadata = directory.stat()
        if metadata.st_uid != os.getuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
            raise GuardUnavailable("parent custody directory is not private and owned")
        entries = sorted(path for path in directory.iterdir()
                         if path.name.endswith(".json") and not path.name.endswith(".journal.json"))
        if len(entries) > 512:
            raise GuardUnavailable("parent custody live record bound exceeded")
        for path in entries:
            try:
                descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(descriptor, "rb") as stream:
                    before = os.fstat(stream.fileno())
                    if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                            or before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != 0o600
                            or before.st_size > 65536):
                        continue
                    raw = stream.read(65537)
                    after = os.fstat(stream.fileno())
            except OSError:
                continue
            duplicate = False

            def pairs(values):
                nonlocal duplicate
                result = {}
                for key, value in values:
                    if key in result:
                        duplicate = True
                    result[key] = value
                return result

            try:
                record = json.loads(raw, object_pairs_hook=pairs)
            except (ValueError, UnicodeError):
                continue
            if not isinstance(record, dict) or record.get("worktree_path") != str(root):
                continue
            fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_size", "st_mtime_ns", "st_ctime_ns")
            stamp = tuple(getattr(before, field) for field in fields)
            current = path.stat(follow_symlinks=False)
            unsigned = {key: value for key, value in record.items() if key != "content_digest"}
            canonical = json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
            identity, task = record.get("repository_identity"), record.get("task")
            source_ref = record.get("source_ref")
            if (duplicate or len(raw) != before.st_size or len(raw) > 65536
                    or stamp != tuple(getattr(after, field) for field in fields)
                    or stamp != tuple(getattr(current, field) for field in fields)
                    or record.get("schema_version") != 2
                    or record.get("content_digest") != "sha256:" + hashlib.sha256(canonical).hexdigest()
                    or not isinstance(identity, dict) or identity.get("common_git_dir") != str(common)
                    or identity.get("common_git_dir_device") != common.stat().st_dev
                    or identity.get("common_git_dir_inode") != common.stat().st_ino
                    or not isinstance(task, dict) or task.get("kind") not in {"plan", "direct"}
                    or not isinstance(source_ref, str) or not source_ref.startswith("refs/heads/")
                    or query(root, "check-ref-format", source_ref, required=False).returncode):
                raise GuardUnavailable("exact-root parent custody is malformed or wrong-bound")
            records.append((path, record))
    if len(records) > 1:
        raise GuardUnavailable("exact-root parent custody is ambiguous")
    if not records or records[0][1]["task"]["kind"] != "plan":
        return guard_module(cwd)
    record_path, record = records[0]
    source = query(root, "rev-parse", "--verify", record["source_ref"] + "^{commit}").stdout.decode().strip()

    def object_bytes(commit, relative, *, optional=False):
        rows = [row for row in query(root, "ls-tree", "-z", commit, "--", relative).stdout.split(b"\0") if row]
        if not rows and optional:
            return None
        if (len(rows) != 1 or rows[0].split(b" ", 1)[0] not in {b"100644", b"100755"}
                or rows[0].split(b"\t", 1)[-1] != relative.encode()):
            raise GuardUnavailable("published file-edit startup dependency is not a regular exact Git file")
        return query(root, "show", commit + ":" + relative).stdout

    def module_from(commit, path, name):
        raw = object_bytes(commit, path)
        module = ModuleType(name)
        module.__file__ = str(root / path)
        sys.modules[name] = module
        with chdir(root):
            exec(compile(raw, module.__file__, "exec"), module.__dict__)
        return module

    policy_raw = object_bytes(source, "docs/agent/delegation-policy.json", optional=True)
    policy = json.loads(policy_raw) if policy_raw is not None else {}
    if not isinstance(policy, dict):
        raise GuardUnavailable("published file-edit startup policy is not an object")
    if policy.get("policy_version") in {"necessity-1", "necessity-2"} and "controller_adoption_commit" not in policy:
        raise GuardUnavailable("published prospective startup policy omits controller adoption")
    pin = policy.get("controller_adoption_commit")
    if pin is None:
        return guard_module(cwd)
    if not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{40}", pin) is None:
        raise GuardUnavailable("published file-edit startup pin is not an exact existing commit")
    candidates = (".project-agent-workflow/scripts/worktree_guard.py", "scripts/project_workflow/worktree_guard.py")
    relative = next((candidate for candidate in candidates
                     if object_bytes(source, candidate, optional=True) is not None), None)
    if relative is None:
        raise GuardUnavailable("adopted file edit has no published guard")

    # Resolve published enrollment before loading any target guard callback.
    # Its existing validator and startup dependencies must remain published;
    # live-session, writing and worktree authority stay with the group guard.
    group_labels = [label.decode("utf-8") for label in query(
        root, "ls-tree", "-z", "-r", "--name-only", source, "--",
        "docs/plan/execution-groups").stdout.split(b"\0") if label]
    if group_labels:
        group_relative = next((candidate for candidate in (
            ".project-agent-workflow/scripts/parallel-plan-state.py", "scripts/parallel-plan-state.py",
        ) if object_bytes(source, candidate, optional=True) is not None), None)
        if group_relative is None:
            raise GuardUnavailable("published group startup authority is missing")
        group_authority = module_from(source, group_relative,
                                      "file_edit_startup_group_" + str(abs(hash(root))))
        selected_group = None
        for label in group_labels:
            if group_authority.GROUP_PATH_RE.fullmatch(label) is None:
                raise GuardUnavailable("published group startup description path is invalid")
            raw = object_bytes(source, label)
            if len(raw) > group_authority.MAX_BYTES:
                raise GuardUnavailable("published group startup description exceeds its existing bound")
            try:
                description = group_authority.validate_group_description(
                    json.loads(raw), description_bytes=raw, label=label)
            except (ValueError, TypeError, group_authority.GroupError) as error:
                raise GuardUnavailable("published group startup description is invalid") from error
            for member in description["members"]:
                if member["plan_path"] != record["task"]["identity"]["path"]:
                    continue
                if selected_group or member["plan_digest"] != record["task"]["identity"]["digest"]:
                    raise GuardUnavailable("published group startup membership is ambiguous or wrong-bound")
                selected_group = (label, raw, description)
        if selected_group:
            label, raw, description = selected_group
            if description["target_ref"] != record["source_ref"]:
                raise GuardUnavailable("published group startup target differs from custody")
            try:
                for dependency in (
                    relative, group_relative,
                    str(Path(group_relative).with_name("plan_validation_commands.py")),
                    str(Path(group_relative).with_name("manage-task-worktrees.py")),
                ):
                    expected = object_bytes(source, dependency)
                    actual = group_authority.read_bounded_bytes(
                        root / dependency, "published group startup dependency", len(expected))
                    entry = query(root, "ls-tree", source, "--", dependency).stdout.split()
                    mode = (root / dependency).stat(follow_symlinks=False).st_mode
                    if actual != expected or bool(mode & 0o111) != (entry[0] == b"100755"):
                        raise GuardUnavailable("published group startup dependency changed: " + dependency)
                group_authority.sanitized_git_environment = lambda: dict(environment)
                parser = module_from(
                    source, str(Path(group_relative).with_name("plan_validation_commands.py")),
                    "file_edit_startup_group_commands_" + str(abs(hash(root))))
                group_authority.validation_command_parser = lambda: parser
                groups = group_authority.load_group_descriptions(root)
                if label not in groups or groups[label]["description_digest"] != group_authority.digest(raw):
                    raise GuardUnavailable("published group startup definition differs from resolved enrollment")
                member = groups[label]["members"].get(record["task"]["identity"]["path"])
                if member is None or member["published"]:
                    raise GuardUnavailable("published group startup member is not live")
            except (OSError, group_authority.GroupError) as error:
                raise GuardUnavailable("published group startup enrollment is invalid") from error
            return guard_module(cwd)

    suffix = str(abs(hash(root)))
    # The necessity core moved out of the plan controller in stage D-2.
    # Adoption pins recorded before the move name a commit whose tree has
    # only the combined controller, so resolve whichever file the pinned
    # tree actually publishes, preferring the extracted core.
    controller_relative = next((candidate for candidate in (
        ".project-agent-workflow/scripts/execution-state-core.py"
        if relative.startswith(".project-agent-workflow/") else "scripts/execution-state-core.py",
        ".project-agent-workflow/scripts/plan-execution-state.py"
        if relative.startswith(".project-agent-workflow/") else "scripts/plan-execution-state.py",
    ) if object_bytes(pin, candidate, optional=True) is not None), None)
    if controller_relative is None:
        raise GuardUnavailable("published file-edit startup controller is missing")
    controller = module_from(pin, controller_relative, "file_edit_startup_controller_" + suffix)
    with chdir(root):
        published = controller.necessity_policy("docs/agent/delegation-policy.json", source, adopted=True)
        controller.necessity_verify_control(published)
    module = module_from(pin, relative, "file_edit_startup_guard_" + suffix)
    binding = module.find_binding(root)
    if binding is None or binding.record_path != record_path or binding.record != record:
        raise GuardUnavailable("published guard does not reproduce exact file-edit startup custody")
    return module


def recognized_writes(command: str) -> list[tuple[str, ...]] | None:
    """Return the `-C` directories of each recognized write in this command.

    An empty list means the command was read and writes nothing, so a lifecycle
    file name that is only read or counted no longer looks like a write. A
    command the interpreter cannot read falls back to the previous patterns,
    which classify text rather than invocations and therefore stay
    conservative.
    """

    try:
        return [write.directories for write in tool_command_context.repository_writes(command)]
    except tool_command_context.Unparsed:
        return [()] if any(pattern.search(command) for pattern in WRITE_COMMANDS) else []


def worktree_refusal(
    command: str,
    workdir: str | None,
    context_error: str | None,
    context_candidates: tuple[str, ...] = (),
    session_id: str | None = None,
) -> str | None:
    """Report why this write must move into a task worktree, if it must.

    A repository that ships no guard keeps its previous behavior. A shipped
    guard that refuses or fails blocks the write, so a broken boundary never
    silently allows one. Directory context that the payload contradicts or
    malforms blocks a governed write too, because the alternative would be to
    judge the write against a directory it does not run in. A rejected context
    is therefore checked against every directory the payload named, not against
    the hook's own process directory alone.
    """

    directories = recognized_writes(command)
    if not directories:
        return None
    base = Path.cwd()
    try:
        if context_error is not None:
            for value in (base, *context_candidates):
                candidate = Path(value)
                if not candidate.is_dir():
                    return context_error
                guard = guard_module(candidate)
                if guard is None:
                    continue
                try:
                    refusal = guard.require_task_worktree(
                        cwd=candidate, action="this repository write"
                    )
                except Exception:
                    # A guard that refuses this directory settles the question:
                    # the rejected context governs a write and must be reported.
                    return context_error
                if refusal is not None:
                    return context_error
            return None
        for entry in directories:
            cwd = tool_command_context.effective_directory(base, workdir, entry)
            guard = guard_module(cwd)
            if guard is None:
                continue
            guard.require_task_worktree(
                cwd=cwd, action="this repository write", session_id=session_id,
            )
    except Exception as error:
        return f"{error}"
    return None


def load_payload() -> dict:
    try:
        raw = sys.stdin.read()
        return json.loads(raw) if raw.strip() else {}
    except Exception:
        return {}


def candidate_commands(payload: dict) -> list[str]:
    out: list[str] = []
    for key in ("command", "cmd", "input"):
        value = payload.get(key)
        if isinstance(value, str):
            out.append(value)
    for container_key in ("arguments", "tool_input"):
        args = payload.get(container_key)
        if not isinstance(args, dict):
            continue
        for key in ("command", "cmd", "shell_command"):
            value = args.get(key)
            if isinstance(value, str):
                out.append(value)
    return out


FILE_EDIT_TOOLS = {
    "apply_patch", "write", "edit", "multiedit", "create_file",
    "insert_edit_into_file", "replace_string_in_file", "str_replace_editor",
    "multi_replace_string_in_file",
}


# Envelope keys that can carry an edit's own targets at the top level, next to
# a nested `arguments`/`tool_input` section rather than instead of one.
FILE_EDIT_ENVELOPE_KEYS = (
    "patch", "input", "file_path", "filePath", "path", "replacements",
)


def file_edit_targets(tool: str, payload: dict) -> list[str]:
    """Return every path this edit can touch, refusing an ambiguous envelope.

    A runtime may carry the edit nested under `arguments` or `tool_input`, or
    directly on the payload. Deriving from one section alone would let an
    envelope that carries both hide a second target behind an innocuous one, so
    every section that carries an edit-bearing key is derived independently and
    the derived targets must agree.
    """

    nested = [payload[key] for key in ("arguments", "tool_input") if key in payload]
    if nested and any(value != nested[0] for value in nested[1:]):
        raise ValueError("file edit arguments contradict each other")
    containers = list(nested)
    if any(key in payload for key in FILE_EDIT_ENVELOPE_KEYS):
        containers.append(payload)
    if not containers:
        containers = [payload]
    derived = [file_edit_container_targets(tool, container) for container in containers]
    if any(targets != derived[0] for targets in derived[1:]):
        raise ValueError("file edit arguments contradict each other")
    return derived[0]


def file_edit_container_targets(tool: str, arguments) -> list[str]:
    if tool == "apply_patch":
        patches = [arguments] if isinstance(arguments, str) else [
            arguments[key] for key in ("patch", "input") if key in arguments
        ] if isinstance(arguments, dict) else []
        if not patches or any(patch != patches[0] for patch in patches[1:]):
            raise ValueError("file edit requires one unambiguous patch")
        patch = patches[0]
        if not isinstance(patch, str):
            raise ValueError("file edit patch must be text")
        lines = patch.strip().splitlines()
        if len(lines) < 3 or lines[0] != "*** Begin Patch" or lines[-1] != "*** End Patch":
            raise ValueError("file edit requires a supported complete patch")
        targets = []
        can_move = False
        for line in lines[1:-1]:
            header = next((
                prefix for prefix in (
                    "*** Add File: ", "*** Update File: ", "*** Delete File: ",
                    "*** Move to: ",
                ) if line.startswith(prefix)
            ), None)
            if header is not None:
                if header == "*** Move to: " and not can_move:
                    raise ValueError("patch move has no unambiguous update source")
                targets.append(line[len(header):])
                can_move = header == "*** Update File: "
            else:
                can_move = False
                if line.startswith("*** ") and line != "*** End of File":
                    raise ValueError("file edit patch contains an unsupported header")
    else:
        if not isinstance(arguments, dict):
            raise ValueError("file edit arguments must be an object")
        if tool == "str_replace_editor" and arguments.get("command") == "view":
            return []
        entries = (
            arguments.get("replacements")
            if tool == "multi_replace_string_in_file" else [arguments]
        )
        if not isinstance(entries, list) or not entries:
            raise ValueError("file edit requires explicit target entries")
        targets = []
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError("file edit target entry must be an object")
            paths = [entry[key] for key in ("file_path", "filePath", "path") if key in entry]
            if not paths or any(path != paths[0] for path in paths[1:]):
                raise ValueError("file edit requires one unambiguous path per target")
            targets.append(paths[0])
    if not targets or any(
        not isinstance(target, str) or not target.strip() or "\0" in target
        for target in targets
    ):
        raise ValueError("file edit targets must be nonblank paths")
    return targets


def file_edit_refusal(
    tool: str, payload: dict, workdir: str | None,
    context_error: str | None, session_id: str | None,
) -> str | None:
    if tool not in FILE_EDIT_TOOLS:
        return None
    try:
        targets = file_edit_targets(tool, payload)
        if not targets:
            return None
        if context_error is not None:
            return context_error
        base = tool_command_context.effective_directory(Path.cwd(), workdir, ())
        directories: set[Path] = set()
        for raw in targets:
            target = Path(raw)
            if not target.is_absolute():
                target = base / target
            # A tool may replace a symlink or follow it; guard both locations.
            for candidate in (target, target.resolve()):
                directory = candidate.parent
                while not directory.exists():
                    directory = directory.parent
                if not directory.is_dir():
                    raise ValueError("file edit target has a non-directory ancestor")
                directories.add(directory)
        for directory in sorted(directories):
            guard = _file_edit_guard_module(directory)
            if guard is not None:
                guard.require_task_worktree(
                    cwd=directory, action="this file edit", session_id=session_id,
                )
    except (ValueError, OSError, RuntimeError, ImportError, SyntaxError,
            AttributeError, TypeError, KeyError) as error:
        return f"file edit guard failed: {error}"
    return None


def main() -> int:
    payload = load_payload()
    commands = candidate_commands(payload)
    session_id = payload.get("session_id")
    if not isinstance(session_id, str):
        session_id = None
    for command in commands:
        for pattern, reason in RULES:
            if pattern.search(command):
                json.dump({"decision": "block", "reason": reason}, sys.stdout)
                sys.stdout.write("\n")
                return 0
        reason = security_rules.credential_display_refusal(
            command, DECLARED_CREDENTIAL_NAMES
        )
        if reason is not None:
            json.dump({"decision": "block", "reason": reason}, sys.stdout)
            sys.stdout.write("\n")
            return 0
    try:
        workdir = tool_command_context.payload_workdir(payload)
        context_error = None
        context_candidates: tuple[str, ...] = ()
    except tool_command_context.ContextError as error:
        workdir, context_error = None, f"{error}"
        context_candidates = error.candidates
    tool = str(payload.get("tool_name") or payload.get("tool") or "").split(".")[-1].lower()
    reason = file_edit_refusal(tool, payload, workdir, context_error, session_id)
    if reason is not None:
        json.dump({"decision": "block", "reason": reason}, sys.stdout)
        sys.stdout.write("\n")
        return 0
    for command in commands:
        reason = worktree_refusal(
            command, workdir, context_error, context_candidates, session_id,
        )
        if reason is not None:
            json.dump({"decision": "block", "reason": reason}, sys.stdout)
            sys.stdout.write("\n")
            return 0
    json.dump({}, sys.stdout)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
