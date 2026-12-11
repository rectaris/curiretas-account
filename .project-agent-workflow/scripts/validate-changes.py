#!/usr/bin/env python3
"""Select and run generic validation commands from changed files."""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import ModuleType

import plan_validation_commands


ROOT = Path.cwd()
OUTPUT_LIMIT = 4000
EXCLUDED_CHANGE_PREFIXES = (".project-agent-workflow-migration/",)


def _run_validation_command(command: list[str], *, capture_output=False, env=None):
    policy = ["python3", ".project-agent-workflow/scripts/check-external-service-policy.py", "check"]
    if command != policy:
        options = {"text": True, "stdout": subprocess.PIPE, "stderr": subprocess.PIPE} if capture_output else {}
        return subprocess.run(command, cwd=ROOT, env=env, check=False, **options)
    effective = [sys.executable, "-I", "-S", "-B", *command[1:]]
    try:
        path = Path(__file__).resolve().with_name("process_runtime.py")
        if path.is_symlink() or not path.is_file():
            raise OSError("required local process support is unavailable")
        with path.open("rb") as stream:
            source = stream.read(2 * 1024 * 1024 + 1)
        if len(source) > 2 * 1024 * 1024:
            raise OSError("local process support exceeds its resource bound")
        processes = ModuleType(__name__ + "_local_processes")
        processes.__file__ = str(path)
        sys.modules[processes.__name__] = processes
        exec(compile(source, str(path), "exec"), processes.__dict__)
        result = processes.capture(effective, cwd=ROOT, env=processes.local_environment())
        code = result.returncode
        stdout = result.stdout.decode("utf-8")
        stderr = (result.stderr or b"").decode("utf-8")
    except (OSError, RuntimeError) as error:
        code, stdout, stderr = 1, "", f"Selected local policy check unavailable: {error}\n"
    if not capture_output:
        sys.stdout.write(stdout)
        sys.stderr.write(stderr)
        return subprocess.CompletedProcess(effective, code)
    return subprocess.CompletedProcess(effective, code, stdout, stderr)


class GitQueryError(RuntimeError):
    """A Git command needed to determine changed files failed."""


def git(args: list[str]) -> list[str]:
    # In its default line output Git C-quotes any path holding a quote, a
    # backslash, or a non-ASCII byte, and the quoted text is not the path. Such
    # a name would fail the suffix test and leave the selection silently, which
    # is the same failure as emitting a check that never runs. The
    # NUL-separated form carries the path itself, and it also keeps a name
    # whose own characters include surrounding whitespace intact.
    result = subprocess.run(
        ["git", *args, "-z"],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if result.returncode != 0:
        raise GitQueryError(f"Git query failed ({result.returncode}): {shlex.join(['git', *args])}")
    return [entry for entry in result.stdout.split("\0") if entry]


def changed_files(mode: str) -> tuple[list[str], str]:
    staged = filter_changed_files(git(["diff", "--cached", "--name-only"]))
    if mode == "staged":
        return staged, "staged"
    if mode == "auto" and staged:
        return staged, "staged"
    paths = set(staged)
    paths.update(git(["diff", "--name-only"]))
    paths.update(git(["ls-files", "--others", "--exclude-standard"]))
    return filter_changed_files(paths), "all"


def filter_changed_files(paths: list[str] | set[str]) -> list[str]:
    return sorted(
        path
        for path in paths
        if not any(path.startswith(prefix) for prefix in EXCLUDED_CHANGE_PREFIXES)
    )


def inside_repository(path: str) -> bool:
    root = ROOT.resolve()
    try:
        resolved = (ROOT / path).resolve()
    except OSError:
        return False
    return resolved == root or root in resolved.parents


SKIPPED_OUTSIDE_REPOSITORY: list[str] = []


def existing(path: str) -> bool:
    # Lexical containment cannot see a symlink, so a changed path may name a
    # file that resolves outside this repository. A check is only meaningful on
    # a file this repository owns, so resolution decides membership here.
    if not (ROOT / path).exists():
        return False
    if inside_repository(path):
        return True
    # Every caller of this helper drops the check it was gating, so a silent
    # drop would turn a check that used to run into a run that reports success.
    # The path is reported instead, which is the only place the difference
    # between lexical and resolved containment becomes visible to a reader.
    if path not in SKIPPED_OUTSIDE_REPOSITORY:
        SKIPPED_OUTSIDE_REPOSITORY.append(path)
    return False


def checkable_name(path: str) -> str:
    # A repository-root name beginning with a hyphen reaches a checker's own
    # argument parser as an option, so py_compile exits without compiling it.
    # The ./ form names the same file and is read as a filename.
    return f"./{path}" if path.startswith("-") else path


# --- active plan index grammar: keep byte-identical across enforcing commands ---
ACTIVE_INDEX_TITLE = "# Active Plan"
ACTIVE_INDEX_EMPTY_BODY = "No active development items."
ACTIVE_INDEX_HEADER = "id\tpath\tstatus"
ACTIVE_INDEX_STATUSES = ("in_progress", "ready_to_archive", "deferred", "replan_required")
ACTIVE_INDEX_ID_RE = re.compile(r"[0-9]{3}")
ACTIVE_INDEX_ROW_PATH_RE = re.compile(r"docs/plan/active/([0-9]{3})-[a-z0-9][a-z0-9-]*\.md")
ACTIVE_INDEX_NOT_ADOPTED = (
    "docs/plan/plan.md does not open with the active plan index title, so it has not "
    "adopted the index format. This is not a first-line defect: the whole document must "
    'be the title "# Active Plan", one blank line, and then either the single line '
    '"No active development items." or the tab header "id\\tpath\\tstatus" followed by '
    "one tab-separated row per active plan. Nothing else may remain. Adopting the format "
    "therefore discards whatever this document holds now, so when that content is owned "
    "by the project rather than the template, confirm the change with its owner instead "
    "of rewriting the document to satisfy this check."
)


class ActiveIndexError(ValueError):
    """Raised when the active plan index is not one accepted representation."""


def read_active_index(path: Path) -> str:
    """Read one active plan index without newline translation."""

    try:
        return path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ActiveIndexError(f"active plan index is not UTF-8 text: {exc}") from exc


def parse_active_index(text: str) -> list[tuple[str, str, str]]:
    """Return the rows of one exact accepted active plan index document.

    The empty representation is the title, one blank line, and the empty
    marker. The populated representation is the title, one blank line, the
    actual-tab header, and one or more actual-tab rows. Every other nonempty
    document is rejected whole instead of being partially parsed.

    Whether the document opens with the title is decided before the
    document-wide newline rules, because a document that never adopted this
    format must be named as such rather than reported for a stray line ending
    it was never expected to carry.
    """

    if text.split("\n", 1)[0].rstrip("\r") != ACTIVE_INDEX_TITLE:
        raise ActiveIndexError(ACTIVE_INDEX_NOT_ADOPTED)
    if "\r" in text or not text.endswith("\n") or text.endswith("\n\n"):
        raise ActiveIndexError("active plan index must end with exactly one trailing newline")
    lines = text.split("\n")[:-1]
    if lines[:2] != [ACTIVE_INDEX_TITLE, ""]:
        raise ActiveIndexError("active plan index must start with its title and one blank line")
    body = lines[2:]
    if not body:
        raise ActiveIndexError("active plan index must hold the empty marker or the header")
    if body[0] == ACTIVE_INDEX_EMPTY_BODY:
        if len(body) > 1:
            raise ActiveIndexError("empty active plan index must hold no other content")
        return []
    if body[0] != ACTIVE_INDEX_HEADER:
        raise ActiveIndexError(f"active plan index needs the exact tab header: {body[0]!r}")
    if len(body) == 1:
        raise ActiveIndexError("active plan index header must be followed by at least one row")
    rows: list[tuple[str, str, str]] = []
    for line in body[1:]:
        columns = line.split("\t")
        if len(columns) != 3:
            raise ActiveIndexError(f"active plan index row needs three tab columns: {line!r}")
        plan_id, path, status = columns
        if ACTIVE_INDEX_ID_RE.fullmatch(plan_id) is None:
            raise ActiveIndexError(f"active plan index row needs a three-digit id: {line!r}")
        match = ACTIVE_INDEX_ROW_PATH_RE.fullmatch(path)
        if match is None:
            raise ActiveIndexError(f"active plan index row needs a normalized path: {line!r}")
        if match.group(1) != plan_id:
            raise ActiveIndexError(f"active plan index row id does not match its file: {line!r}")
        if status not in ACTIVE_INDEX_STATUSES:
            raise ActiveIndexError(f"active plan index row status is not allowed: {line!r}")
        if any(plan_id == row[0] for row in rows):
            raise ActiveIndexError(f"duplicate active plan index id: {plan_id}")
        if any(path == row[1] for row in rows):
            raise ActiveIndexError(f"duplicate active plan index path: {path}")
        rows.append((plan_id, path, status))
    return rows


def render_active_index(rows: list[tuple[str, str, str]]) -> str:
    """Serialize fully parsed rows as the single canonical representation."""

    if rows:
        body = "\n".join("\t".join(row) for row in rows)
        text = f"{ACTIVE_INDEX_TITLE}\n\n{ACTIVE_INDEX_HEADER}\n{body}\n"
    else:
        text = f"{ACTIVE_INDEX_TITLE}\n\n{ACTIVE_INDEX_EMPTY_BODY}\n"
    if parse_active_index(text) != rows:
        raise ActiveIndexError("canonical active plan index serialization failed")
    return text
# --- end active plan index grammar ---

def managed_plan_index() -> Path | None:
    """Return the active plan index when this project keeps one.

    Every project that keeps ``docs/plan/plan.md`` is held to the same index
    grammar. Whether the project has adopted that grammar is not inferred from
    the presence of ``docs/plan/active/`` or from the document's own contents,
    because inferring it let a project that kept an unadopted document be
    reported as holding a malformed one, and let this command and
    ``check-agent-completion.sh`` reach different conclusions about the same
    file.
    """

    path = ROOT / "docs/plan/plan.md"
    return path if path.is_file() else None


def active_plan_index_fault() -> str | None:
    """Report one fault when a managed active plan index is not canonical."""

    path = managed_plan_index()
    if path is None:
        return None
    try:
        parse_active_index(read_active_index(path))
    except ActiveIndexError as exc:
        return str(exc)
    return None


def uses_managed_plan_format() -> bool:
    return managed_plan_index() is not None


def uses_managed_external_service_format() -> bool:
    try:
        text = (ROOT / "docs/agent/external-services.yaml").read_text(encoding="utf-8")
    except OSError:
        return False
    if "credential_env:" in text:
        return False
    version_1 = "version: 1" in text and "authentication:" in text and "credential_reference:" in text
    version_2 = (
        "version: 2" in text
        and "access_profile: task_scoped_default_allow" in text
        and "provider_requirement: runtime_configured" in text
    )
    return version_1 or version_2


def add_command(commands: list[list[str]], command: list[str]) -> None:
    if command not in commands:
        commands.append(command)


def select_commands(paths: list[str], diff_mode: str) -> list[list[str]]:
    # Normalize before selection so every emitted command names its target as a
    # filename. Only a repository-root name beginning with a hyphen changes, and
    # such a name matches no directory prefix this selector reads.
    paths = [checkable_name(path) for path in paths]
    commands: list[list[str]] = []
    if diff_mode == "staged":
        add_command(commands, ["git", "diff", "--cached", "--check"])
    else:
        add_command(commands, ["git", "diff", "--cached", "--check"])
        add_command(commands, ["git", "diff", "--check"])

    shell_paths = [path for path in paths if path.endswith(".sh") and existing(path)]
    for path in shell_paths:
        add_command(commands, ["sh", "-n", path])

    py_files = [path for path in paths if path.endswith(".py") and existing(path)]
    if py_files:
        add_command(commands, ["python3", "-m", "py_compile", *py_files])

    if any(
        (path.startswith(".project-agent-workflow/scripts/") and path.endswith(".py"))
        or path in {
            ".project-agent-workflow/tools/python-quality/requirements.txt",
            ".project-agent-workflow/tools/python-quality/ruff.toml",
        }
        for path in paths
    ) and existing(".project-agent-workflow/scripts/lint-python.py"):
        add_command(commands, ["python3", "-I", ".project-agent-workflow/scripts/lint-python.py"])

    if any(path.endswith(".toml") or path.startswith(".codex/") for path in paths) and existing(".project-agent-workflow/scripts/check-codex-toml.py"):
        add_command(commands, ["python3", ".project-agent-workflow/scripts/check-codex-toml.py"])

    managed_plan_format = uses_managed_plan_format()
    if managed_plan_format and any(path.startswith("docs/plan/") or path.startswith(".project-agent-workflow/scripts/") for path in paths) and existing(".project-agent-workflow/scripts/lint-plan-docs.py"):
        add_command(commands, ["python3", ".project-agent-workflow/scripts/lint-plan-docs.py"])

    if managed_plan_format and any(path.startswith("docs/plan/") for path in paths) and existing(".project-agent-workflow/scripts/format-plan-docs.py"):
        add_command(commands, ["python3", ".project-agent-workflow/scripts/format-plan-docs.py", "--check"])

    if (
        any(
            path.startswith(".github/")
            or path.startswith(".project-agent-workflow/scripts/")
            or path.endswith(".sh")
            or path.endswith(".bash")
            for path in paths
        )
        and existing(".project-agent-workflow/scripts/security-static-check.py")
    ):
        add_command(commands, ["python3", ".project-agent-workflow/scripts/security-static-check.py", "--changed"])

    external_service_paths = {
        "docs/agent/external-services.yaml",
        ".project-agent-workflow/docs/agent/SPEC_EXTERNAL_SERVICES.md",
        ".project-agent-workflow/scripts/check-external-service-policy.py",
    }
    if uses_managed_external_service_format() and any(path in external_service_paths for path in paths) and existing(".project-agent-workflow/scripts/check-external-service-policy.py"):
        add_command(commands, ["python3", ".project-agent-workflow/scripts/check-external-service-policy.py", "check"])

    if any(path in {"AGENTS.md", ".project-agent-workflow/docs/agent/spec-index.yaml"} or path.startswith("docs/agent/") for path in paths) and existing(".project-agent-workflow/scripts/structure-map.py"):
        add_command(commands, ["python3", ".project-agent-workflow/scripts/structure-map.py", "--check"])

    return commands


def validate_selected_commands(commands: list[list[str]]) -> None:
    # These commands are executed without a shell. Rebuilding each one into a
    # shell string and revalidating that string applies restrictions written for
    # hand-authored plan commands, so a valid Git path such as "src/a b.py" or
    # "src/a$HOME.py" aborts the run although nothing ever reaches a shell. The
    # selection is already structured, so it is validated as structured argv and
    # the joined text is kept for reporting only.
    for command in commands:
        if not command:
            raise plan_validation_commands.ValidationCommandError(
                "validation command must not be empty"
            )
        plan_validation_commands.validate_argv(tuple(command), shlex.join(command))


def command_records(commands: list[list[str]]) -> list[dict[str, object]]:
    return [{"argv": command, "raw": shlex.join(command)} for command in commands]


def output_tail(value: str) -> str:
    if len(value) <= OUTPUT_LIMIT:
        return value
    return value[-OUTPUT_LIMIT:]


def print_json(value: dict[str, object]) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))


def regular_check(path: str) -> bool:
    """Do not introduce execution through an unavailable or symlinked check."""
    if Path(path).is_absolute() or ".." in Path(path).parts:
        return False
    target = ROOT
    for part in Path(path).parts:
        target /= part
        if target.is_symlink():
            return False
    return target.is_file()


def regular_command_files(command: list[str]) -> bool:
    if command[0] == "git":
        return True
    if command[:3] == ["python3", "-m", "py_compile"]:
        paths = command[3:]
    elif command[:2] in (["sh", "-n"], ["bash", "-n"]):
        paths = command[2:]
    elif command[:2] == ["python3", "-I"]:
        paths = command[2:3]
    elif command[0] == "python3":
        paths = command[1:2]
    elif "/" in command[0]:
        paths = command[:1]
    else:
        return False
    return bool(paths) and all(regular_check(path) for path in paths)


def early_commands(paths: list[str], diff_mode: str) -> tuple[list[list[str]], list[dict[str, object]], list[str]]:
    commands: list[list[str]] = []
    reasons: list[dict[str, object]] = []
    # Generic projects do not ship the development repository's prose,
    # distribution or caller test suites. Keep that substantive correspondence
    # uncovered instead of inventing a root-only check or equating syntax with it.
    # Development fixture-to-consumer relations are root-only for the same reason.
    defaults = select_commands(paths, diff_mode)
    validate_selected_commands(defaults)
    for command in defaults:
        if not regular_command_files(command):
            reasons.append({
                "argv": command, "paths": paths, "source": "select_commands", "selected": False,
                "reason": "Not selected: unavailable or symlinked repository file operand; retain full validation.",
            })
            continue
        add_command(commands, command)
        reasons.append({
            "argv": command, "paths": [], "source": "select_commands", "selected": True,
            "reason": "Existing generated change checks; substantive project/caller coverage remains required.",
        })
    normative = [path for path in paths if path.startswith((
        ".project-agent-workflow/docs/agent/", "docs/agent/",
    ))]
    command = ["python3", ".project-agent-workflow/scripts/structure-map.py", "--check"]
    if normative and regular_check(command[1]):
        add_command(commands, command)
        reasons.append({
            "argv": command, "paths": normative, "selected": True,
            "source": ".project-agent-workflow/scripts/structure-map.py",
            "reason": "Existing installed structure/routing check; it does not prove project runtime coverage.",
        })
    return commands, reasons, sorted(set(paths))


def remaining_validation() -> dict[str, object]:
    """Resolve declarations for reporting only; never run or waive them here."""
    sources: list[str] = []
    commands: list[list[str]] = []
    unresolved: list[str] = []
    index = managed_plan_index()
    rows = parse_active_index(read_active_index(index)) if index is not None else []
    for _, path, status in rows:
        if status != "in_progress":
            continue
        sources.append(path)
        try:
            if not regular_check(path):
                raise ValueError("unavailable validation source")
            declared = plan_validation_commands.extract_validation_commands(ROOT / path)
            for command in plan_validation_commands.parse_validation_commands(declared):
                add_command(commands, list(command.argv))
        except (OSError, UnicodeError, ValueError):
            unresolved.append(path)
    if not sources:
        unresolved.append("No active plan declares this project's conservative full validation.")
    return {
        "sources": sources, "commands": command_records(commands),
        "unresolved": unresolved, "status": "still_required",
    }


def run_early(paths: list[str], diff_mode: str, args: argparse.Namespace) -> int:
    started = time.monotonic()
    commands: list[list[str]] = []
    reasons: list[dict[str, object]] = []
    uncovered = list(paths)
    report: dict[str, object] = {
        "changed_files": paths, "commands": command_records(commands), "diff_mode": diff_mode,
        "selection_reasons": reasons, "uncovered_paths": uncovered,
        "purpose": "Early diagnosis only; not formal validation or acceptance.",
        "skipped_outside_repository": list(SKIPPED_OUTSIDE_REPOSITORY),
        "results": [], "status": "selected_early_diagnostics",
    }
    try:
        commands, reasons, uncovered = early_commands(paths, diff_mode)
        report.update(commands=command_records(commands), selection_reasons=reasons, uncovered_paths=uncovered)
        report["skipped_outside_repository"] = list(SKIPPED_OUTSIDE_REPOSITORY)
        validate_selected_commands(commands)
        report["remaining_validation"] = remaining_validation()
    except (OSError, UnicodeError, ValueError) as error:
        report.update(status="refused_command", error=str(error))
        if args.json:
            print_json(report)
        else:
            print("validate-changes: refused early selection", file=sys.stderr)
        return 1
    if not args.json:
        for reason in reasons:
            print(f"{shlex.join(reason['argv'])}: {reason['reason']}")
        print(f"uncovered paths requiring full validation: {json.dumps(uncovered)}")
        print("Declared full validation remains required; diagnostic results grant no acceptance.")
        print("Remaining full validation: " + json.dumps(report["remaining_validation"], sort_keys=True))
    exit_code = 0
    results = []
    if not args.print_only:
        for command in commands:
            command_started = time.monotonic()
            env = os.environ.copy()
            env["PYTHONPYCACHEPREFIX"] = tempfile.gettempdir() + "/project-agent-workflow-pycache"
            try:
                result = _run_validation_command(command, capture_output=True, env=env)
                result_code, stdout, stderr = result.returncode, result.stdout, result.stderr
                executed = result.args
            except OSError:
                result_code, stdout, stderr = 127, "", "Selected existing check could not start."
                executed = command
            results.append({
                "argv": executed, "raw": shlex.join(executed), "returncode": result_code,
                "stdout_tail": output_tail(stdout), "stderr_tail": output_tail(stderr),
                "elapsed_seconds": time.monotonic() - command_started,
            })
            if not args.json:
                print(stdout, end="")
                print(stderr, end="", file=sys.stderr)
            if result_code:
                exit_code = result_code
                break
        report["results"] = results
        report["status"] = "early_diagnostic_failed" if exit_code else "early_diagnostics_only"
        if not exit_code and report["remaining_validation"]["unresolved"]:
            report["status"] = "full_validation_unresolved"
            exit_code = 2
    report["elapsed_seconds"] = time.monotonic() - started
    if args.json:
        print_json(report)
    return exit_code


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--all", action="store_true", help="inspect staged, unstaged, and untracked files")
    parser.add_argument("--staged", action="store_true", help="inspect staged files only")
    parser.add_argument("--print-only", action="store_true", help="print selected commands without running them")
    parser.add_argument("--json", action="store_true", help="print machine-readable validation selection and results")
    parser.add_argument("--early", action="store_true", help="select existing early diagnostics; never replace formal validation")
    args = parser.parse_args(argv)

    if args.all and args.staged:
        parser.error("--all and --staged are mutually exclusive")

    mode = "staged" if args.staged else "all" if args.all else "auto"
    fault = active_plan_index_fault()
    if fault is not None:
        if args.json:
            print_json({"changed_files": [], "commands": [], "error": fault, "status": "invalid_active_plan_index"})
        else:
            print(f"validate-changes: {fault}", file=sys.stderr)
        return 1

    try:
        paths, diff_mode = changed_files(mode)
    except GitQueryError as error:
        if args.json:
            print_json({"changed_files": [], "commands": [], "error": str(error), "status": "git_query_failed"})
        else:
            print(f"validate-changes: {error}", file=sys.stderr)
        return 1
    if args.early:
        return run_early(paths, diff_mode, args)
    if not paths:
        if args.json:
            print_json({"changed_files": [], "commands": [], "diff_mode": diff_mode, "status": "no_changes"})
            return 0
        print("no changed files detected")
        return 0

    commands = select_commands(paths, diff_mode)
    try:
        validate_selected_commands(commands)
    except plan_validation_commands.ValidationCommandError as error:
        if args.json:
            print_json(
                {
                    "changed_files": paths,
                    "commands": command_records(commands),
                    "diff_mode": diff_mode,
                    "error": str(error),
                    "skipped_outside_repository": list(SKIPPED_OUTSIDE_REPOSITORY),
                    "status": "refused_command",
                }
            )
        else:
            print(f"validate-changes: refused selected command: {error}", file=sys.stderr)
        return 1
    skipped = list(SKIPPED_OUTSIDE_REPOSITORY)
    if skipped and not args.json:
        for path in skipped:
            print(
                f"validate-changes: skipped {path}: resolves outside this repository",
                file=sys.stderr,
            )
    if args.json and args.print_only:
        print_json(
            {
                "changed_files": paths,
                "commands": command_records(commands),
                "diff_mode": diff_mode,
                "skipped_outside_repository": skipped,
                "status": "selected",
            }
        )
        return 0
    if args.json:
        results = []
        status = "passed"
        exit_code = 0
        for command in commands:
            result = _run_validation_command(command, capture_output=True)
            if result.returncode != 0 and status == "passed":
                status = "failed"
                exit_code = result.returncode
            results.append(
                {
                    "argv": result.args,
                    "raw": shlex.join(result.args),
                    "returncode": result.returncode,
                    "stdout_tail": output_tail(result.stdout),
                    "stderr_tail": output_tail(result.stderr),
                }
            )
            if result.returncode != 0:
                break
        print_json(
            {
                "changed_files": paths,
                "commands": command_records(commands),
                "diff_mode": diff_mode,
                "results": results,
                "skipped_outside_repository": skipped,
                "status": status,
            }
        )
        return exit_code
    for command in commands:
        print(shlex.join(command))
    if args.print_only:
        return 0
    for command in commands:
        result = _run_validation_command(command)
        if result.returncode != 0:
            return result.returncode
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
