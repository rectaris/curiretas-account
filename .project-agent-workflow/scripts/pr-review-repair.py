#!/usr/bin/env python3
"""Use a caller-pinned tool snapshot to judge an external PR and validate a candidate."""
from __future__ import annotations

import argparse
import grp
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True


def canonical(value) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


# The pre-retirement ("era") execution-state core, from commit
# dc2c19e1 (Stage D-5R, #136). Its digest is recorded with the era
# pins' provenance in tests/fixtures/execution-state-era/README.md.
ERA_CORE_DIGEST = "sha256:dbe5d5681e29cb44263b636d2ff4fb7f5585c8a851ec2c49d4952d738002b973"


def plain(path: Path) -> Path:
    path = path.absolute()
    if ".." in path.parts or any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError("tool boundary contains traversal or a symbolic link")
    return path


def trusted_writers(info) -> bool:
    trusted = {0, os.getuid()}
    if info.st_uid not in trusted or info.st_mode & stat.S_IWOTH:
        return False
    if not info.st_mode & stat.S_IWGRP:
        return True
    group = grp.getgrgid(info.st_gid)
    writers = {entry.pw_uid for entry in pwd.getpwall() if entry.pw_gid == info.st_gid}
    writers.update(pwd.getpwnam(name).pw_uid for name in group.gr_mem)
    return bool(writers) and writers <= trusted


def read_regular(path: Path, maximum: int, *, private: bool = False) -> bytes:
    path = plain(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_uid not in ({os.getuid()} if private else {0, os.getuid()})
                or (bool(stat.S_IMODE(before.st_mode) & 0o077) if private else not trusted_writers(before))
                or before.st_size > maximum):
            raise ValueError("tool input ownership, permissions or size is unsafe")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(maximum + 1)
        after = os.fstat(fd)
        if (len(raw) > maximum or len(raw) != before.st_size
                or (before.st_dev, before.st_ino, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_dev, after.st_ino, after.st_mtime_ns, after.st_ctime_ns)
                or not os.path.samestat(after, path.stat(follow_symlinks=False))):
            raise ValueError("tool input changed while reading")
        return raw
    finally:
        os.close(fd)


def inventory(scripts: Path) -> tuple:
    scripts = plain(scripts)
    installed = scripts.parent.name == ".project-agent-workflow"
    root = scripts.parent.parent if installed else scripts.parent
    prefix = ".project-agent-workflow/scripts/" if installed else "scripts/"
    common = prefix if installed else prefix + "project_workflow/"
    paths = [prefix + "pr-review-repair.py",
             prefix + "check-external-service-policy.py", "docs/agent/external-services.yaml"]
    paths += [common + name for name in ("pr_review_repair.py", "pr_review_intake.py",
              "parent_authority.py", "process_runtime.py", "native_review_execution.py", "worker_backends.py", "sandbox_runtime.py",
              "worktree_guard.py")]
    paths += [prefix + name for name in ("execution-state-core.py", "check-agent-log-manifest.py",
              "plan_validation_commands.py")]
    # The repair-validation library retired with the plan machinery
    # (Issue #125): the live core no longer carries it, so it leaves
    # the closure. An era core identified by ERA_CORE_DIGEST still
    # loads it as part of its control set, so for that core the file
    # stays required below — a missing file fails inventory
    # construction instead of silently narrowing the closure. The
    # selection reads the same core bytes the manifest binds.
    core_bytes = read_regular(root / (prefix + "execution-state-core.py"), 2 * 1024 * 1024)
    if digest(core_bytes) == ERA_CORE_DIGEST:
        paths.append(common + "repair_validation.py")
    paths += ([prefix + "agent_log_manifest.py", ".project-agent-workflow/docs/agent/spec-index.yaml"]
              if installed else ["template/.project-agent-workflow/scripts/agent_log_manifest.py",
                                 "template/.project-agent-workflow/scripts/check-agent-log-manifest.py",
                                 "docs/agent/spec-index.yaml"])
    paths += ([prefix + "template-feedback.py"] if installed else [
        "template/.project-agent-workflow/scripts/template-feedback.py",
        "template/.project-agent-workflow/scripts/check-external-service-policy.py"])
    content = {path: read_regular(root / path, 2 * 1024 * 1024) for path in sorted(paths)}
    # Stage D-5R round 13 (#136, Amendment 24): the era core identified
    # by ERA_CORE_DIGEST verifies three control files the narrowed
    # live core no longer carries (its necessity_verify_control opens
    # every control file beside the running core). When the
    # inventoried core is that era core, require its full control set
    # into the closure — a missing file fails inventory construction
    # here instead of the frozen child. Selection reads the same core
    # bytes the manifest binds, so the profile cannot diverge from
    # the hashed core; the live core's closure is unchanged.
    if digest(content[prefix + "execution-state-core.py"]) == ERA_CORE_DIGEST:
        for name in ("plan-execution-state.py", "restructure-plan.py",
                     "parallel-plan-state.py"):
            content[prefix + name] = read_regular(root / (prefix + name), 2 * 1024 * 1024)
    if sum(map(len, content.values())) > 8 * 1024 * 1024:
        raise ValueError("tool closure exceeds its bound")
    manifest = {"schema_version": 1, "layout": "installed" if installed else "root",
                "files": {path: digest(raw) for path, raw in content.items()}}
    return root, content, manifest


def overlaps(first: Path, second: Path) -> bool:
    first, second = plain(first), plain(second)
    def identity(path):
        info = path.stat()
        return info.st_dev, info.st_ino
    return (identity(first) in {identity(path) for path in (second, *second.parents)}
            or identity(second) in {identity(path) for path in (first, *first.parents)})


def mount_snapshot() -> tuple:
    with open(f"/proc/{os.getpid()}/mountinfo", "rb") as stream:
        raw = stream.read(2 * 1024 * 1024 + 1)
    if not raw or len(raw) > 2 * 1024 * 1024:
        raise ValueError("kernel mount view is unavailable or exceeds its bound")
    rows = {}
    for line in os.fsdecode(raw).splitlines():
        fields = line.split(" ")
        if fields.count("-") != 1:
            raise ValueError("kernel mount row is invalid")
        separator = fields.index("-")
        if (separator < 6 or len(fields) != separator + 4 or not fields[0].isdigit()
                or fields[0] in rows or not re.fullmatch(r"[0-9]+:[0-9]+", fields[2])
                or re.search(r"\\(?!040|011|012|134)", fields[4])):
            raise ValueError("kernel mount identity is invalid")
        point = Path(re.sub(r"\\(040|011|012|134)", lambda match: chr(int(match[1], 8)), fields[4]))
        if not point.is_absolute() or ".." in point.parts:
            raise ValueError("kernel mount attachment is invalid")
        rows[fields[0]] = {"root": fields[3], "point": point, "filesystem": fields[separator + 1],
                           "device": tuple(map(int, fields[2].split(":")))}
    return raw, rows


def mount_disjoint(first: Path, second: Path) -> bytes:
    """Conservatively prove canonical full-filesystem views before custom imports."""
    if not sys.platform.startswith("linux") or not hasattr(os, "O_PATH") or overlaps(first, second):
        raise ValueError("canonical physical tool/source separation is unavailable")
    raw, rows = mount_snapshot()
    for anchor in (first, second):
        fd = os.open(plain(anchor), os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            with open(f"/proc/{os.getpid()}/fdinfo/{fd}", "rb") as stream:
                descriptor = stream.read(65537)
            matches = re.findall(rb"^mnt_id:\s+([0-9]+)$", descriptor, re.MULTILINE)
            if len(descriptor) > 65536 or len(matches) != 1:
                raise ValueError("physical mount identity is unavailable")
            mount_id = matches[0].decode("ascii")
            row = rows.get(mount_id)
            if (row is None or row["root"] != "/" or row["filesystem"] not in {"ext4", "xfs", "tmpfs"}
                    or row["device"] != (os.major(info.st_dev), os.minor(info.st_dev))
                    or not stat.S_ISDIR(info.st_mode) or not anchor.is_relative_to(row["point"])):
                raise ValueError("use canonical full-filesystem tool/source paths, not bind aliases")
            if any(identity != mount_id and item["point"].is_relative_to(anchor)
                   for identity, item in rows.items()):
                raise ValueError("nested mount attachments cannot prove tool/source disjointness")
            if not os.path.samestat(info, anchor.stat(follow_symlinks=False)):
                raise ValueError("physical tool/source path changed")
        finally:
            os.close(fd)
    return raw


class BootstrapParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("invalid repair bootstrap arguments")


def main() -> int:
    scripts = plain(Path(__file__).absolute().parent)
    try:
        if sys.argv[1:] == ["--help"]:
            print("Usage: pr-review-repair.py pin-tools | {check,run,reconcile,verify-acceptance} --tools-manifest PATH --tools-digest SHA256 --repository-root PATH [operation arguments]")
            return 0
        tool_root, content, manifest = inventory(scripts)
        if sys.argv[1:] == ["pin-tools"]:
            # Describes bytes only. The parent, not this command, accepts them.
            sys.stdout.buffer.write(canonical(manifest))
            return 0
        parser = BootstrapParser(add_help=False, allow_abbrev=False)
        parser.add_argument("--tools-manifest", type=Path, required=True)
        parser.add_argument("--tools-digest", required=True)
        parser.add_argument("--repository-root", type=Path, required=True)
        for option in ("--tools-manifest", "--tools-digest", "--repository-root"):
            if sum(value.split("=", 1)[0] == option for value in sys.argv[1:]) != 1:
                raise ValueError("missing or repeated tool boundary input")
        args, remaining = parser.parse_known_args()
        source = plain(args.repository_root)
        if not source.is_dir() or overlaps(tool_root, source):
            raise ValueError("accepted tools and PR source must be physically disjoint")
        manifest_path = plain(args.tools_manifest)
        if overlaps(tool_root, manifest_path) or overlaps(source, manifest_path):
            raise ValueError("tool manifest must be external")
        raw = read_regular(manifest_path, 64 * 1024, private=True)
        if digest(raw) != args.tools_digest or raw != canonical(manifest):
            raise ValueError("accepted tool closure changed or manifest is not exact")
        mount_view = mount_disjoint(tool_root, source)
        relative_scripts = scripts.relative_to(tool_root)
        relative_common = relative_scripts if scripts.parent.name == ".project-agent-workflow" else relative_scripts / "project_workflow"
        def cached_support(name):
            if mount_disjoint(tool_root, source) != mount_view:
                raise ValueError("kernel mount view changed before custom import")
            relative = relative_common / (name + ".py")
            spec = importlib.util.spec_from_file_location("pr_repair_bootstrap_" + name, tool_root / relative)
            if spec is None:
                raise ValueError("verified bootstrap support is unavailable")
            module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = module
            exec(compile(content[relative.as_posix()], str(tool_root / relative), "exec"), module.__dict__)
            return module
        processes = cached_support("process_runtime")
        authority = cached_support("parent_authority")
        authority.LOCAL_PROCESSES = processes
        temporary_parent = manifest_path.parent
        probe = temporary_parent / ".pr-repair-temporary-parent-check"
        if probe.exists() or probe.is_symlink():
            raise ValueError("temporary parent placement probe is unavailable")
        for root in (tool_root, source):
            authority.external_destination(root, manifest_path)
            authority.external_destination(root, probe)
        # Allocate only beneath the checked private parent, never ambient TMPDIR.
        with tempfile.TemporaryDirectory(prefix="pr-repair-runtime-", dir=temporary_parent) as temporary:
            workspace = Path(temporary)
            for root in (tool_root, source):
                authority.external_destination(root, workspace)
            snapshot, runtime_temporary = workspace / "tools", workspace / "tmp"
            snapshot.mkdir(mode=0o700)
            runtime_temporary.mkdir(mode=0o700)
            for relative, data in content.items():
                target = snapshot / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                target.chmod(0o500 if (tool_root / relative).stat(follow_symlinks=False).st_mode & 0o111 else 0o400)
            frozen_scripts = snapshot / relative_scripts
            path = snapshot / relative_common / "pr_review_repair.py"
            if mount_disjoint(tool_root, source) != mount_view:
                raise ValueError("kernel mount view changed before custom import")
            # A child-local temp environment also covers shared bounded stdin transport.
            program = """import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("project_pr_review_repair", Path(sys.argv[1]))
if spec is None or spec.loader is None:
    raise SystemExit("verified tool loader is unavailable")
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
raise SystemExit(module.main(sys.argv[6:], script_dir=Path(sys.argv[2]),
    trusted_tool_root=Path(sys.argv[3]), trusted_manifest_path=Path(sys.argv[4]),
    trusted_manifest_digest=sys.argv[5]))
"""
            environment = {**os.environ, "TMPDIR": str(runtime_temporary),
                           "TMP": str(runtime_temporary), "TEMP": str(runtime_temporary)}
            return subprocess.run([sys.executable, "-I", "-S", "-B", "-c", program, str(path),
                str(frozen_scripts), str(tool_root), str(manifest_path), args.tools_digest,
                *remaining, "--repository-root", str(source)], env=environment,
                stdin=subprocess.DEVNULL, check=False).returncode
    except (OSError, ValueError, TypeError, KeyError):
        print("PR review repair refused: trusted external tool snapshot or operation is unavailable", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
