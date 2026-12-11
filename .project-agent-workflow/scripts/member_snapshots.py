"""Bind fixed governing/validation inputs and exact member candidate data.

This component never executes candidate code or admits a member. Native executor
registration and standard-library confinement remain integration gates.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
from types import ModuleType


def authority_module():
    path = Path(__file__).with_name("parent_authority.py")
    spec = importlib.util.spec_from_file_location("snapshot_parent_authority", path)
    if spec is None or spec.loader is None or path.is_symlink():
        raise ValueError("fixed parent authority distribution is missing")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


a = authority_module()
Error = a.AuthorityError
REQUEST_KEYS = {"schema_version", "repository", "destination", "authority_bundle",
                "authority_digest", "accepted_commit", "accepted_ref", "candidate_tree",
                "member_id", "plan_path", "ledger_path", "ledger_genesis_digest", "operation_id"}
ROLES = ("governing", "validation", "candidate")


def request_record(path: Path) -> dict:
    value = a.read_record(path)
    if (set(value) != REQUEST_KEYS or type(value["schema_version"]) is not int
            or value["schema_version"] != 1
            or any(not isinstance(value[key], str) for key in REQUEST_KEYS - {"schema_version"})):
        raise Error("unsupported snapshot request")
    for key in ("repository", "destination", "authority_bundle", "ledger_path"):
        p = Path(value[key])
        if not p.is_absolute() or str(p) != value[key]:
            raise Error("snapshot paths must be exact absolute paths")
        a.plain_path(p, exists=key != "destination")
    for key in ("member_id", "operation_id"):
        if not a.OPERATION.fullmatch(value[key]):
            raise Error("invalid member or operation identity")
    for key in ("authority_digest", "ledger_genesis_digest"):
        if not a.DIGEST.fullmatch(value[key]):
            raise Error("missing parent digest pin")
    if not a.OID.fullmatch(value["candidate_tree"]):
        raise Error("candidate must name an immutable Git tree")
    a.relative_path(value["plan_path"])
    return value


def fixed_module(bundle: Path, inventory: dict, relative: str, name: str):
    if relative not in inventory:
        raise Error("fixed parser is absent")
    raw = a.read_owned(bundle / "tree" / relative)
    if a.digest(raw) != inventory[relative]["sha256"]:
        raise Error("fixed parser bytes changed")
    module = ModuleType(name)
    module.__file__ = str(bundle / "tree" / relative)
    previous = sys.modules.get(name)
    sys.modules[name] = module
    try:
        exec(compile(raw, module.__file__, "exec"), module.__dict__)
    finally:
        if previous is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous
    return module


def candidate_inventory(repo: Path, tree: str) -> list[dict]:
    if a.git(repo, "cat-file", "-t", tree).strip() != b"tree":
        raise Error("candidate object is not a tree")
    entries, total = [], 0
    for raw in a.git(repo, "ls-tree", "-r", "-z", tree).split(b"\0"):
        if not raw:
            continue
        header, path = raw.split(b"\t", 1)
        mode, kind, oid = header.decode().split()
        path = a.relative_path(path.decode("utf-8"))
        if kind != "blob" or mode not in {"100644", "100755"} or not a.OID.fullmatch(oid):
            raise Error("candidate contains unsupported objects")
        data = a.git(repo, "cat-file", "blob", oid)
        total += len(data)
        if total > a.MAX_TOTAL:
            raise Error("candidate exceeds aggregate byte bound")
        entries.append({"path": path, "oid": oid, "mode": mode,
                        "size": len(data), "sha256": a.digest(data)})
    return sorted(entries, key=lambda item: item["path"])


def expected_manifest(request: dict, *, active: bool = False) -> dict:
    repo, bundle = Path(request["repository"]), Path(request["authority_bundle"])
    source = a.verify_bundle(repo, bundle, request["accepted_commit"],
                             request["accepted_ref"], request["authority_digest"])
    inventory = {item["path"]: item for item in source["inventory"]}
    families = [("scripts/plan-execution-state.py", "scripts/plan_validation_commands.py",
                 "template/.project-agent-workflow/scripts/planlib.py"),
                tuple(".project-agent-workflow/scripts/" + name for name in
                      ("plan-execution-state.py", "plan_validation_commands.py", "planlib.py"))]
    families = [family for family in families if all(path in inventory for path in family)]
    if len(families) != 1:
        raise Error("fixed parser family is absent or ambiguous")
    state_path, commands_path, planlib_path = families[0]
    planlib = fixed_module(bundle, inventory, planlib_path, "snapshot_fixed_planlib")
    commands = fixed_module(bundle, inventory, commands_path, "snapshot_fixed_commands")
    state_parser = fixed_module(bundle, inventory, state_path, "snapshot_fixed_state")
    plan_path = request["plan_path"]
    if plan_path not in inventory:
        raise Error("accepted plan is missing")
    raw_plan = a.read_owned(bundle / "tree" / plan_path)
    plan = planlib.parse_manifest_text(raw_plan.decode("utf-8"))
    vectors = {}
    for key in ("acceptance", "required_specs", "write_scope", "focused_validation", "validation"):
        value = plan.get(key)
        if not isinstance(value, list) or not value or any(not isinstance(item, str) or not item for item in value):
            raise Error("accepted plan vectors are absent")
        vectors[key] = value
    scope = vectors["write_scope"]
    if len(scope) != len(set(scope)):
        raise Error("duplicate candidate scope")
    for path in scope + vectors["required_specs"]:
        a.relative_path(path)
        if any(char in path for char in "*?[]") or path in {"none", "TBD"}:
            raise Error("scope must contain exact files")
    governing_paths = {plan_path, *vectors["required_specs"]}
    if not governing_paths <= inventory.keys():
        raise Error("governing input is absent")
    bindings = []
    for group in ("focused_validation", "validation"):
        for command in commands.parse_validation_commands(vectors[group]):
            operands = []
            for index, token in enumerate(command.argv):
                if "/" in token:
                    a.relative_path(token)
                    if token not in inventory:
                        raise Error("validation operand is outside fixed inputs")
                    operands.append({"index": index, "path": token, "role": "validation"})
            bindings.append({"group": group, "raw": command.raw, "argv": list(command.argv),
                             "operands": operands})
    ledger_path = Path(request["ledger_path"])
    if stat.S_IMODE(ledger_path.stat(follow_symlinks=False).st_mode) != 0o600:
        raise Error("ledger must be private")
    ledger = state_parser.validate_state(a.parse_record(a.read_owned(
        ledger_path, limit=state_parser.EXECUTION_STATE_MAX_BYTES)))
    if (ledger["genesis_digest"] != request["ledger_genesis_digest"]
            or ledger["plan_path"] != plan_path or ledger["plan_digest"] != a.digest(raw_plan)
            or ledger["source_head"] != request["accepted_commit"]
            or ledger["primary_invariant_digest"] != a.digest(str(plan.get("primary_invariant", "")).encode())):
        raise Error("ledger repository/source/plan genesis binding diverges")
    if active and ledger["state"] != "active":
        raise Error("stopped ledger cannot create a snapshot")
    candidate = candidate_inventory(repo, request["candidate_tree"])
    candidates = {item["path"]: item for item in candidate}
    changed = sorted(path for path in inventory.keys() | candidates.keys()
                     if inventory.get(path) != candidates.get(path))
    if not set(changed) <= set(scope):
        raise Error("candidate changes files outside exact member scope")
    roles = {"governing": [inventory[path] for path in sorted(governing_paths)],
             "validation": source["inventory"], "candidate": candidate}
    if sum(item["size"] for entries in roles.values() for item in entries) > a.MAX_TOTAL:
        raise Error("snapshot exceeds aggregate byte bound")
    manifest = {"schema_version": 1, "request": request, "repository": source["repository"],
                "plan": {"raw_digest": a.digest(raw_plan), **vectors}, "commands": bindings,
                "roles": roles, "candidate_changes": changed,
                "member_write_admitted": False, "execution_authorized": False}
    if len(a.canonical(manifest)) > a.MAX_FILE:
        raise Error("snapshot manifest exceeds byte bound")
    return manifest


def sidecars(destination: Path) -> tuple[Path, Path, Path]:
    prefix = "." + destination.name + ".snapshot"
    return tuple(destination.with_name(prefix + suffix) for suffix in ("-stage", "-intent.json", "-lock"))


def identity(path: Path) -> dict:
    a.owned_directory(path)
    info = path.stat(follow_symlinks=False)
    return {"device": info.st_dev, "inode": info.st_ino}


@contextmanager
def locked(request: dict):
    repo, destination = Path(request["repository"]), Path(request["destination"])
    stage, intent, lock = sidecars(destination)
    paths = (destination, stage, intent, intent.with_name(intent.name + ".next"), lock)
    rows = a.mount_view()
    for path in paths:
        a.external_destination(repo, path)
        for protected in (Path(request["authority_bundle"]), Path(request["ledger_path"])):
            a.reject_mount_alias(protected, path, rows)
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NONBLOCK | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600
                or not os.path.samestat(info, lock.stat(follow_symlinks=False))):
            raise Error("snapshot lock identity diverges")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if intent.with_name(intent.name + ".next").exists():
            raise Error("incomplete intent replacement is retained")
        yield destination, stage, intent
    finally:
        os.close(fd)


def entries_for(manifest: dict) -> list[dict]:
    return [{**item, "path": role + "/" + item["path"]}
            for role, entries in manifest["roles"].items() for item in entries]


def verify_tree(root: Path, manifest: dict, *, complete: bool) -> None:
    a.owned_directory(root)
    entries = entries_for(manifest)
    raw = a.canonical(manifest)
    entries.append({"path": "manifest.json", "size": len(raw), "sha256": a.digest(raw), "mode": "100644"})
    a.verify_files(root, entries, complete=complete)


def read_intent(path: Path, request: dict, pin: str) -> dict:
    value = a.read_record(path)
    if (set(value) != {"request", "manifest_digest", "root_identity", "state"}
            or value["request"] != request or value["manifest_digest"] != pin
            or value["state"] not in {"prepared", "published", "retiring", "retired"}):
        raise Error("foreign snapshot intent is retained")
    root = value["root_identity"]
    if root is not None and (not isinstance(root, dict) or set(root) != {"device", "inode"}
                            or any(type(v) is not int or v < 0 for v in root.values())):
        raise Error("snapshot root identity is invalid")
    return value


def materialize(request: dict) -> dict:
    manifest = expected_manifest(request, active=True)
    pin = a.digest(a.canonical(manifest))
    with locked(request) as (destination, stage, intent_path):
        if intent_path.exists():
            intent = read_intent(intent_path, request, pin)
        else:
            if destination.exists() or stage.exists():
                raise Error("unclassified existing snapshot is retained")
            intent = {"request": request, "manifest_digest": pin, "root_identity": None, "state": "prepared"}
            a.write_new(intent_path, a.canonical(intent))
            a.sync_directory(destination.parent)
        if intent["state"] in {"retiring", "retired"}:
            raise Error("retired snapshot identity cannot be replaced")
        if destination.exists():
            if stage.exists() or intent["root_identity"] != identity(destination):
                raise Error("published snapshot root identity diverges")
            verify_tree(destination, manifest, complete=True)
            intent["state"] = "published"
            a.replace_owned(intent_path, intent)
            return result(destination, pin)
        if intent["state"] != "prepared":
            raise Error("published snapshot is missing; replacement is closed")
        if not stage.exists():
            if intent["root_identity"] is not None:
                raise Error("bound snapshot stage is missing; replacement is closed")
            stage.mkdir(mode=0o700)
            intent["root_identity"] = identity(stage)
            a.replace_owned(intent_path, intent)
        if identity(stage) != intent["root_identity"]:
            raise Error("snapshot stage identity diverges")
        verify_tree(stage, manifest, complete=False)
        for item in entries_for(manifest):
            path = stage / item["path"]
            if path.exists():
                continue
            for parent in reversed(path.parents):
                if parent == stage or stage in parent.parents:
                    if not parent.exists():
                        parent.mkdir(mode=0o700)
                    a.owned_directory(parent)
            content = a.git(Path(request["repository"]), "cat-file", "blob", item["oid"])
            if a.digest(content) != item["sha256"]:
                raise Error("candidate object changed during materialization")
            a.write_new(path, content, 0o500 if item["mode"] == "100755" else 0o400)
            a.sync_directory(path.parent)
        raw = a.canonical(manifest)
        if not (stage / "manifest.json").exists():
            a.write_new(stage / "manifest.json", raw, 0o400)
        verify_tree(stage, manifest, complete=True)
        sync_tree(stage)
        # Recheck fixed source and live ledger before the first publication.
        if expected_manifest(request, active=True) != manifest:
            raise Error("snapshot inputs changed before publication")
        a.external_destination(Path(request["repository"]), destination)
        os.rename(stage, destination)
        a.sync_directory(destination.parent)
        intent["state"] = "published"
        a.replace_owned(intent_path, intent)
    return result(destination, pin)


def sync_tree(root: Path) -> None:
    files, directories = a.tree_paths(root)
    for name in sorted(files):
        fd = a.open_owned(root / name)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    for name in sorted(directories, key=lambda x: len(Path(x).parts), reverse=True):
        a.sync_directory(root / name)
    a.sync_directory(root)
    a.sync_directory(root.parent)


def result(destination: Path, pin: str) -> dict:
    return {"snapshot": str(destination), "manifest_digest": pin,
            "member_write_admitted": False, "execution_authorized": False}


def verified(request: dict, pin: str) -> dict:
    if not a.DIGEST.fullmatch(pin):
        raise Error("parent-pinned snapshot manifest is required")
    manifest = expected_manifest(request)
    if a.digest(a.canonical(manifest)) != pin:
        raise Error("snapshot differs from parent pin")
    destination = Path(request["destination"])
    with locked(request) as (_, stage, intent_path):
        intent = read_intent(intent_path, request, pin)
        if (intent["state"] != "published" or stage.exists()
                or identity(destination) != intent["root_identity"]):
            raise Error("snapshot publication identity diverges")
        verify_tree(destination, manifest, complete=True)
    return manifest


def resolve(request: dict, pin: str, role: str, path: str) -> dict:
    manifest = verified(request, pin)
    a.relative_path(path)
    if role not in ROLES or path not in {item["path"] for item in manifest["roles"][role]}:
        raise Error("requested input is outside its explicit role")
    return {"path": str(Path(request["destination"]) / role / path), "role": role,
            "manifest_digest": pin, "execution_authorized": False}


def retire(request: dict, pin: str) -> dict:
    manifest = expected_manifest(request)
    if a.digest(a.canonical(manifest)) != pin:
        raise Error("retirement pin diverges")
    with locked(request) as (destination, stage, intent_path):
        intent = read_intent(intent_path, request, pin)
        if stage.exists() or intent["state"] == "prepared":
            raise Error("unpublished stage cannot be retired")
        if intent["state"] == "retired":
            if destination.exists():
                raise Error("retired identity has an unexpected replacement")
            return {"retired": True, "manifest_digest": pin}
        if destination.exists():
            if identity(destination) != intent["root_identity"]:
                raise Error("retirement root changed")
            verify_tree(destination, manifest, complete=intent["state"] == "published")
        elif intent["state"] != "retiring":
            raise Error("missing published snapshot cannot be retired")
        intent["state"] = "retiring"
        a.replace_owned(intent_path, intent)
        if destination.exists():
            remove_tree(destination, manifest, intent["root_identity"])
        a.sync_directory(destination.parent)
        intent["state"] = "retired"
        a.replace_owned(intent_path, intent)
    return {"retired": True, "manifest_digest": pin}


def remove_tree(root: Path, manifest: dict, bound: dict) -> None:
    """Delete only classified bytes using retained nofollow directory descriptors."""
    files, directories = a.tree_paths(root)
    expected = {item["path"]: item for item in entries_for(manifest)}
    raw = a.canonical(manifest)
    expected["manifest.json"] = {"sha256": a.digest(raw), "size": len(raw), "mode": "100644"}
    parent_fd = os.open(root.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    descriptors = {}
    try:
        descriptors[""] = os.open(root.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
        info = os.fstat(descriptors[""])
        if bound != {"device": info.st_dev, "inode": info.st_ino}:
            raise Error("retirement root changed during opening")
        for name in sorted(directories, key=lambda x: len(Path(x).parts)):
            path = Path(name)
            parent = "" if str(path.parent) == "." else path.parent.as_posix()
            descriptors[name] = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                        dir_fd=descriptors[parent])
        for name in sorted(files):
            path = Path(name)
            parent = "" if str(path.parent) == "." else path.parent.as_posix()
            fd = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=descriptors[parent])
            try:
                info = os.fstat(fd)
                item = expected[name]
                mode = 0o500 if item["mode"] == "100755" else 0o400
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                        or stat.S_IMODE(info.st_mode) != mode or info.st_size != item["size"]):
                    raise Error("retirement file identity diverges")
                data = bytearray()
                while chunk := os.read(fd, min(65536, a.MAX_FILE + 1 - len(data))):
                    data.extend(chunk)
                    if len(data) > a.MAX_FILE:
                        raise Error("retirement file exceeds bound")
                if (a.digest(bytes(data)) != item["sha256"]
                        or not os.path.samestat(os.fstat(fd), os.stat(path.name, dir_fd=descriptors[parent], follow_symlinks=False))):
                    raise Error("retirement bytes changed")
                os.unlink(path.name, dir_fd=descriptors[parent])
                os.fsync(descriptors[parent])
            finally:
                os.close(fd)
        for name in sorted(directories, key=lambda x: len(Path(x).parts), reverse=True):
            path = Path(name)
            parent = "" if str(path.parent) == "." else path.parent.as_posix()
            if not os.path.samestat(os.fstat(descriptors[name]), os.stat(path.name, dir_fd=descriptors[parent], follow_symlinks=False)):
                raise Error("retirement directory changed")
            os.rmdir(path.name, dir_fd=descriptors[parent])
            os.fsync(descriptors[parent])
        if not os.path.samestat(os.fstat(descriptors[""]), os.stat(root.name, dir_fd=parent_fd, follow_symlinks=False)):
            raise Error("retirement root changed")
        os.rmdir(root.name, dir_fd=parent_fd)
        os.fsync(parent_fd)
    finally:
        for fd in descriptors.values():
            os.close(fd)
        os.close(parent_fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="operation", required=True)
    for operation in ("materialize", "verify", "resolve", "retire"):
        sub = subs.add_parser(operation)
        sub.add_argument("--request", type=Path, required=True)
        if operation != "materialize":
            sub.add_argument("--manifest-digest", required=True)
        if operation == "resolve":
            sub.add_argument("--role", choices=ROLES, required=True)
            sub.add_argument("--path", required=True)
    args = parser.parse_args(argv)
    try:
        request = request_record(args.request)
        if args.operation == "materialize":
            value = materialize(request)
        elif args.operation == "resolve":
            value = resolve(request, args.manifest_digest, args.role, args.path)
        elif args.operation == "retire":
            value = retire(request, args.manifest_digest)
        else:
            verified(request, args.manifest_digest)
            value = {"verified": True, **result(Path(request["destination"]), args.manifest_digest)}
        print(json.dumps(value, sort_keys=True))
        return 0
    except (ValueError, OSError, UnicodeError) as error:
        print(f"member snapshot refused: {error}", file=sys.stderr)
        return 1
