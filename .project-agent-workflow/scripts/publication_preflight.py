"""Check explicit local or GitHub completion goals without publishing anything.

publication_preflight means an advisory record of exact target facts and disposable checks, not publication authority or adapted-product acceptance.
A local goal returns before Git, credentials or provider calls.
Compare declared Git dependencies separately from actual disposable patch application.
Fresh target observations cannot reuse a saved successful check when the facts change.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from urllib.parse import quote, urlsplit

MAX_PATHS = 64
MAX_PATH_BYTES = 200
MAX_BLOB_BYTES = 8 * 1024 * 1024
MAX_MATERIALIZED_BYTES = 32 * 1024 * 1024
MAX_CAPTURE_BYTES = 16 * 1024 * 1024
MAX_RECORD_BYTES = 256 * 1024
COMMAND_SECONDS = 60
REGULAR_MODES = {"100644", "100755"}
SUPPORT = {}
REPORT_KEYS = {"schema_version", "record_type", "goal", "phase", "result", "selection",
               "task_owner", "provider_context", "observations", "artifact", "base_preimages",
               "dependencies", "apply_check", "changes_from_startup", "previous_sha256",
               "blockers", "uncertainties"}


def _support(name):
    if name not in SUPPORT:
        path = Path(__file__).resolve().parent / (name + ".py")
        if path.is_symlink() or not path.is_file():
            raise RuntimeError("required installed support module is unavailable")
        identifier = "_" + __name__.replace(".", "_") + "_" + name
        spec = importlib.util.spec_from_file_location(identifier, path)
        if spec is None or spec.loader is None:
            raise RuntimeError("required installed support module cannot be loaded")
        module = importlib.util.module_from_spec(spec)
        sys.modules[identifier] = module
        spec.loader.exec_module(module)
        SUPPORT[name] = module
    return SUPPORT[name]


def _digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _git_env():
    return {"PATH": os.defpath, "LANG": "C", "LC_ALL": "C", "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull, "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1"}


def _run(argv, *, cwd, env, data=None, limit=MAX_CAPTURE_BYTES):
    result = _support("process_runtime").capture(
        argv, cwd=cwd, env=env, data=data, limit=limit, timeout=COMMAND_SECONDS,
        keep_stderr=False, description="read-only command")
    return result.returncode, result.stdout, result.stderr_digest


def _git(repo, *args):
    status, output, error_digest = _run(
        [_git_executable(), "--no-lazy-fetch", "-C", str(repo), *args], cwd=repo, env=_git_env(),
        limit=_support("parent_authority").MAX_FILE)
    if status:
        raise RuntimeError(f"read-only Git query failed: exit={status}, stderr={error_digest}")
    return output


def _git_executable():
    executable = shutil.which("git", path=os.defpath)
    if executable is None:
        raise RuntimeError("trusted system Git is unavailable")
    return executable


def _custody(repo, operation):
    """Read the existing guard without ambient executables or credentials."""
    guard = Path(__file__).resolve().with_name("worktree_guard.py")
    if guard.is_symlink() or not guard.is_file():
        raise RuntimeError("required installed task guard is unavailable")
    code = """
import importlib.util,json,os,sys
from pathlib import Path
sys.pycache_prefix=os.devnull
spec=importlib.util.spec_from_file_location("_publication_preflight_guard",sys.argv[1])
guard=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=guard
spec.loader.exec_module(guard)
repo=Path(sys.argv[3])
if sys.argv[2]=="root":
    result=str(guard.repository_root(repo))
elif sys.argv[2]=="origin":
    result=guard.canonical_origin(repo)
elif sys.argv[2]=="owner":
    binding=guard.find_binding(repo)
    if binding is None:
        raise ValueError("a verified current task owner is required")
    result={"owner_id":binding.record["owner"]["id"],"task":binding.label,"source_ref":binding.source_ref}
else:
    raise ValueError("unsupported custody read")
print(json.dumps(result))
"""
    environment = _git_env()
    environment["PATH"] = str(Path(_git_executable()).parent)
    status, output, error_digest = _run(
        [sys.executable, "-I", "-S", "-B", "-c", code, str(guard), operation, str(repo)],
        cwd=repo, env=environment, limit=MAX_RECORD_BYTES)
    if status:
        raise RuntimeError(f"existing task custody read failed: exit={status}, stderr={error_digest}")
    return json.loads(output)


def _path(value):
    path = PurePosixPath(value)
    if (value in {"", "."} or path.is_absolute() or path.as_posix() != value or "\\" in value
            or any(part in {"", ".", ".."} or part.casefold() == ".git" for part in path.parts)
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise ValueError("an exact normalized repository file path is required")
    if len(value.encode("utf-8")) > MAX_PATH_BYTES:
        raise ValueError("repository file path exceeds its byte bound")
    return value


def _oid(value):
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{40}", value) is None:
        raise ValueError("an exact SHA-1 GitHub commit or object identity is required")
    return value


def _repository(value):
    if (not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+", value) is None
            or value.split("/")[1] in {".", ".."}):
        raise ValueError("an exact GitHub owner/repository is required")
    return value


def _origin_repository(repo):
    origin = _custody(repo, "origin")
    parsed = urlsplit(origin)
    if parsed.hostname != "github.com" or parsed.port not in {None, 22, 443, 9418}:
        raise ValueError("this read-only checker requires an explicit github.com canonical origin")
    return origin, _repository(parsed.path.removeprefix("/"))


def _owner(repo):
    return _custody(repo, "owner")


def _entries(repo, commit, paths):
    if _git(repo, "cat-file", "-t", commit).strip() != b"commit":
        raise ValueError("source identity must name an existing commit")
    result = {path: None for path in paths}
    raw = _git(repo, "--literal-pathspecs", "ls-tree", "--full-tree", "-l", "-z", commit, "--", *paths)
    for record in raw.split(b"\0"):
        if not record:
            continue
        header, separator, raw_path = record.partition(b"\t")
        fields = header.split()
        path = raw_path.decode("utf-8")
        if not separator or len(fields) != 4 or path not in result or result[path] is not None:
            raise ValueError("source metadata is not an exact file selection")
        mode, kind, oid, size = (field.decode("ascii") for field in fields)
        result[path] = {"mode": mode, "type": kind, "oid": _oid(oid),
                        "size": None if size == "-" else int(size)}
    return result


def _artifact(repo, source_base, source_head, paths, required):
    all_paths = sorted(set(paths) | set(required))
    before = _entries(repo, source_base, all_paths)
    after = _entries(repo, source_head, all_paths)
    for path in paths:
        for entry in (before[path], after[path]):
            if entry is not None and (entry["type"] != "blob" or entry["mode"] not in REGULAR_MODES):
                raise ValueError("selected directories, symlinks and gitlinks cannot be safely materialized: " + path)
    patch = _git(repo, "--literal-pathspecs", "diff", "--binary", "--full-index", "--no-ext-diff",
                 "--no-textconv", "--no-renames", "--no-color", "--src-prefix=a/", "--dst-prefix=b/",
                 source_base, source_head, "--", *paths)
    changed = [path for path in paths if before[path] != after[path]]
    return {"sha256": _digest(patch), "changed_paths": changed,
            "unobserved_planned_paths": [path for path in paths if before[path] is None and after[path] is None],
            "source_base_entries": before, "source_head_entries": after}, patch


def _json_frames(raw):
    decoder = json.JSONDecoder(object_pairs_hook=_support("parent_authority").unique_object)
    text = raw.decode("utf-8")
    position = 0
    result = []
    while position < len(text):
        while position < len(text) and text[position].isspace():
            position += 1
        if position == len(text):
            break
        value, position = decoder.raw_decode(text, position)
        result.append(value)
    return result


class _GitHub:
    """Use the already-established system CLI/account context; never establish one by assertion."""

    def __init__(self, repo, expected_account, *, provider_configured, task_authorized):
        if not provider_configured or not task_authorized or not expected_account:
            raise ValueError("independently established provider context and exact task authorization are required")
        executable = shutil.which("gh", path=os.defpath)
        if executable is None:
            raise RuntimeError("trusted system GitHub CLI is unavailable; no installation or alternate route is attempted")
        self.executable = Path(executable).resolve()
        info = self.executable.stat()
        if (not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111 or info.st_mode & 0o022
                or info.st_uid not in {0, os.getuid()}):
            raise ValueError("configured GitHub CLI is not a trusted installed executable")
        self.executable_identity = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        self.repo = repo
        self.expected_account = expected_account
        self.actual_account = None
        keys = ("HOME", "GH_CONFIG_DIR", "XDG_CONFIG_HOME", "GH_TOKEN", "GITHUB_TOKEN",
                "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
        self.environment = {key: os.environ[key] for key in keys if key in os.environ}
        self.environment.update(PATH=os.defpath, LANG="C.UTF-8", LC_ALL="C.UTF-8",
                                GH_PROMPT_DISABLED="1", GH_PAGER="cat")
        self.credential_source = next((key for key in ("GH_TOKEN", "GITHUB_TOKEN")
                                       if self.environment.get(key)), "existing_cli_authentication")
        directory = self.environment.get("GH_CONFIG_DIR") or str(
            Path(self.environment.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")) / "gh")
        self.config_reference_digest = _digest(directory.encode())
        directory = Path(__file__).resolve().parent
        self.scripts = directory.parent if directory.name == "project_workflow" else directory

    def _authorize(self, operation, target):
        status, _output, error_digest = _run(
            [sys.executable, "-I", "-S", "-B", str(self.scripts / "check-external-service-policy.py"), "authorize",
             "github", "read", operation, "--provider-configured", "--task-authorized",
             "--target", target, "--effect", "ordinary"],
            cwd=self.repo, env={"PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                               "PYTHONDONTWRITEBYTECODE": "1", "PYTHONSAFEPATH": "1",
                               "PYTHONNOUSERSITE": "1"}, limit=65536)
        if status:
            raise RuntimeError(f"existing external-service policy refused {operation}: exit={status}, stderr={error_digest}")

    def _command(self, endpoint, query, *, paginate=False):
        info = self.executable.stat()
        if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns) != self.executable_identity:
            raise RuntimeError("the established GitHub CLI command context changed")
        argv = [str(self.executable), "api", "--hostname", "github.com", "--method", "GET", endpoint]
        if paginate:
            argv.append("--paginate")
        argv.extend(["--jq", query])
        status, output, error_digest = _run(argv, cwd=self.repo, env=self.environment)
        if status:
            raise RuntimeError(f"GitHub read failed: exit={status}, stderr={error_digest}; failure is not absence")
        return output

    def _identity(self):
        # These flags attest a context the parent has already independently established.
        # The identity read rechecks that context; it does not bootstrap permission.
        self._authorize("identity.read", "github.com:account:" + self.expected_account)
        account = self._command("user", ".login").decode("utf-8").strip()
        if not account or account.casefold() != self.expected_account.casefold():
            raise ValueError("the existing GitHub account differs from the established task context")
        self.actual_account = account

    def _api(self, operation, repository, endpoint, query, *, paginate=False):
        self._identity()
        self._authorize(operation, repository + ":" + endpoint)
        return _json_frames(self._command(endpoint, query, paginate=paginate))

    def _one(self, operation, repository, endpoint, query):
        frames = self._api(operation, repository, endpoint, query)
        if len(frames) != 1 or not isinstance(frames[0], dict):
            raise ValueError("GitHub metadata is missing or ambiguous")
        return frames[0]

    def repository(self, repository):
        data = self._one("repository.read", repository, "repos/" + repository,
                         "{full_name,default_branch,owner:.owner.login,permissions:{push:.permissions.push}}")
        if not isinstance(data.get("full_name"), str) or data["full_name"].casefold() != repository.casefold():
            raise ValueError("GitHub returned a different canonical repository")
        if not isinstance(data.get("owner"), str) or not data["owner"]:
            raise ValueError("GitHub repository ownership is unknown")
        return data

    def reference(self, repository, ref):
        endpoint = "repos/" + repository + "/git/matching-refs/" + quote(ref.removeprefix("refs/"), safe="/") + "?per_page=100"
        query = ".[]|select(.ref==" + json.dumps(ref) + ")|{ref,object:{type:.object.type,sha:.object.sha}}"
        frames = self._api("reference.read", repository, endpoint, query, paginate=True)
        if not frames:
            return None
        if len(frames) != 1 or frames[0].get("ref") != ref or frames[0].get("object", {}).get("type") != "commit":
            raise ValueError("GitHub reference is ambiguous or does not identify a commit")
        return _oid(frames[0]["object"]["sha"])

    def pull_request(self, repository, number):
        return self._one("pull_request.read", repository, f"repos/{repository}/pulls/{number}",
                         "{number,state,head:{ref:.head.ref,sha:.head.sha,repository:.head.repo.full_name,"
                         "repository_owner:.head.repo.owner.login},base:{ref:.base.ref,sha:.base.sha,repository:.base.repo.full_name}}")

    def tree(self, repository, commit, paths):
        data = self._one("commit.read", repository, f"repos/{repository}/git/commits/{commit}", "{sha,tree:.tree.sha}")
        if data.get("sha") != commit:
            raise ValueError("GitHub returned a different immutable commit")
        tree = _oid(data.get("tree"))
        query = "{sha,truncated,tree:[.tree[]|select(.path as $p|" + json.dumps(paths) + "|index($p))|{path,mode,type,sha,size}]}"
        data = self._one("tree.read", repository, f"repos/{repository}/git/trees/{tree}?recursive=1", query)
        if data.get("sha") != tree or data.get("truncated") is not False or not isinstance(data.get("tree"), list):
            raise RuntimeError("GitHub tree is missing, truncated or changed; absent paths are not established")
        result = {path: None for path in paths}
        for entry in data["tree"]:
            path = entry.get("path")
            if path not in result or result[path] is not None:
                raise ValueError("GitHub tree contains an ambiguous or unselected path")
            size = entry.get("size")
            if size is not None and (type(size) is not int or size < 0):
                raise ValueError("GitHub blob size is invalid")
            result[path] = {"mode": entry.get("mode"), "type": entry.get("type"),
                            "oid": _oid(entry.get("sha")), "size": size}
        return result

    def blob(self, repository, entry):
        oid = entry["oid"]
        data = self._one("blob.read", repository, f"repos/{repository}/git/blobs/{oid}", "{sha,encoding,size,content}")
        if (data.get("sha") != oid or data.get("encoding") != "base64"
                or data.get("size") != entry["size"] or not isinstance(data.get("content"), str)):
            raise ValueError("GitHub blob metadata differs from its captured immutable identity")
        raw = base64.b64decode(data["content"].replace("\n", ""), validate=True)
        return _verify_blob(raw, entry)

    def context(self):
        return {"account": self.actual_account, "command": str(self.executable),
                "credential_source": self.credential_source,
                "config_reference_digest": self.config_reference_digest}


def _snapshot(client, repository, base_ref, head_repository, head_ref, pr):
    metadata = client.repository(repository)
    base = client.reference(repository, base_ref)
    if base is None:
        raise ValueError("the exact remote base reference is absent")
    pull = client.pull_request(repository, pr) if pr is not None else None
    if pull is not None:
        if (pull.get("number") != pr or pull.get("base", {}).get("repository", "").casefold() != repository.casefold()
                or "refs/heads/" + str(pull.get("base", {}).get("ref")) != base_ref
                or not isinstance(pull.get("head", {}).get("repository"), str)
                or pull["head"]["repository"].casefold() != head_repository.casefold()
                or "refs/heads/" + str(pull["head"].get("ref")) != head_ref):
            raise ValueError("the exact PR base/head repository or reference differs from the declared target")
        _oid(pull["head"].get("sha"))
        _oid(pull["base"].get("sha"))
    head_metadata = metadata if head_repository.casefold() == repository.casefold() else client.repository(head_repository)
    head = client.reference(head_repository, head_ref)
    return {"repository": metadata, "base": {"repository": repository, "ref": base_ref, "commit": base},
            "head": {"repository": head_repository, "ref": head_ref, "commit": head,
                     "repository_owner": head_metadata["owner"], "permissions": head_metadata["permissions"]},
            "pr": pull}


def _verify_blob(raw, entry):
    if len(raw) != entry["size"] or len(raw) > MAX_BLOB_BYTES:
        raise ValueError("captured base blob size differs or exceeds its bound")
    oid = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    if oid != entry["oid"]:
        raise ValueError("captured base blob content differs from its immutable Git identity")
    return raw


def _base_blob(repo, client, repository, entry):
    oid = entry["oid"]
    status, output, error_digest = _run([_git_executable(), "--no-lazy-fetch", "-C", str(repo), "cat-file", "--batch"],
                                      cwd=repo, env=_git_env(), data=(oid + "\n").encode())
    if status:
        raise RuntimeError(f"local immutable object read failed: exit={status}, stderr={error_digest}")
    if output == (oid + " missing\n").encode():
        return client.blob(repository, entry)
    header, separator, rest = output.partition(b"\n")
    if not separator or header != f"{oid} blob {entry['size']}".encode() or len(rest) != entry["size"] + 1 or not rest.endswith(b"\n"):
        raise ValueError("local immutable object is corrupt or differs from captured metadata; no alternate read is attempted")
    return _verify_blob(rest[:-1], entry)


def _apply(repo, client, repository, paths, entries, patch):
    if not patch:
        return {"exit_status": None, "not_run_reason": "selected_artifact_not_yet_available"}
    present = [entries[path] for path in paths if entries[path] is not None]
    if any(entry["type"] != "blob" or entry["mode"] not in REGULAR_MODES for entry in present):
        return {"exit_status": None, "not_run_reason": "captured_base_mode_not_safely_materializable"}
    if (any(type(entry["size"]) is not int or entry["size"] > MAX_BLOB_BYTES for entry in present)
            or sum(entry["size"] for entry in present) > MAX_MATERIALIZED_BYTES):
        return {"exit_status": None, "not_run_reason": "captured_base_exceeds_materialization_bound"}
    with tempfile.TemporaryDirectory(prefix="publication-preflight-") as temporary:
        root = Path(temporary)
        if os.pathsep in str(root.parent):
            raise ValueError("temporary directory cannot express an isolated Git discovery boundary")
        cache = {}
        for path in paths:
            entry = entries[path]
            if entry is None:
                continue
            if entry["oid"] not in cache:
                cache[entry["oid"]] = _base_blob(repo, client, repository, entry)
            destination = root.joinpath(*PurePosixPath(path).parts)
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            destination.write_bytes(cache[entry["oid"]])
            destination.chmod(0o755 if entry["mode"] == "100755" else 0o644)
        env = _git_env()
        env["GIT_CEILING_DIRECTORIES"] = str(root.parent)
        status, output, error_digest = _run([_git_executable(), "--no-lazy-fetch", "-C", str(root), "apply", "--check", "--binary", "-"],
                                          cwd=root, env=env, data=patch)
        return {"exit_status": status, "not_run_reason": None,
                "stdout_sha256": _digest(output), "stderr_sha256": error_digest}


def _previous(path):
    authority = _support("parent_authority")
    path = path.absolute()
    with os.fdopen(authority.open_owned(path), "rb") as stream:
        before = os.fstat(stream.fileno())
        if stat.S_IMODE(before.st_mode) & 0o077:
            raise ValueError("previous startup observation must be private; its mode is not changed")
        if before.st_size > MAX_RECORD_BYTES:
            raise ValueError("previous startup observation exceeds its byte bound")
        raw = stream.read(MAX_RECORD_BYTES + 1)
        after = os.fstat(stream.fileno())
        if (len(raw) > MAX_RECORD_BYTES
                or (before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                or not os.path.samestat(after, path.stat(follow_symlinks=False))):
            raise ValueError("previous startup observation changed during its bounded read")
    data = authority.parse_record(raw)
    if (set(data) != REPORT_KEYS or type(data.get("schema_version")) is not int or data["schema_version"] != 1
            or data.get("record_type") != "publication_preflight" or data.get("goal") != "github"
            or data.get("phase") != "startup" or not isinstance(data.get("selection"), dict)
            or not isinstance(data.get("observations"), dict) or not isinstance(data.get("artifact"), dict)
            or not isinstance(data.get("task_owner"), dict) or not isinstance(data.get("provider_context"), dict)):
        raise ValueError("previous input is not an original GitHub startup observation; it grants no authority")
    for field in ("repository", "expected_account"):
        value = data["selection"].get(field)
        if not isinstance(value, str) or not value:
            raise ValueError("previous startup repository and account must be nonempty strings")
    observations = data["observations"]
    if (data.get("result") != "checked" or data.get("blockers") != []
            or not isinstance(observations.get("before"), dict)
            or not isinstance(observations.get("after"), dict)
            or observations["before"] != observations["after"]):
        raise ValueError("previous startup was blocked or unstable; retain its original and perform a new startup check")
    return data, _digest(raw)


def _check(repo, selection, client, *, owner, previous=None):
    artifact, patch = _artifact(repo, selection["source_base"], selection["source_head"],
                                selection["paths"], selection["required_paths"])
    before = _snapshot(client, selection["repository"], selection["base_ref"],
                       selection["head_repository"], selection["head_ref"], selection["pr"])
    ancestors = {str(parent) for path in selection["paths"] for parent in PurePosixPath(path).parents
                 if str(parent) != "."}
    paths = sorted(set(selection["paths"]) | set(selection["required_paths"]) | ancestors)
    captured = client.tree(selection["repository"], before["base"]["commit"], paths)
    non_directory_ancestors = [path for path in sorted(ancestors) if captured[path] is not None
                              and (captured[path]["type"], captured[path]["mode"]) != ("tree", "040000")]
    blockers = ["base_ancestor_not_directory:" + path for path in non_directory_ancestors]
    preimages = []
    for path in selection["paths"]:
        expected, actual = artifact["source_base_entries"][path], captured[path]
        preimages.append({"path": path, "expected": expected, "captured": actual})
        if expected != actual:
            blockers.append("base_preimage_differs:" + path)
    dependencies = []
    for path in selection["required_paths"]:
        expected, actual = artifact["source_head_entries"][path], captured[path]
        if expected is None:
            result = "required_path_absent_in_source"
        elif expected["type"] != "blob" or expected["mode"] not in REGULAR_MODES:
            result = "required_representation_not_verified"
        elif expected == actual:
            result = "present_at_base"
        elif path in artifact["changed_paths"]:
            result = "provided_by_selected_artifact"
        else:
            result = "required_path_missing_or_different_at_base"
        dependencies.append({"path": path, "expected": expected, "captured": actual, "result": result})
        if result not in {"present_at_base", "provided_by_selected_artifact"}:
            blockers.append(result + ":" + path)
    if non_directory_ancestors:
        # Git's check-only mode can miss this real-application failure.
        apply = {"exit_status": None, "not_run_reason": "captured_base_ancestor_not_directory"}
    else:
        apply = _apply(repo, client, selection["repository"], selection["paths"], captured, patch)
    if apply["exit_status"] != 0:
        blockers.append(apply["not_run_reason"] or "actual_patch_application_check_failed")
    if artifact["unobserved_planned_paths"]:
        blockers.append("planned_paths_not_yet_observed_in_source")
    after = _snapshot(client, selection["repository"], selection["base_ref"],
                      selection["head_repository"], selection["head_ref"], selection["pr"])
    owner_after = owner()
    if before != after:
        blockers.append("remote_target_changed_during_check")
    if after["head"]["permissions"].get("push") is not True:
        blockers.append("head_write_capability_not_established")
    if after["pr"] is not None:
        pr = after["pr"]
        if (pr.get("state") != "open" or pr["head"]["sha"] != after["head"]["commit"]
                or pr["base"]["sha"] != after["base"]["commit"]):
            blockers.append("existing_pr_state_or_head_base_conflict")
    current_owner = owner()
    if current_owner != owner_after:
        blockers.append("task_assignment_changed_during_check")
    context = client.context()
    changes = []
    previous_digest = None
    if previous is not None:
        prior, previous_digest = previous
        for key, current in (("selection", selection), ("task_owner", current_owner),
                             ("provider_context", context), ("artifact", artifact)):
            if prior.get(key) != current:
                changes.append(key)
        if prior["observations"].get("after") != after:
            changes.append("remote_target")
        if changes:
            blockers.append("startup_observations_or_selected_target_changed")
    return {"schema_version": 1, "record_type": "publication_preflight", "goal": "github",
            "phase": "prepublication" if previous is not None else "startup",
            "result": "blocked" if blockers else "checked", "selection": selection,
            "task_owner": current_owner, "provider_context": context,
            "observations": {"before": before, "after": after}, "artifact": artifact,
            "base_preimages": preimages, "dependencies": dependencies, "apply_check": apply,
            "changes_from_startup": changes, "previous_sha256": previous_digest,
            "blockers": blockers,
            "uncertainties": ["Only declared Git dependencies were compared; semantic completeness requires parent design and independent review.",
                              "Task custody, repository ownership and push capability do not establish exclusive remote-writer assignment, branch-rule compliance or external-write authority.",
                              "No local acceptance or saved check accepts an adapted product; use existing exact-target review, validation and publication gates."]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--goal", choices=("local", "github"), required=True)
    parser.add_argument("--phase", choices=("startup", "prepublication"), default="startup")
    parser.add_argument("--source-base")
    parser.add_argument("--source-head")
    parser.add_argument("--path", action="append", default=[], dest="paths")
    parser.add_argument("--required-path", action="append", default=[], dest="required_paths")
    parser.add_argument("--base-ref")
    parser.add_argument("--head-ref")
    parser.add_argument("--head-repository")
    parser.add_argument("--pr", type=int)
    parser.add_argument("--expected-account", help="Account already authenticated by the parent's independent exact-context preflight")
    parser.add_argument("--provider-configured", action="store_true", help="Attest existing authenticated context, never bootstrap it")
    parser.add_argument("--task-authorized", action="store_true", help="Attest the existing exact read scope; grants no publication permission")
    parser.add_argument("--previous-check", type=Path)
    args = parser.parse_args(argv)
    if args.goal == "local":
        print(json.dumps({"schema_version": 1, "record_type": "publication_preflight", "goal": "local",
                          "phase": args.phase, "result": "not_required"}, sort_keys=True))
        return 0
    try:
        if not args.provider_configured or not args.task_authorized or not args.expected_account:
            raise ValueError("GitHub reads require independently established provider context and exact task authorization")
        if not args.paths or len(set(args.paths + args.required_paths)) > MAX_PATHS:
            raise ValueError("declare a nonempty bounded exact file selection")
        if len(set(args.paths)) != len(args.paths) or len(set(args.required_paths)) != len(args.required_paths):
            raise ValueError("duplicate exact path declarations are not accepted")
        paths = sorted(_path(path) for path in args.paths)
        required = sorted(_path(path) for path in args.required_paths)
        source_base, source_head = _oid(args.source_base), _oid(args.source_head)
        repo = Path(_custody(Path.cwd(), "root"))
        initial_owner = _owner(repo)
        origin, repository = _origin_repository(repo)
        for ref in (args.base_ref, args.head_ref):
            if not isinstance(ref, str) or not ref.startswith("refs/heads/"):
                raise ValueError("declare exact full refs/heads/ base and head references")
            _git(repo, "check-ref-format", ref)
        if args.pr is not None and args.pr <= 0:
            raise ValueError("existing PR number must be positive")
        if (args.phase == "prepublication") != (args.previous_check is not None):
            raise ValueError("prepublication requires the original startup check; startup does not replace one")
        previous = _previous(args.previous_check) if args.previous_check is not None else None
        if previous is not None:
            old = previous[0]["selection"]
            if (old.get("repository", "").casefold() != repository.casefold()
                    or old.get("expected_account", "").casefold() != args.expected_account.casefold()):
                raise ValueError("previous observation belongs to a different repository or account; do not transfer its scope")
        selection = {"origin": origin, "repository": repository, "base_ref": args.base_ref,
                     "head_repository": _repository(args.head_repository or repository), "head_ref": args.head_ref,
                     "pr": args.pr, "source_base": source_base, "source_head": source_head,
                     "paths": paths, "required_paths": required, "expected_account": args.expected_account}
        client = _GitHub(repo, args.expected_account, provider_configured=args.provider_configured,
                         task_authorized=args.task_authorized)
        report = _check(repo, selection, client, owner=lambda: _owner(repo), previous=previous)
        if report["task_owner"] != initial_owner:
            report["blockers"].append("task_assignment_changed_during_check")
            report["result"] = "blocked"
        print(json.dumps(report, ensure_ascii=False, sort_keys=True))
        return 0 if report["result"] == "checked" else 1
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as error:
        print(json.dumps({"schema_version": 1, "record_type": "publication_preflight", "goal": "github",
                          "phase": args.phase, "result": "unavailable", "error": str(error)},
                         ensure_ascii=False, sort_keys=True))
        return 2
