"""Materialize accepted Git controls without admitting member execution.

The parent supplies the accepted publication ref and pins the returned manifest
digest. Filesystem ownership and modes are identity checks, not a sandbox against
the same OS user. Native registration and member admission belong to integration.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
from types import ModuleType
from urllib.parse import urlsplit, urlunsplit


SCHEMA = 1
MAX_FILE = 32 * 1024 * 1024
LOCAL_PROCESSES: ModuleType | None = None
MAX_TOTAL = 256 * 1024 * 1024
OID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
OPERATION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
# Filesystem kinds whose mount row device and descriptor device always agree
# and whose inode numbers are unique within that one device. Other kinds bind
# through their own rules in PhysicalView.verify_binding and are admitted to
# the physical projection only once their projection proof exists.
LEGACY_FILESYSTEMS = frozenset({"ext4", "xfs", "tmpfs"})
# Kinds admitted to the physical projection proof. A kind joins this set
# only when its projection proof exists; binding alone never admits it.
# Overlay is admitted through two proofs: comparisons within one overlay
# view, and comparisons crossing between an overlay view and another unit,
# which reject_mount_alias proves through the view's base layers and
# refuses whenever that layer correspondence is unproven.
PROJECTION_FILESYSTEMS = LEGACY_FILESYSTEMS | {"btrfs", "overlay"}
STATX_SUBVOL = 0x00008000
STATX_BASIC = 0x000007FF


def file_identity_of(node: dict) -> tuple:
    """Identity of the file itself, within its coordinate unit.

    For the legacy kinds and for one overlay view this is the descriptor
    device and inode number. A btrfs node's coordinate unit is its mount
    row's superblock device instead, and its identity is that device, the
    subvolume identity recorded on the node, and the inode number, which is
    unique only within one subvolume.
    """
    info = node["info"]
    if "unit" in node:
        subvolume = node.get("subvolume")
        if subvolume is None:
            subvolume = node["subvolume"] = subvolume_id(node["fd"])
        return (node["unit"], subvolume, info.st_ino)
    return (info.st_dev, info.st_ino)


def subvolume_id(fd: int) -> int | None:
    """Return the statx subvolume identity of a pinned descriptor, if any.

    The value is meaningful only for filesystems that expose one (btrfs);
    callers combine it with the mount row's filesystem kind and never treat
    its presence alone as evidence of kind. None means the kernel did not
    supply the field, which callers treat as unavailable evidence.
    """
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        buffer = ctypes.create_string_buffer(256)
        if libc.statx(fd, b"", 0x1000, STATX_BASIC | STATX_SUBVOL, buffer):
            return None
        mask = ctypes.c_uint32.from_buffer(buffer, 0).value
        if not mask & STATX_SUBVOL:
            return None
        return ctypes.c_uint64.from_buffer(buffer, 160).value
    except (AttributeError, OSError, ValueError):
        return None


class AuthorityError(ValueError):
    """An authority input is absent, divergent or unsafe."""


class AuthorityArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # argparse's default diagnostics interpolate caller-supplied values,
        # and its exit code would bypass the refusal contract of main().
        raise AuthorityError("invalid command arguments; use --help for syntax")


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def plain_path(path: Path, *, exists: bool = True) -> Path:
    path = path.absolute()
    if any(part in {".", ".."} for part in path.parts):
        raise AuthorityError("path traversal is not an authority identity")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        if current.is_symlink():
            raise AuthorityError("authority path contains a symlink")
    if exists and not path.exists():
        raise AuthorityError("authority path is missing")
    return path


def open_regular(path: Path) -> int:
    """Walk exact components without following a substituted parent or FIFO."""
    path = plain_path(path)
    directory = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for component in path.parts[1:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                     dir_fd=directory)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise AuthorityError("authority input must be a regular file")
            if not os.path.samestat(info, path.stat(follow_symlinks=False)):
                raise AuthorityError("authority path changed during opening")
            return fd
        except BaseException:
            os.close(fd)
            raise
    finally:
        os.close(directory)


def open_owned(path: Path) -> int:
    fd = open_regular(path)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) & 0o022:
            raise AuthorityError("authority file must be owned, single-link and regular")
        return fd
    except BaseException:
        os.close(fd)
        raise


def runtime_digest(path: Path) -> str:
    fd = open_regular(path)
    try:
        before = os.fstat(fd)
        if before.st_size > MAX_FILE:
            raise AuthorityError("runtime executable exceeds its byte bound")
        hasher = hashlib.sha256()
        total = 0
        while chunk := os.read(fd, min(65536, MAX_FILE + 1 - total)):
            total += len(chunk)
            if total > MAX_FILE:
                raise AuthorityError("runtime executable exceeds its byte bound")
            hasher.update(chunk)
        after = os.fstat(fd)
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns
        ) or not os.path.samestat(after, path.stat(follow_symlinks=False)):
            raise AuthorityError("runtime executable changed during reading")
        return "sha256:" + hasher.hexdigest()
    finally:
        os.close(fd)


def read_owned(path: Path, *, limit: int = MAX_FILE) -> bytes:
    fd = open_owned(path)
    try:
        before = os.fstat(fd)
        if before.st_size > limit:
            raise AuthorityError("authority input exceeds its byte bound")
        data = bytearray()
        while chunk := os.read(fd, min(65536, limit + 1 - len(data))):
            data.extend(chunk)
            if len(data) > limit:
                raise AuthorityError("authority input exceeds its byte bound")
        after = os.fstat(fd)
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns
        ) or not os.path.samestat(after, path.stat(follow_symlinks=False)):
            raise AuthorityError("authority file changed during reading")
        return bytes(data)
    finally:
        os.close(fd)


def unique_object(pairs: list[tuple[str, object]]) -> dict:
    value = {}
    for key, item in pairs:
        if key in value:
            raise AuthorityError("duplicate authority JSON key")
        value[key] = item
    return value


def parse_record(data: bytes) -> dict:
    try:
        value = json.loads(data, object_pairs_hook=unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AuthorityError("invalid authority JSON") from error
    if not isinstance(value, dict):
        raise AuthorityError("authority record must be an object")
    return value


def read_record(path: Path) -> dict:
    return parse_record(read_owned(path))


def relative_path(value: str) -> str:
    path = PurePosixPath(value)
    if (
        not value or path.is_absolute() or path.as_posix() != value
        or ".." in path.parts or "\\" in value
        or any(ord(char) < 32 for char in value)
    ):
        raise AuthorityError("invalid exact authority inventory path")
    return value


def _local_processes() -> ModuleType:
    global LOCAL_PROCESSES
    if LOCAL_PROCESSES is None:
        path = Path(__file__).resolve().with_name("process_runtime.py")
        if path.is_symlink() or not path.is_file():
            raise AuthorityError("required local process support is unavailable")
        with path.open("rb") as stream:
            source = stream.read(2 * 1024 * 1024 + 1)
        if len(source) > 2 * 1024 * 1024:
            raise AuthorityError("local process support exceeds its resource bound")
        module = ModuleType(__name__ + "_local_processes")
        module.__file__ = str(path)
        sys.modules[module.__name__] = module
        exec(compile(source, str(path), "exec"), module.__dict__)
        LOCAL_PROCESSES = module
    return LOCAL_PROCESSES


def git(repo: Path, *args: str) -> bytes:
    runtime = _local_processes()
    try:
        completed = runtime.immutable_git_capture(
            repo, *args, timeout=60, limit=MAX_FILE, keep_stderr=False)
    except runtime.GitCapabilityError as error:
        raise AuthorityError(str(error)) from error
    except (OSError, RuntimeError) as error:
        raise AuthorityError("accepted repository Git query refused") from error
    if completed.returncode:
        raise AuthorityError("accepted repository Git query refused")
    return completed.stdout


def repository_identity(repo: Path) -> dict:
    repo = plain_path(repo)
    common = plain_path(Path(git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir").decode().strip()))
    origin = git(repo, "remote", "get-url", "origin").decode().strip()
    if re.fullmatch(r"[^/@:\s]+@[^/:\s]+:[^:\s]+", origin):
        host, path = origin.split("@", 1)[1].split(":", 1)
        origin = f"ssh://{host.lower()}/{path.removesuffix('.git')}"
    else:
        url = urlsplit(origin)
        if (
            url.scheme not in {"https", "ssh", "git"} or not url.hostname
            or url.username or url.password or url.query or url.fragment
            or url.path in {"", "/"}
        ):
            raise AuthorityError("repository requires a credential-free canonical origin")
        port = f":{url.port}" if url.port is not None else ""
        origin = urlunsplit((url.scheme, url.hostname.lower() + port, url.path.removesuffix(".git"), "", ""))
    info = common.stat()
    return {
        "common_git_dir": str(common), "device": info.st_dev, "inode": info.st_ino,
        "origin_digest": digest(origin.encode()),
    }


def accepted_inventory(repo: Path, commit: str, accepted_ref: str) -> list[dict]:
    if not OID.fullmatch(commit) or not re.fullmatch(r"refs/heads/[A-Za-z0-9._/-]+", accepted_ref):
        raise AuthorityError("accepted source must name an exact commit and local publication ref")
    if git(repo, "cat-file", "-t", commit).strip() != b"commit":
        raise AuthorityError("accepted source is not a Git commit")
    # The parent owns this ref selector; no member-supplied selector is admitted.
    git(repo, "merge-base", "--is-ancestor", commit, accepted_ref)
    entries = []
    total = 0
    for raw in git(repo, "ls-tree", "-r", "-z", commit).split(b"\0"):
        if not raw:
            continue
        header, raw_path = raw.split(b"\t", 1)
        mode, kind, oid = header.decode().split()
        path = relative_path(raw_path.decode("utf-8"))
        if kind != "blob" or mode not in {"100644", "100755"} or not OID.fullmatch(oid):
            raise AuthorityError("tracked symlink, gitlink or unsupported authority object")
        content = git(repo, "cat-file", "blob", oid)
        total += len(content)
        if total > MAX_TOTAL:
            raise AuthorityError("accepted authority tree exceeds its byte bound")
        entries.append({"path": path, "oid": oid, "mode": mode, "sha256": digest(content), "size": len(content)})
    if not entries:
        raise AuthorityError("accepted authority inventory is empty")
    return sorted(entries, key=lambda entry: entry["path"])


def runtime_inventory() -> dict:
    """Pin executable inputs; native/host confinement remains a separate gate.

    Python runs with -I -S. The caller must also pin its standard-library inputs;
    this inventory deliberately does not claim their closure is proven.
    """
    result = {}
    for name, path in (("python", Path(sys.executable).resolve()), ("git", Path(shutil.which("git", path=os.defpath) or ""))):
        if not path.is_absolute() or not path.is_file():
            raise AuthorityError("runtime executable is unavailable")
        path = plain_path(path.resolve())
        result[name] = {"path": str(path), "sha256": runtime_digest(path)}
    return {"executables": result, "stdlib_closure_verified": False, "native_entrypoint_verified": False}


def verify_runtime(value: dict) -> None:
    if value != runtime_inventory():
        raise AuthorityError("runtime capability inventory changed")


def owned_directory(path: Path) -> None:
    plain_path(path)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise AuthorityError("parent authority directory must be owned and private")


def mount_view() -> list[dict]:
    """Read only the current Linux kernel view; callers cannot supply a table."""
    if not sys.platform.startswith("linux"):
        raise AuthorityError("physical authority placement requires Linux mountinfo")
    # /proc/self names the reading process itself. A numeric /proc entry for
    # that process is absent in some sandboxed pid namespaces, while the
    # kernel view through /proc/self is the same current-process view.
    with open("/proc/self/mountinfo", "rb") as stream:
        raw = stream.read(MAX_FILE + 1)
    if not raw or len(raw) > MAX_FILE:
        raise AuthorityError("mount view is missing or exceeds its byte bound")
    return parse_mount_view(raw)


def parse_mount_view(raw: bytes) -> list[dict]:
    def decode(value: str) -> PurePosixPath:
        if re.search(r"\\(?!040|011|012|134)", value):
            raise AuthorityError("unsupported mount path escape")
        value = re.sub(r"\\(040|011|012|134)", lambda match: chr(int(match[1], 8)), value)
        path = PurePosixPath(value)
        if not path.is_absolute() or ".." in path.parts:
            raise AuthorityError("invalid mount path")
        return path

    def scan_overlay_escapes(value: str, *, split: bool) -> list[str]:
        # A layer path in the raw option text carries two layers of
        # escaping: mountinfo shows a backslash as \134, and in the
        # option string the kernel received, a ':' that belongs to one
        # path was escaped with that backslash. The scan therefore
        # works on the raw text and is escape-aware: \134 followed by
        # ':' is one literal colon inside a path, \134\134 is one
        # literal backslash, the other octal escapes decode as in
        # decode(), and any other use of \134 cannot be interpreted
        # reliably, so it refuses the record instead of naming
        # unrelated directories. With split set, a bare ':' separates
        # the joined lower layer paths; without it, a bare ':' is one
        # literal colon, as in a single upperdir or workdir path.
        parts, current, index = [], [], 0
        while index < len(value):
            char = value[index]
            if char == "\\":
                escape = value[index + 1:index + 4]
                if escape not in ("040", "011", "012", "134"):
                    raise AuthorityError("unsupported mount path escape")
                unit = chr(int(escape, 8))
                index += 4
                if unit != "\\":
                    current.append(unit)
                elif index < len(value) and value[index] == ":":
                    current.append(":")
                    index += 1
                elif value[index:index + 4] == "\\134":
                    current.append("\\")
                    index += 4
                else:
                    raise AuthorityError("unsupported overlay lowerdir escape")
                continue
            if char == ":" and split:
                parts.append("".join(current))
                current = []
            else:
                current.append(char)
            index += 1
        parts.append("".join(current))
        return parts

    def split_lowerdir(value: str) -> list[PurePosixPath]:
        # Lower layer paths are joined by ':' in the raw option text.
        result = []
        for part in scan_overlay_escapes(value, split=True):
            if not part:
                continue
            path = PurePosixPath(part)
            if not path.is_absolute() or ".." in path.parts:
                raise AuthorityError("invalid mount path")
            result.append(path)
        return result

    def decode_layer_path(value: str) -> PurePosixPath:
        # A single layer path (upperdir, workdir) reaches the kernel
        # either as a string, which mountinfo reports with the overlay
        # escaping still in it, or as a file descriptor, whose literal
        # pathname mountinfo reports without that escaping. The report
        # does not say which form supplied the path, so a value whose
        # overlay reading and literal reading name different
        # directories is ambiguous: refuse the record rather than
        # check an unrelated directory. Where the readings agree, the
        # named directory is the same either way.
        text = scan_overlay_escapes(value, split=False)[0]
        literal = decode(value)
        if PurePosixPath(text) != literal:
            raise AuthorityError("ambiguous overlay layer path")
        return literal

    def overlay_layers(options: str) -> dict | None:
        # The super options of an overlay row declare its base layers.
        # Splitting happens on the raw text, because a comma or colon
        # inside one path is escaped and never appears literally. A row
        # whose layers cannot be parsed records None: its base-layer
        # correspondence is unproven, which only the cross-unit overlay
        # comparison consults. redirect_dir and metacopy let the view
        # present a file under a different layer coordinate than its
        # path names, so either one also leaves the correspondence
        # unproven at this stage. A lowerdir value resolves through
        # the overlay escaping described in scan_overlay_escapes,
        # while mountinfo preserves the supplied strings; an upperdir
        # or workdir value must in addition read the same under the
        # literal interpretation a file-descriptor declaration would
        # report, as decode_layer_path describes. The newer mount interface
        # reports additional lower layers as lowerdir+=... instead of
        # extending lowerdir=...; each such value is one literal
        # pathname the kernel resolves without overlay unescaping,
        # rather than a colon-separated list, so it decodes as a
        # single layer with the plain mountinfo decoding.
        # An upperdir+ or workdir+ declaration has no interpretation
        # here and leaves the correspondence unproven, and so does a
        # datadir or datadir+ declaration: those layers supply file
        # contents under metacopy, which the kernel may enable by
        # default without reporting metacopy=on.
        upper, lowers, work = None, [], None
        redirect = metacopy = False
        try:
            for token in options.split(","):
                key, _, value = token.partition("=")
                if key == "upperdir" and value:
                    upper = decode_layer_path(value)
                elif key == "lowerdir" and value:
                    lowers.extend(split_lowerdir(value))
                elif key == "lowerdir+" and value:
                    lowers.append(decode(value))
                elif key == "workdir" and value:
                    work = decode_layer_path(value)
                elif key in ("upperdir+", "workdir+", "datadir", "datadir+"):
                    raise AuthorityError("unsupported overlay layer declaration")
                elif key == "redirect_dir":
                    redirect = value != "off"
                elif key == "metacopy":
                    metacopy = value == "on"
        except AuthorityError:
            return None
        if upper is None and not lowers:
            return None
        return {"upper": upper, "lowers": lowers, "work": work,
                "redirect": redirect, "metacopy": metacopy}

    rows, identities = [], set()
    if not raw or len(raw) > MAX_FILE:
        raise AuthorityError("mount view is missing or exceeds its byte bound")
    for line in os.fsdecode(raw).splitlines():
        fields = line.split(" ")
        if fields.count("-") != 1:
            raise AuthorityError("invalid mount view")
        separator = fields.index("-")
        if (separator < 6 or len(fields) != separator + 4
                or not fields[0].isdigit() or not fields[1].isdigit() or fields[0] in identities
                or not re.fullmatch(r"[0-9]+:[0-9]+", fields[2])):
            raise AuthorityError("invalid mount identity")
        identities.add(fields[0])
        filesystem = fields[separator + 1]
        # nsfs names a mounted namespace object rather than a filesystem path.
        # Retain the row, but never use that name as a physical projection.
        handle = re.fullmatch(r"[a-z][a-z0-9_]{0,63}:\[([1-9][0-9]{0,19})\]", fields[3])
        opaque = (filesystem == "nsfs" and handle is not None
                  and int(handle[1]) <= 2**64 - 1)
        # A btrfs mount row names the mounted subvolume in its super options.
        # The row device is the superblock device, while a descriptor's device
        # is per-subvolume, so binding needs the declared subvolume identity.
        subvolid = None
        if filesystem == "btrfs":
            match = re.search(r"(?:^|,)subvolid=([0-9]+)(?:,|$)", fields[separator + 3])
            if match is not None:
                subvolid = int(match.group(1))
        layers = overlay_layers(fields[separator + 3]) if filesystem == "overlay" else None
        rows.append({"id": fields[0], "device": tuple(map(int, fields[2].split(":"))),
                     "root": None if opaque else decode(fields[3]),
                     "point": decode(fields[4]), "filesystem": filesystem,
                     "parent": fields[1], "source": fields[separator + 2],
                     "subvolid": subvolid, "layers": layers})
    return rows


class PhysicalView:
    """Pinned nofollow namespace paths, interpreted in one mount snapshot."""

    def __init__(self, rows: list[dict]):
        if not hasattr(os, "O_PATH"):
            raise AuthorityError("physical placement requires O_PATH")
        self.rows = rows
        self.nodes: dict[Path, dict] = {}
        self.missing: set[Path] = set()
        self.last_roots: set[str] = set()

    def __enter__(self):
        return self

    def __exit__(self, kind, value, traceback):
        try:
            if kind is None:
                self.recheck()
        finally:
            for node in self.nodes.values():
                os.close(node["fd"])

    @staticmethod
    def descriptor(fd: int) -> tuple:
        info = os.fstat(fd)
        try:
            with open(f"/proc/self/fdinfo/{fd}", "rb") as stream:
                raw = stream.read(65537)
        except OSError as exc:
            raise AuthorityError("mount descriptor metadata is unavailable") from exc
        matches = re.findall(rb"^mnt_id:\s+([0-9]+)$", raw, re.MULTILINE)
        if len(raw) > 65536 or len(matches) != 1:
            raise AuthorityError("mount descriptor identity is missing or ambiguous")
        return info, matches[0].decode("ascii")

    def node(self, path: Path) -> dict:
        if path in self.nodes:
            return self.nodes[path]
        if len(self.nodes) >= 512:
            raise AuthorityError("physical observation exceeds descriptor bound")
        parent = None if path == Path("/") else self.node(path.parent)
        if parent is not None and not stat.S_ISDIR(parent["info"].st_mode):
            raise AuthorityError("physical path parent is not a directory")
        fd = -1
        try:
            fd = os.open("/" if parent is None else path.name,
                         os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
                         **({} if parent is None else {"dir_fd": parent["fd"]}))
            info, mount_id = self.descriptor(fd)
            if stat.S_ISLNK(info.st_mode):
                raise AuthorityError("physical path contains a symlink")
            node = {"fd": fd, "info": info, "mount_id": mount_id, "path": path}
            rows = [row for row in self.rows if row["id"] == mount_id]
            if len(rows) == 1 and rows[0]["filesystem"] == "btrfs":
                # The coordinate unit of a btrfs node is the superblock
                # device named by its mount row, not the per-subvolume
                # descriptor device.
                node["unit"] = rows[0]["device"]
            self.nodes[path] = node
            return node
        except BaseException:
            if fd >= 0:
                os.close(fd)
            raise

    def chain(self, path: Path, *, missing: bool = False) -> list[dict]:
        if not path.is_absolute() or ".." in path.parts or len(path.parts) > 256:
            raise AuthorityError("physical path is not bounded and absolute")
        result = []
        current = Path("/")
        for name in ("/", *path.parts[1:]):
            if name != "/":
                current /= name
            try:
                result.append(self.node(current))
            except FileNotFoundError:
                if missing and current == path:
                    self.missing.add(path)
                    return result
                raise AuthorityError("required physical path is missing") from None
            except OSError as exc:
                raise AuthorityError("required physical path cannot be observed") from exc
        return result

    @staticmethod
    def file_identity(node: dict) -> tuple:
        return file_identity_of(node)

    @staticmethod
    def identity(node: dict, *, namespace: bool = True) -> tuple:
        return (*file_identity_of(node), node["mount_id"] if namespace else None)

    def mount_row(self, node: dict) -> dict:
        """The one snapshot row the descriptor's mount identity names."""
        rows = [row for row in self.rows if row["id"] == node["mount_id"]]
        if len(rows) != 1:
            raise AuthorityError("descriptor mount and snapshot identity differ")
        return rows[0]

    def subvolume(self, node: dict) -> int | None:
        if "subvolume" not in node:
            node["subvolume"] = subvolume_id(node["fd"])
        return node["subvolume"]

    def verify_binding(self, node: dict, row: dict) -> None:
        """Bind a pinned descriptor to its mount row, per filesystem kind.

        The descriptor device and the row device are the same value only for
        the legacy kinds and for overlay directories. A btrfs descriptor's
        device is per-subvolume while the row device is the superblock
        device, so btrfs binds through the subvolume identity instead: at
        the mount point it must equal the subvolume the row declares, and
        below the mount point the descriptor's own subvolume is recorded on
        the node for later identity comparisons. An overlay non-directory
        can report a base-layer device instead of the view's device; its
        identity is then verified against the row's declared base layers
        below, and binding refuses when no layer file reproduces it or
        the layer correspondence is unproven.
        """
        info = node["info"]
        device = (os.major(info.st_dev), os.minor(info.st_dev))
        kind = row["filesystem"]
        if row["root"] is None:
            raise AuthorityError("unsupported physical filesystem view")
        if kind in LEGACY_FILESYSTEMS:
            if row["device"] != device:
                raise AuthorityError("descriptor mount and snapshot identity differ")
            return
        if kind == "btrfs":
            subvolume = self.subvolume(node)
            if subvolume is None:
                raise AuthorityError("btrfs subvolume identity is unavailable")
            node["unit"] = row["device"]
            if node["path"] == Path(row["point"]):
                if row["subvolid"] is None or subvolume != row["subvolid"]:
                    raise AuthorityError("descriptor mount and snapshot identity differ")
            return
        if kind == "overlay":
            if row["device"] == device:
                return
            if stat.S_ISDIR(info.st_mode):
                raise AuthorityError("descriptor mount and snapshot identity differ")
            # A non-directory can report the device of the base layer it
            # lives in instead of the view's device. That identity is
            # admitted only when the file at the same view coordinate in
            # one declared layer reports the same device and inode, and
            # that layer file is not itself reached through this view.
            layers = row["layers"]
            if layers is None or layers["redirect"] or layers["metacopy"]:
                raise AuthorityError("descriptor mount and snapshot identity differ")
            try:
                relative = node["path"].relative_to(row["point"])
            except ValueError:
                raise AuthorityError("descriptor mount and snapshot identity differ") from None
            coordinate = row["root"].joinpath(*relative.parts)
            for base in (layers["upper"], *layers["lowers"]):
                if base is None:
                    continue
                try:
                    candidate = self.chain(base.joinpath(*coordinate.parts[1:]))
                except AuthorityError:
                    continue
                candidate_row = self.mount_row(candidate[-1])
                if (candidate_row["filesystem"], candidate_row["device"]) == ("overlay", row["device"]):
                    continue
                if (candidate[-1]["info"].st_dev, candidate[-1]["info"].st_ino) == (info.st_dev, info.st_ino):
                    return
            raise AuthorityError("descriptor mount and snapshot identity differ")
        raise AuthorityError("unsupported physical filesystem view")

    def row(self, node: dict, *, physical: bool = True) -> dict:
        row = self.mount_row(node)
        self.verify_binding(node, row)
        if physical and row["filesystem"] not in PROJECTION_FILESYSTEMS:
            raise AuthorityError("unsupported physical filesystem view")
        return row

    def attachment(self, point: Path, anchors: list[list[dict]]) -> list[dict] | None:
        ancestor_ids = {self.identity(node) for chain in anchors for node in chain}
        endpoint_ids = {self.identity(chain[-1]) for chain in anchors}
        chain = []
        current = Path("/")
        for name in ("/", *point.parts[1:]):
            if len(chain) >= 256:
                raise AuthorityError("mount attachment exceeds ancestry bound")
            if name != "/":
                current /= name
            try:
                chain.append(self.node(current))
            except OSError as exc:
                raise AuthorityError("mount attachment relation is unknown") from exc
            identities = {self.identity(node) for node in chain}
            if self.identity(chain[-1]) not in ancestor_ids and not identities & endpoint_ids:
                # Kernel-resolved namespace branches have diverged. Do not open
                # an inaccessible/autofs suffix merely to prove this target role.
                return None
        return chain

    def shadowed_region(self, row: dict, visible: dict) -> list[dict]:
        """The region a covered mount row places on one side of a comparison.

        A row covered at its own point by a later mount is not read as
        absent. Its entity is identified through a visible row of the
        same unit whose root covers the covered row's root: opening
        that coordinate through the visible row must land in the
        visible row itself, at exactly the covered row's root, and for
        btrfs the opened directory must carry the subvolume the
        covered row declares. The returned chain ends at the covered
        entity's root, so the whole subtree under that root takes part
        in the pairwise separation proof as an additional region of
        the side the covered row relates to.

        Identification is admitted only when the covering at the
        covered row's point is a same-point stack: following the
        parent links of the mounts stacked at that point, one step at
        a time, must reach the visible row. A row hidden because an
        ancestor point is covered, a parent chain that does not
        explain the covering, and an opaque root all refuse. A mount
        attached under the covered row that the visible stack does
        not mirror, neither in the visible row's own descendants nor
        by a counterpart at the same relative point with the same
        unit and root, also refuses: the visible rows would not
        represent the covered entity in full. When no visible row
        identifies the entity, the refusal stands.
        """
        failure = AuthorityError("relevant attachment is stacked or shadowed")
        if row["root"] is None or visible["root"] is None:
            raise failure
        # Same-point stack and mirrored-descendant validation; the
        # descendant rows themselves are returned by
        # mirrored_descendants so shadowed_regions can evaluate each
        # mirrored child's own entity as an additional region.
        self.mirrored_descendants(row, visible)
        return self.identified_region(row)

    def mirrored_descendants(self, row: dict, visible: dict) -> list[dict]:
        """The covered row's descendant mounts that need a visible mirror.

        Following the parent links of the mounts stacked at the
        covered row's point, one step at a time, must reach the
        visible row. Every other descendant of the covered row must
        have a counterpart under the visible row at the same relative
        point with the same unit and root; a descendant without one
        keeps the refusal, because the visible rows would not
        represent the covered entity in full.
        """
        failure = AuthorityError("relevant attachment is stacked or shadowed")
        by_id = {item["id"]: item for item in self.rows}
        stack, current = [row], row
        while current["id"] != visible["id"]:
            following = [item for item in self.rows
                         if item["parent"] == current["id"] and item["point"] == current["point"]]
            if len(following) != 1 or following[0]["id"] in {item["id"] for item in stack}:
                raise failure
            current = following[0]
            stack.append(current)
        children: dict[str, list[dict]] = {}
        for item in self.rows:
            children.setdefault(item["parent"], []).append(item)

        def descendants(origin: dict) -> set[str]:
            seen, pending = set(), [origin]
            while pending:
                for child in children.get(pending.pop()["id"], []):
                    if child["id"] not in seen:
                        seen.add(child["id"])
                        pending.append(child)
            return seen

        stack_ids = {item["id"] for item in stack}
        visible_descendants = descendants(visible)
        result = []
        for descendant_id in descendants(row):
            if descendant_id in stack_ids or descendant_id in visible_descendants:
                continue
            descendant = by_id[descendant_id]
            try:
                relative = Path(descendant["point"]).relative_to(Path(row["point"]))
                mirrored = any(
                    Path(by_id[candidate_id]["point"]).relative_to(Path(visible["point"])) == relative
                    and (by_id[candidate_id]["filesystem"], by_id[candidate_id]["device"],
                         by_id[candidate_id]["root"])
                    == (descendant["filesystem"], descendant["device"], descendant["root"])
                    for candidate_id in visible_descendants)
            except ValueError:
                mirrored = False
            if not mirrored:
                raise failure
            result.append(descendant)
        return result

    def identified_region(self, row: dict) -> list[dict]:
        """The chain ending at the root of one row's entity.

        The entity is identified through a visible row of the same
        unit whose root covers the row's root: opening that
        coordinate through the visible row must land in the visible
        row itself, at exactly the row's root, and for btrfs the
        opened directory must carry the subvolume the row declares.
        When no visible row identifies the entity, the refusal stands.
        """
        failure = AuthorityError("relevant attachment is stacked or shadowed")
        if row["root"] is None:
            raise failure
        unit = (row["filesystem"], row["device"])
        for candidate in self.rows:
            if candidate["id"] == row["id"] or candidate["root"] is None:
                continue
            if (candidate["filesystem"], candidate["device"]) != unit:
                continue
            if candidate["root"] != row["root"] and candidate["root"] not in row["root"].parents:
                continue
            try:
                target = Path(candidate["point"]) if candidate["root"] == row["root"] else \
                    Path(candidate["point"]) / row["root"].relative_to(candidate["root"])
                chain = self.chain(target)
                if chain[-1]["mount_id"] != candidate["id"]:
                    continue
                if self.coordinate(chain, candidate) != row["root"]:
                    continue
                if row["filesystem"] == "btrfs" and (
                        row["subvolid"] is None or self.subvolume(chain[-1]) != row["subvolid"]):
                    continue
            except (AuthorityError, OSError):
                continue
            return chain
        raise failure

    def shadowed_regions(self, row: dict, visible: dict) -> list[list[dict]]:
        """Every region a covered mount row places on one side.

        The covered entity's own root chain comes first. A mount
        attached under the covered row is a separate mount, so the
        root chain alone does not represent what that child mount
        places inside the covered subtree: each mirrored descendant's
        own entity, identified through a visible row of its unit,
        joins as an additional region of the same side, so its
        separation from the other side is proven like any other
        region. A mirrored descendant whose entity no visible row
        identifies keeps the refusal, because that part of the
        covered subtree has not been evaluated.
        """
        regions = [self.shadowed_region(row, visible)]
        for descendant in self.mirrored_descendants(row, visible):
            regions.append(self.identified_region(descendant))
        return regions

    def coordinate(self, chain: list[dict], row: dict) -> PurePosixPath:
        point = self.chain(Path(row["point"]))
        if point[-1]["mount_id"] != row["id"] or self.row(point[-1]) != row:
            raise AuthorityError("mount attachment is shadowed or ambiguous")
        identity = self.identity(point[-1])
        indexes = [i for i, node in enumerate(chain) if self.identity(node) == identity]
        if len(indexes) != 1:
            raise AuthorityError("covering mount ancestry is unknown")
        return row["root"].joinpath(*(node["path"].name for node in chain[indexes[0] + 1:]))

    def projected(self, chain: list[dict], peers: list[list[dict]] = ()) -> list[list[dict]]:
        row = self.row(chain[-1])
        coordinate = self.coordinate(chain, row)
        unit = (row["filesystem"], row["device"])
        covering = [r for r in self.rows
                    if (r["filesystem"], r["device"]) == unit and r["root"] is not None
                    and (coordinate == r["root"] or r["root"] in coordinate.parents)]
        # A full visible filesystem root proves source genealogy without using
        # a lexical mismatch to discard possibly equivalent root spellings.
        roots = [r for r in covering if r["root"] == PurePosixPath("/")]
        if not roots and row["filesystem"] in ("btrfs", "overlay"):
            # Without a full-filesystem mount, a btrfs or overlay projection
            # may use a narrower mount only when that same mount also covers
            # every peer coordinate, so both sides are compared within one
            # coordinate space and their identities are reopened and compared
            # there (for btrfs, anchored by subvolume identities).
            peer_coordinates = [self.coordinate(peer, self.row(peer[-1])) for peer in peers]
            shared = [r for r in covering
                      if all(c == r["root"] or r["root"] in c.parents for c in peer_coordinates)]
            if shared:
                deepest = max(len(r["root"].parts) for r in shared)
                roots = [r for r in shared if len(r["root"].parts) == deepest]
        if not roots:
            raise AuthorityError("widest physical source projection is unavailable")
        visible, points = [], {}
        for root in roots:
            point = self.chain(Path(root["point"]))
            point_row = self.row(point[-1])
            if point_row == root:
                visible.append(root)
                points[root["id"]] = point
            elif (point_row["filesystem"], point_row["device"], point_row["root"]) == \
                    (root["filesystem"], root["device"], root["root"]):
                # A duplicate mount of the same subtree covers this
                # row at its own point. The visible twin is itself
                # among the candidate roots and carries the projection;
                # this row adds no second view of the same entity.
                continue
            else:
                raise AuthorityError("widest projection is shadowed")
        if not visible:
            raise AuthorityError("widest physical source projection is unavailable")
        self.last_roots = {r["id"] for r in visible}
        result = []
        for root in visible:
            projected = self.chain(Path(root["point"]) / coordinate.relative_to(root["root"]))
            projected_row = self.row(projected[-1])
            if ((projected_row["filesystem"], projected_row["device"]) != unit
                    or self.identity(projected[-1], namespace=False) != self.identity(chain[-1], namespace=False)):
                raise AuthorityError("physical source projection identity differs")
            result.append(projected[len(points[root["id"]]) - 1:])
        return result

    def layer_regions(self, chain: list[dict], *, depth: int = 0, seen: frozenset = frozenset()) -> list[list[dict]]:
        """The non-overlay regions one chain's placement depends on.

        A non-overlay chain is its own only region. An overlay chain is
        represented by the regions of its base layers instead: every file
        visible in the view is a file of exactly one layer, so separation
        from the view follows from separation from all of its layers.
        A layer on a further overlay is expanded in turn. A layer path
        that cannot be opened, a layer path whose reopening crosses a
        mount that appeared at its point after the overlay itself, an
        overlay whose layers are undeclared or whose layer
        correspondence redirect_dir or metacopy leaves unproven, and a
        layering cycle all refuse.
        """
        row = self.row(chain[-1])
        if row["filesystem"] != "overlay":
            return [chain]
        unit = (row["filesystem"], row["device"], row["root"])
        layers = row["layers"]
        if (layers is None or layers["redirect"] or layers["metacopy"]
                or unit in seen or depth >= 8):
            raise AuthorityError("overlay base-layer separation is unproven")
        paths = [path for path in (layers["upper"], *layers["lowers"], layers["work"])
                 if path is not None]
        if not paths:
            raise AuthorityError("overlay base-layer separation is unproven")
        regions = []
        for path in paths:
            layer_chain = self.chain(path)
            for node in layer_chain:
                node_row = self.row(node)
                if node_row["point"] == node["path"] and int(node_row["id"]) > int(row["id"]):
                    # The reopened layer path crosses a mount that
                    # appeared at its point after the overlay itself.
                    # Mount ids order mounts by their appearance in
                    # this namespace, so whatever now sits at the
                    # declared name may have replaced the directory the
                    # overlay captured when it was created, and the
                    # snapshot recheck cannot tell the two apart
                    # because the mount table itself did not change
                    # during the observation. The correspondence is
                    # unproven, not established.
                    raise AuthorityError("overlay base-layer separation is unproven")
            regions.extend(self.layer_regions(
                layer_chain, depth=depth + 1, seen=seen | {unit}))
        return regions

    def assert_projected_disjoint(self, region: list[dict], authority: list[dict], *, future: bool) -> None:
        """Refuse unless two chains on one unit are proven disjoint."""
        authorities = self.projected(authority, peers=[region])
        authority_roots = self.last_roots
        reachable = self.projected(region, peers=[authority])
        authority_row = self.row(authority[-1])
        if authority_row["filesystem"] == "btrfs" and authority[-1].get("subvolume") != region[-1].get("subvolume") \
                and not authority_roots & self.last_roots:
            # Different terminal subvolumes are separate coordinate
            # spaces. Without one shared projection root that compared
            # both sides, separation is unproven, not established.
            raise AuthorityError("btrfs source regions lack a shared projection")
        for source in authorities:
            for member in reachable:
                authority_ids = [self.identity(node, namespace=False) for node in source]
                member_ids = [self.identity(node, namespace=False) for node in member]
                if member_ids[-1] in authority_ids or (not future and authority_ids[-1] in member_ids):
                    raise AuthorityError("physical authority and worktree source regions overlap")

    def assert_regions_disjoint(self, region: list[dict], authority: list[dict], *, future: bool) -> None:
        """Refuse unless two chains are proven disjoint across units.

        Both sides are expanded to their non-overlay regions first,
        once each, with equivalent regions deduplicated. Two
        expanded regions on different units share no file, because a file
        belongs to exactly one superblock and neither side is an overlay
        view any more. Two expanded regions on one unit are compared by
        projection in both directions. The future flag applies only to a
        pair whose right side is the authority chain itself; layer
        regions exist whether or not the authority path does, so their
        pairs are compared in both directions unconditionally.
        """
        left_regions = distinct_regions(self.layer_regions(region))
        right_regions = distinct_regions(self.layer_regions(authority))
        for left in left_regions:
            for right in right_regions:
                left_row, right_row = self.row(left[-1]), self.row(right[-1])
                if (left_row["filesystem"], left_row["device"]) != (right_row["filesystem"], right_row["device"]):
                    continue
                self.assert_projected_disjoint(
                    left, right, future=future and right is authority)

    def recheck(self) -> None:
        for path, node in self.nodes.items():
            parent = None if path == Path("/") else self.nodes[path.parent]
            fd = -1
            try:
                fd = os.open("/" if parent is None else path.name,
                             os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
                             **({} if parent is None else {"dir_fd": parent["fd"]}))
                info, mount_id = self.descriptor(fd)
                fresh = {"fd": fd, "info": info, "mount_id": mount_id, "path": path}
                rows = [row for row in self.rows if row["id"] == mount_id]
                if len(rows) == 1 and rows[0]["filesystem"] == "btrfs":
                    # Mirror node(): a btrfs descriptor's coordinate unit is
                    # the superblock device named by its mount row, so the
                    # reopened descriptor must be identified the same way
                    # before its identity can be compared with the pinned one.
                    fresh["unit"] = rows[0]["device"]
                if self.identity(fresh) != self.identity(node):
                    raise AuthorityError("physical path binding changed")
            except OSError as exc:
                raise AuthorityError("physical path binding cannot be rechecked") from exc
            finally:
                if fd >= 0:
                    os.close(fd)
        for path in self.missing:
            parent = self.nodes[path.parent]
            fd = -1
            try:
                fd = os.open(path.name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent["fd"])
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise AuthorityError("future path absence cannot be rechecked") from exc
            finally:
                if fd >= 0:
                    os.close(fd)
            raise AuthorityError("future physical target changed")


def distinct_regions(regions: list[list[dict]]) -> list[list[dict]]:
    """One copy of each equivalent region, in first-seen order.

    Expanding one overlay layer that sits on a further overlay
    re-expands that overlay's whole layer list, so the same terminal
    region can appear many times in one expansion. Two chains over
    the same node paths are the same region, so comparing one copy
    of each pair proves the same separation as comparing every copy,
    without the fourth-power growth in the number of comparisons.
    """
    seen, result = set(), []
    for chain in regions:
        key = tuple(node["path"] for node in chain)
        if key not in seen:
            seen.add(key)
            result.append(chain)
    return result


def covering_mount(path: Path, rows: list[dict]) -> dict:
    with PhysicalView(rows) as view:
        return view.row(view.chain(path)[-1])


def reject_mount_alias(worktree: Path, protected: Path, rows: list[dict]) -> None:
    with PhysicalView(rows) as view:
        work = view.chain(worktree)
        authority = view.chain(protected, missing=True)
        future = authority[-1]["path"] != protected
        wm, am = view.row(work[-1]), view.row(authority[-1])
        if any(row["root"] is None and row["device"] == am["device"] for row in rows):
            raise AuthorityError("opaque mount root prevents physical source proof")
        regions = [work]
        shadowed_work: list[list[dict]] = []
        shadowed_authority: list[list[dict]] = []
        for row in rows:
            attachment = view.attachment(Path(row["point"]), [work, authority])
            if attachment is None:
                continue  # Retained in view.rows for its separate source role.
            if attachment[-1]["mount_id"] != row["id"]:
                # The row is covered at its point by the mount the
                # descriptor actually resolved to. When the point is an
                # ancestor of both compared paths, both sides resolve
                # through the visible mount, whose own row is evaluated
                # on its own, and no path in this namespace reaches the
                # covered row's entity through this point; the covered
                # row adds no region here. This is not a confirmation of
                # the covered row: an opaque visible mount, whose entity
                # cannot be told apart from the covered row's, still
                # refuses there.
                point = Path(row["point"])
                if view.mount_row(attachment[-1])["root"] is not None and (
                        (point == worktree or point in worktree.parents)
                        and (point == protected or point in protected.parents)):
                    continue
                # A covered row that relates to only one side is not
                # read as absent either: its entity, identified through
                # a visible row of the same unit, joins that side as an
                # additional region below, and separation from every
                # region of the other side is proven for it like for
                # any other region. A covered row whose entity cannot
                # be identified keeps the refusal.
                covered_regions = view.shadowed_regions(row, view.mount_row(attachment[-1]))
                attached = {view.identity(node) for node in attachment}
                on_work = view.identity(work[-1]) in attached or \
                    view.identity(attachment[-1]) in {view.identity(node) for node in work}
                on_authority = view.identity(authority[-1]) in attached or \
                    view.identity(attachment[-1]) in {view.identity(node) for node in authority}
                if on_work:
                    shadowed_work.extend(covered_regions)
                if on_authority:
                    shadowed_authority.extend(covered_regions)
                if not on_work and not on_authority:
                    raise AuthorityError("relevant attachment is stacked or shadowed")
                continue
            ids = [view.identity(node) for node in attachment]
            protected_id = view.identity(authority[-1])
            work_id = view.identity(work[-1])
            if not future and protected_id in ids and ids[-1] != protected_id:
                raise AuthorityError("mounted authority descendants prevent exclusion proof")
            if work_id in ids:
                view.row(attachment[-1])
                regions.append(attachment)
        for region in regions:
            region_row = view.row(region[-1])
            if (region_row["filesystem"], region_row["device"]) != (am["filesystem"], am["device"]):
                if "overlay" in (region_row["filesystem"], am["filesystem"]):
                    # A region in a different unit than an overlay
                    # authority, or an overlay region beside another
                    # kind, can still share files with the other side
                    # through the overlay's base layers. That separation
                    # is proven through the layers themselves, or not
                    # at all.
                    view.assert_regions_disjoint(region, authority, future=future)
                continue
            view.assert_projected_disjoint(region, authority, future=future)
        # The entities of covered rows are proven disjoint from every
        # region of the other side in the same way, covered entities on
        # opposite sides also against each other. A covered entity is
        # an existing directory, so pairs that do not involve the
        # authority chain itself never take the future reading.
        def proven_disjoint(region: list[dict], other: list[dict], *, other_future: bool) -> None:
            region_row = view.row(region[-1])
            other_row = view.row(other[-1])
            if (region_row["filesystem"], region_row["device"]) != (other_row["filesystem"], other_row["device"]):
                if "overlay" in (region_row["filesystem"], other_row["filesystem"]):
                    view.assert_regions_disjoint(region, other, future=other_future)
                return
            view.assert_projected_disjoint(region, other, future=other_future)

        for region in shadowed_work:
            proven_disjoint(region, authority, other_future=future)
            for other in shadowed_authority:
                proven_disjoint(region, other, other_future=False)
        for region in shadowed_authority:
            for other in regions:
                proven_disjoint(other, region, other_future=False)
        # Pinned namespace paths are rechecked on context exit. Mountview changes
        # also refuse before this placement proof can be used for an effect.
        if mount_view() != rows:
            raise AuthorityError("mount snapshot changed during physical observation")


def _repository_worktrees(repo: Path) -> list[Path]:
    return [
        Path(os.fsdecode(record.removeprefix(b"worktree "))).absolute()
        for record in git(repo, "worktree", "list", "--porcelain", "-z").split(b"\0")
        if record.startswith(b"worktree ")
    ]


def _require_outside_worktrees(destination: Path, worktrees: list[Path]) -> None:
    for ancestor in (destination, *destination.parents):
        if not ancestor.exists():
            continue
        for worktree in worktrees:
            # Physical identity also covers case folding and alternate spellings.
            if ancestor.samefile(worktree):
                raise AuthorityError("parent authority must be outside every repository worktree")


def external_destination(repo: Path, destination: Path) -> Path:
    destination = plain_path(destination, exists=False)
    owned_directory(destination.parent)
    worktrees = _repository_worktrees(repo)
    rows = mount_view()
    for worktree in worktrees:
        reject_mount_alias(worktree, destination, rows)
    _require_outside_worktrees(destination, worktrees)
    return destination


def review_evidence_destination(repo: Path, destination: Path) -> Path:
    # The native review route's evidence destination is judged at the
    # write-authority level (owner decision, vessel redesign stage 1):
    # the destination is the exact path the parent designated, its
    # parent directory must satisfy the owned directory conditions,
    # and the destination must not be the same entity as any repository
    # worktree. No physical separation proof over the mount table is
    # required here; separation rests on the worker's writable scope
    # excluding this destination, which the parent confirms before a
    # delegation starts. The bundle and snapshot routes keep the
    # physical proof through external_destination above.
    destination = plain_path(destination, exists=False)
    owned_directory(destination.parent)
    _require_outside_worktrees(destination, _repository_worktrees(repo))
    return destination


def write_new(path: Path, data: bytes, mode: int = 0o600) -> None:
    plain_path(path, exists=False)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        # Retain incomplete bytes. Recovery may not substitute a fresh record.
        raise


def sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sync_bundle(bundle: Path, entries: list[dict]) -> None:
    """Persist verified recovered bytes and child names before publication."""
    for path in [bundle / "manifest.json", *[bundle / "tree" / entry["path"] for entry in entries]]:
        fd = open_owned(path)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    tree = bundle / "tree"
    for relative in sorted(expected_directories(entries), key=lambda value: len(PurePosixPath(value).parts), reverse=True):
        sync_directory(tree / relative)
    sync_directory(tree)
    sync_directory(bundle)
    sync_directory(bundle.parent)


def replace_owned(path: Path, value: dict) -> None:
    read_owned(path)
    temp = path.with_name(path.name + ".next")
    write_new(temp, canonical(value))
    os.replace(temp, path)
    sync_directory(path.parent)


def tree_paths(root: Path) -> tuple[set[str], set[str]]:
    files, directories = set(), set()
    for base, names, leaves in os.walk(root, followlinks=False):
        for name in names:
            path = Path(base) / name
            owned_directory(path)
            directories.add(path.relative_to(root).as_posix())
        for name in leaves:
            path = Path(base) / name
            plain_path(path)
            files.add(path.relative_to(root).as_posix())
    return files, directories


def expected_directories(entries: list[dict]) -> set[str]:
    return {
        parent.as_posix() for entry in entries
        for parent in PurePosixPath(entry["path"]).parents if parent != PurePosixPath(".")
    }


def verify_files(root: Path, entries: list[dict], *, complete: bool) -> None:
    files, directories = tree_paths(root)
    expected = {entry["path"] for entry in entries}
    if files - expected or directories - expected_directories(entries) or (complete and files != expected):
        raise AuthorityError("authority tree inventory diverges")
    for entry in entries:
        path = root / entry["path"]
        if not path.exists():
            if complete:
                raise AuthorityError("authority blob is missing")
            continue
        content = read_owned(path)
        mode = 0o500 if entry["mode"] == "100755" else 0o400
        if len(content) != entry["size"] or digest(content) != entry["sha256"] or stat.S_IMODE(path.stat().st_mode) != mode:
            raise AuthorityError("authority blob bytes or mode diverge")


def verify_bundle(repo: Path, bundle: Path, commit: str, accepted_ref: str, expected_digest: str) -> dict:
    if not DIGEST.fullmatch(expected_digest):
        raise AuthorityError("parent-pinned manifest digest is required")
    bundle = external_destination(repo, bundle)
    owned_directory(bundle)
    raw = read_owned(bundle / "manifest.json")
    if stat.S_IMODE((bundle / "manifest.json").stat().st_mode) != 0o400 or digest(raw) != expected_digest:
        raise AuthorityError("authority manifest differs from the parent pin")
    manifest = parse_record(raw)
    keys = {"schema_version", "repository", "accepted_commit", "accepted_ref", "operation_id", "inventory", "runtime", "member_write_admitted"}
    if set(manifest) != keys or type(manifest["schema_version"]) is not int or manifest["schema_version"] != SCHEMA:
        raise AuthorityError("unsupported authority manifest schema")
    if (
        manifest["repository"] != repository_identity(repo)
        or manifest["accepted_commit"] != commit or manifest["accepted_ref"] != accepted_ref
        or not isinstance(manifest["operation_id"], str) or not OPERATION.fullmatch(manifest["operation_id"])
        or manifest["member_write_admitted"] is not False
        or canonical(manifest["inventory"]) != canonical(accepted_inventory(repo, commit, accepted_ref))
    ):
        raise AuthorityError("authority manifest source or repository binding diverges")
    verify_runtime(manifest["runtime"])
    files, directories = tree_paths(bundle)
    if (
        files != {"manifest.json"} | {"tree/" + entry["path"] for entry in manifest["inventory"]}
        or directories != {"tree"} | {"tree/" + path for path in expected_directories(manifest["inventory"])}
    ):
        raise AuthorityError("authority bundle contains unclassified files")
    owned_directory(bundle / "tree")
    verify_files(bundle / "tree", manifest["inventory"], complete=True)
    return manifest


def materialize(repo: Path, destination: Path, commit: str, accepted_ref: str, operation_id: str) -> dict:
    if not OPERATION.fullmatch(operation_id):
        raise AuthorityError("invalid bounded operation identity")
    destination = external_destination(repo, destination)
    placement_view = mount_view()
    identity = repository_identity(repo)
    entries = accepted_inventory(repo, commit, accepted_ref)
    manifest = {
        "schema_version": SCHEMA, "repository": identity, "accepted_commit": commit,
        "accepted_ref": accepted_ref, "operation_id": operation_id, "inventory": entries,
        "runtime": runtime_inventory(), "member_write_admitted": False,
    }
    raw_manifest = canonical(manifest)
    manifest_digest = digest(raw_manifest)
    result = {"bundle": str(destination), "manifest_digest": manifest_digest, "member_write_admitted": False}
    prefix = "." + destination.name + ".authority"
    intent_path = destination.with_name(prefix + "-intent.json")
    stage = destination.with_name(prefix + "-stage")
    lock_path = destination.with_name(prefix + "-lock")
    # Staging and sibling recovery records are protected before the first write.
    for path in (stage, intent_path, intent_path.with_name(intent_path.name + ".next"), lock_path):
        external_destination(repo, path)
    # A retained lock is inert but must keep its identity; never unlink it.
    plain_path(lock_path, exists=False)
    created_lock = False
    try:
        lock_fd = os.open(lock_path, os.O_RDWR | os.O_NOFOLLOW)
    except FileNotFoundError:
        if any(path.exists() for path in (
                intent_path, stage, destination, intent_path.with_name(intent_path.name + ".next"))):
            raise AuthorityError("bound authority operation lock is missing; recreation is closed")
        try:
            lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            created_lock = True
        except FileExistsError:
            lock_fd = os.open(lock_path, os.O_RDWR | os.O_NOFOLLOW)
    with os.fdopen(lock_fd, "r+") as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
            raise AuthorityError("invalid parent authority operation lock")
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        path_info = lock_path.lstat()
        if (not stat.S_ISREG(path_info.st_mode) or path_info.st_uid != os.getuid()
                or path_info.st_nlink != 1 or stat.S_IMODE(path_info.st_mode) != 0o600
                or (path_info.st_dev, path_info.st_ino) != (info.st_dev, info.st_ino)):
            raise AuthorityError("authority operation lock identity or custody changed")
        next_path = intent_path.with_name(intent_path.name + ".next")
        if next_path.exists():
            raise FileExistsError(errno.EEXIST, "retained authority intent update is ambiguous", str(next_path))
        request = {
            "schema_version": SCHEMA, "destination": str(destination), "stage": str(stage),
            "manifest_digest": manifest_digest, "operation_id": operation_id, "repository": identity,
            "lock_identity": {"device": info.st_dev, "inode": info.st_ino},
        }
        if intent_path.exists():
            intent = read_record(intent_path)
            if (set(intent) != {"request", "stage_identity", "state"}
                    or canonical(intent["request"]) != canonical(request)
                    or not isinstance(intent["state"], str)
                    or intent["state"] not in {"prepared", "published"}):
                raise AuthorityError("foreign or different-operation authority intent is retained")
        else:
            if not created_lock or destination.exists() or stage.exists():
                raise AuthorityError("unbound or unclassified authority operation state is retained")
            intent = {"request": request, "stage_identity": None, "state": "prepared"}
            write_new(intent_path, canonical(intent))
            sync_directory(destination.parent)
        stage_identity = intent["stage_identity"]
        if stage_identity is not None and (
            not isinstance(stage_identity, dict) or set(stage_identity) != {"device", "inode"}
            or any(type(stage_identity[key]) is not int or stage_identity[key] < 0
                   for key in ("device", "inode"))
        ):
            raise AuthorityError("invalid bound stage identity")
        if destination.exists():
            if stage.exists():
                raise AuthorityError("authority publication has ambiguous stage and destination")
            verify_bundle(repo, destination, commit, accepted_ref, manifest_digest)
            info = destination.stat()
            if intent["stage_identity"] != {"device": info.st_dev, "inode": info.st_ino}:
                raise AuthorityError("published authority directory identity changed")
            sync_bundle(destination, entries)
            intent["state"] = "published"
            replace_owned(intent_path, intent)
            return result
        if intent["state"] != "prepared":
            raise AuthorityError("published authority is missing; recreation is closed")
        if not stage.exists():
            if intent["stage_identity"] is not None:
                raise AuthorityError("bound authority stage is missing; recreation is closed")
            stage.mkdir(mode=0o700)
            info = stage.stat()
            intent["stage_identity"] = {"device": info.st_dev, "inode": info.st_ino}
            replace_owned(intent_path, intent)
        owned_directory(stage)
        info = stage.stat()
        if intent["stage_identity"] != {"device": info.st_dev, "inode": info.st_ino}:
            raise AuthorityError("authority stage identity differs from its intent")
        manifest_path = stage / "manifest.json"
        if manifest_path.exists() or manifest_path.is_symlink():
            verify_bundle(repo, stage, commit, accepted_ref, manifest_digest)
        tree = stage / "tree"
        if not tree.exists():
            tree.mkdir(mode=0o700)
        owned_directory(tree)
        verify_files(tree, entries, complete=False)
        for entry in entries:
            path = tree / entry["path"]
            if path.exists():
                continue
            for parent in reversed(path.parents):
                if parent == tree or tree in parent.parents:
                    if not parent.exists():
                        parent.mkdir(mode=0o700)
                    owned_directory(parent)
            content = git(repo, "cat-file", "blob", entry["oid"])
            if digest(content) != entry["sha256"]:
                raise AuthorityError("Git blob changed during materialization")
            write_new(path, content, 0o500 if entry["mode"] == "100755" else 0o400)
            sync_directory(path.parent)
        if manifest_path.exists():
            if read_owned(manifest_path) != raw_manifest:
                raise AuthorityError("retained staged manifest diverges")
        else:
            write_new(manifest_path, raw_manifest, 0o400)
        verify_bundle(repo, stage, commit, accepted_ref, manifest_digest)
        if repository_identity(repo) != identity:
            raise AuthorityError("repository changed before authority publication")
        sync_bundle(stage, entries)
        external_destination(repo, destination)
        if mount_view() != placement_view:
            raise AuthorityError("physical mount view changed before publication")
        os.rename(stage, destination)
        sync_directory(destination.parent)
        intent["state"] = "published"
        replace_owned(intent_path, intent)
        return result


def launch_contract(repo: Path, bundle: Path, commit: str, accepted_ref: str, expected_digest: str, entrypoint: str, arguments: list[str]) -> dict:
    manifest = verify_bundle(repo, bundle, commit, accepted_ref, expected_digest)
    relative_path(entrypoint)
    entries = {entry["path"]: entry for entry in manifest["inventory"]}
    if entrypoint not in entries or not entrypoint.endswith(".py"):
        raise AuthorityError("entrypoint is outside the fixed Python inventory")
    # Until a typed flag contract is admitted, arguments select only fixed files.
    fixed_arguments = []
    for argument in arguments:
        relative_path(argument)
        if argument not in entries:
            raise AuthorityError("argument is outside the fixed authority inventory")
        fixed_arguments.append(str(bundle.absolute() / "tree" / argument))
    script = bundle.absolute() / "tree" / entrypoint
    root = script.parent
    bootstrap = "import runpy,sys;sys.path.insert(0,sys.argv.pop(1));runpy.run_path(sys.argv.pop(1),run_name='__main__')"
    return {
        "schema_version": SCHEMA, "manifest_digest": expected_digest,
        "argv": [manifest["runtime"]["executables"]["python"]["path"], "-I", "-S", "-B", "-c", bootstrap, str(root), str(script), *fixed_arguments],
        "environment": {"PATH": os.defpath, "LANG": "C", "LC_ALL": "C"},
        "cwd": str(bundle.absolute() / "tree"),
        "code_root": str(bundle.absolute() / "tree"), "member_write_admitted": False,
        "blocking_requirements": ["verified standard-library closure", "verified member-excluded native entrypoint"],
        "execution_authorized": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = AuthorityArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["materialize", "verify", "launch-contract"])
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--accepted-commit", required=True)
    parser.add_argument("--accepted-ref", required=True)
    parser.add_argument("--operation-id")
    parser.add_argument("--manifest-digest")
    parser.add_argument("--entrypoint")
    parser.add_argument("arguments", nargs="*")
    try:
        args = parser.parse_args(argv)
        if args.operation == "materialize":
            if args.manifest_digest is not None or args.entrypoint is not None or args.arguments:
                raise AuthorityError("materialize received arguments for another operation")
        elif args.operation == "verify":
            if args.operation_id is not None or args.entrypoint is not None or args.arguments:
                raise AuthorityError("verify received arguments for another operation")
        elif args.operation_id is not None:
            raise AuthorityError("launch-contract received arguments for another operation")
        if args.operation == "materialize":
            if args.operation_id is None:
                raise AuthorityError("materialization requires an operation identity")
            value = materialize(args.repository, args.bundle, args.accepted_commit, args.accepted_ref, args.operation_id)
        else:
            if args.manifest_digest is None:
                raise AuthorityError("verification requires the parent's manifest pin")
            if args.operation == "verify":
                verify_bundle(args.repository, args.bundle, args.accepted_commit, args.accepted_ref, args.manifest_digest)
                value = {"verified": True, "manifest_digest": args.manifest_digest, "member_write_admitted": False}
            else:
                if args.entrypoint is None:
                    raise AuthorityError("launch contract requires an exact entrypoint")
                value = launch_contract(args.repository, args.bundle, args.accepted_commit, args.accepted_ref, args.manifest_digest, args.entrypoint, args.arguments)
        print(json.dumps(value, sort_keys=True))
        return 0
    except (AuthorityError, OSError, subprocess.SubprocessError, UnicodeError) as error:
        print(f"parent authority refused: {error}", file=sys.stderr)
        return 1
