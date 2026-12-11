"""Own one delegated Linux run cgroup; never change the caller's cgroup.

The parent retains a transient service and its empty workload leaf until final
kernel counters have been read. Only a new gateway joins the leaf, closes its
control descriptors and execs the existing sandbox command. Resource accounting
covers that subtree, not the parent's elapsed interval or all shared memory.
Import and limit parsing perform no resource or runtime operation.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import re
import select
import shutil
import stat
import subprocess
import sys
import time
from typing import Any
import uuid


MODULE = Path(__file__).resolve()
LOADED_SOURCE_DIGEST = globals().pop("_CHECKED_SOURCE_DIGEST", None)
CGROUP_ROOT = Path("/sys/fs/cgroup")
LIMIT_KEYS = frozenset({"cpu_quota_us", "cpu_period_us", "memory_max_bytes", "memory_swap_max_bytes", "pids_max"})
CONTROLLERS = frozenset({"cpu", "memory", "pids"})
CONTROL_FILES = ("cpu.max", "memory.max", "memory.swap.max", "pids.max", "io.max", "cpuset.cpus.effective", "cgroup.controllers", "cgroup.subtree_control")
METRIC_FILES = ("cpu.stat", "memory.peak", "memory.events", "pids.peak", "pids.events")
BOUNDARY = "fresh_owned_leaf_to_final_empty_subtree"
UNCONTROLLED = ["io", "cpuset_exclusivity", "parent_harness_and_relay", "provider_or_external_model", "gpu", "host_load", "os_cache", "memory_charged_elsewhere", "scheduling_changes_after_gateway_observation"]
MAX_BYTES = 65536
MAX_DEPTH = 64
MAX_SOURCE_BYTES = 128 * 1024
FAIR_POLICIES = (0, 3, 5)


class ResourceError(RuntimeError):
    """Required control, evidence or complete owned teardown could not be proved."""


class ResourceUnavailable(ResourceError):
    """This caller cannot establish the explicitly requested resource controls."""


def _source_bytes() -> bytes:
    descriptor = os.open(MODULE, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_SOURCE_BYTES:
            raise ResourceError("the controller is not a bounded regular source file")
        data = stream.read(MAX_SOURCE_BYTES + 1)
    if len(data) > MAX_SOURCE_BYTES:
        raise ResourceError("the controller source exceeded its byte bound")
    return data


if LOADED_SOURCE_DIGEST is None:
    LOADED_SOURCE_DIGEST = "sha256:" + hashlib.sha256(_source_bytes()).hexdigest()


def _canonical(value: Any) -> str:
    return "sha256:" + hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def source_digest() -> str:
    """Identify checked loaded code and refuse any on-disk controller drift."""
    if "sha256:" + hashlib.sha256(_source_bytes()).hexdigest() != LOADED_SOURCE_DIGEST:
        raise ResourceError("the resource controller source changed after loading")
    return LOADED_SOURCE_DIGEST


def parse_limits(value: Any) -> dict[str, int]:
    """Parse only five bounded integer requests; kernel readback is still required."""
    if not isinstance(value, dict) or set(value) != LIMIT_KEYS:
        raise ValueError("resource_limits must contain exactly the five cgroup limit fields")
    for key, number in value.items():
        minimum = 0 if key == "memory_swap_max_bytes" else 1
        if type(number) is not int or not minimum <= number <= (1 << 63) - 1:
            raise ValueError("resource_limits values must be bounded integers, with only swap allowing zero")
    return dict(value)


def _kernel_limits(limits: dict[str, int]) -> dict[str, str]:
    return {"cpu.max": f"{limits['cpu_quota_us']} {limits['cpu_period_us']}",
            "memory.max": str(limits["memory_max_bytes"]),
            "memory.swap.max": str(limits["memory_swap_max_bytes"]), "pids.max": str(limits["pids_max"])}


def _read(path: Path) -> str:
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ResourceError("kernel resource evidence exceeded its byte bound")
    return data.decode("ascii").strip()


def _membership() -> str:
    value = _read(Path("/proc/self/cgroup"))
    if not value.startswith("0::/") or "\n" in value or ".." in Path(value[3:]).parts:
        raise ResourceUnavailable("a single visible cgroup v2 hierarchy is required")
    return value


def _trusted_program(name: str) -> str:
    selected = shutil.which(name, path="/usr/bin:/bin")
    if selected is None:
        raise ResourceUnavailable("a trusted system resource-control program is unavailable")
    path = Path(selected).resolve()
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ResourceUnavailable("resource-control programs must be root-owned and non-writable")
    for parent in path.parents:
        info = parent.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ResourceUnavailable("a resource-control program has an unsafe directory")
    return str(path)


def _snapshot(path: Path) -> list[dict[str, Any]]:
    result = []
    for _ in range(MAX_DEPTH):
        controls = {}
        for name in CONTROL_FILES:
            try:
                controls[name] = {"status": "observed", "value": _read(path / name)}
            except FileNotFoundError:
                controls[name] = {"status": "not_applicable", "value": None}
            except (OSError, ValueError, ResourceError):
                controls[name] = {"status": "not_available", "value": None}
        result.append({"path": "/" + str(path.relative_to(CGROUP_ROOT)) if path != CGROUP_ROOT else "/", "controls": controls})
        if path == CGROUP_ROOT:
            return result
        path = path.parent
    raise ResourceError("resource hierarchy exceeds the observation depth bound")


def _metric(path: Path) -> dict[str, Any]:
    try:
        text = _read(path)
        if path.name.endswith(".peak"):
            value: Any = int(text)
            if value < 0:
                raise ValueError
        else:
            value = {}
            for line in text.splitlines():
                key, number = line.split()
                if key in value or re.fullmatch(r"[a-z][a-z0-9_.]{0,63}", key) is None or int(number) < 0:
                    raise ValueError
                value[key] = int(number)
            if not value:
                raise ValueError
        return {"status": "observed", "value": value}
    except (OSError, ValueError, ResourceError):
        return {"status": "not_available", "value": None}


def _profile(hierarchy: list[dict[str, Any]], gateway: dict[str, Any] | None, release: str) -> dict[str, Any]:
    if gateway is None:
        return {"status": "not_observed", "digest": None}
    controls = [row["controls"] for row in hierarchy]
    complete = all(item["status"] != "not_available" for row in controls for item in row.values())
    return {"status": "observed" if complete else "partially_observed",
            "digest": _canonical({"hierarchy_controls": controls, "initial_affinity": gateway["affinity"],
                                  "initial_scheduler": gateway["scheduler"], "kernel_release": release})}


class RunCgroup:
    """Retain one fresh service/leaf and authority descriptors only in its parent."""

    def __init__(self, limits: Any, timeout_seconds: float) -> None:
        self.limits = parse_limits(limits)
        if type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds) or not 0 < timeout_seconds <= 7200:
            raise ValueError("resource lifetime requires a finite existing run deadline")
        if sys.platform != "linux" or os.getuid() == 0:
            raise ResourceUnavailable("owned resource controls require the existing non-root Linux user manager")
        self.controller_digest = source_digest()
        self.uid = os.getuid()
        self.ttl_seconds = math.ceil(timeout_seconds) + 120
        self.programs = {name: _trusted_program(name) for name in ("systemd-run", "systemctl", "env", "sleep", "python3")}
        self.environment = {key: value for key, value in os.environ.items() if key in ("PATH", "HOME", "LANG", "LC_ALL", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR")}
        if self.environment.get("DBUS_SESSION_BUS_ADDRESS", "unix:").split(":", 1)[0] != "unix":
            raise ResourceUnavailable("resource setup requires the existing local user bus")
        token = uuid.uuid4().hex
        self.unit = "pawcgroup" + token[:24] + ".service"
        self.description = "ProjectAgentWorkflow owned run " + token
        self.unit_path: Path | None = None
        self.leaf: Path | None = None
        self.unit_fd = self.leaf_fd = self.procs_fd = self.meta_read = self.meta_write = None
        self.unit_identity = self.leaf_identity = None
        self.start_attempted = False
        self.gateway: dict[str, Any] | None = None
        self.record: dict[str, Any] | None = None
        self.closed = False
        self.parent_before = _membership()
        self.parent_path = CGROUP_ROOT / self.parent_before[3:].lstrip("/")
        self.shared_before = _snapshot(self.parent_path)
        self.kernel_release = os.uname().release
        try:
            root = self._properties("-.slice")
            relative = root.get("ControlGroup", "")
            if root.get("ActiveState") != "active" or not relative.startswith("/") or ".." in Path(relative).parts:
                raise ResourceUnavailable("the existing user root cgroup cannot be established")
            user_root = CGROUP_ROOT / relative.lstrip("/")
            if user_root.stat().st_uid != self.uid or user_root not in (self.parent_path, *self.parent_path.parents):
                raise ResourceUnavailable("the current caller is not under its owned user root")
            if not CONTROLLERS <= set(_read(user_root / "cgroup.subtree_control").split()):
                raise ResourceUnavailable("required controllers are not already enabled at the existing user root")
            self.unit_path = user_root / self.unit
            self.leaf = self.unit_path / "workload"
            if self._properties(self.unit).get("LoadState") != "not-found" or self.unit_path.exists():
                raise ResourceUnavailable("the fresh owned unit name is already occupied")
            self.start_attempted = True
            self._command([self.programs["systemd-run"], "--user", "--quiet", "--collect", "--expand-environment=no",
                           "--unit=" + self.unit, "--slice=-.slice", "--description=" + self.description,
                           "--property=Type=exec", "--property=Delegate=cpu memory pids", "--property=DelegateSubgroup=supervisor",
                           f"--property=RuntimeMaxSec={self.ttl_seconds}s", "--property=KillMode=control-group",
                           self.programs["env"], "-i", "PATH=/usr/bin:/bin", self.programs["sleep"], str(self.ttl_seconds)])
            actual = self._properties(self.unit)
            self._unit_matches(actual)
            if actual.get("ActiveState") != "active" or actual.get("Delegate") != "yes" or not CONTROLLERS <= set(actual.get("DelegateControllers", "").split()):
                raise ResourceUnavailable("the new owned unit did not receive required delegation")
            self.unit_fd, self.unit_identity = self._own(self.unit_path)
            if _read(self.unit_path / "cgroup.procs"):
                raise ResourceUnavailable("the new internal cgroup still contains processes")
            self._write(self.unit_fd, self.unit_path, self.unit_identity, "cgroup.subtree_control", "+cpu +memory +pids")
            os.mkdir("workload", mode=0o700, dir_fd=self.unit_fd)
            self.leaf_fd, self.leaf_identity = self._own(self.leaf)
            self.created_ns = time.monotonic_ns()
            for name, value in _kernel_limits(self.limits).items():
                self._write(self.leaf_fd, self.leaf, self.leaf_identity, name, value)
            self.readback = {name: _read(self.leaf / name) for name in _kernel_limits(self.limits)}
            if self.readback != _kernel_limits(self.limits):
                raise ResourceUnavailable("kernel limit readback differs from the frozen request")
            # Prove required teardown on the empty owned leaf before any payload.
            self.kill()
            self.hierarchy_before = _snapshot(self.leaf)
        except (OSError, ValueError, subprocess.TimeoutExpired, ResourceError) as exc:
            self._teardown()
            raise ResourceUnavailable("required owned cgroup setup is unavailable") from exc

    def _command(self, argv: list[str], timeout: float = 4) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(argv, env=self.environment, capture_output=True, text=True, timeout=timeout, check=False)
        if len(result.stdout.encode()) + len(result.stderr.encode()) > MAX_BYTES or result.returncode != 0:
            raise ResourceUnavailable("the existing user resource manager refused the bounded operation")
        return result

    def _properties(self, unit: str) -> dict[str, str]:
        result = self._command([self.programs["systemctl"], "--user", "show", "--property=LoadState", "--property=ActiveState",
                                "--property=Description", "--property=ControlGroup", "--property=Delegate",
                                "--property=DelegateControllers", "--property=Slice", "--", unit])
        return dict(row.split("=", 1) for row in result.stdout.splitlines() if "=" in row)

    def _unit_matches(self, value: dict[str, str]) -> None:
        assert self.unit_path is not None
        if (value.get("Description") != self.description or value.get("Slice") != "-.slice"
                or value.get("ControlGroup") != "/" + str(self.unit_path.relative_to(CGROUP_ROOT))):
            raise ResourceError("the transient unit no longer has this run's exact identity")

    def _own(self, path: Path) -> tuple[int, tuple[int, int]]:
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        info = os.fstat(descriptor)
        if info.st_uid != self.uid or not stat.S_ISDIR(info.st_mode):
            os.close(descriptor)
            raise ResourceError("the resource cgroup is not an owned directory")
        return descriptor, (info.st_dev, info.st_ino)

    def _write(self, descriptor: int, path: Path, identity: tuple[int, int], name: str, value: str) -> None:
        if path not in (self.unit_path, self.leaf) or name not in {*_kernel_limits(self.limits), "cgroup.subtree_control", "cgroup.kill"}:
            raise ResourceError("a resource write escaped the owned fixed controls")
        held, live = os.fstat(descriptor), path.stat()
        if identity != (held.st_dev, held.st_ino) or identity != (live.st_dev, live.st_ino):
            raise ResourceError("the held resource directory identity changed")
        target = os.open(name, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=descriptor)
        try:
            data = (value + "\n").encode("ascii")
            if os.write(target, data) != len(data):
                raise ResourceError("the kernel resource control write was incomplete")
        finally:
            os.close(target)

    def command(self, argv: list[str]) -> list[str]:
        """Wrap exactly one existing parent command, without replacing its policy."""
        if self.closed or self.procs_fd is not None or self.gateway is not None or not argv:
            raise ResourceError("one owned resource leaf admits exactly one payload")
        source_digest()
        assert self.leaf is not None and self.leaf_fd is not None
        if {name: _read(self.leaf / name) for name in self.readback} != self.readback:
            raise ResourceError("the applied limits changed before sandbox launch")
        self.procs_fd = os.open("cgroup.procs", os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.leaf_fd)
        self.meta_read, self.meta_write = os.pipe2(os.O_CLOEXEC)
        return [self.programs["python3"], "-I", "-S", "-B", "-c", GATEWAY_SOURCE, str(self.procs_fd),
                str(self.meta_write), "/" + str(self.leaf.relative_to(CGROUP_ROOT)), self.controller_digest, str(MODULE), *argv]

    @property
    def pass_fds(self) -> tuple[int, int]:
        if self.procs_fd is None or self.meta_write is None:
            raise ResourceError("the resource gateway descriptors are not prepared")
        return self.procs_fd, self.meta_write

    def _close_pipe(self) -> None:
        for name in ("procs_fd", "meta_read", "meta_write"):
            descriptor = getattr(self, name)
            if descriptor is not None:
                os.close(descriptor)
                setattr(self, name, None)

    def confirm_process(self, process: subprocess.Popen[Any], timeout_seconds: float) -> None:
        """Bind the private pre-exec observation to the actual new host PID."""
        if self.meta_read is None or self.procs_fd is None or self.meta_write is None:
            raise ResourceError("the resource gateway was not prepared")
        os.close(self.procs_fd)
        os.close(self.meta_write)
        self.procs_fd = self.meta_write = None
        deadline = time.monotonic() + min(10, max(0, timeout_seconds))
        data = bytearray()
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([self.meta_read], [], [], remaining)[0]:
                    raise ResourceError("the resource gateway did not confirm membership in time")
                chunk = os.read(self.meta_read, 4096)
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > MAX_BYTES:
                    raise ResourceError("the resource gateway observation exceeded its bound")
            value = json.loads(data)
            assert self.leaf is not None
            if (not isinstance(value, dict) or value.get("pid") != process.pid
                    or value.get("membership") != "0::/" + str(self.leaf.relative_to(CGROUP_ROOT))
                    or value.get("control_fd_closed") is not True or value.get("controller_digest") != self.controller_digest):
                raise ResourceError("the gateway does not match this owned host process/cgroup/source")
            _validate_gateway(value)
            self.gateway = value
        except (ValueError, OSError) as exc:
            raise ResourceError("the trusted resource gateway did not provide valid evidence") from exc
        finally:
            self._close_pipe()

    def kill(self) -> None:
        """Kill only the still-held own subtree, including separate sessions."""
        if self.leaf_fd is not None and self.leaf is not None:
            self._write(self.leaf_fd, self.leaf, self.leaf_identity, "cgroup.kill", "1")

    def _empty(self) -> None:
        assert self.leaf is not None
        deadline = time.monotonic() + 3
        while True:
            events = dict(row.split() for row in _read(self.leaf / "cgroup.events").splitlines())
            if events.get("populated") == "0":
                return
            if time.monotonic() >= deadline:
                raise ResourceError("the owned resource subtree did not become empty")
            time.sleep(0.01)

    def _teardown(self) -> dict[str, Any]:
        errors = []
        self._close_pipe()
        if self.leaf_fd is not None:
            try:
                self.kill()
                self._empty()
                assert self.unit_fd is not None and self.leaf is not None
                os.rmdir("workload", dir_fd=self.unit_fd)
            except (OSError, ValueError, ResourceError) as exc:
                errors.append(exc)
            finally:
                os.close(self.leaf_fd)
                self.leaf_fd = None
        if self.unit_fd is not None:
            os.close(self.unit_fd)
            self.unit_fd = None
        if self.start_attempted:
            try:
                actual = self._properties(self.unit)
                if actual.get("LoadState") != "not-found":
                    self._unit_matches(actual)
                    self._command([self.programs["systemctl"], "--user", "stop", "--", self.unit], timeout=5)
                deadline = time.monotonic() + 3
                while True:
                    actual = self._properties(self.unit)
                    if actual.get("LoadState") == "not-found" and self.unit_path is not None and not self.unit_path.exists():
                        break
                    if time.monotonic() >= deadline:
                        raise ResourceError("the owned transient resource unit remains present")
                    time.sleep(0.03)
            except (OSError, ValueError, subprocess.TimeoutExpired, ResourceError) as exc:
                errors.append(exc)
        self.closed = True
        if errors:
            raise ResourceError("owned resource teardown failed for " + self.unit) from errors[0]
        return {"populated": 0, "leaf_removed": self.leaf is None or not self.leaf.exists(),
                "unit_removed": self.unit_path is None or not self.unit_path.exists()}

    def finish(self) -> dict[str, Any]:
        """Read final real counters before removing this run's own leaf/unit."""
        if self.closed:
            if self.record is None:
                raise ResourceError("resource teardown had no completed observation")
            return self.record
        assert self.leaf is not None
        try:
            self.kill()
            self._empty()
            empty_ns = time.monotonic_ns()
            counters = {name: _metric(self.leaf / name) for name in METRIC_FILES}
            hierarchy_after = _snapshot(self.leaf)
            parent_after = _membership()
            shared_after = _snapshot(self.parent_path)
            source_digest()
            if (parent_after != self.parent_before or shared_after != self.shared_before
                    or hierarchy_after != self.hierarchy_before):
                raise ResourceError("resource or shared configuration changed during the observed interval")
            record = {"schema_version": 1, "resource_scope": "sandbox_command_and_descendants",
                      "controller_digest": self.controller_digest, "limits": self.limits,
                      "readback": self.readback, "owner_uid": self.uid, "unit": self.unit,
                      "host_cgroup": "/" + str(self.leaf.relative_to(CGROUP_ROOT)), "ttl_seconds": self.ttl_seconds,
                      "kernel_release": self.kernel_release, "gateway": self.gateway,
                      "hierarchy": {"before": self.hierarchy_before, "after": hierarchy_after},
                      "parent": {"before": self.parent_before, "after": parent_after,
                                 "shared_before": self.shared_before, "shared_after": shared_after},
                      "counters": counters, "interval": {"boundary": BOUNDARY, "start_monotonic_ns": self.created_ns,
                          "joined_monotonic_ns": None if self.gateway is None else self.gateway["joined_monotonic_ns"],
                          "empty_monotonic_ns": empty_ns, "covers_parent_elapsed": False},
                      "configuration": _profile(hierarchy_after, self.gateway, self.kernel_release),
                      "uncontrolled": list(UNCONTROLLED)}
        finally:
            cleanup = self._teardown()
        record["cleanup"] = cleanup
        validate_observation(record, self.limits, self.controller_digest, completed=False)
        self.record = record
        return record


def _validate_gateway(value: Any) -> None:
    keys = {"pid", "membership", "control_fd_closed", "controller_digest", "affinity", "scheduler", "joined_monotonic_ns"}
    if not isinstance(value, dict) or set(value) != keys:
        raise ResourceError("invalid resource gateway observation shape")
    if (type(value["pid"]) is not int or value["pid"] <= 0 or value["control_fd_closed"] is not True
            or type(value["joined_monotonic_ns"]) is not int or value["joined_monotonic_ns"] <= 0
            or type(value["scheduler"]) is not int or value["scheduler"] not in FAIR_POLICIES
            or not isinstance(value["affinity"], list) or not value["affinity"] or len(value["affinity"]) > 8192
            or any(type(cpu) is not int or cpu < 0 for cpu in value["affinity"])
            or sorted(set(value["affinity"])) != value["affinity"]):
        raise ResourceError("invalid resource gateway PID, scheduler, affinity or time")


def _validate_snapshot(value: Any) -> None:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_DEPTH:
        raise ResourceError("invalid configured resource ancestry")
    previous = None
    for row in value:
        if (not isinstance(row, dict) or set(row) != {"path", "controls"}
                or not isinstance(row["path"], str) or not row["path"].startswith("/")
                or len(row["path"]) > 4096 or Path(row["path"]).as_posix() != row["path"]
                or ".." in Path(row["path"]).parts):
            raise ResourceError("invalid resource ancestry path")
        if previous is not None and row["path"] != str(Path(previous).parent):
            raise ResourceError("resource ancestry skips or repeats a configured level")
        previous = row["path"]
        if not isinstance(row["controls"], dict) or set(row["controls"]) != set(CONTROL_FILES):
            raise ResourceError("incomplete configured resource ancestry")
        for name, item in row["controls"].items():
            if not isinstance(item, dict) or set(item) != {"status", "value"} or item["status"] not in ("observed", "not_applicable", "not_available"):
                raise ResourceError("invalid resource observation status")
            if item["status"] == "observed":
                if not isinstance(item["value"], str) or len(item["value"].encode()) > MAX_BYTES:
                    raise ResourceError("invalid observed resource configuration")
                if name == "cpu.max" and re.fullmatch(r"(?:max|[1-9][0-9]*) [1-9][0-9]*", item["value"]) is None:
                    raise ResourceError("invalid observed CPU bandwidth configuration")
                if name in ("memory.max", "memory.swap.max", "pids.max") and re.fullmatch(r"(?:max|0|[1-9][0-9]*)", item["value"]) is None:
                    raise ResourceError("invalid observed memory or task limit")
            elif item["value"] is not None:
                raise ResourceError("missing resource configuration cannot invent a value")
    if previous != "/":
        raise ResourceError("resource ancestry does not reach its visible hierarchy root")




def validate_observation(value: Any, limits: Any, controller_digest: str, *, completed: bool) -> dict[str, Any]:
    """Validate local parent evidence, not authenticate it against a hostile owner."""
    keys = {"schema_version", "resource_scope", "controller_digest", "limits", "readback", "owner_uid", "unit", "host_cgroup", "ttl_seconds", "kernel_release", "gateway", "hierarchy", "parent", "counters", "interval", "configuration", "uncontrolled", "cleanup"}
    expected = parse_limits(limits)
    if not isinstance(value, dict) or set(value) != keys or type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise ResourceError("invalid owned resource observation shape")
    if (value["resource_scope"] != "sandbox_command_and_descendants" or value["controller_digest"] != controller_digest
            or re.fullmatch(r"sha256:[0-9a-f]{64}", controller_digest) is None
            or parse_limits(value["limits"]) != expected or value["readback"] != _kernel_limits(expected)):
        raise ResourceError("actual resource/source settings differ from frozen configuration")
    if (type(value["owner_uid"]) is not int or value["owner_uid"] <= 0 or not isinstance(value["unit"], str)
            or re.fullmatch(r"pawcgroup[0-9a-f]{24}\.service", value["unit"]) is None
            or not isinstance(value["host_cgroup"], str) or not value["host_cgroup"].startswith("/")
            or not value["host_cgroup"].endswith("/" + value["unit"] + "/workload")
            or ".." in Path(value["host_cgroup"]).parts or type(value["ttl_seconds"]) is not int or not 121 <= value["ttl_seconds"] <= 7320
            or not isinstance(value["kernel_release"], str) or not 1 <= len(value["kernel_release"]) <= 200):
        raise ResourceError("invalid owned resource identity or lifetime")
    if not isinstance(value["hierarchy"], dict) or set(value["hierarchy"]) != {"before", "after"}:
        raise ResourceError("resource hierarchy evidence is missing")
    for snapshot in value["hierarchy"].values():
        _validate_snapshot(snapshot)
    if value["hierarchy"]["before"] != value["hierarchy"]["after"] or value["hierarchy"]["before"][0]["path"] != value["host_cgroup"]:
        raise ResourceError("actual resource configuration drifted")
    for name, actual in value["readback"].items():
        if value["hierarchy"]["before"][0]["controls"][name] != {"status": "observed", "value": actual}:
            raise ResourceError("resource readback and observed leaf configuration disagree")
    parent = value["parent"]
    if not isinstance(parent, dict) or set(parent) != {"before", "after", "shared_before", "shared_after"}:
        raise ResourceError("parent resource preservation evidence is missing")
    _validate_snapshot(parent["shared_before"])
    _validate_snapshot(parent["shared_after"])
    if (not isinstance(parent["before"], str) or not parent["before"].startswith("0::/")
            or parent["before"] != parent["after"] or parent["shared_before"] != parent["shared_after"]):
        raise ResourceError("parent membership or shared configured limits changed")
    if parent["shared_before"][0]["path"] != parent["before"][3:]:
        raise ResourceError("shared configuration does not belong to the preserved parent")
    user_root = str(Path(value["host_cgroup"]).parent.parent)
    if not any(row["path"] == user_root for row in parent["shared_before"]):
        raise ResourceError("preserved parent is outside the owned workload's checked user root")
    # Both validated chains are contiguous and rooted; overlap is their root suffix.
    for workload, shared in zip(reversed(value["hierarchy"]["before"]), reversed(parent["shared_before"])):
        if workload["path"] != shared["path"]:
            break
        if workload["controls"] != shared["controls"]:
            raise ResourceError("the same shared ancestor has contradictory configured resource observations")
    gateway = value["gateway"]
    if gateway is not None:
        _validate_gateway(gateway)
        if gateway["membership"] != "0::" + value["host_cgroup"] or gateway["controller_digest"] != controller_digest:
            raise ResourceError("resource gateway belongs to another source or hierarchy")
    elif completed:
        raise ResourceError("completed work lacks observed pre-exec cgroup membership")
    interval = value["interval"]
    if not isinstance(interval, dict) or set(interval) != {"boundary", "start_monotonic_ns", "joined_monotonic_ns", "empty_monotonic_ns", "covers_parent_elapsed"}:
        raise ResourceError("resource accounting interval is missing")
    if (interval["boundary"] != BOUNDARY or interval["covers_parent_elapsed"] is not False
            or any(type(interval[key]) is not int or interval[key] <= 0 for key in ("start_monotonic_ns", "empty_monotonic_ns"))
            or interval["start_monotonic_ns"] > interval["empty_monotonic_ns"]
            or interval["joined_monotonic_ns"] != (None if gateway is None else gateway["joined_monotonic_ns"])
            or gateway is not None and not interval["start_monotonic_ns"] <= gateway["joined_monotonic_ns"] <= interval["empty_monotonic_ns"]):
        raise ResourceError("invalid resource versus parent measurement interval")
    counters = value["counters"]
    if not isinstance(counters, dict) or set(counters) != set(METRIC_FILES):
        raise ResourceError("resource counter coverage is missing")
    for name, item in counters.items():
        if not isinstance(item, dict) or set(item) != {"status", "value"} or item["status"] not in ("observed", "not_available"):
            raise ResourceError("invalid resource counter status")
        metric = item["value"]
        if item["status"] == "not_available":
            if metric is not None:
                raise ResourceError("unavailable resource counters must not invent zero")
        elif name.endswith(".peak"):
            if type(metric) is not int or metric < 0:
                raise ResourceError("invalid observed peak counter")
        elif not isinstance(metric, dict) or not metric or len(metric) > 128 or any(not isinstance(key, str) or re.fullmatch(r"[a-z][a-z0-9_.]{0,63}", key) is None or type(number) is not int or number < 0 for key, number in metric.items()):
            raise ResourceError("invalid observed kernel resource counters")
    if (value["configuration"] != _profile(value["hierarchy"]["after"], gateway, value["kernel_release"])
            or value["uncontrolled"] != UNCONTROLLED or not isinstance(value["cleanup"], dict)
            or set(value["cleanup"]) != {"populated", "leaf_removed", "unit_removed"}
            or type(value["cleanup"]["populated"]) is not int or value["cleanup"]["populated"] != 0
            or value["cleanup"]["leaf_removed"] is not True or value["cleanup"]["unit_removed"] is not True):
        raise ResourceError("resource conditions or completed owned teardown are unconfirmed")
    return value


# This constant is part of the checked loaded controller, not mutable file code.
# The gateway reads the controller only as data and never imports or executes it.
GATEWAY_SOURCE = r"""
import errno, hashlib, json, os, stat, sys, time
try:
    if len(sys.argv) < 7:
        raise ValueError("incomplete gateway arguments")
    control, metadata = map(int, sys.argv[1:3])
    membership, expected_source, source = sys.argv[3:6]
    argv = sys.argv[6:]
    if control < 3 or metadata < 3 or control == metadata:
        raise ValueError("invalid gateway authority")
    os.set_inheritable(control, False)
    os.set_inheritable(metadata, False)
    descriptor = os.open(source, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 131072:
            raise ValueError("invalid controller source")
        data = stream.read(131073)
    if len(data) > 131072 or "sha256:" + hashlib.sha256(data).hexdigest() != expected_source:
        raise ValueError("controller source drifted before sandbox exec")
    try:
        if os.readlink(f"/proc/self/fd/{control}") != "/sys/fs/cgroup" + membership + "/cgroup.procs":
            raise ValueError("control is not the exact owned leaf")
        data = str(os.getpid()).encode("ascii")
        if os.write(control, data) != len(data):
            raise ValueError("incomplete self-migration")
    finally:
        os.close(control)
    try:
        os.fstat(control)
    except OSError as error:
        if error.errno != errno.EBADF:
            raise
    else:
        raise ValueError("control authority remained open")
    with open("/proc/self/cgroup", "rb") as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError("membership exceeded its byte bound")
    actual = data.decode("ascii").strip()
    if actual != "0::" + membership:
        raise ValueError("membership differs before sandbox exec")
    affinity, scheduler = sorted(os.sched_getaffinity(0)), os.sched_getscheduler(0)
    if not affinity or scheduler not in (0, 3, 5):
        raise ValueError("initial CPU scheduling is not observed fair-class scheduling")
    value = {"pid": os.getpid(), "membership": actual, "control_fd_closed": True,
             "controller_digest": expected_source, "affinity": affinity,
             "scheduler": scheduler, "joined_monotonic_ns": time.monotonic_ns()}
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    if len(raw) > 65536:
        raise ValueError("gateway observation exceeded its byte bound")
    try:
        view, offset = memoryview(raw), 0
        while offset < len(view):
            count = os.write(metadata, view[offset:])
            if count <= 0:
                raise ValueError("incomplete gateway observation")
            offset += count
    finally:
        os.close(metadata)
    os.execv(argv[0], argv)
except (OSError, ValueError, IndexError):
    print("required owned cgroup sandbox launch failed", file=sys.stderr)
    sys.exit(125)
"""
