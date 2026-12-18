#!/usr/bin/env python3
"""Reject a Copier result that is unsafe to review or commit."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import stat
import subprocess
import sys
import tomllib
from pathlib import Path
from types import ModuleType


ALLOWED_TRACKED_DELETIONS = {
    ".github/workflows/codex-ci-autofix.yml",
    "scripts/skillspector-scan.sh",
    # Managed plan-document files retired by the template in stage D-3
    # (#136): a Copier update deletes them from generated projects.
    # The docs/plan/ scaffold files are not listed here: they are
    # classified by pre-update content in RETIRED_SCAFFOLD_DELETIONS
    # below, because a project may have adopted one as a working index.
    # Project-owned plan history under docs/plan/ is not listed here and
    # stays protected by copier.yml's _skip_if_exists.
    # Managed plan machinery retired by the template in stage D-5
    # (#136, batch D5R-B4): a Copier update deletes these scripts from
    # generated projects. complete-plan.sh and finalize-active-plan.sh
    # are listed here now: batch D3-B5 had restored them as the
    # preserved-plan transitions, and stage D-5 retires the preservation
    # machinery itself, so the restoration's premise is gone. The
    # format-plan-docs pair is listed for the same reason: the
    # legacy-bridge verification that batch D3-B6 restored it for no
    # longer asserts the managed formatter's existence. The preserved-
    # plans specification is not listed here: a project may have
    # customized it, so its deletion is classified by pre-update
    # content in RETIRED_PRESERVED_PLANS_SPEC_DELETIONS below.
    ".project-agent-workflow/scripts/check-completion-evidence.sh",
    ".project-agent-workflow/scripts/complete-plan.sh",
    ".project-agent-workflow/scripts/finalize-active-plan.sh",
    ".project-agent-workflow/scripts/format-plan-docs.py",
    ".project-agent-workflow/scripts/format-plan-docs.sh",
    ".project-agent-workflow/scripts/lint-plan-docs.py",
    ".project-agent-workflow/scripts/lint-plan-docs.sh",
    # parallel-plan-state.py is not listed: Amendment 20 restored
    # it to the template for the same reason as restructure-plan.py
    # below (the retained core's published-only dependency family).
    ".project-agent-workflow/scripts/plan-execution-state.py",
    # planlib.py is not listed: Amendment 12 restored it to the
    # template, because the retained plan_validation_commands
    # validator loads it in generated projects.
    # restructure-plan.py is not listed: Amendment 20 restored it
    # to the template, because the retained execution-state core
    # loads it as a published-only dependency in generated projects.
    ".project-agent-workflow/scripts/run-parallel-plans.py",
    ".project-agent-workflow/scripts/run-sandboxed-plan-worker.py",
    # repair_validation.py was retired by the template in Issue #125
    # PR-2: its retained functions moved into execution-state-core.py,
    # so a Copier update deletes it from generated projects.
    ".project-agent-workflow/scripts/repair_validation.py",
    ".project-agent-workflow/scripts/verify-parallel-plan-sessions.py",
    ".agents/skills/plan-archive/SKILL.md",
    # Managed sequential plan-execution chain retired in stage D-4
    # (#136): its migration script and the orchestrator skill are
    # deleted from generated projects by a Copier update to this
    # template. The worker profile is not listed here: agent profiles
    # are project-customizable, so its deletion is classified by
    # pre-update content in RETIRED_AGENT_PROFILE_DELETIONS below.
    ".agents/skills/sequential-plan-orchestrator/SKILL.md",
    ".project-agent-workflow/scripts/migrate-sequential-plan-worker.py",
    ".project-agent-workflow/scripts/orca-coordinator.py",
    ".github/hooks/plan-lifecycle.json",
    ".project-agent-workflow/scripts/manage-plan-worktrees.py",
    ".project-agent-workflow/skills/sequential-plan-orchestrator/SKILL.md",
    ".project-agent-workflow/skills/sequential-plan-orchestrator/agents/openai.yaml",
    ".project-agent-workflow/scripts/create-plan.sh",
    ".project-agent-workflow/scripts/next-plan-id.sh",
    ".project-agent-workflow/scripts/plan_overview.py",
    ".project-agent-workflow/scripts/promote-plan.sh",
    ".project-agent-workflow/scripts/render-plan-overview.py",
    ".project-agent-workflow/scripts/search-plan-archive.py",
    ".project-agent-workflow/scripts/shelve-plan.sh",
    ".project-agent-workflow/skills/plan-archive/SKILL.md",
    ".project-agent-workflow/skills/plan-archive/agents/openai.yaml",
}
# Retired plan scaffolds (stage D-3, #136): the template shipped these
# ten docs/plan/ files as empty structure, and a Copier update deletes
# a scaffold file from a generated project. A project that adopted one
# as a working index holds different bytes, and Copier deletes the file
# anyway, so an exact-path allowlist would bless that loss. A tracked
# deletion at one of these paths is therefore accepted only when the
# pre-update HEAD blob hashes to one of the known shipped contents for
# that path (SHA-256 over the blob bytes, enumerated mechanically from
# every release tag). Any other content is rejected as unrecognized,
# and an unreadable HEAD blob fails closed. Authored plan records live
# at other docs/plan/ paths and stay rejected like any other
# unclassified deletion.
RETIRED_SCAFFOLD_DELETIONS = {
    "docs/plan/README.md": frozenset(
        {
            "0a18643fd588ef251ae048e822ee2bab4b12c9c4d67d8909fa1aad46ba342a7d",
            "15f168e09b43621a728f86ac25063e165cc3d1ebcb8ac9b6f2056a10103d694d",
            "19ce228d97e92eeaa9fb98b21d9f5e10df5dc36de627af6062f9e337b870ca4c",
            "24609b15e6dbbeed797f61d84bf03a2ae12363791669681f5f780f24ec22b0ca",
            "5a5f6e5fefb0c62ff9ea2baf684b03770ab4dcddc2f67c741dfe330f51b73bf5",
            "6d5f78b6544570f41b2af88665cf6d17eafc977ba3b9bc0da92bcb337e18cc92",
            "99664d283dac732860145864c24644105a0e8eedc95a4b7ad68e26071bbb58d0",
        }
    ),
    "docs/plan/active/README.md": frozenset(
        {
            "022894b4194d81a2804b879cf55b2236d42378cb8ae6d1b86a2155fe44deaeee",
        }
    ),
    "docs/plan/backlog/README.md": frozenset(
        {
            "39dcec4f447cd1fca9e4b3c5a20eda593d36d3f3474bbfe76a96a6d18d3ae3d1",
            "3f34ba8cfefdd7b04d9f7042f660248ea0e9f78cf2d717658fb7a077a889f94e",
            "a9a41795a1b3054a29040085e0dbff0a5e9e95c879aa2c0c82a0e48a1ec2f784",
        }
    ),
    "docs/plan/checked.md": frozenset(
        {
            "6aea0040e7cd52561e4a36739d94ea9bbf7346b3711b7de5a6fc199b20552095",
            "6fc01f33c9ec50b4964e5abcaa4e23b132d37ac76a0f2c7d17fcb71d4390518d",
        }
    ),
    "docs/plan/handoffs/README.md": frozenset(
        {
            "10a7d52b293a9ebff407fecb85387d6e25048881c85a5603d69ec290ba8f2577",
            "47189f743453704efe9827a7bc82a7efc746050cc8fea52070e6d575c4652f8e",
            "731458fc3e022167d621f02da766a6e1f2e21460b9843e18b98c50c1acd8fe47",
            "9572e513ecdf2d23f4ed546c06d2c07495e60b1964b019290caf72b7be257ef5",
        }
    ),
    "docs/plan/plan.md": frozenset(
        {
            "032312520603d88d670dd06256e815a539140321af552e68b10ce6f551532128",
            "40b573372eed96bf7eee236ece2effbb6da889afdf345446448f12a1605e0680",
        }
    ),
    "docs/plan/replanned.md": frozenset(
        {
            "0506c21d7082e7d735f20e4310820ab048c8f308d2f6de528e487ac4a62227d9",
        }
    ),
    "docs/plan/shelved/README.md": frozenset(
        {
            "ee105c99d6962efde1040d3fcddf66a6b5e1e64dfa9d452964f782b33bf67b89",
        }
    ),
    "docs/plan/sub-agents/custom-agents.md": frozenset(
        {
            "1d0e4ec5fbe40958d84e291f6dfe12fbf67aca98714bfdaf3704e2904deea0a2",
            "207a2133e990675cfe6bd056640a0543ad0b237c30a705e8fa0326ccf1221f20",
            "2c2c38895b924909c64721de701ab6ecc543501110d1a1603a04cb7d1ef3b4b2",
            "4dfc23a28c2e12358d83e9a0d429abf5bbeea3c4a9e4d310363de9016ec9512e",
            "b5833ea4f5f81d577d75eb3d04e131d0049a053c461793477bb66e0c93a7145e",
            "f0e81b5feb4196aaeeb4dc3fe80f5dec5fd0e605b1c79a1d012cb53eab47be7a",
        }
    ),
    "docs/plan/sub-agents/helper-prompts.md": frozenset(
        {
            "43e004370b5b1d88b7b3f2efa7f0647a7eb8d6651ab66d8aa3628cd647d1509b",
            "9f553bd13e0a1decf675920d5387201e7bcff3c0d4931b9dcd2ff2ceb5d1c0a6",
        }
    ),
}

# Retired agent profile (stage D-4, #136): the template shipped
# sequential_plan_worker.toml until stage D-4 removed it, and a Copier
# update deletes the file from generated projects even though agent
# profiles are project-customizable content (copier.yml's
# _skip_if_exists does not stop the deletion). An exact-path allowlist
# would bless the loss of a customized profile, so — like the retired
# scaffolds above — a tracked deletion at this path is accepted only
# when the pre-update HEAD blob hashes to one of the known shipped
# contents (SHA-256 over the blob bytes, enumerated mechanically from
# every release tag that shipped the file). Any other content,
# customized or updater-transformed, is rejected as unrecognized, and
# an unreadable HEAD blob fails closed.
RETIRED_AGENT_PROFILE_DELETIONS = {
    ".codex/agents/sequential_plan_worker.toml": frozenset(
        {
            "6011c848311f59e18a37f511af8620cc025e8cad72a54fc767a83dd8da7837d1",
            "744ed4f634e13ec1de27076dfa9f12411a8b01ff56ba27cfbc5151086fbe1ccb",
            "dc6538bcdb23421a76adc6d59b8f3d699eec50a28a8997368a695568025603b9",
            "f4d370f20e5fc622ff5067674a8d2f06e57ccb72f7f5701a657b21509e6edef7",
        }
    ),
}

# The pre-split workflow specification, retired by the D-4 split into
# SPEC_PRESERVED_PLANS.md. The B5 update rehearsal showed that Copier
# deletes a locally modified copy without a conflict, so — like the
# retired scaffolds and profile above — the deletion is accepted only
# when the pre-update HEAD blob hashes to one of the known shipped
# contents (SHA-256 over the blob bytes, enumerated mechanically from
# every release tag that shipped the file). A downstream project that
# customized its workflow specification is rejected instead of losing
# its customizations silently, and an unreadable HEAD blob fails
# closed.
RETIRED_SPEC_DELETIONS = {
    ".project-agent-workflow/docs/agent/SPEC_PLAN_WORKFLOW.md": frozenset(
        {
            "0220ebe884ad05d91fdbec977e3a970bd29ccf014bde2a71480a3005973606b5",
            "221e8089b6ee3816b38f8dd396adfafdf40e1a10e7de03f3c4e34526bb9d46c6",
            "36e903ba5308b3d23a890de5524615ab109e1251922b7cbd3b5f16d048f35a46",
            "79cc3743cca15b2409bf74625dd17ce6ecd5a8f10e9fa43ac6047c117d8f9012",
            "9578925dcc97fddbee2ae1327c0b9c05981e127b5004ff5aa6ab5e91d4d18c26",
            "9bf0ecc2911e6e9e29c71f30d85829dbe452040ce9178adb396dc1ec3419ce87",
            "ba083eeef42d9be2a851df6dcd25cf95156736a10272d822c431123f2e36f4e3",
            "e935d6cac1e3abe29a896a9395e95dd863cf7b2eb93fadf539c822636adc0edb",
        }
    ),
}
# The preserved-plans specification, retired by stage D-5 (#136,
# batch D5R-B4) together with the template plan machinery. The
# specification was created by the D-4 split after the last release
# (v1.6.0), so no release tag shipped it; across its entire git
# history it has exactly three distinct blob contents, enumerated
# mechanically from that history. A downstream project that
# customized its copy is rejected instead of losing its
# customizations silently, and an unreadable HEAD blob fails closed.
RETIRED_PRESERVED_PLANS_SPEC_DELETIONS = {
    ".project-agent-workflow/docs/agent/SPEC_PRESERVED_PLANS.md": frozenset(
        {
            "4a1bc1b5bd5a72136e6084152a119e7cf996456c780ed7e5e1992cce86213580",
            "7403694577e0d3304db775890962dd2786dd74991902b67984229c29dd7de838",
            "c41178613c64b88b3819444b656730b53ac407a2d308ba93f4638579fe961df1",
        }
    ),
}
# Every deletion classified by pre-update content rather than by path
# alone: the retired plan scaffolds, the retired agent profile,
# the retired workflow specification, and the retired preserved-plans
# specification.
CONTENT_CLASSIFIED_DELETIONS = {
    **RETIRED_SCAFFOLD_DELETIONS,
    **RETIRED_AGENT_PROFILE_DELETIONS,
    **RETIRED_SPEC_DELETIONS,
    **RETIRED_PRESERVED_PLANS_SPEC_DELETIONS,
}
NON_REPOSITORY_DIAGNOSIS = (
    b"fatal: not a git repository (or any of the parent directories): .git\n"
)
FILESYSTEM_BOUNDARY_PREFIX = (
    b"fatal: not a git repository (or any parent up to mount point "
)
FILESYSTEM_BOUNDARY_SUFFIX = (
    b")\nStopping at filesystem boundary "
    b"(GIT_DISCOVERY_ACROSS_FILESYSTEM not set).\n"
)
OWNERSHIP_PATH = ".project-agent-workflow/ownership.yaml"
CURRENT_OWNERSHIP_SHA256 = "b874598cfab61eb7d5b830d5432d7a708e0be1e41d07c255900292c19f3c9275"
OWNERSHIP_MAX_BYTES = 64 * 1024
JAPANESE_ROUTING_PATH = ".agents/skills/natural-japanese/SKILL.md"
JAPANESE_ROUTING_LINES = frozenset(
    {
        "- For Japanese replies, Japanese file drafting or revision, and important "
        "Japanese long-form review, read `.agents/skills/natural-japanese/SKILL.md` "
        "after the governing project policy. Naturalness advice never overrides "
        "facts, quotations, uncertainty, project terms, requested form, or document "
        "purpose.",
        "- For Japanese replies, Japanese file drafting or revision, and important "
        "Japanese long-form review, use `.agents/skills/natural-japanese/SKILL.md` "
        "after applying the governing project policy. The managed skill is optional "
        "operational guidance and never overrides facts, quotations, uncertainty, "
        "project terms, requested form, or document purpose.",
    }
)
JAPANESE_ROUTING_SUGGESTION = (
    "- For Japanese replies, Japanese file drafting or revision, and important "
    "Japanese long-form review, read `.agents/skills/natural-japanese/SKILL.md` "
    "after the governing project policy. Naturalness advice never overrides "
    "facts, quotations, uncertainty, project terms, requested form, or document "
    "purpose."
)


def markdown_indentation(line: str) -> tuple[int, str]:
    columns = 0
    index = 0
    while index < len(line) and line[index] in {" ", "\t"}:
        columns = (
            columns + 1
            if line[index] == " "
            else columns + (4 - columns % 4)
        )
        index += 1
    return columns, line[index:]
SEEDED_AGENT_PROFILES = {
    "change_reviewer": ("gpt-5.6-sol", "high"),
    "docs_researcher": ("gpt-5.6-luna", "medium"),
    "evidence_synthesizer": ("gpt-5.6-luna", "xhigh"),
    "fast_scoped_worker": ("gpt-5.6-terra", "medium"),
    "repo_explorer": ("gpt-5.6-luna", "low"),
    "scoped_worker": ("gpt-5.6-terra", "medium"),
}
# A declared retired model is not a project choice. Its successor may replace
# it, a declared reasoning effort must survive, and an absent effort may appear
# only as the successor's medium default.
RETIRED_AGENT_MODEL = "gpt-5.3-codex-spark"
RETIRED_AGENT_MODEL_REPLACEMENT = ("gpt-5.6-terra", "medium")
RETIRED_AGENT_MODEL_LINE = re.compile(
    r"^(?P<prefix>[ \t]*(?:model|\"model\"|'model')[ \t]*=[ \t]*)"
    r"(?P<quote>[\"'])gpt-5\.3-codex-spark(?P=quote)"
    r"(?P<suffix>[ \t]*(?:#.*)?)$"
)
INSERTED_AGENT_FIELD_LINE = re.compile(
    r'^[ \t]*(?:model|model_reasoning_effort) = "[^"\\]*"(?:\r\n|\n)?$'
)
ROOT_ASSIGNMENT = re.compile(
    r"^[ \t]*(?P<field>model|model_reasoning_effort|\"model\"|\"model_reasoning_effort\"|'model'|'model_reasoning_effort')[ \t]*="
)


class UpdateValidationError(RuntimeError):
    """The final Copier result could not be proven safe."""


def run_git(repository: Path, *arguments: str) -> subprocess.CompletedProcess[bytes]:
    environment = os.environ.copy()
    environment["LC_ALL"] = "C"
    environment["LANG"] = "C"
    try:
        return subprocess.run(
            ["git", "-C", str(repository), *arguments],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
        )
    except OSError as exc:
        raise UpdateValidationError(f"could not execute Git: {exc}") from exc


def require_git_success(
    repository: Path, *arguments: str
) -> subprocess.CompletedProcess[bytes]:
    result = run_git(repository, *arguments)
    if result.returncode != 0:
        diagnosis = result.stderr.decode("utf-8", errors="replace").strip()
        command = " ".join(arguments)
        raise UpdateValidationError(
            f"Git inspection failed for `git {command}` with exit "
            f"{result.returncode}: {diagnosis or 'no diagnostic'}"
        )
    return result


def _inspect_git_root(repository: Path, *, initial_copy: bool = False) -> bool:
    if initial_copy:
        # Inspect before Git can open a malformed marker, including a FIFO.
        for directory in (repository, *repository.parents):
            marker = directory / ".git"
            try:
                marker.lstat()
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise UpdateValidationError(
                    f"could not inspect initial-copy Git marker {marker}: {exc}"
                ) from exc
            raise UpdateValidationError(
                f"initial-copy validation found an existing Git marker: {marker}"
            )

    result = run_git(repository, "rev-parse", "--show-toplevel")
    if initial_copy and result.returncode == 128 and result.stdout == b"":
        if result.stderr == NON_REPOSITORY_DIAGNOSIS:
            return False
        if result.stderr.startswith(FILESYSTEM_BOUNDARY_PREFIX) and result.stderr.endswith(
            FILESYSTEM_BOUNDARY_SUFFIX
        ):
            boundary = result.stderr[
                len(FILESYSTEM_BOUNDARY_PREFIX):-len(FILESYSTEM_BOUNDARY_SUFFIX)
            ]
            if any(
                boundary == os.fsencode(directory)
                for directory in (repository, *repository.parents)
            ):
                return False
    if result.returncode != 0:
        diagnosis = result.stderr.decode("utf-8", errors="replace").strip()
        raise UpdateValidationError(
            "Git repository inspection failed with exit "
            f"{result.returncode}: {diagnosis or 'no diagnostic'}"
        )
    if result.stdout != os.fsencode(repository) + b"\n":
        raise UpdateValidationError(
            f"destination is not the Git repository root: {repository} "
            f"(Git reported {result.stdout!r})"
        )
    if initial_copy:
        raise UpdateValidationError(
            "initial-copy validation requires a destination without a Git repository"
        )
    return True


def content_classified_deletion_is_known(repository: Path, path: str) -> bool:
    """Whether a content-classified deletion's pre-update bytes are shipped.

    The update wrapper requires a clean worktree before Copier starts, so
    the committed HEAD blob is the pre-update content. A blob that cannot
    be read fails closed instead of classifying the deletion.
    """

    blob = run_git(repository, "show", f"HEAD:{path}")
    if blob.returncode != 0:
        diagnosis = blob.stderr.decode("utf-8", errors="replace").strip()
        raise UpdateValidationError(
            f"could not read the pre-update content of retired file {path}: "
            + (diagnosis or f"git exited {blob.returncode}")
        )
    return hashlib.sha256(blob.stdout).hexdigest() in CONTENT_CLASSIFIED_DELETIONS[path]


def classify_tracked_deletion(repository: Path, path: str) -> bool:
    """Whether a tracked deletion is a classified template retirement."""

    if path in ALLOWED_TRACKED_DELETIONS:
        return True
    if path in CONTENT_CLASSIFIED_DELETIONS:
        return content_classified_deletion_is_known(repository, path)
    return False


def inspect_git(repository: Path, *, initial_copy: bool = False) -> bool:
    if not _inspect_git_root(repository, initial_copy=initial_copy):
        return False

    unmerged = require_git_success(repository, "ls-files", "-u", "-z").stdout
    if unmerged:
        paths = sorted(
            {
                entry.split(b"\t", 1)[1].decode("utf-8", errors="surrogateescape")
                for entry in unmerged.split(b"\0")
                if b"\t" in entry
            }
        )
        raise UpdateValidationError(
            "Copier update left unresolved index conflicts: " + ", ".join(paths)
        )

    deleted_output = require_git_success(
        repository,
        "diff",
        "--name-only",
        "--diff-filter=D",
        "-z",
        "HEAD",
        "--",
    ).stdout
    deleted = {
        path.decode("utf-8", errors="surrogateescape")
        for path in deleted_output.split(b"\0")
        if path
    }
    unclassified: list[str] = []
    unrecognized: list[str] = []
    for path in sorted(deleted):
        if path in ALLOWED_TRACKED_DELETIONS:
            continue
        if path in CONTENT_CLASSIFIED_DELETIONS:
            if content_classified_deletion_is_known(repository, path):
                continue
            unrecognized.append(path)
            continue
        unclassified.append(path)
    if unrecognized:
        raise UpdateValidationError(
            "Copier update deleted retired paths whose "
            "pre-update content is not a known shipped variant: "
            + ", ".join(unrecognized)
            + ". The content is unrecognized, so the validator cannot prove "
            "these deletions safe. Restore each file from the pre-update "
            "commit (for example `git restore --source=HEAD -- <path>`) and "
            "keep it as a project-owned file before retrying the update."
        )
    if unclassified:
        raise UpdateValidationError(
            "Copier update deleted tracked paths outside the allowlist: "
            + ", ".join(unclassified)
        )
    return True


def require_clean_update_start(repository: Path) -> None:
    _inspect_git_root(repository)
    status = require_git_success(
        repository, "status", "--porcelain=v1", "-z", "--untracked-files=all"
    ).stdout
    if status:
        raise UpdateValidationError(
            "Copier update requires a clean worktree so committed HEAD can be the "
            "project-owned content baseline"
        )


def parse_ownership_inventory(raw: bytes) -> dict[str, tuple[str, ...]]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UpdateValidationError("committed ownership inventory is not UTF-8") from exc
    if not re.search(r"^version:\s*1\s*$", text, re.MULTILINE):
        raise UpdateValidationError("committed ownership inventory is not supported version 1")
    wanted = {"copier_managed", "seeded_project_owned", "metadata", "migration_backup"}
    values: dict[str, list[str]] = {key: [] for key in wanted}
    current: str | None = None
    for line in text.splitlines():
        root = re.fullmatch(r"([a-z_]+):(?:\s.*)?", line)
        if root is not None:
            current = root.group(1) if root.group(1) in wanted else None
            continue
        if current is not None and (item := re.fullmatch(r"  - (\S.*)", line)) is not None:
            values[current].append(item.group(1))
    if not values["copier_managed"] or not values["seeded_project_owned"]:
        raise UpdateValidationError("committed ownership inventory is missing required path classes")
    return {key: tuple(entries) for key, entries in values.items()}


def load_current_ownership_inventory(repository: Path) -> dict[str, tuple[str, ...]]:
    parts = Path(OWNERSHIP_PATH).parts
    directory_fd = os.open(
        repository, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    )
    descriptor = -1
    try:
        for part in parts[:-1]:
            next_fd = os.open(
                part,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=directory_fd,
            )
            os.close(directory_fd)
            directory_fd = next_fd
        descriptor = os.open(
            parts[-1], os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=directory_fd
        )
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise UpdateValidationError("updated ownership inventory must be a single-link regular file")
        if before.st_size > OWNERSHIP_MAX_BYTES:
            raise UpdateValidationError("updated ownership inventory exceeds the byte bound")
        chunks: list[bytes] = []
        remaining = OWNERSHIP_MAX_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(4096, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) > OWNERSHIP_MAX_BYTES:
            raise UpdateValidationError("updated ownership inventory exceeds the byte bound")
        after = os.fstat(descriptor)
        if (
            (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)
            or before.st_ctime_ns != after.st_ctime_ns
            or before.st_size != after.st_size
            or after.st_nlink != 1
        ):
            raise UpdateValidationError("updated ownership inventory changed while it was read")
    except OSError as exc:
        raise UpdateValidationError(f"could not read updated ownership inventory: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        os.close(directory_fd)
    if hashlib.sha256(raw).hexdigest() != CURRENT_OWNERSHIP_SHA256:
        raise UpdateValidationError(
            "updated ownership inventory differs from the inventory shipped with this validator"
        )
    return parse_ownership_inventory(raw)


def ownership_pattern_matches(path: str, pattern: str) -> bool:
    if pattern.endswith("/**"):
        prefix = pattern[:-3].rstrip("/")
        return path == prefix or path.startswith(prefix + "/")
    expression = re.escape(pattern).replace(r"\*", "[^/]*")
    return re.fullmatch(expression, path) is not None


def matches_any(path: str, patterns: tuple[str, ...]) -> bool:
    return any(ownership_pattern_matches(path, pattern) for pattern in patterns)


def is_escaped(text: str, index: int) -> bool:
    backslashes = 0
    index -= 1
    while index >= 0 and text[index] == "\\":
        backslashes += 1
        index -= 1
    return backslashes % 2 == 1


def scan_multiline_string(line: str, index: int, delimiter: str) -> int | None:
    while (end := line.find(delimiter, index)) >= 0:
        if delimiter == "'''" or not is_escaped(line, end):
            return end + len(delimiter)
        index = end + 1
    return None


def multiline_delimiter(line: str) -> str | None:
    index = 0
    while index < len(line):
        character = line[index]
        if character == "#":
            break
        if line.startswith('"""', index) or line.startswith("'''", index):
            delimiter = line[index : index + 3]
            end = scan_multiline_string(line, index + 3, delimiter)
            if end is None:
                return delimiter
            index = end
            continue
        if character in {'"', "'"}:
            quote = character
            index += 1
            while index < len(line):
                if line[index] == quote and (quote == "'" or not is_escaped(line, index)):
                    index += 1
                    break
                index += 1
            continue
        index += 1
    return None


def agent_profile_lines(text: str) -> list[tuple[str | None, str]]:
    """Split a profile into its lines and name each root fixed-field assignment."""
    lines: list[tuple[str | None, str]] = []
    delimiter: str | None = None
    in_root = True
    for line in text.splitlines(keepends=True):
        if delimiter is not None:
            lines.append((None, line))
            if (end := scan_multiline_string(line, 0, delimiter)) is not None:
                delimiter = multiline_delimiter(line[end:])
            continue
        if line.lstrip().startswith("["):
            in_root = False
        match = ROOT_ASSIGNMENT.match(line) if in_root else None
        lines.append((match.group("field").strip("\"'") if match else None, line))
        delimiter = multiline_delimiter(line)
    return lines


def retired_model_replacement_line(line: str) -> str | None:
    body = line.rstrip("\r\n")
    match = RETIRED_AGENT_MODEL_LINE.fullmatch(body)
    if match is None:
        return None
    quote = match.group("quote")
    return (
        f"{match.group('prefix')}{quote}{RETIRED_AGENT_MODEL_REPLACEMENT[0]}{quote}"
        f"{match.group('suffix')}{line[len(body):]}"
    )


def validate_agent_profile_bytes(
    path: str, before_text: str, after_text: str, declared: dict[str, object], retired: bool
) -> None:
    # Every line the project already had survives byte for byte and in place.
    # The one permitted rewrite substitutes the successor for the retired model
    # value on its own line, and an inserted default takes the updater's form.
    kept: list[tuple[str | None, str]] = []
    inserted_after_last_kept = False
    for field, line in agent_profile_lines(after_text):
        if field is not None and field not in declared:
            if INSERTED_AGENT_FIELD_LINE.fullmatch(line) is None:
                raise UpdateValidationError(
                    f"Copier update inserted an agent profile default in an unexpected form: {path} ({field})"
                )
            inserted_after_last_kept = True
            continue
        kept.append((field, line))
        inserted_after_last_kept = False
    original = agent_profile_lines(before_text)
    if len(kept) != len(original):
        raise UpdateValidationError(
            f"Copier update changed project-owned agent profile content outside fixed model fields: {path}"
        )
    for index, ((before_field, before_line), (after_field, after_line)) in enumerate(
        zip(original, kept)
    ):
        if before_field == after_field and before_line == after_line:
            continue
        # Inserting a default after a final line that has no newline must end
        # that line first; that newline is the only byte such a line may gain.
        if (
            inserted_after_last_kept
            and index == len(original) - 1
            and before_field == after_field
            and not before_line.endswith(("\r", "\n"))
            and after_line in {before_line + "\n", before_line + "\r\n"}
        ):
            continue
        if before_field is None or before_field != after_field:
            raise UpdateValidationError(
                f"Copier update changed project-owned agent profile content outside fixed model fields: {path}"
            )
        if (
            before_field == "model"
            and retired
            and after_line == retired_model_replacement_line(before_line)
        ):
            continue
        raise UpdateValidationError(
            "Copier update rewrote a project-owned agent profile field line: "
            f"{path} ({before_field})"
        )


def validate_agent_profile_transition(path: str, before: bytes, after: bytes) -> None:
    try:
        before_text = before.decode("utf-8")
        after_text = after.decode("utf-8")
        previous = tomllib.loads(before_text)
        parsed = tomllib.loads(after_text)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise UpdateValidationError(f"changed agent profile is not valid UTF-8 TOML: {path}") from exc
    profile_name = Path(path).stem
    seeded = SEEDED_AGENT_PROFILES.get(profile_name)
    if seeded is None:
        raise UpdateValidationError(
            f"changed agent profile is not a seeded profile: {path}"
        )
    retired = previous.get("model") == RETIRED_AGENT_MODEL
    defaults = RETIRED_AGENT_MODEL_REPLACEMENT if retired else seeded
    for index, field in enumerate(("model", "model_reasoning_effort")):
        # Ownership is per field: a field the project already declared may only
        # survive unchanged, and a field it never declared may only appear as
        # this profile's seeded default. The retired model is the one declared
        # value that may change, and only to its successor.
        if field in previous:
            if parsed.get(field) == previous[field]:
                continue
            if field == "model" and retired and parsed.get(field) == defaults[index]:
                continue
            raise UpdateValidationError(
                "Copier update replaced a project-owned agent profile field: "
                f"{path} ({field})"
            )
        if parsed.get(field) != defaults[index]:
            raise UpdateValidationError(
                f"changed agent profile has an unexpected default {field}: {path}"
            )
    validate_agent_profile_bytes(path, before_text, after_text, previous, retired)


def inspect_project_owned_content(repository: Path) -> None:
    ownership = run_git(repository, "show", f"HEAD:{OWNERSHIP_PATH}")
    if ownership.returncode != 0:
        diagnosis = ownership.stderr.decode("utf-8", errors="replace").strip()
        raise UpdateValidationError(
            f"could not load committed ownership inventory {OWNERSHIP_PATH}: "
            + (diagnosis or f"git exited {ownership.returncode}")
        )
    inventory = parse_ownership_inventory(ownership.stdout)
    tracked_changes = require_git_success(
        repository, "diff", "--name-only", "-z", "HEAD", "--"
    ).stdout
    untracked_changes = require_git_success(
        repository, "ls-files", "--others", "--exclude-standard", "-z", "--"
    ).stdout
    rejected: list[str] = []
    for raw_path in tracked_changes.split(b"\0"):
        if not raw_path:
            continue
        path = raw_path.decode("utf-8", errors="surrogateescape")
        current_path = repository / path
        if (
            not current_path.exists()
            and not current_path.is_symlink()
            and classify_tracked_deletion(repository, path)
        ):
            continue
        if matches_any(path, inventory["copier_managed"]):
            continue
        if matches_any(path, inventory["metadata"]) or matches_any(
            path, inventory["migration_backup"]
        ):
            continue
        if ownership_pattern_matches(path, ".codex/agents/*.toml"):
            current = current_path
            if not current.is_file() or current.is_symlink():
                rejected.append(path)
                continue
            before = require_git_success(repository, "show", f"HEAD:{path}").stdout
            validate_agent_profile_transition(path, before, current.read_bytes())
            continue
        rejected.append(path)
    untracked_paths = sorted(path for path in untracked_changes.split(b"\0") if path)
    if untracked_paths:
        current_inventory = load_current_ownership_inventory(repository)
        for raw_path in untracked_paths:
            path = raw_path.decode("utf-8", errors="surrogateescape")
            if any(matches_any(path, current_inventory[key]) for key in current_inventory):
                continue
            rejected.append(path)
    if rejected:
        raise UpdateValidationError(
            "Copier update changed existing project-owned or unclassified paths: "
            + ", ".join(sorted(rejected))
        )


def is_update_generated_noise(path: str) -> bool:
    """Whether an ignored path is update-time noise Copier never ships.

    copier.yml excludes ``__pycache__`` and ``*.pyc`` from delivery, but
    running an update can still generate them under managed directories,
    where a destination's ignore rules hide them. They are not managed
    files that failed to arrive, so the ignored-managed inspection
    below skips them (the same boundary as copier.yml's ``_exclude``).
    """

    return "__pycache__" in path.split("/") or path.endswith(".pyc")


def inspect_ignored_managed_files(repository: Path) -> None:
    """Reject managed files that ignore rules keep out of the commit.

    A Copier update renders managed files onto disk even when the
    destination's own ignore rules (for example a project-owned
    ``.gitignore``) match them. Such a file never appears in
    ``git status``, is not staged by ``git add -A``, and silently
    misses the update commit, while the untracked scan in
    ``inspect_project_owned_content`` cannot see it because it lists
    untracked files with ``--exclude-standard``. Compare the ignored,
    untracked files on disk against the updated ownership inventory
    and reject any that are Copier-managed, naming the ignore rule
    that caught each one so the destination can fix its own rules.
    Project-owned (seeded) paths are out of scope: after seeding they
    are the project's to keep or drop.
    """

    ignored_output = require_git_success(
        repository,
        "ls-files",
        "--others",
        "--ignored",
        "--exclude-standard",
        "-z",
        "--",
    ).stdout
    ignored_paths = sorted(
        {
            raw_path.decode("utf-8", errors="surrogateescape")
            for raw_path in ignored_output.split(b"\0")
            if raw_path
        }
    )
    if not ignored_paths:
        return
    current_inventory = load_current_ownership_inventory(repository)
    managed = [
        path
        for path in ignored_paths
        if not is_update_generated_noise(path)
        and matches_any(path, current_inventory["copier_managed"])
    ]
    if not managed:
        return
    findings: list[str] = []
    for path in managed:
        check = run_git(repository, "check-ignore", "-v", "--", path)
        source = check.stdout.decode("utf-8", errors="replace").strip()
        findings.append(f"{path} (ignore rule: {source})" if source else path)
    raise UpdateValidationError(
        "Copier update rendered Copier-managed files that the "
        "destination's ignore rules keep out of Git, so they cannot be "
        "committed: "
        + "; ".join(findings)
        + ". Fix the ignore rule in the project-owned file that "
        "defines it, or track each file explicitly with "
        "`git add -f -- <path>`, then rerun this validation."
    )


def contains_complete_conflict(path: Path) -> bool:
    state = 0
    try:
        with path.open("rb") as stream:
            for line in stream:
                if state == 0 and line.startswith(b"<<<<<<<"):
                    state = 1
                elif state == 1 and line.startswith(b"======="):
                    state = 2
                elif state == 2 and line.startswith(b">>>>>>>"):
                    return True
    except OSError as exc:
        raise UpdateValidationError(f"could not inspect filesystem entry {path}: {exc}") from exc
    return False


def inspect_filesystem(repository: Path) -> None:
    rejection_paths: list[str] = []
    conflict_paths: list[str] = []
    pending = [repository]

    while pending:
        directory = pending.pop()
        try:
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError as exc:
            raise UpdateValidationError(f"could not scan directory {directory}: {exc}") from exc

        for entry in entries:
            path = Path(entry.path)
            relative = path.relative_to(repository).as_posix()
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.name != ".git":
                        pending.append(path)
                    if entry.name.endswith(".rej"):
                        rejection_paths.append(relative)
                    continue
                if entry.name.endswith(".rej"):
                    rejection_paths.append(relative)
                if entry.is_file(follow_symlinks=False) and contains_complete_conflict(path):
                    conflict_paths.append(relative)
            except OSError as exc:
                raise UpdateValidationError(
                    f"could not inspect filesystem entry {path}: {exc}"
                ) from exc

    findings: list[str] = []
    if rejection_paths:
        findings.append("rejection files: " + ", ".join(sorted(rejection_paths)))
    if conflict_paths:
        findings.append("complete conflict blocks: " + ", ".join(sorted(conflict_paths)))
    if findings:
        raise UpdateValidationError("Copier update left " + "; ".join(findings))


def _local_processes() -> ModuleType:
    scripts = Path(__file__).resolve().parent
    candidates = [
        path for path in (scripts / "project_workflow/process_runtime.py", scripts / "process_runtime.py")
        if path.exists() or path.is_symlink()
    ]
    if len(candidates) != 1:
        raise UpdateValidationError("required local process support is unavailable or ambiguous")
    path = candidates[0]
    if path.is_symlink() or not path.is_file():
        raise UpdateValidationError("required local process support is not a regular source file")
    with path.open("rb") as stream:
        source = stream.read(2 * 1024 * 1024 + 1)
    if len(source) > 2 * 1024 * 1024:
        raise UpdateValidationError("local process support exceeds its resource bound")
    module = ModuleType(__name__ + "_local_processes")
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(source, str(path), "exec"), module.__dict__)
    return module


def inspect_external_access_profile(repository: Path) -> None:
    answers_path = repository / ".copier-answers.yml"
    policy_path = repository / "docs/agent/external-services.yaml"
    try:
        answers = answers_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return
    except OSError as exc:
        raise UpdateValidationError(f"could not read {answers_path}: {exc}") from exc
    match = re.search(r"^external_access_profile:\s*([^\s#]+)", answers, re.MULTILINE)
    if match is None or match.group(1).strip("\"'") != "task_scoped_default_allow":
        return
    try:
        policy = policy_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise UpdateValidationError(
            "task_scoped_default_allow requires a project-owned version 2 "
            f"external-service policy: {exc}"
        ) from exc
    if not re.search(r"^version:\s*2\s*$", policy, re.MULTILINE) or not re.search(
        r"^access_profile:\s*task_scoped_default_allow\s*$", policy, re.MULTILINE
    ):
        raise UpdateValidationError(
            "task_scoped_default_allow was selected, but the project-owned "
            "docs/agent/external-services.yaml is not the matching version 2 policy; "
            "migrate and review that file explicitly before retrying the Copier update"
        )
    checker_path = (
        repository
        / ".project-agent-workflow/scripts/check-external-service-policy.py"
    )
    try:
        processes = _local_processes()
        result = processes.capture(
            [sys.executable, "-I", "-S", "-B", str(checker_path), "--policy", str(policy_path), "check"],
            cwd=repository, env=processes.local_environment(),
        )
    except (OSError, RuntimeError) as exc:
        raise UpdateValidationError(
            f"could not run the version 2 external-service policy checker: {exc}"
        ) from exc
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        raise UpdateValidationError(
            "task_scoped_default_allow selected an invalid version 2 external-service "
            f"policy: {detail or 'policy check failed'}"
        )


def needs_japanese_routing_guidance(repository: Path) -> bool:
    agents_path = repository / "AGENTS.md"
    bridge_path = repository / ".agents/skills/natural-japanese/SKILL.md"
    if not bridge_path.is_file():
        return False
    try:
        agents = agents_path.read_text(encoding="utf-8")
    except OSError:
        return True
    fence_character = ""
    fence_length = 0
    in_html_comment = False
    for line in agents.splitlines():
        indentation, content = markdown_indentation(line)
        if fence_character:
            closing = (
                re.fullmatch(
                    rf"{re.escape(fence_character)}{{{fence_length},}}[ \t]*",
                    content,
                )
                if indentation < 4
                else None
            )
            if closing is not None:
                fence_character = ""
                fence_length = 0
            continue
        if in_html_comment:
            if "-->" in line:
                in_html_comment = False
            continue
        if "<!--" in line:
            if "-->" not in line.split("<!--", 1)[1]:
                in_html_comment = True
            continue
        opening = re.match(r"^(`{3,}|~{3,})(.*)$", content) if indentation < 4 else None
        if opening is not None:
            marker = opening.group(1)
            if marker[0] == "`" and "`" in opening.group(2):
                continue
            fence_character = marker[0]
            fence_length = len(marker)
            continue
        if indentation >= 4:
            continue
        if not fence_character and content.rstrip() in JAPANESE_ROUTING_LINES:
            return False
    return True


def validate(destination: Path, *, initial_copy: bool = False) -> bool:
    repository = destination.resolve()
    if not repository.is_dir():
        raise UpdateValidationError(f"destination is not a directory: {repository}")
    if inspect_git(repository, initial_copy=initial_copy):
        inspect_project_owned_content(repository)
        inspect_ignored_managed_files(repository)
    inspect_filesystem(repository)
    inspect_external_access_profile(repository)
    return needs_japanese_routing_guidance(repository)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, default=Path("."))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--before-update",
        action="store_true",
        help="require a clean Git repository before Copier starts",
    )
    mode.add_argument(
        "--initial-copy",
        action="store_true",
        help="validate a fresh copy before Git initialization; never use for an update",
    )
    args = parser.parse_args()
    try:
        if args.before_update:
            require_clean_update_start(args.destination.resolve())
            needs_guidance = False
        else:
            needs_guidance = validate(args.destination, initial_copy=args.initial_copy)
    except UpdateValidationError as exc:
        print(f"unsafe Copier update result: {exc}", file=sys.stderr)
        return 1
    print("Copier update result validation passed")
    if needs_guidance:
        print(
            "Copier update preserved project-owned AGENTS.md without "
            "Japanese-writing routing. Add this line manually: "
            + JAPANESE_ROUTING_SUGGESTION,
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
