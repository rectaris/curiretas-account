"""Collect inert GitHub review input and reconcile private advisory decisions.

No function executes PR content, changes GitHub, or admits execution/review state.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import hmac
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import secrets
import selectors
import shutil
import stat
import subprocess
import sys
import time
from typing import Any

MAX_BYTES = 8 * 1024 * 1024
API_MAX_BYTES = 2 * 1024 * 1024
MAX_PAGES = 32
MAX_ITEMS = 10000
KINDS = {"review_comment", "review", "conversation_comment"}
JUDGMENTS = ("valid", "partly_valid", "unsubstantiated", "specification_decision")
SHA_RE = re.compile(r"[0-9a-f]{40}")
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
LOGIN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,99}(?:\[bot\])?")
REPO_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}")
# The accepted ASCII identifier syntax: one alphanumeric followed by up to127 alphanumeric, period, underscore, colon or hyphen characters.
REFRESH_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_SECRET_VALIDATOR: Any = None


class IntakeError(ValueError):
    pass


class IntakeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # argparse's default diagnostics interpolate caller-supplied values.
        raise IntakeError("invalid command arguments; use --help for syntax")


def digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def canonical(value: Any) -> bytes:
    try:
        raw = (json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False,
                          separators=(",", ":")) + "\n").encode("utf-8")
    except (ValueError, TypeError, RecursionError, UnicodeError) as exc:
        raise IntakeError("input cannot be represented as bounded JSON") from exc
    if len(raw) > MAX_BYTES:
        raise IntakeError("advisory record exceeds size limit")
    return raw


def decode(raw: bytes, *, strict_utf8: bool = False) -> Any:
    if len(raw) > MAX_BYTES:
        raise IntakeError("JSON input exceeds size limit")

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise IntakeError("JSON input repeats an object key")
            value[key] = item
        return value

    def number(text: str) -> float:
        value = float(text)
        if not math.isfinite(value):
            raise IntakeError("JSON input contains a nonfinite number")
        return value

    def constant(text: str) -> Any:
        raise IntakeError("JSON input contains a nonfinite number")

    try:
        return json.loads(raw.decode("utf-8") if strict_utf8 else raw, object_pairs_hook=unique, parse_float=number,
                          parse_constant=constant)
    except (UnicodeError, ValueError, RecursionError, OverflowError) as exc:
        raise IntakeError("input is not bounded unambiguous UTF-8 JSON") from exc


def text(value: Any, label: str, maximum: int = 4096, *, empty: bool = False) -> str:
    if not isinstance(value, str) or (not empty and not value.strip()):
        raise IntakeError(f"{label} must be text")
    if len(value.encode("utf-8")) > maximum or any(ord(c) < 32 for c in value):
        raise IntakeError(f"{label} exceeds its text boundary")
    return reject_secret_text(value, label)


def reject_secret_text(value: str, label: str) -> str:
    global _SECRET_VALIDATOR
    if _SECRET_VALIDATOR is None:
        base = Path(__file__).resolve().parent
        path = (base / "template-feedback.py" if base.parent.name == ".project-agent-workflow"
                else base.parents[1] / "template/.project-agent-workflow/scripts/template-feedback.py")
        if path.is_symlink() or not path.is_file():
            raise IntakeError("managed evidence text validator is unavailable")
        spec = importlib.util.spec_from_file_location("pr_intake_evidence_text", path)
        if spec is None or spec.loader is None:
            raise IntakeError("managed evidence text validator is unavailable")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _SECRET_VALIDATOR = module
    try:
        _SECRET_VALIDATOR.reject_suspected_secrets(value, label)
    except _SECRET_VALIDATOR.FeedbackError as exc:
        raise IntakeError("retained metadata contains suspected credential material") from exc
    return value


def positive(value: Any, label: str) -> int:
    if type(value) is not int or not 0 < value < 2**63:
        raise IntakeError(f"{label} must be a positive integer")
    return value


def sha(value: Any, label: str) -> str:
    if not isinstance(value, str) or SHA_RE.fullmatch(value) is None:
        raise IntakeError(f"{label} must be an exact commit SHA")
    return value


def fingerprint(value: Any, label: str) -> str:
    if not isinstance(value, str) or DIGEST_RE.fullmatch(value) is None:
        raise IntakeError(f"{label} must be an exact SHA-256 digest")
    return value


def _target_fingerprint(repository_id: int, pr_id: int, observation: dict[str, Any]) -> str:
    """Compute the target fingerprint from immutable repository/PR IDs and head/base/diff metadata."""
    return digest(canonical({"repository_id": repository_id, "pr_id": pr_id,
                             **{key: observation[key] for key in ("head_sha", "base_sha", "diff_digest")}}))


def login(value: Any) -> str:
    if not isinstance(value, str) or LOGIN_RE.fullmatch(value) is None:
        raise IntakeError("author login is invalid")
    return reject_secret_text(value, "author login")


def repository(value: Any) -> str:
    if not isinstance(value, str) or REPO_RE.fullmatch(value) is None:
        raise IntakeError("repository must be an exact GitHub owner/name")
    if value.split("/", 1)[1] in (".", ".."):
        raise IntakeError("repository name must not be a traversal segment")
    return value


def refresh_request_id(value: Any) -> str:
    """Validate and return one bounded opaque caller identifier without accepting credentials or raw event text."""
    value = text(value, "refresh request identifier", 128)
    if REFRESH_ID_RE.fullmatch(value) is None:
        raise IntakeError("refresh request identifier has an unsupported syntax")
    return value


def exact(value: Any, keys: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise IntakeError(f"{label} has an invalid field shape")
    return value


def object_value(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise IntakeError(f"{label} must be an object")
    return value


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def source_context(row: dict[str, Any], kind: str) -> dict[str, Any]:
    if kind == "review" and row.get("state") not in (
            "APPROVED", "CHANGES_REQUESTED", "COMMENTED", "DISMISSED", "PENDING"):
        raise IntakeError("whole review state is missing or unsupported")
    context = {}
    for field in ("path", "line", "original_line", "side", "start_line",
                  "original_start_line", "start_side", "commit_id",
                  "original_commit_id", "in_reply_to_id", "pull_request_review_id", "state"):
        value = row.get(field)
        if value is not None:
            if field in {"line", "original_line", "start_line", "original_start_line",
                         "in_reply_to_id", "pull_request_review_id"}:
                positive(value, "source location")
            else:
                text(value, "source context")
            context[field] = value
    return context


def normalize_ci(value: Any, head: str) -> dict[str, Any]:
    exact(value, {"head_sha", "checks", "statuses"}, "CI observation")
    if value["head_sha"] != head:
        raise IntakeError("CI observation belongs to another head")
    result = {"head_sha": head, "checks": [], "statuses": []}
    for kind in ("checks", "statuses"):
        rows = value[kind]
        if not isinstance(rows, list) or len(rows) > MAX_ITEMS:
            raise IntakeError("CI observation is incomplete or too large")
        identities = set()
        for row in rows:
            row = object_value(row, "CI result")
            identity = positive(row.get("id"), "CI result id")
            if identity in identities:
                raise IntakeError("CI observation repeats an identity")
            identities.add(identity)
            if kind == "checks":
                if row.get("head_sha") != head:
                    raise IntakeError("check run belongs to another head")
                conclusion = row.get("conclusion")
                if conclusion is not None:
                    conclusion = text(conclusion, "check conclusion", 128)
                result[kind].append({"id": identity, "head_sha": head,
                                     "name": text(row.get("name"), "check name", 512),
                                     "status": text(row.get("status"), "check status", 128),
                                     "conclusion": conclusion})
                if "app" in row:
                    app = row["app"]
                    result[kind][-1]["app"] = (
                        None if app is None else
                        {"id": positive(object_value(app, "check App").get("id"), "check App id")})
            else:
                result[kind].append({"id": identity, "context": text(row.get("context"), "status context", 512),
                                     "state": text(row.get("state"), "status result", 128)})
    return result


def normalize(snapshot: dict[str, Any], provenance: str) -> dict[str, Any]:
    exact(snapshot, {"repository", "pull_request", "review_comments", "reviews",
                     "conversation_comments", "diff", "self_login", "allowed_bots",
                     "observed_at", "ci"}, "snapshot")
    repo = object_value(snapshot["repository"], "repository")
    repo_id = positive(repo.get("id"), "repository id")
    name = repository(repo.get("full_name"))
    pr = object_value(snapshot["pull_request"], "pull request")
    number = positive(pr.get("number"), "PR number")
    head = object_value(pr.get("head"), "PR head")
    base = object_value(pr.get("base"), "PR base")
    if positive(object_value(base.get("repo"), "base repository").get("id"), "base repository id") != repo_id:
        raise IntakeError("PR base does not match selected repository")
    if positive(object_value(head.get("repo"), "head repository").get("id"), "head repository id") != repo_id:
        raise IntakeError("external-fork PR input is outside this feature")
    state = pr.get("state")
    if state not in ("open", "closed") or type(pr.get("merged")) is not bool:
        raise IntakeError("PR state is invalid")
    if pr["merged"] and state != "closed":
        raise IntakeError("PR state contradicts merged status")
    diff = snapshot["diff"]
    if not isinstance(diff, str) or len(diff.encode("utf-8")) > API_MAX_BYTES:
        raise IntakeError("PR diff is unavailable or exceeds size limit")
    pull = {"id": positive(pr.get("id"), "PR id"), "number": number, "state": state,
            "merged": pr["merged"], "head_sha": sha(head.get("sha"), "head"),
            "base_sha": sha(base.get("sha"), "base"),
            "diff_digest": digest(diff.encode("utf-8")),
            "url": f"https://github.com/{name}/pull/{number}"}
    pull["ci"] = normalize_ci(snapshot["ci"], pull["head_sha"])
    target = _target_fingerprint(repo_id, pull["id"], pull)
    self_login = login(snapshot["self_login"])
    bots = snapshot["allowed_bots"]
    if not isinstance(bots, list) or len(bots) > 64:
        raise IntakeError("bot allowlist is invalid")
    bots = sorted({login(item).lower() for item in bots})
    items: dict[str, Any] = {}
    for field, kind in (("review_comments", "review_comment"), ("reviews", "review"),
                        ("conversation_comments", "conversation_comment")):
        rows = snapshot[field]
        if not isinstance(rows, list) or len(rows) > MAX_ITEMS:
            raise IntakeError("review input stream is incomplete or too large")
        for row in rows:
            row = object_value(row, "review input")
            identity = positive(row.get("id"), "input id")
            key = f"{kind}:{identity}"
            if key in items:
                raise IntakeError("review input stream repeats an identity")
            body = row.get("body")
            if body is None:
                body = ""
            if not isinstance(body, str) or len(body.encode("utf-8")) > API_MAX_BYTES:
                raise IntakeError("review body is invalid or too large")
            author = row.get("user")
            if author is None:
                author_view = {"login": None, "type": None}
            else:
                author = object_value(author, "author")
                author_view = {"login": login(author.get("login")), "type": author.get("type")}
                if author_view["type"] not in ("User", "Bot", "Organization"):
                    raise IntakeError("author type is invalid")
            context = source_context(row, kind)
            stamp = row.get("updated_at") or row.get("submitted_at") or row.get("created_at")
            stamp = text(stamp, "source time", 128) if stamp is not None else None
            source = {"kind": kind, "id": identity, "author": author_view,
                      "body_digest": digest(body.encode("utf-8")), "has_body": bool(body.strip()),
                      "updated_at": stamp, "context": context,
                      "url": text(row.get("html_url"), "source URL")}
            if not source["url"].startswith(f"https://github.com/{name}/pull/{number}#"):
                raise IntakeError("review source URL belongs to another PR")
            reason = exclusion(source, self_login, bots)
            items[key] = {"source": source, "revision": digest(canonical(source)),
                          "target_digest": target, "head_sha": pull["head_sha"],
                          "excluded_reason": reason}
    if len(items) > MAX_ITEMS:
        raise IntakeError("combined review input exceeds item limit")
    return {"repository": {"id": repo_id, "full_name": name}, "pull_request": pull,
            "target_digest": target, "self_login": self_login, "allowed_bots": bots,
            "observed_at": text(snapshot["observed_at"], "observation time", 128),
            "provenance": provenance, "items": items}


def exclusion(source: dict[str, Any], self_login: str, bots: list[str]) -> str | None:
    author = source["author"]
    if author["login"] is None:
        return "author_unavailable"
    if author["login"].lower() == self_login.lower():
        return "self_response"
    if source["kind"] == "review" and source["context"].get("state") == "PENDING":
        return "review_not_submitted"
    if (author["type"] == "Bot" or author["login"].endswith("[bot]")) and author["login"].lower() not in bots:
        return "bot_not_allowed"
    if not source["has_body"]:
        return "no_review_text"
    return None


def reconcile(previous: dict[str, Any] | None, observation: dict[str, Any]) -> dict[str, Any]:
    if previous is not None:
        validate_state(previous)
        if previous["repository"] != observation["repository"] or previous["pull_request"]["id"] != observation["pull_request"]["id"]:
            raise IntakeError("advisory state belongs to another repository or PR")
        if previous["schema_version"] == 2 and previous["pull_request"]["number"] != observation["pull_request"]["number"]:
            raise IntakeError("refresh requests belong to another enrolled PR number")
        # Work on a private value; refusal must not mutate the caller's retained record.
        state = decode(canonical(previous))
    else:
        state = {"schema_version": 1, "repository": observation["repository"], "items": {}}
    for key, item in state["items"].items():
        item["present"] = key in observation["items"]
    for key, current in observation["items"].items():
        item = state["items"].setdefault(key, {"present": True, "versions": []})
        item["present"] = True
        versions = item["versions"]
        identity = (current["revision"], current["target_digest"])
        if not versions or (versions[-1]["revision"], versions[-1]["target_digest"]) != identity:
            versions.append({key: current[key] for key in ("source", "revision", "target_digest", "head_sha")}
                            | {"decisions": []})
    for key in ("repository", "pull_request", "target_digest", "self_login", "allowed_bots", "observed_at", "provenance"):
        state[key] = observation[key]
    validate_state(state)
    canonical(state)
    return state


# refresh_requests: The retained mapping from exact caller IDs to pending or served request records.
# served_observation: The historical target, head, base, diff and time saved with a served request.
def _validate_refresh_requests(state: dict[str, Any]) -> int:
    """Validate retained request records against their enrolled PR and historical observation fingerprints."""
    requests = object_value(state["refresh_requests"], "refresh requests")
    if len(requests) > MAX_ITEMS:
        raise IntakeError("retained refresh requests exceed item limit")
    for identity, record in requests.items():
        refresh_request_id(identity)
        exact(record, {"status", "served_observation"}, "refresh request")
        if record["status"] not in ("pending", "served"):
            raise IntakeError("refresh request status is unsupported")
        observation = record["served_observation"]
        if record["status"] == "pending":
            if observation is not None:
                raise IntakeError("pending refresh request has a served observation")
            continue
        exact(observation, {"target_digest", "head_sha", "base_sha", "diff_digest", "observed_at"},
              "served refresh observation")
        sha(observation["head_sha"], "served head")
        sha(observation["base_sha"], "served base")
        fingerprint(observation["diff_digest"], "served diff")
        text(observation["observed_at"], "served observation time", 128)
        expected = _target_fingerprint(state["repository"]["id"], state["pull_request"]["id"], observation)
        if fingerprint(observation["target_digest"], "served target") != expected:
            raise IntakeError("served refresh observation fingerprint is inconsistent")
    return len(requests)


def validate_state(state: Any) -> None:
    keys = {"schema_version", "repository", "pull_request", "target_digest", "self_login",
            "allowed_bots", "observed_at", "provenance", "items"}
    if isinstance(state, dict) and state.get("schema_version") == 2:
        keys.add("refresh_requests")
    exact(state, keys, "advisory state")
    if type(state["schema_version"]) is not int or state["schema_version"] not in (1, 2):
        raise IntakeError("advisory state schema is unsupported")
    repo = exact(state["repository"], {"id", "full_name"}, "state repository")
    positive(repo["id"], "repository id")
    repository(repo["full_name"])
    pr = exact(state["pull_request"], {"id", "number", "state", "merged", "head_sha", "base_sha", "diff_digest", "url", "ci"}, "state PR")
    positive(pr["id"], "PR id")
    positive(pr["number"], "PR number")
    sha(pr["head_sha"], "head")
    sha(pr["base_sha"], "base")
    fingerprint(pr["diff_digest"], "diff")
    if pr["state"] not in ("open", "closed") or type(pr["merged"]) is not bool or (pr["merged"] and pr["state"] != "closed"):
        raise IntakeError("advisory PR state is contradictory")
    text(pr["url"], "PR URL")
    if normalize_ci(pr["ci"], pr["head_sha"]) != pr["ci"]:
        raise IntakeError("CI state contains unclassified fields")
    expected = _target_fingerprint(repo["id"], pr["id"], pr)
    if fingerprint(state["target_digest"], "target") != expected:
        raise IntakeError("advisory target fingerprint is inconsistent")
    login(state["self_login"])
    if not isinstance(state["allowed_bots"], list) or len(state["allowed_bots"]) > 64:
        raise IntakeError("advisory bot allowlist is invalid")
    for item in state["allowed_bots"]:
        login(item)
    text(state["observed_at"], "observation time", 128)
    if state["provenance"] not in ("github_get", "supplied_snapshot"):
        raise IntakeError("advisory provenance is invalid")
    if not isinstance(state["items"], dict) or len(state["items"]) > MAX_ITEMS:
        raise IntakeError("advisory items are invalid")
    count = _validate_refresh_requests(state) if state["schema_version"] == 2 else 0
    for key, item in state["items"].items():
        exact(item, {"present", "versions"}, "advisory item")
        if type(item["present"]) is not bool or not isinstance(item["versions"], list) or not item["versions"]:
            raise IntakeError("advisory item history is invalid")
        for version in item["versions"]:
            count += 1
            if count > MAX_ITEMS:
                raise IntakeError("retained advisory history exceeds item limit")
            exact(version, {"source", "revision", "target_digest", "head_sha", "decisions"}, "advisory version")
            source = exact(version["source"], {"kind", "id", "author", "body_digest", "has_body", "updated_at", "context", "url"}, "advisory source")
            if not isinstance(source["kind"], str) or source["kind"] not in KINDS or key != f"{source['kind']}:{positive(source['id'], 'input id')}":
                raise IntakeError("advisory source identity is inconsistent")
            author = exact(source["author"], {"login", "type"}, "source author")
            if author["login"] is not None:
                login(author["login"])
            if author["type"] not in (None, "User", "Bot", "Organization") or ((author["login"] is None) != (author["type"] is None)):
                raise IntakeError("advisory author is inconsistent")
            fingerprint(source["body_digest"], "body")
            if type(source["has_body"]) is not bool:
                raise IntakeError("advisory body metadata is invalid")
            if source["updated_at"] is not None:
                text(source["updated_at"], "source time", 128)
            text(source["url"], "source URL")
            if not source["url"].startswith(f"https://github.com/{repo['full_name']}/pull/{pr['number']}#"):
                raise IntakeError("retained review source belongs to another PR")
            if not isinstance(source["context"], dict) or source_context(source["context"], source["kind"]) != source["context"]:
                raise IntakeError("source context is invalid")
            if digest(canonical(source)) != fingerprint(version["revision"], "source revision"):
                raise IntakeError("advisory source revision is inconsistent")
            fingerprint(version["target_digest"], "version target")
            sha(version["head_sha"], "version head")
            if version["target_digest"] == state["target_digest"] and version["head_sha"] != pr["head_sha"]:
                raise IntakeError("retained version head contradicts its current target")
            if not isinstance(version["decisions"], list) or len(version["decisions"]) > 64:
                raise IntakeError("advisory decisions are invalid")
            for decision in version["decisions"]:
                validate_decision(decision)


def validate_decision(decision: Any) -> None:
    exact(decision, {"judgment", "reason", "evidence", "assessor", "recorded_at", "provenance"}, "advisory decision")
    if decision["judgment"] not in JUDGMENTS or decision["provenance"] not in ("analyst_declared", "model_advisory"):
        raise IntakeError("advisory judgment is invalid")
    text(decision["reason"], "reason")
    text(decision["assessor"], "assessor")
    text(decision["recorded_at"], "decision time", 128)
    if not isinstance(decision["evidence"], list) or not 1 <= len(decision["evidence"]) <= 16:
        raise IntakeError("advisory decision requires bounded evidence references")
    for reference in decision["evidence"]:
        text(reference, "evidence reference")


def classify(state: dict[str, Any], args: argparse.Namespace, *, provenance: str = "analyst_declared") -> dict[str, Any]:
    validate_state(state)
    if args.head != state["pull_request"]["head_sha"] or args.target_digest != state["target_digest"]:
        raise IntakeError("classification target is stale")
    if state["pull_request"]["state"] != "open" or state["pull_request"]["merged"]:
        raise IntakeError("closed or merged PRs cannot receive current classifications")
    item = state["items"].get(args.item)
    if item is None or not item["present"]:
        raise IntakeError("classification source is absent")
    version = item["versions"][-1]
    if args.revision != version["revision"] or version["target_digest"] != state["target_digest"]:
        raise IntakeError("classification source revision is stale")
    if exclusion(version["source"], state["self_login"], state["allowed_bots"]) is not None:
        raise IntakeError("classification source is excluded")
    decision = {"judgment": args.judgment, "reason": args.reason, "evidence": args.evidence,
                "assessor": args.assessor, "recorded_at": now(), "provenance": provenance}
    validate_decision(decision)
    result = decode(canonical(state))
    decisions = result["items"][args.item]["versions"][-1]["decisions"]
    if not decisions or any(decisions[-1][key] != decision[key] for key in decision if key != "recorded_at"):
        decisions.append(decision)
    validate_state(result)
    return result


def request_refresh(state: dict[str, Any], name: str, number: int, identity: str) -> dict[str, Any]:
    """Derive a private state containing a new pending hint, returning the original object for an existing ID."""
    validate_state(state)
    if repository(name) != state["repository"]["full_name"] or positive(number, "PR number") != state["pull_request"]["number"]:
        raise IntakeError("refresh request belongs to another enrolled repository or PR")
    identity = refresh_request_id(identity)
    if state["schema_version"] == 2 and identity in state["refresh_requests"]:
        return state
    result = decode(canonical(state))
    result["schema_version"] = 2
    result.setdefault("refresh_requests", {})[identity] = {"status": "pending", "served_observation": None}
    validate_state(result)
    canonical(result)
    return result


def request_event_refresh(state: dict[str, Any], args: argparse.Namespace, *,
                          event: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, str]]:
    """Filter supplied PR/review data into existing caller-identified acquisition hints."""
    validate_state(state)
    name, number = repository(args.repository), positive(args.pr, "PR number")
    if name != state["repository"]["full_name"] or number != state["pull_request"]["number"]:
        raise IntakeError("refresh request belongs to another enrolled repository or PR")
    identity = refresh_request_id(args.request_id)
    event_type = text(args.event_type, "event type", 100)
    event = object_value(read_input(args.event) if event is None else event, "review event")

    def ignored(reason: str) -> tuple[dict[str, Any], dict[str, str]]:
        return state, {"disposition": "ignored", "reason": reason, "request_id": identity}

    actions = {"issue_comment": ("created", "edited"),
               "pull_request_review": ("submitted", "edited", "dismissed"),
               "pull_request_review_comment": ("created", "edited"),
               "pull_request": ("synchronize", "reopened")}
    if event_type not in actions:
        return ignored("unsupported_event")
    action = text(event.get("action"), "event action", 100)
    repo = object_value(event.get("repository"), "event repository")
    repo_id = positive(repo.get("id"), "event repository id")
    repo_name = repository(repo.get("full_name"))
    same_id, same_name = repo_id == state["repository"]["id"], repo_name.lower() == name.lower()
    if same_id != same_name:
        raise IntakeError("event repository identity contradicts enrollment")
    subject = object_value(event.get("issue" if event_type == "issue_comment" else "pull_request"), "event subject")
    event_number = positive(subject.get("number"), "event PR number")
    if "number" in event and positive(event["number"], "event number") != event_number:
        raise IntakeError("event PR numbers contradict")
    api = f"https://api.github.com/repos/{repo_name}"
    pull_api, pull_html = f"{api}/pulls/{event_number}", f"https://github.com/{repo_name}/pull/{event_number}"
    issue_api, issue_html = f"{api}/issues/{event_number}", f"https://github.com/{repo_name}/issues/{event_number}"

    def urls(value: dict[str, Any], field: str, *expected: str) -> None:
        if field in value and value[field] not in expected:
            raise IntakeError("event source URL contradicts its repository or PR")

    urls(repo, "url", api)
    urls(repo, "html_url", f"https://github.com/{repo_name}")

    ordinary_issue = event_type == "issue_comment" and "pull_request" not in subject
    if event_type == "issue_comment":
        urls(subject, "url", issue_api)
        urls(subject, "html_url", pull_html, issue_html)
        urls(subject, "repository_url", api)
        if not ordinary_issue:
            marker = object_value(subject["pull_request"], "event PR marker")
            if marker.get("url") != pull_api:
                raise IntakeError("event PR marker contradicts its repository or PR")
            urls(marker, "html_url", pull_html)
            if "number" in marker and positive(marker["number"], "event PR marker number") != event_number:
                raise IntakeError("event PR marker numbers contradict")
        pr_id = None  # GitHub Issue IDs and PR IDs are different identity domains.
    else:
        pr_id = positive(subject.get("id"), "event PR id")
        urls(subject, "url", pull_api)
        urls(subject, "html_url", pull_html)
        urls(subject, "issue_url", issue_api)
        for side in ("head", "base"):
            revision = object_value(subject.get(side), "event PR revision")
            revision_repo = object_value(revision.get("repo"), "event revision repository")
            if positive(revision_repo.get("id"), "event revision repository id") != repo_id:
                raise IntakeError("event PR revisions must belong to its repository")
            if "full_name" in revision_repo and repository(revision_repo["full_name"]).lower() != repo_name.lower():
                raise IntakeError("event revision repository identity contradicts")
            urls(revision_repo, "url", api)
            urls(revision_repo, "html_url", f"https://github.com/{repo_name}")
    if event_type != "pull_request":
        source = object_value(event.get("review" if event_type == "pull_request_review" else "comment"), "event source")
        source_id = positive(source.get("id"), "event source id")
        if event_type == "pull_request_review":
            source_api, fragment = f"{pull_api}/reviews/{source_id}", f"#pullrequestreview-{source_id}"
        elif event_type == "pull_request_review_comment":
            source_api, fragment = f"{api}/pulls/comments/{source_id}", f"#discussion_r{source_id}"
        else:
            source_api, fragment = f"{api}/issues/comments/{source_id}", f"#issuecomment-{source_id}"
        urls(source, "url", source_api)
        urls(source, "pull_request_url", pull_api)
        urls(source, "issue_url", issue_api)
        urls(source, "html_url", pull_html + fragment, *([issue_html + fragment] if event_type == "issue_comment" else []))
        author = source.get("user")
        if author is not None:
            author = object_value(author, "event source author")
            author = {"login": login(author.get("login")), "type": author.get("type")}
            if author["type"] not in ("User", "Bot", "Organization"):
                raise IntakeError("event source author type is invalid")
    if pr_id is not None:
        same_pr = pr_id == state["pull_request"]["id"]
        if same_pr != (same_id and event_number == number):
            raise IntakeError("event PR identity contradicts enrollment")
    if not same_id:
        return ignored("foreign_target")
    if action not in actions[event_type]:
        return ignored("unsupported_action")
    if event_number != number:
        return ignored("foreign_target")
    if ordinary_issue:
        return ignored("ordinary_issue")
    if event_type != "pull_request":
        if author is None:
            return ignored("author_unavailable")
        if author["type"] == "Organization":
            return ignored("author_type_outside_scope")
        reason = exclusion({"author": author, "kind": "conversation_comment", "context": {}, "has_body": True},
                           state["self_login"], state["allowed_bots"])
        if reason is not None:
            return ignored(reason)
    reason = "eligible_pull_request_event" if event_type == "pull_request" else "eligible_review_event"
    result = request_refresh(state, name, number, identity)
    return result, {"disposition": "replayed" if result is state else "recorded",
                    "reason": "request_already_retained" if result is state else reason,
                    "request_id": identity}


def _mark_collected_requests(state: dict[str, Any], identities: tuple[str, ...]) -> None:
    """Populate captured request metadata only in the private result of coherent collection, before replacement."""
    observation = {key: state["pull_request"][key] for key in ("head_sha", "base_sha", "diff_digest")}
    observation.update(target_digest=state["target_digest"], observed_at=state["observed_at"])
    for identity in identities:
        state["refresh_requests"][identity] = {"status": "served", "served_observation": observation.copy()}


def report(state: dict[str, Any]) -> dict[str, Any]:
    validate_state(state)
    rows = []
    for key, item in sorted(state["items"].items()):
        version = item["versions"][-1]
        reason = exclusion(version["source"], state["self_login"], state["allowed_bots"])
        decision = version["decisions"][-1] if version["decisions"] else None
        if not item["present"]:
            status = "absent"
        elif version["target_digest"] != state["target_digest"]:
            status = "stale"
        elif reason is not None:
            status = "excluded"
        elif state["pull_request"]["state"] != "open" or state["pull_request"]["merged"]:
            status = "inactive_pr"
        else:
            status = "classified" if decision is not None else "unclassified"
        rows.append({"item": key, "status": status, "revision": version["revision"],
                     "head_sha": version["head_sha"], "target_digest": version["target_digest"],
                     "source": version["source"], "excluded_reason": reason,
                     "decision": decision, "retained_versions": len(item["versions"])})
    result = {"schema_version": state["schema_version"], "advisory_only": True, "grants_authority": False,
            "repository": state["repository"], "pull_request": state["pull_request"],
            "target_digest": state["target_digest"], "observed_at": state["observed_at"],
            "provenance": state["provenance"], "items": rows,
            "pending_items": [row["item"] for row in rows if row["status"] == "unclassified"]}
    if state["schema_version"] == 2:
        result["refresh_requests"] = state["refresh_requests"]
        # pending_refresh_requests: The sorted identifiers of retained requests still pending, separate from unclassified review inputs.
        result["pending_refresh_requests"] = sorted(
            identity for identity, record in state["refresh_requests"].items() if record["status"] == "pending")
    return result


def _evaluate_required_ci(state: dict[str, Any], expected_head: str | None,
                          checks: list[str], statuses: list[str], app_checks: list[str]) -> dict[str, Any]:
    """Derive caller-selected CI outcomes after the existing report validation."""
    head = sha(expected_head, "expected head")
    pull = state["pull_request"]
    if head != pull["head_sha"]:
        raise IntakeError("required CI target is stale")
    if not checks and not statuses and not app_checks:
        raise IntakeError("required CI selection must not be empty")
    if len(checks) + len(statuses) + len(app_checks) > MAX_ITEMS:
        raise IntakeError("required CI selection exceeds item limit")
    results = []
    for kind, names, stream, field in (("check", checks, "checks", "name"),
                                       ("status", statuses, "statuses", "context"),
                                       ("app_check", app_checks, "checks", "name")):
        if not names:
            continue
        groups: dict[str, list[dict[str, Any]]] = {}
        selections: dict[tuple[str, int | None], None] = {}
        for raw in names:
            app_id = None
            if kind == "app_check":
                identifier, separator, raw = raw.partition(":")
                if not separator or re.fullmatch(r"[1-9][0-9]{0,18}", identifier) is None:
                    raise IntakeError("required check App selector is invalid")
                app_id = positive(int(identifier), "required check App id")
            name = text(raw, "required CI name", 512)
            if (name, app_id) in selections:
                raise IntakeError("required CI selection repeats an identity")
            selections[name, app_id] = None
            groups.setdefault(name, [])
        for row in pull["ci"][stream]:
            matches = groups.get(row[field])
            if matches is not None:
                matches.append(row)
        for name, app_id in selections:
            matches = groups[name]
            unknown_ids = []
            if app_id is not None:
                unknown_ids = sorted(row["id"] for row in matches if row.get("app") is None)
                matches = [row for row in matches
                           if row.get("app") is not None and row["app"]["id"] == app_id]
            if len(matches) > 1:
                outcome = "ambiguous"
            elif not matches and not unknown_ids:
                outcome = "missing"
            elif unknown_ids:
                outcome = "unknown"
            elif kind == "status":
                outcome = matches[0]["state"]
                if outcome not in ("pending", "success", "failure", "error"):
                    outcome = "unknown"
            else:
                row = matches[0]
                status, conclusion = row["status"], row["conclusion"]
                if status == "completed" and conclusion in (
                        "success", "failure", "neutral", "cancelled", "skipped",
                        "timed_out", "action_required", "stale", "startup_failure"):
                    outcome = conclusion
                elif conclusion is None and status in (
                        "queued", "in_progress", "waiting", "requested", "pending"):
                    outcome = status
                else:
                    outcome = "unknown"
            result = {"kind": "status" if kind == "status" else "check",
                      "name": name, "outcome": outcome,
                      "matching_ids": sorted(row["id"] for row in matches)}
            if app_id is not None:
                result.update(app_id=app_id, unknown_app_ids=unknown_ids)
            results.append(result)
    outcome = "success" if all(row["outcome"] == "success" for row in results) else "not_successful"
    if pull["state"] != "open" or pull["merged"]:
        outcome = "inactive_pr"
    return {"scope": "retained_observation", "requirements_source": "caller_declared",
            "head_sha": head, "target_digest": state["target_digest"],
            "observed_at": state["observed_at"], "outcome": outcome, "requirements": results}


def open_directory(path: Path) -> int:
    absolute = path.absolute()
    if ".." in absolute.parts:
        raise IntakeError("local path must not traverse")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in absolute.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def check_private(fd: int) -> None:
    info = os.fstat(fd)
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or not stat.S_ISREG(info.st_mode):
        raise IntakeError("advisory state and lock must be owned single-link mode-0600 regular files")


def read_fd(fd: int) -> bytes:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
        raise IntakeError("local input must be a bounded regular file")
    raw = bytearray()
    while len(raw) <= MAX_BYTES:
        block = os.read(fd, min(65536, MAX_BYTES + 1 - len(raw)))
        if not block:
            break
        raw.extend(block)
    if len(raw) > MAX_BYTES:
        raise IntakeError("local input exceeds size limit")
    return bytes(raw)


def read_input_bytes(path: Path) -> bytes:
    directory = open_directory(path.parent)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        try:
            return read_fd(fd)
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def read_input(path: Path) -> Any:
    return decode(read_input_bytes(path))


def authenticated_event(args: argparse.Namespace, signing_key: str) -> dict[str, Any]:
    """Authenticate the complete envelope before parsing or touching retained state."""
    key = signing_key.encode("utf-8")
    if not 32 <= len(key) <= 4096:
        raise IntakeError("notification signing key is unavailable or invalid")
    if re.fullmatch(r"sha256=[0-9a-f]{64}", args.signature) is None:
        raise IntakeError("notification authentication failed")
    raw = read_input_bytes(args.envelope)
    expected = "sha256=" + hmac.new(key, raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, args.signature):
        raise IntakeError("notification authentication failed")
    envelope = exact(decode(raw, strict_utf8=True), {"event_type", "request_id", "event"}, "notification envelope")
    args.event_type = text(envelope["event_type"], "event type", 100)
    args.request_id = refresh_request_id(envelope["request_id"])
    return object_value(envelope["event"], "review event")


@contextmanager
def state_lock(path: Path):
    directory = open_directory(path.parent)
    lock = -1
    try:
        info = os.fstat(directory)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise IntakeError("advisory state directory must be owner-private")
        lock = os.open(path.name + ".lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600, dir_fd=directory)
        check_private(lock)
        deadline = time.monotonic() + 15
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise IntakeError("advisory state is busy")
                time.sleep(0.02)
        yield directory
    finally:
        if lock >= 0:
            os.close(lock)
        os.close(directory)


def read_state(directory: int, name: str) -> dict[str, Any] | None:
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    except FileNotFoundError:
        return None
    try:
        check_private(fd)
        value = decode(read_fd(fd))
        validate_state(value)
        return value
    finally:
        os.close(fd)


def store_state(directory: int, name: str, state: dict[str, Any]) -> None:
    raw = canonical(state)
    temporary = "." + name + "." + secrets.token_hex(16)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


def bounded_command(argv: list[str], *, cwd: Path, limit: int = API_MAX_BYTES) -> bytes:
    process = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
    result = bytearray()
    deadline = time.monotonic() + 30
    try:
        assert process.stdout is not None
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise IntakeError("GitHub read or authorization timed out")
                for key, _ in selector.select(remaining):
                    block = os.read(key.fd, min(65536, limit + 1 - len(result)))
                    if not block:
                        selector.unregister(key.fileobj)
                    else:
                        result.extend(block)
                        if len(result) > limit:
                            raise IntakeError("GitHub read exceeds output limit")
        status = process.wait(timeout=max(0.01, deadline - time.monotonic()))
        if status != 0:
            raise IntakeError("GitHub read or authorization failed")
        return bytes(result)
    except BaseException:
        if process.poll() is None:
            import signal
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        raise
    finally:
        if process.stdout is not None:
            process.stdout.close()


def collect(args: argparse.Namespace, script_dir: Path) -> dict[str, Any]:
    if not args.provider_configured or not args.task_authorized:
        raise IntakeError("collection requires parent-confirmed provider and exact task authorization")
    name = repository(args.repository)
    number = positive(args.pr, "PR number")
    gh = shutil.which("gh")
    if gh is None:
        raise IntakeError("configured GitHub CLI is unavailable")
    gh = os.path.realpath(gh)
    root = script_dir.parent.parent if script_dir.parent.name == ".project-agent-workflow" else script_dir.parent
    checker = script_dir / "check-external-service-policy.py"
    if not checker.is_file() or checker.is_symlink():
        raise IntakeError("installed external-service checker is unavailable")

    def get(endpoint: str, *, diff: bool = False) -> Any:
        target = "https://api.github.com/" + endpoint
        operation = "identity.read" if endpoint == "user" else "repository.read" if endpoint == f"repos/{name}" else "pull_request.diff" if diff else "pull_request.read"
        bounded_command([sys.executable, "-I", str(checker), "authorize", "github", "read",
                         operation, "--provider-configured", "--task-authorized",
                         "--target", target, "--effect", "ordinary"], cwd=root)
        command = [gh, "api", "--hostname", "github.com", "--method", "GET", endpoint]
        if diff:
            command.extend(["-H", "Accept: application/vnd.github.diff"])
        raw = bounded_command(command, cwd=root)
        return raw.decode("utf-8") if diff else decode(raw)

    def pages(endpoint: str, *, checks: bool = False) -> list[Any]:
        result = []
        for page in range(1, MAX_PAGES + 1):
            rows = get(f"{endpoint}?per_page=100&page={page}")
            if checks:
                rows = object_value(rows, "check-run page").get("check_runs")
            if not isinstance(rows, list) or len(rows) > 100:
                raise IntakeError("GitHub review pagination is invalid")
            result.extend(rows)
            if len(rows) < 100:
                return result
        raise IntakeError("GitHub review stream exceeds page limit; no partial snapshot retained")

    prefix = f"repos/{name}"
    account = object_value(get("user"), "authenticated account")
    repo = object_value(get(prefix), "selected repository")
    if repository(repo.get("full_name")).lower() != name.lower():
        raise IntakeError("GitHub returned a different repository")
    first = object_value(get(f"{prefix}/pulls/{number}"), "selected PR")
    if first.get("number") != number:
        raise IntakeError("GitHub returned a different PR")
    # Refuse a fork before fetching any fork/code/review inputs.
    repo_id = positive(repo.get("id"), "repository id")
    if object_value(object_value(first.get("head"), "PR head").get("repo"), "head repository").get("id") != repo_id:
        raise IntakeError("external-fork PR input is outside this feature")
    diff = get(f"{prefix}/pulls/{number}", diff=True)
    inline = pages(f"{prefix}/pulls/{number}/comments")
    reviews = pages(f"{prefix}/pulls/{number}/reviews")
    conversation = pages(f"{prefix}/issues/{number}/comments")
    head_sha = sha(object_value(first.get("head"), "PR head").get("sha"), "head")
    ci = {"head_sha": head_sha,
          "checks": pages(f"{prefix}/commits/{head_sha}/check-runs", checks=True),
          "statuses": pages(f"{prefix}/commits/{head_sha}/statuses")}
    last = object_value(get(f"{prefix}/pulls/{number}"), "final PR")
    for field in ("id", "number", "state", "merged", "updated_at"):
        if first.get(field) != last.get(field):
            raise IntakeError("PR changed during collection; no mixed snapshot retained")
    for field in ("head", "base"):
        if object_value(first.get(field), "PR revision").get("sha") != object_value(last.get(field), "PR revision").get("sha"):
            raise IntakeError("PR target changed during collection; no mixed snapshot retained")
    snapshot = {"repository": repo, "pull_request": last, "review_comments": inline,
                "reviews": reviews, "conversation_comments": conversation, "diff": diff,
                "self_login": login(account.get("login")), "allowed_bots": args.allow_bot,
                "observed_at": now(), "ci": ci}
    return normalize(snapshot, "github_get")


def main(argv: list[str] | None = None, *, script_dir: Path) -> int:
    signing_key = os.environ.pop("PR_REVIEW_INTAKE_SIGNING_KEY", "")
    parser = IntakeArgumentParser(description=__doc__.splitlines()[0], allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("collect", "collect-pending", "reconcile", "classify", "report", "request-refresh",
                 "request-event-refresh", "receive-event-refresh"):
        command = commands.add_parser(name, allow_abbrev=False)
        command.add_argument("--state", required=True, type=Path)
        if name in ("collect", "collect-pending"):
            command.add_argument("--repository", required=True)
            command.add_argument("--pr", required=True, type=int)
            if name == "collect":
                command.add_argument("--allow-bot", action="append", default=[])
            else:
                command.add_argument("--wait-seconds", type=float, default=0)
            command.add_argument("--provider-configured", action="store_true")
            command.add_argument("--task-authorized", action="store_true")
        elif name == "reconcile":
            command.add_argument("--snapshot", required=True, type=Path)
        elif name == "classify":
            command.add_argument("--item", required=True)
            command.add_argument("--revision", required=True)
            command.add_argument("--head", required=True)
            command.add_argument("--target-digest", required=True)
            command.add_argument("--judgment", choices=JUDGMENTS, required=True)
            command.add_argument("--reason", required=True)
            command.add_argument("--evidence", action="append", required=True)
            command.add_argument("--assessor", required=True)
        elif name == "report":
            command.add_argument("--expected-head")
            command.add_argument("--required-check", action="append", default=[])
            command.add_argument("--required-status", action="append", default=[])
            command.add_argument("--required-check-app", action="append", default=[])
            command.add_argument("--history", action="store_true")
        elif name in ("request-refresh", "request-event-refresh", "receive-event-refresh"):
            command.add_argument("--repository", required=True)
            command.add_argument("--pr", required=True, type=int)
            if name == "receive-event-refresh":
                command.add_argument("--envelope", required=True, type=Path)
                command.add_argument("--signature", required=True)
                command.add_argument("--collect-pending", action="store_true")
                command.add_argument("--provider-configured", action="store_true")
                command.add_argument("--task-authorized", action="store_true")
            else:
                command.add_argument("--request-id", required=True)
            if name == "request-event-refresh":
                command.add_argument("--event-type", required=True)
                command.add_argument("--event", required=True, type=Path)
    try:
        args = parser.parse_args(argv)
        event = authenticated_event(args, signing_key) if args.command == "receive-event-refresh" else None
        signing_key = ""
        if args.command == "collect-pending":
            repository(args.repository)
            positive(args.pr, "PR number")
            if not math.isfinite(args.wait_seconds) or not 0 <= args.wait_seconds <= 30:
                raise IntakeError("collection window must be finite and between zero and 30 seconds")
            # Leave receipt writers free until the fixed acquisition window ends.
            if args.wait_seconds:
                time.sleep(args.wait_seconds)
        with state_lock(args.state) as directory:
            state = read_state(directory, args.state.name)
            previous = state
            event_result = None
            if args.command == "collect-pending":
                if state is None:
                    raise IntakeError("advisory state is absent")
                if args.repository != state["repository"]["full_name"] or args.pr != state["pull_request"]["number"]:
                    raise IntakeError("pending collection belongs to another enrolled repository or PR")
                args.allow_bot = state["allowed_bots"]
            pending_requests = tuple(
                identity for identity, record in state["refresh_requests"].items() if record["status"] == "pending"
            ) if args.command in ("collect", "collect-pending") and state is not None and state["schema_version"] == 2 else ()
            # Acquisition and replacement share one lock, so a paused older
            # collector cannot replace a later coherent GitHub observation.
            observation = (collect(args, script_dir) if args.command == "collect" or (
                           args.command == "collect-pending" and pending_requests) else
                           normalize(read_input(args.snapshot), "supplied_snapshot") if args.command == "reconcile" else None)
            if observation is not None:
                state = reconcile(state, observation)
                if pending_requests:
                    _mark_collected_requests(state, pending_requests)
            elif state is None:
                raise IntakeError("advisory state is absent")
            elif args.command == "classify":
                state = classify(state, args)
            elif args.command == "request-refresh":
                state = request_refresh(state, args.repository, args.pr, args.request_id)
            elif args.command in ("request-event-refresh", "receive-event-refresh"):
                state, event_result = request_event_refresh(state, args, event=event)
                if (args.command == "receive-event-refresh" and args.collect_pending
                        and event_result["disposition"] != "ignored"
                        and state["refresh_requests"][args.request_id]["status"] == "pending"):
                    # Keep a renderable pending hint before any attempted read.
                    # Failure must not lose it or replace the old observation.
                    canonical({"advisory_only": True, "grants_authority": False,
                               **event_result, "report": report(state)})
                    if state is not previous:
                        store_state(directory, args.state.name, state)
                    pending_requests = tuple(
                        identity for identity, record in state["refresh_requests"].items()
                        if record["status"] == "pending")
                    args.allow_bot = state["allowed_bots"]
                    observation = collect(args, script_dir)
                    state = reconcile(state, observation)
                    _mark_collected_requests(state, pending_requests)
            rendered = report(state)
            if args.command == "report" and (args.expected_head is not None or
                                             args.required_check or args.required_status or args.required_check_app):
                rendered["required_ci"] = _evaluate_required_ci(
                    state, args.expected_head, args.required_check, args.required_status, args.required_check_app)
            if args.command == "report" and args.history:
                for item_row in rendered["items"]:
                    history = []
                    matched_versions = {}
                    prior_version = None
                    for number, version in enumerate(state["items"][item_row["item"]]["versions"], 1):
                        changes = None
                        if prior_version is not None:
                            changes = sorted(
                                ["source." + key for key in (
                                    "author", "body_digest", "has_body", "updated_at", "context", "url"
                                ) if version["source"][key] != prior_version["source"][key]]
                                + [key for key in ("target_digest", "head_sha")
                                   if version[key] != prior_version[key]]
                            )
                        identity = (version["revision"], version["target_digest"])
                        history.append({
                            **version, "version_number": number,
                            "changes_from_previous": changes,
                            "previous_revision_target_match": matched_versions.get(identity),
                        })
                        matched_versions[identity] = number
                        prior_version = version
                    item_row["version_history"] = history
            if event_result is not None:
                rendered = {"advisory_only": True, "grants_authority": False, **event_result, "report": rendered}
            output = canonical(rendered).decode("utf-8")
            if observation is not None or args.command == "classify" or (
                    args.command in ("request-refresh", "request-event-refresh", "receive-event-refresh") and state is not previous):
                store_state(directory, args.state.name, state)
            print(output, end="")
        return 0
    except (IntakeError, OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
        # No caller values, raw PR text, subprocess stderr or credentials in diagnostics.
        message = str(exc) if isinstance(exc, IntakeError) else "local input or command is unavailable"
        print(f"PR review intake refused: {message}", file=sys.stderr)
        return 1
