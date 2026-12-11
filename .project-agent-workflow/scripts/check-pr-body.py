#!/usr/bin/env python3
"""Advisory check for the pull request body format.

Used by .github/workflows/pr-body-check.yml. The check is advisory only:
the workflow is not a required check, and a failure never blocks a merge.

The body is read from the file named by the first argument, else from the
PR_BODY environment variable, else from standard input. Problems are
printed one per line; the exit status is 1 when any problem is found.

Checked format (see .project-agent-workflow/docs/agent/SPEC_WORK_LOG.md and the pull request
template):
- the task section (## 課題) links the theme or work-item Issue, or the
  body states the small-work exception; a closing reference
  (Closes / Fixes / Resolves) anywhere in the body also counts as the
  Issue link, while a numbered reference outside the task section (for
  example a related pull request listed under the notes) does not;
- every required heading of the pull request template is present. The
  notes heading (## 備考) is optional in the template, so its absence is
  reported as a note, never as a problem.
"""

from __future__ import annotations

import os
import re
import sys

REQUIRED_HEADINGS = (
    "概要",
    "課題",
    "対処法と、設計からの変更",
    "スコープ",
    "検証",
    "影響と、マージ後の作業",
)
OPTIONAL_HEADING = "備考"

EXCEPTION_PATTERNS = (
    r"Issue\s*[はを]?\s*(作成していない|作っていない|作らなかった|作成しない|なし)",
    r"no issue was (created|filed|opened)",
)


def find_problems(body: str) -> tuple[list[str], list[str]]:
    problems: list[str] = []
    notes: list[str] = []
    task_match = re.search(
        r"^##\s+課題\s*$(.*?)(?=^##\s+|\Z)", body, re.MULTILINE | re.DOTALL
    )
    task_section = task_match.group(1) if task_match else ""
    has_issue_link = bool(
        re.search(r"#\d+", task_section)
        or re.search(r"issues/\d+", task_section)
        or re.search(r"\b(closes|fixes|resolves)\s+#\d+", body, re.IGNORECASE)
    )
    has_exception = any(
        re.search(pattern, body, re.IGNORECASE) for pattern in EXCEPTION_PATTERNS
    )
    if not has_issue_link and not has_exception:
        problems.append(
            "「課題」に元の Issue へのリンクがなく、小さい作業の例外の記載もありません。"
        )
    for heading in REQUIRED_HEADINGS:
        if not re.search(
            r"^##\s+" + re.escape(heading) + r"\s*$", body, re.MULTILINE
        ):
            problems.append("見出し「## " + heading + "」がありません。")
    if not re.search(r"^##\s+" + OPTIONAL_HEADING + r"\s*$", body, re.MULTILINE):
        notes.append("見出し「## 備考」は任意項目のため、無くても問題ありません。")
    return problems, notes


def main() -> int:
    if len(sys.argv) > 1:
        with open(sys.argv[1], encoding="utf-8") as handle:
            body = handle.read()
    elif os.environ.get("PR_BODY"):
        body = os.environ["PR_BODY"]
    else:
        body = sys.stdin.read()
    problems, notes = find_problems(body)
    for note in notes:
        print("参考: " + note)
    if problems:
        print("PR 本文チェック（助言）: 次の点を確認してください。")
        for problem in problems:
            print(" - " + problem)
        return 1
    print("PR 本文チェック（助言）: 形式はそろっています。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
