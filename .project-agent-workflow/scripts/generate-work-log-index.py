#!/usr/bin/env python3
"""Generate the work-log index from the completion records.

The index at docs/work-log/index.md is a generated view of the completion
records stored in docs/work-log/YYYY-MM/*.md. Normal pull requests add or
update record files only and never touch the index; the index is refreshed
by this command, in a dedicated index-only pull request, so parallel pull
requests cannot conflict on the same table rows (Issue #167, plan A).

Each record carries four fields in its header (the lines before the first
"## " heading): Issue, プルリクエスト, 完了日, and 結果. A record that is
missing a field, whose 完了日 is not a YYYY-MM-DD date, or whose Issue
field has no Markdown link stops the command with an error naming the
file; a row is never dropped silently.

Rows are ordered by 完了日, then by the largest pull request number in
the record, then by relative path, so the same input always produces the
same output. Everything in the index above the table header (the title
and guidance text) is preserved as-is; only the rows are replaced.

Exit codes: 0 when the index was written (default mode) or already
matches the generated rows (--check), 1 when generation failed or
--check found a mismatch, and 2 for unusable caller input.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import re
import sys


INDEX_PATH = Path("docs/work-log/index.md")
RECORDS_DIR = Path("docs/work-log")
MONTH_DIR = re.compile(r"\d{4}-\d{2}")
FIELD_LINE = re.compile(r"^- (Issue|プルリクエスト|完了日|結果):\s*(.*?)\s*$")
LINK = re.compile(r"\[([^\]]*)\]\(([^)]*)\)")
DATE_SHAPE = re.compile(r"\d{4}-\d{2}-\d{2}")
PULL_NUMBER = re.compile(r"/pull/(\d+)")
LINK_TEXT_NUMBER = re.compile(r"#(\d+)")
TABLE_HEADER = "| Issue | 記録 | プルリクエスト | 完了日 | 結果 |"
SEPARATOR_CELL = re.compile(r":?-{3,}:?")


class GenerationError(Exception):
    """A record or the index does not carry what generation needs."""


@dataclass(frozen=True)
class Record:
    relative_path: str
    month: str
    filename: str
    issue_cell: str
    pull_requests_cell: str
    max_pull_number: int
    completed_date: str
    result: str

    def row(self) -> str:
        record_cell = f"[{self.filename}]({self.month}/{self.filename})"
        return (
            f"| {self.issue_cell} | {record_cell} | {self.pull_requests_cell} "
            f"| {self.completed_date} | {self.result} |"
        )


def parse_record(path: Path, relative_path: str) -> Record:
    text = path.read_text(encoding="utf-8")
    header_lines: list[str] = []
    for line in text.splitlines():
        if line.startswith("## "):
            break
        header_lines.append(line)
    fields: dict[str, str] = {}
    for line in header_lines:
        match = FIELD_LINE.match(line)
        if match and match.group(1) not in fields:
            fields[match.group(1)] = match.group(2)
    for name in ("Issue", "プルリクエスト", "完了日", "結果"):
        if not fields.get(name):
            raise GenerationError(f"{relative_path}: missing or empty field: {name}")
    issue_links = LINK.findall(fields["Issue"])
    if not issue_links:
        raise GenerationError(f"{relative_path}: Issue field has no Markdown link")
    issue_text, issue_url = issue_links[0]
    completed_date = fields["完了日"]
    if not DATE_SHAPE.fullmatch(completed_date):
        raise GenerationError(
            f"{relative_path}: 完了日 is not in YYYY-MM-DD form: {completed_date}"
        )
    try:
        datetime.strptime(completed_date, "%Y-%m-%d")
    except ValueError:
        raise GenerationError(
            f"{relative_path}: 完了日 is not a valid date: {completed_date}"
        ) from None
    pull_links = LINK.findall(fields["プルリクエスト"])
    if not pull_links:
        raise GenerationError(
            f"{relative_path}: プルリクエスト field has no Markdown link"
        )
    pull_cells: list[str] = []
    pull_numbers: list[int] = []
    for link_text, link_url in pull_links:
        pull_cells.append(f"[{link_text}]({link_url})")
        number_match = PULL_NUMBER.search(link_url) or LINK_TEXT_NUMBER.search(link_text)
        if number_match:
            pull_numbers.append(int(number_match.group(1)))
    month, filename = relative_path.split("/")[-2:]
    return Record(
        relative_path=relative_path,
        month=month,
        filename=filename,
        issue_cell=f"[{issue_text}]({issue_url})",
        pull_requests_cell=", ".join(pull_cells),
        max_pull_number=max(pull_numbers, default=0),
        completed_date=completed_date,
        result=fields["結果"],
    )


def collect_records(root: Path) -> list[Record]:
    records_dir = root / RECORDS_DIR
    candidates: list[Path] = []
    if records_dir.is_dir():
        for month_dir in sorted(records_dir.iterdir(), key=lambda p: p.name):
            if month_dir.is_dir() and MONTH_DIR.fullmatch(month_dir.name):
                candidates.extend(sorted(month_dir.glob("*.md"), key=lambda p: p.name))
    records: list[Record] = []
    errors: list[str] = []
    for path in candidates:
        relative_path = path.relative_to(root).as_posix()
        try:
            records.append(parse_record(path, relative_path))
        except GenerationError as error:
            errors.append(str(error))
    if errors:
        raise GenerationError("\n".join(errors))
    records.sort(
        key=lambda record: (
            record.completed_date,
            record.max_pull_number,
            record.relative_path,
        )
    )
    return records


def render_index(current_text: str, records: list[Record]) -> str:
    lines = current_text.splitlines()
    header_index: int | None = None
    for index, line in enumerate(lines):
        if line.strip() == TABLE_HEADER:
            header_index = index
            break
    if header_index is None:
        raise GenerationError(f"index table header not found: {TABLE_HEADER}")
    separator_index = header_index + 1
    if separator_index >= len(lines):
        raise GenerationError("index table separator row is missing")
    cells = [cell.strip() for cell in lines[separator_index].strip().strip("|").split("|")]
    if len(cells) != 5 or not all(SEPARATOR_CELL.fullmatch(cell) for cell in cells):
        raise GenerationError(
            f"index table separator row is not the expected 5-column form: "
            f"{lines[separator_index]}"
        )
    row_end = separator_index + 1
    while row_end < len(lines) and lines[row_end].startswith("|"):
        row_end += 1
    prefix = lines[: separator_index + 1]
    suffix = lines[row_end:]
    rendered = prefix + [record.row() for record in records] + suffix
    return "\n".join(rendered) + "\n"


def generate(root: Path) -> str:
    index_file = root / INDEX_PATH
    if not index_file.is_file():
        raise GenerationError(f"index file not found: {INDEX_PATH.as_posix()}")
    records = collect_records(root)
    return render_index(index_file.read_text(encoding="utf-8"), records)


def describe_difference(current: str, generated: str) -> list[str]:
    current_rows = [line for line in current.splitlines() if line.startswith("|")]
    generated_rows = [line for line in generated.splitlines() if line.startswith("|")]
    summary: list[str] = []
    if len(current_rows) != len(generated_rows):
        summary.append(
            f"table lines differ in count: current {len(current_rows)}, "
            f"generated {len(generated_rows)}"
        )
    for position, (before, after) in enumerate(zip(current_rows, generated_rows)):
        if before != after:
            summary.append(f"table line {position + 1} differs:")
            summary.append(f"  current:   {before}")
            summary.append(f"  generated: {after}")
    if not summary and current != generated:
        summary.append("content outside the table rows differs")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate docs/work-log/index.md from the completion records."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path.cwd(),
        help="project root containing docs/work-log (default: current directory)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="do not write; fail when the index differs from the generated rows",
    )
    args = parser.parse_args(argv)
    root = args.root
    index_file = root / INDEX_PATH
    try:
        generated = generate(root)
    except GenerationError as error:
        print(f"generate-work-log-index: {error}", file=sys.stderr)
        return 1
    current = index_file.read_text(encoding="utf-8")
    if args.check:
        if current == generated:
            print("work-log index is up to date")
            return 0
        print("work-log index is out of date:", file=sys.stderr)
        for line in describe_difference(current, generated):
            print(f"  {line}", file=sys.stderr)
        return 1
    if current == generated:
        print("work-log index already up to date; nothing written")
        return 0
    index_file.write_text(generated, encoding="utf-8")
    print(f"work-log index regenerated: {INDEX_PATH.as_posix()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
