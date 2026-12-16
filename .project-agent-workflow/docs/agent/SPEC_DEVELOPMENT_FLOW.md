# Development Flow

This workflow is generated for `Curiretas Account`.

## Startup

1. Read `AGENTS.md`.
2. Read `.project-agent-workflow/docs/agent/spec-index.yaml`.
3. Select every route needed to cover the task without unrelated reads.
4. Union their `required` docs, add matching `conditional` docs, and read that set with `default_reads` before editing.
5. Check the open Issues and `docs/work-log/index.md` for current work. Check `docs/plan/plan.md` only for pre-migration plan records that are still in progress.
6. Treat checked archives as history; search an index before opening full archive files when possible.
7. Do not load raw agent logs by default. Use run manifests, search, targeted excerpts, or context compression only when the route or task requires log evidence.

## Implementation

- Keep changes scoped to the task.
- Prefer existing project patterns.
- Separate product logic, UI, data, and process changes when practical.
- Move mechanically checkable rules into scripts, tests, type checks, or linters.
- Escalate ambiguous high-impact changes before editing.
- Treat Copier-managed workflow files as shared template surface; avoid local-only edits unless the repository intentionally diverges.
- Preserve explicit contracts for public APIs, generated artifacts, runtime data paths, and integration boundaries.
- Keep README files human-facing; move reusable agent policy into `docs/agent/SPEC_*.md`.
- Keep `.agent-logs/` and `.agent-artifacts/` local-only. Use the completion record under `docs/work-log/` (or the plan record, for pre-migration plan work) for durable summaries and links to relevant run ids, not for raw log bodies.
- Read normative instructions directly. Do not compress `AGENTS.md`, `docs/agent/`, validation policy, or security policy.

## Review Classes

- Class A: local or mechanical work.
- Class B: semantic implementation work.
- Class C: directional architecture, product, story, frame, or philosophy. Requires explicit approval.

## Completion

- Complete active work by writing its completion record under `docs/work-log/`, following `.project-agent-workflow/docs/agent/SPEC_WORK_LOG.md`. Do not add or edit rows in `docs/work-log/index.md` in a normal pull request: the index is generated from the completion records. Work that still runs under a pre-migration plan completes through the plan lifecycle scripts and archives to `docs/plan/checked/`.
- Record validation, unresolved risks, and deferred work in the completion record (or in the checked record, for pre-migration plan work).
- Do not use deferred-completion fields for finished work.
- If raw logs support the completion record, reference the run id and manifest path instead of copying raw log content into the completion record.
