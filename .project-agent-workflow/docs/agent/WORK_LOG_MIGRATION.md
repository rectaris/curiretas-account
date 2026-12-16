# Work Log Migration Guide

This guide describes how a project that still holds numbered plan files adopts the work-log recording workflow (`.project-agent-workflow/docs/agent/SPEC_WORK_LOG.md`) when a template update brings the work-log parts.
Follow it once, at the update that first delivers those parts.
After adoption, the normative rules are in `SPEC_WORK_LOG.md`; this guide is the one-time procedure, not a standing rule set.

## Preconditions

- The template update has been applied and validated (`.project-agent-workflow/scripts/validate-copier-update.py` passes), with no unresolved conflicts or rejection files.
- The project is hosted on GitHub. Issues and pull requests are hosting-service features; this workflow does not exist without them.

## What Does Not Change

- Existing plan files are not rewritten, renumbered, or deleted. Checked and replanned archives stay readable as history.
- The plan lifecycle scripts stay installed, and a plan whose work or acceptance procedure is already in progress keeps its existing procedure until that procedure ends. Do not force-convert an in-flight plan.
- Product code, configuration, and validation behavior are untouched by this migration. It changes only how development work is recorded.

## Procedure

### 1. Freeze new plan creation

From the adoption date, do not create new numbered plans.
The generated guidance already states this (the recording workflow in `.project-agent-workflow/docs/agent/SPEC_WORK_LOG.md` and the recording rule in the generated `AGENTS.md`); make sure the project's own instructions do not contradict it.

### 2. Inventory the open plans

List every plan under `docs/plan/active/` and `docs/plan/backlog/` with its status (in progress, deferred with its reason, or not started).
This inventory is the input to the conversion; do not skip plans that look dormant, because a deferred plan still holds remaining work and the reason it stopped.

### 3. Convert open work to Issues

Convert the inventory to Issues at the two granularities of `SPEC_WORK_LOG.md`:

- Group plans that belong to one theme (one feature, one problem area, or one staged repair) into a single theme Issue, using `.github/ISSUE_TEMPLATE/theme.md`. Put the plan numbers as a stage checklist in the Issue.
- Give a plan that stands alone its own work-item Issue, using `.github/ISSUE_TEMPLATE/work.md`.

In each Issue, record:

- a link to every plan file it converts;
- the plan's current state, transcribed: status, work already done, remaining work, and the deferral reason when there is one;
- the acceptance conditions for the remaining work, written so that each one can be judged met or unmet.

The template repository's own migration is a worked example of this shape: its Issues #107 to #111 each bundle one theme converted from frozen plans, except one standalone work item converted on its own (rectaris/temp_project, Issues #107–#111).

### 4. Freeze the converted plan files

After conversion, the Issue is where the state and the remaining work live.
Do not edit a converted plan file except to finish a lifecycle step that was already in progress at adoption.
Do not start new execution from a converted plan file.

### 5. Start the completion records

For work that finishes after adoption, write a completion record under `docs/work-log/`, starting from `docs/work-log/TEMPLATE.md`. The index `docs/work-log/index.md` is generated from the completion records, so writing the record is enough; do not add a row to the index by hand.
For a theme Issue, write one record per finished large stage and a final record when the Issue closes.
Records for work that finished before adoption are optional; when one is written, mark its record type as retrospective.

### 6. Follow the pull request practice

- Every pull request links its Issue, and the closing reference (`Closes #<number>`) goes on its own line without code formatting.
- A pull request that belongs to a theme Issue links the Issue but carries no closing reference, except the final pull request that satisfies the theme's completion conditions.
- The pull request body check (`.github/workflows/pr-body-check.yml`) ships as an advisory check only: it is not a required check, and a failure never blocks a merge. Decide whether to make it required only after a period of advisory use (about one month is a workable interval), from the record of its failures: a failure that was a real format problem counts for making it required, and a false positive counts against it.

## After Adoption

- New work starts from an Issue, not from a plan.
- The plan creation and execution parts are removed in a later template stage, after generated projects have adopted this workflow. Until that stage arrives, leave the installed plan parts in place; a project does nothing to prepare for the removal beyond this migration.
- If the adoption is abandoned, revert the template update in the project. Issues created during the conversion stay on the hosting service; close them if the project returns to the plan workflow.
