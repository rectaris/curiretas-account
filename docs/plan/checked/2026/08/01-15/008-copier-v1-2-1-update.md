# Update the Copier-managed project agent workflow from v1.1.2 to v1.2.1 while preserving project-owned account policy and product behavior.

status: checked
task_types:
  - planning_docs
  - japanese_prose
  - copier_adoption
  - environment_data_flow
  - security
  - orchestration_meta
review_class: B
human_design_required: no
human_approval_status: not_required
write_scope:
  - .copier-answers.yml
  - .codex/agents/
  - .github/workflows/project-agent-workflow.yml
  - .project-agent-workflow/
  - docs/plan/
context_files:
  - AGENTS.md
  - README.md
  - docs/agent/
  - package.json
  - src/
  - tests/
required_specs:
  - docs/agent/PROJECT_POLICY.md
  - .project-agent-workflow/docs/agent/SPEC_VALIDATION.md
  - .project-agent-workflow/docs/agent/SPEC_GIT_WORKFLOW.md
  - .project-agent-workflow/docs/agent/SPEC_FILE_MANAGEMENT.md
  - .project-agent-workflow/docs/agent/SPEC_USER_COMMUNICATION.md
  - .project-agent-workflow/docs/agent/SPEC_HUMAN_REPORTING.md
  - .project-agent-workflow/docs/agent/SPEC_DEVELOPMENT_FLOW.md
  - .project-agent-workflow/docs/agent/SPEC_PLAN_WORKFLOW.md
  - .project-agent-workflow/docs/agent/SPEC_JAPANESE_TECH_WRITING.md
  - .project-agent-workflow/docs/agent/SPEC_COPIER_ADOPTION.md
  - .project-agent-workflow/docs/agent/SPEC_ENVIRONMENT.md
  - docs/agent/PROJECT_ENVIRONMENT.md
  - .project-agent-workflow/docs/agent/SPEC_SECURITY.md
  - .project-agent-workflow/docs/agent/SPEC_ORCHESTRATION.md
  - .project-agent-workflow/docs/agent/SPEC_DECISION_AUDIT.md
validation:
  - npm run verify
  - python3 .project-agent-workflow/scripts/security-static-check.py --managed
  - python3 .project-agent-workflow/scripts/lint-plan-docs.py
  - python3 .project-agent-workflow/scripts/structure-map.py --check
  - python3 .project-agent-workflow/scripts/validate-changes.py --all
  - .project-agent-workflow/scripts/check-agent-completion.sh
  - git diff --check
acceptance:
  - Copier records v1.2.1 and leaves no unresolved conflict marker, reject file, unmerged path, or unexpected project-owned file change.
  - The update normalizes only model and reasoning-effort fields in existing seeded helper-agent TOML files while preserving their other project-owned fields.
  - Local human-report support writes only ignored disposable output when explicitly invoked, and the managed workflow plus account product validation passes.
acceptance_focus:
  - ownership preservation
  - helper-agent profile boundary
  - validation and local-report safety
checked_summary_ja: Copier管理のエージェントワークフローをv1.2.1へ更新し、プロジェクト固有の方針と製品動作を維持する。

## Problem

The repository currently records project-agent-workflow v1.1.2. Version v1.2.1
adds fixed helper-agent model profiles, two helper roles, optional local HTML
reporting, and release-validation corrections without changing account product
behavior.

## Goal

Apply v1.2.1 through the supported trusted Copier update, preserve
project-owned policy and helper-agent fields outside the documented model
profile boundary, and verify managed and product behavior.

## Implementation Instructions

1. Commit this plan so Copier starts from a clean v1.1.2 worktree.
2. Run `uv run copier update --trust --defaults --vcs-ref v1.2.1`.
3. Inspect all changed and added paths, including the answer file, helper-agent
   TOML fields, human-report policy and script, CI, and ownership metadata.
4. Reject unresolved conflict markers, reject files, unmerged paths, or
   project-owned changes outside the accepted helper-agent model fields.
5. Run change-aware managed validation, focused human-report smoke checks, and
   the repository's `npm run verify` suite.
6. Commit the accepted update, confirm a clean same-version update is
   idempotent, then record results and archive this plan.

## Decisions

- Accept the new `human_report_mode` default `agent_select_local`; generated
  HTML remains disposable, ignored, local-only, and explicitly invoked.
- Allow the trusted post-render task to normalize only `model` and
  `model_reasoning_effort` in seeded `.codex/agents/*.toml` files.
- Preserve root policy, project specifications, product files, existing plans,
  and all other project-owned helper-agent fields.

## Tasks

- [x] Commit the update plan and run Copier v1.2.1.
- [x] Review conflicts, ownership boundaries, and generated references.
- [x] Validate managed workflow, human-report behavior, and account product behavior.
- [x] Commit the update and confirm same-version idempotence.
- [x] Prepare this validated plan for archival and the final completion gate.

## Validation Notes

- `uv run copier update --trust --defaults --vcs-ref v1.2.1` completed and
  normalized the fixed model fields in five existing seeded helper profiles.
- The diff adds `evidence_synthesizer` and `fast_scoped_worker`. Existing helper
  profiles changed only `model` and `model_reasoning_effort`; their descriptions,
  instructions, and sandbox fields remained unchanged.
- The update recorded `human_report_mode: agent_select_local`, added the managed
  local-report policy and CLI, and left root policy, project specifications,
  account product files, plans other than this update plan, and public settings
  unchanged.
- No unmerged path, conflict marker, reject file, or unexpected tracked-file
  deletion was found.
- The human-report CLI printed a valid example and assessed a safe one-status
  progress input as `skip` with no generated HTML.
- `python3 .project-agent-workflow/scripts/validate-changes.py --all` passed
  Python and Shell syntax, Codex TOML, plan lint and formatting, changed-file
  security, structure, and whitespace checks.
- Managed static security, plan lint, and structure checks passed directly.
- `npm run verify` passed type checks, ESLint, 20 Vitest tests, the local D1
  migration check, Vite build, and Wrangler deployment dry-run.
- The accepted update was committed as `b3f3c7c`. From that clean state, the
  same `uv run copier update --trust --defaults --vcs-ref v1.2.1` command
  returned `Keeping template version 1.2.1` and left no Git diff.
- `.project-agent-workflow/scripts/check-agent-completion.sh` passed from the
  clean committed state.
- No unresolved implementation, validation, ownership, security, public-path,
  or local-report artifact risk remains.
