# Update the generated agent workflow from Copier v0.5.0 to v1.1.2 without replacing repository-owned policy or plan history.

status: checked
task_types:
  - planning_docs
  - japanese_prose
  - copier_adoption
  - environment_data_flow
  - security
  - orchestration_meta
  - skill_authoring
review_class: B
human_design_required: no
human_approval_status: not_required
write_scope:
  - .copier-answers.yml
  - .agents/
  - .codex/
  - .github/
  - .project-agent-workflow/
  - .project-agent-workflow-migration/
  - AGENTS.md
  - README.md
  - docs/agent/
  - docs/plan/
  - scripts/
context_files:
  - package.json
  - src/
  - tests/
  - wrangler.jsonc
required_specs:
  - docs/agent/PROJECT_POLICY.md
  - .project-agent-workflow/docs/agent/SPEC_VALIDATION.md
  - .project-agent-workflow/docs/agent/SPEC_GIT_WORKFLOW.md
  - .project-agent-workflow/docs/agent/SPEC_FILE_MANAGEMENT.md
  - .project-agent-workflow/docs/agent/SPEC_USER_COMMUNICATION.md
  - .project-agent-workflow/docs/agent/SPEC_DEVELOPMENT_FLOW.md
  - .project-agent-workflow/docs/agent/SPEC_PLAN_WORKFLOW.md
  - .project-agent-workflow/docs/agent/SPEC_JAPANESE_TECH_WRITING.md
  - .project-agent-workflow/docs/agent/SPEC_COPIER_ADOPTION.md
  - .project-agent-workflow/docs/agent/SPEC_ENVIRONMENT.md
  - docs/agent/PROJECT_ENVIRONMENT.md
  - .project-agent-workflow/docs/agent/SPEC_SECURITY.md
  - .project-agent-workflow/docs/agent/SPEC_ORCHESTRATION.md
  - .project-agent-workflow/docs/agent/SPEC_SKILL_AUTHORING.md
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
  - Copier records v1.1.2 as the applied template revision without unresolved conflict markers or reject files.
  - Project-owned authentication, environment, UI, external-service policy, deferred active work, and checked plan history remain intact.
  - Generated workflow entrypoints, hooks, scripts, skills, CI, and their referenced namespaced files exist and pass repository validation.
acceptance_focus:
  - project-owned file preservation
  - generated workflow reference integrity
  - repository validation
checked_summary_ja: Copier v1.1.2へ更新し、プロジェクト固有の方針と計画履歴を維持する。

## Problem

The repository was generated from Copier v0.5.0. The requested v1.1.2 update
moves shared agent workflow implementation into `.project-agent-workflow/` and
must not overwrite repository-owned policy, product code, or plan history.

## Goal

Apply v1.1.2 only if the resulting repository has no unresolved Copier
conflicts or broken workflow references and all selected repository validation
passes.

## Implementation Instructions

1. Confirm the target worktree and `../temp_project` v1.1.2 tag are clean and
   available.
2. Run the user-specified `uv run copier update --trust --defaults --vcs-ref
   v1.1.2` command and confirm that its pre-v1 safety gate leaves the repository
   unchanged.
3. Use v1.1.2's checked-out `adopt-to-namespaced-layout.py` path required by the
   safety gate, then inspect every changed, deleted, and added path.
4. Reject unresolved conflict markers or reject files. Preserve project-owned
   specs, product files, the deferred plan, and checked history.
5. Verify root entrypoints and generated wrappers resolve to existing files in
   `.project-agent-workflow/`.
6. Run the plan validation list and any additional focused Copier or skill
   checks selected by the updated repository policy.
7. Record evidence, complete and archive this plan, and commit the coherent
   update without pushing.

## Decisions

- Use the clean Git worktree as the recovery point for the requested update and
  the required pre-v1 adoption operation.
- The v1.1.2 tag at ../temp_project, recorded from current v0.5.0 in .copier-answers.yml supplies the requested update delta.
- Accept the v1.1.2 namespaced layout while retaining project-specific files at
  their existing paths.
- Preserve PROJECT_*.md files, authentication application files, the deferred active plan, and checked plan history already present in this repository.
- Treat command success, conflict absence, reference integrity, and repository
  validation as separate acceptance requirements.
- A repository state with no unresolved Copier conflicts or broken workflow references and with repository-selected validation passing is the only acceptable commit state.

## Tasks

- [x] Confirm that direct Copier update safely refuses the pre-v1 layout.
- [x] Apply Copier v1.1.2 through its non-destructive pre-v1 adoption helper.
- [x] Review the complete update diff and preserve project-owned content.
- [x] Confirm generated entrypoints and namespaced references are intact.
- [x] Run repository validation and record the results.
- [x] Commit the accepted workflow update and prepare this plan for archival.

## Validation Notes

- The requested direct `copier update` exited before changing the destination
  because v1.1.2 rejects smart-diff updates from pre-v1 layouts.
- The v1.1.2 adoption helper completed from v0.5.0, recorded no modified or
  unverified legacy CLI files, bridged 25 byte-identical CLI entrypoints, and
  left no unresolved merge path, conflict marker, reject file, or unexpected
  tracked-file deletion.
- Project-owned authentication, environment, UI, external-service policy,
  product files, deferred plan 005, and checked history remained unchanged.
- Root routing now selects the managed specification index and routes account
  work to the preserved project authentication specification through
  `docs/agent/PROJECT_POLICY.md`.
- `python3 .project-agent-workflow/scripts/validate-changes.py --all` passed
  Shell and Python syntax, Codex TOML, plan lint and formatting, changed-file
  security, external-service policy, structure, and whitespace checks.
- `npm run verify` passed type checks, ESLint, 20 Vitest tests, local migration,
  Vite build, and Wrangler deployment dry-run.
- All nine managed skill directories passed the system skill quick validator,
  and managed static security, plan lint, structure, and whitespace checks
  passed when run directly.
- The completion gate correctly reported that the validated adoption must be
  committed before the repository can be reported complete.
- The adopted workflow was committed as `5da6dde`. From that clean v1.1.2
  state, the user-specified `uv run copier update --trust --defaults --vcs-ref
  v1.1.2` command succeeded with `Keeping template version 1.1.2` and left no
  Git diff.
- `.project-agent-workflow/scripts/check-agent-completion.sh` passed after the
  adoption commit.
- No unresolved implementation, validation, security, or project-owned file
  risk remains. The migration backup remains committed as recovery evidence.
