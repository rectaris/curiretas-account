# Update the generated agent workflow from Copier v0.5.0 to v1.1.2 without replacing repository-owned policy or plan history.

status: in_progress
task_types:
  - planning_docs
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
  - docs/agent/SPEC_VALIDATION.md
  - docs/agent/SPEC_GIT_WORKFLOW.md
  - docs/agent/SPEC_FILE_MANAGEMENT.md
  - docs/agent/SPEC_USER_COMMUNICATION.md
  - docs/agent/SPEC_DEVELOPMENT_FLOW.md
  - docs/agent/SPEC_PLAN_WORKFLOW.md
  - docs/agent/SPEC_COPIER_ADOPTION.md
  - docs/agent/SPEC_ENVIRONMENT.md
  - docs/agent/PROJECT_ENVIRONMENT.md
  - docs/agent/SPEC_SECURITY.md
  - docs/agent/SPEC_ORCHESTRATION.md
  - docs/agent/SPEC_SKILL_AUTHORING.md
  - docs/agent/SPEC_DECISION_AUDIT.md
validation:
  - npm run verify
  - python3 scripts/security-static-check.py
  - python3 scripts/lint-plan-docs.py
  - python3 scripts/structure-map.py --check
  - python3 scripts/validate-changes.py --all
  - scripts/check-agent-completion.sh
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
   v1.1.2` command.
3. Run the generated legacy migration helper when it is present, then inspect
   every changed, deleted, and added path.
4. Reject unresolved conflict markers or reject files. Preserve project-owned
   specs, product files, the deferred plan, and checked history.
5. Verify root entrypoints and generated wrappers resolve to existing files in
   `.project-agent-workflow/`.
6. Run the plan validation list and any additional focused Copier or skill
   checks selected by the updated repository policy.
7. Record evidence, complete and archive this plan, and commit the coherent
   update without pushing.

## Decisions

- Use the clean Git worktree as the recovery point for the direct Copier update.
- The v1.1.2 tag at ../temp_project, recorded from current v0.5.0 in .copier-answers.yml supplies the requested update delta.
- Accept the v1.1.2 namespaced layout while retaining project-specific files at
  their existing paths.
- Preserve PROJECT_*.md files, authentication application files, the deferred active plan, and checked plan history already present in this repository.
- Treat command success, conflict absence, reference integrity, and repository
  validation as separate acceptance requirements.
- A repository state with no unresolved Copier conflicts or broken workflow references and with repository-selected validation passing is the only acceptable commit state.

## Tasks

- [ ] Apply Copier v1.1.2 and its generated migration helper.
- [ ] Review the complete update diff and preserve project-owned content.
- [ ] Confirm generated entrypoints and namespaced references are intact.
- [ ] Run repository validation and record the results.
- [ ] Archive this plan and commit the accepted update.

## Validation Notes
