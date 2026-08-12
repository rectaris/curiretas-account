# Address actionable review feedback on PR #3

status: checked
task_types:
  - planning_docs
  - security
  - external_services
  - referent_first
  - japanese_prose
  - environment_data_flow
  - product_logic
review_class: B
human_design_required: no
human_approval_status: not_required
write_scope:
  - docs/agent/external-services.yaml
  - docs/plan/plan.md
  - docs/plan/active/010-address-pr-3-review.md
  - wrangler.jsonc
context_files:
  - package.json
  - docs/plan/checked/2026/08/01-15/009-discord-guild-membership-rpc.md
target_json:
  - none
required_specs:
  - docs/agent/PROJECT_POLICY.md
  - .project-agent-workflow/docs/agent/SPEC_VALIDATION.md
  - .project-agent-workflow/docs/agent/SPEC_GIT_WORKFLOW.md
  - .project-agent-workflow/docs/agent/SPEC_FILE_MANAGEMENT.md
  - .project-agent-workflow/docs/agent/SPEC_USER_COMMUNICATION.md
  - .project-agent-workflow/docs/agent/SPEC_HUMAN_REPORTING.md
  - .project-agent-workflow/docs/agent/SPEC_DEVELOPMENT_FLOW.md
  - .project-agent-workflow/docs/agent/SPEC_PLAN_WORKFLOW.md
  - .project-agent-workflow/docs/agent/SPEC_SECURITY.md
  - .project-agent-workflow/docs/agent/SPEC_EXTERNAL_SERVICES.md
  - .project-agent-workflow/docs/agent/SPEC_REFERENT_FIRST.md
  - .project-agent-workflow/docs/agent/SPEC_JAPANESE_TECH_WRITING.md
  - .project-agent-workflow/docs/agent/SPEC_DECISION_AUDIT.md
  - .project-agent-workflow/docs/agent/SPEC_ENVIRONMENT.md
  - docs/agent/PROJECT_ENVIRONMENT.md
  - docs/agent/PROJECT_AUTHENTICATION.md
validation:
  - git diff --check
  - python3 .project-agent-workflow/scripts/check-external-service-policy.py check
  - npm run verify
  - python3 .project-agent-workflow/scripts/security-static-check.py --changed
acceptance:
  - GitHub policy allows only the three PR read operations needed for this task.
  - Every unresolved chatgpt-codex-connector review thread on PR #3 is evaluated against the current patch.
  - Valid feedback is fixed locally and covered by focused validation.
  - No GitHub reply, thread resolution, review submission, or push is performed.
acceptance_focus:
  - Least-privilege GitHub read access
  - Traceable fixes for actionable feedback
  - Local validation without GitHub writes
checked_summary_ja: PR #3 のレビュー指摘を検証し、妥当な指摘だけを修正した。

## Problem

PR #3 has review feedback from chatgpt-codex-connector, but the repository's GitHub policy does not currently allow reading pull request metadata, patches, or review-thread state.

## Goal

Grant the minimum read permissions needed to inspect PR #3, evaluate every unresolved connector thread, and implement only valid corrections locally.

## Implementation Instructions

1. Add the three approved GitHub read operations to the external-service policy and validate each authorization.
2. Fetch PR #3 metadata, patch context, and thread-aware review comments without performing GitHub writes.
3. Add the exact product files implicated by valid feedback to `write_scope` before editing them.
4. Reproduce or test each valid issue, implement the smallest coherent fix, and run repository validation.
5. Record validation evidence, archive this plan, and commit the coherent work unit locally.

## Decisions

- Keep pull request metadata, patch data, and review-thread state as separate read permissions.
- Keep all GitHub writes out of scope; the user authorized continuation but did not authorize replies, thread resolution, reviews, pushes, or other remote writes.
- Track permission setup and review correction in this single plan because the permission change is a prerequisite for the requested review work.
- Keep the configured Discord guild id and restore only `DISCORD_GUILD_MEMBERSHIP_ENABLED=false`; the id is non-secret, while activation remains separately approved work.

## Tasks

- [x] Allow and validate the three approved GitHub read operations.
- [x] Inspect and classify every unresolved chatgpt-codex-connector thread on PR #3.
- [x] Restore the production Discord guild membership activation flag to `false` without changing the configured guild id.
- [x] Validate the correction and repository policy changes.
- [x] Record results and complete the plan lifecycle.

## Validation Notes

- PR #3 contained one unresolved, current chatgpt-codex-connector thread. The feedback was accepted because the production environment policy and checked plan 009 both require guild membership lookup to remain disabled until separately approved production coordination is complete.
- `python3 .project-agent-workflow/scripts/check-external-service-policy.py authorize github read pull_request_metadata`, `pull_request_patch`, and `pull_request_review_threads` passed after the allowlist change.
- `npm run verify` passed: generated types were current, TypeScript and ESLint passed, all 43 Workers-runtime tests passed, local D1 migrations were current, and the Wrangler deploy dry run showed `DISCORD_GUILD_MEMBERSHIP_ENABLED ("false")`.
- `python3 .project-agent-workflow/scripts/security-static-check.py --changed` passed.
- `python3 .project-agent-workflow/scripts/validate-changes.py --all` passed, including whitespace checks, plan lint and format checks, external-service policy validation, and the structure scan.
- No GitHub reply, thread resolution, review submission, push, deployment, secret update, or other remote write was performed.
- No review feedback was rejected or deferred, and no unresolved implementation risk remains for this local correction.
