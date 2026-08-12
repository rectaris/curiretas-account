# Correct the recorded Discord guild membership activation state

status: checked
task_types:
  - planning_docs
  - environment_data_flow
  - product_logic
  - security
  - referent_first
  - japanese_prose
review_class: B
human_design_required: no
human_approval_status: not_required
write_scope:
  - wrangler.jsonc
  - docs/agent/PROJECT_ENVIRONMENT.md
  - docs/agent/PROJECT_AUTHENTICATION.md
  - docs/plan/plan.md
  - docs/plan/active/011-correct-discord-membership-activation.md
context_files:
  - package.json
  - docs/plan/checked/2026/08/01-15/009-discord-guild-membership-rpc.md
  - docs/plan/checked/2026/08/01-15/010-address-pr-3-review.md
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
  - .project-agent-workflow/docs/agent/SPEC_ENVIRONMENT.md
  - docs/agent/PROJECT_ENVIRONMENT.md
  - .project-agent-workflow/docs/agent/SPEC_PLAN_WORKFLOW.md
  - .project-agent-workflow/docs/agent/SPEC_SECURITY.md
  - .project-agent-workflow/docs/agent/SPEC_REFERENT_FIRST.md
  - .project-agent-workflow/docs/agent/SPEC_JAPANESE_TECH_WRITING.md
  - .project-agent-workflow/docs/agent/SPEC_DECISION_AUDIT.md
  - docs/agent/PROJECT_AUTHENTICATION.md
validation:
  - git diff --check
  - npm run verify
  - python3 .project-agent-workflow/scripts/security-static-check.py --changed
acceptance:
  - The production configuration enables Discord guild membership lookup.
  - Current project policy records the observed Bot installation and permission-dependent application button behavior without storing secret values.
  - Checked plan 010 remains unchanged as historical evidence, while this plan records why its conclusion is superseded.
  - No deployment, secret operation, GitHub write, or history rewrite is performed.
acceptance_focus:
  - Production configuration matches observed behavior
  - Current policy no longer describes activation as deferred
  - Historical correction remains traceable
checked_summary_ja: Discord Guildロール認可の本番稼働確認を反映し、有効化設定と現行仕様を訂正した。

## Problem

Checked plan 010 restored `DISCORD_GUILD_MEMBERSHIP_ENABLED=false` because the repository stated that production activation and verification were incomplete. The user subsequently confirmed that the Bot is installed and production application buttons change visibility according to Discord permissions.

## Goal

Restore the activation flag to `true` and update current project policy to record only the production behavior that the user confirmed.

## Implementation Instructions

1. Preserve checked plans 009 and 010 as historical records.
2. Restore `DISCORD_GUILD_MEMBERSHIP_ENABLED=true` in the production Wrangler configuration.
3. Update current environment and authentication policy so they no longer classify the observed production authorization path as deferred.
4. Record the confirmed Bot installation and permission-dependent application button behavior without secret values or unsupported infrastructure details.
5. Run repository validation, archive this plan, and create a new corrective commit without rewriting commit 841c2ba.

## Decisions

- Treat the user's production observation as evidence that the Discord guild role authorization path is active.
- Do not infer or record secret values, binding identifiers, or deployment identifiers from the observed behavior.
- Preserve checked plan 010 and commit 841c2ba; supersede them through this plan and a follow-up commit.
- Keep remote deployment and other external writes out of scope.

## Tasks

- [x] Define and seal the confirmed production-state referents before editing current policy.
- [x] Restore the production activation flag and update current environment and authentication policy.
- [x] Run the complete validation set and record results.
- [x] Archive the corrective plan and commit the local changes.

## Validation Notes

- The user confirmed that the Discord Bot is installed and that application button visibility changes according to Discord permissions in production. This supersedes plan 010's assumption that production activation and verification were incomplete.
- Advisory referent contracts for `PROJECT_ENVIRONMENT.md` and `PROJECT_AUTHENTICATION.md` passed. They preserve secret values, Service Binding identifiers, and deployment identifiers as unknown and omit them from current policy.
- `npm run verify` passed: generated types were current, TypeScript and ESLint passed, all 43 Workers-runtime tests passed, local D1 migrations were current, and the Wrangler deploy dry run showed `DISCORD_GUILD_MEMBERSHIP_ENABLED ("true")`.
- `python3 .project-agent-workflow/scripts/security-static-check.py --changed` passed.
- `python3 .project-agent-workflow/scripts/validate-changes.py --all` passed, including whitespace checks, plan lint and format checks, and the structure scan.
- Checked plans 009 and 010 and commit 841c2ba remain unchanged as historical evidence. No deployment, secret operation, GitHub write, push, or history rewrite was performed.
