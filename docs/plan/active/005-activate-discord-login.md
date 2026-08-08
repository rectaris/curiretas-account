# Activate production Discord login.

status: in_progress
task_types:
  - planning_docs
  - environment_data_flow
  - security
  - japanese_prose
review_class: C
human_design_required: yes
human_approval_status: approved
write_scope:
  - README.md
  - wrangler.jsonc
  - migrations/0003_multi_provider_identities.sql
  - tests/oauth-flow.test.ts
  - docs/agent/PROJECT_ENVIRONMENT.md
  - docs/plan/plan.md
  - docs/plan/active/005-activate-discord-login.md
context_files:
  - none
required_specs:
  - docs/agent/SPEC_VALIDATION.md
  - docs/agent/SPEC_GIT_WORKFLOW.md
  - docs/agent/SPEC_FILE_MANAGEMENT.md
  - docs/agent/SPEC_USER_COMMUNICATION.md
  - docs/agent/SPEC_DEVELOPMENT_FLOW.md
  - docs/agent/SPEC_PLAN_WORKFLOW.md
  - docs/agent/SPEC_ENVIRONMENT.md
  - docs/agent/PROJECT_ENVIRONMENT.md
  - docs/agent/SPEC_SECURITY.md
  - docs/agent/SPEC_EXTERNAL_SERVICES.md
  - docs/agent/SPEC_JAPANESE_TECH_WRITING.md
  - docs/agent/SPEC_DECISION_AUDIT.md
  - docs/agent/PROJECT_AUTHENTICATION.md
validation:
  - npm run verify
  - python3 scripts/security-static-check.py
  - python3 scripts/lint-plan-docs.py
  - git diff --check
acceptance:
  - The owner-supplied Discord client id is recorded as a non-secret setting, and the Client Secret is confirmed by binding name without reading or printing its value.
  - Migration 0003 remains compatible with the previously deployed Google-only Worker and succeeds on production D1 before the new Worker receives traffic.
  - The deployed account configuration reports Discord enabled while Google login and non-authentication routes remain available.
  - The Discord authorization redirect contains the supplied client id, exact production callback, identify scope, and a single-use state value.
  - Automated desktop and mobile checks reach the Discord authorization boundary without account-page runtime errors or failed same-origin requests.
  - The owner completes a real Discord authorization and confirms the account page, previous-login marker, session persistence, and logout behavior.
acceptance_focus:
  - credential activation
  - migration compatibility
  - production authentication
checked_summary_ja: Discordログインを本番環境で有効化する。

## Problem

The Discord provider implementation is committed but production configuration
still has an empty client id and a disabled flag. The owner has now supplied the
client id and reports that `DISCORD_CLIENT_SECRET` is registered in Cloudflare.

## Goal

Activate Discord login without exposing the secret or interrupting the existing
Google login, then verify the public authorization boundary and obtain the
owner's real-account confirmation.

## Implementation Instructions

1. Make migration 0003 backward-compatible with the currently deployed
   Google-only Worker during the migration-to-deployment interval.
2. Set the supplied Discord client id and enable flag in production Wrangler
   configuration, then run all local validation and a deployment dry run.
3. Confirm the production secret binding name, existing public route ownership,
   and pending production D1 migrations without reading secret values.
4. Apply production migration 0003, deploy the Worker, and verify Google,
   Discord, and non-authentication route boundaries.
5. Run automated desktop and mobile checks through the Discord authorization
   redirect and request the owner's interactive Discord login confirmation.

## Decisions

- Give the rebuilt OAuth-attempt table defaults of `google` and `login` so the
  old Worker can continue creating Google attempts after migration 0003.
- Apply migration 0003 before deploying the new Worker. If deployment fails,
  keep the migrated schema because it remains compatible with the old Worker.
- Confirm only the `DISCORD_CLIENT_SECRET` binding name. Never retrieve, print,
  or copy the secret value.
- Enable Discord only after local validation, secret-name confirmation, and
  route-boundary checks pass.
- Treat the public Discord authorization page as the automated boundary. The
  owner must complete consent using their own Discord account.

## Tasks

- [x] Make migration 0003 compatible with the currently deployed Worker.
- [x] Set and validate the production Discord client configuration.
- [x] Confirm secret and route prerequisites without exposing credentials.
- [ ] Apply the production migration and deploy the Worker.
- [ ] Complete automated public checks through the Discord authorization page.
- [ ] Record the owner's real Discord login confirmation.

## Validation Notes

- `npm run verify` passed with 17 Workers-runtime tests, including an insert in
  the format used by the currently deployed Google-only Worker.
- Static security checks, the active-plan manifest check, and
  `git diff --check` passed before the production preflight.
- Production preflight confirmed migration 0003 is pending and the account and
  tool routes still return HTTP 200. No migration or Worker deployment ran.
- Cloudflare does not list the required `DISCORD_CLIENT_SECRET` binding. It
  lists an unexpected secret-like binding name, so activation is deferred until
  the owner rotates the exposed Discord secret, removes the incorrect binding,
  and registers the replacement under the required name.
- The owner rotated and re-registered the Discord secret. A follow-up name-only
  check confirmed exactly `GOOGLE_CLIENT_SECRET` and `DISCORD_CLIENT_SECRET`,
  with no unexpected secret binding remaining.
