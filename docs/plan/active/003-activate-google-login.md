# Activate the production Google login.

status: in_progress
task_types:
  - planning_docs
  - product_logic
  - ui_layout
  - environment_data_flow
  - security
  - japanese_prose
review_class: C
human_design_required: yes
human_approval_status: approved
write_scope:
  - README.md
  - wrangler.jsonc
  - worker-configuration.d.ts
  - src/
  - tests/
  - docs/agent/PROJECT_AUTHENTICATION.md
  - docs/agent/PROJECT_ENVIRONMENT.md
  - docs/agent/PROJECT_UI_DESIGN.md
  - docs/agent/external-services.yaml
  - docs/plan/plan.md
  - docs/plan/active/003-activate-google-login.md
context_files:
  - none
required_specs:
  - docs/agent/SPEC_VALIDATION.md
  - docs/agent/SPEC_GIT_WORKFLOW.md
  - docs/agent/SPEC_FILE_MANAGEMENT.md
  - docs/agent/SPEC_USER_COMMUNICATION.md
  - docs/agent/SPEC_DEVELOPMENT_FLOW.md
  - docs/agent/SPEC_PLAN_WORKFLOW.md
  - docs/agent/SPEC_UI_DESIGN.md
  - docs/agent/PROJECT_UI_DESIGN.md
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
  - The owner-supplied Google OAuth web client uses the exact production callback URI and only the approved OIDC scopes.
  - The Google Client Secret exists only in Cloudflare's secret store and the Client ID is recorded as a non-secret Worker setting.
  - Production D1 migrations succeed before traffic reaches the Worker.
  - The account custom domain and root-domain auth route do not replace or intercept existing non-authentication application paths.
  - Browser checks cover Google login, both host-specific sessions, refresh persistence, logout, callback failure, mobile layout, console errors, and failed requests.
acceptance_focus:
  - credential activation
  - production route isolation
  - browser authentication
checked_summary_ja: Googleログインを本番環境で有効化する。

## Problem

The owner created the Google OAuth client and uploaded its secret with an
initial fail-closed Worker deployment. The committed client id and enable flag
remain empty and false, so Google login must now be activated and verified.

## Goal

Register the approved Google client, add its configuration without exposing the
secret, confirm production migrations remain current, deploy the two route
boundaries, and verify the complete browser flow.

## Implementation Instructions

1. Register a Google OAuth web client with the exact production callback URI.
2. Set the non-secret client id in Wrangler configuration. Preserve the
   already-uploaded `GOOGLE_CLIENT_SECRET`; never read it or place it on a
   command line.
3. Confirm the root-zone route ownership and apply pending D1 migrations.
4. Enable Google login and deploy only after a dry run and configuration review.
5. Run desktop and mobile browser checks for login, callback, both sessions,
   refresh persistence, failure handling, and logout.

## Decisions

- Keep the approved Google OIDC, scope, identity, session, and handoff contracts
  from plan 002.
- Keep public applications anonymous by default after login is activated.
- Do not activate Discord, roles, approval workflows, or direct application
  D1 access in this plan.

## Tasks

- [x] Register the Google OAuth web client and platform secret.
- [x] Review route ownership and production D1 migration state.
- [ ] Enable and deploy Google login.
- [ ] Complete production browser validation and record evidence.

## Validation Notes
