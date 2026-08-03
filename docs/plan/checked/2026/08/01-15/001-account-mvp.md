# Build the local common-account MVP.

status: checked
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
  - .copier-answers.yml
  - .gitignore
  - README.md
  - package.json
  - package-lock.json
  - eslint.config.js
  - tsconfig.json
  - tsconfig.worker.json
  - tsconfig.web.json
  - tsconfig.node.json
  - vite.config.ts
  - vitest.config.ts
  - wrangler.jsonc
  - worker-configuration.d.ts
  - src/
  - migrations/
  - tests/
  - docs/agent/spec-index.yaml
  - docs/agent/PROJECT_ENVIRONMENT.md
  - docs/agent/PROJECT_UI_DESIGN.md
  - docs/agent/PROJECT_AUTHENTICATION.md
  - docs/plan/plan.md
  - docs/plan/active/001-account-mvp.md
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
  - docs/agent/PROJECT_AUTHENTICATION.md
validation:
  - npm run verify
  - python3 scripts/security-static-check.py
  - python3 scripts/lint-plan-docs.py
  - git diff --check
acceptance:
  - Copier v0.5.0 remains the update source and all workflow files pass generated validation.
  - The account Worker stores users, external identities, and hashed opaque sessions in local D1.
  - A local-only development login can create a session only on loopback hosts and never in production mode.
  - Session inspection and same-origin POST logout use HttpOnly SameSite cookies and no-store responses.
  - The Japanese account page exposes authenticated and anonymous states without storing credentials in browser storage.
  - Worker-runtime tests cover login, session lookup, logout, origin checks, production denial, and security headers.
  - No OAuth credentials, remote D1 resource, public route, GitHub remote, or Cloudflare deployment is created.
acceptance_focus:
  - local session security
  - provider-neutral account boundary
  - production fail-closed behavior
checked_summary_ja: 共通アカウント基盤のローカルMVPを構築する。

## Problem

The public applications now share a domain namespace, but no independent
account service exists. Real OAuth provider selection, credentials, and
production routing remain owner decisions, so the first implementation must be
fully local and provider-neutral.

## Goal

Create a tested Cloudflare Worker and D1 account boundary that proves secure
opaque-session behavior without adding production routes or requiring external
credentials.

## Implementation Instructions

1. Keep the Copier-generated workflow updateable and add project-owned
   authentication, environment, and UI specifications.
2. Add a minimal TypeScript Worker, Vite page, D1 migration, generated binding
   types, linting, and Workers-runtime tests.
3. Restrict the development login to loopback hosts and the development
   environment, use a fixed non-secret test identity, and issue a
   cryptographically random opaque session token.
4. Store only the SHA-256 token hash in D1 and use prepared statements for all
   database operations.
5. Require a matching Origin header for POST login and logout, return no-store
   session responses, and apply defensive response headers.
6. Validate the complete local flow and archive this plan only if every
   acceptance condition passes.

## Decisions

- Use the independent sibling repository `curiretas-account` generated from
  Copier tag `v0.5.0`.
- Use one Worker and one D1 binding for the local MVP; defer service splitting.
- Use Vite with framework-free TypeScript for the minimal account page.
- Keep passwords, email login, real OAuth, roles, application data sync,
  remote resources, and public routes outside this plan.
- Use a loopback-only development login to unblock deterministic local tests.
- Keep automatic hook logging, CI autofix, MCP, Linear, and graph memory
  disabled for the initial authentication repository.

## Tasks

- [x] Add project-owned account, environment, UI, and human-facing documentation.
- [x] Add the TypeScript, Vite, Wrangler, lint, and test toolchain.
- [x] Implement the D1 schema, opaque sessions, local-only login, session API,
      logout, static account page, and defensive headers.
- [x] Add Workers-runtime tests and local D1 migration validation.
- [x] Run all required checks and record the results.

## Validation Notes

- `npm run verify` passed: generated binding check, TypeScript, ESLint, 5
  Workers-runtime tests, local D1 migration, Vite build, and Wrangler dry run.
- `python3 scripts/security-static-check.py` passed.
- `python3 scripts/validate-changes.py --all` passed all selected workflow,
  syntax, policy, formatting, security, and structure checks.
- `git diff --check` passed.
- Browser smoke checks passed at 1280 x 800 and 390 x 844: anonymous login,
  authenticated display, logout, HttpOnly SameSite=Lax cookie removal, and no
  mobile horizontal overflow.
