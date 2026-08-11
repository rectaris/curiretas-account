# Activate production Discord login.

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
  - README.md
  - wrangler.jsonc
  - migrations/0003_multi_provider_identities.sql
  - tests/oauth-flow.test.ts
  - src/web/index.html
  - src/web/main.ts
  - src/web/style.css
  - src/worker/index.ts
  - src/worker/session.ts
  - docs/agent/PROJECT_AUTHENTICATION.md
  - docs/agent/PROJECT_UI_DESIGN.md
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
  - docs/agent/SPEC_UI_DESIGN.md
  - docs/agent/PROJECT_UI_DESIGN.md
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
  - After a successful external login and logout, the anonymous account page marks that provider's login button as `前回ログイン`; linking and failed login attempts do not change the marker.
  - The owner completes a real Discord authorization and confirms the account page, login-button marker, session persistence, and logout behavior.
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
5. Remember the provider from the browser's most recent successful external
   login and show `前回ログイン` on that provider's anonymous login button.
6. Run automated desktop and mobile checks through the Discord authorization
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
- Define the anonymous marker as the provider most recently used for a
  successful external login in the current browser, not as account data that an
  anonymous request cannot resolve.
- Store only the allowlisted provider name in a one-year, host-only, HttpOnly,
  SameSite=Lax preference cookie. Set it after successful login, retain it on
  logout, and do not change it after linking or a failed authorization.
- Return the remembered provider through `/auth/config` only while that provider
  is enabled. Show the marker on the anonymous login button and remove the same
  marker from the authenticated provider-management list.

## Tasks

- [x] Make migration 0003 compatible with the currently deployed Worker.
- [x] Set and validate the production Discord client configuration.
- [x] Confirm secret and route prerequisites without exposing credentials.
- [x] Apply the production migration and deploy the Worker.
- [x] Complete automated public checks through the Discord authorization page.
- [x] Move the previous-login marker to the anonymous provider login buttons.
- [x] Record the owner's real Discord login confirmation.

## Validation Notes

- `npm run verify` passed with 17 Workers-runtime tests, including an insert in
  the format used by the currently deployed Google-only Worker.
- Static security checks, the active-plan manifest check, and
  `git diff --check` passed before the production preflight.
- The initial production preflight confirmed migration 0003 was pending and the
  account and tool routes still returned HTTP 200 before deployment.
- The initial secret-name check found no `DISCORD_CLIENT_SECRET` binding and one
  unexpected secret-like binding name. The owner then rotated the Discord
  secret, removed the incorrect binding, and registered the replacement under
  the required name.
- The owner rotated and re-registered the Discord secret. A follow-up name-only
  check confirmed exactly `GOOGLE_CLIENT_SECRET` and `DISCORD_CLIENT_SECRET`,
  with no unexpected secret binding remaining.
- The production D1 Time Travel bookmark before migration 0003 was
  `00000032-00000000-000050c1-841837b99997cdab8ebddb15cdd0a0de`.
- Production migration 0003 completed successfully. Before the new Worker was
  deployed, the existing Worker still created a Google authorization redirect,
  confirming the compatibility default worked during the deployment interval.
- Wrangler deployed Worker version
  `b3542c4f-4c15-4623-98d4-b97d36ff137e` to
  `accounts.curiretas.com` and the `curiretas.com/auth/*` route with Discord
  enabled.
- Public HTTP checks confirmed both providers are enabled. Discord redirects to
  `https://discord.com` with the supplied client id, exact production callback,
  `identify` scope, and a state value. Google login and the account and tool
  roots remain available, while `curiretas.com/` remains outside this Worker's
  route.
- Headless Chrome checks at 1280 x 800 and 390 x 844 confirmed both login
  buttons render without horizontal overflow, no account-page runtime error or
  failed same-origin request occurred, and navigation reached the Discord
  origin. A real Discord account was not used by automation.
- `npm run verify` passed after the login-button marker change with 18
  Workers-runtime tests. The tests confirm successful Google and Discord logins
  set an allowlisted one-year preference cookie, logout retains it, linking and
  failed callbacks do not update it, and invalid or disabled provider values are
  ignored. Static security, plan, formatting, and whitespace checks also passed.
- Wrangler deployed the marker change as Worker version
  `e34a76cd-471f-4fcd-861c-1b85c99ed4db` without changing public routes or
  bindings.
- Production configuration checks confirmed no cookie returns a null marker,
  Google and Discord cookies return their respective enabled provider, and an
  invalid cookie value returns a null marker.
- Production Headless Chrome checks at 1280 x 800 and 390 x 844 confirmed the
  marker appears only inside the remembered provider's login button. The badge
  remains inside the button without horizontal overflow, runtime errors, or
  failed same-origin requests.
- Existing browsers have no preference cookie until their first successful
  Google or Discord login after this deployment. The owner must complete that
  login and then log out to confirm the naturally created marker.
- On 2026-08-11, the owner reported completing a real-account Discord login and
  confirmed the account page, session persistence, logout, and the anonymous
  `前回ログイン` marker. No plan acceptance item or deferred work remains.
