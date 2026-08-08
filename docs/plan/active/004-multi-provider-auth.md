# Add multi-provider account linking and Discord login.

status: in_progress
task_types:
  - planning_docs
  - product_logic
  - ui_layout
  - environment_data_flow
  - security
  - japanese_prose
  - referent_first
  - decision_audit
review_class: C
human_design_required: yes
human_approval_status: approved
write_scope:
  - README.md
  - wrangler.jsonc
  - wrangler.dev.jsonc
  - worker-configuration.d.ts
  - migrations/
  - src/
  - tests/
  - docs/agent/PROJECT_AUTHENTICATION.md
  - docs/agent/PROJECT_ENVIRONMENT.md
  - docs/agent/PROJECT_UI_DESIGN.md
  - docs/plan/plan.md
  - docs/plan/active/004-multi-provider-auth.md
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
  - docs/agent/SPEC_REFERENT_FIRST.md
  - docs/agent/SPEC_DECISION_AUDIT.md
  - docs/agent/PROJECT_AUTHENTICATION.md
validation:
  - npm run verify
  - python3 scripts/security-static-check.py
  - python3 scripts/lint-plan-docs.py
  - git diff --check
acceptance:
  - Google and Discord use one shared provider-routing flow while retaining provider-specific response validation and fail-closed configuration.
  - An authenticated account can link and unlink one identity per provider, cannot claim an identity owned by another account, and cannot remove its only external identity.
  - A successful login records its provider as the account's last login provider, provider linking does not change that value, and unlinking that provider clears the value.
  - The account UI lists linked providers, marks the recorded provider as 前回ログイン, and offers only valid link or unlink actions without exposing provider subjects.
  - Discord requests only identify, binds state to each login or link attempt, discards provider tokens after identity lookup, and remains disabled until every required setting exists.
  - Workers-runtime tests cover Discord login, provider linking, collision rejection, one-per-provider enforcement, unlink protection, state replay and expiry, and last-login display data.
  - README and project-owned specs tell the owner how to register the Discord application and platform secret without placing credentials in Git.
acceptance_focus:
  - account-link integrity
  - provider-specific OAuth security
  - understandable account UI
checked_summary_ja: 複数サービスの追加・解除、前回ログイン表示、Discordログインを実装する。

## Problem

The account schema can store identities from multiple providers, but runtime
routes, configuration, callbacks, and UI behavior are Google-specific. There is
no authenticated operation to link or unlink another provider, and the UI
cannot tell a returning user which linked provider completed the most recent
login.

## Goal

Implement a shared provider flow with Discord as the second provider, enforce
one identity per provider for each Curiretas account, and expose safe account
management UI that marks the most recently used login provider as
`前回ログイン`.

## Implementation Instructions

1. Add an append-only migration for provider-aware OAuth attempts, the
   one-provider-per-account constraint, and the account's last login provider.
2. Refactor the Google-specific route orchestration behind a shared provider
   contract while preserving Google OIDC PKCE, nonce, and ID-token validation.
3. Implement Discord's authorization-code flow with `identify`, exact callback
   configuration, single-use state, a short provider timeout, and no persistent
   Discord tokens or email data.
4. Add authenticated same-origin provider linking and unlinking. Bind a link
   attempt to the initiating account, reject cross-account identity collisions,
   and reject removal of the only external identity.
5. Extend the session response and account UI with linked-provider state,
   available link actions, unlink actions, and a `前回ログイン` marker.
6. Update project-owned contracts and operator documentation, leaving Discord
   disabled until the owner registers a Discord application and supplies its
   secret through Cloudflare.
7. Add Workers-runtime and UI-facing contract tests, then run the complete plan
   validation set.

## Decisions

- The successful completion of an external provider login that creates a Curiretas session, excluding provider linking without login.
- last_login_provider means the provider identifier from the most recent successful external-provider login, or no value after that provider is unlinked.
- The uniqueness relation that permits at most one external identity for each Curiretas account and provider pair.
- An authenticated same-origin operation that starts provider authorization and binds the single-use callback state to the initiating Curiretas account.
- An authenticated same-origin deletion of one linked provider that is rejected when it would remove the account's only external identity.
- Store `last_login_provider` only after a successful provider login that
  creates Curiretas sessions. Linking alone must not change it.
- Clear `last_login_provider` if that provider is unlinked; do not present an
  older linked provider as the latest login.
- Enforce at most one external identity for each `(user_id, provider)` pair.
- Permit unlinking the recorded last-login provider when another identity
  remains, then clear the marker. Reject only removal of the account's sole
  external identity.
- Use Discord `identify` without `email`, `guilds`, `connections`, or bot
  permissions.
- Treat the referenced Qiita article as an implementation overview and the
  current Discord documentation as the protocol authority.
- Treat LINE Login as the next qualified no-fee candidate based on its current
  official documentation. Recheck provider terms when implementation starts.
- Exclude Sign in with Apple under the no-fee requirement. Do not qualify
  GitHub, Twitch, or Steam until current official terms establish the expected
  use as no-fee.
- Keep production registration, secret upload, migration, deployment, and
  browser OAuth confirmation outside this local implementation until the owner
  supplies the Discord application settings.

## Tasks

- [x] Add provider-aware account and OAuth persistence.
- [x] Implement the shared Google and Discord provider flow.
- [x] Implement authenticated provider link and unlink operations.
- [x] Add linked-provider management and the `前回ログイン` marker to the UI.
- [x] Update project contracts and Discord operator instructions.
- [x] Add focused tests and complete validation.

## Validation Notes

- `npm run verify` passed on 2026-08-08. Generated bindings were current,
  TypeScript and ESLint passed, all 16 Workers-runtime tests passed, migration
  `0003_multi_provider_identities.sql` was current in local D1, and the Vite
  build plus Wrangler deployment dry run succeeded.
- `python3 scripts/security-static-check.py`,
  `python3 scripts/lint-plan-docs.py`, `git diff --check`, and
  `python3 scripts/validate-changes.py --all` passed.
- `npx wrangler check startup --config wrangler.jsonc` passed with an 85.87 KiB
  bundle, 19.00 KiB gzip size, and 1.2 ms active local startup sample.
- Headless Chrome confirmed the authenticated provider list and
  `前回ログイン` marker at 1280 by 800 and 390 by 844 without horizontal
  overflow, runtime exceptions, or failed requests.
- Production Discord registration, secret upload, D1 migration, deployment,
  and real-provider browser verification were not performed. Discord remains
  disabled until the owner completes the documented credential steps.
