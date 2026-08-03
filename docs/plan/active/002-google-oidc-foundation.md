# Build the Google OIDC account foundation.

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
  - package.json
  - package-lock.json
  - wrangler.jsonc
  - wrangler.dev.jsonc
  - worker-configuration.d.ts
  - migrations/
  - src/
  - tests/
  - docs/agent/PROJECT_AUTHENTICATION.md
  - docs/agent/PROJECT_ENVIRONMENT.md
  - docs/agent/PROJECT_UI_DESIGN.md
  - docs/agent/external-services.yaml
  - docs/plan/plan.md
  - docs/plan/active/002-google-oidc-foundation.md
  - docs/plan/backlog/003-activate-google-login.md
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
  - Google authentication uses the OpenID Connect authorization-code flow with state, S256 PKCE, nonce, and an exact callback URI.
  - The provider identity key is the Google subject claim; provider tokens and email addresses are not persisted.
  - OAuth attempts and cross-host handoff codes are short-lived, hashed where exposed to browsers, allowlisted, and single-use.
  - Account-host and tool-host sessions use distinct audiences, host-only cookies, token hashes, revocation, and a 30-day non-sliding absolute lifetime.
  - Missing or disabled Google configuration fails closed while local development login remains loopback-only.
  - Workers-runtime tests cover success, rejection, replay, expiry, redirect allowlisting, session audience separation, and existing session behavior.
  - GitHub and Cloudflare resources may be created only through authenticated tooling; public Google login remains disabled until the owner supplies valid Google credentials.
acceptance_focus:
  - OAuth protocol security
  - cross-host session isolation
  - fail-closed deployment
checked_summary_ja: Google OIDCと安全な共通セッション引き渡しの基盤を構築する。

## Problem

The local account MVP has no real identity provider and its single session type
cannot safely bridge `accounts.curiretas.com` to tools under `curiretas.com`.
Google credentials are not yet available, so implementation and infrastructure
must remain deployable only in a fail-closed state.

## Goal

Implement and test the provider-neutral Google OIDC flow, session audiences,
and one-time cross-host handoff while preparing production infrastructure up to
the credential activation boundary.

## Implementation Instructions

1. Update the project-owned authentication and environment contracts with the
   accepted domain, scope, session, identity-linking, and token-retention rules.
2. Add an append-only D1 migration for OAuth attempts, handoff grants, and
   session audiences without rewriting the initial migration.
3. Implement Google OIDC through a maintained Web API-compatible library.
   Validate all untrusted provider responses and do not persist provider tokens.
4. Restrict return targets to project-owned relative paths, hash browser-facing
   secrets before storage, consume transient records atomically, and delete or
   reject expired records.
5. Keep Google login disabled unless every required production setting exists.
   Preserve the loopback-only development login for deterministic tests.
6. Extend the account page with an explicit Google-login state and retain
   anonymous access when Google login is unavailable.
7. Add Workers-runtime tests before creating external resources.
8. Create the approved public GitHub repository and production D1 only after
   local validation. Do not activate routes or deploy a partially configured
   public login without the Google Client Secret.

## Decisions

- Use Google OpenID Connect first; keep the provider contract compatible with a
  later explicit Discord linking flow.
- Use `accounts.curiretas.com` for account UI and provider callbacks, and reserve
  `curiretas.com/auth/*` for the tool-host session bridge.
- Use `openid profile`; do not request or store email in the initial release.
- Identify Google identities by `(provider, sub)` and never merge accounts by
  email address.
- Use separate `accounts` and `gakumastool` session audiences with host-only
  cookies; never use a parent-domain cookie.
- Use a 30-day absolute session lifetime with no sliding renewal and revoke only
  the current browser session in the initial release.
- Use one-time handoff codes instead of sharing the account-host cookie.
- Keep public applications anonymous by default and defer roles and approval
  authorization until authentication is stable.
- Create `rectaris/curiretas-account` as a public repository; keep all secrets
  in local ignored files or Cloudflare secret bindings.

## Tasks

- [ ] Update the durable authentication, environment, UI, and operator docs.
- [ ] Add the OIDC dependency, migration, configuration contract, and generated
      binding types.
- [ ] Implement OAuth attempts, Google callback validation, identity linking,
      audience-specific sessions, and one-time tool-host handoffs.
- [ ] Update the account UI for Google availability and authentication errors.
- [ ] Add and pass focused Workers-runtime and browser tests.
- [ ] Create permitted GitHub and Cloudflare resources and record the remaining
      Google Cloud activation steps in a backlog plan.
- [ ] Run all required validation and record the results.

## Validation Notes

Pending implementation.
