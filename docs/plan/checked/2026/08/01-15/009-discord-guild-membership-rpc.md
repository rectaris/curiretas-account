# Expose Discord guild membership evidence through a private Worker RPC.

status: checked
task_types:
  - planning_docs
  - product_logic
  - environment_data_flow
  - security
  - japanese_prose
review_class: C
human_design_required: yes
human_approval_status: approved
write_scope:
  - README.md
  - wrangler.jsonc
  - wrangler.dev.jsonc
  - worker-configuration.d.ts
  - src/worker/config.ts
  - src/worker/database.ts
  - src/worker/discord-guild-membership.ts
  - src/worker/index.ts
  - src/worker/session.ts
  - tests/discord-guild-membership.test.ts
  - vitest.config.ts
  - docs/agent/PROJECT_AUTHENTICATION.md
  - docs/agent/PROJECT_ENVIRONMENT.md
  - docs/plan/plan.md
  - docs/plan/active/009-discord-guild-membership-rpc.md
context_files:
  - migrations/0001_accounts.sql
required_specs:
  - docs/agent/PROJECT_POLICY.md
  - .project-agent-workflow/docs/agent/SPEC_VALIDATION.md
  - .project-agent-workflow/docs/agent/SPEC_GIT_WORKFLOW.md
  - .project-agent-workflow/docs/agent/SPEC_FILE_MANAGEMENT.md
  - .project-agent-workflow/docs/agent/SPEC_USER_COMMUNICATION.md
  - .project-agent-workflow/docs/agent/SPEC_HUMAN_REPORTING.md
  - .project-agent-workflow/docs/agent/SPEC_DEVELOPMENT_FLOW.md
  - .project-agent-workflow/docs/agent/SPEC_PLAN_WORKFLOW.md
  - .project-agent-workflow/docs/agent/SPEC_DECISION_AUDIT.md
  - .project-agent-workflow/docs/agent/SPEC_ENVIRONMENT.md
  - docs/agent/PROJECT_ENVIRONMENT.md
  - .project-agent-workflow/docs/agent/SPEC_SECURITY.md
  - .project-agent-workflow/docs/agent/SPEC_EXTERNAL_SERVICES.md
  - .project-agent-workflow/docs/agent/SPEC_JAPANESE_TECH_WRITING.md
  - docs/agent/PROJECT_AUTHENTICATION.md
validation:
  - npm run verify
  - python3 .project-agent-workflow/scripts/security-static-check.py --changed
  - python3 .project-agent-workflow/scripts/lint-plan-docs.py
  - git diff --check
acceptance:
  - A named Service Binding RPC validates the current `gakumastool` session and derives the Curiretas account id without accepting a caller-selected account id.
  - The RPC resolves only that account's linked Discord provider subject and queries the configured guild's current member record with a Bot credential held by the account Worker.
  - The bounded response distinguishes an anonymous or invalid session, no linked Discord identity, no membership in the configured guild, current Discord role ids, and provider unavailability.
  - The RPC response excludes the Discord user id, Cookie header, session token, Bot token, OAuth tokens, display name, and unrelated account fields.
  - Discord timeouts, malformed or oversized responses, authentication and permission failures, rate limits, and server failures return no positive membership evidence.
  - The public `/auth/session`, OAuth scopes, callback routes, login behavior, account UI, and existing public route ownership remain unchanged.
  - Discord membership and role snapshots are not persisted, and no account D1 migration is introduced.
  - Tests cover session validation, identity resolution, Discord member and role parsing, every non-member or unavailable branch, bounded input and output, and secret-safe logging.
  - Documentation records the non-secret configuration names, the distinct Bot secret binding name, the disabled-by-default activation gate, and the separate operator steps required before production activation.
  - Local validation can pass with test-only credentials and without contacting Discord or reading operator secrets.
acceptance_focus:
  - private identity-safe RPC contract
  - fail-closed Discord lookup
  - unchanged public authentication behavior
checked_summary_ja: Discordサーバーの所属ロールを非公開RPCでアプリWorkerへ提供する。

## Problem

The account D1 already links a Curiretas account to a stable Discord user id,
but application Workers receive only the Curiretas account id from the public
session response. The timeline Worker therefore cannot look up a Discord guild
member without either duplicating identity data or expanding the account
service boundary. Discord guild and role integration is explicitly deferred by
the current authentication policy.

## Goal

Add a private account-Worker capability that derives the current account from
the existing tool session, resolves its linked Discord identity, and returns
current membership evidence for one configured Discord guild. Keep application
role mapping in the consuming repository and preserve every public login and
session contract.

## Contract Definitions

- The allowlisted tool-session cookie name and value selected by the timeline Worker and validated against the gakumastool session audience by the account Worker.
- The external_identities row with provider discord whose user_id equals the active Curiretas account derived from the tool session.
- The bounded and validated Discord Get Guild Member response for the configured guild id and linked Discord provider subject.
- resolveDiscordGuildMembership means the private Service Binding RPC operation that derives the active Curiretas account from a tool-session credential and returns current membership evidence for the configured Discord guild.
- A bounded discriminated response separating invalid or absent sessions, absent Discord links, absence from the configured guild, current role ids, and unavailable or rate-limited Discord service.
- A distinct Discord Bot token stored as a required Cloudflare Worker secret and represented in source only by its binding name.
- Each RPC authorization lookup obtains current membership from Discord and stores no durable guild-role snapshot; Discord failure produces an unavailable outcome instead of retained external authorization.

## Implementation Instructions

1. Add disabled-by-default runtime configuration for the target guild and a
   distinct Discord Bot secret. Reject enabled configurations unless the guild
   id and Bot secret are present and syntactically valid. Keep real values out
   of source, tests, documentation, and logs.
2. Add a prepared D1 lookup from the active Curiretas account id to its Discord
   `provider_subject`. Do not expose direct account-D1 access to application
   Workers and do not add a migration.
3. Implement a framework-free Discord REST client for `Get Guild Member` using
   the configured guild and linked Discord user id. Apply a short timeout,
   bounded JSON reading, content-type and snowflake validation, and explicit
   handling for member absence, rate limiting, permission or authentication
   failure, malformed responses, and provider failure. Do not retry within the
   authorization request.
4. Export a named `WorkerEntrypoint` RPC method named
   `resolveDiscordGuildMembership`. Accept only the allowlisted tool-session
   cookie pair already selected by the caller, validate the `gakumastool`
   audience with existing session rules, and derive the account id server-side.
5. Return a bounded discriminated result containing only the stable Curiretas
   account id, a concrete membership outcome, and validated Discord role ids
   when current membership is confirmed. Normalize all Discord infrastructure
   failures to an unavailable outcome and never manufacture positive evidence.
6. Preserve the default fetch handler and its public routes. Keep `/auth/session`
   free of Discord membership data, retain Discord OAuth `identify`, and
   continue discarding OAuth access and refresh tokens.
7. Add Workers-runtime tests with injected Discord fetch behavior and test-only
   bindings. Prove that invalid sessions cause no Discord request, caller input
   cannot select another account, all failure branches fail closed, and logs do
   not contain credentials or external identifiers.
8. Update project-owned authentication and environment policy plus the Japanese
   README with the internal contract, ownership boundary, configuration names,
   operator activation sequence, and rollback behavior. Regenerate Worker types
   from Wrangler configuration.

## Decisions

- Keep Discord identity resolution and Discord API access in the account Worker,
  which is the sole owner of the account D1.
- Use a named Service Binding RPC entrypoint rather than a new public URL or an
  expansion of `/auth/session`.
- Derive the account from the current tool-session credential. Never accept an
  account id as authorization input.
- Return current Discord guild role ids and let the consuming application own
  its mapping to `contributor`, `reviewer`, or other application roles.
- Preserve the existing Discord OAuth consent and token-retention boundary. Use
  a separate Bot token stored only as a Cloudflare Worker secret.
- Perform a current Discord lookup for each RPC authorization request in the
  first implementation. Do not persist membership or role snapshots; add a
  bounded cache only in a later approved plan backed by measured need.
- Treat absent links and absent guild membership as distinct negative outcomes.
  Treat configuration errors, timeouts, 401, 403, 429, 5xx, invalid content,
  and unexpected exceptions as unavailable and return no positive evidence.
- Keep production activation outside this plan. Bot installation, the real
  guild id, secret upload, enabling the feature, timeline-side role mapping,
  deployment, and production verification require explicit follow-up approval.

## Out Of Scope

- Mapping Discord role ids to timeline application roles.
- Granting or revoking roles inside Discord.
- Persisting Discord access tokens, refresh tokens, guild membership, or role
  snapshots.
- Changing account-page UI, OAuth consent, public URLs, or the public session
  response.
- Installing the Bot, registering production values or secrets, deploying a
  Worker, or changing the timeline repository.

## Tasks

- [x] Add fail-closed guild-membership configuration and generated binding types.
- [x] Add the linked Discord identity lookup and bounded Discord member client.
- [x] Add the private `resolveDiscordGuildMembership` RPC entrypoint.
- [x] Cover authentication, membership, provider failure, and privacy boundaries with Workers-runtime tests.
- [x] Update authentication, environment, and operator documentation.
- [x] Run the complete local validation set and record results.

## Validation Notes

- 2026-08-11: `npm run verify` passed, including generated-type checks,
  TypeScript, ESLint, 43 Workers-runtime tests, local D1 migration validation,
  Vite builds, and the Wrangler deployment dry-run.
- 2026-08-11:
  `python3 .project-agent-workflow/scripts/security-static-check.py --changed`
  passed.
- 2026-08-11: `python3 .project-agent-workflow/scripts/lint-plan-docs.py`
  and `git diff --check` passed.
- Production Bot installation, guild selection, secret upload, activation,
  consuming-Worker configuration, deployment, and production verification were
  intentionally not performed and remain separate explicitly approved work.
- The membership activation gate remains false, and this implementation adds
  no D1 migration or persisted Discord membership data.
