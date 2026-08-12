# Project Environment

## Runtime

- Use Node.js 24 for local development and CI.
- Implement the public runtime as an ES module Cloudflare Worker.
- Use framework-free TypeScript and Vite for the initial account page.
- Use D1 through the `DB` binding; do not call the Cloudflare REST API from the Worker.
- Generate `Env` in `worker-configuration.d.ts` with `npm run types`; do not hand-write binding interfaces.

## Local Data

- The production D1 binding in `wrangler.jsonc` targets
  `curiretas-accounts-prod`. Local commands use `wrangler.dev.jsonc`, the
  `curiretas-accounts-local` placeholder binding, and Wrangler's isolated local
  storage.
- Migrations live in `migrations/` and are applied to local storage with
  `npm run db:migrate:local`.
- Session-group migrations must remain compatible with the previously deployed
  Worker so production D1 can be migrated before the new Worker receives
  traffic.
- `.wrangler/`, `.dev.vars*`, `.env*`, build outputs, dependencies, and coverage are untracked.
- Tests use an isolated D1 database and test-only Google and Discord secret
  values. Tests must not read an operator's real provider secrets from the
  process environment.
- Discord guild membership tests use a test-only guild id and Bot token plus an
  injected Discord fetch implementation. They must not contact Discord or read
  an operator's Bot token.

## Deployment Boundary

- `workers_dev` and preview URLs remain disabled.
- The production targets are the `accounts.curiretas.com` custom domain and the
  more-specific `curiretas.com/auth/*` route. Both routes are active on the
  production `curiretas-account` Worker.
- Production and development D1 databases must be distinct before remote deployment.
- OAuth secrets must use Cloudflare secrets and must never appear in config, logs, source, tests, or documentation.
- Do not deploy either public route until the exact Google redirect URI is
  registered, `GOOGLE_CLIENT_ID` is set, `GOOGLE_CLIENT_SECRET` exists in the
  Cloudflare secret store, remote migrations pass, and a route-boundary review
  confirms that the root Worker still owns all non-`/auth/*` paths.
- Keep `workers_dev` and preview URLs disabled so authentication is available
  only through approved public hosts.
- Google login remains limited to Google Cloud test users while the OAuth app's
  publishing status is Testing.
- Discord login is enabled after registering the exact production callback,
  setting the client id, uploading `DISCORD_CLIENT_SECRET`, and applying the
  production migration. The current deployment has passed automated account,
  redirect, and route-boundary checks but still requires the owner's real
  Discord authorization and post-login behavior check.
- Discord guild membership lookup is enabled by
  `DISCORD_GUILD_MEMBERSHIP_ENABLED=true`. `DISCORD_GUILD_ID` is the non-secret
  target guild setting, and `DISCORD_GUILD_BOT_TOKEN` is a required Cloudflare
  secret distinct from the OAuth `DISCORD_CLIENT_SECRET`.
- The Discord Bot is installed in the production guild.
- Application button visibility changed according to Discord permissions in production.
- This observation supports the inference that Discord guild role retrieval and consuming-application permission evaluation are active in production.
- Future changes to the selected guild, Bot credential, activation flag,
  consuming Worker's named Service Binding or role mapping, or related
  deployments require coordinated approval and production verification.
- Roll back membership authorization by setting
  `DISCORD_GUILD_MEMBERSHIP_ENABLED=false` and redeploying. No D1 cleanup is
  needed because the Worker does not persist guild membership or role data;
  revoke or replace the Bot credential separately when required.

## Validation

- `npm run verify` is the primary runtime validation command.
- Workers tests run in the Cloudflare Vitest integration with D1 migrations applied in isolated test storage.
- A production deployment requires a separate browser smoke test and route-boundary review.
