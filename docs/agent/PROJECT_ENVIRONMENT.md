# Project Environment

## Runtime

- Use Node.js 24 for local development and CI.
- Implement the public runtime as an ES module Cloudflare Worker.
- Use framework-free TypeScript and Vite for the initial account page.
- Use D1 through the `DB` binding; do not call the Cloudflare REST API from the Worker.
- Generate `Env` in `worker-configuration.d.ts` with `npm run types`; do not hand-write binding interfaces.

## Local Data

- The local D1 database name is `curiretas-accounts-local`.
- Migrations live in `migrations/` and are applied with `npm run db:migrate:local`.
- `.wrangler/`, `.dev.vars*`, `.env*`, build outputs, dependencies, and coverage are untracked.
- The all-zero D1 id in `wrangler.jsonc` is a non-secret local placeholder and must be replaced only as part of an approved remote-resource plan.

## Deployment Boundary

- `workers_dev` and preview URLs remain disabled.
- No route is configured in the local MVP.
- Future public targets are `accounts.curiretas.com/*` and `curiretas.com/auth/*`, but activating either route requires a separate approved plan.
- Production and development D1 databases must be distinct before remote deployment.
- OAuth secrets must use Cloudflare secrets and must never appear in config, logs, source, tests, or documentation.

## Validation

- `npm run verify` is the primary runtime validation command.
- Workers tests run in the Cloudflare Vitest integration with D1 migrations applied in isolated test storage.
- A production deployment requires a separate browser smoke test and route-boundary review.
