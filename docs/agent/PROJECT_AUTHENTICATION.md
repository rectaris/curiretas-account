# Project Authentication

This file defines the project-owned authentication and session boundary.

The per-entrypoint table of conditions, results, external calls, and data
writes for every Worker entrypoint is in `docs/worker-entrypoints.md`.

## Concrete Records

- An account record identifies one Curiretas user independently of any login provider.
- An external identity record links one provider subject to one account record.
- A session token is an opaque random value delivered only in an HttpOnly cookie.
- A session record stores the SHA-256 hash of that token, its account id,
  audience, session group id, lifetime, and revocation state.
- The development login is a deterministic local test entrypoint, not an identity provider and not a production fallback.
- An OAuth login attempt stores the provider, login or link purpose, a hash of
  the browser-visible state, provider-specific validation artifacts, an
  allowlisted return path or initiating account id, and a short absolute
  lifetime.
- A login handoff stores only a hash of a one-time browser-visible code and
  transfers an account id, allowlisted return path, and server-created session
  group id from the account host to the tool host.
- A Discord guild membership RPC credential contains only the allowlisted
  `gakumastool` session cookie name and its opaque value. It contains no
  caller-selected account or provider subject.
- A Discord guild membership result contains a bounded outcome, the Curiretas
  account id when a valid session established it, and validated Discord role
  ids only when the configured guild currently reports membership.

## Invariants

- Generate session tokens with Web Crypto and never with `Math.random()`.
- Store only session-token hashes in D1 and never log raw tokens or Cookie headers.
- Use prepared D1 statements for every value-bearing query.
- Set production session cookies with the `__Host-` prefix, `Secure`, `HttpOnly`, `SameSite=Lax`, and `Path=/`, without a `Domain` attribute.
- Require an exact same-origin `Origin` header on state-changing browser requests.
- Return `Cache-Control: no-store` on session, login, logout, and error responses.
- Deny the development login unless both the configured environment is `development` and the request hostname is loopback.
- Keep authentication failures generic; do not reveal account, provider, or session existence.
- Keep anonymous access as the default for current public applications.
- Use Google OpenID Connect with the authorization-code flow, S256 PKCE, state,
  nonce, and the exact `https://accounts.curiretas.com/auth/google/callback`
  redirect URI.
- Request only `openid profile`. Identify an external identity by the pair
  `(provider, subject)` and do not persist provider tokens or email addresses.
- Use Discord OAuth 2.0 with the authorization-code flow, state, the exact
  `https://accounts.curiretas.com/auth/discord/callback` redirect URI, and only
  the `identify` scope. Fetch the stable Discord user id from `/users/@me` and
  do not persist Discord access or refresh tokens.
- Never merge accounts by an email address. A future provider must be linked by
  an explicit authenticated operation.
- Permit at most one external identity for each account and provider. Reject a
  provider identity already linked to another account, and reject unlinking an
  account's only external identity.
- Record the provider from a successful session-creating external login as the
  account's last login provider. Linking alone does not change it, and unlinking
  that provider clears it.
- After a successful session-creating external login, store only that provider
  name in a one-year, host-only, HttpOnly, SameSite=Lax browser cookie. Retain
  this preference on logout, do not update it after linking or failed login,
  and ignore values outside the allowlisted external providers.
- Hash state and handoff codes before storage, consume both artifacts
  atomically, and reject expired or replayed artifacts.
- Allow post-login return paths only below `/gakumastool/`; do not accept an
  absolute or canonicalized alternative.
- Give `accounts.curiretas.com` and `curiretas.com` separate session audiences
  and separate host-only cookies. Do not set a parent-domain cookie.
- Give the account session, one-time handoff, and application session created by
  one successful login the same cryptographically random server-created session
  group id. Never accept or expose that id through browser input.
- A same-origin logout must derive the user and session group from the current
  unexpired and unrevoked token, then revoke only unrevoked sessions for that
  user and group. Never revoke every session for the user as an ordinary logout.
- Keep logout symmetric between the account and application audiences. Expire
  the local host-only cookie immediately, and expire the other host's stale
  cookie when its next session check observes the revoked session.
- Preserve the previous-login provider cookie during logout, and do not attempt
  to end the user's Google or Discord provider session.
- Use a 30-day, non-sliding absolute production lifetime.
- Keep migration-interval sessions without a group id compatible by revoking
  only the authenticated session. Existing rows receive distinct values so a
  migration never groups unrelated sessions.
- Keep each external provider disabled unless its enable flag, client id, exact
  callback URI, and platform secret are all present.
- Keep Discord guild membership lookup disabled unless its separate activation
  flag, one valid guild snowflake, and the distinct Bot token secret are all
  present and valid.
- Validate the `gakumastool` session audience before resolving the account's
  Discord external identity. Never accept an account id or Discord user id as
  RPC authorization input.
- Treat a missing Discord link and a current Discord `Unknown Member` 404 as
  separate negative results. Treat invalid configuration, other or malformed
  404 responses, oversized content,
  timeouts, 401, 403, 429, 5xx, and request errors as unavailable and return no
  positive membership evidence.
- Keep `/auth/session`, Discord OAuth scope `identify`, callback behavior, and
  provider-token disposal unchanged by guild membership lookup.
- Do not persist Discord guild membership or role snapshots.

## Data Ownership

- Only the account Worker may access the account D1 database.
- Application data remains in each application repository and references only the stable account id when integration is added.
- Application Workers validate Discord-backed authorization evidence through
  the named account-Worker Service Binding RPC rather than direct D1 access or
  public Worker-to-Worker HTTP.
- Consuming applications own the mapping from returned Discord role ids to
  application roles and must fail closed when the RPC returns unavailable.

## Confirmed Bot and Button Behavior

- The Discord Bot is installed in the production guild.
- Application button visibility changed according to Discord permissions in production.
- This observation supports the inference that Discord guild role retrieval and consuming-application permission evaluation are active in production.

## Deferred Decisions

- Account deletion, recovery, approval authorization, concurrent-session
  management, audit retention, and Discord role mutation require later approved
  plans.
- Legacy `github.io` and `workers.dev` hosts remain anonymous and must not receive cross-domain session synchronization.
