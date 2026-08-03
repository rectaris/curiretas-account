# Project Authentication

This file defines the project-owned authentication and session boundary.

## Concrete Records

- An account record identifies one Curiretas user independently of any login provider.
- An external identity record links one provider subject to one account record.
- A session token is an opaque random value delivered only in an HttpOnly cookie.
- A session record stores the SHA-256 hash of that token, its account id, lifetime, and revocation state.
- The development login is a deterministic local test entrypoint, not an identity provider and not a production fallback.
- An OAuth login attempt stores a hash of the browser-visible state, a PKCE
  verifier, a nonce, an allowlisted return path, and a short absolute lifetime.
- A login handoff stores only a hash of a one-time browser-visible code and
  transfers an account id from the account host to the tool host.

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
- Never merge accounts by an email address. A future provider must be linked by
  an explicit authenticated operation.
- Hash state and handoff codes before storage, consume both artifacts
  atomically, and reject expired or replayed artifacts.
- Allow post-login return paths only below `/gakumastool/`; do not accept an
  absolute or canonicalized alternative.
- Give `accounts.curiretas.com` and `curiretas.com` separate session audiences
  and separate host-only cookies. Do not set a parent-domain cookie.
- Use a 30-day, non-sliding absolute production lifetime. Initial logout revokes
  only the current audience-specific browser session.
- Keep Google login disabled unless the enable flag, client id, and platform
  secret are all present.

## Data Ownership

- Only the account Worker may access the account D1 database.
- Application data remains in each application repository and references only the stable account id when integration is added.
- Application Workers must eventually validate sessions through a service binding rather than direct D1 access or public Worker-to-Worker HTTP.

## Deferred Decisions

- Discord provider linking, account deletion, recovery, roles, approval
  authorization, concurrent-session management, and audit retention require
  later approved plans.
- Application Workers will require an internal service-binding contract before
  they enforce authentication or authorization.
- Legacy `github.io` and `workers.dev` hosts remain anonymous and must not receive cross-domain session synchronization.
