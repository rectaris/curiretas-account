# Project Authentication

This file defines the project-owned authentication and session boundary.

## Concrete Records

- An account record identifies one Curiretas user independently of any login provider.
- An external identity record links one provider subject to one account record.
- A session token is an opaque random value delivered only in an HttpOnly cookie.
- A session record stores the SHA-256 hash of that token, its account id, lifetime, and revocation state.
- The development login is a deterministic local test entrypoint, not an identity provider and not a production fallback.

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

## Data Ownership

- Only the account Worker may access the account D1 database.
- Application data remains in each application repository and references only the stable account id when integration is added.
- Application Workers must eventually validate sessions through a service binding rather than direct D1 access or public Worker-to-Worker HTTP.

## Deferred Decisions

- The first real OAuth provider requires owner selection.
- Production session duration, idle renewal, concurrent-session policy, account deletion, provider linking, recovery, roles, and audit retention require later approved plans.
- The public callback flow must use state, PKCE, an exact callback allowlist, and a one-time code before any production route is activated.
- Legacy `github.io` and `workers.dev` hosts remain anonymous and must not receive cross-domain session synchronization.
