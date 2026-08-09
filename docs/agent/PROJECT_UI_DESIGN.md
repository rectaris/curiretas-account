# Project UI Design

## Product Frame

- The account page is a quiet trust surface, not a marketing page or administration dashboard.
- Use Japanese for user-facing labels and status text.
- Keep anonymous, loading, authenticated, and error states explicit.
- Keep public tools usable without login; do not imply that an account is required for ordinary viewing.

## Interaction

- Use native buttons and forms with visible keyboard focus.
- Announce session-state changes through an `aria-live` region.
- Never place tokens, provider subjects, internal user ids, or security diagnostics in visible UI.
- Show the development login only on loopback hosts.
- Respect reduced-motion preferences.
- Show each provider login or link action only when every required runtime
  setting exists. If every login provider is disabled, explain that public tools
  remain usable without an account.
- List linked providers without provider subjects, and disable removal when
  only one external identity remains.
- On the anonymous login screen, mark the provider most recently used for a
  successful external login in that browser as `前回ログイン`. Do not change the
  marker after linking, failed authorization, or logout.
- Report failed provider callbacks and links with generic retry messages and
  remove result markers from the address bar without exposing account or
  provider-identity details.

## Visual Validation

- Verify the account page at desktop and 390-pixel mobile widths.
- Fail visual acceptance on global horizontal overflow, clipped controls, unreadable status text, or missing focus indication.
- Browser validation must include console errors, failed requests, login, reload persistence, and logout.
