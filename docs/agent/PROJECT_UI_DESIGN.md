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

## Visual Validation

- Verify the account page at desktop and 390-pixel mobile widths.
- Fail visual acceptance on global horizontal overflow, clipped controls, unreadable status text, or missing focus indication.
- Browser validation must include console errors, failed requests, login, reload persistence, and logout.
