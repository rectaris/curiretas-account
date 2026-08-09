# Project Policy

This file is the project-owned extension point for repository-specific agent policy.

Record stable domain rules, important repository paths, project validation commands, and links to additional project-owned specifications here.

Copier creates this file when it is missing and does not overwrite it during later updates.

## Project Specification Routing

- Read `docs/agent/PROJECT_AUTHENTICATION.md` when accounts, external identities,
  sessions, cookies, OAuth, login, logout, authorization, account data access,
  or account-facing APIs are in scope.
- Read `docs/agent/PROJECT_ENVIRONMENT.md` when build, runtime, hosting, generated
  files, deployment, or data flow is in scope.
- Read `docs/agent/PROJECT_UI_DESIGN.md` when visible UI, copy, accessibility, or
  interaction behavior is in scope.
- Treat `docs/agent/external-services.yaml` as the project-owned external-service
  policy. Its disabled state does not authorize external reads or writes.

## Repository Validation

- Use `npm run verify` as the primary product validation command.
- Add the routed managed workflow checks selected by
  `.project-agent-workflow/scripts/validate-changes.py` when workflow files or
  project policy change.
