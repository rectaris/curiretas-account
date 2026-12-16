# External Services

External services are optional.
Generated policy lives in:

```text
docs/agent/external-services.yaml
```

The generated policy uses the restricted schema version 1 profile.
Generated states are MCP=`disabled`, Linear=`disabled`, graph memory=`disabled`, and Browser Run=`disabled`.

## Common Invariants

- Read `docs/agent/external-services.yaml` before every external provider read or write.
- The provider-call execution context is the provider, command execution boundary, and credential source used for one exact external call.
- Provider availability and authentication do not authorize an operation by themselves.
- Configuration and authentication evidence must come from the provider-call execution context that will make the call; changing the provider, authenticated account, credential source, or command boundary requires a new non-mutating preflight and fresh authorization.
- Under version 1, the current user request or a documented lifecycle command must require the exact provider operation; under version 2, the current user request itself must require it.
- Keep credentials in environment variables or platform secret stores, never in repository files or provider payloads.
- Never persist secret material or expose write credentials to untrusted code.
- Local repository files, tests, validation output, and Git history remain the implementation source of truth unless a project-specific spec says otherwise.
- Use the configured fallback when a provider is unavailable, and report it only when it changes scope, confidence, validation, or completion.
- Deny an external operation when the applicable policy check is missing, ambiguous, stale, or mismatched.
- Keep host approval to execute outside a sandbox separate from project authorization for the exact provider operation, target, and effect. A saved command-prefix approval does not authorize an external write.
- Keep host-specific sandbox and credential-store configuration out of policy files and generated documentation.

## Schema Version 1

Version 1 is the restricted profile and remains valid for existing projects.

Each service record defines:

- `state`
- `connection`
- `authentication`
- `credential_reference`
- `allowed_reads`
- `allowed_writes`
- `write_authorization_rule`
- `dry_run_or_local_validation`
- `unavailable_fallback`

`authentication` is `none`, `environment`, or `platform`.

- `none` requires an empty `credential_reference`.
- `environment` requires `credential_reference` to name a non-empty environment variable.
- `platform` requires `credential_reference` to use `binding:`, `secret:`, or `vault:` followed by a non-secret platform identifier.

`credential_reference` never contains credential material.

Version 1 states mean:

- `disabled`: policy exists, but service reads and writes are not authorized.
- `documented`: setup guidance exists, but service reads and writes are not authorized.
- `configured_read_only`: connection and authentication pass, and only operations in `allowed_reads` are authorized.
- `configured_write_capable`: read requirements pass, and writes additionally require an operation in `allowed_writes`, an exact `write_authorization_rule` match, successful local validation, and current user authorization for the exact target and effect.

## Schema Version 2

Version 2 uses `access_profile: task_scoped_default_allow`.

- `provider_requirement: runtime_configured` requires the intended provider-call execution context to confirm that the requested provider is configured and authenticated.
- `task_scope_rule: current_user_request` requires the current request to authorize the exact provider, operation, target, and effect.
- Reads that satisfy both requirements, declare their exact target, and have the `ordinary` effect classification are authorized without `allowed_reads`.
- Ordinary writes that satisfy both requirements are authorized without `allowed_writes`.
- `confirmation_required_effects` require exact current-user confirmation for the same target and effect in addition to task relevance.
- `denied_effects` are rejected before a provider call and cannot be overridden by confirmation.
- Classify every applicable effect before the call. Any denied effect takes precedence, and `ordinary` applies only when no denied effect applies.
- `unclassified_write_effect: require_confirmation` requires exact confirmation when the caller cannot classify a write effect.
- `unavailable_fallback` supplies the default local continuation; a service entry may provide a narrower fallback.

The generated confirmation-required effects are remote deletion, public communication, financial commitment, production change, and access-control change.

The generated denied effects are credential-material transfer, secret persistence, and exposing write credentials to untrusted code.

For version 2, run:

```text
python3 .project-agent-workflow/scripts/check-external-service-policy.py authorize <service> read <operation> --provider-configured --task-authorized --target <target> --effect ordinary
python3 .project-agent-workflow/scripts/check-external-service-policy.py authorize <service> write <operation> --provider-configured --task-authorized --target <target> --effect ordinary
```

Repeat `--effect` when more than one effect applies.
For a confirmation-required or unclassified write, also pass `--confirmed-target <target>` and repeat `--confirmed-effect <effect>` for the same complete effect set as the proposed write.

The command verifies consistency of the declared facts.
The agent must establish provider configuration, task relevance, effect classification, and exact confirmation from the active environment and current user request before passing those flags.

Check whether the exact selected credential source is locally available without reading credential material; diagnostics may expose only its credential-source class.
When a provider identity preflight contacts the provider, treat it as a separate exact external read.
Before that read, establish project authorization for its exact provider, operation, target, payload, current-task relevance, and `ordinary` effect without asserting that authentication already succeeded.
Obtain host execution approval separately when the selected command boundary requires it; this approval grants no provider operation, target, payload, or effect.
For schema version 1, the identity read must pass the normal configured-state and `allowed_reads` checks.
For schema version 2, do not use the normal `authorize` command for the identity read that establishes authentication because its `--provider-configured` premise would be circular.
Evaluate only that non-mutating read directly against the unchanged policy: the current request must require its exact tuple, `ordinary` must be its only effect, and no denied effect may apply.
This prerequisite is not `runtime_configured`, creates no reusable authorization state, and never authorizes a write or the intended call.
After the read succeeds, bind its process-local or otherwise ephemeral evidence to the exact provider, account, command boundary, and credential source, then run the normal fresh authorization for the intended call.
If a local check of the exact credential source fails only in the current sandbox while the user reports a valid login elsewhere, one project-authorized non-mutating provider read may run through the intended provider-call execution context after separately obtaining any required host execution approval and before requesting reauthentication.
If that check is unavailable or inconclusive, fail closed and report the exact missing provider, credential source, or command capability.
Distinguish process-local credential-source unavailability, an authenticated provider account's permission denial, and the absence of a configured backend.
Do not reuse authentication evidence between connectors, command-line providers, or browser sessions.

## Service Rules

### MCP

- Classify the exact MCP call as a read or write before invoking it.
- Send only context required for the current task.
- Under version 1, require the exact service record and allowlisted operation.
- Under version 2, a runtime-configured MCP provider may use the task-scoped default after the common invariants pass.

### Linear Sync

- Treat Linear as a human-facing planning surface; local plan files remain the execution manifest and fallback.
- `.project-agent-workflow/scripts/sync-plan-to-linear.sh <plan> --dry-run` renders a local draft without external reads or writes.
- A provider authorization profile does not install a Linear adapter or supply workspace, team, project, status, or label identifiers.
- The generic template script still fails closed until a project-specific Linear adapter is installed.
- Preserve human-authored text outside managed regions and use deterministic source markers to prevent duplicates.

### Graph Memory

- Treat graph memory as auxiliary to repository files, tests, validation output, and Git history.
- Do not store credentials, private configuration, raw personal data, generated dependency artifacts, build artifacts, temporary task logs, or speculative conclusions.
- Record important implementation decisions in repository files even when graph memory is also updated.

### Browser Run

- `browser_run` identifies Cloudflare Browser Run as one service; Kitesurf and Chromium are engine choices behind that service.
- A Chromium provider outside Browser Run is a separate provider and must independently pass the applicable version 1 or version 2 policy gate.
- Use browser automation only for rendered-page state, browser-produced artifacts, DOM inspection, or browser interaction; use ordinary HTTP retrieval for a plain URL lookup.
- Classify form submission, publication, purchase, upload, and account mutation as writes before selecting a backend.
- Under version 2, public communication and financial commitment require exact confirmation, while any write whose effect remains unclassified also requires exact confirmation.

### OpenCode Go Inference

- `opencode_go` covers delegated inference through the OpenCode Go plan at `https://opencode.ai/inference/go/openai/v1/chat/completions`; its only operation is `inference.chat_completions`, its only access class is `read`, and its only admissible effect is `ordinary`.
- The plan credential is a denied payload: never place it in a prompt, delegated task description, sandbox environment, repository file, plan, log, or provider payload.
- Route every call through `.project-agent-workflow/scripts/opencode_go_transport.py`, which keeps the credential in the parent process, serves a mounted Unix-domain socket, attaches the credential itself, and exposes only a loopback address and a placeholder key to the delegated process.
- The parent relay may establish its upstream connection through the egress proxy named by the parent process's own `https_proxy` (or `HTTPS_PROXY`) environment, using an HTTP CONNECT tunnel to the same fixed destination; the proxy setting names no destination, an unreadable proxy value refuses the start instead of falling back to a direct connection, and no proxy setting or proxy userinfo reaches the delegated process.
- The transport refuses another destination, discards downstream authentication headers, refuses routing and forwarding headers, and rejects a request body that names a destination, credential, provider, or protocol.
- Authorize each relayed request separately against the exact upstream URL and the exact requested model; a different model is a different target, and a failed or erroring authorization denies the request.
- The fixed destination follows the [Console Harnesses documentation](https://opencode.ai/v2/docs/console/harnesses/); no other Go or pay-as-you-go route is a fallback.
- The URL alone does not establish subscription entitlement, remaining quota, Extra Usage settings, or data terms. Establish the task's required facts in the actual provider-call context before inference.
- A changed upstream URL requires fresh preflight and authorization; approval for another URL or model does not carry over.

## Integration Checklist

1. Read `docs/agent/external-services.yaml` and run `python3 .project-agent-workflow/scripts/check-external-service-policy.py check`.
2. Identify the schema version before applying its authorization rules.
3. Select the provider-call execution context and check whether its exact credential source is locally available without reading credential material; expose only the source class in diagnostics.
4. Classify the proposed provider call as a read or write and identify its exact target and effect.
5. If an identity preflight contacts the provider, establish its exact project authorization without an authenticated-result premise, independently obtain any required host execution approval, then run it through the intended provider-call execution context. Under version 2, do not use the normal `authorize` command for this authentication-establishing read.
6. Under version 1, confirm the current user request or documented lifecycle command requires the intended call; under version 2, confirm the current user request itself requires it.
7. Apply the version 1 allowlist and write rule, or the version 2 task-scoped default and effect boundaries to the intended call.
8. Run a fresh matching `authorize` command immediately before the intended provider call.
9. Keep retries non-mutating until the provider-call execution context is selected; after an uncertain write, read exact remote state before retrying when supported and skip an already-applied write.
10. Re-run preflight and authorization when the provider, account, credential source, command boundary, operation, target, effect, payload, or user request changes, and use the configured fallback if the provider is unavailable.

Diagnostics may report only sanitized provider availability, safely exposed account identity, credential-source class, command-boundary class, and error classification; they must not expose the exact credential-source binding.
Never read, print, persist, log, fixture, or send token values or credential material.

## Local Configuration And Migration

`docs/agent/external-services.yaml` is project-owned after generation.

Copier update must preserve an existing version 1 policy byte-for-byte and must not expand its permissions.
Copier update must also preserve an existing project-owned version 2 policy byte-for-byte.

To adopt version 2 in an existing project, review the project-specific providers and protected data classes, then replace the policy explicitly and validate representative reads, ordinary writes, confirmation-required writes, denied effects, and unavailable-provider fallbacks.

Keep a stronger project-specific external-service policy in a separate spec and reference it from this file or `SPEC_COPIER_ADOPTION.md`.
