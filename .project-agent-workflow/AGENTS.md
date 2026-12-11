# AGENTS.md

Agent entrypoint for `curiretas-account`.

## Purpose

Build and maintain shared Curiretas accounts, authentication sessions, and authorization contracts.

## Generated Profile

- Project name: `Curiretas Account`
- Primary language: `typescript`
- Human report mode: `agent_select_local`
- Shared human report mode: `disabled`
- Planning style: `active_backlog_checked`
- Local workflow modules: installed by default and activated by task routing
- Codex helper agents: installed by default
- Codex hooks mode: `install_templates`
- Plan lifecycle scripts: installed by default
- Change-aware validation: installed by default
- Static security checks: installed by default
- CI autofix mode: `disabled`
- SkillSpector mode: `disabled`
- Structure scanner: installed by default
- Generic Codex skills: installed by default
- Agent logging policy and local helper scripts: installed by default
- Automatic hook event capture: enabled only when Codex hooks mode is `enable_local_logging`
- Context compression helper: optional, Headroom-aware when available
- External access profile: `restricted`
- External service policy states: MCP=`disabled`, Linear=`disabled`, graph memory=`disabled`
- Delegate proactively without waiting for per-task user instruction only when a bounded helper can return independently useful output and expected context reduction, parallelism, or review value exceeds coordination cost; repository breadth alone is insufficient.
- Keep final ownership of interpretation, integration, validation acceptance, planning updates, commits, and completion reporting in the main session.
- Do not delegate short deterministic commands, direct user clarification, final policy judgment, authorization decisions, commit/release decisions, secret handling, external writes, destructive changes, or final reporting unless a separate explicit policy grants that authority.
- Final report must state whether helpers were used; if used, include each helper role, scope, and the main-session acceptance decision.

## Priority

1. Follow project-specific instructions in the root `AGENTS.md` before this generic managed file.
2. Use parent workspace rules only for cross-repository coordination, security, or Git policy.
3. Open `.project-agent-workflow/docs/agent/spec-index.yaml`.
4. Union the `required` docs from every matching route.
5. Before editing, read `default_reads`, the required-doc union, and each `conditional` doc whose condition matches the task or touched files.

## Prospective continuation-policy migration

- Follow Review-Finding Budgets in `.project-agent-workflow/docs/agent/SPEC_PLAN_WORKFLOW.md`. An explicit owner instruction retiring old repetition limits governs prospective development, including the first replacement-controller implementation. Fixed count and count-only exhaustion rules below remain historical verification rules, not new-operation ceilings under that instruction. Preserve old records, unknown consumption, unresolved findings, independent review, mandatory validation and actual scope, payment, permission and external-effect boundaries.

## Operating Rules

- Keep project-specific implementation rules in project-owned `docs/agent/PROJECT_*.md` files or other routed project specs.
- Record non-trivial work as an Issue, a pull request, and a completion record under `docs/work-log/`, following `.project-agent-workflow/docs/agent/SPEC_WORK_LOG.md`. Plans are pre-migration records.
- Keep Copier-managed workflow files updateable; put domain-specific details in separate specs.
- For mature repositories, follow `.project-agent-workflow/docs/agent/SPEC_COPIER_ADOPTION.md` before copying or updating template-managed files.
- Treat a Copier update as incomplete until project-owned product code, policy, configuration, plan history, and repository-specific validation remain intact and unresolved conflicts, rejection files, and unclassified tracked-file deletion are absent.
- Use `capability-delegate` for read-only; treat helper output as advisory.
- Open schema-2 member writes only through adapter `member-start`/`member-resume`/`member-ready`; follow SPEC_PLAN_WORKFLOW. Keep schema-1 unchanged.
- Perform every repository-changing task in one exact task-bound linked worktree, and report success only after that task's accepted commit is published to its exact source branch with the task worktree and its temporary local branch absent. Use `.project-agent-workflow/scripts/manage-plan-worktrees.py prepare` to create or resume the bound checkout for one task identity, `--direct-task <id>` for bounded work that has no plan identifier yet, and `.project-agent-workflow/scripts/manage-plan-worktrees.py publish` to finish. Authored plan bytes stay provisional until publication; plan implementation starts from the published active plan. Allocate plan identifiers under the lock every linked worktree shares. Governed surfaces refuse an outside write before its first repository effect, while read-only modes, a repository with no canonical `remote.origin.url`, and a repository that ships no guard stay outside enforcement. See `.project-agent-workflow/docs/agent/SPEC_PLAN_WORKFLOW.md` and `.project-agent-workflow/docs/agent/SPEC_GIT_RETIREMENT.md`.
- At task wrap-up, when this project's use of the template revealed a workaround, a contradiction, a repeated obstacle, or a concrete reusable improvement, prepare a local improvement draft through `.project-agent-workflow/scripts/template-feedback.py` under `.project-agent-workflow/docs/agent/SPEC_TEMPLATE_FEEDBACK.md` and the mode in `docs/agent/template-feedback.json`. A task with no such finding, and a project in `disabled` mode, prepare nothing. Review the exact evidence bytes before recording, keep unknown template revision and unresolved attribution explicit, and persist a record only through its own task binding after the product task permits it.
- Use Git for every coherent work unit.
- Preserve user changes you did not make.
- Prefer deterministic checks over prose-only rules.
- Use tmux for long-running, shared, or interactive commands when available; use normal command execution for short deterministic commands.
- Ask before high-impact or ambiguous changes.
- Treat `docs/plan/checked.md` and checked archives as lookup-only history; search metadata first when possible.
- Keep human-facing README files separate from agent-facing operational policy.
- Keep raw agent logs and large agent artifacts local under `.agent-logs/` and `.agent-artifacts/`; do not commit them.
- Treat external transcript logs as primary full-turn evidence when available, and repo-local hook event logs as best-effort corroborating evidence.
- Record missing transcript or hook sources explicitly in run manifests.
- Use run manifests, search, excerpts, and optional context compression before loading large raw logs.
- Read `AGENTS.md`, `docs/agent/`, validation policy, and security policy directly; do not route normative instructions through compression.
- When writing or editing Japanese prose, follow `.project-agent-workflow/docs/agent/SPEC_JAPANESE_TECH_WRITING.md`.
- For Japanese replies, Japanese file drafting or revision, and important Japanese long-form review, use `.agents/skills/natural-japanese/SKILL.md` after applying the governing project policy. The managed skill is optional operational guidance and never overrides facts, quotations, uncertainty, project terms, requested form, or document purpose.
- Run decision audit before creating or materially updating active plans when meaningful design, storage, validation, lifecycle, security, or artifact-boundary choices remain open; keep the full audit out of `docs/plan/active`.
- Admit a numbered plan only as implementation-start authorization. `.project-agent-workflow/scripts/create-plan.sh` and `.project-agent-workflow/scripts/promote-plan.sh --add-active` require `plan_purpose: implementation`, bounded non-placeholder `feasibility_evidence`, plan-local `completion_conditions`, and a `completion_witness_map` that binds each condition digest exactly once, in source order, to a command already declared in `focused_validation`, and `write_scope` must change at least one artifact outside plan-lifecycle records. A light Tier 1 plan under `.project-agent-workflow/docs/agent/SPEC_PLAN_WORKFLOW.md` is the one exception: it declares `plan_purpose: implementation`, `primary_invariant`, `write_scope`, exactly one acceptance item, and `focused_validation`, and omits `feasibility_evidence`, `completion_conditions`, `completion_witness_map`, and `validation_witness_map`. Ordinary lint keeps pre-policy active, backlog, checked, replanned, and shelved plans readable. Keep investigation, feasibility discovery, value evaluation, re-verification, stopping, candidate preservation, and execution-context reset outside numbered plans.
- Use repo-local generic Codex skills as auxiliary workflow guidance; keep project-specific values in `docs/agent/PROJECT_*.md`, other project-owned specs, and `docs/agent/external-services.yaml`.
- Use the `browser-ops` skill only when a task needs rendered browser behavior; a plain URL lookup stays outside that route.
- Use `.project-agent-workflow/scripts/run-sandboxed-plan-worker.py` for writable sequential-plan implementation; keep `.codex/agents/sequential_plan_worker.toml` read-only and apply only parent-admitted candidate patches. Every writable delegated plan must declare one nonblank `primary_invariant` and exact file paths in `write_scope`; directory prefixes, protected inputs, and validation-authority paths fail before worker start. `preservation_scope` records exact dirty product paths that restructuring must retain, but it never grants candidate generation, validation, apply, staging, or commit authority; reject any overlap with `write_scope`. Require a canonical network `remote.origin.url`; the runner supplies a freshly derived, repository- and plan-bound contract as read-only input for each attempt.
- Apply the parent-owned candidate and attempt gates in `.project-agent-workflow/docs/agent/SPEC_PLAN_WORKFLOW.md` Review-Finding Budgets. Require one bounded worker completion receipt for every attempt; keep worker claims advisory. Only the parent controls lifecycle, validation, apply, commit, archive and reporting.
- Route requests to inspect or remove local linked worktrees or their local branches through `.project-agent-workflow/docs/agent/SPEC_GIT_RETIREMENT.md` and the project-owned `docs/agent/git-retirement.yaml` configuration.
- Require a new or materially updated in-progress integration plan to declare `validation_witness_schema: 1` and map each acceptance item exactly once in `validation_witness_map`, bound by its SHA-256 digest to its earliest parent-owned static, focused, or authoritative witness. Keep a pre-schema project-owned integration plan readable during Copier updates only when its exact plan bytes and acceptance digests still match one successor in its existing versioned replan contract and the source archive remains `replanned`. Permit a static witness only for its named enforced predicate, reject missing coverage, a focused command labeled authoritative, and an authoritative-only witness without one bounded reason that a narrower safe preflight is unavailable; the map must never remove or weaken the authoritative `validation` suite. A light Tier 1 plan is never an integration plan: it declares no integration gates, and integration work follows the full admission contract, so this map stays required there.
- Before any Copier v1.4.5 before-update or after-update migration step, read the whole validation-witness migration guardian rule in `.project-agent-workflow/docs/agent/SPEC_ORCHESTRATION.md` and follow it there; no summary of it authorizes an update.
- After authoritative validation fails, record `diagnosis_required` before any repair classification. While it is active, permit only bounded parent-owned read-only reproduction and append-only diagnosis evidence; block worker, correction, validation, apply, completion, archive, and repair-plan operations until one `confirmed` diagnosis with an independent-review receipt binds the exact failed operation, observed exit status, and one affected invariant. Then transition only through the existing `repair_required` or `replan_required` classification; inconclusive or disputed evidence remains stopped.
- Record `repair_required` only for one independently repairable defect with bounded write and validation scope, unchanged source-plan scope and validation authority, unchanged invariant boundaries, unchanged source acceptance and safety conditions, unchanged external-effect authority, and no coupled independent invariants. Stop the affected execution run, keep the source plan `deferred`, create a separate bounded repair plan, and resume the source plan only through a fresh run after that repair is checked.
- Mark the active plan `replan_required` and stop execution when scope/spec/security boundaries drift, multiple independently validatable invariants remain coupled, authoritative validation reveals a change that requires reconstructing source-plan boundaries, methods, validation authority, or acceptance mapping, the candidate correction budget is exhausted without eligibility for the bounded same-plan continuation, or one parent-direct remediation round still leaves High or Medium findings and its continuation epoch is unavailable or exhausted. Reconstruct only plan boundaries, ordering, implementation methods, and validation methods; preserve user requirements, accepted safety conditions, and source acceptance items unless the user explicitly authorizes a requirement change. Never relabel requirement, authority, or security-boundary drift as an independent repair.
- Keep exhausted epochs, `descope_pending` and `replan_required` awaiting the owner; never create successors to reset review.
- A standing authorization given at plan start counts as the owner decision for each eligible same-plan continuation up to the fourth review. The owner's verbatim words in a plan's `standing_continuation_authorization` count as one; never infer it. Before review run `standing-authorization`, at stops `derive-authorization` and `verify-authorization`. `resolve-owner` and `owner-accept` require fresh owner records.
- For legacy ledgers without execution epochs, the historical condition “run-wide independent review budget is exhausted” retains its original stop semantics and gains no continuation path retroactively.
- Record `owner_continuation_authorization` in reconstruction specification and contract schema 4 as a bounded, non-placeholder quotation of the owner instruction to continue implementation through successors. Schema-1 through schema-3 contracts keep their exact historical shape and verify unchanged. Every newly created successor must satisfy the same numbered-plan admission contract, and a successor whose declared write scope is confined to plan-lifecycle records is refused before any repository write.
- Give a Tier 1 plan exactly one acceptance item, and admit a new one only with exactly that count. Because that single item cannot be partitioned, indivisible Tier 1 work takes no bounded descope: stop it for the owner with the requirement intact, keep its existing stopped or deferred state and evidence, and never split or drop the requirement, restart it as unstarted backlog work, or create a successor to obtain another execution budget.
- Shelve a plan only on an explicit owner instruction to stop pursuing it. Propose a shelving candidate with its evidence and wait; never move a plan to `docs/plan/shelved/` on your own judgment that the work looks unnecessary, and never shelve a plan merely to shorten the backlog. Name the instruction in `shelved_reason` so a later reader can tell an owner decision from an agent assumption.
- Treat a shelved plan as no longer required. A gate, predecessor reference, or ordering note naming a shelved plan does not block the dependent plan; never edit the gate to drop the reference, record the waiver and the skipped assurance in the dependent plan's Validation Notes before it starts, and treat the obligation as binding again if that plan returns to backlog or active.
- For high-risk or correction-capable work, follow all execution-ledger, registry, continuation and owner-resolution rules in `.project-agent-workflow/docs/agent/SPEC_PLAN_WORKFLOW.md`. Pass the parent-owned external ledger to every sandboxed runner operation. Never reopen a stopped ledger run.
- Bind reviews to the admitted patch, verified manifest, attempt, receipt and specifications under `.project-agent-workflow/docs/agent/SPEC_PLAN_WORKFLOW.md`. Enforce its preflight, clearing-review gates and cumulative four-review maximum; a third review is refused within every epoch. Edits and resumed sessions never reset budgets. Accept only the reviewed in-scope patch.
- Default to native review. Owner-selected new-genesis `delegated_cloud` review must follow all trust, source/mode binding, budget, non-guarantee and installation-bootstrap rules in `.project-agent-workflow/docs/agent/SPEC_PLAN_WORKFLOW.md`.
- Follow every parent-owned reviewer registry, one-use admission, locking, crash recovery and checkpoint/child binding rule in `.project-agent-workflow/docs/agent/SPEC_PLAN_WORKFLOW.md`.
- Session checkpoints are read only at schema 2 (schema 3 for delegated cloud). The schema-1 checkpoint migration command was retired after the parent-owned ledger inventory confirmed that no issued schema-1 checkpoint remains; never reinterpret an unrecognized checkpoint format.
- Route the writable runner from the plan's separate `implementation_risk` and `implementation_ambiguity` fields: GPT-5.6-Terra medium whenever neither is high, and refuse either high. GPT-5.3-Codex-Spark is retired and is never selected. Reserve Sol for independent review. Allow exactly one fresh isolated GPT-5.6-Luna max attempt only when the Codex CLI itself reports a bounded usage limit, rate limit, unavailable-model, or denied-model-access error; do not fall back for other failures.
- Before introducing a new domain or workflow label in design, investigation, remediation, causal-summary, or naming work, fix its concrete referent and preserve unresolved facts according to `.project-agent-workflow/docs/agent/SPEC_REFERENT_FIRST.md`; use the repo-local `define-referents-first` skill for the operational workflow. In chat naming work, show an unnamed referent and uncertainty stage before any candidate or controlled term.
- Before submitting a substantive progress update, proposal, explanation, blocking report, or final summary, follow `.project-agent-workflow/docs/agent/SPEC_USER_COMMUNICATION.md` and use the repo-local `write-for-reader` skill for its operational workflow.
- When creating or updating Codex skills, follow `.project-agent-workflow/docs/agent/SPEC_SKILL_AUTHORING.md`.

## CI Autofix Rules

- Codex must make minimal changes when repairing CI failures.
- Codex must not change unrelated behavior.
- Codex must not weaken tests to make CI pass.
- Codex must not delete failing tests unless the user explicitly requests it.
- Codex must not modify secrets, deployment credentials, or production settings.
- Codex must prefer fixing root causes over skipping checks.
- Codex must stop and report when the failure is due to missing secrets, external service outages, or environment-only issues.

## Reports

- State touched repositories.
- State link or public-path changes.
- Report validation run and commit status.
