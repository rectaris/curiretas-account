# Implementation Preflight

Read this reference at startup or resume, and when a task is about to move from
deciding to doing: before reopening a settled choice, before writing long plan
prose, after a formal validation failure, or before broad integration when a
material tool or current-system assumption is uncertain.

Project policy is normative. `.project-agent-workflow/docs/agent/SPEC_DECISION_AUDIT.md`,
`.project-agent-workflow/docs/agent/SPEC_PLAN_WORKFLOW.md`, and `.project-agent-workflow/docs/agent/SPEC_SECURITY.md` decide
every question this reference touches. This reference adds no authority: it
grants no independent diagnosis, no independent repair, no numbered
investigation plan, no parallel execution, and no external write.

## Startup And Resume From Maintained State

Read the `current_work` route in `.project-agent-workflow/docs/agent/spec-index.yaml`, its normative
specifications and the project-owned `docs/agent/delegation-policy.json`.
Select the current operation from maintained evidence and the current owner
request, not a remembered conversation, candidate or saved skill default.

Use the existing startup/resume/PostCompact advisory when it supplies the
complete verified view needed for this operation. If it is absent, omits needed
details or marks optional details as truncated, run
`python3 .project-agent-workflow/scripts/plan-execution-state.py current-work` from the reported
repository root. Do not repeat a complete unchanged view merely to fill a
checklist. The existing CLI owns retrieval, source/lineage checks and standard
display; add no second summary, state ledger, locator or mandatory model call.

Read the projection's `authority`, `policy`, `acceptance`, `write_scope`,
`remaining_tasks`, `retained_obligations`, `current_work`, `review_evidence`,
`observed_consumption`, `unknown_historical_consumption` and `next_action`.
Keep critical holds, failed commands, unresolved findings, pending or unknown
effects and unknown history visible. This is an advisory projection, not an
execution-state record: its `schema_version` grants no authority and does not
select an execution mode. Use the existing readers rather than imposing an
execution format on this view.

Follow maintained original plan, archive, manifest, transcript and hook
references only as needed for the proposed operation. Existing readers verify
accepted handoffs, reconstructed ancestry and relocated evidence across managed
worktrees; do not copy their logs into a new checkout or substitute a manually
written conversation summary. Read normative policy directly, never through a
compressed historical summary. A next published pending plan may restore its
requirements without having an initialized execution; the previous accepted
plan remains retained history. If no next plan is admitted, select the next
authorized requirement through normal checked authoring rather than reopening
the completed plan or inventing requirements from the pointer.

An empty view restores no authority. A nonzero exit, stale or contradictory
source, unavailable original, unadopted controller or reported hold is not a
successful restoration and must not be replaced by candidate control, guessed
state, a legacy fallback or inferred approval. Preserve the refusal and use the
existing bounded read-only diagnosis; stop effects that depend on the missing
proof without labeling every retrieval problem a need for new owner approval.
The advisory's `continue: true` and `authority: advisory_only` do not authorize
implementation, continuation, review acceptance, publication or external effects.
Each existing effect-facing gate rechecks the current source, policy, ownership
and permitted operation independently.

For adopted `necessity-1` with `execution_mode: parent_direct`, use the existing
serial parent-direct path in `SPEC_PLAN_WORKFLOW.md`. Observed counts and old
stops stay historical evidence, not prospective count ceilings or unused
authority. Historical worker/count/epoch instructions apply only to an execution
whose verified original governing policy requires them, never because current
restoration refused. Reuse unchanged approved requirements, safety conditions
and external-effect authority; session, skill, plan-name or routine checkpoint
changes alone do not reopen them. Actual changed conditions and separately
reserved owner decisions still follow their existing gates.

## Accepted Decision Reuse

Identify the requested outcome first, then the evidence that a decision is
already accepted. Accepted evidence is a checked plan record, the `## Decisions`
section of the authorized active plan, or an explicit owner instruction.

Use `.project-agent-workflow/docs/agent/SPEC_PLAN_WORKFLOW.md` section `Owner-approved development boundaries`.

This skill adds no separate owner-return list.
Resolve the original approval, current task baseline and actual proposed
operation before deciding whether that definition calls for its responsible
owner. A source digest or assertion of unchanged conditions proves neither
identity nor semantic equivalence. A session, task name, routine checkpoint,
skill invocation or code version alone does not expire an applicable approval.

If the evidence is insufficient, preserve the unresolved fact and use permitted
bounded investigation. Do not assume authority, treat an unknown cost as zero,
or turn every missing fact into an owner decision. If a changed condition
needs a choice, name it and the precise baseline change; an actual prohibition
or refusal instead stops the affected operation under its existing gate.

Delegated judgment about necessary files or methods is not write permission.
Use the supported checked plan revision and execution transition first, with
the same requirements, acceptance, safety, validation and external authority.
Keep each old stop, candidate, failure and finding. An already authorized
fresh run after an accepted repair uses its installed admission; do not reopen
the stopped run or ask again solely because its history exists.

A development-procedure request authorizes only the work it actually covers,
not an unrelated product feature or the candidate's own acceptance or adoption.
Keep normal implementation admission and every separately reserved decision.

## Local Completion And GitHub Targets

Before implementation, resolve local completion versus GitHub reflection from
the actual request and policy, and record it in the existing plan decisions.
Use `GitHub publication prerequisites` in the routed orchestration policy.
The installed `check-publication-preflight.py --goal local` needs no Git,
credentials, provider calls or heavy separation trial; existing validation stays.

Only for a GitHub goal, establish the exact existing authenticated provider
context and read authority first, then use `--goal github --phase startup`
with explicit refs, source commits, selected files and declared required assets.
Flags attest existing proof, not bootstrap or publication permission. Keep task
custody, GitHub repository ownership, push capability and exclusive writer
authority distinct; preserve missing dependencies and unknown final artifacts.

Compare independently accepted/published prerequisites with an independently
reviewed and validated adaptation. Before a separately authorized publication,
use `--phase prepublication --previous-check` with the original safe private
capture and fresh context. Changed base/head, artifact or ownership cannot reuse
old observations or source acceptance. The parent still checks exact external
authority, branch rules and conflicts; add no push, fallback, registry or budget.

## Requirement, Scope, Condition, And Witness Preflight

Run this preflight before writing long plan prose, not after.

Use the repository's existing shared plan authoring check rather than a new
form. Both the root and the generated plan creation commands route into
`plan_authoring.py`, which derives the correspondence and the digests.

After maintained-state restoration and the existing operation gate permit
diagnostic work, run the existing root `create-root-plan.py check` or generated
`create-plan.sh --check`, as applicable, with
`--input <authoring-input.json> --scope-candidates`.
Compare the ordinary report's candidate paths and source locations with the
explicit write_scope before admitting the plan. Existing wildcard coverage
needs no extra literal entry; absent, unsupported and dynamic correspondence
stays unknown. Candidates grant no write permission, require no automatic edit,
decide no Tier and prove no complete scope. Review the actual updated consumer
and use checked authoring for any necessary scope change; never bypass a hold,
structural admission, independent review or mandatory validation.

Confirm each of the following before the prose grows.

- Requirement: every user requirement maps to one acceptance item.
- Scope: every file the change must touch is inside `write_scope`, including the
  root and generated counterparts and the files that register new tests.
- Condition: every completion condition is plan-local, bounded, and checkable.
- Witness: every acceptance item binds exactly once to a command already named
  in `focused_validation` or `validation`, at its earliest honest stage.

A missing counterpart, an unregistered test file, or an acceptance item with no
witness is a preflight failure. Fix the manifest first. Do not open a numbered
feasibility plan to answer a preflight question.

## Select Existing Checks Before Broad Validation

First use the maintained startup/resume view and the existing effect-facing
operation gate. A stop or diagnosis_required permits no extra validation or
correction through this reference.
When diagnostic execution is permitted, run `python3 .project-agent-workflow/scripts/validate-changes.py --early --all --print-only --json`.
Use its selected existing commands, source/path reasons, uncovered paths and
remaining validation declarations rather than reconstructing them from memory.
Run the same CLI without `--print-only` for actual early results.
Unavailable or unproven correspondence stays with conservative full validation;
an unresolved declaration is not a no-check result or permission to invent one.
Keep actual command duration, detection stage and later formal failures in the
existing results and task evidence. Do not infer efficiency from selection alone.
These are diagnostic results, never focused/authoritative receipts, acceptance,
an exemption from declared checks or authority to resume a stopped execution.


## Optional Mechanical Native Review Preparation

After the existing parent-owned preflight and review reservation, an adopted
serial native parent-direct run can use mechanical preparation only
when the installed runner exposes `prepare-native-review`. An unavailable
operation stays unavailable; it supplies no preparation or review evidence.
For that installed operation, run `python3 .project-agent-workflow/scripts/run-sandboxed-plan-worker.py prepare-native-review`
with `--plan-execution-state "$state"`, `--orchestration-run-id "$run"` and
`--lifecycle-state "$lifecycle"`.

It writes ordinary reviewer instructions and the unchanged canonical
`ReviewPacket` footer to stdout. It calls no model and reserves no review.
Optional repeated `--before-evidence FILE` and `--after-evidence FILE` hash
explicit owned originals and find their existing retained event references.
An after-reference must bind the current target; a historical success is not
current proof. No evidence body is copied. Missing originals stay unavailable.

Optional `--authoring-input FILE` reuses `plan_authoring.py` and compares the
rendered protected correspondence with the admitted source plan. A matching
declaration establishes neither original input authenticity nor behavioural
sufficiency; unrendered requirement wording/grouping remains unknown.
Read the original requirements, specifications, current full diff and relevant
evidence directly. The parent still checks the produced packet independently.
Genuine independent runtime evidence, turn zero, reviewer uniqueness, verdict,
all declared validation and final acceptance keep their existing owners/gates.

For current source/range decisions, use the installed `--read-guidance` mode,
optionally with one explicit owned `--previous-inputs "$prior"`. It emits the
`reading_guidance` data in the ordinary request; preparation can instead select
schema5 JSON with `--format json`. This mode includes diff/review references and
compares explicit schema1/schema2/schema3/schema5 history, without authenticating
that history or following its old locators.
Match actual cached bytes to each candidate's named representation before
reusing an extraction. Changed or unobserved extraction identities require
current source reads; the policy, plan, specifications, selected authoring
original and full current scoped diff always require direct reads. Keep unknown
source ranges, unknown provenance and unresolved findings, and select necessary
semantic context independently. A candidate is no read-skip or review authority.
When dispatching, pass the same explicit mode and optional prior selector to
`dispatch-native-review`; a preparer-only display is not the actual handoff.
Collection uses the stored selectors and current canonical sources to regenerate
the exact ordinary request. Keep the owned prior's bytes unchanged through
collection; changed or missing input must refuse before a receipt candidate.
Route probes cannot use this mode. The existing packet, source, runtime,
reservation, verdict, validation and admission gates remain unchanged.

When the installed runner also exposes `dispatch-native-review`, choose
`--purpose route|review|diagnosis` explicitly and keep each existing phase gate.
Supply exact `--plan-execution-state`, `--orchestration-run-id` and, for review
or diagnosis, the original `--lifecycle-state`; do not guess a snapshot from its
identity hash. An unchecked route can use `prepare-native-review --purpose route`
without a lifecycle file or product review reservation.

Only the parent invokes `dispatch-native-review`, with the existing
`--provider-configured --task-authorized` conditions, a fresh `--native-run-id`
and an explicit new private external `--evidence-directory`. Supply the existing
native Codex ELF's exact absolute `--native-executable` and parent-authorized
SHA-256 `--native-executable-digest`; inherited `PATH` selects no executable.
`--native-account-home` names only the original configured `CODEX_HOME`.
It cannot switch accounts or silently discard a nondefault authenticated route.
Dispatch resolves the existing built-in OpenAI subscription route using bounded
local app-server metadata and an ephemeral thread with no model turn. It binds
provider/model metadata and endpoint/account-metadata digests without retaining
private bodies or overriding configuration, and rechecks before inference.
An unavailable protocol or unsupported route stays unavailable; do not switch
provider/account, supply a fabricated result or infer actual model execution.
This uses the ordinary native profile and read-only sandbox, creates private bytes as0600,
and records actual outcomes without retries, account/backend changes or old-file
normalization. It does not reserve or admit a review or confirm a diagnosis.
Dispatch claims the exact existing reservation and native run before inference,
uses a minimal original-account environment and bounds output/process-group life.
An occupied claim or missing terminal record remains unresolved; no automatic
resend, new directory or rewritten evidence releases it. Collection compares
the original claim/start/runtime evidence; only the unchanged parent controller
admits a result.
For a route, the marker binds the immutable execution genesis and probe packet;
an unrelated journal event cannot create another dispatch identity.

Run `collect-native-review --evidence-directory "$native_evidence" --event-id "$event"`
to compare the stored request and exact references against current canonical
state, packet and real runtime evidence. It returns an existing receipt candidate
and the exact parent command. Inspect that command and use the unchanged
controller for admission; reviewer uniqueness, verdict acceptance, diagnosis
confirmation/classification, mandatory validation and publication stay separate.
Under `diagnosis_required`, first admit its fresh receipt through the returned
dedicated `review` command, not a generic `record parent_review` event. That
receipt leaves the failure and hold intact; parent cause judgment and the
existing `failure_diagnosis`/classification transitions remain separate.
Retain missing evidence, unknown provenance and every real refusal or interrupted
attempt. Neither dispatch nor collection clears a hold or grants product success.

Preparation changes no canonical state, journal, registry, pointer, counter,
Git metadata or artifacts. Its child-only Git settings disable automatic index
refresh and optional locks; Python children use source without bytecode caches.
Repository configuration is not written. Configured external diff, fsmonitor
and selected filter/textconv tools are refused rather than executed or hidden.
Tracked submodule/gitlink entries are refused before Git can invoke their own
configuration. Missing registry locks are refused, never created by preparation.
This read-only view may refuse stale index stat metadata rather than refresh
it or bypass the scope check. The existing parent-owned preflight/reservation
supplies the current source; keep any later unavailable result and let the
parent recheck unchanged inputs without resetting history or reservations.
A hold, changed target/specification, unsupported mode, unresolved binding or
unadopted controller cannot become successful evidence through formatting.
Read-only preparation creates no new checklist, evidence schema or authority.

## Check Material Assumptions Before Integration

Start with the intended behavior and trace the current entrypoint, processing, state owner, consumers and retained behavior.
Name the repository evidence for that flow; an isolated function or a green unit test does not establish who owns the complete operation.
For each assumption that could invalidate the outcome, connect that flow to the adopted tool version's documented and observed behavior.
Select only relevant configuration, input/output, executable or module lookup, inherited environment, side effects and failure behavior; this is not a universal checklist.
Record the source revision or version for documentation and the exact command, inputs, directory and environment differences for observations, without recording secrets.
State what is documented, what was observed, what remains unknown, and which required behavior depends on the unknown.

When material uncertainty remains, run a bounded normal case and an assumption-breaking case before broad integration, within existing execution authority.
Choose the counterexample to challenge the assumption, not merely to repeat the successful path with different data.
Check the required output shape, destination, retained state and failure effect as applicable; a version string or successful exit alone is not proof.
Use a local synthetic input or disposable fixture when that safely answers the question.
If a probe needs unavailable access or expanded effects, keep the assumption unresolved and stop the dependent implementation rather than invent evidence or authority.
Keep this evidence in the existing task notes or local artifacts, not in a numbered investigation plan or a new form.
For mechanical work or an unchanged assumption already supported by applicable accepted evidence, skip extra probes and proceed through the existing validation.

## When Evidence Contradicts An Assumption

First identify the failed behavior and the premise it contradicts, without assuming every implementation error invalidates the design.
Code that violates a still-supported design takes the existing bounded correction path.
Evidence that refutes a design-critical assumption returns to normative decision audit before another patch.
Reconsider only the affected decisions and preserve the requirements, accepted safety conditions and external-effect authority.
After authoritative validation fails, record and preserve diagnosis_required before any repair classification; only its existing read-only reproduction and confirmed independent diagnosis path may proceed.
A new explanation or procedure improvement never reopens a stopped run or replenishes a review budget.
At task wrap-up, use `.project-agent-workflow/docs/agent/SPEC_TEMPLATE_FEEDBACK.md` for a reusable failed-assumption lesson; it grants no automatic persistence or publication.

## Exact Failure Reproduction

After a formal validation failure, `diagnosis_required` is already in force.
Preserve it. Do not classify a repair, request a correction, run validation
again, apply a candidate, complete a plan, or archive anything while it holds.

Reproduce the exact failure before proposing anything.

- The exact command that failed, with its exact arguments and flags.
- The exact working directory, and whether it was the task worktree, a generated
  project, or a temporary clone.
- The exact input the command read, including the committed revision when the
  command builds its source from a clone at `HEAD`.
- The observed exit status and the first failing assertion, by file and line.

State whether the failure belongs to the template development repository or to
the generated project. These two are routinely confused because their paths
differ only by the managed workflow directory prefix, and a fix applied on the
wrong side leaves the real defect in place.

Only a confirmed diagnosis with an independent-review receipt may leave
`diagnosis_required`, and only into the existing `repair_required` or
`replan_required` classification. Inconclusive evidence stays stopped.

For a legacy execution whose original policy still imposes a fixed budget,
exhaustion rather than a defect retains its original owner-stop semantics.
Do not create a repair, descope or reconstruction successor merely to reset it.
Prospective necessity-1 work follows the effective-policy selection above;
preserving an old count-only stop never makes it a new operating ceiling.
