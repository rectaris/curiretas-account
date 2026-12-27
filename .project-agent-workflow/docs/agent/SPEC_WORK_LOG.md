# Work Log

This specification governs how development work in this project is recorded: an Issue before the work, a pull request during and after the work, and a completion record inside the repository when the work ends.

It is the standard recording workflow for new development work in this project.
It replaces new numbered plans as the record of development work.
Numbered plans are the pre-migration record: existing plan files are frozen records, and they stay readable as history.
A project that still holds plan files adopts this workflow by freezing those plans and converting open work to Issues; the migration guide shipped with this template (`.project-agent-workflow/docs/agent/WORK_LOG_MIGRATION.md`) describes that procedure.

Tier classification (Implementation Tiers in `.project-agent-workflow/docs/agent/SPEC_WORK_LOG.md`) still applies to new work for the small-work exception in this specification and for review depth; it no longer creates a plan artifact for new work.
An existing active plan converted to an Issue is frozen: its state and remaining work are tracked in the corresponding Issue, and no new execution starts from the plan file.

## Purpose

The numbered plans existed to keep the complete development process log inside the repository.
This workflow keeps the same purpose with three carriers:

- an Issue records why the work exists and what must hold when it is done;
- a pull request records what was actually changed, how it was reviewed, and how it was validated;
- a completion record under `docs/work-log/` is the part that stays inside the repository, because Issue and pull request text, review comments, and CI logs live on the hosting service and are not part of a clone.

The completion record is canonical for a finished work item.
When a pull request body and a completion record disagree, the completion record governs, because it is versioned with the repository.

## The Issue Is The Entrance

- Create one Issue per theme or work item before implementation starts, using `.github/ISSUE_TEMPLATE/theme.md` for a theme Issue or `.github/ISSUE_TEMPLATE/work.md` for a work-item Issue.
- The Issue number is the theme's or work item's identifier.
- The Issue declares: purpose and background, acceptance conditions written so that each one can be judged met or unmet, work that is in scope and work that is explicitly out of scope, affected areas and risks, and links to related Issues, pull requests, and decision records.
- State lives in the Issue: open means in progress or waiting, closed means finished.
- When a work item stops, record the reason and the condition for resuming it as an Issue comment before stopping.
- When acceptance conditions or scope change, update the Issue first and record the change as a comment; only then change the implementation.

### Issue Granularity

Work is held at one of two granularities:

- Theme Issue: one Issue for a theme that spans several pull requests (a feature, a problem area, or a staged repair). The Issue carries a checklist of stages, and each pull request for the theme links to it. Use the theme template (`.github/ISSUE_TEMPLATE/theme.md`).
- Work-item Issue: one Issue for a work item that finishes in one pull request, but whose purpose and acceptance conditions are worth fixing before implementation starts. Use the work template (`.github/ISSUE_TEMPLATE/work.md`).

Choose the theme granularity when the work is expected to take two or more pull requests.
Choose the work-item granularity when the acceptance conditions need to be fixed before implementation starts.
Anything smaller follows the small-work exception below.

Checklist state lives only on the hosting service and is not part of a clone.
The completion record is what preserves that state inside the repository, at the points defined under The Completion Record.

### Small-Work Exception

A change that satisfies every Tier 0 condition in the Implementation Tiers section of this specification (one file, reversible, already covered by an existing validation command, no new external effect, unchanged security boundary) may proceed with a pull request only and no Issue.
In that case the pull request body states, in its task section, that no Issue was created and why the change qualifies for the exception.
An index-update pull request (a dedicated pull request whose only change is the regenerated `docs/work-log/index.md`) also qualifies for this exception: it is one file, reversible, and covered by the `--check` mode of the generator script.
Counting one exact mirrored pair as one Tier 0 file follows the same rule as in the Implementation Tiers section of this specification.

## The Pull Request Is The Implementation Record

- Every pull request follows the seven-section pull request template (`.github/pull_request_template.md`) and links its Issue.
- Write the closing reference (`Closes #<number>`) on its own line, without code formatting. A closing reference written inside prose or inside code formatting does not close the Issue.
- A pull request that belongs to a theme Issue links the Issue but carries no closing reference, except the one pull request that satisfies the theme's completion conditions: that pull request carries the closing reference and closes the theme Issue.
- No section stays empty; a section that does not apply states `none` with the reason.
- One Issue may have several pull requests.
  The Issue closes only with the pull request that satisfies every acceptance condition.
- Review handling follows the project's existing rules: request review after creation and after each fix push, and ask for merge only after the review outcome those rules require.

## The Completion Record

- One completion record per work item, regardless of how many pull requests the work item had.
- For a theme Issue, write one record per finished large stage and a final record when the Issue closes. A stage record names the stage in its slug, so the records of one theme stay distinguishable.
- Path: `docs/work-log/YYYY-MM/<issue-number>-<slug>.md`, where `YYYY-MM` is the month the work item, or the stage of a theme, finished.
- Start from `docs/work-log/TEMPLATE.md`.
  The record names the Issue and every pull request with links, the completion date, the result (`completed` or `cancelled`), the record type (`normal` or `retrospective`), any decision made during the work with its reason and, for each decision, its source (who instructed or decided it, with a reference to that instruction or decision), a one-to-five-line summary of the change, the validation that was run with its commands and results, the version that was checked (such as the target commit or the pull request head), plus a link to CI, the affected areas and how to revert, and any remaining work as links to follow-up Issues.
- The record is part of the work item's final pull request, so a merged pull request guarantees the record exists in the repository. A stage record of a theme is part of the pull request that finishes that stage, or of a small documentation pull request made for the record.
- The record names its own pull request, whose number does not exist when the record is first written. After creating the pull request, add a second commit to the same pull request that fills in the pull request number in the record.
- The index `docs/work-log/index.md` is a generated file: do not add or edit its rows in a normal pull request. It is regenerated from the completion records with `.project-agent-workflow/scripts/generate-work-log-index.py`, so a record appears in the index when the next index update runs.
- Index updates happen in bulk, in a dedicated pull request whose only change is the generated `docs/work-log/index.md`, titled `docs(work-log): 索引を生成結果へ更新する`: at release time (required; the release acceptance includes `.project-agent-workflow/scripts/generate-work-log-index.py --check` passing), when five records are not yet reflected in the index, or manually when needed.
- CI raw logs stay on the hosting service and are not preserved; the record therefore always carries the commands that were run and a summary of their results, not only a link.

### Cancelled Work

Work that ends without a merge (cancelled or withdrawn) still gets a completion record.
Submit the record alone in a small documentation pull request, state `cancelled` as the result, and record the reason.
No work item ends without a record.

### Delegated-write trial acceptance records

A delegated-write trial (see `docs/agent/SPEC_ORCHESTRATION.md`) is carried by its work-item Issue plus one machine-readable acceptance record, not by a numbered plan and not by the completion record.

- Path: `docs/agent/delegated-write-trials/<issue-number>-<slug>.json`. The record enters `main` through an ordinary pull request before the trial starts; the owner's trial approval names the record's blob, the execution base, and the profile.
- Contents: the work reference (Issue number and URL, type `issue_trial`), the trial approval identity, the declared source head, the single invariant and acceptance condition, the write scope as exact paths, risk, ambiguity, and tier, the focused and authoritative validation commands, the validation-authority rule identifier with its computed scope and digest, the backend and profile with the profile-configuration digest, the validation route, and the candidate attempt limits.
- The record is an admission input, not a result: the trial's outcome is written as a completion record under `docs/work-log/` like any other work item, naming the trial, its Issue, and its pull requests. The acceptance record itself is never edited to record progress; a changed condition requires a new record and a new approval.

## Division With CHANGELOG

- `CHANGELOG.md` is the user-facing history of product changes.
- `docs/work-log/` is the development process log.
- Do not write the same full text in both places; keep each entry short in its own carrier and link between them when both exist.

## What This Workflow Does Not Do

- It grants no implementation authority by itself; the owner's instruction for the work remains the authority, as before.
- It does not retire, rewrite, or renumber existing plan files, and it does not change the admission contract for plans already in progress.
- Repository settings on the hosting service, such as creating labels, are outside this specification and outside a repository change.

## Implementation Tiers

Classify every change into exactly one tier before starting the work. The tier decides whether the small-work exception applies and how deep the review goes; it does not create a plan artifact for new work. Tier selection is a bounded parent decision recorded as `implementation_tier` in the Issue (for work under the small-work exception, in the pull request body instead); when two tiers are defensible, choose the higher one.

- Tier 0: one file, reversible, already covered by an existing validation command, with no new external effect and an unchanged security boundary. Implement directly and commit without a plan file.
- Tier 1: bounded multi-file change whose security boundary, validation authority, and external-effect authority are unchanged. Record in the Issue the `primary_invariant`, the `write_scope`, the `validation` commands, and exactly one `acceptance` item. A change that needs several acceptance items is Tier 2.
- Tier 2: security-boundary change, irreversible effect, external write authority, lifecycle or validation-authority change, or a write scope that cannot be enumerated as exact paths. Use the deepest review gates: record the full scope, the risks, and the validation in the Issue, and proceed in stages, each with its own pull request and review. No manifest or restructuring contract is created for new work; those contracts keep governing only the plan files already in progress.

A Tier 1 change is light when it satisfies all five light-boundary conditions:

- a failure cannot damage user files: every write target is a generated artifact, a test, a document, or a reversible configuration value;
- it does not touch authority or isolation: parent authority, sandboxed execution, the capability registry, and delegation policy are unchanged;
- it does not change what the machinery refuses: validation predicates keep their current conditions, although code that merely uses those predicates may change;
- it does not change the shape of what is distributed to generated projects: the generated project layout and the update flow are unchanged;
- it has no external write: no network publication, no account change, and no other write outside the repository.

A light Tier 1 change records exactly four procedural items in its Issue: `primary_invariant`, `write_scope`, exactly one `acceptance` item, and `focused_validation`. It omits `feasibility_evidence`, `completion_conditions`, `completion_witness_map`, and `validation_witness_map`. The single acceptance item is checked directly against the declared `focused_validation` commands by the reviewer, without a digest-bound map. Declaring that the boundary conditions hold takes the place of feasibility evidence, because the conditions themselves record that the change finishes inside existing mechanisms.

- When any light-boundary condition fails, or its satisfaction is in doubt, the change is not light: Tier 1 work then records the full item set in its Issue, including feasibility evidence and completion conditions, and a change that crosses a Tier 2 boundary stays Tier 2. Lightness reduces no review, validation, or security obligation beyond the omitted fields, and it never applies retroactively to work already in progress under a recorded tier.

Count one exact mirrored pair as one Tier 0 file. A single mechanical edit and the same edit in that file's established counterpart, such as a source document and its generated copy, stay Tier 0 together when every remaining Tier 0 condition holds for both files.

- Admit the pair only on a counterpart relation that already exists and is already checked mechanically. A correspondence asserted for this change, or a human claim that two files are the same, is not evidence.
- Require both files to stay covered by an existing validation command, with an unchanged security boundary, unchanged validation authority, and unchanged meaning. A typo fix, a comment fix, and a formatting fix that leaves meaning unchanged are the qualifying examples.
- Exclude a behavior change, two independent edits carried in one change, an edit that reaches only one side or differs in shape between the sides, a change to a counterpart-only branch, a change to a validation definition, and a change to what a rule means.
- Escalate every excluded case to the tier it already takes. The pair exception widens no other Tier 0 condition and lowers no review, validation, or security requirement.

- Escalate a tier as soon as new evidence crosses its boundary, and treat the escalation as an update to the Issue that records the work, rather than a stop.
- Never lower a recorded tier without explicit user authorization.
- Do not route Tier 0 or Tier 1 work through the restructuring contract.
- A Tier 1 work item carries one acceptance item, so it cannot partition that item and cannot take a bounded descope. When such work must stop, stop it for the owner with its single requirement intact: record the stop and its reason in the Issue, keep the existing evidence, and never split, rewrite, or drop the requirement to make a descope look feasible.
