# Advisory PR Review Intake

## Scope

`pr-review-intake.py` collects one explicitly selected same-repository GitHub PR, reconciles its review inputs, records sourced analyst decisions, and reports the latest retained observation.
It does not select the newest PR, install an Actions workflow, call a model, execute PR code, repair code, push, reply, merge, or grant execution or acceptance authority.
This is the operator-invoked read-only portion of review automation, not completed autonomous review handling.
The external-service policy remains the authority for every provider call; this artifact is not a second policy, budget ledger, review receipt, or owner approval.

The template-development repository uses `scripts/pr-review-intake.py`.
Generated projects use `.project-agent-workflow/scripts/pr-review-intake.py`.
The command and implementation are identical in both layouts; the installed command resolves its own managed module and external-service checker.

## Acquisition

`collect` requires an exact GitHub owner/repository and positive PR number.
The parent must establish authentication through the exact GitHub CLI/account/credential/command context and authorization for the complete intended reads before supplying `--provider-configured --task-authorized`.
Those flags assert previously established facts; they do not authenticate, authorize, create credentials, or override a refusal.
Each explicit GET, including identity, diff and pagination reads, passes the installed checker immediately before the GitHub call.
The hostname is fixed to GitHub and no arbitrary HTTP method, endpoint, shell command, retry or alternate provider is exposed.

Collection reads repository and PR identity, exact head/base, diff, inline comments, whole reviews, PR conversation comments, and check-run/status records for that head.
It re-observes the PR after acquisition and refuses a changed identity, state, update time, head or base without replacing retained state.
External-fork and unavailable-head repositories refuse; closed/merged PRs may be observed but cannot receive current classifications.
GitHub's separate endpoints are not an atomic transaction, so this check does not prove a simultaneous snapshot of every comment and CI event.
An edited or newly posted input is reconciled on the next collection; an incomplete/erroring/oversized fetch is never recorded as an empty successful stream.
Whole-review inputs must declare a known REST review state (`APPROVED`, `CHANGES_REQUESTED`, `COMMENTED`, `DISMISSED` or `PENDING`); missing or unsupported states refuse in both new observations and retained history.

Each subprocess is limited to 30 seconds and 2 MiB of output; each stream to 32 pages of 100 records.
State and reports are limited to 8 MiB; retained source versions and schema2 request records share a 10,000-record bound, with at most 64 decisions per source version.
These are implementation bounds for this local reader, not owner spending limits or new controller authority.
Reaching a bound refuses rather than dropping history or inferring completion.

## Retention And Decisions

Identity includes repository ID, PR ID and source kind plus numeric input ID.
The same numeric ID or body in different source kinds does not identify the same input.
A source revision binds body digest, author, source update time, URL and original comment/review context.
Multiline context includes `start_line`, `original_start_line` and `start_side`; changing a range start or side invalidates its classification like changing its end.
A target digest binds repository/PR, exact head/base and diff digest.
Edits, changed original location, or changed code target require a fresh advisory classification; old decisions remain in the original version history.
Disappeared inputs remain explicitly absent, not processed or deleted.
Missing source time stays `null`; pending unpublished whole reviews remain excluded until submitted.

Persist only allowlisted metadata and body/diff digests, never raw comment/PR bodies or source diff.
The existing evidence-text credential detector checks persisted text fields; its pattern refusal is a floor, not proof that every possible private value is recognizable.
Argument parsing also uses fixed diagnostics rather than echoing invalid or unrecognized caller values.
Self-authored inputs, missing authors, empty review text and bots outside an explicit allowlist remain visibly excluded.
Allowing a bot as advisory input grants it no execution or policy authority.

New current inputs remain `unclassified`.
`classify` requires the exact item revision, head and target digest, an assessor, a concrete reason and at least one evidence reference.
Its four judgments are `valid`, `partly_valid`, `unsubstantiated`, and `specification_decision`.
A missing reproduction alone is not sufficient evidence that a finding is wrong.
A specification decision remains an owner question; recording it does not resolve the requirement.
Identical repeated decisions do not create another history entry; a changed decision is appended, never substituted for the old one.
Assessor and provenance values are analyst declarations, not authenticated runtime identity or formal quality clearance.

`report` shows current source applicability, exclusion/absence/inactive states, the latest advisory decision and exact-head CI observations.
Without explicit CI selection it only reports observations; no form grants required-CI clearance, review clearance, completion, execution permission or budget.
Every report declares `advisory_only: true` and `grants_authority: false`.
An empty pending list, GitHub APPROVED review, CI success or successful collection is not product acceptance or repair permission.
A decision is current only against the latest coherent retained observation; future repair/publication must fetch and verify GitHub again.

## Local Storage

Supply an existing owner-private state directory, with mode 0700 and no symlinked ancestor.
State and its persistent separate lock must be owned, single-link, mode-0600 regular files.
One exclusive lock covers acquisition, read/modify/report serialization and replacement, so an older paused collector cannot overwrite a later collection.
Waiting callers retain the existing bounded lock wait and may refuse while a collection is busy; this is not a durable queue or guaranteed eventual acquisition.
The complete bounded report must serialize before state replacement; same-directory temporary bytes and the directory are fsynced around atomic replacement.
Corrupt, contradictory, unsafe, other-repository/PR or unrenderable state refuses without replacing the previous observation.
The lock is retained, not deleted while other clients may depend on it.
This protects cooperative local callers under the existing same-account trust model; it does not authenticate caller-authored JSON or defend against arbitrary same-user replacement of the process and all its inputs.
Keep state in ignored local artifacts, never template payload, plans or committed approval records.

## Commands

For a generated project, set `INTAKE=.project-agent-workflow/scripts/pr-review-intake.py`; for the template-development repository, use `INTAKE=scripts/pr-review-intake.py`.
After the exact parent-owned provider preflight and read authorization:

```sh
mkdir -p .agent-artifacts/pr-reviews
chmod 700 .agent-artifacts/pr-reviews
python3 "$INTAKE" collect --repository example/project --pr 7 \
  --state .agent-artifacts/pr-reviews/pr7.json \
  --provider-configured --task-authorized
python3 "$INTAKE" report --state .agent-artifacts/pr-reviews/pr7.json
```

Take `REVISION`, `HEAD`, `TARGET`, `SOURCE_URL` and the selected item from that report, inspect the actual source and code, and record the analyst's real reason/evidence rather than copying a judgment blindly:

```sh
python3 "$INTAKE" classify --state .agent-artifacts/pr-reviews/pr7.json \
  --item review_comment:7 --revision "$REVISION" --head "$HEAD" \
  --target-digest "$TARGET" --judgment specification_decision \
  --reason "The requested behavior needs a specification decision." \
  --evidence "$SOURCE_URL" --assessor "$ASSESSOR"
```

`reconcile --snapshot FILE --state FILE` accepts explicit offline input without any provider call and labels it `supplied_snapshot`.
The input has exactly `repository`, `pull_request`, `review_comments`, `reviews`, `conversation_comments`, `diff`, `ci`, `self_login`, `allowed_bots` and `observed_at`.
The first five fields use the corresponding GitHub REST object/list shapes; `diff` is the original UTF-8 diff.
`ci` has `head_sha`, `checks` and `statuses`, using check-run and commit-status rows for that exact head.
Neither offline input nor a `github_get` collector provenance label authenticates an acquisition or supplies a formal receipt.

## Optional Retained Input Version Correspondence

`report --history` adds `version_history` to each existing input row.
It derives that output only from the same validated private state, retaining every saved version's source, revision, target, head and decisions in saved order.
Repository ID, PR ID, source kind and numeric input ID retain their existing identity boundaries; matching body text or numeric IDs never merges different inputs.

```sh
python3 "$INTAKE" report --state .agent-artifacts/pr-reviews/pr7.json --history
```

Each saved version adds:

- `version_number`: its one-based position in that input's stored version array, not a timestamp, acquisition count or provider finding ID.
- `changes_from_previous`: a sorted list of fields differing from the immediately preceding saved version, or `null` when no preceding version exists.
  The compared fields are `source.author`, `source.body_digest`, `source.has_body`, `source.updated_at`, `source.context`, `source.url`, `target_digest` and `head_sha`.
  A source-time-only change is not a body change, and unchanged source metadata at another target still records the target/head change.
- `previous_revision_target_match`: the nearest earlier version number in the same input whose `revision` and `target_digest` both match, or `null` when none is stored.
  This compares that pair only, not every saved field or decision.

The correspondence is saved metadata, not authenticated origin, a duplicate provider delivery, semantic defect recurrence, common cause, resolution, currentness or permission to reuse any decision.
Old decisions remain attached to their original versions and never replace the current report's decision or status.
Identical repeated observations may create no new version, and absence/reappearance intervals are not stored as separate versions; neither acquisition counts nor absence history can be reconstructed from this view.

The argument is accepted only by `report` and may coexist with its unchanged explicit CI selectors.
Without it, every existing command keeps its original output and behavior.
It performs no acquisition, model call, state replacement, schema migration, refresh-hint service, classification or authority change.
State schema1/schema2, pending/served records, current applicability and CI meaning remain unchanged.
No original comment body or source diff is fetched or emitted.
Existing private-file, lock and complete canonical output limits apply; an oversized history refuses before stdout without changing state.

## Caller-Declared Required CI

`report` may evaluate saved CI with `--expected-head` and a nonempty set of repeatable `--required-check NAME` and/or `--required-status CONTEXT` arguments.
Both the expected head and at least one selector are required when using this form; stale heads, empty names and repeated selectors within one kind refuse.
Names are case-sensitive, and a check name and status context remain separate identities even when their text matches.
The existing name-only selectors and reports over legacy app-absent observations keep their behavior; acquisition may retain the optional App metadata described below.

```sh
python3 "$INTAKE" report --state .agent-artifacts/pr-reviews/pr7.json \
  --expected-head "$HEAD" --required-check required --required-status legacy
```

`required_ci` means the derived report record for caller-declared exact-name CI requirements at one retained head and observation; its outcome is not remote freshness, branch protection, repair completion or authority.
Its `scope` is `retained_observation` and `requirements_source` is `caller_declared`; head, target digest and observation time identify the saved context, not a new provider read.
Each requirement reports its kind, exact name, matching source IDs and outcome.
No match is `missing`; several matches are `ambiguous`, including several successful results.
Name-only selection never distinguishes producers, even when App metadata is present.
Saved data lacks rerun timestamps, so neither result order nor greatest ID selects a latest rerun.
An App-specific requirement cannot be established by the name-only operation.

A check succeeds only with status `completed` and conclusion `success`; a commit status succeeds only with state `success`.
Known nonterminal and terminal values remain distinct, including failure, cancellation, timeout, neutral and skipped results.
Unrecognized values, a completed check without a known conclusion, and a nonterminal check carrying a conclusion are `unknown`; neutral or skipped never becomes success.
The aggregate outcome is `success` only for an open, unmerged PR when every requirement is uniquely successful.
A closed or merged PR is `inactive_pr`; otherwise `not_successful` means that not every requirement has a unique observed success, not that every workflow has failed.
Valid evaluation returns CLI exit0 even for unsuccessful, unknown or inactive outcomes; argument/state refusals return nonzero without a report.

This form never replaces state, migrates its schema, changes decisions, serves refresh hints, acquires inputs, invokes a model or clears another execution.
Pending hints remain pending, and even aggregate success describes only retained observations.
The existing bounded canonical renderer may refuse an oversized derived report without modifying state.
Determine actual required checks and provider identity separately; fresh GitHub/head/CI checks, independent acceptance and publication remain required by the future operating path.

`--required-check-app APP_ID:NAME` is a repeatable report argument selecting one positive GitHub App ID and exact check name at the expected retained head.
Split at the first colon only; names may contain colons, and App IDs use nonzero ASCII decimal notation below 2^63 without leading zeros.
It may coexist with name-only requirements and other App IDs for the same name; repeating the same App/name pair refuses.
For example, `--expected-head "$HEAD" --required-check-app 15368:build:linux` selects the check named `build:linux` from the declared App ID.

Acquisition retains only `app.id` when the check supplies an App object; malformed objects or nonpositive/noninteger IDs refuse without state replacement.
An absent `app` field stays absent, and explicit `null` stays null, so older saved states need no migration.
Other App metadata is not retained, and supplied snapshots remain unauthenticated data.

An App-specific result includes `app_id`, `matching_ids` for known matching App/name rows and `unknown_app_ids` for same-name rows whose producer is absent or null.
Known other Apps do not match.
Several matching rows remain `ambiguous`, regardless of outcomes, IDs or order.
Otherwise any unknown producer row makes the result `unknown`, including when one known matching row succeeded; no known match and no unknown producer is `missing`.
Only one known matching row without unknown producers uses the existing check-outcome rules.
Reporting remains nonmutating and advisory: an observed App ID is not authenticated runtime identity, actual branch requirements, rerun freshness, remote CI clearance or publication authority.



## Explicit Refresh Requests

`request-refresh` records a caller-declared acquisition hint for the exact repository name and PR number already initialized in the private state.
It does not collect, schedule work, authenticate a GitHub delivery, call a model or grant any action authority.
Explicit `request-refresh` and the eligible supplied-event command below may opt schema1 into existing schema2; ordinary schema1 collection, reconciliation, classification and reporting keep schema1.
Migration retains all previous observation metadata, source versions, decisions, CI and provenance.

```sh
python3 "$INTAKE" request-refresh --repository example/project --pr 7 \
  --request-id hint:1 --state .agent-artifacts/pr-reviews/pr7.json
python3 "$INTAKE" report --state .agent-artifacts/pr-reviews/pr7.json
```

IDs are case-sensitive ASCII strings of 1 to 128 characters: an alphanumeric first character, followed by alphanumerics, `.`, `_`, `:` or `-`.
The existing credential detector also applies; raw event/comment bodies and arbitrary additional record fields are not accepted.
An absent state, foreign repository/PR, unsafe ID or exceeded bound refuses without replacing state.
The shared record bound counts every retained request, including served history; nothing is pruned to make room.

Schema2 adds `refresh_requests`, a mapping from each exact ID to `status` and `served_observation`.
`pending` means the retained hint has not yet been linked to a saved coherent collection, and its `served_observation` is `null`.
`served` means a collection and that request's metadata were saved in the same state replacement.
Its `served_observation` retains `target_digest`, `head_sha`, `base_sha`, `diff_digest` and `observed_at` for that historical collection.
The fingerprint binds the enrolled repository/PR IDs; it is not required to equal a later current target.
Reports include the mapping and a sorted `pending_refresh_requests` list, separate from `pending_items` for unclassified review input.

Request-only commands and receipt without `--collect-pending` return repeated IDs' retained status without rewriting state, reacquiring inputs or reopening served records.
An operator needing another acquisition hint supplies a new ID; explicit `collect` still performs its existing read operation even with no pending hints.
Collection captures pending IDs under the existing exclusive lock and saves their served metadata together with its complete coherent result.
A request serialized after that collection stays pending.
Offline `reconcile`, `classify` and read-only `report` never serve requests; later writers retain every request and its historical metadata.

Before `os.replace`, acquisition, validation, serialization or storage failure leaves the previous state bytes intact.
An error or interruption after replacement, including directory-fsync or output failure, is not rollback proof or an acknowledgement of success.
Read the actual retained state before deciding what happened; it contains complete pending/served records, not partial per-ID commits.
Do not infer power-loss durability after a failed directory sync, blindly replay an unconfirmed operation, or treat served metadata as remote delivery acknowledgement.
A caller that times out waiting for the lock has not had its hint accepted.
This is no durable transport queue, timer, debounce service, automatic retry, exactly-once delivery or permission to resume another stopped execution.

## Supplied Review Events

`request-event-refresh` means the explicit local operation that filters one supplied PR or review event and records an existing advisory refresh hint for its enrolled PR.
It reads a bounded local JSON file, not a trusted webhook or a GitHub observation.
Require the existing enrolled target and caller request ID explicitly:

```sh
python3 "$INTAKE" request-event-refresh --repository example/project --pr 7 \
  --event-type issue_comment --event .agent-artifacts/pr-reviews/event.json \
  --request-id delivery:1 --state .agent-artifacts/pr-reviews/pr7.json
```

Supported caller-declared event types/actions are `issue_comment` (`created`, `edited`), `pull_request_review` (`submitted`, `edited`, `dismissed`), `pull_request_review_comment` (`created`, `edited`) and `pull_request` (`synchronize`, `reopened`).
The explicit target must equal enrollment even when the supplied event will be ignored.
Known supported events require repository ID/name and subject number; review-input families also require their source comment/review ID.
PR-review families and `pull_request` additionally require PR ID and same-repository head/base repository IDs.
PR IDs identify a PR across repositories, while a PR number identifies it only within its repository: another repository cannot reuse the enrolled PR ID, but may have a different PR with the same number.
An `issue_comment` needs its Issue's PR API marker to refer to the same repository/number; the Issue ID is not a PR ID.
Available known API/HTML links and numbers must be internally consistent; no supplied URL is followed.
Event head, body, sender and timestamp never replace retained observation metadata, select permissions or establish freshness.
A stale event head may still request a new acquisition.

For `pull_request`, require no comment/review or user object; neither the PR opener nor sender selects self/bot eligibility, because self-pushed heads also need reacquisition.
Payload lifecycle/draft and before/after metadata stay inert; supported hints may be recorded while the retained PR is closed or merged.
`eligible_pull_request_event` means the fixed output reason for a newly recorded eligible supplied `synchronize`/`reopened` hint, not an authenticated event or acquisition result.
Only later collection determines observed head/lifecycle; closed/merged results remain `inactive_pr` and cannot receive current classifications.

For the three review-input families, select the source `comment.user` or `review.user`, never `sender`, against retained `self_login` and `allowed_bots`.
Self responses are excluded case-insensitively before bot membership, including a self login present in the allowlist.
Bot type or a `[bot]` login suffix requires explicit existing membership; permitted bots are not blanket-excluded.
Missing authors and organization authors are excluded; malformed non-null author metadata refuses.
Empty body and review dismissal may request acquisition because subsequent collection decides current source applicability.
Unrelated extra event fields are ignored; raw event/body text is never retained or printed.

Well-formed ordinary Issues, foreign targets, unsupported events/actions and excluded authors return `disposition: ignored` without state replacement or schema migration.
Malformed required projections, contradictory known identities/URLs, invalid caller targets/IDs, unsafe input paths, duplicate JSON keys and bounded-input/store failures refuse with fixed diagnostics.
The result is a bounded JSON envelope with `disposition` (`recorded`, `replayed` or `ignored`), a fixed `reason`, the validated `request_id`, the existing `report`, `advisory_only: true` and `grants_authority: false`.
Existing command outputs are unchanged.
Render the complete envelope before saving a new hint; the existing pre/post-replacement uncertainty boundary remains.

A caller-supplied refresh request identifier denotes one intended notification occurrence, not an authenticated event or source revision.
Request-only same-ID replay retains its original pending/served status and bytes, without reopening a served request.
Every new intended occurrence or edit needs a fresh ID; reusing an already served ID cannot request another acquisition.
Different IDs for duplicated source content may retain multiple hints, which one later coherent `collect` can serve together.
No body hash or timestamp is an occurrence identifier, and no cross-delivery content deduplication, authenticated delivery or eventual collection is promised.
`request-event-refresh` never collects; hints are served only by separately authorized coherent `collect` or the explicit signed-receipt opt-in below.
No event ingestion schedules work, calls a model, installs Actions, repairs, pushes, replies or clears another execution's stop.
Serving a hint names the observation actually saved, not confirmation that the payload head was acquired.
Automatic reception and head-change/reopen acquisition remain integration work; supporting supplied event data installs no trigger or scheduler.

## Signed Notification Receipt

`receive-event-refresh` authenticates one supplied notification with a sender-shared key before passing it to the existing event filter and retained refresh requests.
The signed UTF-8 JSON envelope has exactly `event_type`, `request_id` and `event`; their meanings and all enrollment, author and occurrence-ID rules are unchanged.
Sign the complete original file bytes with HMAC-SHA256, including whitespace and any final newline.
The signature is exactly `sha256=` followed by 64 lowercase hexadecimal characters.
Changing the notification type, occurrence ID, payload or serialization requires a new signature.

Every command removes `PR_REVIEW_INTAKE_SIGNING_KEY` from its process environment at entry, so collection children cannot inherit it.
Only signed receipt uses the local value, requiring 32 through 4096 UTF-8 bytes.
Length is not a proof of key entropy or secure provisioning.
It accepts no key argument or key file and never prints or retains the key, signature or raw notification.
Without the explicit collection opt-in below, it invokes no child or provider.
Authentication precedes JSON parsing and state/lock access; missing keys, invalid signatures and malformed envelopes refuse without creating a state lock.
Input uses the existing bounded, no-follow regular-file reader.

After the operator has independently provisioned the sender/receiver key and approved the actual transport, the local invocation is:

```sh
python3 "$INTAKE" receive-event-refresh --repository example/project --pr 7 \
  --envelope .agent-artifacts/pr-reviews/signed-envelope.json \
  --signature "$SIGNATURE" --state .agent-artifacts/pr-reviews/pr7.json
```

The command returns the existing recorded/replayed/ignored advisory envelope.
It reuses the same private lock, enrolled-target checks, atomic replacement, self/bot filters and pending/served replay rules.
Only separately authorized coherent collection can serve the hint.
A valid signature proves possession of the shared key, not GitHub provenance, trusted PR content, freshness, authorization or product acceptance.
The existing request ID prevents reopening an already retained occurrence, not replay of content with another ID.

This local receiver installs no Actions sender, HTTP endpoint, scheduler, debounce service, queue or credentials.
Automatic authenticated Actions delivery, secret provisioning, transport/recovery, aggregation and live PR introduction remain integration work.
The shared-key interface is not a selection or activation of the deployment's GitHub App, hosting, permissions or authentication settings.

## Opt-in Original Collection

After the same exact GitHub account/context preflight and read authorization required by `collect`, the parent may add:

```sh
python3 "$INTAKE" receive-event-refresh --repository example/project --pr 7 \
  --envelope .agent-artifacts/pr-reviews/signed-envelope.json \
  --signature "$SIGNATURE" --state .agent-artifacts/pr-reviews/pr7.json \
  --collect-pending --provider-configured --task-authorized
```

The opt-in flags are local parent arguments, not signed payload fields or permissions granted by the sender.
The receiver authenticates and filters first, then collects only when that eligible request is pending.
Ignored notifications and served replays never collect, even when unrelated requests remain pending.
A still-pending eligible replay may retry the authorized read; a new acquisition after serving still requires a new occurrence ID.
Without `--collect-pending`, all existing receive-only outputs and effects remain unchanged.

For a newly pending request, render its existing advisory envelope and durably save the pending hint before attempting collection, including before an authorization refusal.
Keep the same exclusive lock across that checkpoint, the existing coherent collector and final replacement.
The collector retains the enrolled repository/PR and allowed-bot scope; no opt-in bot override is exposed.
One successful final replacement saves the coherent observation and served metadata for every pending ID captured under the lock.
A notification serialized behind it remains pending.
The response keeps the existing recorded/replayed/ignored envelope; request disposition describes receipt, while its report carries the pending/served outcome.

Acquisition refusal or failure after the checkpoint returns nonzero with no report but retains the pending hint, old observation, source history and decisions.
Failure before final replacement never records those pending requests as served.
After a replacement, failed directory sync or output remains uncertain: inspect actual retained state instead of assuming rollback or acknowledgement.
The existing input, state, report, subprocess and lock-wait limits apply unchanged, and signing keys never reach provider children.
This connects local receipt to original retrieval only; it authenticates no GitHub transport, starts no background service or retry, and grants no repair, publication, acceptance or deployment authority.

## Grouped Pending Collection And Restart

Keep notification receipt separate from acquisition when multiple hints should share one coherent read.
After the same exact account/context preflight and read authorization, explicitly invoke:

```sh
python3 "$INTAKE" collect-pending --repository example/project --pr 7 \
  --state .agent-artifacts/pr-reviews/pr7.json --wait-seconds 1 \
  --provider-configured --task-authorized
```

`--wait-seconds` is an optional finite fixed window from zero through 30 seconds, defaulting to zero.
The window runs before opening or locking state, so receipt writers remain free to persist hints during it.
This is fixed-window grouping, not an inactivity debounce, scheduled job or promise of eventual acquisition.
After the window, require existing private state for exactly the supplied enrolled repository and PR, retain its bot allowlist, then capture pending IDs under the existing exclusive lock.
The command returns the existing advisory report, with no new envelope or state schema.

If no requests are pending, return without provider calls or state replacement, including for legacy schema1 state.
Provider/task read assertions are needed only when a read will actually occur.
Concurrent pending-only callers reread state after acquiring the lock: a caller finding the previous batch served performs no second acquisition.
Requests serialized behind an acquisition remain pending for a later explicit invocation.
Keep the existing bounded lock wait; a busy caller may still refuse rather than queue indefinitely.
Ordinary `collect` and immediate `receive-event-refresh --collect-pending` retain their existing behavior and do not acquire this optional window.

A failed or interrupted attempt before final replacement retains the original pending hints, observations and decisions.
A new explicit pending-only invocation can retry that retained work without replaying a notification.
After replacement, an interrupted sync or missing output is not proof of rollback: inspect actual state first.
If the retained batch is already served, the next pending-only invocation skips it.
Process-restart checks establish this saved-state behavior, not power-loss durability or external-effect reconciliation.
No command starts a background retry, authenticates a GitHub delivery or grants judgment, repair, publication or deployment authority.

## Optional Source-Grounded Judgment And Isolated Candidate

`scripts/pr-review-repair.py` is a separate explicit operator entrypoint.
Generated projects use `.project-agent-workflow/scripts/pr-review-repair.py`.
The implementation is `scripts/project_workflow/pr_review_repair.py`; its installable mirror is `template/.project-agent-workflow/scripts/pr_review_repair.py`, installed as `.project-agent-workflow/scripts/pr_review_repair.py`.
These underscore-named modules are distinct from the hyphenated CLI wrappers above; both implementations and both wrappers are required for the same operation contract.
The entrypoint connects one eligible retained finding to native model judgment and, only for `valid`, an unapplied repair candidate.
The intake command itself retains its existing behavior and never starts this workflow.

Invoke this launcher only from an independently accepted Git-backed tool checkout, physically separate from the PR source checkout.
Never execute the launcher or create its trust input from PR-controlled workflow files.
From that accepted tool checkout, describe the exact code/policy closure and retain its bytes privately outside every tool and product worktree:

```sh
umask 077
python3 -I -S -B "$REPAIR" pin-tools >"$TOOLS_MANIFEST"
```

The parent independently accepts that closure and supplies the SHA-256 of those exact manifest bytes as `$TOOLS_DIGEST`.
`pin-tools` describes bytes only: it proves neither independent acceptance nor permission and never authorizes adopting its own output.
`check`, `run`, `reconcile` and `verify-acceptance` require both `--tools-manifest` and `--tools-digest`.
A standard-library bootstrap verifies the exact closed code/policy inventory and physical source/tool separation before any custom import.
It loads only the already verified cached bytes of the standard-library-only process and authority helpers to reuse the existing placement guard, then materializes the remaining verified code in a private external snapshot.
The snapshot also supplies subsequent helper code and policy, so later imports never read code from the PR checkout or reread mutable original tool files.
Before those custom imports, the bootstrap independently reads its own Linux kernel mount table and descriptor mount IDs.
It requires canonical full-filesystem `ext4`, `xfs` or `tmpfs` source/tool views with no nested mount attachment in either tree.
Partial bind aliases, unsupported or unavailable physical views, and a mount table that changes before import are refused.
Use canonical physical checkout paths rather than weakening this prerequisite or deriving accepted tools from the PR.
The manifest's existing parent must be owned and mode0700.
Before temporary allocation, the existing physical destination guard must exclude every linked worktree of both the source and tool repositories.
A new private external workspace contains separate verified-code and runtime-temporary directories.
The verified main runs in a child Python process whose only environment changes set `TMPDIR`, `TMP` and `TEMP` to that checked runtime directory; original account/provider/runtime context is retained.
Ambient temporary-directory settings cannot place trusted bytes, model-input transport or candidate content in an ignored worktree directory.
A changed closure requires a separately accepted new manifest; do not regenerate one automatically after a refusal.
The digest is retained in the operation report, not treated as a formal review receipt.

The parent supplies one private mode-0600 JSON request with exactly these fields:
Both this request and the retained advisory state must be private parent-owned files physically outside every product and tool worktree, including ignored directories and linked worktrees.
The workflow checks those boundaries before reading either authority-bearing input or opening the state lock.

```json
{
  "schema_version": 1,
  "repository": "example/project",
  "pr": 7,
  "item": "review_comment:7",
  "revision": "sha256:<exact retained source revision>",
  "head_sha": "<exact retained head commit>",
  "target_digest": "sha256:<exact retained target digest>",
  "requirements": ["The approved behavior to preserve or establish."],
  "read_scope": ["src/calc.py", "checks.py"],
  "write_scope": ["src/calc.py"],
  "validation_scope": ["checks.py"],
  "validation": [["python3", "-I", "-S", "-B", "checks.py"]],
  "timeout_seconds": 300
}
```

Replace the illustrative identity placeholders with the exact retained report values; they are not executable examples.
Requirements, selected code, writable paths and validation are parent-owned inputs, never inferred authority from a PR comment or model result.
Use one through 64 unique exact tracked regular UTF-8 source paths, at most 1 MiB per file and 8 MiB total.
Write scope must be included in read scope.
Workflow, managed/agent configuration, credentials, Git and plan paths remain protected repair writes and ordinary source reads in both layouts.
The sole additional read class is exact Python files beneath `scripts/` or `.project-agent-workflow/scripts/` that the parent explicitly includes in both `validation_scope` and `read_scope`.
Shared credential/private/instruction exclusions still apply before that exception; `template/` and other managed or policy paths gain no read permission.
These frozen files are inert model/validation inputs, never code imported by the trusted launcher or permission to change them.
Validation is one through 32 fixed argv arrays in the exact form `["python3", "-I", "-S", "-B", "<protected-script.py>"]`, using the available fixed system `python3`.
The final operand must be a direct `.py` file in `validation_scope`, not an option or stdin selector; no additional arguments are admitted.
Implicit make/build entrypoints, Python `-m`, shell commands, alternate options and unclassified execution are refused rather than discovered or wrapped automatically.
Keep every validation entrypoint outside write scope; normalized path operands, including `./`, `..` segments and option values, cannot name a writable entrypoint.
Declare every transitive validation code/configuration input in `validation_scope`; it must be a nonempty exact-path subset of `read_scope`, disjoint from `write_scope`.
Every selected local validation command operand must belong to that protected scope.
Recognized test directories, test modules, `conftest.py`, pytest/build/package configuration and lock files are never writable repair targets, even if omitted or mislabeled.
These exclusions supplement rather than replace the parent's complete authority declaration; custom imported helpers and dynamic configuration still require explicit classification.
If the parent cannot enumerate that complete authority safely, stop instead of guessing, executing PR discovery code or labeling unknown inputs as product source.
Supply all needed validation source within read scope; the immutable head and source digests bind those inputs just as they bind product code.
Each operation has a finite timeout from one through 3600 seconds.
This path neither installs dependencies nor replaces the project's mandatory validation suite.

The source checkout must be clean, have exactly the selected head as `HEAD`, and use a canonical matching GitHub origin.
Before the whole-checkout cleanliness command, any configured Git `filter.*.clean` or `filter.*.process` executor, or an unavailable configuration query, refuses.
This includes handlers selected by unselected tracked files; never execute them, override the original configuration, or treat a failed filtered comparison as a safe read.
`check` reads only retained state and immutable local Git source; its `freshness` value is explicitly `retained_observation_only`.
It makes no provider call and is not a freshness, permission or acceptance receipt:

```sh
python3 -I -S -B "$REPAIR" check --state "$STATE" --request "$REQUEST" \
  --tools-manifest "$TOOLS_MANIFEST" --tools-digest "$TOOLS_DIGEST" --repository-root "$SOURCE_CHECKOUT"
```

After establishing the existing original subscription account, approved native ELF executable and digest, model/data-use suitability and exact provider/task authorization, explicitly run:

```sh
python3 -I -S -B "$REPAIR" run --state "$STATE" --request "$REQUEST" \
  --tools-manifest "$TOOLS_MANIFEST" --tools-digest "$TOOLS_DIGEST" \
  --repository-root "$SOURCE_CHECKOUT" --output-dir "$PRIVATE_EXTERNAL_RUN" \
  --native-executable "$APPROVED_CODEX_ELF" --native-executable-digest "$APPROVED_DIGEST" \
  --native-account-home "$ORIGINAL_CODEX_HOME" --provider-configured --task-authorized
```

Live mode first rereads and binds the exact finding body, then runs the existing authorized coherent GitHub collector and exact observation reconciliation.
It retains the enrolled bot allowlist and refuses another head, source revision, target, excluded author or inactive PR.
For a bounded offline source acquisition, `--snapshot "$EXPLICIT_SNAPSHOT"` uses supplied input instead and reports `supplied_snapshot`; it never claims authenticated GitHub acquisition.
Both modes bind the body to its retained digest and recheck source and finding after inference and candidate validation.
A separate operation lock serializes repair processing for the enrolled private state.
The intake state lock is released during inference, candidate validation and Git/source scans.
Short locked reads check the exact retained request and finding binding on both sides of an unlocked source scan.
Classification reloads the latest state under that lock, preserving receipts that arrived during inference.

The model receives only inert finding data, explicit requirements and selected immutable source.
Use the existing native subscription route with requested `gpt-5.6-terra` and medium effort, read-only execution, disabled tool features, bounded supervision and no retry, model/provider/account fallback or endpoint override.
Unexpected tool execution, malformed or ambiguous output and runtime/service failures stop dependent effects.
Require one ordered thread/turn lifecycle and one final agent message.
Every native error item, unknown event/item type, duplicate or misplaced lifecycle record, and data after completion stops before persisting a judgment or generating a candidate, even when a later message and completion look successful.
Do not special-case a startup configuration warning reported as an error; resolve its cause separately under the original account authority.
Require an exact repository/PR/item/revision/head/target binding and one through 16 evidence entries with exact source path, SHA-256 and valid line interval.
These checks establish structural correspondence, not semantic truth or model reliability.
Persist the judgment as `model_advisory`, distinct from unchanged `analyst_declared` decisions and formal independent-review receipts.
Keep earlier decisions and all original observations.
`partly_valid`, `unsubstantiated` and `specification_decision` end with `no_candidate`.

Only `valid` allows a separate model call returning complete replacement text for exact allowed files with matching original digests.
Model output supplies no executable command, scope change or validation change.
The existing sandbox runner's full validation-authority path predicate and the explicit parent-owned `validation_scope` both apply before inference; conservative additional exclusions never replace that predicate.
The existing Bubblewrap exact-file shadows generate a patch in an inert temporary source snapshot, without credentials or shared network.
Each fixed validation command runs separately in a fresh credential-free, network-isolated candidate snapshot.
Before each validation, the parent initializes a new Git repository/index from only those selected candidate files; it never copies original Git metadata, history, remote configuration, hooks, user configuration or credentials.
Synthetic repositories use an empty initialization template, and parent Git operations and validation environments disable system attributes so ambient attributes cannot normalize the selected bytes.
Git-dependent validators therefore inspect a synthetic selected-file repository, not the original full project or its history.
This bounded check does not replace any complete project mandatory validation.
Only all observed zero exit statuses yield `validated_candidate`.
A nonzero validation yields `candidate_validation_failed`, keeps the unapplied patch and observed command/exit/output digests, and returns nonzero.
Missing results, interruption or another failure never establish validation success.

All model/process evidence, the patch and the final report are private outside both the product and tool repository worktrees.
The output directory is new, owned and mode0700; retained files are mode0600.
Candidate workspaces are explicitly allocated beneath that already checked private output directory, never beneath ambient `TMPDIR`.
Record requested model separately from `provider_resolved_model: not_observed` and explicitly retain missing external transcript/hook sources.
After a missing output or interrupted run, inspect the retained report and advisory state before deciding any next explicit operation.
The workflow has no automatic recovery or retry.
Every result is `advisory_only`, with `grants_authority: false`, `applied: false` and no formal independent review.
It never applies to the product checkout, changes its Git refs, commits, pushes, replies, merges or enables deployment.
Independent review, complete project validation, candidate acceptance and any publication remain separately authorized parent operations.

## Explicit Serialized Operation And Restart

`run` is one explicit local cycle, not a scheduler or resident worker.
Its optional `--operation-id` is a bounded plain identifier; without it, the canonical request digest supplies the identity.
Repeating that identity returns its verified retained outcome without another model call, classification, candidate validation or output directory.
The supplied new output path is unused for such a retained result.
Only a separately explicit identifier can request another cycle, and only after the active operation has an intact terminal report.
Neither a new identifier nor an edited request bypasses uncertain prior progress.
Enrollment is the caller-selected private intake state; copying it elsewhere does not establish shared cross-state coordination.

Add `--collect-pending` to a live `run` only after the unchanged exact GitHub read authorization.
It reuses the existing grouped collection to serve the hints pending at that acquisition together before judgment.
The existing later finding/head/source freshness checks remain required; this flag does not suppress those reads.
Offline `--snapshot` cannot be combined with pending collection.
Hints arriving during inference remain pending for a later explicit acquisition.

Durable progress is stored beside the intake file in `<state filename>.repair-operations`, owned and mode0700.
The separate persistent lock, active pointer and digest-named operation records use the existing owned, single-link, mode0600 atomic/fsynced storage.
Readers enforce exact mode0600, ownership and single-link regular-file status on the opened descriptor before and after reading; permission drift never counts as private evidence.
The state parent is fsynced before processing so the progress directory entry survives a filesystem crash, including concurrent first openers.
A new generation durably reserves its active pointer before writing the prepared record; a missing active record or a nonterminal record disagreeing with that pointer refuses.
Before a new operation, the reserved storage is checked for malformed or unresolved orphan records; they cannot be skipped by selecting another identifier.
Every retained completed record's private report bytes must still match its stored digest before a new generation; older terminal reports cannot be skipped merely because another operation is active.
Each record retains the operation identifier, exact canonical request digest, finding binding, source digests, original absolute output directory, tool-manifest digest, phase and terminal report digest.
Phases are `prepared`, `finding`, `judgment`, `replacement`, `candidate_validation`, `complete` and `uncertain`.
The tool digest identifies the closure recording that operation; a retrospectively adopted report separately retains its original generation-tool digest.
Changed source, request, terminal report, unsafe private storage or invalid progress refuses instead of silently starting again.

After restart, reconcile the original request and source explicitly:

```sh
python3 -I -S -B "$REPAIR" reconcile --state "$STATE" --request "$REQUEST" \
  --tools-manifest "$TOOLS_MANIFEST" --tools-digest "$TOOLS_DIGEST" \
  --repository-root "$SOURCE_CHECKOUT" --operation-id "$ORIGINAL_OPERATION_ID"
```

With no identifier, `reconcile` selects the active operation, or the canonical request identity when no pointer exists.
It performs only local retained-input and artifact checks: no GitHub read, model call, candidate validation, source apply or formal acceptance.
A complete, matching retained report completes progress even if the process stopped before its final progress write.
A missing report or output directory becomes `interrupted_unknown`/`uncertain`, returns nonzero and blocks another generation; earlier model consumption remains unknown.
Such output retains `historical_inference_started: not_observed` and separately reports `reconciliation_started_inference: false`; it never infers unused past model work.
Preserve the original evidence for parent investigation; never delete progress or mint an identifier to reset that boundary.
Malformed or changed evidence refuses without claiming completion.

For one already completed pre-existing candidate, explicitly add `--candidate-dir "$ORIGINAL_CANDIDATE_DIR"` with an unused operation identifier.
Adoption requires the exact existing `validated_candidate` report, request, source and candidate artifact bindings.
It records those retained bytes without running inference or modifying the original report or source.
It does not override an independent quality rejection or confer acceptance: `grants_authority` and `applied` remain false, and formal review remains `not_performed`.
A complete reconciled outcome marks `operation.freshness: retained_observation_only` and `operation.inference_started: false` for this invocation only; it is neither a current GitHub observation nor a claim about zero historical consumption.
The unchanged `verify-acceptance` path below is still required to check any separately completed formal parent acceptance.

## Verify An Existing Formal Parent Acceptance

`pr-review-repair.py verify-acceptance` connects one retained advisory candidate to an already accepted canonical parent execution.
It performs no new review, validation, source apply, commit, lifecycle transition or remote write.
The parent must first use the unchanged project workflow for independent exact-target review, every declared mandatory validation command, commit and canonical implementation acceptance.
Selected candidate validation and auxiliary quality assessments never replace those gates.

Use the existing sealed tool manifest flags, `--state`, `--request` and `--repository-root` for the unchanged public-head source checkout.
Supply the private `--candidate-dir`, the canonical parent `--accepted-repository-root`, its external `--accepted-execution-state`, and a new private `--output-dir`.
The input artifacts must be owned, regular and private outside the tool, immutable-source and accepted-repository worktrees.
The accepted repository must retain the adopted `necessity-1` parent-direct controller and policy bound by that execution; missing, incompatible or changed controls refuse without automatic adoption or fallback.
The sealed closure includes the existing canonical history readers and their control dependencies; copied code stays read-only while preserving executable metadata required by the existing adoption verifier.

The original published parent plan must bind the exact request, patch and original requirements in its protected `## Decisions` section:

```text
- Bind advisory PR request sha256:<request-digest> and patch sha256:<patch-digest>.
- Candidate requirement: <each original requirement verbatim>
```

Use the retained report's actual `request_digest` and candidate `patch_digest`, not a hand-reconstructed JSON encoding.
Each binding and original requirement line occurs exactly once in that protected section; mutable Validation Notes or similar prose are not substitutes.
The parent source may differ from the public PR head only in its exact plan and active-plan index.
Its exact declared product scope and every actual accepted product change must match the candidate.
Every accepted-repository diff uses `--no-ext-diff --no-textconv`; local external-diff and text-conversion drivers never run during this read-only verification.
Patch data is interpreted only in a new private network-isolated Git index, never applied to either source.
Original and resulting regular-file modes and blobs, including unchanged validation inputs, must equal the immutable canonical source and accepted commits.

The existing canonical readers verify the accepted history, maintained genuine independent-review evidence and clearing verdict, registry prefix and reviewer admission, and complete unchanged focused/authoritative witnesses.
Archived plans and relocated evidence use the existing maintained-history verifier, not fresh-admission readers or recreated records.
Historical generation-tool provenance remains distinct from the current verifier closure and never grants authority.
The result binds the exact original owned report bytes in `candidate_report_digest`; the same bounded report is reread before success, and changed or missing bytes refuse rather than substituting a newer report.
Before success, `--provider-configured --task-authorized` permits only a coherent fresh GitHub GET observation of the same repository, PR, head, finding, revision and target, using the live-mode ordering above.
After the fresh observation, rerun the complete canonical history verification and candidate mapping and require their proof, state bytes and mapping to match the initial result.
Missing or invalidated control, journal, archived plan, review, registry or validation evidence must refuse even when the top-level execution-state bytes remain unchanged.
Missing, stale, different, tampered or incomplete evidence refuses and preserves the source, intake state, parent execution and original candidate.
Without CI selectors, complete matching evidence emits `outcome: verified_existing_parent_acceptance` and `formal_acceptance_verified: true` in the private `verification.json`.
This reports the existing parent decision; `grants_authority` and `applied` remain false.
A later separately authorized effect still needs a new source/permission check; this observation neither authorizes publication nor closes latest-required-CI or external-effect recovery obligations.

### Optional Caller-Selected CI In The Fresh Observation

Only `verify-acceptance` accepts repeatable `--required-check NAME`, `--required-status CONTEXT` and `--required-check-app APP_ID:NAME`.
Select at least one to request a combined result; the expected head comes from the exact bound request.
No selectors preserve the existing output, exit behavior and absence of a CI claim.
Validate selector syntax, uniqueness and bounds through the existing CI evaluator before creating an output directory or contacting GitHub.
That preliminary evaluation uses retained state only to validate the selection; its saved outcome never decides current CI success.

Evaluate the same coherent normalized GitHub observation already acquired for this verification, without another collection or a persistent intake-state replacement.
Reuse the existing exact-name, App-ID, missing, unknown-producer, ambiguous-rerun and unfinished/failed outcome rules.
The `selected_ci` record carries that evaluator's head, target, observation time, matching IDs, outcomes and `requirements_source: caller_declared`, with `scope: fresh_github_observation` and `provenance: github_get`.
This record does not establish actual branch-protection requirements, authenticated check execution, a latest rerun or future freshness.
Separate GitHub endpoints still do not form an atomic snapshot.

Complete every existing post-acquisition canonical-history, source, mapping, state, patch and report check before returning either combined outcome.
Only intact canonical proof sets `formal_acceptance_verified: true`.
With that proof intact, all selected CI uniquely successful yields `selected_ci_verified: true`, `outcome: verified_existing_parent_acceptance_and_selected_ci` and exit0.
An unsuccessful selection instead yields `selected_ci_verified: false`, `outcome: selected_ci_not_successful` and exit1, with the existing verified parent acceptance retained separately.
Both outcomes are structured on stdout and in the private `verification.json`; neither grants authority or applies a patch.
Invalid selectors or failed acquisition/source/canonical evidence keep the existing refusal path and never claim a completed combined result.
In particular, unsuccessful CI cannot short-circuit a later canonical-evidence refusal into confirmed acceptance.

This adds no inference, scheduler, remote writer, push, CI configuration, reply or deployment.
A successful combined observation remains subject to fresh checks and separate authority immediately before any later external effect.


## Remaining Integration


Scheduled or resident acquisition/repair, cross-enrollment scheduling, single remote-writer ownership, trusted publication, latest-required-CI closure and external-effect crash reconciliation remain separate required integration work.
Before operating those paths, fix the deployment target, permitted authors/bots, write scope, mandatory checks, model/data-use suitability, finite operating allowance, authentication and durable Actions storage with the owner.
Do not enable them by changing this advisory artifact or copying another project's permissions.
