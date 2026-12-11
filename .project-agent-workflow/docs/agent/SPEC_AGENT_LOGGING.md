# Agent Logging

## Purpose

Agent logs are local evidence for audit, replay, debugging, and handoff work.

They do not replace `docs/plan`. Keep plans as the durable summary and decision record. Use logs as source evidence that a plan, review, or later agent can reference by run id when deeper inspection is needed.

## Paths

- `.agent-logs/`: raw run logs, manifests, redaction reports, and derived compressed views.
- `.agent-artifacts/`: large local artifacts produced or collected during agent work.

Both paths are local-only and ignored by Git by default.

## Raw Log Scope

Raw logs should capture observable work evidence when available:

- user requests and assistant-visible messages;
- tool calls, commands, stdout, stderr, and exit status;
- changed paths, diffs, validation commands, and validation output;
- referenced files, plans, issue ids, URLs, or external task ids;
- follow-up decisions and unresolved risks.

Do not invent or reconstruct missing internal reasoning. Record what is observable.

## Hybrid Log Sources

Use a hybrid model when multiple log sources are available:

- `external_transcript`: primary full-turn source provided by an outer runtime or API wrapper.
- `codex_hooks`: best-effort repo-local lifecycle and tool-event source.
- `manual_evidence`: optional manually added excerpts or artifacts, not a substitute for transcript coverage.

External transcript logs are primary for reconstructing user and assistant turns when available.
Codex hook logs corroborate lifecycle and tool activity but remain best-effort.

Generated projects own the transcript ingestion contract and manifest validator.
They do not own a specific external capture runtime.

Transcript records are written to:

```text
.agent-logs/<run-id>/raw/transcript.jsonl
```

Each transcript JSONL record must include at least:

- `schema_version`
- `record_type`
- `created_at`
- `run_id`
- `turn_id`
- `role`
- `content`
- `metadata`

Allowed transcript `role` values are `user`, `assistant`, `tool`, and `system_event`.

Transcript ingestion must redact secrets before writing, or mark the transcript source with `redaction_status: "pending_review"` in `manifest.json`.

Use `.project-agent-workflow/scripts/import-codex-transcript.py` to normalize an external Codex session JSONL transcript into:

```text
.agent-logs/<run-id>/raw/transcript.jsonl
```

The importer updates `manifest.json`, `coverage.external_transcript`, and `redaction-report.md` through `.project-agent-workflow/scripts/agent_log_manifest.py`.
It writes normalized transcript records, excludes reasoning content items, and defaults automatic redaction to `pending_review`.
Use `redacted` only after review or a deterministic project-specific check establishes that the stored data class is safe.

For `response_item` records, legacy `function_call` and `custom_tool_call` become `tool_call`; their corresponding output records become `tool_result`.
Custom call content keeps the written `name`, `call_id`, optional `namespace`, and freeform `input`, without presenting that input as parsed `arguments` or executed commands.
The metadata copy of a custom call/result `call_id` uses the same bounded redaction as the ID in custom call content.
An optional custom result name is retained through the same redactor in `metadata.tool_name`; its output content keeps the existing result format.
These selected fields use the existing secret redaction and string bounds, not a wholesale export of `encrypted_content` or internal passthrough metadata; existing allowlisted turn/session identifiers stay supported.
The deterministic tool-call proxy counts recognized call records, not results, unique call identities or successful executions, and does not infer unavailable usage or model execution.
Custom tool payloads do not supply provider usage, even when structured result content contains `usage` keys; separate established telemetry records remain eligible.
Existing legacy projections, input custody and no-overwrite/explicit-overwrite behavior stay unchanged; retained historical runs are not re-imported to upgrade their evidence.

## Hook Logging

Generated projects include `.project-agent-workflow/hooks/agent_log_event.py`.

Generated projects include `.codex/hooks.json` only when `codex_hooks_mode` is `enable_local_logging`.

When Codex hooks are enabled, the hook records allowlisted metadata for `SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `PreCompact`, `PostCompact`, and `Stop` events.

For staged review, a runtime may emit `ReviewPacketStart` with the reviewer session id, the canonical review packet digest, and the inherited turn count. Only this explicit runtime event, or its normalized external-transcript equivalent, may establish review turn zero. `SessionStart` alone and caller-authored receipt fields do not establish it.

The reviewer's own `UserPromptSubmit` hook may produce that observation when its first submitted prompt declares the packet.
Put any reviewer instructions before exactly one line `ReviewPacket: sha256:<64 lowercase hex digits>`, followed by the packet JSON and no trailing non-whitespace text.
The hook recomputes the digest using sorted JSON keys, compact separators and ASCII escapes, and emits nothing for a missing, invalid, oversized (over 256 KiB UTF-8), or mismatched declaration.
It counts prior `UserPromptSubmit` records for that same session in the run's event log under the append lock and writes `ReviewPacketStart` only at zero inherited turns.
A later prompt, including one after a resumed `SessionStart`, cannot produce a packet-start observation; unreadable or ambiguous prompt history cannot establish turn zero.
This is evidence from the retained run history, not proof about another run or deleted evidence.
The hook appends the ordinary prompt metadata before the packet-start record under that same lock.
Both records retain only allowlisted metadata, never the prompt body or packet JSON; accepting `prompt` as an operational input does not allow it into any stored hook record.

Events with the same runtime session identifier use one stable run id unless `CODEX_AGENT_LOG_RUN_ID` or `AGENT_LOG_RUN_ID` explicitly overrides it.

Hook logs are written to:

```text
.agent-logs/<run-id>/raw/events.jsonl
```

The hook also creates or updates `manifest.json` through `.project-agent-workflow/scripts/agent_log_manifest.py` and maintains `redaction-report.md`.

On `Stop`, if Codex provides `transcript_path`, the hook attempts a best-effort call to `.project-agent-workflow/scripts/import-codex-transcript.py`.
This promotes the external transcript to the primary local source while keeping hook event logs as corroborating evidence.
If the path is unavailable or import fails, the hook must still succeed and the manifest must keep `external_transcript` in `missing_sources`.

Hook logging is best-effort and must not block agent execution.
Persist only allowlisted scalar metadata such as session, event, and tool names; do not persist prompt, command, result, response, or transcript content from hook payloads.
Mark retained automatically filtered metadata as `pending_review`.
If the hook payload does not contain assistant final text, internal reasoning, or a full transcript, the hook must not reconstruct it.

## Exclusions And Redaction

Never store credentials, tokens, private keys, `.env` contents, or deployment secrets in raw logs.

Redact unnecessary personal data, secret-bearing environment values, unavailable internal reasoning, and oversized binary payloads. For binaries or very large generated outputs, store a path, digest, size, and short description instead of inline content.

When creating or modifying raw logs, add or update a minimal redaction report for the run. The report should state what was excluded, what was redacted, and whether any secret-like content required manual review.

## Manifest

Each run directory should include `manifest.json` when practical:

```json
{
  "run_id": "20260628T120000Z-example",
  "created_at": "2026-06-28T12:00:00Z",
  "task": "short task label",
  "plans": ["docs/plan/active/009-example.md"],
  "raw_logs": ["raw/session.log"],
  "transcript_log": null,
  "hook_event_log": null,
  "coverage": {
    "external_transcript": {
      "present": false,
      "path": null,
      "status": "missing",
      "redaction_status": "not_applicable"
    },
    "codex_hooks": {
      "present": false,
      "path": null,
      "status": "missing",
      "redaction_status": "not_applicable"
    }
  },
  "missing_sources": ["external_transcript", "codex_hooks"],
  "artifacts": [],
  "compressed_outputs": [],
  "redaction_report": "redaction-report.md",
  "pinned": false
}
```

Use stable relative paths.
Keep `raw_logs` as the backward-compatible aggregate list of declared raw log files.
Use `transcript_log` and `hook_event_log` for named hybrid source paths.
Use `coverage` for source-specific status metadata.
Use `missing_sources` to make absent transcript or hook sources explicit.
If a run is referenced by `docs/plan`, treat it as pinned.

Missing transcript or hook sources are warnings by default.
Validation may require complete transcript or hook coverage by using `.project-agent-workflow/scripts/check-agent-log-manifest.py --require-transcript` or `.project-agent-workflow/scripts/check-agent-log-manifest.py --require-hooks`.

## Resource Observations

Run manifests keep one bounded `resource_observations` object.

A review turn-zero claim must bind one `ReviewPacketStart` observation whose session id, packet digest, inherited turn count, and source-file digest match the review receipt.

- Store provider token values only when the provider transcript directly reports input, cached input, output, or reasoning tokens.
- Store model-response, compaction, helper-turn, and tool-call counts only from directly observable records or deterministic proxy counting.
- Keep every unavailable value as `not_observed`; never estimate tokens or convert proxy counts into token claims.
- Store only the digest of a directly observed root-session identity.
- Bind each observation to the SHA-256 digest of the source evidence file that produced it. The `evidence_digests` object maps `external_transcript` and `codex_hooks` to the SHA-256 of the raw source file at the time observations were derived. The verifier recomputes each declared digest and rejects mismatches. Observed identity or metrics without at least one bound evidence digest are rejected.
- Do not store prompts, response bodies, reasoning bodies, command bodies, environment values, or credentials in resource observations.

## Model Observations

Run manifests may keep one optional `model_observations` object. It is versioned independently of `resource_observations`, adds nothing to it, and is valid only when the run has at least one declared source file. A manifest without the object is valid legacy input.

Individual model statements stay on the records that reported them, as `metadata.model_observation` in `raw/transcript.jsonl` and `payload.model_observation` in `raw/events.jsonl`. The manifest object is a bounded derived summary of those records.

- Separate requested settings, runtime-reported settings, and provider-reported execution. `turn_context.model` and `turn_context.effort` are runtime-reported context. They do not establish that a caller requested the value or that a provider resolved and executed it, so the requested and provider-reported slots stay `not_observed` for the currently supported sources.
- Declare what each source shape can observe, and keep the producer and the reader on that one declaration. A transcript `turn_context` shape reports a runtime statement and its turn identity, a transcript `session_meta` shape reports provider context and a session identity, and a hook event reports a runtime statement and a session identity. The producer leaves an unavailable slot `not_observed`, the reader rejects a stored record that claims evidence its source shape cannot hold or that arrives in the wrong file, and such a record is reported as `unknown_source_shape` rather than silently skipped.
- Bind an observation to the shape its own record reports. A record reports one source shape, named by its record type, and an observation is read only when that type names the shape it claims. The record type is written by the source and read by unrelated parts of the importer, so a record cannot grant itself a shape it never reported, and a turn record cannot present its session's provider context as though the turn had reported it. A record whose observation does not match its reported shape is reported as `unknown_source_shape` and contributes nothing.
- The transcript and the hook log are the evidence of record. Verification establishes that the summary says exactly what those files say and that each record stays inside what its own shape can observe. It does not establish that the files themselves were never rewritten, so treat a source file as evidence only while its custody is intact.
- Reject a stored record whose shape drifted from the contract. An unexpected top-level field, and a stored value that the producer would have refused, each invalidate the whole record, so a hand-edited log cannot present unverified text as observed evidence.
- Keep `model_provider` and `cli_version` in `provider_context`. They describe the environment that reported a value; they are never proof that a provider executed a model.
- Preserve exact model identifiers. Never infer an alias snapshot, a default model, or a model from a role, profile, or agent name.
- Supported sources are the transcript `turn_context` and `session_meta` shapes and bounded hook `model` and `effort` values. An unrecognized record stays unobserved. Do not scan arbitrary nested objects or message bodies for model-looking strings.
- Retain `turn_id` and `root_turn_id` as distinct identifiers, and keep explicit parent links only where a source supplies them. A root turn id, a source-line fallback, or a timestamp never establishes a parent session or an actual turn, and the last observed model is never carried across a missing boundary, an independent session, a tool result, or a helper execution.
- Bind every statement to the source it came from: the recomputed SHA-256 of the evidence file, the record position within that file, and the original `source_line` where the source supplied one. Use hashed session identities in the summary.
- Verify the summary by recomputing it from the declared source files and requiring an exact match, not by checking the file digest alone. A matching digest proves only that the bytes are unchanged. Exact recomputation rejects a forged statement, a fabricated provider value and an inflated count, and equally rejects a summary that omits evidence the sources hold.
- Recompute the summary from the source records on every accepted update, so a repeated import or an appended hook log leaves no stale digest and no duplicate entry. Keep conflicting statements about the same scope available instead of choosing a winner.
- Bound the summary: at most 64 statements, at most 8 provider-context values per field, at most 128 characters per value, and at most 8 MiB per scanned source file. Report every bound that actually dropped evidence, so a consumer can tell bounded evidence from complete evidence. Report omitted, malformed, and unsupported evidence through the bounded diagnostic codes `malformed_value`, `unsupported_type`, `value_too_long`, `unknown_source_shape`, `statements_truncated`, `provider_context_truncated`, `source_unreadable`, `source_too_large`, `record_unparsable`, and `redacted_value`.
- Refuse a value instead of rewriting it. A secret, a redaction marker, a control character, and surrounding whitespace each make the value unusable, because a substituted marker or a trimmed string would publish an identifier no source reported. A refused value is also dropped from the raw record, so the allowlisted `model` and `effort` keys cannot retain unbounded or sensitive text.
- Report a declared source that is oversized, undecodable, or otherwise unreadable as `unreadable` with a null digest, zero counts, and no statements. Check the size before reading, so an oversized source costs no read. Evidence that cannot be bound to a digest is not recorded, and evidence from the sources that remain readable is kept.
- Persist no prompts, response bodies, reasoning bodies, command bodies, environment values, credentials, or external transcript paths in model observations. Hooks stay best-effort and never block execution; `.project-agent-workflow/scripts/check-agent-log-manifest.py` rejects a malformed or unbound record outright.
- A model observation is not a token count. `resource_observations` version 1 keeps its exact shape, counter interpretation, and totals, and no aggregate usage is reattributed to a model.
- Do not reimport or migrate existing logs to add model evidence. Missing evidence stays missing.



`.project-agent-workflow/scripts/summarize-agent-run.py` reports observed resources from explicitly supplied local records. It is advisory derived information, never acceptance, review, or validation evidence.

- Supply each record on the command line. The command discovers no session, reads no home directory, deletes no log, calls no model, and needs no network or external service.
- Fail a malformed input record, and an aggregate that cannot be rendered, with a bounded error rather than an unhandled exception. Write the report as the bytes already checked against the output bound, so the encoding the surrounding environment configured for the output stream cannot turn a valid report into an unhandled failure.
- Fail a malformed input record with a bounded error rather than an unhandled exception. Nesting depth and numeric length are attacker controlled within the input bound, and a number can be valid JSON yet too large to represent, so refusing them is part of reading the record, not an internal fault.
- Supported inputs are run manifests, sandboxed-runner candidate manifests, and plan execution state records through their declared schema versions, plus explicit OMP, execution-journal and raw review-receipt inputs through the optional roles below.
- The report is written to stdout only. Save it yourself under `.agent-logs/` or `.agent-artifacts/` when a run needs a durable copy.
- At most 32 total files across manifest/state, evidence, OMP, execution-journal and review-receipt inputs are accepted, and the report is bounded at 256 KiB. Manifest/state, raw evidence, execution-journal and review-receipt files have an 8 MiB bound; OMP sources use the separate bounds below. A symlinked leaf, nonregular or oversized file, or a malformed manifest/state record rejects the report before stdout. OMP/journal partial-input behavior remains as specified below. Source-specific anchored acquisition guarantees below do not upgrade legacy readers.
- Pass raw evidence with `--evidence` to bind a declared `evidence_digests` value to its source bytes. A supplied file that matches no declared digest, an unreadable supplied file, a malformed digest, an unsupported schema, and a malformed record each reject the whole report with a nonzero exit.
- Totals keep their unit and provenance. Provider token values and deterministic proxy counts are never merged, an observed zero stays a measurement, and a missing value stays `not_observed` instead of becoming zero.
- Runner duration, per-attempt duration, and ledger elapsed checkpoints are different measurement boundaries and stay in separate totals. Every total is reported beside its record coverage.
- Billed cost, human intervention, phase durations, replan counts, and total wall clock stay `not_observed` unless a supplied record observes them directly. The command performs no price lookup and no inference.
- The report carries a `model_evidence` section when a supplied run manifest declares `model_observations`. A manifest written before that contract is valid input and is counted as carrying none.
- Report requested, runtime-reported, and provider-reported statements separately, each beside its source kind, its execution identity, its source coverage, and the record position it came from. Carry that provenance in every supported output format, because a reader of the default format has to be able to reach the record that made the claim.
- Verify a summary by rebuilding the whole object with the producer that wrote it and requiring an exact match, not by checking the file digest alone. A matching digest proves only that the bytes are unchanged; it cannot detect a forged statement, a fabricated provider value, an inflated count, a forged diagnostic, or a summary that omits evidence the sources hold. Rebuilding with the producer also keeps its ordering, deduplication, truncation, and identity counting authoritative instead of reimplementing them in the reader, so bounded producer output still verifies.
- Verify per manifest, all or nothing. A summary is derived from every declared source together, so one missing source leaves nothing to check the remainder against. A manifest is reported as `recomputed` only when every declared source was supplied with `--evidence` and the rebuild matched exactly; otherwise every reported model component stays `declared_only`, which is an unverified claim. A rebuild that differs rejects the whole report, and supplied evidence that cannot be rescanned is rejected rather than reported.
- Take the source set from the manifest's own declared source files, not from the digests the summary happens to carry. A summary that omits a declared source names fewer sources than the producer read, so rebuilding it would confirm a narrower claim than the manifest makes, and a declared source the producer could not read leaves no bytes to rebuild from. Either way the manifest stays an unverified claim rather than a rejected one.
- Preserve the manifest's source-path relationships when rebuilding. Two source kinds naming one file were read as one file, so rebuilding them as two would confirm a run that could not have happened, and one path declared with two digests describes a run that could not have happened either.
- Rebuild from the bytes whose digest was verified, not from the supplied path. Rereading a path after hashing it would let a file that changed in between bind one version's statements to another version's digest, so the reader rebuilds against a private snapshot of those exact bytes, which also holds the rescan inside the bound the bytes already satisfied.
- Label every reported model component with the verification state of the manifest it came from, including a source the summary carries no digest for, and record a deduplicated statement against each manifest that supplied it. A verification label states what a manifest was checked against, so absence belongs to the coverage status and the missing digest instead. A statement collapsed across manifests otherwise takes the label of whichever manifest happened to be read first.
- Compare a rebuilt value to a declared value by type as well as by value, because `true` and `1`, or `1` and `1.0`, would otherwise pass as an exact match for a value the producer could never have written.
- Bind a statement to the file that can hold its shape. A source kind is readable from exactly one container, so a statement pairing a shape with an evidence source that never holds it names a record that could not exist and is rejected.
- Repeat every producer refusal on read. A stored value matching the producer's secret patterns, a redaction marker, a control character, a padded identifier, or an overlong string is rejected rather than reported, and report text that cannot be encoded rejects the report instead of failing unhandled. Those patterns recognize known credential shapes rather than every secret, so the refusal bounds what a stored value may look like and never certifies that a reported value carries no sensitive content.
- Refuse text that would corrupt or spoof the rendered report, in a record identifier as well as in an observed value. The report is line oriented, so an embedded newline forges a report line, a Unicode line or paragraph separator forges one for any reader that honours it, and a Unicode formatting character such as a bidirectional override reorders what a reader sees.
- Confirm an execution scope only from a shape that names a turn. One session reports many executions, so a session identity alone does not make two statements comparable.
- Call two statements incompatible only when they state different values for the same attribute and evidence class within the same confirmed execution scope, or at the same record position in the same source bytes. A statement whose scope is unconfirmed is counted and named, never compared against an unrelated turn or session. Different turns reporting different models are not a conflict.
- Deduplicate by source digest, record position, and the whole claim a statement makes, so the same record supplied through several manifests is counted once while two manifests making different claims about one record stay separately visible and are reported as a record-position conflict.
- Reject a statement that names a source with no evidence digest, because nothing could ever verify or refute it.
- Bind each statement to what its own source shape can observe. A shape reports only its declared evidence classes and its declared execution identities, so a runtime context statement can never arrive as a requested or provider-confirmed one, and a session-scoped shape can never name a turn. A statement that claims either is rejected.
- `resource_observations` version 1 totals, provenance, maxima, coverage, and input limits stay exactly as they were. A model statement names an observed model, never its resource usage, so `per_model_token_totals`, `per_model_billed_cost`, and `per_model_completed_task_counts` are reported as unavailable rather than derived by dividing a run-wide total across model names.

## Observation Input Responsibilities

The shared input primitives have one canonical owner; OMP interpretation is not a general-purpose input library.

| Module | Responsibility |
| --- | --- |
| `agent_log_manifest.py` | Resource metric names and model-observation schema/source interpretation |
| `observation_inputs.py` | Anchored acquisition, post-read source identity, acquisition errors, duplicate-key rejection and numeric JSON hooks |
| `omp_session_observations.py` | OMP record interpretation, response timing, statistics and OMP-specific bounds |
| `execution_journal_observations.py` | Journal schema, checked-prefix decoding, digest checks, reference lookup and execution-run assembly from parsed records |
| `summarize-agent-run.py` | Explicit source-role selection, snapshot validation, opaque receipt digests and CLI output |

Execution-run assembly consumes already parsed legacy/schema8 records and the caller's explicitly selected digest indexes without opening files or validating records.
Snapshot validation, original exceptions and input-role/decoder boundaries remain in the shared summary implementation.

The summary takes its ordered resource metric names from the already imported producer rather than maintaining a second field list.
The metric-unit helper and metric, duration and explicit billed-cost aggregation stay in the summary, along with the original schema, provenance, missingness and refusal checks.

The three consumers import shared primitives directly from `observation_inputs.py`, not through the OMP reader.
The root entrypoint delegates to the same installed summary and shared module rather than maintaining another copy.
Each caller retains its own accepted source roles, input bounds, JSON decoder selection, schema checks, partial-input rules and exception-to-CLI behavior.
This separation does not strengthen legacy readers or verify evidence provenance.

During template maintenance, the root policy checker inspects direct imports in exactly two declared stdlib-only leaves: `copier_plan_alignment.py` and `observation_inputs.py`.
It parses their ASTs without executing them, rejects relative and non-stdlib imports including nested imports, and does not claim a dynamic dependency closure or knowledge of external Python consumers.

## Explicit Execution Snapshot Views

The same positional input accepts legacy schema6 execution records and explicitly selected schema8 snapshots. A schema8 file supplies retained `current_work` references, not the journal itself:

```sh
python3 .project-agent-workflow/scripts/summarize-agent-run.py "$EXECUTION_STATE" "$RUN_MANIFEST" --format json
```

- JSON adds `projection` to that execution run; default text carries the same metadata. Every schema8 statement, including its reported state and counts, remains `declared_only`. Journal integrity, receipt acceptance, causal attribution and execution authority are not verified. Use the adopted `plan-execution-state.py current-work` for actual workflow decisions.
- `event_count` uses the declared journal count, with `event_count_source: declared_journal`; the empty compatibility `events` array is not zero lifetime activity. The six `run_counts` describe this snapshot's `current_work` only, never all historical consumption.
- Retain every current-work reference slot, including interrupted-correction start and disposition, ordered by sequence with JSON pointers and exact event/target digests. An empty target string is the producer's unavailable-target marker. Null slots describe currently absent references, not proof that an operation never happened or that old failures disappeared. This is not complete operation history.
- Emit only selected reference metadata and review severities, never evidence bodies, commands, causes, strategies or private journal/receipt/reference paths. Follow none of those paths. Missing counters, malformed reference metadata, impossible sequence bounds and contradictory reference identities reject the whole report before stdout.
- An optionally supplied manifest matches only when its exact input-byte digest equals the review's declared `manifest_digest`. `matching_bytes` establishes bytes alone, not a verified receipt, review, session identity or target acceptance; changed bytes at the same name/path do not match. No declared manifest digest stays `not_observed`.
- Explicit OMP inputs may accompany snapshots and manifests, but names, timestamps and display order never establish correspondence or a causal link between them. Existing legacy/resource/model/OMP behavior, measurement boundaries and input/output limits remain unchanged.

### Explicit Review Receipt Byte Correspondence

An operator-selected file supplies opaque raw bytes for comparison, not a parsed or authenticated receipt:

```sh
python3 .project-agent-workflow/scripts/summarize-agent-run.py "$EXECUTION_STATE" --review-receipt "$RAW_REVIEW_FILE" --format json
```

- Repeat `--review-receipt` only with at least one explicitly selected schema8 snapshot. This role hashes the complete selected regular-file bytes, including empty, binary or non-JSON files; it never parses, normalizes or executes them, follows declared receipt/reference paths, or invokes a controller or receipt validator.
- Compare only the retained review's optional `current_work.review.evidence.receipt_digest` declaration to those raw SHA-256 values. A present valid digest with selected equal bytes is `matching_bytes`; with no equal selected bytes it is `no_matching_bytes`. A missing/null declaration stays `not_observed`, never a match between missing values. Malformed additional digest metadata rejects before stdout only when this role is requested.
- In this opt-in mode, selected schema8 snapshot objects must have unique JSON keys, including every ancestor of the retained declaration. Refuse duplicate-key ambiguity before stdout with the existing strict object hook over the same already-read bytes. This does not change legacy/manifest/candidate decoding or parse the opaque raw receipt files; without the role, snapshot decoding is unchanged.
- JSON adds `review_receipt_inputs` with role-local 1-based `input_number`, `source_digest` and `source_bytes`. Retained review references add `receipt_digest`, `receipt_input_match` and `receipt_input_numbers`; text carries the same correspondence and source references. Keep all matching selected input numbers, including byte-identical copies or repeated explicit paths; every supplied path still counts toward the shared input limit. Whitespace/BOM changes can change a raw digest even when JSON meaning would be equal.
- `receipt_verified` and `execution_authority` stay `not_observed`, even on a byte match. This is no authentication of a receipt, reviewer/session/target identity, acceptance, current permission, complete history, causal relationship or comparative effect. A null current review remains an absent reference, not proof that no review occurred. Use the adopted controller for actual workflow decisions.
- Acquire these raw sources through the existing component-wise anchored no-follow primitive, stream their hash within the per-file bound and check source identity after reading. Refuse unsafe, nonregular, oversized or observed-changing acquisition before stdout; emit no file bodies or private original/reference paths. Separate source reads establish no atomic multi-file snapshot. Preserve the shared input/output bounds and no-write/no-network behavior.
- Without the role, do not validate or project this additional digest or change default JSON/text/refusals. `--evidence` remains the separate run-manifest evidence role, including its existing refusal of an unbound supplied file; byte correspondence never replaces its verification.


### Explicit Retained Command References

`--command-references` requests retained schema8 command declarations without selecting any additional raw command-capture file. It requires at least one explicitly supplied schema8 snapshot.

```sh
python3 .project-agent-workflow/scripts/summarize-agent-run.py "$EXECUTION_STATE" --command-references --format json
```

- Reuse the existing `command_outputs` projection described below for `focused`, `authoritative` and `failure`, preserving each reference's pointer, sequence, event/target digests and one-based command positions. JSON and text expose only `command_index`, nullable `output_digest` and declared `exit_status`, never command strings, bodies or declared paths.
- Apply the same missing/null/empty, integer-status, known-malformed, same-event conflict and unique-key rules over the same already-read snapshot bytes. Keep the existing bounded positional reader's leaf-symlink refusal and identity checks; add no reader, discovery or controller invocation.
- With no `--command-output`, add no `command_output_inputs`, `output_input_match` or `output_input_numbers`: no raw command bytes were selected for correspondence. A declared status, including zero, is not execution or validation verification; existing `declared_only` and `not_observed` authority/causality remain unchanged.
- Combining both options preserves the existing raw-byte role and its output unchanged; that role already requests these declarations. Without either option, preserve default command-metadata decoding, output and refusals, all unrelated roles and the shared input/output/privacy/no-write/no-network bounds.

### Explicit Retained Command Output Byte Correspondence

`--command-output` is a repeatable optional CLI input selecting explicit opaque command-capture file bytes for retained schema8 output-digest correspondence. It requires an explicitly selected schema8 snapshot.

```sh
python3 .project-agent-workflow/scripts/summarize-agent-run.py "$EXECUTION_STATE" --command-output "$RAW_COMMAND_CAPTURE" --format json
```

- `command_output_inputs` is the optional report attribute listing selected raw command-capture input numbers, byte digests and byte lengths. Hash empty, binary and non-JSON regular files without decoding their contents. Reuse the anchored no-follow opaque reader; never open a declared capture/reference path or invoke a controller.
- `command_outputs` is the optional retained-reference attribute containing declared command positions, output digests, statuses and selected-byte correspondence, not verified execution. Project only the `focused`, `authoritative` and `failure` slots' `evidence.commands` arrays. Each entry carries its one-based `command_index`, optional `output_digest` and declared `exit_status`; never emit the command string or capture body.
- Missing/null command arrays are unknown (`null`); an explicit empty array is `[]`. Missing/null digests and statuses remain unknown. Zero, negative and nonzero integer statuses remain values, not a judgment of success. Refuse known malformed arrays/items/digests/statuses before stdout, even when another field is missing.
- `output_input_match` is a per-command attribute reporting exact selected-byte correspondence as `matching_bytes`, `no_matching_bytes` or `not_observed`. A missing/null digest is never a match between unknown values. A valid digest with no equal selected bytes remains `no_matching_bytes`, not an input acquisition failure or proof about the original command.
- `output_input_numbers` is a per-command attribute listing every role-local selected raw input number with equal bytes to the declared output digest. Keep all identical-byte copies/repeated paths and each retained reference pointer. Repeated slots for one event do not establish separate command executions. Independently known same-event command counts and per-position digests/statuses must agree; missing declarations do not erase known values or manufacture contradictions.
- Require unique JSON keys throughout selected supported schema8 snapshots, including command fields and ancestors, through the same already-read bytes. This does not change unrelated legacy/manifest/candidate decoding or decode the opaque inputs.
- Preserve32 total explicit inputs across all roles,8MiB per raw file,256KiB UTF-8 output, acquisition-change checks and no-write/no-network behavior. Unsafe/nonregular/oversized or observed-changing acquisition refuses before stdout without exposing private original paths or bodies; separate reads promise no atomic multi-file snapshot.
- Without either `--command-output` or `--command-references`, do not validate/project command metadata or change any default JSON/text/refusal or existing evidence, receipt or journal meaning. `--evidence` remains the run-manifest source-verification role. A byte match never verifies command execution, validation, source authenticity, current permission, complete history, resolved findings or comparative effect; `verification` stays `declared_only` and `execution_authority`/`causal_attribution` stay `not_observed`. Use the adopted controller for actual workflow decisions.

### Explicit Retained Diagnosis References

`--diagnosis-references` explicitly requests the existing diagnosis evidence declarations from selected schema8 snapshots. It requires at least one explicitly supplied schema8 snapshot.

- `diagnosis_references` is an optional object on the original `/current_work/diagnosis` reference, retaining its pointer, sequence, event and target digests. JSON and text expose only `failure_digest`, `review_receipt_digest`, `result`, `invariant_digest` and `reproduction_digest`, not evidence bodies or declared paths.
- Missing/null values remain unknown (`null`). A null diagnosis stays an absent reference in `null_slots`, not a fabricated operation. Accept only SHA-256 digests and the producer's declared results `confirmed`, `inconclusive` or `disputed`; reject known malformed additional declarations before stdout only when this option requests them.
- Require unique keys throughout selected schema8 snapshots, including the declarations and every ancestor, using the existing strict decoder over the same already-read bytes. Preserve unrelated legacy/manifest/candidate decoding, all existing optional roles, shared input/output limits and no-write/no-network behavior.
- Follow no evidence, receipt, reproduction, journal or controller path. Do not verify or compare these declarations, infer a causal relationship, clear a failure or grant acceptance/current permission. A declared `confirmed` result is not confirmed diagnosis here: `verification` remains `declared_only`, and `execution_authority`/`causal_attribution` remain `not_observed`. Use the adopted controller for workflow decisions.
- Without this option, do not validate/project these additional declarations or change default JSON/text/refusals. Existing receipt, command-output and journal options retain their own checks and meanings. No complete-history or comparative-effect claim follows from this view.

### Explicit Declared Accepted-Source References

`--accepted-source-references` requests per-run commit declarations from already-read schema8 snapshots and requires at least one explicitly selected schema8 input.

- JSON adds `projection.accepted_source_references`; text carries the same object. `snapshot` retains `/accepted_source_head` as its fixed source pointer and the declared `value`. `retained`, when present, retains `/current_work/accepted/evidence/accepted_source_head`, its value and the original accepted reference's sequence, event digest and target digest. The run's source-byte digest remains separate from commit and target identities.
- Missing/null values remain unknown (`null`). Preserve the producer's root empty-string unavailable marker as `""`, never a known commit. A null accepted slot gives `retained: null` and stays in `null_slots`; do not invent an operation or infer that acceptance never occurred.
- Accept known commits only as40 lowercase hexadecimal characters. Reject malformed known values, including an empty retained commit, before stdout even when the other declaration is missing. Two known unequal values also refuse before stdout without echoing supplied values; two known equal values give `matching_metadata`, while either unknown value gives `not_observed`. These are declaration comparisons, not verified acceptance.
- Use the existing unique-key schema8 decoder over the same acquired bytes, rejecting ambiguous declarations and ancestors only when this option is selected. Keep existing legacy/manifest/candidate decoding, bounded leaf-no-follow positional input acquisition,32-input/8MiB-source/256KiB-output bounds and no-write/no-network behavior. Read no declared path, Git object, controller, receipt or unselected source; emit no evidence body, command or private reference path.
- Without this option, do not validate/project the additional declarations or change default JSON/text/refusals or any old optional role. Keep `verification: declared_only`, `history: not_loaded`, and journal verification, execution authority and causal attribution `not_observed`. Commit equality establishes no authenticity, Git-object existence, workflow transition, actual acceptance, finding resolution, complete history, current permission or comparative effect; use the adopted controller for workflow decisions.


## Explicit Execution Journal Observations

Supply a schema8 JSONL journal explicitly to observe its operation metadata. A snapshot is optional and is related only when it too is supplied:

```sh
python3 .project-agent-workflow/scripts/summarize-agent-run.py "$EXECUTION_STATE" --execution-journal "$JOURNAL_JSONL" --format json
```

- Repeat `--execution-journal` for selected sources. Without it, existing output is unchanged. JSON adds `execution_journals`; default text carries the same source-bound observations.
- Read the complete bounded file through the existing anchored no-follow acquisition primitive and hash those exact bytes. Never open the journal path declared by a snapshot, event evidence, receipts, record directories or other discovered sources. No controller is loaded or replayed.
- After the supported genesis header, retain a contiguous prefix with supported event shapes/types, increasing recorded monotonic values and consistent recorded predecessor/content hashes. Show source digest, source lines, sequence, event/target digests, operation category counts, recorded elapsed/monotonic values and the latest observed event. These values do not measure provider latency, human time or wall-clock chronology.
- `complete_jsonl_input` describes only this file's supported parsed prefix, not authenticated journal integrity, a valid controller transition, a complete real-world history or successful execution. A malformed/unsupported/duplicate/conflicting operation or truncated tail stops the observed prefix, emits a line/code diagnostic and returns nonzero; later rows are hashed but never resume the prefix. Unsafe acquisition, malformed genesis and source/line bound violations reject before stdout.
- Relate only supplied schema8 snapshots with the same declared genesis. Compare each retained sequence/event/target reference against the observed prefix and retain its JSON pointer. Distinguish `matching_metadata`, `conflicting_metadata` and `not_observed`; uncovered declared prefixes or conflicting references return nonzero. Local hash relations and metadata correspondence are not source authentication, receipt acceptance, causal attribution or execution authority. Unmatched supplied snapshots remain explicitly unmatched.
- Never emit event IDs, evidence bodies, commands, causes, credentials or private reference paths. Do not infer workflow state, allowed actions, resolution of findings or correspondence to OMP sessions. Use the adopted controller for actual current-work decisions.
- Preserve the shared 32-input and256-KiB output limits. Each journal is bounded to8 MiB and each JSONL line to65536 bytes. Display at most20 event details with an explicit omitted count while category counts and latest observed metadata cover the observed prefix. These are parser/output safeguards, not operating or review ceilings. Identical source inputs count once; differing sources for one declared genesis refuse rather than merge.

### Declared Reconstruction Source Correspondence

Opt in to relate the reconstruction identities declared by selected journal genesis records, using only explicitly supplied sources:

```sh
python3 .project-agent-workflow/scripts/summarize-agent-run.py --execution-journal "$SOURCE_JOURNAL_JSONL" --execution-journal "$CHILD_JOURNAL_JSONL" --reconstruction-links --format json
```

- `--reconstruction-links` requires at least one explicit `--execution-journal` and adds only `execution_journals.reconstruction_links` in JSON or the corresponding advisory text. Without this flag, reconstruction metadata decoding and its projection remain disabled. Prefix indexing runs only when at least one relation option is selected.
- A declared reconstruction must carry consistent outer prior-execution and inner transition source-genesis/source-chain identities, distinct from the child genesis. Malformed identities and self/contradictory declarations refuse before stdout. Missing declarations or identities stay `not_observed`; an explicitly null prior execution or transition is `no_reconstruction_declared`, not a complete-history claim.
- Match the declared source genesis and source-chain digest only against an explicitly selected source's observed prefix. Include genesis sequence0/source line1 and older prefixes omitted from the20 displayed event details. Emit only child/source digests, selected input numbers and matched source sequence/line references, never declaration paths, contracts, evidence bodies or event IDs.
- An unselected source is `source_not_supplied`, never automatically opened. Absence of an opaque chain digest stays `not_observed` even when every selected line parses: file parsing completeness does not prove that a selected prefix covers the required source version. Actual contradictory declared identities or differing selected bytes for one genesis still refuse. Preserve the existing nonzero partial-input result; an already observed prefix may still have `matching_metadata`.
- Observe each declaration one hop only. Do not discover or require further ancestors, infer chronological/causal relationships or authenticate a reconstruction, policy, review, validation, ownership or current permission. Existing `complete` describes selected parsed inputs and metadata consistency, not coverage of all past executions; missing sources remain explicit unknowns.
- Preserve existing acquisition, byte/line/input/detail/output bounds and no-write/no-network/no-controller behavior. Optional prefix lookups are transient observation data, never public full event history or another state ledger.

### Declared Accepted Prior-Execution Source Correspondence

`--prior-execution-links` requests one-hop source correspondence for a journal genesis whose `prior_execution` declares `state: accepted` and an explicitly null `transition`. These are supplied declarations, not authenticated acceptance or permission.

```sh
python3 .project-agent-workflow/scripts/summarize-agent-run.py --execution-journal "$SOURCE_JOURNAL_JSONL" --execution-journal "$CHILD_JOURNAL_JSONL" --prior-execution-links --format json
```

- The option requires at least one explicit journal. JSON adds `execution_journals.prior_execution_links`, an array of source-correspondence rows; text carries the same metadata. Omit it to retain existing output/refusals, including reconstruction-only behavior.
- Compare only the declared outer `genesis_digest` and `event_chain_digest` with explicitly selected source prefixes. A supported declaration is `prior_execution`; its source is `matching_metadata`, `source_not_supplied` or `not_observed`. A match includes selected source input number, sequence and line, including sequence0/line1 and older prefixes omitted from event details.
- An explicitly null `prior_execution` is `no_prior_execution_declared`. Missing metadata/identities, another declared state, a missing transition or any nonnull transition remain `not_observed` for this role. Do not reinterpret repair, reconstruction or independent-work declarations.
- Reject a non-object prior declaration, malformed present outer digest or source-genesis self-reference before stdout. Check known malformed/self identities before an absent state, transition or second digest can hide them. Never echo the supplied bodies or paths in errors.
- A clean short prefix or absent opaque chain digest is not proof of contradiction, all history or a globally latest operation. Retain the ordinary nonzero partial-input result; an already observed matching prefix may still have `matching_metadata`.
- Both relation options may be selected together. They share one transient observed-prefix index per source while keeping their distinct declaration rules and output arrays. The existing reconstruction option alone is unchanged.
- Keep existing no-follow acquisition, duplicate-source handling, byte/line/input/detail/output bounds and no-write/no-network/no-controller behavior. Open no declared state path, receipt, contract or unselected ancestor, and emit no evidence body, event ID, command or private reference.
- Correspondence is metadata only. It does not authenticate execution, ownership, review, validation, cumulative history or current authority, order OMP sessions, settle findings, or establish efficiency. Keep `journal_verified`, `causal_attribution` and `execution_authority` as `not_observed`.

### Declared Parent-Validation-Timeout Source Correspondence

`--parent-timeout-links` is an optional caller-supplied CLI switch requesting declared parent-validation-timeout source correspondence from explicitly selected journal prefixes only. It requires at least one `--execution-journal`.

```sh
python3 .project-agent-workflow/scripts/summarize-agent-run.py --execution-journal "$SOURCE_JOURNAL_JSONL" --execution-journal "$CHILD_JOURNAL_JSONL" --parent-timeout-links --format json
```

- `parent_timeout_links` is the optional report attribute containing declared parent-validation-timeout source correspondence rows, not authenticated history or permission. JSON places it under `execution_journals`; text carries the same metadata. Without this option, existing default, reconstruction and accepted-prior output and refusals are unchanged.
- Recognize only a nonnull `prior_execution` declaring `state: diagnosis_required` and an object `transition` declaring `kind: parent_validation_timeout`. Compare the outer `genesis_digest` and `event_chain_digest` only with explicitly selected source prefixes. A supported declaration is `parent_validation_timeout`; correspondence is `matching_metadata`, `source_not_supplied` or `not_observed`. A match includes selected input number, sequence and line, including genesis and older omitted event details.
- `no_parent_timeout_declared` is an absence value for explicit null `prior_execution` or explicit null `transition` only. Missing declarations, qualifiers or source identities and other nonnull transition families remain `not_observed`. Neither absence nor a supported declaration proves what actually happened.
- Refuse non-object prior/transition metadata, malformed present outer digests and source-genesis self-reference before stdout. Check known malformed/self outer identities before missing qualifiers or another missing identity can hide them; never echo private bodies or paths.
- A clean short source or an unobserved opaque chain digest is not a contradiction or full-history claim. Preserve ordinary nonzero partial-input results while retaining any already observed matching prefix. Differing selected bytes for one genesis still refuse.
- The source-relation options may be selected together with distinct declaration rules and arrays and one shared transient prefix index. Preserve existing no-follow acquisition, deduplication and byte/line/input/detail/output bounds.
- Observe one hop only. Never open the declared authorization reference, state path, contract or unselected ancestor, replay a controller, clear a stop or infer approval, actual timeout cause, source authenticity, findings resolution, complete history, global recency or efficiency. `journal_verified`, `causal_attribution` and `execution_authority` remain `not_observed`.

### Declared Checked-Repair Source Correspondence

`--checked-repair-links` requests declared checked-repair source correspondence from explicitly selected journal prefixes only.
It requires at least one `--execution-journal`.

```sh
python3 .project-agent-workflow/scripts/summarize-agent-run.py --execution-journal "$CHILD_JOURNAL_JSONL" --execution-journal "$FAILED_SOURCE_JOURNAL_JSONL" --execution-journal "$REPAIR_JOURNAL_JSONL" --checked-repair-links --format json
```

- Recognize only an outer `prior_execution` declaring `state: accepted` and an object `transition` declaring `kind: checked_repair_resume`; the outer prior is the declared repair, not the original failed source.
- JSON adds `execution_journals.checked_repair_links`; text carries the same metadata. Each row identifies its child input/genesis and declaration. A supported row separately identifies the original source and repair genesis, with `failure`, `diagnosis`, `classification` and `repair` correspondence.
- Look up the declared `failure_digest`, `diagnosis_digest` and `classification_digest` only in the explicitly selected original-source prefix. Matching types are respectively `focused_validation` or `authoritative_validation`, `failure_diagnosis`, and `repair_classification`.
- Look up the outer repair `event_chain_digest` only in its explicitly selected prefix and require `implementation_accepted` for matching type metadata. Compare its nullable `evidence.accepted_source_head` separately with the declared lowercase 40-hex `repair_accepted_commit`; expose `declared_accepted_commit`, `observed_accepted_commit` and independent `commit_correspondence`.
- A reference contains sequence, source line, event digest, target digest and event type, including events older than the 20-detail display window. Known wrong types, including a genesis reference, are `conflicting_metadata`; genesis has sequence0, line1 and null event type/target. Original failure, repair and child targets need not match each other.
- An unselected source is `source_not_supplied`; a selected prefix lacking an opaque digest or accepted commit is `not_observed`. A clean shorter prefix is not a contradiction. Missing/null accepted commits do not erase matching event-type metadata; a differing observed commit is `conflicting_metadata` only for the commit comparison.
- Explicit null prior or null transition is `no_checked_repair_declared`. Missing qualifiers/identities, incomplete or null required identities/commit and unknown nonnull transition kinds remain `not_observed`.
- Before stdout, refuse non-object prior/transition, malformed present outer digests and outer self-reference. For the supported transition, validate present inner digests/commit and known source/repair/child contradictions before missing qualifiers can hide them; the outer and inner repair genesis must agree, and the three roles must be distinct.
- A malformed present accepted commit in an event ends the valid prefix with the existing partial-output exit1. Preserve earlier matching references even when a later row is broken; never resume parsing after that row or silently truncate links.
- Ignore declaration paths and bodies, including `checked_repair`, state, receipt and contract references, whether missing or present. Never follow them, discover ancestors, parse a separate receipt or replay a controller.
- Reuse the shared optional prefix index and selected-reference maps; retain extra event-type and accepted-commit metadata only when this option is selected. Preserve anchored acquisition, strict decoding/hash checks, deduplication, and the existing 32-input, 256-KiB-output, 8-MiB-source, line and detail bounds.
- Without the option, all existing outputs and refusals remain unchanged. It composes with the other source-link, review-request, snapshot, diagnosis and OMP roles. A match proves neither source authenticity, an actual failure or confirmed diagnosis, repair eligibility or acceptance, current authority, complete history, causal relation, safe reuse nor reduced investigation burden. `journal_verified`, `causal_attribution` and `execution_authority` remain `not_observed`.

### Declared Review-Request Correspondence

`--review-request-links` explicitly requests recorded request-to-closure metadata correspondence within selected journal prefixes, without verifying reviewer execution, acceptance or permission. It requires at least one `--execution-journal`.

```sh
python3 .project-agent-workflow/scripts/summarize-agent-run.py --execution-journal "$JOURNAL_JSONL" --review-request-links --format json
```

- `execution_journals.review_request_links` contains `links` and `requests_without_observed_closure`; JSON and text carry the same metadata. The latter means only that no observed declaration references the start in that selected valid prefix, never that a review is actually open, pending or still running.
- Recognize `review_started` identities and the existing `review_failed.evidence.reservation_digest` or `parent_review.evidence.receipt.review_reservation_digest` declarations. Match an exact earlier digest in the same selected journal prefix, never a target, review round, timestamp, later record or another journal. Preserve every closure declaration, including repeated and conflicting ones.
- Each link retains its input/genesis, closure type and source reference, nullable declared reservation digest and `referenced_sequence`, nullable request reference, and independent `request_correspondence` and `target_correspondence`. References contain sequence, source line, event digest and target digest, including starts older than the ordinary detail window.
- Request correspondence is `matching_metadata` only for an earlier `review_started`; a known different record, including genesis sequence0, is `conflicting_metadata`. Missing/null/unobserved references remain `not_observed`. Report target match/conflict only when both legitimate request and closure targets are nonempty known digests; unavailable targets never match each other.
- For `review_failed`, expose only nullable declared `failure_reason`: `timeout`, `failed`, `refused`, `capacity` or `unknown`. Do not turn a declared reason into an authenticated provider failure or cause. Missing/null receipt containers, reservation digests and reasons remain unknown; known non-object receipt containers, malformed digests or unsupported reasons end the valid prefix with the existing diagnostic and partial-output exit1. Never skip a bad row or discard an already observed valid prefix.
- Reuse anchored acquisition, strict decoding/hash checks, the existing prefix and selected-reference maps, duplicate-input handling and byte/line/input/detail/output bounds. Added data that cannot fit the existing output-byte bound refuses before stdout rather than silently truncating links; these are data safeguards, not execution or review ceilings.
- Without this option, default output and refusal behavior are unchanged. It composes with the source-link modes and existing snapshot, diagnosis, raw receipt/output and OMP roles. Never follow a declared path, discover another input, parse/verify a separate receipt body, replay transitions, clear findings/stops, infer complete history or claim efficiency. `journal_verified`, `causal_attribution` and `execution_authority` remain `not_observed`.

## Explicit OMP Session Views

Use the existing `inspect-agent-session` skill for the read-only investigation order, not another state ledger. Supply only the selected local version3 JSONL files:

```sh
python3 .project-agent-workflow/scripts/summarize-agent-run.py --omp-session "$SESSION_JSONL" --format json
```

- Repeat `--omp-session` for explicitly selected inputs; ordinary manifest inputs may accompany them. Without this option the existing resource/model report is unchanged. JSON adds `omp_sessions`; text includes source references.
- Convert reported response duration and time to first token from milliseconds to seconds. Keep reported durations, tool request/reply intervals, overlapping interval sums, interval union, wall span and uncovered recorded span separate. Neither a tool reply nor an uncovered span establishes a background process lifetime, idle time or a delay cause.
- Keep line/time/source-digest references, missing observations, malformed/truncated input, retained errors/aborts and reported recovery distinct. Count unavailable model outcomes separately as `model_outcome_not_observed`, never as observed errors. A recovered error remains an error observation. An opaque numeric `errorId` is not an HTTP status or service category.
- Require the version3 header before observations and a nonblank string identity for every complete recognized record; refuse late attribution and identity-less aggregation. Only recognized, identity-bound activity contributes timing points; unrecognized metadata and unsupported message roles are diagnosed and cannot extend the span. Blank tool correlation IDs are unavailable, never a pairing key. Administrative preamble metadata is diagnosed and never attributed to session timing or content. Deduplicate identical source/record identities and refuse conflicting snapshots. Read and hash the same source bytes and refuse observed acquisition changes. Syntax-incomplete JSONL yields a bounded partial report and nonzero exit; an unbound terminal fragment is diagnosed, not counted. Unavailable timing is not zero, and parsed JSONL never proves workflow completion.
- Keep recognized observed start/finish endpoints in the recorded span even when an interval is incomplete or unpaired; retain missing session/user timestamps as line-referenced diagnostics. Diagnose unsupported metadata independently of timestamp availability. Unrepresentable JSON numbers make the source incomplete, never a complete success.
- Acquire each path component through anchored no-follow directory descriptors and verify the bindings after reading; an intermediate symlink substitution must not redirect the selected input. Default text retains input inclusion/duplicate status, cross-session interval sum/union, duplicate-record counts and tool-error/missingness totals even when detail rows are omitted.
- A missing tool correlation key withholds pairing, not the identified record's timestamp, request/reply count, error flag or last activity. Report `uncorrelated_tool_requests` and `uncorrelated_tool_replies` separately; unavailable-duration counts include each uncorrelated record without inferring shared or distinct calls. `incomplete_tool_pairs` counts only identified correlation groups that cannot yield a valid interval. Apply duplicate/conflict checks to nonblank preamble identities before excluding their content and timing.
- OMP resource bounds are 64 MiB per source, 8 MiB per line and 200000 records per source, with at most 20 detail rows per category and explicit omitted counts in JSON and default text output. These are parser/output safeguards, never execution or review ceilings.
- Never output prompts, response/reasoning bodies, tool arguments, credential values or raw session/call identities. Billed cost, provider tokens, internal reasoning, causal diagnosis, formal review/correction state and execution authority remain `not_observed`. Keep private output local and use the adopted controller for actual current-work decisions.

## Parallel Session Evidence

A parallel two-session demonstration proves that two member sessions overlapped while implementing, so its evidence is bound per session rather than per run.

- Keep each member session's transcript outside the demonstrated project and record its absolute path and SHA-256 digest in the private live report. The verifier re-reads those bytes, refuses a digest that no longer matches, and refuses a transcript held inside the project it claims to describe.
- Name exactly two transcript sources covering two distinct member sessions. Two sources naming one session, or a source naming no reported member, are refused.
- Each transcript must prove at least one tool record carrying that member's session digest and a timestamp inside that member's declared implementation interval. Terminal lifetimes alone do not establish overlap.
- Bind each member's retained result to the frozen tree that member handed off. The report names that member's baseline commit, its immutable result tree and its handoff patch digest; the verifier regenerates the patch from those Git objects, refuses a digest it cannot reproduce, requires the reported changed paths to be exactly the paths that patch touches, and requires both the member's published commit and the final published tip to carry that member's exact blob, mode and absence for each of them. A pathname that merely still differs from the member's baseline is not retention.
- State unavailable sources explicitly. Missing primary transcript evidence leaves the demonstration incomplete; a self-authored summary or a synthetic event fixture never substitutes for it.
- Keep the required-evidence record, the live report and any obligation transfer record private and outside every worktree, under the account home rather than the project. They are evidence about the project, not project bytes, so they are never committed, never copied into a log bundle and never reconstructed from a log. Record their SHA-256 digests when a run needs to refer to them.
- An authorized acceptance partition that moves the demonstrated acceptance item also moves its obligation. Record that custody change as its own transfer record bound to the stopped ledger and the exact moved item; a partition never counts as the demonstration, so the destination still owes the two-session evidence.

## Retention

Keep raw logs by default. Do not add an automatic retention deadline.

Delete logs only through an explicit cleanup or redaction flow. Before deleting a run, check whether it is referenced by `docs/plan`, `docs/plan/checked.md`, an active issue, or another durable project record.

## Reading Policy

Agents must not load raw logs by default. Use `.project-agent-workflow/docs/agent/spec-index.yaml` routing, `manifest.json`, filenames, search, and targeted excerpts to decide what to read.

Prefer reading:

1. plan summaries and checked records;
2. run manifests and redaction reports;
3. targeted raw-log excerpts;
4. compressed derived views for large logs;
5. full raw logs only when the task requires source evidence.

Raw logs are retained information assets. Context size is controlled by routing and targeted reads, not by deleting evidence.

## Git Boundary

Do not commit `.agent-logs/` or `.agent-artifacts/`.

If durable evidence must become repository history, summarize it in `docs/plan` or another reviewed document. Do not move raw logs into Git-managed paths unless the repository owner explicitly requests that and the content has passed redaction review.
