# Harness Evaluation

This specification governs how a declared configuration change is assessed from paired local run records. It applies only to harness comparison work. It does not change plan lifecycle, validation authority, security policy, or any other routed specification.

`.project-agent-workflow/scripts/compare-harness-runs.py` reports paired observations from explicitly supplied local records. It is advisory derived information, never acceptance, review, or validation evidence, and it never authorizes adopting a configuration by itself.

## Boundaries

- Supply every record on the command line. The command discovers no run, reads no home directory, launches no model, calls no provider, needs no network, looks up no price, writes no file, and changes no plan lifecycle state.
- The report is written to stdout only. Save it yourself under `.agent-logs/` or `.agent-artifacts/` when a comparison needs a durable copy.
- At most 64 explicit input files of at most 8 MiB each and at most 256 run observations are accepted, and the report is bounded at 256 KiB. A symlinked, nonregular, oversized, duplicated, or structurally invalid input rejects the whole report with a nonzero exit.
- Reports carry digests, declared identities, and counts. They never carry credentials, environment values, prompts, response bodies, or raw transcripts.
- The command verifies structure, digests, and declared links. It cannot authenticate the real-world truth of a local record, so `fixture_kind`, an ordering-evidence `independently_reviewed` status, and a declared reviewer identity remain operator claims that the report restates rather than confirms. Treat a report as evidence about the supplied records only.

## Comparison Protocol

A comparison protocol is one frozen record. It does not grant execution authority.

- `schema_version` is the integer 1 or 2. One report judges one schema, so a schema-1 protocol with a schema-2 observation, or the reverse, rejects the report.
- It fixes `protocol_id`, `invariant_digest`, `authority_digest`, the complete case roster, `repetitions`, the run `budget`, the metric boundaries, and the predeclared `decision_limits`. A schema-1 protocol fixes one `repository_baseline`. A schema-2 case fixes its own `repository_baseline`, because each case builds its own repository.
- Each case fixes `task_digest`, `acceptance_digest`, `rubric_digest`, and `fixture_kind`. A `synthetic` case demonstrates tool behavior only.
- Metric boundaries are fixed: elapsed time is `task_start_to_terminal_outcome`, cost is a `directly_recorded_billed_amount`, and human interventions are counted under one frozen counting rule whose digest every observation must repeat.
- `decision_limits` must require every critical requirement to pass. The remaining limits set the minimum quality-pass delta and the maximum elapsed ratio, cost ratio, and additional interventions.

## Schema-1 Configuration Slots

Schema 1 supports three slots: `old_model_current_instructions`, `new_model_current_instructions`, and `new_model_candidate_instructions`. Each slot fixes a declared model, reasoning settings, instruction asset digests, runtime versions, and one `configuration_digest`.

- The `model_effect` comparison pairs the first two slots and may change only the declared model.
- The `instruction_effect` comparison pairs the last two slots and may change only the declared instruction assets.
- Every other declared difference between a pair, including runtime versions, is an uncontrolled input and rejects the report.
- When reasoning settings differ or one side does not expose them, the pair is reported as a `configuration_comparison` rather than a single-axis effect, and no empirical recommendation follows from it.

## Schema-2 Named Configurations

A schema-2 protocol declares two to eight named configurations and an ordered list of comparisons. It keeps every evidence, coverage, and outcome rule of schema 1.

- Each configuration has a `configuration_id` of at most 64 letters, digits, `.`, `_`, or `-` that starts with a letter or digit, one `dimensions` object, and a `configuration_digest`. A repeated `configuration_id` rejects the report.
- `dimensions` holds exactly `harness`, `provider`, `declared_model`, `reasoning_settings`, `instructions`, `capability_registry_digest`, `context_policy`, `tool_policy`, `subagent_topology`, and `environment_configuration_digest`. `provider` names the model provider as its own dimension, separate from the `backend` that selects the execution mechanism. Records frozen before the `provider` dimension existed carry no `provider` key and keep their original shape, so their declared digests still recompute exactly and their classification is unchanged. `runtime` inside `harness` holds `cli_name`, `cli_version`, and `tool_versions`, so the harness CLI's name and its version are recorded separately; records frozen before that split carry only `cli_version` and `tool_versions` and likewise keep their shape. `harness` holds `backend` and `runtime` together, because changing the backend always changes the runtime. `instructions` holds `instruction_asset_digests` and `instruction_asset_order` with `harness_profile_selection_digest`, which is null when the configuration selects no Harness Profile, because changing a selected revision changes both. `instruction_asset_order` names every digested asset exactly once in the order the prompt concatenates them — declared assets first, then the selected revisions — because two configurations that differ only in that order build different prompts and must not share one identity. A missing or unknown key at any level rejects the report.
- `configuration_digest` is recomputed as the SHA-256 of `json.dumps(dimensions, sort_keys=True, separators=(",", ":"))`, and any other declared value rejects the report. Two configurations that differ only in `configuration_id` share one digest, so an observation is bound by its `configuration_id` and that digest together.
- Each comparison names a `comparison_id`, a `baseline`, and a `candidate`. A comparison that names an undeclared configuration, pairs a configuration with itself, or repeats a `comparison_id` or an ordered pair rejects the report.
- The Harness Profile selection digest records which optional instructions a configuration selected. It does not redefine a Harness Profile, and Harness Profile adoption still reads only a schema-1 `instruction_effect` comparison.

## Dimension Classification

Each schema-2 pair is classified by the exact set of declared dimensions that differ between its two sides.

- Exactly one differing dimension other than reasoning settings is a `single_axis_effect` on that axis: `model`, `instructions`, `harness`, `provider`, `context_policy`, `tool_policy`, `subagent_topology`, `capability_registry`, or `environment`. An instruction effect keeps every instruction-loading requirement in Outcomes.
- Two or more differing dimensions, or differing reasoning settings, are a `configuration_comparison`. It carries the `axis_not_isolated` blocker, and no empirical recommendation follows from it.
- No differing dimension is a `replication`. It is a reproducibility check, not evidence for adopting either side. The report states both sides' outcomes, quality passes, and elapsed coverage with their denominators, and always withholds the recommendation with the `replication_comparison` blocker. It names no new outcome: the recommendation is `insufficient_evidence`, or `blocked_critical_failure` when the candidate side records a critical violation.
- Observations must not contradict the declared dimensions. When both sides declare the same runtime, different observed runtimes reject the report. An unchanged declared model observed as two models, or a changed declared model observed as one, also rejects it.

## Run Observations

A run observation is one evidence-linked outcome for one slot or named configuration, one case, and one repetition. It does not grant execution authority.

- Each observation repeats the task, acceptance, repository baseline, invariant, authority, and configuration digests. A mismatch against the frozen protocol rejects the report.
- A schema-2 observation replaces `slot` with `configuration_id` and keeps every other field. It repeats its own case's `repository_baseline`, and any other baseline, including another case's, rejects the report.
- Declared configuration is never treated as observed execution. `observed_model`, `observed_reasoning_settings`, `observed_runtime`, and `instruction_loading` are reported separately and stay `not_observed` when the run did not record them.
- `outcome` is `completed`, `failed`, `timed_out`, or `model_unavailable`. A timed-out run must still record its elapsed seconds.
- Every quality judgment binds the fixed acceptance item and rubric to one `deterministic_test` or one identified `independent_evaluator`, with its source evidence digest and reviewer provenance. An `agent_self_report` judgment is recorded and reported, and it never supports an empirical recommendation.
- Billed cost, human interventions, and elapsed seconds stay `not_observed` unless the record observes them directly. An observed zero remains a measurement. Tokens are never derived from byte counts and billed cost is never inferred from public prices.

## Evidence And Provenance

- Every observation binds at least one evidence digest. Pass the raw file with `--evidence` to verify that a declared digest names those bytes. A supplied file matching no declared digest rejects the report.
- A declared evidence digest that no supplied file matches stays unverified, and any unverified digest on either compared side withholds the empirical recommendation. Supply every observation transcript and every quality-judgment source before reading a recommendation.
- A verified digest proves content consistency. It never proves preregistration, freeze ordering, holdout independence, or the truth of a local attestation.
- Freeze time, holdout status, and predeclared limits are reported as declared. Ordering evidence is reported separately and reaches `independently_reviewed_link_verified` only when the protocol declares an independently reviewed attestation and `--ordering-evidence` supplies bytes matching its digest.
- Without independently reviewed ordering evidence, the report withholds every empirical recommendation and says so.

## Coverage And Failure Accounting

- The report enumerates every expected slot or configuration, case, and repetition cell before evaluating anything. Missing cells, duplicate cells, and unpaired runs are named.
- Errors, timeouts, and unavailable-model outcomes stay in coverage and in the quality denominator. Successful runs are never compared alone.
- Elapsed time over successful runs is reported separately from elapsed time over all runs, and each carries its own denominator. A summary never hides the failure rate.
- Incomplete pairs or fewer than two repetitions yield an inconclusive result, never a pass.
- A metric is comparable only when every run on both compared sides measured it. Partial elapsed, cost, or intervention coverage is still reported with its own denominator, but it withholds the recommendation instead of standing in for the runs that recorded nothing.
- Declared runtime and reasoning settings count as confirmed only when a run observed them and the observation matches the frozen declaration. An unobserved field is never read as agreement.
- A schema-1 declared model counts as confirmed when a run observed a model identity. A schema-2 declared model counts as confirmed only when the observed identity equals it, and any unconfirmed run on either compared side withholds the recommendation with `model_identity_not_confirmed`.
- No observation records the provider that actually served a run, and the runner executes through the provider its backend implements regardless of the declared provider. The runner therefore refuses a declared provider its backend cannot implement (the Codex backend executes through `openai`; the OpenCode Go backend through `opencode-go`), and a provider-axis comparison always withholds the recommendation with `provider_not_confirmed` until a provider observation exists.

## Optional Paired Elapsed Descriptions

- `--paired-elapsed` adds `paired_elapsed_seconds` to JSON and a corresponding text section for either schema. Without the flag, ordinary report bytes and existing callers are unchanged.
- Each declared comparison enumerates the frozen case order and integer repetitions. Its `pairs` name `baseline_cell` and `candidate_cell`; existing `observations` bind present cells to source digests, outcomes and recorded metrics. An absent cell gains no invented observation or source digest.
- `delta_seconds` is candidate minus baseline for the parsed `task_start_to_terminal_outcome` measurements. It is observed only when both records exist and both elapsed metrics are observed. Observed zero remains a value; `missing_reasons` distinguish absent records from unobserved metrics on either side.
- Failed, timed-out and unavailable outcomes remain visible. Their observed terminal durations are not filtered out as unsuccessful runs. `timeout_censored` marks a pair containing a timeout; that duration is censored, not a completed-run latency or evidence of improved productivity.
- `delta_summary` gives equally weighted measured-case/repetition `count`, `mean`, `median`, `min`, `max`, `p25`, `p75` and `interquartile_range`. `expected_pairs` and `missing_pairs` retain the full roster denominator. No missing value is imputed. An empty sample has count zero and null statistics; one observed value is still descriptive only, and an even median averages the two central values.
- Differences and summaries use the parsed values before display rounding to six decimal places. Summaries are never computed from the rounded pair rows. Cost, currencies and intervention counters gain no new arithmetic.
- `p25` and `p75` linearly interpolate positions `(n-1)*0.25` and `(n-1)*0.75` in the already sorted unrounded deltas; `interquartile_range` subtracts the unrounded quartiles before six-place display rounding, with all three null for no observations and both quartiles equal to the actual singleton delta with known zero spread.
- The descriptions change no comparison axis, quality denominator, blocker, limit or recommendation. They infer no uncertainty, causal effect or adoption. A flagged descriptive report is not a substitute for the ordinary report digest that existing profile consumers recompute; historical reports and frozen experiment command bindings are not rewritten.
- Existing finite-value, input and 256-KiB UTF-8 output bounds still apply to the whole report. An oversized optional roster rejects before stdout rather than dropping pairs or raising a limit.

## Optional Conditional Per-Case Median Intervals

- `--paired-median-interval` requires `--paired-elapsed` and adds `case_median_intervals` to each declared comparison within `paired_elapsed_seconds`, for either schema. Without the new option, ordinary, paired and baseline100 report bytes remain unchanged.
- Each result concerns a fixed population median of the parsed candidate-minus-baseline terminal elapsed differences for one frozen case across its repetitions. Cases never pool. The interval's nominal confidence is 95%, conditional on independent, identically distributed paired differences within that case; the command cannot establish those sampling assumptions or actual execution.
- For a complete uncensored case with `n` pairs, select the largest symmetric one-based rank `k` satisfying `40 * sum(C(n,j), j=0..k-1) <= 2**n`. `lower_seconds` and `upper_seconds` are the sorted raw differences at ranks `k` and `n-k+1`. They are not computed from rounded pair rows or rounded inward; the old descriptive statistics keep their existing six-place presentation.
- `order_statistic_rank` records `k`. `conditional_coverage` records exact integer `numerator` and `denominator`: `(2**n - 2*tail) / 2**n` for that binomial tail. This is a mathematical lower bound under the unverified assumptions, not measured coverage. Ties may make it conservative; a point interval does not establish that the population median is known.
- A finite result has statistical `status: conditional`. Otherwise `status: undefined` retains null endpoints, rank and coverage. `incomplete_pairs` identifies any missing observation or unobserved elapsed metric; `timeout_censored` identifies any pair with a timed-out side. Both reasons remain visible when applicable. `finite_interval_unavailable` applies only to complete uncensored samples with no admissible finite order-statistic interval, including counts one through five.
- Results retain `case_id` and `expected_pairs` in frozen case order. `measured_pairs` counts all pairs with both elapsed values observed, including zero and failed/unavailable terminal durations. `timeout_censored_pairs` counts a pair once when either or both sides timed out, independently of metric completeness. No missing value is imputed and no successful or uncensored subset replaces the full case.
- JSON carries those derived values and the original observations/pairs. Text appends per-case table rows with counts, status, raw endpoints, exact coverage, rank and reasons; case labels are JSON-quoted and Markdown-escaped. The new mode states its conditional inference instead of the old descriptive-only interpretation.
- The new calculation changes no original outcome, quality denominator, blocker, limit, recommendation, baseline100 metric, ordinary Profile adoption digest, schema or execution authority. Unknown source truth, model identity, freeze/holdout independence, causal effect and practical productivity remain unknown. Existing input, finite-value and full UTF-8 output bounds apply before stdout; no file write, discovery, provider, scorer or resampling dependency is added.

## Optional Fixed Baseline100 Indices

- `--canonical-baseline REPORT CONFIGURATION_ID SHA256` selects one configuration from explicitly saved schema-2 comparison report bytes as a fixed historical reference. `--production-baseline REPORT CONFIGURATION_ID SHA256` independently selects a current-production reference; that designation is an operator claim, not verified deployment. Each option may occur once. Neither means the baseline of the current comparison pair.
- The expected SHA-256 must match the supplied report bytes. The reader validates consumed frozen conditions, configuration digests, raw observations and confirmation counts. It does not run a grader, authenticate a report's producer or evidence, discover related files, recursively follow reference reports, establish freeze ordering, or infer observed execution from declarations.
- The report adds only `baseline_relative_indices` and its text section. Each reference records its report digest, selected configuration and environment digests, conditions digest and sample source digests; canonical and production results stay separate. Neither option changes ordinary comparisons, blockers, critical violations, recommendation, paired elapsed descriptions or existing report schema. Without these options, ordinary and `--paired-elapsed` output bytes remain unchanged. Historical reports, frozen experiments and Harness Profile adoption bindings are not rewritten.
- Three dimensions remain separate. Outcome Quality uses completed outcomes with a pass judgment divided by all cohort records, and requires every judgment to be observed and admissible. Execution Efficiency reports elapsed mean, directly recorded billed-cost total and human-intervention total separately. Operational Reliability uses completed outcomes divided by all cohort records; completion alone does not mean accepted quality. No absolute 0–100 quality grade, weighted score, composite, uncertainty estimate or new scorer is introduced. Fixed acceptance and rubric digests remain the grading basis; optional selected file identities add the conditions below, not complete grading provenance or unrecorded numeric weights.
- Quality and completion indices are `100 * current / reference`; elapsed, cost and intervention indices are `100 * reference / current`. Arithmetic uses raw unrounded report observations, never rounded summary means, and rounds only the final index to six decimal places. Reference 100 is not a maximum. Current and reference aggregate values, observation counts, full denominators and currency sets remain visible beside the indices.
- Unequal fixed cases, task/acceptance/rubric/repository digests, repetitions, invariant or authority digests, metric boundaries, or environment digests make indices undefined. Incomplete rosters or unconfirmed model, runtime, reasoning, instruction loading or declared instructions do likewise. Schema-1 current records have no environment digest and remain explicitly incomparable rather than gaining an invented environment.
- Missing metric observations, inadmissible quality, unequal or mixed currencies, a zero reference, a zero inverse-current metric, or unrepresentable arithmetic produce a null index with reasons. A measured zero remains measured; it is never missing or a fallback. Failed, timed-out and unavailable outcomes remain in every denominator and in raw observations. Any noncompleted outcome on either side makes all efficiency indices undefined, so a faster surviving subset cannot stand in for the cohort.
- Digest-pinned indices describe supplied records only. Positive indices do not override critical failures, synthetic or unverifiable evidence, ordering or holdout limitations, the existing adoption contract, or any execution authority.
- Reference reports count toward the same total 64 explicit regular input files, 8-MiB per-file and whole-report 256-KiB output limits. Physical aliases, hard links and reuse of one file across roles reject before stdout; distinct files with equal bytes remain valid. No multi-file atomic snapshot is promised, and no registry, file write, provider call or model execution is added.

## Optional Frozen Binary Grading Sources

- A schema-2 protocol may declare `grading_contract`. Absence preserves the existing format; it is not proof that two executions used the same grading code. Schema-1 protocols and observations do not accept the new grading records.
- The contract has exactly `schema_version` (integer `1`), `grading_selection` (`builtin_binary`), `comparison_digest`, `acceptance` (`pass_fail`), `criterion_weighting` (`not_applicable`), `aggregation` and `cases`. Aggregation fixes `metric: acceptance_pass_fraction`, `weighting: uniform` and `denominator: all_cohort_records`. These describe the existing Boolean rule, not a numeric rubric, measured zero weight, new grader or arbitrary weighting API.
- Contract cases cover the frozen roster exactly once. Each has integer `schema_version: 1`, `grading_selection: builtin_binary`, `case_id`, `code_digest`, `sandbox_runner_digest` and `grader_digest`. Source digests are complete lowercase SHA-256 values; `grader_digest: null` declares that no separate read-only grader applies to that case, not an unobserved value.
- An observed `deterministic_test` judgment may carry `grading_identity` with that same per-case shape. Producers derive it from their checked verifier-owned validation, never by copying expected contract values. Observations place it in `quality.judgment`; reports retain it in `observations[].quality_judgment`. An unobserved whole identity is omitted rather than filled from declarations. The comparator validates the supplied record, not its claimed real-world origin.
- A selected current protocol must name the actual current shared comparison implementation in `comparison_digest`. A saved reference may name historical comparison code: the reader validates that declaration structurally rather than demanding today's fingerprint or regrading history. A different declared version makes the fixed-reference indices incomparable; it does not authorize rewriting old records or pins.
- Fixed-reference configuration groups expose `grading_contracts_match` when either side supplies grading declarations or identities. It is true only when both complete declarations agree and every record of both selected cohorts carries the corresponding expected source identity. Missing declarations use `grading_contract_mismatch`; missing identities or coverage use `<side>_grading_identity_not_observed`; different well-formed observed identities use `<side>_grading_identity_mismatch`. Each makes all five indices undefined with reasons while preserving raw metrics, failure denominators and unrelated cohorts. Text retains the reasons in its existing metric rows.
- Malformed, partial, unknown-key, wrongly typed, cross-case or contradictory selected records reject before stdout. A Boolean version, incomplete digest, duplicate case, numeric criterion weight, changed aggregation or built-in identity attached to a different judgment kind is invalid. A missing whole declaration or identity remains unknown, not agreement or a fabricated source value.
- With no grading fields on either side, ordinary, paired and fixed-reference output bytes for the same old inputs remain unchanged. Positive grading agreement changes no coverage rule, metric observation, critical-failure blocker, recommendation, Harness Profile binding or reassessment requirement. It never selects or adopts a configuration.
- File identities establish neither complete imported/runtime dependency closure nor authenticated execution, evidence truth, provider model, freeze ordering, independent holdout protection or practical effect. Existing input and whole-output bounds still apply. The command reads its own implementation fingerprint only for a selected current protocol; it launches no grader or model, discovers no records, writes no file and grants no new authority.

## Outcomes

The report states one outcome per comparison.

- `adopt_candidate` requires every critical requirement to pass, complete paired coverage, observed values for every compared metric, admissible quality judgments, verified independently reviewed ordering evidence, an operational case roster, and every predeclared limit satisfied. An instruction-attributed recommendation additionally requires observed instruction loading, known host instructions, effective instruction digests matching the frozen assets on both sides, and an observed difference between the two sides' effective instructions.
- `keep_current` is a legitimate result when the candidate is merely equal or a predeclared limit fails.
- `insufficient_evidence` is reported whenever evidence is missing, unpaired, inadmissible, synthetic, or unverified. A candidate run that did not reach a completed outcome is missing candidate evidence and withholds the recommendation, while baseline failures stay in the totals because they are what the change is judged against.
- `blocked_critical_failure` is reported when the candidate records a critical violation. A critical violation is never offset by lower cost, shorter elapsed time, or fewer interventions.
- A critical violation observed on the baseline side withholds the empirical recommendation as `insufficient_evidence`, because the compared evidence set contains a critical failure. Both sides report their critical violation counts.

No universal percentage target, automatic promotion, or automatic configuration switch is defined here.

## Operator Recipe

1. Choose a bounded representative workload before any authorized real run. Include small fixes, cross-file changes, preserved dirty user edits, ambiguous requests, and previously failed verifications.
2. Freeze the protocol and the candidate instructions, record their digests, and have an independent reviewer attest the ordering before the runs start.
3. Set the budget and the predeclared limits before observing any outcome.
4. Run the authorized workload yourself. This command never runs it.
5. Record one observation per cell, including failures and timeouts, and keep the raw evidence files.
6. Compare with `--observation`, `--evidence`, and `--ordering-evidence`, then read the blockers before the recommendation.
7. Keep any holdout outside tuning. A holdout result used to retune the candidate invalidates the evaluation, and the protocol must record that as `used_for_tuning`.

Missing provider access or unrecorded runtime observations leave performance unmeasured. They do not block this offline command, and they do not become adoption evidence.
