---
name: inspect-agent-session
description: Inspect explicitly selected local OMP session logs for response timing, tool request/reply intervals, retained failures and missing evidence. Use for a concrete session investigation, not execution control or provider diagnosis.
---

# Inspect Agent Session

1. Read governing `.project-agent-workflow/docs/agent/SPEC_AGENT_LOGGING.md` and `.project-agent-workflow/docs/agent/SPEC_SECURITY.md` directly; retain existing requirements and authority boundaries.
2. Require the operator-selected local version3 OMP JSONL path. Never discover home-wide or unrelated sessions, read environment/credential files, or export private logs.
3. Run `python3 .project-agent-workflow/scripts/summarize-agent-run.py --omp-session PATH --format json`; repeat `--omp-session` only for explicitly selected inputs. Existing manifest inputs may accompany them.
4. Check exit status, parse status, omitted details, missing timing and line/time/input-digest references before interpreting totals. An incomplete source is not a completed workflow.
5. Distinguish reported duration/ttft from recorded intervals; overlapping sums are not wall time. A tool request/reply interval is not a background process lifetime. Uncovered recorded span does not prove idle time or a cause.
6. Retain failed/aborted records after reported recovery. An opaque recorded errorId is not an HTTP status; unavailable service categories, tokens, costs and causes stay not_observed.
7. Use only the necessary source excerpt when metadata cannot answer the question, within logging policy. Do not put prompts, bodies, tool arguments or credentials in a report or external request.
8. For workflow state or next actions, consult the existing `python3 .project-agent-workflow/scripts/plan-execution-state.py current-work` and its normative policy. This skill and its summary grant no continuation, review, acceptance, stop/delete, configuration or external-write authority.
9. Report observations and uncertainty with their references; do not infer model-speed improvement, provider congestion, formal review completion or unused authority from these logs.
