---
name: capability-delegate
description: Request bounded read-only repository exploration, evidence synthesis, documentation research or deep review by capability through the managed registry. Use when independent helper evidence is useful; retain parent ownership and reject unsupported or failed dispatch.
---

# Capability Delegate

1. Apply the governing orchestration and security policy before delegating. Keep short deterministic commands and all authorization, validation, adoption, lifecycle, commit and publication decisions in the parent.
2. Read `references/worker-contract.md` before resolving or invoking a helper. Select `repository_exploration`, `evidence_synthesis`, `documentation_research` or `deep_review` by the task, never by provider.
3. Resolve the request with `.project-agent-workflow/scripts/run-read-only-worker.py`, a bounded task and explicit repository input paths. No capability selection grants write authority or changes the writable plan runner.
4. For a `read_only_resolution`, require `process_started: false` and invoke the named native Codex profile through the existing helper mechanism. Keep its model settings unchanged; Sol remains reserved for independent review.
5. For `read_only_evidence`, require a successful command and `status: completed`, then read the complete bounded artifact. Check exact references, source digests, unresolved questions and requested versus observed identity before adopting any claim.
6. Reject an unknown capability, unsupported result, refusal, failed or incomplete evidence. Do not retry, switch backend, invent evidence or interpret resolution as helper execution.

Helper output is advisory. Orca is transport metadata only and grants no review, validation, apply, publication or lifecycle authority.
