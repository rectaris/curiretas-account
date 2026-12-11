# Read-only worker contract

## Capability and ownership

Use capability names for requests, not provider names:

| Capability | Task | Default native profile |
| --- | --- | --- |
| `repository_exploration` | Discover files and assess impact | `repo_explorer` |
| `evidence_synthesis` | Compare evidence, alternatives or cause hypotheses | `evidence_synthesizer` |
| `documentation_research` | Research external or version-specific documentation | `docs_researcher` |
| `deep_review` | Independently review correctness, regressions and security | `change_reviewer` |

Read `.project-agent-workflow/docs/agent/SPEC_ORCHESTRATION.md` and `.project-agent-workflow/docs/agent/SPEC_SECURITY.md` first.
The managed registry at `.project-agent-workflow/docs/agent/capability-registry.json` owns available implementations; project-owned configuration enables only registered implementations.
The seeded configuration enables none, so every read-only request resolves to its unchanged native Codex profile without starting a process.
Do not use this skill for `bounded_implementation` or `plan_implementation`.
Writable delegation retains its existing runner, model routing and acceptance gates.
The parent owns task interpretation, input selection, authorization, review selection, validation, adoption, apply, lifecycle, commits and publication.
A `deep_review` resolution is not a formal review receipt and cannot satisfy the execution ledger by itself.

## Invocation

Run from the target repository root:

```sh
python3 .project-agent-workflow/scripts/run-read-only-worker.py repository_exploration \
  --task 'Identify callers and risks in the admitted guide; do not execute repository code.' \
  --model glm-5.3 \
  --input docs/guide.md \
  --backend-config docs/agent/opencode-go.json
```

`--model` is required by the command even for native resolution, but it never changes a native profile's model.
For a process dispatch, take the exact model from the selected configuration's model map; the literal in this example is not a default or an override.
The example configuration is backend-specific input, not a routing choice.
Without an explicitly supplied enabled configuration the command resolves natively; merely editing a default configuration file does not opt this invocation into process dispatch.
Choose each `--input` yourself and repeat it for each tracked repository-relative regular file.
Reject absolute paths, traversal, symlinks, secret/private configuration and automatically loaded instructions; never broaden the input set to work around a refusal.
Keep the task bounded and free of credentials.
Native resolution validates task/path syntax but does not snapshot or prove that input files were read; give the same explicit read-only scope to the native helper.

An enabled process implementation also requires a parent-approved runtime through `--backend-binary` and `--backend-sha256`, one credential-source selector (`--credential-env NAME` or `--credential-file PATH`), and both `--provider-configured` and `--task-authorized`.
Those flags assert facts already established by the parent; they are not authentication, authorization or runtime approval themselves.
Read `.project-agent-workflow/docs/agent/SPEC_EXTERNAL_SERVICES.md` and the selected backend's configuration and admission contract before dispatch.
Keep the credential in the parent-controlled relay, never in task text, arguments containing credential material, input files or delegated environments.
No installation, authentication, configuration enablement or external write is automated by this skill.
Trust only independently approved, digest-pinned runtime bytes; confinement does not prevent a malicious runtime interpreting admitted source in-process.

## Results and refusal

The command prints one JSON record on stdout.
Exit 0 means either native resolution or completed evidence; inspect `record_type` before interpreting it.
Exit 2 is admission refusal; exit 1 is failed process evidence.
Capture the record in a local evidence artifact when needed, never in a durable plan's raw log body.

For `record_type: read_only_resolution`, check the requested capability, `backend: codex`, `process_started: false` and `profiles` against the registry.
Spawn the named existing `.codex/agents` profile through the runtime's native helper mechanism with a bounded read-only prompt and no write scope.
Do not run a writable CLI or process backend in its place.
A resolution result proves no helper answer, provider execution, validation or review.

For `record_type: read_only_evidence`, require `status: completed` and exit 0.
Read `findings` and their nested `references`, `source_digests`, `unresolved_questions`, `confidence` and `escalation_reason`; verify important claims against the admitted source bytes.
Keep `requested.backend` and `requested.model` separate from `observed`; `observed.provider_model: not_observed` stays unobserved.
A version, executable digest, requested model or local fixture never proves provider model execution.
A failed artifact remains failure even if it contains answer text.
Reject malformed, unknown or mismatched results, errors, timeouts, rate limits, incomplete output and model drift without automatic retry or fallback.
Report the bounded failure and let the parent decide the next authorized action.
Neither native answers nor process evidence replace independent-review receipts, validation, authorization or lifecycle gates.
