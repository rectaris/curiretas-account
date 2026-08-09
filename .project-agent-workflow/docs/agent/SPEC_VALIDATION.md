# Validation

Generated for primary language: `typescript`.

SkillSpector mode: `disabled`.

## Baseline

- Validate every non-trivial change.
- Choose the smallest complete command set for the files changed.
- Record commands that could not run and why.

## Matrix

- Docs-only: `git diff --check`.
- Shell scripts: `sh -n <script>` and a smoke run when possible.
- Python scripts: `python3 -m py_compile <files>` and tests when available.
- JavaScript/TypeScript: project build, unit tests, and lint when available.
- Agent workflow docs or hooks: structure lint plus syntax checks.
- Plan lifecycle, archive, handoff, or completion tooling: plan lint plus script syntax checks.
- Codex hook Python: Python compile validation.
- Codex config or custom agent TOML: TOML parse validation.
- GitHub Actions or maintained scripts: static security checks.
- TypeScript default: run the package's build and unit-test commands when present, commonly `npm run build` and `npm run test`.

## Completion

Before final report:

1. Run required validation.
2. Run `.project-agent-workflow/scripts/validate-changes.py` for change-aware validation.
3. Run `.project-agent-workflow/scripts/check-agent-completion.sh` for plan lifecycle completion checks.
4. Inspect `git status --short`.
5. Commit coherent changes unless the user requested otherwise.
6. Report touched repositories, link changes, validation, and commit hash.

## Change-Aware Validation

- Use `.project-agent-workflow/scripts/validate-changes.py` to select the smallest complete validation set from changed files.
- It inspects staged files first, then unstaged files, unless `--all` is supplied.
- Use `--staged` to force staged-only selection.
- Use `--all` to inspect staged, unstaged, and untracked paths and to run whitespace checks against both staged and unstaged diffs.
- Use `--print-only` to review selected commands without running them.
- Selected commands are checked by `.project-agent-workflow/scripts/plan_validation_commands.py` before execution.
- Treat selected commands as a floor, not a ceiling; add focused tests when risk requires it.

## Plan Validation Commands

- Use `python3 .project-agent-workflow/scripts/plan_validation_commands.py check-plan <plan>` to validate a plan manifest's `validation:` command list.
- Use `python3 .project-agent-workflow/scripts/plan_validation_commands.py run-plan <plan>` only for a trusted numbered plan directly under `docs/plan/active/` whose validation list is ready to execute.
- Validation commands are parsed without a shell. Shell metacharacters, environment assignments, absolute paths, parent-directory traversal, and unsupported quoting are rejected.
- The built-in argv allowlist covers the declared validation script families, including `npm run typecheck` and `python3 -m pytest`.
- Full plan lint does not reinterpret checked archive commands under the current allowlist; they remain non-executable historical records.
- A pre-v1 open plan may use an old generic root CLI spelling only when the adoption manifest records the v0 source and the root file exactly matches the executable compatibility bridge to the managed helper.
- Add project-specific commands by editing `.project-agent-workflow/scripts/plan_validation_commands.py` in the generated project and documenting the rule here.

## Optional Checks

- Static security for changed files: `python3 .project-agent-workflow/scripts/security-static-check.py --changed`
- Static security for Copier-managed workflow files: `python3 .project-agent-workflow/scripts/security-static-check.py --managed`
- Repository-wide static security, when compatible with project-owned fixtures: `python3 .project-agent-workflow/scripts/security-static-check.py`
- Codex TOML parse check: `python3 .project-agent-workflow/scripts/check-codex-toml.py`
- Structure scanner: `python3 .project-agent-workflow/scripts/structure-map.py --check`
- Plan lint: `python3 .project-agent-workflow/scripts/lint-plan-docs.py`
- Plan format check: `python3 .project-agent-workflow/scripts/format-plan-docs.py --check`

## SkillSpector

SkillSpector is not enabled by this generated policy. To add it later, set `skillspector_mode` to `document_optional`, install the `skillspector` CLI in an isolated environment, and restore or add a local scan script before installing or updating external AI agent skills.
