#!/bin/sh
set -eu

# The plan branch of this gate retired with the numbered-plan system
# (stage D-5, Issue #136): generated projects no longer admit numbered
# plans, and the transitions and evidence probe it named no longer
# exist. --plans-only stays accepted so the installed hooks keep their
# calling contract; with no plan state left to judge, it judges nothing.
plans_only=0
if [ "${1:-}" = "--plans-only" ]; then
  plans_only=1
  shift
fi
if [ "$#" -ne 0 ]; then
  echo "Usage: $0 [--plans-only]" >&2
  exit 2
fi

if [ "$plans_only" -eq 0 ] && [ -n "$(git status --short)" ]; then
  echo "dirty worktree blocks completion report" >&2
  git status --short >&2
  echo "Next: inspect git status --short, then commit intended changes or remove unrelated generated files." >&2
  exit 1
fi

echo "agent completion gate passed"
