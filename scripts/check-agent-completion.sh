#!/bin/sh
# Compatibility bridge to Copier-managed workflow.
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec "$script_dir/../.project-agent-workflow/scripts/check-agent-completion.sh" "$@"
