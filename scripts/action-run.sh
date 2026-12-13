#!/usr/bin/env bash
# Entry point of the composite action (action.yml). Inputs arrive as PG_* variables,
# so no workflow expression is ever expanded inside the shell script.
set -euo pipefail

if ! command -v python3 >/dev/null 2>&1; then
  echo "::error title=publish-guard::python3 (>= 3.9) is required on the runner"
  exit 2
fi

args=(--github --github-history "${PG_HISTORY:-auto}" --no-user-rules)
if [[ -n "${PG_PRESETS:-}" ]]; then args+=(--presets "$PG_PRESETS"); fi
if [[ -n "${PG_CONFIG:-}" ]]; then args+=(--config "$PG_CONFIG"); fi
if [[ -n "${PG_EXTRA_RULES:-}" ]]; then
  rules_file="$(mktemp "${RUNNER_TEMP:-/tmp}/publish-guard-rules.XXXXXX")"
  trap 'rm -f "$rules_file"' EXIT
  chmod 600 "$rules_file"
  printf '%s\n' "$PG_EXTRA_RULES" > "$rules_file"
  args+=(--rules "$rules_file")
fi
if [[ -n "${PG_EXTRA_RULES_FILE:-}" ]]; then args+=(--rules "$PG_EXTRA_RULES_FILE"); fi
if [[ "${PG_SCAN_PR_METADATA:-true}" != "true" ]]; then args+=(--no-pr-metadata); fi
if [[ "${PG_FAIL_ON_HIT:-true}" != "true" ]]; then args+=(--no-fail); fi

python3 "$GITHUB_ACTION_PATH/bin/publish-guard" "${args[@]}"
