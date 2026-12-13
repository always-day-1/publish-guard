#!/usr/bin/env bash
# Require the publish-guard status check on a repository branch via branch protection.
#
# Organization-wide rulesets are not available on the GitHub Free plan, so each
# repository is protected individually. Combine this with the organization
# workflow template (.github repository) that mounts the reusable workflow.
#
# Usage:
#   scripts/enable-repo-guard.sh [options] REPO [REPO...]
#
# Options:
#   --org ORG          GitHub organization or user (default: always-day-1)
#   --branch NAME      Branch to protect (default: main)
#   --check NAME       Required status check, repeatable
#                      (default: "publish-guard / publish-guard", the reusable workflow job)
#   --strict           Require branches to be up to date before merging
#   --enforce-admins   Apply the rules to administrators too
#   --require-pr       Require a pull request (0 approvals) for every change
#   --dry-run          Print the API request instead of sending it
#
# The GitHub CLI binary is taken from $GH, then "gh", then "ghub".
set -euo pipefail

org="always-day-1"
branch="main"
checks=()
strict=false
enforce_admins=false
require_pr=false
dry_run=false
repos=()

while (($#)); do
  case "$1" in
    --org) org="$2"; shift 2 ;;
    --branch) branch="$2"; shift 2 ;;
    --check) checks+=("$2"); shift 2 ;;
    --strict) strict=true; shift ;;
    --enforce-admins) enforce_admins=true; shift ;;
    --require-pr) require_pr=true; shift ;;
    --dry-run) dry_run=true; shift ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) repos+=("$1"); shift ;;
  esac
done
if ((${#repos[@]} == 0)); then
  echo "usage: $0 [options] REPO [REPO...]" >&2
  exit 2
fi
if ((${#checks[@]} == 0)); then checks=("publish-guard / publish-guard"); fi

gh_bin="${GH:-}"
if [[ -z "$gh_bin" ]]; then
  if command -v gh >/dev/null 2>&1; then gh_bin=gh; else gh_bin=ghub; fi
fi

payload="$(python3 - "$strict" "$enforce_admins" "$require_pr" "${checks[@]}" <<'PY'
import json
import sys

strict, enforce_admins, require_pr = (value == "true" for value in sys.argv[1:4])
print(json.dumps({
    "required_status_checks": {"strict": strict,
                               "checks": [{"context": name} for name in sys.argv[4:]]},
    "enforce_admins": enforce_admins,
    "required_pull_request_reviews": {"required_approving_review_count": 0} if require_pr else None,
    "restrictions": None,
    "allow_force_pushes": False,
    "allow_deletions": False,
}))
PY
)"

for repo in "${repos[@]}"; do
  repo="${repo#"$org"/}"
  endpoint="repos/$org/$repo/branches/$branch/protection"
  if [[ "$dry_run" == true ]]; then
    echo "PUT $endpoint"
    echo "$payload"
    continue
  fi
  "$gh_bin" api --method PUT -H "Accept: application/vnd.github+json" "$endpoint" --input - <<<"$payload" >/dev/null
  echo "protected $org/$repo@$branch (required checks: ${checks[*]})"
done
