#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Decide whether this scheduled run has anything new to build.
#
# Reads the last successful run of the workflow this step belongs to, lists the
# files changed since that run's commit, and writes `run=true` or `run=false`
# to $GITHUB_OUTPUT. The calling workflow sets IGNORE_PATHS (newline-separated
# globs) and explains the contract beside the step.
#
# Every failure path writes `run=true`: the cost of an unnecessary build is a
# runner, the cost of a wrong skip is a nightly that stops without saying so.
set -uo pipefail

emit() {
  echo "run=$1" >> "$GITHUB_OUTPUT"
}

# Only the schedule needs the gate. A dispatch or a push is a deliberate act,
# and the workflow's own changes have to be exercised on the commit that makes
# them.
if [ "${GITHUB_EVENT_NAME:-}" != "schedule" ]; then
  echo "change-gate: ${GITHUB_EVENT_NAME:-manual} event, running"
  emit true
  exit 0
fi

workflow="${GITHUB_WORKFLOW_REF%%@*}"
workflow="${workflow##*/}"
branch="${GITHUB_REF_NAME}"

# The last run of this workflow on this branch that actually succeeded. A
# cancelled or failed run is not a baseline: the commit it was on has not been
# built, so the next night has to try again.
runs_api="repos/${GITHUB_REPOSITORY}/actions/workflows/${workflow}/runs?branch=${branch}&status=success&per_page=1"
if ! last="$(gh api "$runs_api" --jq '.workflow_runs[0].head_sha // ""')"; then
  echo "::warning::change-gate could not read the last successful run of $workflow; running"
  emit true
  exit 0
fi
if [ -z "$last" ]; then
  echo "change-gate: $workflow has no successful run on $branch yet; running"
  emit true
  exit 0
fi
if [ "$last" = "$GITHUB_SHA" ]; then
  echo "change-gate: $workflow already succeeded on $GITHUB_SHA; skipping"
  emit false
  exit 0
fi

# One compare call for the whole range, not one per commit. A rename reports
# the new path in filename and the old path in previous_filename, so both are
# listed: moving a source file into docs/ still has to run. The API truncates
# its file list at 300 entries, so a range at or past that limit is treated as
# "unknown, therefore run" rather than counted as whatever the list shows.
if ! compared="$(gh api "repos/${GITHUB_REPOSITORY}/compare/${last}...${GITHUB_SHA}" --jq '([.status] + [.files[] | (.filename, (.previous_filename // empty))])[]')"; then
  echo "::warning::change-gate could not compare $last and $GITHUB_SHA; running"
  emit true
  exit 0
fi
status="$(printf '%s\n' "$compared" | head -n 1)"
changed="$(printf '%s\n' "$compared" | tail -n +2)"
if [ "$status" != "ahead" ] && [ "$status" != "identical" ]; then
  echo "::warning::change-gate compare status is $status for $last and $GITHUB_SHA; running"
  emit true
  exit 0
fi
total="$(printf '%s\n' "$changed" | grep -c . || true)"
if [ "$total" -ge 300 ]; then
  echo "change-gate: $total files changed since $last (list truncated); running"
  emit true
  exit 0
fi

while IFS= read -r file; do
  [ -n "$file" ] || continue
  ignored=false
  while IFS= read -r glob; do
    [ -n "$glob" ] || continue
    # shellcheck disable=SC2053 # the glob is the pattern on purpose
    if [[ "$file" == $glob ]]; then
      ignored=true
      break
    fi
  done <<< "${IGNORE_PATHS:-}"
  if [ "$ignored" = false ]; then
    echo "change-gate: $file changed since $last; running"
    emit true
    exit 0
  fi
done <<< "$changed"

echo "change-gate: every file changed since $last is documentation ($total); skipping"
emit false