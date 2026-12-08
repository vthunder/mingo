#!/bin/bash
# List what a promote would change in production, changing nothing.
#
#   scripts/promote-plan.sh [apps]      # apps: all (default) or a comma list
#
# Starts promote.yml as a dry run, waits for it, and prints one line per app.
# The lines are read from each job's own log: the combined run log that
# `gh run view --log` returns can leave a job out.
set -euo pipefail
apps="${1:-all}"
repo="$(gh repo view --json nameWithOwner -q .nameWithOwner)"
before="$(gh run list --workflow promote.yml --limit 1 --json databaseId -q '.[0].databaseId // 0')"
gh workflow run promote.yml --ref main -f apps="$apps" -f dry_run=true >/dev/null
id="$before"
for _ in $(seq 1 30); do
  id="$(gh run list --workflow promote.yml --limit 1 --json databaseId -q '.[0].databaseId // 0')"
  [ "$id" != "$before" ] && break
  sleep 2
done
[ "$id" != "$before" ] || { echo "the promote run did not start" >&2; exit 1; }
echo "waiting for the dry run (it queues behind a running release)..." >&2
gh run watch "$id" --exit-status >/dev/null
jobs="$(gh run view "$id" --json jobs -q '.jobs[] | "\(.databaseId) \(.name)"')"
missing=0
while read -r job name; do
  app="${name#promote }"
  line="$(gh api "repos/$repo/actions/jobs/$job/logs" | sed -E 's/^[^ ]*Z //' | grep -E "^$app: " | tail -1 || true)"
  if [ -n "$line" ]; then echo "$line"; else echo "$app: no plan line in the job log (see run $id)"; missing=1; fi
done <<< "$jobs"
exit "$missing"
