#!/usr/bin/env bash
# Reproduce the Snyk Code detection test.
#
# Requirements:
#   - Snyk CLI 1.1307.0 or later on PATH
#   - SNYK_TOKEN set in the environment (or a prior `snyk auth`); this script never prints it
#   - SNYK_ORG set to the ID of the Snyk org to test in
#   - Optional: SNYK_API for a non-US instance, e.g. https://api.au.snyk.io
#
# Usage (from anywhere):  SNYK_ORG=<org-id> scripts/run-scans.sh
#
# Writes to results/:
#   code-all.sarif / code-all.json           whole-repo scan
#   code-<folder>.sarif / code-<folder>.json one scan per folder
#   exit-codes.txt                           CLI exit code per scan (0 = no issues, 1 = issues found, 2+ = failure)
#   logs/<scan>.log                          CLI console output per scan
#   run-meta.txt                             date, CLI version, org, API endpoint
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

: "${SNYK_ORG:?Set SNYK_ORG to the test org ID}"
if [ -z "${SNYK_TOKEN:-}" ]; then
  echo "SNYK_TOKEN is not set; relying on stored 'snyk auth' credentials." >&2
fi

FOLDERS="java-asis java-wired python-asis python-wired js-asis js-wired"

mkdir -p results/logs
: > results/exit-codes.txt

{
  echo "date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "snyk_cli_version: $(snyk --version)"
  echo "snyk_api: ${SNYK_API:-https://api.snyk.io (default, US)}"
  echo "org: see the Organization line in logs/code-all.log (ID not recorded; this repo is public)"
} > results/run-meta.txt

run_scan() { # $1 = label, $2.. = extra args (path)
  local label="$1"; shift
  echo "== snyk code test $* --org=\$SNYK_ORG -> results/code-${label}.{sarif,json}"
  snyk code test "$@" --org="$SNYK_ORG" \
    --sarif-file-output="results/code-${label}.sarif" \
    --json-file-output="results/code-${label}.json" \
    > "results/logs/code-${label}.log" 2>&1
  local rc=$?
  echo "code-${label}: ${rc}" >> results/exit-codes.txt
  echo "   exit code ${rc} (log: results/logs/code-${label}.log)"
}

# 1. Whole repo
run_scan all

# 2. Each folder on its own
for f in $FOLDERS; do
  run_scan "$f" "$f"
done

echo
echo "Done. Map findings to cases with: python3 scripts/match-findings.py"
