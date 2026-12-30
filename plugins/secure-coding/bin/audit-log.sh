#!/usr/bin/env bash
# =============================================================================
# audit-log.sh - agent audit log: one JSON line for each thing Claude Code does
#
# As a hook (no arguments): records session start and end, each tool call when it is
# requested and when it finishes, and calls that Claude Code's auto mode denies.
# From the guards: audit-log.sh EVENT GUARD [REASON] records a blocked call or a
# commit that passed the gate. The hook input is on stdin both times.
#
# Secrets are masked before anything is written (audit-log.jq). It makes no network
# calls and never blocks Claude: if the log cannot be written, it says so and exits 1.
#
#   SECURE_CODING_AUDIT=off         turns it off
#   SECURE_CODING_AUDIT_DIR=DIR     where the files go (default ~/.secure-coding/audit)
#   SECURE_CODING_AUDIT_DAYS=N      days that files are kept (default 90; 0 keeps them)
# =============================================================================
set -uo pipefail
[ "${SECURE_CODING_AUDIT:-on}" = off ] && exit 0
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/platform.sh" || exit 1   # sets PATH, AUDIT_DIR
INPUT="$(cat)"
fail() { echo "Agent audit log: $1" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || fail "jq is not installed, so nothing is recorded."

VERSION=""
case "$INPUT" in *SessionStart*) VERSION="$(jq -r '.version // empty' "$HERE/../.claude-plugin/plugin.json" 2>/dev/null)" ;; esac
# Text goes in through the environment: Git Bash rewrites arguments that look like Unix paths.
LINE="$(printf '%s' "$INPUT" | A_EVENT="${1:-}" A_BY="${2:-}" A_REASON="${3:-}" A_USER="$(id -un 2>/dev/null)" A_HOST="${HOSTNAME:-}" \
  A_VERSION="$VERSION" jq -c "env.A_EVENT as \$event | env.A_BY as \$by | env.A_REASON as \$reason | env.A_USER as \$user
    | env.A_HOST as \$host | env.A_VERSION as \$version | $(tr -d '\r' < "$HERE/audit-log.jq")" 2>/dev/null)"
[ -n "$LINE" ] || fail "this event could not be recorded."

umask 077   # only this user can read the log
mkdir -p "$AUDIT_DIR" 2>/dev/null
DAY="${LINE#*\"@timestamp\":\"}"; DAY="${DAY:0:10}"
# cat, not printf: bash 3.2 on macOS prints a long line in pieces, and records of parallel hooks would then mix.
{ cat <<<"$LINE" >> "$AUDIT_DIR/agent-audit-$DAY.jsonl"; } 2>/dev/null || fail "cannot write to $AUDIT_DIR, so nothing is recorded."

case "$INPUT" in *SessionStart*) ;; *) exit 0 ;; esac
# --- Session start only: remove old files, by the date in their name, and tell the developer that the log is on ---
DAYS="${SECURE_CODING_AUDIT_DAYS:-90}"; case "$DAYS" in ""|*[!0-9]*) DAYS=90 ;; esac
if [ "$DAYS" -gt 0 ]; then
  OLDEST="$(jq -nr --argjson d "$DAYS" 'now - $d * 86400 | floor | strftime("%Y-%m-%d")')"
  for f in "$AUDIT_DIR"/agent-audit-[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9].jsonl; do
    d="${f##*/agent-audit-}"; d="${d%.jsonl}"
    [ -f "$f" ] && [[ "$d" < "$OLDEST" ]] && rm -f "$f"
  done
fi
printf '%s' "$INPUT" | A_DIR="$AUDIT_DIR" jq -c 'select(.hook_event_name == "SessionStart" and .source == "startup")
  | {systemMessage: "Agent audit log is on: Claude'"'"'s commands, file paths and web addresses are recorded in \(env.A_DIR), with secrets masked. File contents and prompts are not recorded."}'
exit 0
