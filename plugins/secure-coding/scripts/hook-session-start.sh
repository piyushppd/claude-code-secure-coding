#!/usr/bin/env bash
# =============================================================================
# hook-session-start.sh - SessionStart hook of the secure-coding plugin (macOS)
#
# Adds a short summary of the secure coding standards to Claude's context
# (the full standards are the secure-coding-standards skill), and warns the
# user when a tool the gate needs is missing, because the gate then blocks.
# Builds its JSON without jq, so it still works when jq is the missing tool.
# =============================================================================
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# GUI-launched sessions (macOS apps) may not inherit the shell's PATH.
export PATH="$PATH:/opt/homebrew/bin:/usr/local/bin"
cat >/dev/null

TAB="$(printf '\t')"
json_string() { # stdin -> one JSON string literal (sed and awk kept portable for BSD/macOS)
  tr -d '\r' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e "s/$TAB/\\\\t/g" \
    | awk 'BEGIN { printf "\"" } { printf "%s\\n", $0 } END { printf "\"" }'
}

MISSING=""
for t in git jq gitleaks; do command -v "$t" >/dev/null 2>&1 || MISSING="$MISSING $t"; done

CONTEXT="$(json_string < "$HERE/../context/session-context.md")"
if [ -n "$MISSING" ]; then
  MSG="secure-coding plugin: required tools not found:$MISSING. Until they are installed, commits are blocked (and without jq, every command is). Install them yourself, for example: brew install$MISSING"
  printf '{"systemMessage": %s, "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": %s}}\n' \
    "$(printf '%s' "$MSG" | json_string)" "$CONTEXT"
else
  printf '{"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": %s}}\n' "$CONTEXT"
fi
exit 0
