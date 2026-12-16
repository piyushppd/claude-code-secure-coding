#!/usr/bin/env bash
# =============================================================================
# hook-stop.sh - Claude Code Stop hook
#
# When Claude finishes a task, scan what it changed (uncommitted files only):
# secrets, dependency audit if a manifest changed, SAST on changed files.
# Java build-based tools are skipped here (--fast) and run at commit.
#
# On findings: exit 2 so Claude keeps working and fixes them (stderr is fed
# back to Claude). If Claude already tried once (stop_hook_active=true), let it
# stop but warn the user; the commit gate is the hard block.
# =============================================================================
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# GUI-launched sessions (macOS apps) may not inherit the shell's PATH.
export PATH="$PATH:/opt/homebrew/bin:/usr/local/bin"
# jq.exe on Windows ends lines with CRLF, which would corrupt every value read from it.
case "${OSTYPE:-}" in msys*|cygwin*) jq() { command jq "$@" | tr -d '\r'; } ;; esac
INPUT="$(cat)"
ACTIVE="$(printf '%s' "$INPUT" | jq -r '.stop_hook_active // false' 2>/dev/null)"
CWD="$(printf '%s' "$INPUT" | jq -r '.cwd // empty' 2>/dev/null)"
export CLAUDE_PROJECT_DIR="${CLAUDE_PROJECT_DIR:-${CWD:-$PWD}}"

# Only act inside a git work tree with changes; nothing to do otherwise.
git -C "$CLAUDE_PROJECT_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1 || exit 0
[ -n "$(git -C "$CLAUDE_PROJECT_DIR" status --porcelain 2>/dev/null)" ] || exit 0

ROOT="$(git -C "$CLAUDE_PROJECT_DIR" rev-parse --show-toplevel)"
REPORT="$ROOT/.security-audit/gate-report.md"
SUMMARY="$("$HERE/security-audit.sh" --scope changed --fast --report "$REPORT" 2>&1)"
RC=$?

[ $RC -eq 0 ] && exit 0

if [ "$ACTIVE" = "true" ]; then
  jq -n --arg m "Security gate still failing after a fix attempt: $SUMMARY. Commits will be blocked until it passes." \
    '{systemMessage: $m}'
  exit 0
fi

{
  echo "SECURITY GATE FAILED on your uncommitted changes. $SUMMARY"
  echo "Read .security-audit/gate-report.md. Fix each finding following CLAUDE.md, or, where the"
  echo "Auto-Fix vs Document-Only policy applies, record it in SECURITY_AUDIT_REPORT.md. Then finish."
  sed -n '/^## Findings/,/^## Final Status/p' "$REPORT" 2>/dev/null | head -40
} >&2
exit 2
