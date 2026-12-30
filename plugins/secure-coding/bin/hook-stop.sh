#!/usr/bin/env bash
# =============================================================================
# hook-stop.sh - Claude Code Stop hook: the scan, fix, rescan loop
#
# When Claude finishes a task, scan what it changed (uncommitted files only):
# secrets, dependency audit if a manifest changed, SAST on changed files, with
# Semgrep for every language. Java build-based tools are skipped here (--fast)
# and run at commit.
#
# On findings: exit 2 so Claude keeps working and fixes them (stderr is fed back
# to Claude), then this hook scans again. The loop ends when the scan passes,
# when a fix changed nothing in the findings (often a false positive), or after
# SECURE_CODING_FIX_ROUNDS rounds (default 3; 0 only warns). What is left goes
# to the developer; the commit gate is the hard block.
#
# Unchanged code is not scanned twice, so a turn without edits costs no time.
# =============================================================================
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/platform.sh" || exit 2   # sets PLATFORM and PATH
INPUT="$(cat)"
ACTIVE="$(printf '%s' "$INPUT" | jq -r '.stop_hook_active // false' 2>/dev/null)"
CWD="$(printf '%s' "$INPUT" | jq -r '.cwd // empty' 2>/dev/null)"
SID="$(printf '%s' "$INPUT" | jq -r '.session_id // empty' 2>/dev/null | tr -cd 'A-Za-z0-9_-')"
export CLAUDE_PROJECT_DIR="${CLAUDE_PROJECT_DIR:-${CWD:-$PWD}}"
MAX="${SECURE_CODING_FIX_ROUNDS:-3}"; case "$MAX" in ""|*[!0-9]*) MAX=3 ;; esac

# Only act inside a git work tree with changes; nothing to do otherwise.
git -C "$CLAUDE_PROJECT_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1 || exit 0
[ -n "$(git -C "$CLAUDE_PROJECT_DIR" status --porcelain 2>/dev/null)" ] || exit 0

ROOT="$(git -C "$CLAUDE_PROJECT_DIR" rev-parse --show-toplevel)"
OUT="$ROOT/.security-audit"; REPORT="$OUT/gate-report.md"
ROUNDS="$OUT/fix-rounds.${SID:-none}"   # "ROUND CHECKSUM" of the loop in progress
DONE="$OUT/last-stop"                   # the code and settings that the last finished loop saw

code_state() { # prints a hash of the uncommitted code and the scan settings, or nothing if it cannot tell
  local new
  new="$(cd "$ROOT" && git ls-files -z --others --exclude-standard | xargs -0 git hash-object -- 2>/dev/null)" || return 0
  { git -C "$ROOT" rev-parse -q --verify HEAD; git -C "$ROOT" diff --no-ext-diff --binary HEAD 2>/dev/null || git -C "$ROOT" diff --cached --binary
    git -C "$ROOT" ls-files --others --exclude-standard; echo "$new|${SECURE_CODING_SEMGREP:-}|${SEMGREP_RULES:-}"; } | git hash-object --stdin
}
STATE="$(code_state)"
[ "$ACTIVE" != "true" ] && rm -f "$ROUNDS"
[ -n "$STATE" ] && [ "$(cat "$DONE" 2>/dev/null)" = "$STATE" ] && { rm -f "$ROUNDS"; exit 0; }

SUMMARY="$("$HERE/security-audit.sh" --scope changed --fast --report "$REPORT" 2>&1)"
RC=$?
finish() { # finish [MESSAGE] -> let Claude stop, and show the developer MESSAGE and any new suppressions
  local m="${1:-}" s
  s="$(sed -n 's/^- \*\*\(New Semgrep suppressions.*\)$/\1/p' "$REPORT" 2>/dev/null | tr -d '*')"
  rm -f "$ROUNDS"
  [ $RC -le 1 ] && printf '%s' "$STATE" > "$DONE"   # after BLOCKED, scan again: the tool may be installed by then
  [ -n "$s" ] && m="${m:+$m }$s."
  [ -n "$m" ] && jq -n --arg m "$m" '{systemMessage: $m}'
  exit 0
}
[ $RC -eq 0 ] && finish

ROWS="$(sed -n '/^## Findings/,/^## Final Status/p' "$REPORT" 2>/dev/null)"
# Line numbers move with every edit, so they do not count as a change.
SUM="$( { echo "$RC"; printf '%s\n' "$ROWS" | awk -F'|' '/^\|/{print $2 $3 $4 $6}' | sort; } | cksum | tr ' ' '-')"
ROUND=0; LAST=""
[ -f "$ROUNDS" ] && read -r ROUND LAST < "$ROUNDS"
case "$ROUND" in ""|*[!0-9]*) ROUND=0 ;; esac

WHY=""
if [ "$MAX" -eq 0 ]; then WHY="the automatic fix loop is off"
elif [ "$ROUND" -gt 0 ] && [ "$SUM" = "$LAST" ]; then WHY="Claude's last attempt did not change the findings"
elif [ "$ROUND" -ge "$MAX" ]; then WHY="$MAX fix rounds were used"
elif ! printf '%s %s\n' "$((ROUND + 1))" "$SUM" > "$ROUNDS" 2>/dev/null; then WHY="the round could not be recorded in .security-audit"
fi
if [ -n "$WHY" ]; then
  LEFT="$(printf '%s\n' "$ROWS" | awk -F' [|] ' '/^\| (Critical|High|Medium|Low|Unrated) /{n++; if (n <= 5) printf "%s%s:%s (%s)", (n > 1 ? "; " : ""), $3, $4, $2} END{if (n > 5) printf "; and %d more", n - 5}')"
  finish "Security scan still failing, and Claude stopped because $WHY. $SUMMARY.${LEFT:+ Left for you: $LEFT.} Claude's commits stay blocked until the scan passes. For a false positive, tell Claude that you agree to suppress it."
fi

{
  echo "SECURITY GATE FAILED on your uncommitted changes (fix round $((ROUND + 1)) of $MAX). $SUMMARY"
  echo "Read .security-audit/gate-report.md. Fix each finding at its cause, following the secure coding standards, without"
  echo "breaking what the code does. Then finish: the same scan runs again by itself."
  echo "If you are sure that a finding is a false positive, or the Document-Only policy applies, do not suppress it: leave the"
  echo "code, record it in SECURITY_AUDIT_REPORT.md and tell the developer why. The developer decides."
  [ $RC -eq 2 ] && echo "A tool could not run. Do not install it: give the developer the command from the notes below."
  printf '%s\n' "$ROWS" | head -40
} >&2
exit 2
