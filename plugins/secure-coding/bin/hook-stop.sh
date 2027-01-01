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
# Before findings go back, a separate Claude call without tools triages the Semgrep
# ones (triage/ai_triage.py). Claude fixes the real and uncertain ones. Likely
# false positives go to the developer with the reason: Claude neither changes that
# code nor suppresses the finding. SECURE_CODING_TRIAGE=off turns this off. The
# triage only decides who gets a finding: the scan result and the commit gate never
# read it, so code that talks the triage round still cannot be committed.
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
    git -C "$ROOT" ls-files --others --exclude-standard; echo "$new|${SECURE_CODING_SEMGREP:-}|${SEMGREP_RULES:-}|${SECURE_CODING_TRIAGE:-}"; } | git hash-object --stdin
}
STATE="$(code_state)"
[ "$ACTIVE" != "true" ] && rm -f "$ROUNDS"
[ -n "$STATE" ] && [ "$(cat "$DONE" 2>/dev/null)" = "$STATE" ] && { rm -f "$ROUNDS"; exit 0; }

SUMMARY="$("$HERE/security-audit.sh" --scope changed --fast --report "$REPORT" 2>&1)"
RC=$?
finish() { # finish [MESSAGE] -> let Claude stop, and show the developer MESSAGE and any new suppressions
  local m="${1:-}" s
  s="$(sed -n 's/^- \*\*\(New scanner suppressions.*\)$/\1/p' "$REPORT" 2>/dev/null | tr -d '*')"
  rm -f "$ROUNDS"
  [ $RC -le 1 ] && printf '%s' "$STATE" > "$DONE"   # after BLOCKED, scan again: the tool may be installed by then
  [ -n "$s" ] && m="${m:+$m }$s."
  [ -n "$m" ] && jq -n --arg m "$m" '{systemMessage: $m}'
  exit 0
}
[ $RC -eq 0 ] && finish

ROWS="$(sed -n '/^## Open findings/,/^## What the result rests on/p' "$REPORT" 2>/dev/null | sed '$d')"   # findings and notes
# Line numbers move with every edit, so they do not count as a change.
SUM="$( { echo "$RC"; printf '%s\n' "$ROWS" | awk -F' [|] ' '/^\|/{sub(/:[0-9]+$/, "", $2); print $1 $2 $3 $NF}' | sort; } | cksum | tr ' ' '-')"

# --- Triage: sets FP and REAL ("file<TAB>line<TAB>rule<TAB>reason" lines), TRIAGE_NOTE, and OPEN (failing rows that are not FP)
FAILING="$(printf '%s\n' "$ROWS" | grep -E '^\| (Critical|High|Medium|Low|Unrated) ' | grep -v '^| Low .*| semgrep |$')"
FP=""; REAL=""; TRIAGE_NOTE=""; OPEN="$FAILING"
find_python() { # sets PY to a Python 3.9 or later (python3 can be a stub on macOS and Windows)
  local c
  for c in python3 python "uv run --no-project --frozen python"; do
    $c -c 'import sys; sys.exit(sys.version_info < (3, 9))' >/dev/null 2>&1 </dev/null && { PY="$c"; return 0; }
  done
  return 1
}
triage() {
  local t="$HERE/../triage" out="$OUT/triaged.sarif" inputs=() f keys
  rm -f "$out" "$OUT/ai-triage.md"
  command -v claude >/dev/null 2>&1 || { TRIAGE_NOTE="AI triage did not run: the claude command was not found."; return; }
  find_python || { TRIAGE_NOTE="AI triage did not run: Python 3.9 or later was not found."; return; }
  # gitleaks results are read only to mask secrets in the code that is sent.
  for f in "$OUT/semgrep.json" "$OUT"/gitleaks-*.json; do [ -s "$f" ] && inputs+=(--input "$f"); done
  if ! { $PY "$t/sarif_normalize.py" "${inputs[@]}" -o "$OUT/findings.sarif" &&
    (cd "$ROOT" && $PY "$t/ai_triage.py" "$OUT/findings.sarif" --backend claude-cli --tool Semgrep --skip-notes --max-findings 12 \
      --workers 6 --call-timeout 120 --cache "$OUT/ai-triage-cache.jsonl" -o "$out" --summary "$OUT/ai-triage.md"); } \
      >"$OUT/ai-triage.log" 2>&1 </dev/null || [ ! -s "$out" ]; then
    TRIAGE_NOTE="AI triage did not run (more than 12 findings, or an error): see .security-audit/ai-triage.log."; return
  fi
  verdicts() { # verdicts JQ_CONDITION
    jq -r --arg r "$ROOT/" '.runs[].results[] | select(.properties.aiTriage) | . as $f | .properties.aiTriage as $t
      | any(.suppressions[]?; .properties.source == "ai-triage") as $fp | select('"$1"')
      | [ (.locations[0].physicalLocation | (.artifactLocation.uri | ltrimstr($r) | ltrimstr("./")), (.region.startLine // 0 | tostring)), .ruleId,
          ((if $fp then "" else ($t.verdict | sub("_"; " ")) + ": " end) + $t.rationale
            + (if ($t.needs | length) > 0 then " Check: " + ($t.needs | join("; ")) else "" end) | gsub("[[:cntrl:]]+"; " ") | if length > 400 then (.[0:400] | sub(" [^ ]*$"; "")) + " ..." else . end) ]
      | join("\t")' "$out" 2>/dev/null
  }
  FP="$(verdicts '$fp')"; REAL="$(verdicts '$fp | not')"
  [ -n "$FP" ] || return
  keys="$(printf '%s\n' "$FP" | awk -F'\t' '{print "| " $1 ($2 > 0 ? ":" $2 : "") " | " $3 ": "}')"
  OPEN="$(printf '%s\n' "$FAILING" | grep -vF -- "$keys")"
}
if [ "${SECURE_CODING_TRIAGE:-on}" != off ] && grep -q '| semgrep |$' <<< "$FAILING"; then triage; fi
fp_text() { # the likely false positives, for the developer
  [ -n "$FP" ] || return
  printf '%s\n' "$FP" | awk -F'\t' 'NR <= 5 {n = split($3, r, "."); printf "%s%s:%s (%s): %s", (NR > 1 ? " | " : ""), $1, $2, r[n], $4}
    END {if (NR > 5) printf " | and %d more in .security-audit/ai-triage.md", NR - 5}'
}
FP_ASK="Claude has not changed or suppressed them, and its commits stay blocked until you decide: tell Claude which ones you agree to suppress, or to change the code anyway."
if [ -z "$OPEN" ] && [ -n "$FP" ] && [ $RC -eq 1 ]; then
  finish "The security scan has only likely false positives left, according to AI triage. Please review: $(fp_text) $FP_ASK"
fi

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
  LEFT="$(printf '%s\n' "$OPEN" | awk -F' [|] ' '/^\| (Critical|High|Medium|Low|Unrated) /{n++; what = $NF; sub(/ \|$/, "", what)
    if (what == "semgrep") {split($3, p, ": "); k = split(p[1], r, "."); what = r[k]}
    if (n <= 5) printf "%s%s (%s)", (n > 1 ? "; " : ""), $2, what} END{if (n > 5) printf "; and %d more", n - 5}')"
  finish "Security scan still failing, and Claude stopped because $WHY. $SUMMARY.${LEFT:+ Left for you: $LEFT.} Claude's commits stay blocked until the scan passes. For a false positive, tell Claude that you agree to suppress it.${FP:+ Likely false positives, according to AI triage: $(fp_text)}"
fi

{
  echo "SECURITY GATE FAILED on your uncommitted changes (fix round $((ROUND + 1)) of $MAX). $SUMMARY"
  echo "Read .security-audit/gate-report.md. Fix each finding at its cause, following the secure coding standards, without"
  echo "breaking what the code does. Then finish: the same scan runs again by itself."
  echo "When the standards say Ask or Hand over (it looks wrong, or there is no safe repair), do not suppress it: leave the code,"
  echo "record it in SECURITY_FINDINGS.md and tell the developer why. The developer decides."
  [ $RC -eq 2 ] && echo "A tool could not run. Do not install it: give the developer the command from the notes below."
  if [ -n "$TRIAGE_NOTE" ]; then echo "$TRIAGE_NOTE"; fi
  if [ -n "$REAL" ]; then
    echo; echo "AI triage of the Semgrep findings (a second opinion, which can be wrong). Fix these. For an uncertain one, first check what it names:"
    printf '%s\n' "$REAL" | awk -F'\t' '{print "- " $1 ":" $2 " " $3 " - " $4}'
  fi
  if [ -n "$FP" ]; then
    echo; echo "Likely false positives. Do not change the code for these and do not suppress them: the developer will be asked."
    printf '%s\n' "$FP" | awk -F'\t' '{print "- " $1 ":" $2 " " $3}'
  fi
  echo; printf '%s\n' "$ROWS" | head -40
} >&2
exit 2
