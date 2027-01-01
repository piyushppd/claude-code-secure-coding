#!/usr/bin/env bash
# =============================================================================
# hook-pretooluse-bash.sh - Claude Code PreToolUse hook for the tools that run
# commands: Bash, Monitor and, on Windows, PowerShell
#
# 1. Guard: denies commands that managed permission rules cannot reliably
#    match inside pipes or compound commands (curl|sh, sudo, scan bypasses,
#    deploys, force pushes).
# 2. Commit gate: before `git commit`, runs the security gate on ALL uncommitted
#    changes (staged, unstaged and untracked, so `git add x && git commit`,
#    `commit -a` and `commit <paths>` are covered), with the build-based Java
#    tools included. Findings or a missing tool deny the commit.
# 3. Push warning: a push to the default branch is allowed, but the developer is
#    told that it skips review. SECURE_CODING_PUSH_WARNING=off turns this off.
# =============================================================================
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/platform.sh" || exit 2   # sets PLATFORM and PATH
INPUT="$(cat)"
# Without jq the command cannot be read, so nothing could be checked: fail closed.
if ! command -v jq >/dev/null 2>&1; then
  echo "Blocked by security policy: jq is not installed, so the command guard cannot run. Install jq on this machine." >&2
  exit 2
fi
CMD="$(printf '%s' "$INPUT" | jq -r '.tool_input.command // empty' 2>/dev/null)"
TOOL="$(printf '%s' "$INPUT" | jq -r '.tool_name // empty' 2>/dev/null)"
CWD="$(printf '%s' "$INPUT" | jq -r '.cwd // empty' 2>/dev/null)"
[ -n "$CMD" ] || exit 0

GUARD=command-guard
deny() {
  audit_event tool-blocked "$GUARD" "$1"
  jq -n --arg r "$1" '{hookSpecificOutput: {hookEventName: "PreToolUse",
    permissionDecision: "deny", permissionDecisionReason: $r}}'
  exit 0
}

# Normalise whitespace for matching, and join continued lines (backslash in Bash, backtick in PowerShell).
C="${CMD//$'\r'/}"; C="${C//\\$'\n'/ }"; [ "$TOOL" = PowerShell ] && C="${C//\`$'\n'/ }"
C="$(printf '%s' "$C" | tr '\n\t' '  ' | tr -s ' ')"

# --- 1. Guard ----------------------------------------------------------------
# Regexes live in variables: bash needs that for [;&|] inside [[ =~ ]].
S='[[:space:]]'; NS='[^;&|]*'; START='(^|[;&|({]'"$S"'*)'
GIT="git(\\.exe)?[\"']?"; WRITERS='rm|mv|cp|truncate|shred|tee|dd|ln'
check() { [[ "$C" =~ $1 ]] && deny "Blocked by security policy: $2"; return 0; }
if [ "$TOOL" = PowerShell ] || [[ "$C" =~ (powershell|pwsh) ]]; then
  shopt -s nocasematch   # PowerShell ignores case
  FETCH='(iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile|Start-BitsTransfer)'
  check "(${FETCH}[^;]*\|${S}*(iex|Invoke-Expression)|(^|[^[:alnum:]-])(iex|Invoke-Expression)[^[:alnum:]-].*${FETCH})" \
    "running a downloaded script. Install tools yourself (see the guide)."
  check "(-Verb${S}+[\"']?RunAs|(^|[;&|({\"']${S}*)(runas|gsudo)(\.exe)?${S})" \
    "privilege escalation is not allowed for the coding agent."
  WRITERS="$WRITERS|del|erase|rd|rmdir|ri|mi|ci|ni|sc|ac|clc|rni|ren|move|copy|(Remove|Move|Copy|Rename|New|Clear|Set)-(Item|Content)|Add-Content|Out-File|Tee-Object"
  RE_PROTECTED='(\.claude(/|\\)(settings(\.local)?\.json|plugins)|\.security-audit|SECURITY_(FINDINGS|AUDIT_REPORT)\.md|\.security-exceptions\.tsv|\.gitleaks\.toml|\.gitleaksignore|\.semgrepignore|\.trivyignore|architecture-baseline\.json)'
  [[ "$C" =~ $RE_PROTECTED ]] && check "IO\.File\]::(Write|Append|Delete|Move|Copy|Replace|Create)" \
    "protected security files are not changed through the shell. Ask a human."
fi
check "(curl|wget)${NS}\|${S}*(sudo${S}+)?(ba|z|da|k)?sh(${S}|\$)" \
  "piping a download into a shell. Install tools yourself (see the guide)."
check "${START}(sudo|su|doas)${S}" \
  "privilege escalation (sudo/su) is not allowed for the coding agent."
check "${GIT}${S}+commit${NS}(--no-verify|${S}-[a-zA-Z]*n[a-zA-Z]*(${S}|\$))" \
  "--no-verify / -n would skip the pre-commit security checks."
check "${GIT}${S}+push${NS}(--force|${S}-f(${S}|\$)|--mirror)" \
  "force push. Ask a human."
check "(terraform|tofu|terragrunt)${S}+(apply|destroy|import|state${S}+(rm|mv|push))" \
  "infrastructure changes go through the CodeBuild pipeline, not the coding agent."
check "(cdk${S}+deploy|sam${S}+deploy|aws${S}+cloudformation${S}+(deploy|create-stack|update-stack|delete-stack)|kubectl${S}+(apply|delete)|helm${S}+(install|upgrade|uninstall))" \
  "deployments go through the pipeline with approval gates."
check "(npm|pnpm|yarn)${S}+publish|twine${S}+upload|mvn${S}${NS}${S}deploy(${S}|\$)" \
  "publishing packages is a release step for humans."
check "(gitleaks|bandit|pip-audit|semgrep|trivy|npm${S}+audit)${NS}(--exit-code[[:space:]=]+0|--no-fail|--exit-zero|\|\|${S}*true)" \
  "security scanners must not be run in a mode that hides failures."
check "claude(\\.exe|\\.cmd)?${S}+plugins?${S}+(disable|uninstall|remove|rm)(${S}|\$)" \
  "turning off the security plugin is a decision for a human, not the coding agent."
if [[ "$C" =~ \.claude(/|\\)(settings(\.local)?\.json|plugins) ]]; then
  check "(${START}(${WRITERS})${S}|sed${S}+-i|>{1,2}${S}*[^[:space:]&]*\.claude)" \
    "Claude Code settings and installed plugins are not changed through the shell. Ask a human."
fi
if [[ "$C" =~ (\.security-audit|SECURITY_(FINDINGS|AUDIT_REPORT)\.md|\.security-exceptions\.tsv|\.gitleaks\.toml|\.gitleaksignore|\.semgrepignore|\.trivyignore) ]]; then
  check "(${START}(${WRITERS})${S}|sed${S}+-i|>{1,2}${S}*[^[:space:]&]*(\.security-audit|SECURITY_(FINDINGS|AUDIT_REPORT)|security-exceptions|gitleaks|semgrepignore|trivyignore))" \
    "security reports, the exceptions register and scanner config are not changed through the shell. Record findings in SECURITY_FINDINGS.md with the Edit tool; exceptions are added by a human reviewer."
fi
if [[ "$C" =~ architecture-baseline\.json ]]; then
  check "(${START}(git${S}+)?(${WRITERS})${S}|sed${S}+-i|>{1,2}${S}*[^[:space:]&]*architecture-baseline)" \
    "the recorded architecture baseline is replaced by a human, not the coding agent."
fi
# The audit log: also stop scripts and find -delete, because nothing but a reader has business there.
A="${AUDIT_DIR//[^[:alnum:]\/ ]/.}"; A="${A//\//[/\\\\]}"
if [[ "$C" =~ (\.secure-coding([^[:alnum:]_-]|$)|agent-audit-[0-9*]|$A) ]]; then
  check "(${START}(${WRITERS}|python[0-9.]*|perl|ruby|node|chmod|chown|rsync|install)${S}|sed${S}+-i|${S}-delete|xargs|>{1,2}${S}*[^[:space:]&]*(\.secure-coding|agent-audit-[0-9*]|$A))" \
    "the agent audit log is not changed by the coding agent."
fi

# --- 2. Commit gate ----------------------------------------------------------
# Matches git with any global options (-c, -C, --no-pager ...), an env prefix or a full path. A false match only costs a scan.
shopt -u nocasematch   # git options differ by case: -c sets a value, -C a folder
G="[gG][iI][tT](\\.[eE][xX][eE])?[\"']?"
ARG="(\"[^\"]*\"|'[^']*'|[^[:space:];&|\"'])+"   # one argument, quoted or not: folder names can hold spaces
RE_COMMIT="(^|[^[:alnum:]_-])${G}(${S}+(-[cC]${S}+${ARG}|--?${ARG}))*${S}+commit(${S}|[;&|)}\"']|\$)"
target_dir() { # target_dir ARGUMENT -> sets DIR to that folder, relative to DIR
  local t="${1//[\"\']/}"
  case "$t" in "~") t="${HOME:-}" ;; "~/"*) t="${HOME:-}/${t:2}" ;; esac
  case "$t" in /*|\\*|[A-Za-z]:*) DIR="$t" ;; *) DIR="$DIR/$t" ;; esac
}
repo_dir() { # sets DIR to the repository that git works on: `git -C DIR`, a leading `cd DIR &&`, or the current directory
  DIR="${CWD:-${CLAUDE_PROJECT_DIR:-$PWD}}"
  RE_C="${G}${S}+-C${S}+(${ARG})"
  RE_CD="^${S}*([cC][dD]|[sS][eE][tT]-[lL][oO][cC][aA][tT][iI][oO][nN]|[pP][uU][sS][hH][dD])(${S}+-(Literal)?Path)?${S}+(${ARG})${S}*(&&|;)"
  if [[ "$C" =~ $RE_CD ]]; then target_dir "${BASH_REMATCH[4]}"; fi
  if [[ "$C" =~ $RE_C ]]; then target_dir "${BASH_REMATCH[2]}"; fi
  git -C "$DIR" rev-parse --show-toplevel >/dev/null 2>&1 || DIR="${CLAUDE_PROJECT_DIR:-$PWD}"
}
MSG=""; CONTEXT=""   # shown to the developer; told to Claude
if [[ "$C" =~ $RE_COMMIT ]]; then
  repo_dir
  export CLAUDE_PROJECT_DIR="$DIR"
  ROOT="$(git -C "$DIR" rev-parse --show-toplevel 2>/dev/null || echo "$DIR")"
  SUMMARY="$("$HERE/security-audit.sh" --scope changed --report "$ROOT/.security-audit/gate-report.md" 2>&1)"
  RC=$?
  GUARD=commit-gate
  if [ $RC -ne 0 ]; then
    deny "Security commit gate: $SUMMARY. Read .security-audit/gate-report.md, fix each finding at its cause, then retry the commit. If one looks like a false positive, do not suppress it: record it in SECURITY_FINDINGS.md and ask the developer, who decides."
  fi
  audit_event commit-allowed commit-gate "$SUMMARY"
  NOSEM="$(sed -n 's/^- \*\*\(New scanner suppressions.*\)$/\1/p' "$ROOT/.security-audit/gate-report.md" 2>/dev/null | tr -d '*')"
  [ -n "$NOSEM" ] && MSG="Commit allowed. $NOSEM."
fi

# --- 3. Push warning ---------------------------------------------------------
# Only a warning: branch protection on the server is the control that can enforce this (SSP SD-2).
RE_PUSH="(^|[^[:alnum:]_-])${G}(${S}+(-[cC]${S}+${ARG}|--?${ARG}))*${S}+push(${S}[^;&|)}]*|[;&|)}\"']|\$)"
RE_SWITCH="(^|[^[:alnum:]_-])${G}(${S}+(-[cC]${S}+${ARG}|--?${ARG}))*${S}+(checkout|switch)${S}+(-[bBcC]${S}+)?([^-[:space:];&|][^[:space:];&|]*)"
default_push() { # default_push ARGUMENTS -> 0 when `git push ARGUMENTS` reaches the default branch; sets BRANCH
  local words w skip=0 remote="" refs=() def
  read -r -a words <<< "${1//[\"\']/}"
  for w in ${words[@]+"${words[@]}"}; do
    [ $skip -eq 1 ] && { skip=0; continue; }
    case "$w" in
      *[\<\>]*) break ;;                         # a redirection ends the arguments
      -n|--dry-run) return 1 ;;
      --all|--branches) refs+=(:) ;;
      -o|--push-option|--receive-pack|--exec|--repo) skip=1 ;;
      -*) ;;
      *) if [ -z "$remote" ]; then remote="$w"; else refs+=("$w"); fi ;;
    esac
  done
  def="$(git -C "$DIR" symbolic-ref -q --short "refs/remotes/${remote:-origin}/HEAD" 2>/dev/null)"; def="${def#*/}"
  [ "${#refs[@]}" -gt 0 ] || refs=(HEAD)
  for w in "${refs[@]}"; do
    [ "$w" = : ] && { BRANCH="${def:-main}"; return 0; }   # every branch
    w="${w#+}"; w="${w##*:}"; w="${w#refs/heads/}"
    case "$w" in HEAD|@) w="$CURRENT" ;; esac
    if [ -n "$def" ]; then [ "$w" = "$def" ]; else [ "$w" = main ] || [ "$w" = master ]; fi && { BRANCH="$w"; return 0; }
  done
  return 1
}
if [ "${SECURE_CODING_PUSH_WARNING:-on}" != off ] && [[ "$C" =~ $RE_PUSH ]]; then
  repo_dir
  CURRENT="$(git -C "$DIR" symbolic-ref -q --short HEAD 2>/dev/null)"
  [[ "$C" =~ $RE_PUSH ]] && BEFORE="${C%%"${BASH_REMATCH[0]}"*}"
  # "git switch -c feature && git push": the branch changes before the push runs.
  if [[ "$BEFORE" =~ $RE_SWITCH ]]; then
    if [ -n "${BASH_REMATCH[8]}" ] || git -C "$DIR" show-ref -q --verify "refs/heads/${BASH_REMATCH[9]}"; then CURRENT="${BASH_REMATCH[9]}"; fi
  fi
  REST="$C"
  while [[ "$REST" =~ $RE_PUSH ]]; do
    MATCH="${BASH_REMATCH[0]}"; ARGS="${MATCH#*push}"
    if default_push "$ARGS"; then
      MSG="${MSG:+$MSG }Claude is pushing straight to $BRANCH, the default branch, so this change skips pull request review. To stop such pushes for everyone, turn on branch protection."
      CONTEXT="That command pushes to $BRANCH, the default branch. It was allowed, and the developer was warned. Unless the developer asked for it, push to a feature branch and open a pull request next time."
      break
    fi
    REST="${REST#*"$MATCH"}"
  done
fi
[ -n "$MSG" ] && jq -n --arg m "$MSG" --arg c "$CONTEXT" '{systemMessage: $m}
  + (if $c == "" then {} else {hookSpecificOutput: {hookEventName: "PreToolUse", additionalContext: $c}} end)'
exit 0
