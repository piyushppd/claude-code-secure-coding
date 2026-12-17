#!/usr/bin/env bash
# =============================================================================
# hook-pretooluse-bash.sh - Claude Code PreToolUse hook for the Bash and PowerShell tools
#
# 1. Guard: denies commands that managed permission rules cannot reliably
#    match inside pipes or compound commands (curl|sh, sudo, scan bypasses,
#    deploys, force pushes).
# 2. Commit gate: before `git commit`, runs the security gate on ALL uncommitted
#    changes (staged, unstaged and untracked, so `git add x && git commit`,
#    `commit -a` and `commit <paths>` are covered), with the build-based Java
#    tools included. Findings or a missing tool deny the commit.
# =============================================================================
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# GUI-launched sessions (macOS apps) may not inherit the shell's PATH.
export PATH="$PATH:/opt/homebrew/bin:/usr/local/bin"
INPUT="$(cat)"
# Without jq the command cannot be read, so nothing could be checked: fail closed.
if ! command -v jq >/dev/null 2>&1; then
  echo "Blocked by security policy: jq is not installed, so the command guard cannot run. Install jq on this machine." >&2
  exit 2
fi
# jq.exe on Windows ends lines with CRLF, which would corrupt every value read from it.
case "${OSTYPE:-}" in msys*|cygwin*) jq() { command jq "$@" | tr -d '\r'; } ;; esac
CMD="$(printf '%s' "$INPUT" | jq -r '.tool_input.command // empty' 2>/dev/null)"
CWD="$(printf '%s' "$INPUT" | jq -r '.cwd // empty' 2>/dev/null)"
[ -n "$CMD" ] || exit 0

deny() {
  jq -n --arg r "$1" '{hookSpecificOutput: {hookEventName: "PreToolUse",
    permissionDecision: "deny", permissionDecisionReason: $r}}'
  exit 0
}

# Normalise whitespace for matching.
C="$(printf '%s' "$CMD" | tr '\n\t' '  ' | tr -s ' ')"

# --- 1. Guard ----------------------------------------------------------------
# Regexes live in variables: bash needs that for [;&|] inside [[ =~ ]].
S='[[:space:]]'; NS='[^;&|]*'; START='(^|[;&|(]'"$S"'*)'
check() { [[ "$C" =~ $1 ]] && deny "Blocked by security policy: $2"; return 0; }
check "(curl|wget|iwr|Invoke-WebRequest)${NS}\|${S}*(sudo${S}+)?(ba|z|da|k)?sh(${S}|\$)" \
  "piping a download into a shell. Tools must come from the approved dev image."
check "(iex|Invoke-Expression)${NS}(iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod|DownloadString)|(iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod|DownloadString)${NS}\|${S}*(iex|Invoke-Expression)" \
  "running a download in PowerShell. Tools must come from the approved dev image."
check "${START}(sudo|su|doas)${S}" \
  "privilege escalation (sudo/su) is not allowed for the coding agent."
check "git${S}+commit${NS}(--no-verify|${S}-[a-zA-Z]*n[a-zA-Z]*(${S}|\$))" \
  "--no-verify / -n would skip the pre-commit security checks."
check "git${S}+push${NS}(--force|${S}-f(${S}|\$)|--mirror)" \
  "force push. Ask a human."
check "(terraform|tofu|terragrunt)${S}+(apply|destroy|import|state${S}+(rm|mv|push))" \
  "infrastructure changes go through the CodeBuild pipeline, not the coding agent."
check "(cdk${S}+deploy|sam${S}+deploy|aws${S}+cloudformation${S}+(deploy|create-stack|update-stack|delete-stack)|kubectl${S}+(apply|delete)|helm${S}+(install|upgrade|uninstall))" \
  "deployments go through the pipeline with approval gates."
check "(npm|pnpm|yarn)${S}+publish|twine${S}+upload|mvn${S}${NS}${S}deploy(${S}|\$)" \
  "publishing packages is a release step for humans."
check "(gitleaks|bandit|pip-audit|semgrep|npm${S}+audit)${NS}(--exit-code[[:space:]=]+0|--no-fail|--exit-zero|\|\|${S}*true)" \
  "security scanners must not be run in a mode that hides failures."
check "claude${S}+plugins?${S}+(disable|uninstall|remove|rm)(${S}|\$)" \
  "turning off the security plugin is a decision for a human, not the coding agent."
if [[ "$C" =~ \.claude(/|\\)(settings(\.local)?\.json|plugins) ]]; then
  check "(${START}(rm|mv|cp|truncate|shred|tee|dd|ln)${S}|sed${S}+-i|>{1,2}${S}*[^[:space:]&]*\.claude)" \
    "Claude Code settings and installed plugins are not changed through the shell. Ask a human."
fi
if [[ "$C" =~ (\.security-audit|SECURITY_AUDIT_REPORT\.md|\.security-exceptions\.tsv|\.gitleaks\.toml|\.gitleaksignore|\.semgrepignore) ]]; then
  check "(${START}(rm|mv|cp|truncate|shred|tee|dd)${S}|sed${S}+-i|>{1,2}${S}*[^[:space:]&]*(\.security-audit|SECURITY_AUDIT_REPORT|security-exceptions|gitleaks|semgrepignore))" \
    "security reports, the exceptions register and scanner config are not changed through the shell. Record findings in SECURITY_AUDIT_REPORT.md with the Edit tool; exceptions are added by a human reviewer."
fi

# --- 2. Commit gate ----------------------------------------------------------
# Matches git with any global options (-c, -C, --no-pager ...), an env prefix or a full path. A false match only costs a scan.
RE_COMMIT="(^|[^[:alnum:]_-])git(\.exe)?(${S}+(-[cC]${S}+[^[:space:]]+|--?[^[:space:]]+))*${S}+commit(${S}|[;&|)]|\$)"
if [[ "$C" =~ $RE_COMMIT ]]; then
  # Scan the repository the commit goes to: `git -C DIR`, a leading `cd DIR &&`, or the current directory.
  DIR="${CWD:-${CLAUDE_PROJECT_DIR:-$PWD}}"; T=""
  RE_C="git${S}+-C${S}+([^[:space:]]+)"; RE_CD="^${S}*cd${S}+([^[:space:];&|]+)${S}*(&&|;)"
  if [[ "$C" =~ $RE_CD ]]; then T="${BASH_REMATCH[1]}"; T="${T//[\"\']/}"; [[ "$T" == /* || "$T" == [A-Za-z]:* ]] && DIR="$T" || DIR="$DIR/$T"; fi
  if [[ "$C" =~ $RE_C ]]; then T="${BASH_REMATCH[1]}"; T="${T//[\"\']/}"; [[ "$T" == /* || "$T" == [A-Za-z]:* ]] && DIR="$T" || DIR="$DIR/$T"; fi
  git -C "$DIR" rev-parse --show-toplevel >/dev/null 2>&1 || DIR="${CLAUDE_PROJECT_DIR:-$PWD}"
  export CLAUDE_PROJECT_DIR="$DIR"
  ROOT="$(git -C "$DIR" rev-parse --show-toplevel 2>/dev/null || echo "$DIR")"
  SUMMARY="$("$HERE/security-audit.sh" --scope changed --report "$ROOT/.security-audit/gate-report.md" 2>&1)"
  RC=$?
  if [ $RC -ne 0 ]; then
    deny "Security commit gate: $SUMMARY. Read .security-audit/gate-report.md, fix or document each finding (SECURITY_AUDIT_REPORT.md), then retry the commit."
  fi
fi
exit 0
