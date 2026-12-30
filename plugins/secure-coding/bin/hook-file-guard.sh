#!/usr/bin/env bash
# =============================================================================
# hook-file-guard.sh - PreToolUse hook for Claude's file tools (secure-coding plugin)
#
# A plugin cannot ship permission deny rules, so this hook enforces the same
# file rules as managed/managed-settings.json:
#   * Read / Grep: no .env files, private keys and keystores, Terraform state,
#     secrets/ folders, or cloud, SSH, Docker and package-registry credentials.
#   * Edit / Write: no change to the exceptions register, gitleaks, Semgrep or Trivy ignore files,
#     the recorded architecture baseline, Claude Code settings, installed plugins or the agent audit log (a human approves those).
# Paths are compared in lower case, because macOS and Windows file systems usually ignore case. On Windows, C:\Users,
# C:/Users and /c/Users are the same folder: norm_path (platform.sh) brings them to one spelling.
# =============================================================================
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/platform.sh" || exit 2   # sets PLATFORM and PATH
INPUT="$(cat)"
if ! command -v jq >/dev/null 2>&1; then
  echo "Blocked by security policy: jq is not installed, so the file guard cannot run. Install jq on this machine." >&2
  exit 2
fi
TOOL="$(printf '%s' "$INPUT" | jq -r '.tool_name // empty')"
FILE="$(printf '%s' "$INPUT" | jq -r '.tool_input.file_path // .tool_input.notebook_path // .tool_input.path // empty')"
[ -n "$FILE" ] || exit 0

deny() {
  audit_event tool-blocked file-guard "$1"
  jq -n --arg r "Blocked by security policy: $1" '{hookSpecificOutput: {hookEventName: "PreToolUse",
    permissionDecision: "deny", permissionDecisionReason: $r}}'
  exit 0
}

case "$FILE" in "~/"*|"~\\"*) FILE="${HOME:-}/${FILE:2}" ;; esac
P="$(norm_path "$FILE")"; H="$(norm_path "${HOME:-/nonexistent}")"; B="${P##*/}"
# On Windows HOME can point elsewhere (a network drive), while tools keep credentials in the user profile.
if [ -n "${USERPROFILE:-}" ]; then U="$(norm_path "$USERPROFILE")"; case "$P" in "$U"/*|"$U") P="$H${P#"$U"}" ;; esac; fi

case "$TOOL" in
  Read|Grep)
    case "$B" in
      .env.example|.env.sample|.env.template) ;;
      .env|.env.*) deny "environment files can hold live secrets. Use .env.example for variable names." ;;
      *.pem|*.key|*.p12|*.pfx|*.jks|id_rsa*|id_ed25519*) deny "private keys and keystores are not read by the coding agent." ;;
      *.tfstate|*.tfstate.backup) deny "Terraform state can hold secrets in plain text." ;;
    esac
    case "/$P/" in */secrets/*) deny "files under a secrets/ folder are not read by the coding agent." ;; esac
    case "$P" in
      "$H"/.aws|"$H"/.aws/*|"$H"/.ssh|"$H"/.ssh/*|"$H"/.docker/config.json|"$H"/.npmrc|"$H"/.pypirc|"$H"/.m2/settings.xml|"$H"/.gradle/gradle.properties)
        deny "cloud, SSH, Docker and package-registry credentials are not read by the coding agent." ;;
    esac
    ;;
  Edit|Write|MultiEdit|NotebookEdit)
    case "$B" in
      .security-exceptions.tsv|.gitleaksignore|.gitleaks.toml|.semgrepignore|.trivyignore|.trivyignore.yaml)
        deny "the exceptions register and scanner config are changed by a human reviewer, not the coding agent." ;;
      architecture-baseline.json)
        deny "the recorded architecture baseline is replaced by a human, not the coding agent." ;;
    esac
    case "/$P" in
      */.claude/settings.json|*/.claude/settings.local.json|/"$H"/.claude/plugins/*)
        deny "Claude Code settings and installed plugins are changed by a human, not the coding agent." ;;
    esac
    case "$P" in
      "$H"/.secure-coding/*|"$(norm_path "$AUDIT_DIR")"/*) deny "the agent audit log is not changed by the coding agent." ;;
    esac
    ;;
esac
exit 0
