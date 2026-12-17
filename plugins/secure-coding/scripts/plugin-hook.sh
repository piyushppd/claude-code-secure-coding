#!/usr/bin/env bash
# =============================================================================
# plugin-hook.sh - entry point for every hook of the secure-coding plugin
#
#   plugin-hook.sh session-start | pretooluse-bash | pretooluse-file | stop
#
# The plugin is published for macOS only for now. On any other OS every hook
# does nothing, and the session-start hook tells the user so. (The same gate
# scripts also run on Linux and Windows through the managed-settings route in
# managed/; see the repository README.)
# =============================================================================
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EVENT="${1:-}"

if [ "$(uname -s 2>/dev/null)" != "Darwin" ]; then
  cat >/dev/null
  if [ "$EVENT" = "session-start" ]; then
    printf '%s\n' '{"systemMessage": "secure-coding plugin: this version supports macOS only. Its hooks are inactive on this computer, so no security gate runs here."}'
  fi
  exit 0
fi

case "$EVENT" in
  session-start)   exec bash "$HERE/hook-session-start.sh" ;;
  pretooluse-bash) exec bash "$HERE/hook-pretooluse-bash.sh" ;;
  pretooluse-file) exec bash "$HERE/hook-file-guard.sh" ;;
  stop)            exec bash "$HERE/hook-stop.sh" ;;
  *) echo "plugin-hook.sh: unknown hook '$EVENT'" >&2; exit 1 ;;
esac
