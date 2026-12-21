#!/usr/bin/env bash
# SessionStart hook: loads the secure coding standards into Claude's context at
# the start of every session (and again after /clear and compaction), and warns
# when a scanner the gate needs is missing on this Mac.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# GUI-launched sessions (macOS apps) may not inherit the shell's PATH.
export PATH="$PATH:/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin"
cat "$HERE/../standards/secure-coding-standards.md"
missing=""
for t in jq git gitleaks; do command -v "$t" >/dev/null 2>&1 || missing="$missing $t"; done
if [ -n "$missing" ]; then
  printf '\n## Setup warning\nRequired tools missing on this Mac:%s. The commit gate will report BLOCKED until they are installed (see the guide: brew install jq gitleaks). Tell the user at the start of your first reply.\n' "$missing"
fi
exit 0
