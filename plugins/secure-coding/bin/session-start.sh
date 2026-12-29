#!/usr/bin/env bash
# SessionStart hook: loads the secure coding standards into Claude's context at
# the start of every session (and again after /clear and compaction), and warns
# when a scanner the gate needs is missing on this computer.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/platform.sh" || exit 2   # sets PLATFORM and PATH
tr -d '\r' < "$HERE/../standards/secure-coding-standards.md"
missing=""
for t in jq git gitleaks; do command -v "$t" >/dev/null 2>&1 || missing="$missing $t"; done
if [ -n "$missing" ]; then
  printf '\n## Setup warning\nRequired tools missing:%s. The commit gate reports BLOCKED until they are installed (%s). Tell the user at the start of your first reply.\n' \
    "$missing" "$(install_hint jq); $(install_hint gitleaks)"
fi
exit 0
