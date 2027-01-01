#!/usr/bin/env bash
# SessionStart hook: loads the secure coding standards into Claude's context at
# the start of every session (and again after /clear and compaction), and warns
# when a scanner the gate needs is missing on this computer.
#
# Values that each agency sets in its System Security Plan (whole numbers):
#   SECURE_CODING_PASSWORD_MIN    minimum password length, SSP AS-5 (default 15)
#   SECURE_CODING_SESSION_HOURS   maximum session time, SSP AS-11 (default 12)
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/platform.sh" || exit 2   # sets PLATFORM and PATH
value() { # value NUMBER DEFAULT UNIT -> the agency's number, or the default marked as one
  case "$1" in ""|0*|*[!0-9]*) echo "$2 $3 (plugin default)" ;; *) echo "$1 $3" ;; esac
}
tr -d '\r' < "$HERE/../standards/secure-coding-standards.md" \
  | sed -e "s/@PASSWORD_MIN@/$(value "${SECURE_CODING_PASSWORD_MIN:-}" 15 characters)/" \
        -e "s/@SESSION_HOURS@/$(value "${SECURE_CODING_SESSION_HOURS:-}" 12 hours)/"
missing=""
tools="jq git gitleaks"; [ "${SECURE_CODING_SEMGREP:-on}" = off ] || tools="$tools semgrep"
for t in $tools; do command -v "$t" >/dev/null 2>&1 || missing="$missing $t"; done
if [ -n "$missing" ]; then
  printf '\n## Setup warning\nRequired tools missing:%s. The commit gate reports BLOCKED until they are installed (%s). Tell the user at the start of your first reply.\n' \
    "$missing" "$(for t in $missing; do [ "$t" = git ] || install_hint "$t"; done | paste -sd';' - | sed 's/;/; /g')"
fi
exit 0
