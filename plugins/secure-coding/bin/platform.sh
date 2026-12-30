#!/usr/bin/env bash
# =============================================================================
# platform.sh - sourced by the hooks and security-audit.sh: detects the operating
# system and finds the scanners, so nothing has to be set up per platform.
#
# Sets PLATFORM (macos | linux | windows), extends PATH with the folders where
# scanners are installed, AUDIT_DIR (the agent audit log), and defines install_hint and norm_path.
# Windows means Git Bash, which Claude Code uses to run these scripts there.
# Runs on bash 3.2 (stock macOS).
# =============================================================================
case "${OSTYPE:-$(uname -s)}" in
  msys*|cygwin*|MINGW*|MSYS*|CYGWIN*) PLATFORM=windows ;;
  darwin*|Darwin*) PLATFORM=macos ;;
  *) PLATFORM=linux ;;
esac

if [ "$PLATFORM" = windows ]; then
  # Windows has its own find.exe and sort.exe; the scripts need the ones from Git.
  case "$(command -v find 2>/dev/null)" in ""|*/[Ss]ystem32/*) PATH="/usr/bin:/mingw64/bin:$PATH" ;; esac
  # Folders used by uv, winget, Scoop and Chocolatey. A tool installed after Claude Code started is found here too.
  add_dir() { local d; [ -n "$1" ] && d="$(cygpath -u "$1" 2>/dev/null)" && [ -d "$d$2" ] && PATH="$PATH:$d$2"; return 0; }
  add_dir "${HOME:-}" /.local/bin
  add_dir "${USERPROFILE:-}" /.local/bin
  add_dir "${LOCALAPPDATA:-}" /Microsoft/WinGet/Links
  add_dir "${PROGRAMFILES:-}" /WinGet/Links
  add_dir "${USERPROFILE:-${HOME:-}}" /scoop/shims
  add_dir "${ProgramData:-${PROGRAMDATA:-}}" /chocolatey/bin
  # jq for Windows can end lines with CR LF, which would make ".env" look like another name.
  # (Only when jq exists: `command -v jq` finds functions too.) The callers set pipefail, so jq's exit code is kept.
  if command -v jq >/dev/null 2>&1; then jq() { command jq "$@" | tr -d '\r'; }; fi
else
  # GUI-launched sessions (macOS apps) may not inherit the shell's PATH.
  PATH="$PATH:/opt/homebrew/bin:/usr/local/bin:${HOME:-}/.local/bin"
fi
export PATH
AUDIT_DIR="${SECURE_CODING_AUDIT_DIR:-${HOME:-}/.secure-coding/audit}"
[ "$PLATFORM" = windows ] && AUDIT_DIR="${AUDIT_DIR//\\//}"
case "$AUDIT_DIR" in "~/"*) AUDIT_DIR="${HOME:-}/${AUDIT_DIR:2}" ;; esac

install_hint() { # install_hint TOOL -> how to install it on this platform
  case "$PLATFORM:$1" in
    windows:jq) echo "winget install jqlang.jq" ;;
    windows:gitleaks) echo "winget install Gitleaks.Gitleaks" ;;
    windows:trivy) echo "winget install AquaSecurity.Trivy" ;;
    *:semgrep) # 1.182.1 is the last release with a build for Intel Macs; a newer one installs there but cannot scan
      if [ "$PLATFORM" = macos ] && [ "$(uname -m)" = x86_64 ]; then echo "uv tool install --force semgrep==1.182.1"
      else echo "uv tool install semgrep"; fi ;;
    windows:*) echo "see its website" ;;
    *) echo "brew install $1" ;;
  esac
}

norm_path() { # norm_path PATH -> lower case, forward slashes and, on Windows, one spelling per file
  local p="$1"
  if [ "$PLATFORM" = windows ]; then
    p="${p//\\//}"
    case "$p" in "//?/UNC/"*|"//?/unc/"*) p="//${p:8}" ;; "//?/"*|"//./"*) p="${p:4}" ;; esac
    case "$p" in *"~"[0-9]*) p="$(cygpath -alm "$p" 2>/dev/null || printf '%s' "$p")" ;; esac   # short names: SSH~1
    # NTFS ignores trailing dots and spaces, and "name::$DATA" is the file itself.
    case "$p" in [A-Za-z]:*) p="${p:0:2}$(printf '%s' "${p:2}" | sed -E 's/:.*$//; s/[. ]+$//')" ;;
      *) p="$(printf '%s' "$p" | sed -E 's/:.*$//; s/[. ]+$//')" ;; esac
  fi
  p="$(printf '%s' "$p" | tr '[:upper:]' '[:lower:]')"
  if [ "$PLATFORM" = windows ]; then   # Git Bash writes C:\Users as /c/Users
    case "$p" in /cygdrive/[a-z]/*) p="${p#/cygdrive}" ;; esac
    case "$p" in /[a-z]/*) p="${p:1:1}:${p:2}" ;; esac
  fi
  printf '%s' "$p"
}

audit_event() { # audit_event EVENT GUARD REASON -> records it with the hook input in INPUT; never fails the guard
  printf '%s' "$INPUT" | "$BASH" "$HERE/audit-log.sh" "$@" >/dev/null 2>&1 || true
}
