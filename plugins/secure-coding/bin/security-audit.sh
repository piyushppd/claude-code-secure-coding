#!/usr/bin/env bash
# =============================================================================
# security-audit.sh - developer-side security gate for Claude Code
#
# Runs secret scanning (gitleaks), dependency audit (SCA) and SAST for every
# ecosystem detected in the repository, and Trivy IaC checks when Terraform,
# Dockerfiles, Kubernetes/Helm or CloudFormation are present, then writes a
# concise markdown report. Semgrep covers every language and runs by default;
# SECURE_CODING_SEMGREP=off turns it off, and the report then says so.
#
#   --scope full     whole repository (default; used by the /security-audit skill)
#   --scope changed  uncommitted changes only (used by the Stop hook)
#   --scope staged   staged changes only (used by the git-commit gate)
#   --fast           skip build-based Java tools (Maven/Gradle); they run at commit
#   --history        also scan full git history for secrets (full scope only)
#   --report PATH    where to write the markdown report
#                    (default: SECURITY_FINDINGS.md at the repo root)
#
# Exit codes: 0 PASS | 1 FAIL (findings) | 2 BLOCKED (required tool unavailable)
#
# Design rules:
#   * Never installs anything. Tools must be installed beforehand (see the README).
#     A missing tool is reported as UNAVAILABLE and the gate fails closed.
#   * Python tools run through uv when they live in the project's .venv.
#   * Raw tool output goes to .security-audit/ (self-gitignored).
#   * Must run on bash 3.2 and BSD userland (stock macOS): no mapfile, no
#     ${var^}, no GNU-only cp/sed options. tests/run-tests.sh checks this.
# =============================================================================
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/platform.sh" || exit 2   # sets PLATFORM and PATH

SCOPE="full"; FAST=0; HISTORY=0; REPORT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --scope)   SCOPE="${2:-full}"; shift 2 ;;
    --fast)    FAST=1; shift ;;
    --history) HISTORY=1; shift ;;
    --report)  REPORT="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,28p' "$0"; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 64 ;;
  esac
done
case "$SCOPE" in full|changed|staged) ;; *) echo "Invalid --scope: $SCOPE" >&2; exit 64 ;; esac

command -v jq >/dev/null 2>&1 || { echo "BLOCKED: jq is required by the security gate and is not installed." >&2; exit 2; }

# --- Locate repository root --------------------------------------------------
ROOT="${CLAUDE_PROJECT_DIR:-$PWD}"
IS_GIT=0
if git -C "$ROOT" rev-parse --show-toplevel >/dev/null 2>&1; then
  ROOT="$(git -C "$ROOT" rev-parse --show-toplevel)"; IS_GIT=1
fi
cd "$ROOT" || exit 2
OLD_REPORT=""   # the report's name and layout before 2.0.0: read once, for the dates that findings were first seen
if [ -z "$REPORT" ]; then
  REPORT="$ROOT/SECURITY_FINDINGS.md"
  [ -f "$REPORT" ] || [ ! -f "$ROOT/SECURITY_AUDIT_REPORT.md" ] || OLD_REPORT="$ROOT/SECURITY_AUDIT_REPORT.md"
fi
OUT="$ROOT/.security-audit"
mkdir -p "$OUT" && printf '*\n' > "$OUT/.gitignore"
rm -f "$OUT"/*.json "$OUT"/*.log "$OUT"/*.txt 2>/dev/null
# Trivy reads trivy.yaml and .trivyignore from the repository, which could lower severities or hide findings.
# Accepted risks go in .security-exceptions.tsv instead, so Trivy gets empty files here.
: > "$OUT/trivy.yaml"; : > "$OUT/trivyignore"

if [ "$IS_GIT" -eq 0 ] && [ "$SCOPE" != "full" ]; then
  # Without git there is no notion of "changed"; fall back to a full scan.
  SCOPE="full"
fi

# --- Changed-file list -------------------------------------------------------
CHANGED="$OUT/changed-files.txt"
: > "$CHANGED"
if [ "$SCOPE" = "changed" ]; then
  if git rev-parse --verify -q HEAD >/dev/null; then
    git -c core.quotePath=false diff --name-only --diff-filter=ACMR HEAD -- >> "$CHANGED"
  else
    git -c core.quotePath=false diff --cached --name-only --diff-filter=ACMR >> "$CHANGED"
  fi
  git -c core.quotePath=false ls-files --others --exclude-standard >> "$CHANGED"
elif [ "$SCOPE" = "staged" ]; then
  git -c core.quotePath=false diff --cached --name-only --diff-filter=ACMR >> "$CHANGED"
fi
sort -u -o "$CHANGED" "$CHANGED"
if [ "$SCOPE" != "full" ] && [ ! -s "$CHANGED" ]; then
  echo "No ${SCOPE} files to scan. PASS."
  exit 0
fi

cap() { printf '%s%s' "$(printf '%s' "$1" | cut -c1 | tr '[:lower:]' '[:upper:]')" "$(printf '%s' "$1" | cut -c2-)"; }
read_targets() { # read_targets < lines -> fills the targets array (bash 3.2 has no mapfile)
  local line; targets=()
  while IFS= read -r line; do [ -n "$line" ] && targets+=("$line"); done
}
changed_match() { grep -E "$1" "$CHANGED" 2>/dev/null; }

# --- Result bookkeeping ------------------------------------------------------
RUNS=""; TOOLS_RAN=""; FINDING_ROWS=""; NOTES=""
SCA="PASS"; SECRETS="PASS"; SAST="PASS"; IAC=""; BLOCKED=0
SAST_EXT=" "   # file extensions that a code scanner really scanned

md() { printf '%s' "$1" | tr '\n\r' '  ' | sed 's/|/\\|/g' | cut -c1-260; }
add_tool()    { [[ "$3" == SKIPPED* || "$3" == UNAVAILABLE ]] || TOOLS_RAN+="$1"$'\n'
                RUNS+="- $(md "$1"), $3$([ "$2" = - ] || printf ': `%s`' "$(md "${2//$ROOT\//}")")"$'\n'; }
# Accepted-risk register: .security-exceptions.tsv at the repo root, one per line:
#   <finding id>\t<expiry YYYY-MM-DD>\t<ticket>\t<reason>
# A finding whose Problem text contains an unexpired id is listed as Accepted and
# does not fail the gate. Expired or malformed entries are ignored.
EXC_FILE="$ROOT/.security-exceptions.tsv"; TODAY="$(date -u +%F)"
ADV_RE='(CVE|GHSA|PYSEC|OSV|AVD|AWS|AZU|GCP|KSV|DS|GO|RUSTSEC)-[A-Za-z0-9-]+'
exception_one() { # exception_one ADVISORY_ID -> prints "ticket until date" if accepted
  local id exp tic rest
  while IFS=$'\t' read -r id exp tic rest; do
    [[ "$id" =~ ^${ADV_RE}$ ]] || continue          # advisory ids only
    [[ "$exp" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || continue
    [[ "$exp" < "$TODAY" ]] && continue               # expired
    [ -n "$tic" ] || continue                         # ticket required
    [ "$id" = "$1" ] && { echo "$tic until $exp"; return 0; }
  done < <(tr -d '\r' < "$EXC_FILE")
  return 1
}
exception_for() { # every advisory id in the issue text must be accepted
  [ -f "$EXC_FILE" ] || return 1
  local ids id out="" r
  ids=$(printf '%s' "$1" | grep -oE "$ADV_RE" | sort -u)
  [ -n "$ids" ] || return 1
  for id in $ids; do r=$(exception_one "$id") || return 1; out="$r"; done
  echo "$out"
}
slashes() { local p="${1//\\\\//}"; printf '%s' "${p//\\//}"; } # C:\repo\file -> C:/repo/file; jq's @tsv doubles each backslash
CUR_CAT=""
add_finding() { # SEV TOOL FILE LINE ISSUE FIX ; marks CUR_CAT as FAIL unless accepted
  local sev="$1" file="$3" fix="$6" line="" exc
  case "$4" in ""|0|*[!0-9]*) ;; *) line=":$4" ;; esac
  if [ "$PLATFORM" = windows ]; then file="$(slashes "$file")"; file="${file#"$ROOT"/}"; file="${file#./}"; fi
  if [[ "$CUR_CAT" =~ ^(SCA|IAC)$ ]] && exc=$(exception_for "$5"); then sev="Accepted"; fix="Risk accepted: $exc"
  else [ -n "$CUR_CAT" ] && mark "$CUR_CAT" FAIL; fi
  FINDING_ROWS+="| $sev | $(md "$file")$line | $(md "$5") | $(md "$fix") | $(md "$2") |"$'\n'
}
mark() { # mark CATEGORY STATUS  (FAIL beats PASS; UNAVAILABLE beats both)
  local cat="$1" st="$2" cur
  cur="${!cat}"
  case "$st" in
    UNAVAILABLE) printf -v "$cat" '%s' "UNAVAILABLE"; BLOCKED=1 ;;
    FAIL) [ "$cur" = "UNAVAILABLE" ] || printf -v "$cat" '%s' "FAIL" ;;
  esac
}
unavailable() { # unavailable CATEGORY TOOL REASON
  add_tool "$2" "-" "UNAVAILABLE"
  NOTES+="- **$2 unavailable**: $3"$'\n'
  mark "$1" UNAVAILABLE
}
# SECURITY_AUDIT_HIDE_TOOLS (space-separated, used by the tests) makes a tool look absent. That can only
# block a required step or skip an optional one, never make a check pass.
have() {
  case " ${SECURITY_AUDIT_HIDE_TOOLS:-} " in *" $1 "*) return 1 ;; esac
  command -v "$1" >/dev/null 2>&1
}

# Python tools: prefer the project .venv through uv, else a tool on PATH
# (for example installed with `uv tool install`). Never installs.
py_tool() { # py_tool DIR TOOL -> prints command prefix or returns 1
  local dir="$1" tool="$2"
  if { [ -x "$dir/.venv/bin/$tool" ] || [ -x "$dir/.venv/Scripts/$tool.exe" ]; } && have uv; then
    echo "uv run --project $dir --no-sync --frozen $tool"; return 0
  fi
  if have "$tool"; then echo "$tool"; return 0; fi
  return 1
}

resolve_reqs() { # resolve_reqs DIR OUTFILE -> pin direct + transitive versions of all requirements*.txt
  local dir="$1" out="$2" r part py=()
  [ -d "$dir/.venv" ] && py=(--python "$dir/.venv")
  : > "$out"
  for r in "$dir"/requirements*.txt; do  # one by one: prod and dev files may pin different versions
    part="$out.part"; rm -f "$part"
    uv pip compile -q --no-header --no-annotate ${py[@]+"${py[@]}"} "$r" -o "$part" >/dev/null 2>>"$OUT/uv-resolve.log" || return 1
    cat "$part" >> "$out"; rm -f "$part"
  done
  sort -u -o "$out" "$out"
}

# --- Ecosystem detection -----------------------------------------------------
PRUNE='-name node_modules -o -name .venv -o -name venv -o -name .git -o -name target -o -name build -o -name dist -o -name .security-audit -o -name .terraform'
find_dirs() { # find_dirs FILENAME... -> unique dirs containing any of them
  local expr=() n
  for n in "$@"; do expr+=(-o -name "$n"); done
  find . -maxdepth 4 \( $PRUNE \) -prune -o -type f \( -false "${expr[@]}" \) -print 2>/dev/null \
    | sed 's#/[^/]*$##' | sort -u
}
no_spaces() { # no_spaces DIRS -> prints usable dirs; dirs with spaces are reported by space_check
  printf '%s\n' "$1" | grep -v '[[:space:]]'
}
PY_DIRS=$(find_dirs requirements.txt pyproject.toml)
[ -z "$PY_DIRS" ] && [ -d .venv ] && PY_DIRS="."
NODE_DIRS=$(find_dirs package.json)
MVN_DIRS=$(find_dirs pom.xml)
GRADLE_DIRS=$(find_dirs build.gradle build.gradle.kts)
SPACED="$(printf '%s\n' "$PY_DIRS" "$NODE_DIRS" "$MVN_DIRS" "$GRADLE_DIRS" | grep '[[:space:]]' | sort -u)"
if [ -n "$SPACED" ]; then # cannot be scanned reliably: fail closed, never skip silently
  while IFS= read -r d; do
    unavailable SCA "project scan" "directory name contains spaces: '$d'. Rename it so the scanners can run."
    mark SAST UNAVAILABLE
  done <<< "$SPACED"
  PY_DIRS=$(no_spaces "$PY_DIRS"); NODE_DIRS=$(no_spaces "$NODE_DIRS")
  MVN_DIRS=$(no_spaces "$MVN_DIRS"); GRADLE_DIRS=$(no_spaces "$GRADLE_DIRS")
fi
# Dependency lockfiles of ecosystems without a dedicated scanner here; Trivy audits them.
OTHER_LOCKS=$(find . -maxdepth 4 \( $PRUNE \) -prune -o -type f \( -name go.mod -o -name Cargo.lock -o -name packages.lock.json \
  -o -name packages.config -o -name Directory.Packages.props -o -name Gemfile.lock -o -name composer.lock -o -name pubspec.lock \
  -o -name Package.resolved -o -name Podfile.lock -o -name mix.lock -o -name conan.lock \) -print 2>/dev/null | sed 's#^\./##' | sort -u)
# IaC that Trivy checks: Terraform, Dockerfiles, Kubernetes manifests and Helm charts, CloudFormation.
# YAML/JSON files count only when they look like a Kubernetes or CloudFormation document.
IAC_FILES=$( {
  find . -maxdepth 6 \( $PRUNE \) -prune -o -type f \( -name '*.tf' -o -name 'Dockerfile' -o -name 'Dockerfile.*' \
    -o -name '*.Dockerfile' -o -name '*.dockerfile' -o -name 'Containerfile' -o -name 'Containerfile.*' -o -name 'Chart.yaml' \) -print
  find . -maxdepth 6 \( $PRUNE \) -prune -o -type f \( -name '*.yaml' -o -name '*.yml' -o -name '*.json' -o -name '*.template' \) \
    ! -name 'package*.json' ! -name 'composer.json' ! -name 'tsconfig*.json' -print0 \
    | xargs -0 grep -lE '(^|[{,])[[:space:]]*"?(apiVersion|AWSTemplateFormatVersion)"?[[:space:]]*:|"?Type"?[[:space:]]*:[[:space:]]*"?AWS::' 2>/dev/null
} 2>/dev/null | sed 's#^\./##' | sort -u )

# =============================================================================
# 1. Credentials in files - gitleaks (always required)
# =============================================================================
if ! have gitleaks; then
  unavailable SECRETS gitleaks "not on PATH. Install it: $(install_hint gitleaks)."
else
  GL_ARGS=(--no-banner --redact --exit-code 1 --report-format json)
  [ -f .gitleaks.toml ] && GL_ARGS+=(--config .gitleaks.toml)
  gl_run() { # gl_run LABEL CMD...
    local label="$1"; shift
    local rep="$OUT/gitleaks-$label.json"
    "$@" "${GL_ARGS[@]}" --report-path "$rep" >"$OUT/gitleaks-$label.log" 2>&1
    local rc=$?
    local shown="${*} --redact"
    if [ $rc -eq 0 ]; then add_tool gitleaks "$shown" PASS
    elif [ $rc -eq 1 ] && [ -s "$rep" ]; then
      add_tool gitleaks "$shown" FINDINGS; CUR_CAT=SECRETS
      while IFS=$'\t' read -r f l r; do
        [ "$PLATFORM" = windows ] && f="$(slashes "$f")"
        f="${f#"$OUT"/snapshot/}"
        add_finding High gitleaks "$f" "$l" "Hardcoded secret ($r)" \
          "Ask its owner to revoke and reissue it; load the new one from a secrets manager or the environment"
      done < <(jq -r '.[] | [.File, (.StartLine|tostring), .RuleID] | @tsv' "$rep")
    else
      add_tool gitleaks "$shown" "ERROR (rc=$rc)"; mark SECRETS UNAVAILABLE
      NOTES+="- **gitleaks error**: see .security-audit/gitleaks-$label.log"$'\n'
    fi
  }
  snapshot_scan() { # copy a git file list (respects .gitignore) and scan it as a directory
    local label="$1" list="$2" snap="$OUT/snapshot"
    local files="$OUT/snapshot-$label.lst" f
    rm -rf "$snap"; mkdir -p "$snap"
    # Tracked files deleted from the work tree are still listed by git: skip them.
    eval "$list" | while IFS= read -r -d '' f; do [ -f "$f" ] && printf '%s\0' "$f"; done > "$files"
    [ -s "$files" ] || { rm -rf "$snap"; return 0; }
    # tar, not "cp --parents": the latter is GNU-only and copied nothing on macOS.
    if tar --null -cf - -T "$files" 2>"$OUT/snapshot-$label.log" | tar -xf - -C "$snap" 2>>"$OUT/snapshot-$label.log" \
       && [ -n "$(ls -A "$snap")" ]; then
      gl_run "$label" gitleaks dir "$snap"
    else
      unavailable SECRETS gitleaks "could not copy the files to scan: see .security-audit/snapshot-$label.log"
    fi
    rm -rf "$snap"
  }
  if [ "$IS_GIT" -eq 1 ]; then
    case "$SCOPE" in
      staged)  gl_run staged gitleaks git --pre-commit --staged . ;;
      changed)
        gl_run worktree gitleaks git --pre-commit .
        gl_run staged gitleaks git --pre-commit --staged .
        snapshot_scan untracked "git ls-files --others --exclude-standard -z" ;;
      full)
        # current content of every tracked and untracked (non-ignored) file
        snapshot_scan tree "git ls-files --cached --others --exclude-standard -z"
        [ "$HISTORY" -eq 1 ] && gl_run history gitleaks git . ;;
    esac
  else
    gl_run dir gitleaks dir .
  fi
fi

# =============================================================================
# 2. Python - pip-audit (SCA), Bandit + Ruff S rules (SAST)
# =============================================================================
for d in $PY_DIRS; do
  tag="py-$(echo "$d" | tr '/.' '__')"
  # ---- SCA: only when a dependency file changed (or full scope)
  if [ "$SCOPE" = "full" ] || changed_match "^${d#./}/?(requirements[^/]*\.txt|pyproject\.toml|uv\.lock)$|^(requirements[^/]*\.txt|pyproject\.toml|uv\.lock)$" >/dev/null; then
    if PA=$(py_tool "$d" pip-audit); then
      rep=".security-audit/$tag-pip-audit.json"
      if [ -f "$d/uv.lock" ] && have uv; then
        req=".security-audit/$tag-uv-export.txt"
        uv export --project "$d" --frozen --format requirements-txt --no-hashes --no-emit-project -o "$req" >/dev/null 2>&1
        cmd="$PA -r $req --no-deps --disable-pip -f json -o $rep"; depfile="$d/uv.lock"
      elif have uv && [ -f "$d/requirements.txt" ] && req=".security-audit/$tag-uv-resolved.txt" \
           && resolve_reqs "$d" "$req"; then
        # Resolved by uv: pip-audit's own resolver builds a temporary venv, which crashes on macOS
        # with uv-managed Python, and is slower everywhere.
        cmd="$PA -r $req --no-deps --disable-pip -f json -o $rep"; depfile="$d/requirements*.txt"
      elif ls "$d"/requirements*.txt >/dev/null 2>&1; then
        cmd="$PA $(for r in "$d"/requirements*.txt; do printf -- '-r %s ' "$r"; done)-f json -o $rep"; depfile="$d/requirements*.txt"
      else
        cmd="$PA $d -f json -o $rep"; depfile="$d/pyproject.toml"
      fi
      $cmd >"$OUT/$tag-pip-audit.log" 2>&1; rc=$?
      if [ -s "$rep" ] && jq -e '.dependencies' "$rep" >/dev/null 2>&1; then
        n=$(jq '[.dependencies[].vulns[]?] | length' "$rep")
        if [ "$n" -eq 0 ]; then add_tool pip-audit "$cmd" PASS
        else
          add_tool pip-audit "$cmd" FINDINGS; CUR_CAT=SCA
          while IFS=$'\t' read -r name ver ids fixes; do
            best=$(printf '%s\n' ${fixes//,/ } | sort -V | tail -1)
            add_finding Unrated pip-audit "$depfile" "-" "$name $ver: $ids" \
              "$( [ -n "$best" ] && echo "Pin $name>=$best (check compatibility); if that is not possible, hand over: ask the maintainer for a fix" || echo "No fixed release: do not ship it; hand over and ask the maintainer for a fix")"
          done < <(jq -r '.dependencies[] | select((.vulns|length)>0) | [.name, .version, ([.vulns[].id]|unique|join(" ")), ([.vulns[].fix_versions[]]|unique|join(","))] | @tsv' "$rep")
        fi
      else
        add_tool pip-audit "$cmd" "ERROR (rc=$rc)"; mark SCA UNAVAILABLE
        NOTES+="- **pip-audit error** in $d: see .security-audit/$tag-pip-audit.log"$'\n'
      fi
    else
      unavailable SCA pip-audit "not in $d/.venv (uv pip install pip-audit) or on PATH (uv tool install pip-audit)."
    fi
  fi
  # ---- SAST: Bandit + Ruff on changed .py files, or the whole dir
  if [ "$SCOPE" = "full" ]; then targets=("$d")
  else read_targets < <(changed_match '\.py$' | sed "s#^#./#" | grep "^${d}/"); fi
  [ "${#targets[@]}" -eq 0 ] && continue
  if BD=$(py_tool "$d" bandit); then
    rep=".security-audit/$tag-bandit.json"
    cmd="$BD -r ${targets[*]} -ll -ii -x ./.venv,./node_modules,./build,./dist -f json -o $rep"
    $BD -r "${targets[@]}" -ll -ii -x ./.venv,./node_modules,./build,./dist -f json -o "$rep" >"$OUT/$tag-bandit.log" 2>&1; rc=$?
    if [ -s "$rep" ]; then
      SAST_EXT+="py "
      n=$(jq '.results | length' "$rep")
      if [ "$n" -eq 0 ]; then add_tool bandit "$cmd" PASS
      else
        add_tool bandit "$cmd" FINDINGS; CUR_CAT=SAST
        while IFS=$'\t' read -r sev f l id txt; do
          f="${f#./}"; f="${f#./}"; add_finding "$(cap "$sev")" bandit "$f" "$l" "$id: $txt" "Repair the cause; the rule for this weakness is in the secure coding standards"
        done < <(jq -r '.results[] | [(.issue_severity|ascii_downcase), .filename, (.line_number|tostring), .test_id, .issue_text] | @tsv' "$rep")
      fi
    else
      add_tool bandit "$cmd" "ERROR (rc=$rc)"; mark SAST UNAVAILABLE
      NOTES+="- **bandit error**: see .security-audit/$tag-bandit.log"$'\n'
    fi
  else
    unavailable SAST bandit "not in $d/.venv or on PATH."
  fi
  if RF=$(py_tool "$d" ruff); then
    rep="$OUT/$tag-ruff.json"
    cmd="$RF check --select S --ignore S101 --output-format json --exit-zero ${targets[*]}"
    $RF check --select S --ignore S101 --output-format json --exit-zero "${targets[@]}" >"$rep" 2>"$OUT/$tag-ruff.log"
    if jq -e 'type=="array"' "$rep" >/dev/null 2>&1; then
      n=$(jq 'length' "$rep")
      if [ "$n" -eq 0 ]; then add_tool "ruff (S rules)" "$cmd" PASS
      else
        add_tool "ruff (S rules)" "$cmd" FINDINGS; CUR_CAT=SAST
        while IFS=$'\t' read -r f l code msg; do
          add_finding Medium ruff "${f#"$ROOT"/}" "$l" "$code: $msg" "Repair it. If the developer agrees that it is safe: # noqa: $code and a security-exception note"
        done < <(jq -r '.[] | [.filename, (.location.row|tostring), .code, .message] | @tsv' "$rep")
      fi
    else
      add_tool "ruff (S rules)" "$cmd" "ERROR"; mark SAST UNAVAILABLE
    fi
  else
    unavailable SAST ruff "not in $d/.venv or on PATH."
  fi
done

# =============================================================================
# 3. Node.js / TypeScript - npm|pnpm|yarn audit (SCA), ESLint security (SAST)
# =============================================================================
lock_dir() { # nearest directory, from DIR up to the repo root, holding a lockfile (workspaces keep one at the top)
  local p="$1"
  while :; do
    if [ -f "$p/pnpm-lock.yaml" ] || [ -f "$p/yarn.lock" ] || [ -f "$p/package-lock.json" ]; then echo "$p"; return 0; fi
    [ "$p" = "." ] && return 1
    p="$(dirname "$p")"
  done
}
node_rows() { # node_rows TOOL FILE < "severity<TAB>issue<TAB>fix" rows
  local sev issue fix
  while IFS=$'\t' read -r sev issue fix; do add_finding "$(cap "$sev")" "$1" "$2" "-" "$issue" "$fix"; done
}
eslint_bin() { # eslint_bin DIR -> command, relative to DIR. Workspaces hoist it to a parent; Yarn PnP has no node_modules
  local p="$1" rel="."
  while :; do
    if [ -x "$p/node_modules/.bin/eslint" ]; then echo "$rel/node_modules/.bin/eslint"; return 0; fi
    if [ -f "$p/.pnp.cjs" ] && have yarn; then
      (cd "$1" && yarn bin eslint) >/dev/null 2>&1 && { echo "yarn eslint"; return 0; }
      (cd "$1" && yarn run -T eslint --version) >/dev/null 2>&1 && { echo "yarn run -T eslint"; return 0; }
    fi
    [ "$p" = "." ] && return 1
    p="$(dirname "$p")"; rel="$rel/.."
  done
}
has_security_plugin() { # declared in DIR's package.json or a parent's
  local p="$1"
  while :; do
    jq -e '((.devDependencies // {}) + (.dependencies // {})) | has("eslint-plugin-security")' "$p/package.json" >/dev/null 2>&1 && return 0
    [ "$p" = "." ] && return 1
    p="$(dirname "$p")"
  done
}
NODE_AUDITED=" "
SEV_RE="moderate|high|critical"
node_sca() { # node_sca DIR: audit the lockfile that covers DIR, once per lockfile
  local ld mgr name cmd rep rows tag rc ok=0 file="$1/package.json"
  if ! ld=$(lock_dir "$1"); then
    add_tool "npm audit" "-" FINDINGS; CUR_CAT=SCA
    add_finding Medium "npm audit" "$file" "-" "No lockfile: dependency versions are not pinned" "Commit a lockfile (npm install --package-lock-only, pnpm install or yarn install)"
    return
  fi
  case "$NODE_AUDITED" in *" $ld "*) return ;; esac
  NODE_AUDITED+="$ld "; file="$ld/package.json"
  if [ -f "$ld/pnpm-lock.yaml" ]; then mgr=pnpm; elif [ -f "$ld/yarn.lock" ]; then mgr=yarn; else mgr=npm; fi
  name="$mgr audit"
  if ! have "$mgr"; then unavailable SCA "$name" "$mgr not on PATH."; return; fi
  tag="node-$(echo "$ld" | tr '/.' '__')"; rep="$OUT/$tag-audit.json"
  case "$mgr" in
    pnpm) cmd="pnpm audit --json --audit-level moderate" ;;
    npm)  cmd="npm audit --json --audit-level=moderate" ;;
    yarn) # v1 and v2+ have different audit commands; v2+ checks direct dependencies only by default
      case "$(cd "$ld" && yarn --version 2>/dev/null)" in
        1.*) mgr=yarn1; cmd="yarn audit --json --level moderate" ;;
        *)   cmd="yarn npm audit --all --recursive --json --severity moderate" ;;
      esac ;;
  esac
  (cd "$ld" && $cmd) >"$rep" 2>"$OUT/$tag-audit.log"; rc=$?
  # Only output we recognise counts as a result. Anything else (registry down, proxy error) is not a pass.
  case "$mgr" in
    npm) jq -e '.metadata.vulnerabilities' "$rep" >/dev/null 2>&1 && ok=1
      rows=$(jq -r --arg s "$SEV_RE" '.vulnerabilities // {} | to_entries[] | select(.value.severity|test($s)) |
        [.value.severity, (.key + " " + ([.value.via[] | objects | (.url // "" | split("/") | last)] | unique | join(" "))),
         (if .value.fixAvailable==false then "No fixed release: hand over and ask the maintainer for a fix"
          elif (.value.fixAvailable|type)=="object" and .value.fixAvailable.isSemVerMajor then "Major upgrade needed: verify compatibility before fixing"
          else "npm audit fix (non-breaking)" end)] | @tsv' "$rep" 2>/dev/null) || ok=0 ;;
    yarn1) jq -es 'any(.[]; .type=="auditSummary")' "$rep" >/dev/null 2>&1 && ok=1
      rows=$(jq -r --arg s "$SEV_RE" 'select(.type=="auditAdvisory") | .data.advisory | select(.severity|test($s)) |
        [.severity, "\(.module_name) \(.url // "" | split("/") | last)", "Upgrade to \(.patched_versions) (check compatibility), or hand over"] | @tsv' "$rep" 2>/dev/null) || ok=0 ;;
    *) if jq -e '.advisories|type=="object"' "$rep" >/dev/null 2>&1; then ok=1 # pnpm, yarn 2/3
        rows=$(jq -r --arg s "$SEV_RE" '.advisories[] | select(.severity|test($s)) |
          [.severity, "\(.module_name) \(.github_advisory_id // (.url // "" | split("/") | last))", "Upgrade to \(.patched_versions) (check compatibility), or hand over"] | @tsv' "$rep" 2>/dev/null) || ok=0
      elif [ "$mgr" = yarn ]; then # yarn 4: one JSON object per line; deprecation notices have a text ID
        rows=$(jq -r --arg s "$SEV_RE" 'select(.children.ID|type=="number") | select(.children.Severity|test($s)) |
          [.children.Severity, "\(.value) \(.children.URL // "" | split("/") | last)", "Vulnerable: \(.children["Vulnerable Versions"]). Upgrade (check compatibility), or hand over"] | @tsv' "$rep" 2>/dev/null)
        if [ $? -ne 0 ]; then ok=0
        elif [ $rc -eq 0 ] || jq -es 'length>0 and all(.[]; .children.ID)' "$rep" >/dev/null 2>&1; then ok=1; fi
      fi ;;
  esac
  if [ $ok -eq 0 ]; then
    add_tool "$name" "$cmd" "ERROR (rc=$rc)"; mark SCA UNAVAILABLE
    NOTES+="- **$name error** in $ld (registry or proxy?): see .security-audit/$tag-audit.json and .log"$'\n'
  elif [ -z "$rows" ]; then add_tool "$name" "$cmd" PASS
  else add_tool "$name" "$cmd" FINDINGS; CUR_CAT=SCA; node_rows "$name" "$file" <<< "$rows"
  fi
}
for d in $NODE_DIRS; do
  tag="node-$(echo "$d" | tr '/.' '__')"
  if [ "$SCOPE" = "full" ] || changed_match "^${d#./}/?(package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$|^(package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$" >/dev/null; then
    node_sca "$d"
  fi
  # ---- SAST: ESLint with eslint-plugin-security (must be a local devDependency)
  if [ "$SCOPE" = "full" ]; then targets=(.)
  else read_targets < <(changed_match '\.(js|jsx|ts|tsx|mjs|cjs)$' | sed "s#^#./#" | grep "^${d}/" | sed "s#^${d}/##"); fi
  [ "${#targets[@]}" -eq 0 ] && continue
  if ! ESL=$(eslint_bin "$d"); then
    unavailable SAST eslint "not installed for $d. Add eslint + eslint-plugin-security as devDependencies (see templates/eslint.config.mjs) and run the install."
    continue
  fi
  rep="$OUT/$tag-eslint.json"
  cmd="$ESL --format json ${targets[*]}"
  (cd "$d" && $ESL --format json "${targets[@]}") >"$rep" 2>"$OUT/$tag-eslint.log"; rc=$?
  if jq -e 'type=="array"' "$rep" >/dev/null 2>&1; then
    SAST_EXT+="js jsx ts tsx mjs cjs "
    if ! has_security_plugin "$d"; then
      add_tool eslint "$cmd" FINDINGS; CUR_CAT=SAST
      add_finding Medium eslint "$d" "-" "eslint-plugin-security is not enabled in the ESLint config" "Add the plugin's recommended config (templates/eslint.config.mjs)"
    fi
    n=$(jq '[.[].messages[] | select((.ruleId // "")|test("^security/|^no-eval$|^no-implied-eval$|^no-new-func$"))] | length' "$rep")
    if [ "$n" -eq 0 ]; then add_tool eslint "$cmd" PASS
    else
      add_tool eslint "$cmd" FINDINGS; CUR_CAT=SAST
      while IFS=$'\t' read -r f l rule msg; do
        add_finding Medium eslint "${f#"$ROOT"/}" "$l" "$rule: $msg" "Repair it. If the developer agrees that it is safe: disable this rule on the line, with a security-exception note"
      done < <(jq -r '.[] | .filePath as $f | .messages[] | select((.ruleId // "")|test("^security/|^no-eval$|^no-implied-eval$|^no-new-func$")) | [$f, (.line|tostring), .ruleId, .message] | @tsv' "$rep")
    fi
  else
    add_tool eslint "$cmd" "ERROR (rc=$rc)"; mark SAST UNAVAILABLE
    NOTES+="- **eslint error** in $d (often: no eslint.config.*): see .security-audit/$tag-eslint.log"$'\n'
  fi
done

# =============================================================================
# 4. Java - OWASP Dependency-Check (SCA), SpotBugs + FindSecBugs (SAST)
#    Build-based and slow: skipped in --fast mode (Stop hook), run at commit.
# =============================================================================
java_changed() { [ "$SCOPE" = "full" ] || changed_match '\.java$|pom\.xml$|build\.gradle(\.kts)?$|gradle/libs\.versions\.toml$' >/dev/null; }
mvn_covered() { # mvn_covered DIR: the nearest parent pom lists DIR as a module, so the parent's build scans it
  local p="$1" rel
  while [ "$p" != "." ]; do
    p="$(dirname "$p")"
    if [ -f "$p/pom.xml" ]; then
      rel="${1#"$p"/}"; grep -qE "<module>[[:space:]]*(\./)?$rel/?[[:space:]]*</module>" "$p/pom.xml"; return
    fi
  done
  return 1
}
up_file() { # up_file DIR NAME -> path, relative to DIR, of an executable NAME in DIR or a parent (wrapper scripts)
  local p="$1" rel="."
  while :; do
    [ -x "$p/$2" ] && { echo "$rel/$2"; return 0; }
    [ "$p" = "." ] && return 1
    p="$(dirname "$p")"; rel="$rel/.."
  done
}
dc_result() { # dc_result TOOL CMD RC LOG REPORT... : findings only if a fresh report lists them, else the tool failed
  local tool="$1" cmd="$2" rc="$3" log="$4" rows="" r sev file cve; shift 4
  if grep -q 'Error updating the NVD Data' "$OUT/$log" 2>/dev/null; then
    mark SCA UNAVAILABLE   # partial or old vulnerability data: any findings are listed, but it is never a pass
    NOTES+="- **Dependency-Check used incomplete vulnerability data**: the NVD update failed (API key, rate limit or network). See .security-audit/$log"$'\n'
  fi
  if [ "$rc" -eq 0 ]; then
    for r in "$@"; do [ -s "$r" ] && { add_tool "$tool" "$cmd" PASS; return; }; done
  else
    for r in "$@"; do
      [ -s "$r" ] && rows+="$(jq -r '.dependencies[] | .fileName as $f | .vulnerabilities[]? | (.severity // "unrated" | ascii_downcase) as $s |
        select($s|test("^(low|info.*|none)$")|not) | [$s, $f, .name] | @tsv' "$r" 2>/dev/null)"$'\n'
    done
    if [ -n "${rows//[[:space:]]/}" ]; then
      add_tool "$tool" "$cmd" FINDINGS; CUR_CAT=SCA
      while IFS=$'\t' read -r sev file cve; do
        [ -n "$sev" ] && add_finding "$(cap "$sev")" "OWASP DC" "$file" "-" "$cve" "Upgrade if a safe version exists; otherwise hand over and ask the maintainer for a fix"
      done <<< "$rows"
      return
    fi
  fi
  add_tool "$tool" "$cmd" "ERROR (rc=$rc)"; mark SCA UNAVAILABLE
  NOTES+="- **Dependency-Check error** (NVD API key, network or plugin not configured?): see .security-audit/$log"$'\n'
}
find_reports() { # find_reports DIR SUBPATH -> Dependency-Check JSON reports below DIR (Gradle adds a dependency-check/ folder)
  find "$1" -path "*/$2/*dependency-check-report.json" -not -path '*/node_modules/*' 2>/dev/null
}
for d in $MVN_DIRS; do
  java_changed || continue
  mvn_covered "$d" && continue
  if [ "$FAST" -eq 1 ]; then add_tool "OWASP DC + SpotBugs (Maven)" "-" "SKIPPED (fast mode; runs at commit)"; continue; fi
  if ! MVN="$(up_file "$d" mvnw)"; then
    have mvn || { unavailable SCA maven "mvn/mvnw not available."; mark SAST UNAVAILABLE; continue; }
    MVN="mvn"
  fi
  tag="mvn-$(echo "$d" | tr '/.' '__')"
  find_reports "$d" target | while IFS= read -r r; do rm -f "$r"; done   # never read a stale report
  cmd="$MVN -B -q -fae org.owasp:dependency-check-maven:check -Dformats=JSON,HTML -DfailBuildOnCVSS=4"
  (cd "$d" && $cmd) >"$OUT/$tag-dc.log" 2>&1; rc=$?
  read_targets < <(find_reports "$d" target)
  dc_result "OWASP Dependency-Check" "$cmd" "$rc" "$tag-dc.log" ${targets[@]+"${targets[@]}"}
  cmd="$MVN -B -q -fae compile com.github.spotbugs:spotbugs-maven-plugin:check -Dspotbugs.threshold=Medium"
  log="$OUT/$tag-spotbugs.log"
  (cd "$d" && $cmd) >"$log" 2>&1; rc=$?
  if [ $rc -eq 0 ]; then SAST_EXT+="java "; add_tool "SpotBugs + FindSecBugs" "$cmd" PASS
  else
    add_tool "SpotBugs + FindSecBugs" "$cmd" FINDINGS; CUR_CAT=SAST
    if grep -qE '^\[ERROR\] (High|Medium): ' "$log"; then
      SAST_EXT+="java "
      while IFS= read -r l; do # [ERROR] High: message [class] At File.java:[line N] RULE
        l="${l#\[ERROR\] }"; sev="${l%%:*}"; l="${l#*: }"; type="${l##* }"
        file="$(printf '%s' "$l" | sed -nE 's/.* (At|at|In) ([^: ]+\.[a-z]+).*/\2/p')"
        line="$(printf '%s' "$l" | sed -nE 's/.*:\[lines? ([0-9-]+)\].*/\1/p')"
        add_finding "$sev" spotbugs "${file:-$d}" "${line:--}" "$type: $(printf '%s' "$l" | sed -E 's/ \[[^]]*\] (At|In|Obligation) .*//')" "Repair the cause; the rule for this weakness is in the secure coding standards"
      done < <(grep -E '^\[ERROR\] (High|Medium): ' "$log")
    else
      add_finding Medium spotbugs "$d" "-" "Build or SpotBugs failure (see .security-audit/$tag-spotbugs.log)" "Fix the build; SpotBugs needs compiled classes"
    fi
  fi
done
for d in $GRADLE_DIRS; do
  java_changed || continue
  if [ "$FAST" -eq 1 ]; then add_tool "OWASP DC + SpotBugs (Gradle)" "-" "SKIPPED (fast mode; runs at commit)"; continue; fi
  if ! G="$(up_file "$d" gradlew)"; then
    have gradle || { unavailable SCA gradle "no gradlew and gradle not on PATH."; mark SAST UNAVAILABLE; continue; }
    G="gradle"
  fi
  tag="gradle-$(echo "$d" | tr '/.' '__')"
  find_reports "$d" build/reports | while IFS= read -r r; do rm -f "$r"; done
  cmd="$G -q --continue dependencyCheckAnalyze"
  (cd "$d" && $cmd) >"$OUT/$tag-dc.log" 2>&1; rc=$?
  read_targets < <(find_reports "$d" build/reports)
  dc_result "OWASP Dependency-Check" "$cmd" "$rc" "$tag-dc.log" ${targets[@]+"${targets[@]}"}
  cmd="$G -q --continue spotbugsMain"; log="$OUT/$tag-spotbugs.log"
  (cd "$d" && $cmd) >"$log" 2>&1; rc=$?
  if [ $rc -eq 0 ]; then SAST_EXT+="java "; add_tool "SpotBugs + FindSecBugs" "$cmd" PASS
  elif grep -qE '^[HM] [A-Z] [A-Za-z0-9_]+: ' "$log"; then
    SAST_EXT+="java "; add_tool "SpotBugs + FindSecBugs" "$cmd" FINDINGS; CUR_CAT=SAST
    while IFS= read -r l; do
      sev=Medium; [ "${l%% *}" = H ] && sev=High
      file="$(printf '%s' "$l" | sed -nE 's/.* (At|at) ([^: ]+):\[lines? [0-9-]+\].*/\2/p')"
      line="$(printf '%s' "$l" | sed -nE 's/.*:\[lines? ([0-9-]+)\].*/\1/p')"
      add_finding "$sev" spotbugs "${file:-$d}" "${line:--}" "$(printf '%s' "$l" | sed -E 's/^[HM] [A-Z] //; s/  (At|Obligation) .*//')" "Repair the cause; the rule for this weakness is in the secure coding standards"
    done < <(grep -E '^[HM] [A-Z] [A-Za-z0-9_]+: ' "$log")
  else
    add_tool "SpotBugs + FindSecBugs" "$cmd" "ERROR (rc=$rc)"; mark SAST UNAVAILABLE
    NOTES+="- **Gradle SpotBugs error** in $d (build failure, or plugin not configured): see .security-audit/$tag-spotbugs.log"$'\n'
  fi
done

# =============================================================================
# 5. Other ecosystems - Trivy (SCA) for Go, Rust, .NET, Ruby, PHP, Dart, Swift,
#    CocoaPods, Elixir and Conan lockfiles. Python, Node.js and Java keep their own tools.
# =============================================================================
TRIVY_SCA_TYPES='["gomod","cargo","nuget","dotnet-core","packages-props","bundler","composer","pub","swift","cocoapods","hex","conan"]'
other_in_scope() {
  [ "$SCOPE" = "full" ] && return 0
  grep -qxF -f "$CHANGED" <<< "$OTHER_LOCKS" 2>/dev/null && return 0
  changed_match '(^|/)(go\.sum|Cargo\.toml|Gemfile|composer\.json|pubspec\.yaml|Package\.swift|Podfile|mix\.exs|conanfile\.(txt|py)|[^/]*\.(cs|fs|vb)proj)$' >/dev/null
}
if [ -n "$OTHER_LOCKS" ] && other_in_scope; then
  CUR_CAT=SCA
  first_lock=$(printf '%s\n' "$OTHER_LOCKS" | head -1)
  if ! have trivy; then
    unavailable SCA "trivy fs" "dependency lockfile found (for example $first_lock) but trivy is not on PATH. Install it: $(install_hint trivy)."
  else
    rep=".security-audit/trivy-fs.json"
    sca_cmd=(trivy fs --config .security-audit/trivy.yaml --ignorefile .security-audit/trivyignore --skip-version-check --disable-telemetry --scanners vuln --severity MEDIUM,HIGH,CRITICAL
      --skip-dirs '**/node_modules,**/.venv,**/.terraform,.security-audit' --format json --output "$rep" .)
    cmd="${sca_cmd[*]}"
    "${sca_cmd[@]}" >"$OUT/trivy-fs.log" 2>&1; rc=$?
    # One row per package: every advisory id, the highest severity, the fixed versions Trivy knows.
    rows=$(jq -r --argjson types "$TRIVY_SCA_TYPES" '
      [.Results[]? | select(.Type as $x | $types | index($x)) | .Target as $f | .Vulnerabilities[]? | . + {f: $f}]
      | group_by([.f, .PkgName, .InstalledVersion])[]
      | [ (max_by({"CRITICAL":4,"HIGH":3,"MEDIUM":2,"LOW":1}[.Severity] // 0).Severity | ascii_downcase),
          .[0].f, "\(.[0].PkgName) \(.[0].InstalledVersion): \([.[].VulnerabilityID] | unique | join(" "))",
          ([.[].FixedVersion // empty | split(", ")[] | select(. != "")] | unique
            | if length == 0 then "" else max_by(ltrimstr("v") | [scan("[0-9]+") | tonumber]) end) ] | @tsv' "$rep" 2>/dev/null)
    if [ $rc -ne 0 ] || ! jq -e . "$rep" >/dev/null 2>&1; then
      add_tool "trivy fs" "$cmd" "ERROR (rc=$rc)"; mark SCA UNAVAILABLE
      NOTES+="- **trivy fs error** (often: the vulnerability database could not be downloaded): see .security-audit/trivy-fs.log"$'\n'
    elif [ -z "$rows" ]; then
      add_tool "trivy fs" "$cmd" PASS
    else
      add_tool "trivy fs" "$cmd" FINDINGS
      while IFS=$'\t' read -r sev f issue fixes; do
        if [ -n "$fixes" ]; then fix="Upgrade to $fixes or later (the highest fixed version listed) and update the lockfile"
        else fix="No fixed release: hand over and track the advisory"; fi
        add_finding "$(cap "$sev")" trivy "$f" "-" "$issue" "$fix"
      done <<< "$rows"
    fi
  fi
  CUR_CAT=""
fi

# --- Software bill of materials (full scope only). An output, not a check: it never changes the result.
if [ "$SCOPE" = "full" ] && [ -n "$PY_DIRS$NODE_DIRS$MVN_DIRS$GRADLE_DIRS$OTHER_LOCKS" ]; then
  if ! have trivy; then
    NOTES+="- **SBOM not written** (optional): trivy is not installed ($(install_hint trivy))."$'\n'
  else
    rep=".security-audit/sbom.cdx.json"
    trivy fs --config .security-audit/trivy.yaml --ignorefile .security-audit/trivyignore --skip-version-check --disable-telemetry \
      --skip-dirs '**/node_modules,**/.venv,**/.terraform,.security-audit' --format cyclonedx --output "$rep" . >"$OUT/sbom.log" 2>&1
    n=$(jq 'select(.bomFormat == "CycloneDX") | [.components[]? | select(.type == "library")] | length' "$rep" 2>/dev/null)
    case "$n" in
      "") rm -f "$rep"; NOTES+="- **SBOM not written** (optional): trivy failed, see .security-audit/sbom.log"$'\n' ;;
      0)  rm -f "$rep"; NOTES+="- **SBOM not written** (optional): trivy found no resolved dependency versions. Commit a lockfile."$'\n' ;;
      *)  NOTES+="- **SBOM**: $rep (CycloneDX, $n packages). Git ignores that folder, so copy the file if you need to keep it."$'\n' ;;
    esac
  fi
fi

# =============================================================================
# 6. IaC misconfiguration - Trivy (required when IaC files are present)
# =============================================================================
iac_in_scope() { # full scope, or a changed file is IaC (or Terraform variables / Helm values)
  [ "$SCOPE" = "full" ] && return 0
  grep -qxF -f "$CHANGED" <<< "$IAC_FILES" 2>/dev/null && return 0
  changed_match '\.tfvars$|(^|/)values[^/]*\.ya?ml$' >/dev/null
}
if [ -n "$IAC_FILES" ] && iac_in_scope; then
  IAC="PASS"; CUR_CAT=IAC
  first_iac=$(printf '%s\n' "$IAC_FILES" | head -1)
  if ! have trivy; then
    unavailable IAC trivy "IaC files found (for example $first_iac) but trivy is not on PATH. Install it: $(install_hint trivy)."
  else
    rep=".security-audit/trivy-config.json"
    iac_cmd=(trivy config --config .security-audit/trivy.yaml --ignorefile .security-audit/trivyignore --skip-version-check --disable-telemetry --severity MEDIUM,HIGH,CRITICAL --exit-code 1
      --skip-dirs '**/node_modules,**/.venv,**/.terraform,.security-audit' --format json --output "$rep" .)
    cmd="${iac_cmd[*]}"
    "${iac_cmd[@]}" >"$OUT/trivy-config.log" 2>&1; rc=$?
    n=$(jq '[.Results[]?.Misconfigurations[]?] | length' "$rep" 2>/dev/null)
    if [ -n "$n" ] && [ "$n" -gt 0 ]; then
      add_tool "trivy config" "$cmd" FINDINGS
      while IFS=$'\t' read -r sev f l id title; do
        add_finding "$(cap "$sev")" trivy "$f" "$l" "$id: $title" "Repair the resource, or ask a reviewer to accept the risk"
      done < <(jq -r '.Results[]? | .Target as $t | .Misconfigurations[]? | [(.Severity|ascii_downcase), $t,
                ((.CauseMetadata.StartLine // "-")|tostring), (.ID // .AVDID), .Title] | @tsv' "$rep")
    elif [ $rc -eq 0 ] && [ -n "$n" ]; then
      add_tool "trivy config" "$cmd" PASS
    else # no report, or a non-zero exit without findings: the check did not run
      add_tool "trivy config" "$cmd" "ERROR (rc=$rc)"; mark IAC UNAVAILABLE
      NOTES+="- **trivy config error** (often: the checks bundle could not be downloaded): see .security-audit/trivy-config.log"$'\n'
    fi
  fi
  CUR_CAT=""
fi

# =============================================================================
# 7. Semgrep Community Edition - every language, every scope, on by default
#    Rules: SEMGREP_RULES, comma-separated local files, folders or registry ids;
#    default p/owasp-top-ten and p/default, downloaded from semgrep.dev. Metrics
#    are off. ERROR/WARNING results fail; INFO results are listed. Missing, or
#    unable to run: BLOCKED. SECURE_CODING_SEMGREP=off turns it off (reported).
#    Changed scope: only results that are not in the last commit already.
# =============================================================================
SEMGREP=""
CODE_EXT='py|js|jsx|ts|tsx|mjs|cjs|java|kt|scala|go|rb|php|cs|rs|c|h|cc|cpp|cxx|hpp|swift|ex|exs'
if [ "$SCOPE" != "full" ]; then SCOPE_FILES="$(cat "$CHANGED")"
elif [ "$IS_GIT" -eq 1 ]; then SCOPE_FILES="$(git -c core.quotePath=false ls-files --cached --others --exclude-standard)"
else SCOPE_FILES="$(find . \( $PRUNE \) -prune -o -type f -print 2>/dev/null)"; fi
SG_FILES="$(grep -iE "\.($CODE_EXT|kts|vue|html?|sh|ya?ml|tf)\$|(^|/)(Dockerfile|Containerfile)[^/]*\$" <<< "$SCOPE_FILES")"

if [ -n "$SG_FILES" ] && [ "${SECURE_CODING_SEMGREP:-on}" = off ]; then
  SEMGREP="OFF"
  NOTES+="- **Semgrep is turned off** (SECURE_CODING_SEMGREP=off), so it scanned nothing."$'\n'
elif [ -n "$SG_FILES" ] && ! have semgrep; then
  SEMGREP="PASS"
  unavailable SEMGREP semgrep "not on PATH. Install the free edition: $(install_hint semgrep). To work without it, the developer can set SECURE_CODING_SEMGREP=off."
elif [ -n "$SG_FILES" ]; then
  SEMGREP="PASS"; rep=".security-audit/semgrep.json"
  [ "$PLATFORM" = windows ] && export PYTHONUTF8=1   # Semgrep on Windows needs it to read UTF-8 rules and source
  sg_cmd=(semgrep scan --metrics=off --disable-version-check --quiet --json --output "$rep")
  IFS=',' read -r -a sg_rules <<< "${SEMGREP_RULES:-p/owasp-top-ten,p/default}"
  for r in "${sg_rules[@]}"; do
    r="$(printf '%s' "$r" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"; [ -n "$r" ] && sg_cmd+=(--config "$r")
  done
  sg_cmd+=(--exclude .security-audit)
  targets=(.); sg_base=()
  if [ "$SCOPE" != "full" ]; then
    # Files are named one by one: with a baseline and ".", Semgrep 1.190 scans nothing and still exits 0. Named files
    # bypass .semgrepignore, so it is applied here.
    if [ -f .semgrepignore ]; then
      sg_skip="$(git -c core.quotePath=false -c core.excludesFile="$ROOT/.semgrepignore" check-ignore -v --no-index --stdin <<< "$SG_FILES" | sed -n 's/^[^	]*\.semgrepignore:[0-9]*:[^!][^	]*	//p')"
      [ -n "$sg_skip" ] && SG_FILES="$(grep -vxF -- "$sg_skip" <<< "$SG_FILES")"
    fi
    read_targets < <(sed 's#^#./#' <<< "$SG_FILES" | grep -v '^\./$')
    # The baseline drops results that the last commit already had: those are for the full audit.
    git rev-parse --verify -q HEAD >/dev/null && sg_base=(--baseline-commit HEAD)
    [ "${#targets[@]}" -gt 300 ] && { targets=(.); sg_base=(); }   # keep the command line short, above all on Windows
  fi
  sg_run() { # sg_run ARG... -> 0 when Semgrep gave a result; sets cmd and rc
    rm -f "$rep"; cmd="${sg_cmd[*]} $*"
    "${sg_cmd[@]}" "$@" >>"$OUT/semgrep.log" 2>&1; rc=$?
    [ $rc -le 1 ] && jq -e '.results | type == "array"' "$rep" >/dev/null 2>&1
  }
  sg_ok=1
  # If the comparison itself fails, scan the same files without it: more results, never fewer.
  if [ "${#targets[@]}" -gt 0 ]; then
    sg_run ${sg_base[@]+"${sg_base[@]}"} "${targets[@]}" || { [ "${#sg_base[@]}" -gt 0 ] && sg_run "${targets[@]}"; } || sg_ok=0
  fi
  if [ "${#targets[@]}" -eq 0 ]; then
    SEMGREP=""; NOTES+="- **Semgrep had nothing to scan**: .semgrepignore covers every changed file."$'\n'
  elif [ $sg_ok -eq 0 ]; then
    add_tool semgrep "$cmd" "ERROR (rc=$rc)"; mark SEMGREP UNAVAILABLE
    NOTES+="- **semgrep error** (often: the rules could not be downloaded from semgrep.dev; try again, or set SEMGREP_RULES to a local rules file)$( [ "$PLATFORM" = macos ] && [ "$(uname -m)" = x86_64 ] && echo ", or this version has no build for Intel Macs; install the last one that has: $(install_hint semgrep)"): see .security-audit/semgrep.log"$'\n'
  else
    # Extensions that Semgrep had rules for and scanned
    SAST_EXT+="$(jq -r '.paths.scanned[]?' "$rep" | tr -d '\r' | sed -n 's/.*\.//p' | tr '[:upper:]' '[:lower:]' | sort -u | tr '\n' ' ') "
    rows=$(jq -r '.results[]? | [({"CRITICAL":"critical","ERROR":"high","HIGH":"high","WARNING":"medium","MEDIUM":"medium"}[.extra.severity // ""] // "low"),
              .path, ((.start.line // 0)|tostring), .check_id, ((.extra.message // "")|gsub("[\\n\\r\\t]+"; " "))] | @tsv' "$rep" 2>/dev/null)
    kept=0
    while IFS=$'\t' read -r sev f l id msg; do
      [ -n "$sev" ] || continue
      if [ "$SCOPE" != "full" ]; then
        p="$f"; [ "$PLATFORM" = windows ] && p="$(slashes "$p")"
        grep -qxF -- "${p#./}" "$CHANGED" || continue
      fi
      kept=1
      if [ "$sev" = "low" ]; then CUR_CAT=""; else CUR_CAT=SEMGREP; fi
      add_finding "$(cap "$sev")" semgrep "$f" "$l" "$id: $msg" "Fix it. If it is a false positive, say why; nosemgrep with a security-exception note needs the developer's agreement"
    done <<< "$rows"
    CUR_CAT=""
    if [ $kept -eq 1 ]; then add_tool semgrep "$cmd" FINDINGS; else add_tool semgrep "$cmd" PASS; fi
  fi
fi

# New inline suppressions, of any scanner: not a failure, but the developer should know that a finding was silenced.
SUP_RE='nosem|#[[:space:]]*nosec|noqa|eslint-disable|SuppressFBWarnings'
if [ "$SCOPE" != "full" ] && [ -n "$SG_FILES" ]; then
  NOSEM=$( {
    git rev-parse --verify -q HEAD >/dev/null && git -c core.quotePath=false diff --no-ext-diff --no-color -U0 HEAD -- | awk '
      /^\+\+\+ /{f=substr($0,7); next} /^@@/{split($3,a,/[+,]/); n=a[2]+0; next} /^\+/{if ($0 ~ re) print f ":" n; n++}' re="$SUP_RE"
    git -c core.quotePath=false ls-files -z --others --exclude-standard | xargs -0 grep -nIHE "$SUP_RE" /dev/null 2>/dev/null | cut -d: -f1,2
  } | grep -iE "\.($CODE_EXT|kts|vue|html?|sh|ya?ml|tf):" | sort -u)
  [ -n "$NOSEM" ] && NOTES+="- **New scanner suppressions for the developer to review** (nosemgrep, nosec, noqa and similar): $(printf '%s\n' "$NOSEM" | head -10 | paste -sd, - | sed 's/,/, /g')"$'\n'
fi

# Never report a clean SAST for code that no scanner looked at.
UNSCANNED=""; SAST_NOTE=""
for e in $(sed -nE "/\.gradle\.kts\$/d; s/.*\.($CODE_EXT)\$/\1/p" <<< "$SCOPE_FILES" | sort -u); do
  case "$SAST_EXT" in *" $e "*) ;; *) UNSCANNED+="${UNSCANNED:+ }.$e" ;; esac
done
if [ -n "$UNSCANNED" ]; then
  SAST_NOTE=" (not run: $UNSCANNED)"
  NOTES+="- **WARNING: no scanner checked the code in these files**: $UNSCANNED. This report says nothing about their security."$'\n'
fi

# =============================================================================
# 8. Optional: SonarQube (full scope only, so never in the Stop hook or commit gate)
#    Server: SONAR_HOST_URL (default http://localhost:9000, e.g. SonarQube
#    Community in Docker). Token: SONAR_TOKEN. No server, no token or no
#    sonar-scanner: skipped with a note. A failed quality gate is a FAIL.
# =============================================================================
SONAR=""
if [ "$SCOPE" = "full" ]; then
  SQ_URL="${SONAR_HOST_URL:-http://localhost:9000}"; SQ_URL="${SQ_URL%/}"
  sq_api() { # sq_api PATH -> JSON; the token reaches curl on stdin, never in argv
    printf 'user = "%s:"\n' "${SONAR_TOKEN:-}" | curl -sS --max-time 30 --config - "$SQ_URL$1" 2>/dev/null
  }
  sq_status="$(curl -sS --max-time 5 "$SQ_URL/api/system/status" 2>/dev/null | jq -r '.status // empty' 2>/dev/null)"
  SQ_JAVA=$(find . -maxdepth 8 \( $PRUNE \) -prune -o -type f -name '*.java' -print -quit 2>/dev/null)
  SQ_BINS=""
  if [ -n "$SQ_JAVA" ]; then
    SQ_BINS=$(find . \( -name node_modules -o -name .git -o -name .venv \) -prune -o -type d \( -path '*/target/classes' -o -path '*/build/classes' \) -print 2>/dev/null | sed 's#^\./##' | paste -sd, -)
  fi
  if [ "$sq_status" != "UP" ]; then
    NOTES+="- **SonarQube skipped** (optional): no SonarQube server is running at $SQ_URL."$'\n'
  elif [ -z "${SONAR_TOKEN:-}" ]; then
    NOTES+="- **SonarQube skipped** (optional): SONAR_TOKEN is not set."$'\n'
  elif ! have sonar-scanner; then
    NOTES+="- **SonarQube skipped** (optional): sonar-scanner is not installed ($(install_hint sonar-scanner))."$'\n'
  elif [ -n "$SQ_JAVA" ] && [ -z "$SQ_BINS" ]; then
    NOTES+="- **SonarQube skipped** (optional): Java sources found but no compiled classes; build the project first."$'\n'
  else
    SONAR="PASS"
    SQ_KEY=""
    [ -f sonar-project.properties ] && SQ_KEY=$(sed -n 's/^[[:space:]]*sonar\.projectKey[[:space:]]*=[[:space:]]*//p' sonar-project.properties | head -1 | tr -d '\r')
    [ -n "$SQ_KEY" ] || SQ_KEY=$(basename "$ROOT" | tr -c 'A-Za-z0-9_.:-' '-' | sed 's/-*$//')
    sq_args=(-Dsonar.host.url="$SQ_URL" -Dsonar.projectKey="$SQ_KEY" -Dsonar.qualitygate.wait=true
      -Dsonar.qualitygate.timeout=300 -Dsonar.exclusions=.security-audit/**)
    [ -f sonar-project.properties ] || sq_args+=(-Dsonar.sources=.)
    [ -n "$SQ_BINS" ] && sq_args+=(-Dsonar.java.binaries="$SQ_BINS")
    cmd="sonar-scanner -Dsonar.projectKey=$SQ_KEY -Dsonar.qualitygate.wait=true"
    case "$SQ_URL" in https://*|http://localhost*|http://127.0.0.1*) ;;
      *) NOTES+="- **SonarQube warning**: $SQ_URL is not HTTPS or localhost, so the token crossed the network unencrypted."$'\n' ;;
    esac
    sonar-scanner "${sq_args[@]}" >"$OUT/sonar-scanner.log" 2>&1; rc=$?   # reads SONAR_TOKEN from the environment
    gate="$(sq_api "/api/qualitygates/project_status?projectKey=$SQ_KEY" | jq -r '.projectStatus.status // empty' 2>/dev/null)"
    if [ -z "$gate" ] || [ "$gate" = "NONE" ]; then
      add_tool SonarQube "$cmd" "ERROR (rc=$rc)"; mark SONAR UNAVAILABLE
      NOTES+="- **SonarQube error**: no quality-gate result for $SQ_KEY. See .security-audit/sonar-scanner.log"$'\n'
    else
      sq_api "/api/issues/search?componentKeys=$SQ_KEY&resolved=false&types=VULNERABILITY,BUG&ps=500" > "$OUT/sonarqube-issues.json"
      sq_api "/api/hotspots/search?projectKey=$SQ_KEY&status=TO_REVIEW&ps=500" > "$OUT/sonarqube-hotspots.json"
      CUR_CAT=""   # issues are listed; the quality gate decides pass or fail
      if [ "$gate" = "OK" ]; then sq_fix="Listed for review; the SonarQube quality gate passed"
      else sq_fix="Repair it or hand it over; the SonarQube quality gate failed"; fi
      while IFS=$'\t' read -r sev f l id msg; do
        add_finding "$sev" sonarqube "$f" "$l" "$id: $msg" "$sq_fix"
      done < <(jq -r '.issues[]? | [({"BLOCKER":"Critical","CRITICAL":"High","MAJOR":"Medium"}[.severity // ""] // "Low"),
                (.component | sub("^[^:]*:"; "")), ((.line // 0)|tostring), .rule, .message] | @tsv' "$OUT/sonarqube-issues.json" 2>/dev/null)
      while IFS=$'\t' read -r sev f l id msg; do
        add_finding "$sev" "sonarqube hotspot" "$f" "$l" "$id: $msg" "Review the hotspot in SonarQube and mark it safe or fix it"
      done < <(jq -r '.hotspots[]? | [({"HIGH":"High","MEDIUM":"Medium"}[.vulnerabilityProbability // ""] // "Low"),
                (.component | sub("^[^:]*:"; "")), ((.line // 0)|tostring), (.ruleKey // "hotspot"), .message] | @tsv' "$OUT/sonarqube-hotspots.json" 2>/dev/null)
      if [ "$gate" = "OK" ]; then add_tool SonarQube "$cmd" PASS
      else
        add_tool SonarQube "$cmd" "QUALITY GATE $gate"; CUR_CAT=SONAR
        add_finding High sonarqube "-" 0 "Quality gate $gate for project $SQ_KEY" "Open $SQ_URL/dashboard?id=$SQ_KEY and fix the failing conditions"
      fi
      CUR_CAT=""
    fi
  fi
fi

# =============================================================================
# Fix-by dates (full scope only)
#   SECURE_CODING_FIX_DAYS, for example "critical=7,high=30,medium=60,low=90,secret=1", holds the days that the
#   agency sets (SSP ST-5 and SD-6). A finding that the previous report has too keeps its First seen date. A late finding
#   is marked OVERDUE; the dates never change the result.
# =============================================================================
fix_dates() { # fix_dates PREVIOUS_REPORT < finding rows -> the same rows with Fix by and First seen
  awk -v today="$TODAY" -v limits="$FIX_LIMITS" '
    function days(s,  y, m, d) { # days since a fixed date
      y = substr(s, 1, 4) + 0; m = substr(s, 6, 2) + 0; d = substr(s, 9, 2) + 0
      if (m <= 2) { y--; m += 12 }
      return 365 * y + int(y / 4) - int(y / 100) + int(y / 400) + int((153 * (m - 3) + 2) / 5) + d - 1
    }
    function date(n,  y, r, m) {
      y = int(n / 365.2425) + 1
      while (days(sprintf("%04d-03-01", y)) > n) y--
      r = n - days(sprintf("%04d-03-01", y)); m = int((5 * r + 2) / 153)
      r = r - int((153 * m + 2) / 5) + 1; m += 3
      if (m > 12) { m -= 12; y++ }
      return sprintf("%04d-%02d-%02d", y, m, r)
    }
    function place(s) { sub(/:[0-9]+$/, "", s); return s }   # without the line number, which moves with every edit
    function cells(line) { gsub(/\\\|/, "\001", line); return split(line, c, / *\| */) }
    BEGIN { n = split(limits, p, ","); for (i = 1; i <= n; i++) { split(p[i], kv, "="); limit[kv[1]] = kv[2] } }
    { sub(/\r$/, "") }
    !/^\| / { next }
    /^\| Severity / { old = 1 }   # the layout before 2.0.0: severity, tool, file, line, issue, fix, found, fix by
    /^\| Risk / { old = 0 }
    { n = cells($0) }
    FILENAME != "-" {   # the previous report
      if (old) { key = c[3] SUBSEP c[4] SUBSEP c[6]; f = c[n - 2] }
      else { key = c[n - 2] SUBSEP place(c[4]) SUBSEP c[5]; f = c[n - 1] }
      if (n >= 9 && f ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/ && f <= today && (!(key in found) || f < found[key])) found[key] = f
      next
    }
    {
      key = c[n - 1] SUBSEP place(c[3]) SUBSEP c[4]
      f = (key in found) ? found[key] : today
      sev = (c[2] == "Accepted") ? "" : (c[n - 1] == "gitleaks") ? "secret" : (c[2] == "Unrated") ? "high" : tolower(c[2])
      by = (sev in limit) ? date(days(f) + limit[sev]) : "-"
      if (by != "-" && by < today) by = by " OVERDUE"
      sub(/^\| [A-Za-z]+ \|/, "& " by " |"); print $0 " " f " |"
    }' "$1" -
}
FINDINGS="$(printf '%s' "$FINDING_ROWS" | awk 'BEGIN { split("Critical High Unrated Medium Low Accepted", r, " "); for (i in r) rank[r[i]] = i }
  !seen[$0]++ { print rank[$2] "\t" $0 }' | sort -s -n -k1,1 | cut -f2-)"   # most serious first
if [ "$SCOPE" = "full" ] && [ -n "$FINDINGS" ]; then
  FIX_LIMITS=""; DEFAULTED=""
  for kv in critical=15 high=30 medium=90 low=180 secret=1; do
    v="$(printf '%s' "${SECURE_CODING_FIX_DAYS:-}" | tr -d '[:space:]' | tr ',' '\n' | sed -nE "s/^${kv%=*}=([0-9]{1,4})\$/\1/p" | tail -1)"
    [ -n "$v" ] || { v="${kv#*=}"; DEFAULTED+="${DEFAULTED:+, }${kv%=*}"; }
    FIX_LIMITS+="${FIX_LIMITS:+,}${kv%=*}=$v"
  done
  PREV="${OLD_REPORT:-$REPORT}"; [ -f "$PREV" ] || PREV=/dev/null
  FINDINGS="$(printf '%s\n' "$FINDINGS" | fix_dates "$PREV")"
  NOTES+="- **Fix by** = First seen + days: ${FIX_LIMITS//,/, } (unrated counts as high).${DEFAULTED:+ Plugin defaults, not the values of your agency, for: $DEFAULTED. Set SECURE_CODING_FIX_DAYS.}"$'\n'
  n=$(grep -cE '^\| [A-Za-z]+ \| [0-9-]+ OVERDUE \|' <<< "$FINDINGS")
  [ "$n" -gt 0 ] && NOTES+="- **OVERDUE: $n finding(s) are past their fix-by date.** Fix them, or get the risk accepted."$'\n'
fi

[ -n "$OLD_REPORT" ] && NOTES+="- **This file replaces SECURITY_AUDIT_REPORT.md** from version 2.0.0. First seen dates were carried over, so you can delete the old file."$'\n'

# =============================================================================
# Report: the answer, then what to do, then what the answer rests on.
# hook-stop.sh reads the finding rows and the notes: change both together.
# =============================================================================
[ -n "$PY_DIRS$NODE_DIRS$MVN_DIRS$GRADLE_DIRS$OTHER_LOCKS" ] || NOTES+="- No Python, Node.js, Java or other lockfile-based project detected; no dependency audit or language-specific scanner ran."$'\n'
# PASS only for a check that ran.
ran() { grep -qE "$1" <<< "$TOOLS_RAN"; }
[ "$SCA" = PASS ] && ! ran 'audit|Dependency-Check|trivy fs' && SCA="NOT RUN"
if [ "$SAST" = PASS ] && ! ran 'bandit|ruff|eslint|SpotBugs'; then
  if [ -n "${SAST_EXT// /}" ]; then SAST="SEMGREP ONLY"; else SAST="NOT RUN"; SAST_NOTE=""; fi
fi
SAST="$SAST$SAST_NOTE"
OVERALL="PASS"
for v in "$SCA" "$SECRETS" "${SAST%% *}" "$IAC" "$SEMGREP" "$SONAR"; do
  [ "$v" = "FAIL" ] && OVERALL="FAIL"
done
[ "$BLOCKED" -eq 1 ] && OVERALL="BLOCKED"

OPEN="$(grep -v '^| Accepted ' <<< "$FINDINGS" | grep '^|')"; ACCEPTED="$(grep '^| Accepted ' <<< "$FINDINGS")"
count() { grep -c '^|' <<< "$1"; }
findings_table() { # findings_table ROWS
  if [ "$SCOPE" = full ]; then
    echo "| Risk | Fix by | Where | Problem | Next step | Scanner | First seen |"; echo "|---|---|---|---|---|---|---|"
  else echo "| Risk | Where | Problem | Next step | Scanner |"; echo "|---|---|---|---|---|"; fi
  printf '%s\n' "$1"
}
{
  echo "# Security gate: $OVERALL"
  echo
  case "$OVERALL" in
    PASS)    if [ -n "$UNSCANNED" ]; then echo "Nothing here stops a commit, but no scanner read the $UNSCANNED files."
             else echo "Nothing here stops a commit."; fi ;;
    FAIL)    echo "Commits by Claude stay blocked until the open findings are repaired, or accepted by a person." ;;
    BLOCKED) echo "A required scanner could not run, so this is not a result. The notes say what to install or repair." ;;
  esac
  echo
  echo "$(count "$OPEN") open, $(count "$ACCEPTED") accepted. Scanned: $SCOPE$( [ "$FAST" -eq 1 ] && echo ', without Java builds' ), $( [ "$IS_GIT" -eq 1 ] && git rev-parse --short HEAD 2>/dev/null || echo 'no commit' ), $(date -u +%Y-%m-%dT%H:%MZ)."
  echo
  echo "## Open findings"
  echo
  if [ -n "$OPEN" ]; then findings_table "$OPEN"; else echo "None."; fi
  if [ -n "$ACCEPTED" ]; then echo; echo "## Accepted by a person"; echo; findings_table "$ACCEPTED"; fi
  if [ -n "$NOTES" ]; then echo; echo "## Notes on this run"; echo; printf '%s' "$NOTES"; fi
  echo
  echo "## What the result rests on"
  echo
  echo "| Checked | Outcome |"
  echo "|---|---|"
  echo "| Credentials in files | $SECRETS |"
  echo "| Third-party packages | $SCA |"
  [ -n "$SEMGREP" ] && echo "| Code, all languages (Semgrep) | $SEMGREP |"
  echo "| Code, language scanners | $SAST |"
  [ -n "$IAC" ] && echo "| Infrastructure files | $IAC |"
  [ -n "$SONAR" ] && echo "| SonarQube quality gate | $SONAR |"
  echo
  echo "Scanner runs:"
  echo
  printf '%s' "$RUNS"
} > "$REPORT"

echo "Security gate: $OVERALL (dependency audit $SCA, secrets $SECRETS, SAST $SAST$( [ -n "$IAC" ] && echo ", IaC $IAC")$( [ -n "$SEMGREP" ] && echo ", Semgrep $SEMGREP")$( [ -n "$SONAR" ] && echo ", SonarQube $SONAR")). Report: ${REPORT#"$ROOT"/}"
case "$OVERALL" in PASS) exit 0 ;; FAIL) exit 1 ;; *) exit 2 ;; esac
