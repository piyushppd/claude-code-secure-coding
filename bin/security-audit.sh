#!/usr/bin/env bash
# =============================================================================
# security-audit.sh - developer-side security gate for Claude Code
#
# Runs secret scanning (gitleaks), dependency audit (SCA) and SAST for every
# ecosystem detected in the repository, then writes a concise markdown report.
#
#   --scope full     whole repository (default; used by the /security-audit skill)
#   --scope changed  uncommitted changes only (used by the Stop hook)
#   --scope staged   staged changes only (used by the git-commit gate)
#   --fast           skip build-based Java tools (Maven/Gradle); they run at commit
#   --history        also scan full git history for secrets (full scope only)
#   --report PATH    where to write the markdown report
#                    (default: SECURITY_AUDIT_REPORT.md at the repo root)
#
# Exit codes: 0 PASS | 1 FAIL (findings) | 2 BLOCKED (required tool unavailable)
#
# Design rules:
#   * Never installs anything. Tools must be pre-installed in the dev image.
#     A missing tool is reported as UNAVAILABLE and the gate fails closed.
#   * Python tools run through uv when they live in the project's .venv.
#   * Raw tool output goes to .security-audit/ (self-gitignored).
# =============================================================================
set -uo pipefail

SCOPE="full"; FAST=0; HISTORY=0; REPORT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --scope)   SCOPE="${2:-full}"; shift 2 ;;
    --fast)    FAST=1; shift ;;
    --history) HISTORY=1; shift ;;
    --report)  REPORT="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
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
[ -n "$REPORT" ] || REPORT="$ROOT/SECURITY_AUDIT_REPORT.md"
OUT="$ROOT/.security-audit"
mkdir -p "$OUT" && printf '*\n' > "$OUT/.gitignore"
rm -f "$OUT"/*.json "$OUT"/*.log "$OUT"/*.txt 2>/dev/null

if [ "$IS_GIT" -eq 0 ] && [ "$SCOPE" != "full" ]; then
  # Without git there is no notion of "changed"; fall back to a full scan.
  SCOPE="full"
fi

# --- Changed-file list -------------------------------------------------------
CHANGED="$OUT/changed-files.txt"
: > "$CHANGED"
if [ "$SCOPE" = "changed" ]; then
  if git rev-parse --verify -q HEAD >/dev/null; then
    git diff --name-only --diff-filter=ACMR HEAD -- >> "$CHANGED"
  else
    git diff --cached --name-only --diff-filter=ACMR >> "$CHANGED"
  fi
  git ls-files --others --exclude-standard >> "$CHANGED"
elif [ "$SCOPE" = "staged" ]; then
  git diff --cached --name-only --diff-filter=ACMR >> "$CHANGED"
fi
sort -u -o "$CHANGED" "$CHANGED"
if [ "$SCOPE" != "full" ] && [ ! -s "$CHANGED" ]; then
  echo "No ${SCOPE} files to scan. PASS."
  exit 0
fi

changed_match() { grep -E "$1" "$CHANGED" 2>/dev/null; }

# --- Result bookkeeping ------------------------------------------------------
TOOLS_ROWS=""; FINDING_ROWS=""; NOTES=""
SCA="PASS"; SECRETS="PASS"; SAST="PASS"; IAC=""; BLOCKED=0

md() { printf '%s' "$1" | tr '\n\r' '  ' | sed 's/|/\\|/g' | cut -c1-260; }
add_tool()    { TOOLS_ROWS+="| $(md "$1") | \`$(md "${2//$ROOT\//}")\` | $3 |"$'\n'; }
# Accepted-risk register: .security-exceptions.tsv at the repo root, one per line:
#   <finding id>\t<expiry YYYY-MM-DD>\t<ticket / PVR ref>\t<reason>
# A finding whose Issue text contains an unexpired id is listed as Accepted and
# does not fail the gate. Expired or malformed entries are ignored.
EXC_FILE="$ROOT/.security-exceptions.tsv"; TODAY="$(date -u +%F)"
ADV_RE='(CVE|GHSA|PYSEC|OSV|AVD|AWS|AZU|GCP|KSV|DS|GO|RUSTSEC)-[A-Za-z0-9-]+'
exception_one() { # exception_one ADVISORY_ID -> prints "ticket until date" if accepted
  local id exp tic rest
  while IFS=$'\t' read -r id exp tic rest; do
    [[ "$id" =~ ^${ADV_RE}$ ]] || continue          # advisory ids only
    [[ "$exp" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || continue
    [[ "$exp" < "$TODAY" ]] && continue               # expired
    [ -n "$tic" ] || continue                         # ticket / PVR ref required
    [ "$id" = "$1" ] && { echo "$tic until $exp"; return 0; }
  done < "$EXC_FILE"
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
CUR_CAT=""
add_finding() { # SEV TOOL FILE LINE ISSUE FIX ; marks CUR_CAT as FAIL unless accepted
  local sev="$1" fix="$6" exc
  if [[ "$CUR_CAT" =~ ^(SCA|IAC)$ ]] && exc=$(exception_for "$5"); then sev="Accepted"; fix="Risk accepted: $exc"
  else [ -n "$CUR_CAT" ] && mark "$CUR_CAT" FAIL; fi
  FINDING_ROWS+="| $sev | $(md "$2") | $(md "$3") | $4 | $(md "$5") | $(md "$fix") |"$'\n'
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
have() { command -v "$1" >/dev/null 2>&1; }

# Python tools: prefer the project .venv through uv, else a tool on PATH
# (for example installed with `uv tool install`). Never installs.
py_tool() { # py_tool DIR TOOL -> prints command prefix or returns 1
  local dir="$1" tool="$2"
  if [ -x "$dir/.venv/bin/$tool" ] && have uv; then
    echo "uv run --project $dir --no-sync $tool"; return 0
  fi
  if have "$tool"; then echo "$tool"; return 0; fi
  return 1
}

# --- Ecosystem detection -----------------------------------------------------
PRUNE='-name node_modules -o -name .venv -o -name venv -o -name .git -o -name target -o -name build -o -name dist -o -name .security-audit -o -name .terraform'
find_dirs() { # find_dirs FILENAME... -> unique dirs containing any of them
  local expr=() n
  for n in "$@"; do expr+=(-o -name "$n"); done
  find . -maxdepth 4 \( $PRUNE \) -prune -o -type f \( -false "${expr[@]}" \) -print 2>/dev/null \
    | xargs -r -n1 dirname | sort -u
}
PY_DIRS=$(find_dirs requirements.txt pyproject.toml)
[ -z "$PY_DIRS" ] && [ -d .venv ] && PY_DIRS="."
NODE_DIRS=$(find_dirs package.json)
MVN_DIRS=$(find_dirs pom.xml)
GRADLE_DIRS=$(find_dirs build.gradle build.gradle.kts)
HAS_TF=$(find . -maxdepth 5 \( $PRUNE \) -prune -o -type f -name '*.tf' -print -quit 2>/dev/null)

# =============================================================================
# 1. Secret scan - gitleaks (all languages, mandatory)
# =============================================================================
if ! have gitleaks; then
  unavailable SECRETS gitleaks "not on PATH. Pre-install gitleaks in the dev image."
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
        f="${f#"$OUT"/snapshot/}"
        add_finding High gitleaks "$f" "$l" "Hardcoded secret ($r)" \
          "Move to env var / secrets manager, add name to .env.example; rotate the credential"
      done < <(jq -r '.[] | [.File, (.StartLine|tostring), .RuleID] | @tsv' "$rep")
    else
      add_tool gitleaks "$shown" "ERROR (rc=$rc)"; mark SECRETS UNAVAILABLE
      NOTES+="- **gitleaks error**: see .security-audit/gitleaks-$label.log"$'\n'
    fi
  }
  snapshot_scan() { # copy a git file list (respects .gitignore) and scan it as a directory
    local label="$1" list="$2" snap="$OUT/snapshot"
    rm -rf "$snap"; mkdir -p "$snap"
    eval "$list" | xargs -0 -r cp --parents -t "$snap" 2>/dev/null
    [ -n "$(ls -A "$snap")" ] && gl_run "$label" gitleaks dir "$snap"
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
      rep="$OUT/$tag-pip-audit.json"
      if [ -f "$d/uv.lock" ] && have uv; then
        req="$OUT/$tag-uv-export.txt"
        uv export --project "$d" --frozen --format requirements-txt --no-hashes --no-emit-project -o "$req" >/dev/null 2>&1
        cmd="$PA -r $req --no-deps --disable-pip -f json -o $rep"; depfile="$d/uv.lock"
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
              "$( [ -n "$best" ] && echo "Pin $name>=$best (check compatibility); else document and raise PVR" || echo "No fixed version: do not ship; document and raise PVR")"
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
  else mapfile -t targets < <(changed_match "^${d#./}.*\.py$|^[^/]*\.py$" | sed "s#^#./#" | grep "^${d}" ); fi
  [ "${#targets[@]}" -eq 0 ] && continue
  if BD=$(py_tool "$d" bandit); then
    rep="$OUT/$tag-bandit.json"
    cmd="$BD -r ${targets[*]} -ll -ii -x ./.venv,./node_modules,./build,./dist -f json -o $rep"
    $cmd >"$OUT/$tag-bandit.log" 2>&1; rc=$?
    if [ -s "$rep" ]; then
      n=$(jq '.results | length' "$rep")
      if [ "$n" -eq 0 ]; then add_tool bandit "$cmd" PASS
      else
        add_tool bandit "$cmd" FINDINGS; CUR_CAT=SAST
        while IFS=$'\t' read -r sev f l id txt; do
          f="${f#./}"; f="${f#./}"; add_finding "${sev^}" bandit "$f" "$l" "$id: $txt" "Fix per OWASP/CWE guidance in CLAUDE.md"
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
    $cmd >"$rep" 2>"$OUT/$tag-ruff.log"
    if jq -e 'type=="array"' "$rep" >/dev/null 2>&1; then
      n=$(jq 'length' "$rep")
      if [ "$n" -eq 0 ]; then add_tool "ruff (S rules)" "$cmd" PASS
      else
        add_tool "ruff (S rules)" "$cmd" FINDINGS; CUR_CAT=SAST
        while IFS=$'\t' read -r f l code msg; do
          add_finding Medium ruff "${f#"$ROOT"/}" "$l" "$code: $msg" "Fix, or justify with # noqa: $code and a [SECURITY-TRADEOFF] note"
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
for d in $NODE_DIRS; do
  tag="node-$(echo "$d" | tr '/.' '__')"
  if [ "$SCOPE" = "full" ] || changed_match "^${d#./}/?(package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$|^(package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$" >/dev/null; then
    rep="$OUT/$tag-audit.json"
    if [ -f "$d/pnpm-lock.yaml" ]; then mgr=pnpm; cmd="pnpm audit --json --audit-level moderate"
    elif [ -f "$d/yarn.lock" ]; then mgr=yarn; cmd="yarn npm audit --json --severity moderate"
    elif [ -f "$d/package-lock.json" ]; then mgr=npm; cmd="npm audit --json --audit-level=moderate"
    else mgr=""; fi
    if [ -z "$mgr" ]; then
      add_tool "npm audit" "-" FINDINGS; CUR_CAT=SCA
      add_finding Medium "npm audit" "$d/package.json" "-" "No lockfile: dependency versions are not pinned" "Commit package-lock.json (npm install --package-lock-only)"
    elif ! have "$mgr"; then
      unavailable SCA "$mgr audit" "$mgr not on PATH."
    else
      (cd "$d" && $cmd) >"$rep" 2>"$OUT/$tag-audit.log"; rc=$?
      if [ "$mgr" = npm ] && jq -e '.metadata.vulnerabilities' "$rep" >/dev/null 2>&1; then
        n=$(jq '.metadata.vulnerabilities | (.moderate+.high+.critical)' "$rep")
        if [ "$n" -eq 0 ]; then add_tool "npm audit" "$cmd" PASS
        else
          add_tool "npm audit" "$cmd" FINDINGS; CUR_CAT=SCA
          while IFS=$'\t' read -r sev name fix; do
            add_finding "${sev^}" "npm audit" "$d/package.json" "-" "$name ($sev)" "$fix"
          done < <(jq -r '.vulnerabilities | to_entries[] | select(.value.severity|test("moderate|high|critical")) |
                 [.value.severity, (.key + " " + ([.value.via[] | objects | (.url // "" | split("/") | last)] | unique | join(" "))),
                  (if .value.fixAvailable==false then "No fix: document, raise PVR"
                   elif (.value.fixAvailable|type)=="object" and .value.fixAvailable.isSemVerMajor then "Major upgrade needed: verify compatibility before fixing"
                   else "npm audit fix (non-breaking)" end)] | @tsv' "$rep")
        fi
      elif [ $rc -eq 0 ]; then add_tool "$mgr audit" "$cmd" PASS
      else
        add_tool "$mgr audit" "$cmd" FINDINGS; CUR_CAT=SCA
        add_finding High "$mgr audit" "$d" "-" "Vulnerable dependencies (see .security-audit/$tag-audit.json)" "Upgrade or document per policy"
      fi
    fi
  fi
  # ---- SAST: ESLint with eslint-plugin-security (must be a local devDependency)
  if [ "$SCOPE" = "full" ]; then targets=(.)
  else mapfile -t targets < <(changed_match '\.(js|jsx|ts|tsx|mjs|cjs)$' | sed "s#^#./#" | grep "^${d}" | sed "s#^${d}/##"); fi
  [ "${#targets[@]}" -eq 0 ] && continue
  if [ ! -x "$d/node_modules/.bin/eslint" ]; then
    unavailable SAST eslint "not installed in $d/node_modules. Add eslint + eslint-plugin-security as devDependencies (see templates/eslint.config.mjs)."
    continue
  fi
  rep="$OUT/$tag-eslint.json"
  cmd="npx --no-install eslint --format json ${targets[*]}"
  (cd "$d" && $cmd) >"$rep" 2>"$OUT/$tag-eslint.log"; rc=$?
  if jq -e 'type=="array"' "$rep" >/dev/null 2>&1; then
    if ! jq -e '((.devDependencies // {}) + (.dependencies // {})) | has("eslint-plugin-security")' "$d/package.json" >/dev/null 2>&1; then
      add_tool eslint "$cmd" FINDINGS; CUR_CAT=SAST
      add_finding Medium eslint "$d" "-" "eslint-plugin-security is not enabled in the ESLint config" "Add the plugin's recommended config (templates/eslint.config.mjs)"
    fi
    n=$(jq '[.[].messages[] | select((.ruleId // "")|test("^security/|^no-eval$|^no-implied-eval$|^no-new-func$"))] | length' "$rep")
    if [ "$n" -eq 0 ]; then add_tool eslint "$cmd" PASS
    else
      add_tool eslint "$cmd" FINDINGS; CUR_CAT=SAST
      while IFS=$'\t' read -r f l rule msg; do
        add_finding Medium eslint "${f#"$ROOT"/}" "$l" "$rule: $msg" "Fix, or justify with an inline disable + [SECURITY-TRADEOFF] note"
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
for d in $MVN_DIRS; do
  java_changed || continue
  if [ "$FAST" -eq 1 ]; then add_tool "OWASP DC + SpotBugs (Maven)" "-" "SKIPPED (fast mode; runs at commit)"; continue; fi
  if ! have mvn && [ ! -x "$d/mvnw" ]; then unavailable SCA maven "mvn/mvnw not available."; continue; fi
  MVN="mvn"; [ -x "$d/mvnw" ] && MVN="./mvnw"
  cmd="$MVN -B -q org.owasp:dependency-check-maven:check -Dformats=JSON,HTML -DfailBuildOnCVSS=4"
  (cd "$d" && $cmd) >"$OUT/mvn-dc.log" 2>&1; rc=$?
  dcr="$d/target/dependency-check-report.json"
  if [ $rc -eq 0 ]; then add_tool "OWASP Dependency-Check" "$cmd" PASS
  elif [ -s "$dcr" ]; then
    add_tool "OWASP Dependency-Check" "$cmd" FINDINGS; CUR_CAT=SCA
    while IFS=$'\t' read -r sev file cve; do
      add_finding "${sev^}" "OWASP DC" "$file" "-" "$cve" "Upgrade if a safe version exists; else document and raise PVR"
    done < <(jq -r '.dependencies[] | .fileName as $f | .vulnerabilities[]? | select(.severity|test("MEDIUM|HIGH|CRITICAL";"i")) | [(.severity|ascii_downcase), $f, .name] | @tsv' "$dcr")
  else
    add_tool "OWASP Dependency-Check" "$cmd" "ERROR (rc=$rc)"; mark SCA UNAVAILABLE
    NOTES+="- **Dependency-Check error** (NVD API key or network?): see .security-audit/mvn-dc.log"$'\n'
  fi
  cmd="$MVN -B -q compile com.github.spotbugs:spotbugs-maven-plugin:check -Dspotbugs.threshold=Medium"
  (cd "$d" && $cmd) >"$OUT/mvn-spotbugs.log" 2>&1; rc=$?
  if [ $rc -eq 0 ]; then add_tool "SpotBugs + FindSecBugs" "$cmd" PASS
  else
    add_tool "SpotBugs + FindSecBugs" "$cmd" FINDINGS; CUR_CAT=SAST
    if grep -qE '^\[ERROR\] (High|Medium): ' "$OUT/mvn-spotbugs.log"; then
      while IFS=$'\t' read -r sev msg file line type; do
        add_finding "$sev" spotbugs "$file" "$line" "$type: $msg" "Fix per secure coding standards (CLAUDE.md)"
      done < <(sed -nE 's/^\[ERROR\] (High|Medium): (.*) \[[^]]*\] At ([^:]+):\[lines? ([0-9-]+)\] ([A-Z0-9_]+).*/\1\t\2\t\3\t\4\t\5/p' "$OUT/mvn-spotbugs.log")
    else
      add_finding Medium spotbugs "$d" "-" "Build or SpotBugs failure (see .security-audit/mvn-spotbugs.log)" "Fix the build; SpotBugs needs compiled classes"
    fi
  fi
done
for d in $GRADLE_DIRS; do
  java_changed || continue
  if [ "$FAST" -eq 1 ]; then add_tool "OWASP DC + SpotBugs (Gradle)" "-" "SKIPPED (fast mode; runs at commit)"; continue; fi
  if [ -x "$d/gradlew" ]; then G="./gradlew"; elif have gradle; then G="gradle"; else unavailable SCA gradle "no gradlew and gradle not on PATH."; continue; fi
  for task in dependencyCheckAnalyze spotbugsMain; do
    cmd="$G -q $task"
    (cd "$d" && $cmd) >"$OUT/gradle-$task.log" 2>&1; rc=$?
    cat=SCA; [ "$task" = spotbugsMain ] && cat=SAST
    if [ $rc -eq 0 ]; then add_tool "gradle $task" "$cmd" PASS
    else
      add_tool "gradle $task" "$cmd" FINDINGS; CUR_CAT=$cat
      add_finding High "gradle $task" "$d" "-" "Task failed: findings or misconfiguration (see .security-audit/gradle-$task.log)" "Review report under build/reports"
    fi
  done
done

# =============================================================================
# 5. Optional: Terraform / IaC misconfiguration with Trivy (if installed)
# =============================================================================
if [ -n "$HAS_TF" ] && have trivy && { [ "$SCOPE" = "full" ] || changed_match '\.tf$|\.tfvars$' >/dev/null; }; then
  IAC="PASS"; rep="$OUT/trivy-config.json"
  cmd="trivy config --severity MEDIUM,HIGH,CRITICAL --exit-code 1 --format json --output $rep ."
  $cmd >"$OUT/trivy.log" 2>&1; rc=$?
  if [ $rc -eq 0 ]; then add_tool "trivy config" "$cmd" PASS
  elif [ -s "$rep" ]; then
    add_tool "trivy config" "$cmd" FINDINGS; CUR_CAT=IAC
    while IFS=$'\t' read -r sev f l id title; do
      add_finding "${sev^}" trivy "$f" "$l" "$id: $title" "Fix the Terraform resource or document an accepted risk"
    done < <(jq -r '.Results[]? | .Target as $t | .Misconfigurations[]? | [(.Severity|ascii_downcase), $t, ((.CauseMetadata.StartLine // 0)|tostring), .ID, .Title] | @tsv' "$rep")
  else add_tool "trivy config" "$cmd" "ERROR (rc=$rc)"; fi
fi

# =============================================================================
# Report
# =============================================================================
[ -n "$PY_DIRS$NODE_DIRS$MVN_DIRS$GRADLE_DIRS" ] || NOTES+="- No Python, Node.js or Java project detected; only the secret scan ran."$'\n'
OVERALL="PASS"
for v in "$SCA" "$SECRETS" "$SAST" "$IAC"; do
  [ "$v" = "FAIL" ] && OVERALL="FAIL"
done
[ "$BLOCKED" -eq 1 ] && OVERALL="BLOCKED"

{
  echo "# Security Audit Report"
  echo
  echo "_Scope: ${SCOPE}$( [ "$FAST" -eq 1 ] && echo ', fast' ) · $(date -u +%Y-%m-%dT%H:%MZ) · $( [ "$IS_GIT" -eq 1 ] && git rev-parse --short HEAD 2>/dev/null || echo 'no git')_"
  echo
  echo "## Summary"
  echo "| Item | Status |"
  echo "|------|--------|"
  echo "| Dependency Audit | $SCA |"
  echo "| Secret Scan | $SECRETS |"
  echo "| SAST | $SAST |"
  [ -n "$IAC" ] && echo "| IaC (Terraform) | $IAC |"
  echo "| Overall | $OVERALL |"
  echo
  echo "## Tools Run"
  echo "| Tool | Command | Result |"
  echo "|------|---------|--------|"
  printf '%s' "$TOOLS_ROWS"
  echo
  echo "## Findings"
  if [ -z "$FINDING_ROWS" ]; then
    echo "No findings detected."
  else
    echo "| Severity | Tool | File | Line | Issue | Recommended Fix |"
    echo "|----------|------|------|------|-------|-----------------|"
    printf '%s' "$FINDING_ROWS" | awk '!seen[$0]++'
  fi
  if [ -n "$NOTES" ]; then echo; printf '%s' "$NOTES"; fi
  echo
  echo "## Final Status"
  case "$OVERALL" in
    PASS)    echo "PASS: all required security checks passed." ;;
    FAIL)    echo "FAIL: blocked by findings above. Fix or document each one before commit." ;;
    BLOCKED) echo "BLOCKED: a required tool could not run (see notes). The gate fails closed." ;;
  esac
} > "$REPORT"

echo "Security gate: $OVERALL (dependency audit $SCA, secrets $SECRETS, SAST $SAST$( [ -n "$IAC" ] && echo ", IaC $IAC")). Report: ${REPORT#"$ROOT"/}"
case "$OVERALL" in PASS) exit 0 ;; FAIL) exit 1 ;; *) exit 2 ;; esac
