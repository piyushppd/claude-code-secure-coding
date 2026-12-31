#!/usr/bin/env bash
# End-to-end check of OWASP Dependency-Check and SpotBugs through the gate, with real tools.
# Needs mvn, gradle, gitleaks, jq, NVD_API_KEY, and DC_DATA (directory for the NVD database).
# The vulnerable projects are generated, so the repository itself holds no vulnerable manifest.
# The database is downloaded once and shared by all runs, to stay well inside the NVD rate limit.
set -uo pipefail
: "${NVD_API_KEY:?set NVD_API_KEY (from a secret store, never in a file)}" "${DC_DATA:?set DC_DATA}"
export SECURE_CODING_SEMGREP=off   # not under test here; without it, a missing Semgrep would report BLOCKED
PKG="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; W="$(mktemp -d)"; FAILED=0
ok() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected '$2', got '$3'"; FAILED=1; fi; }
new() { # new NAME DEPENDENCY(group:artifact:version) vulnerable|clean, for TOOL maven|gradle
  local d="$W/$1" g a v; IFS=: read -r g a v <<< "$3"
  mkdir -p "$d/src/main/java/demo"; cd "$d" || exit 1; git init -q .
  if [ "$4" = vulnerable ]; then
    printf 'package demo;\npublic class App { public static Process run(String c) throws java.io.IOException { return Runtime.getRuntime().exec(c); } }\n'
  else printf 'package demo;\npublic class App { public static int one() { return 1; } }\n'; fi > src/main/java/demo/App.java
  printf 'target/\nbuild/\n.gradle/\n' > .gitignore
  if [ "$2" = maven ]; then
    { echo '<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>demo</groupId><artifactId>demo</artifactId><version>1</version>'
      echo '<properties><maven.compiler.release>21</maven.compiler.release><project.build.sourceEncoding>UTF-8</project.build.sourceEncoding></properties>'
      echo "<dependencies><dependency><groupId>$g</groupId><artifactId>$a</artifactId><version>$v</version></dependency></dependencies><build><plugins>"
      awk -v d="$DC_DATA" '{print} /<failBuildOnCVSS>/{print "<dataDirectory>" d "</dataDirectory>"}' "$PKG/templates/pom-security-plugins.xml"
      echo '</plugins></build></project>'; } > pom.xml
  else
    echo 'rootProject.name = "demo"' > settings.gradle.kts
    awk -v d="$DC_DATA" -v dep="$3" '/^plugins \{/{print; print "    java"; next} /^dependencyCheck \{/{print; print "    data { directory = \"" d "\" }"; next}
      /^dependencies \{/{print "repositories { mavenCentral() }"; print; print "    implementation(\"" dep "\")"; next} {print}' "$PKG/templates/build.gradle.kts-security-snippet" > build.gradle.kts
  fi
}
run() { # run NAME EXPECTED_RC
  local s=$SECONDS rc rep="$W/$1/.security-audit/r.md"
  CLAUDE_PROJECT_DIR="$W/$1" bash "$PKG/plugins/secure-coding/bin/security-audit.sh" --scope full --report "$rep"; rc=$?
  ok "$1 exit code" "$2" "$rc"; echo "     took $((SECONDS - s)) s"
  [ "$rc" = "$2" ] || { cat "$rep"; tail -n 40 "$W/$1"/.security-audit/*-dc.log; }
}
finding() { if grep -qE "$2" "$W/$1/.security-audit/r.md"; then echo "ok   $1 reports $3"; else echo "FAIL $1 does not report $3"; FAILED=1; fi; }
LOG4J=org.apache.logging.log4j:log4j-core:2.14.1; SAFE=org.apiguardian:apiguardian-api:1.1.2
for tool in maven gradle; do
  new "$tool-vulnerable" "$tool" "$LOG4J" vulnerable; run "$tool-vulnerable" 1
  finding "$tool-vulnerable" 'CVE-2021-44228' 'Log4Shell'; finding "$tool-vulnerable" 'COMMAND_INJECTION|SECCI' 'command injection'
  new "$tool-clean" "$tool" "$SAFE" clean; run "$tool-clean" 0
done
[ "$FAILED" -eq 0 ] && rm -rf "$W"; exit "$FAILED"
