#!/usr/bin/env bash
# Reproduce the Semgrep + AI triage numbers on the OWASP Benchmark for Java.
#   evals/semgrep-owasp-benchmark/run.sh                          # Semgrep baseline only (free, ~2 min)
#   TRIAGE=claude-cli evals/semgrep-owasp-benchmark/run.sh        # + AI triage with your Claude Code sign-in
#   TRIAGE=api SAMPLE=300 evals/semgrep-owasp-benchmark/run.sh    # + AI triage through the Anthropic API
# Needs git, uv and (for the claude-cli backend) Claude Code. Work files go to $WORK (default .eval-work/).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="${WORK:-$PWD/.eval-work}"
OUT="${OUT:-$HERE/results}"
BENCH_COMMIT="${BENCH_COMMIT:-86d670ff5ef683a73ba81926c7ba69412e77d364}"
RULES_COMMIT="${RULES_COMMIT:-bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3}"
SEMGREP_VERSION="${SEMGREP_VERSION:-1.190.0}"
mkdir -p "$WORK"

fetch() { # fetch URL DIR COMMIT
  if [ ! -d "$2/.git" ]; then git init -q "$2"; git -C "$2" remote add origin "$1"; fi
  git -C "$2" fetch -q --depth 1 origin "$3" && git -C "$2" checkout -q FETCH_HEAD
}
fetch https://github.com/OWASP-Benchmark/BenchmarkJava.git "$WORK/BenchmarkJava" "$BENCH_COMMIT"
fetch https://github.com/semgrep/semgrep-rules.git "$WORK/semgrep-rules" "$RULES_COMMIT"

# Local rules at a pinned commit, no registry download, no telemetry.
( cd "$WORK" && uvx --from "semgrep==$SEMGREP_VERSION" semgrep scan --metrics=off --disable-version-check --quiet \
    --config semgrep-rules/java --sarif -o semgrep.sarif BenchmarkJava/src/main/java/org/owasp/benchmark/testcode ) || true
[ -s "$WORK/semgrep.sarif" ] || { echo "semgrep produced no SARIF" >&2; exit 2; }

printf '{"semgrep_version":"%s","rules_commit":"%s","benchmark_commit":"%s","date":"%s"}\n' \
  "$SEMGREP_VERSION" "$RULES_COMMIT" "$BENCH_COMMIT" "$(date -u +%Y-%m-%d)" > "$WORK/meta.json"

args=(--benchmark "$WORK/BenchmarkJava" --sarif "$WORK/semgrep.sarif" --meta "$WORK/meta.json" --out "$OUT")
[ -n "${TRIAGE:-}" ] && args+=(--triage "$TRIAGE" --sample "${SAMPLE:-300}" --model "${MODEL:-claude-opus-5-5}" \
  --effort "${EFFORT:-medium}" --workers "${WORKERS:-4}")
exec uv run --script "$HERE/eval.py" "${args[@]}"
