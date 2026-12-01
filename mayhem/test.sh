#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Upstream's gtest suite (built by build.sh with normal flags): Endpoint filters/accept_msg,
# sys/comp id tracking, Uart/Udp/Tcp/Log endpoint config validation, Mainloop termination.
T="$SRC/mayhem/build/test"
passed=0; failed=0; skipped=0
for t in endpoints_test mainloop_test; do
  if [ ! -x "$T/$t" ]; then
    echo "missing $T/$t — mayhem/build.sh did not build it" >&2
    failed=$((failed + 1)); continue
  fi
  out="$("$T/$t" 2>&1)"; rc=$?
  printf '%s\n' "$out"
  p=$(printf '%s\n' "$out" | sed -nE 's/^\[  PASSED  \] ([0-9]+) test.*/\1/p' | tail -1)
  f=$(printf '%s\n' "$out" | sed -nE 's/^\[  FAILED  \] ([0-9]+) test.*/\1/p' | tail -1)
  s=$(printf '%s\n' "$out" | sed -nE 's/^\[  SKIPPED \] ([0-9]+) test.*/\1/p' | tail -1)
  if [ -z "$p" ] && [ -z "$f" ]; then
    echo "$t: no gtest summary (rc=$rc)" >&2
    failed=$((failed + 1)); continue
  fi
  passed=$((passed + ${p:-0})); failed=$((failed + ${f:-0})); skipped=$((skipped + ${s:-0}))
  [ "$rc" -eq 0 ] || { [ -n "$f" ] || failed=$((failed + 1)); }
done

# Known-answer check on the daemon's config parser: an invalid UDP mode must be rejected
# with upstream's diagnostic naming the bad value.
D="$T/mavlink-routerd"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/conf.d"
printf '[UdpEndpoint bad]\nMode = Sideways\nAddress = 127.0.0.1\nPort = 14550\n' > "$tmp/bad.conf"
if [ -x "$D" ] && "$D" -c "$tmp/bad.conf" -d "$tmp/conf.d" -t 0 2>"$tmp/bad.err"; then
  echo "FAIL: invalid UDP mode accepted" >&2; failed=$((failed + 1))
elif grep -q "Unknown 'mode' key: Sideways" "$tmp/bad.err" 2>/dev/null; then
  echo "PASS: invalid UDP mode rejected: $(grep -m1 "Unknown .mode. key" "$tmp/bad.err")"; passed=$((passed + 1))
else
  echo "FAIL: no diagnostic for invalid UDP mode: $(cat "$tmp/bad.err" 2>/dev/null)" >&2; failed=$((failed + 1))
fi

emit_ctrf "gtest" "$passed" "$failed" "$skipped"
