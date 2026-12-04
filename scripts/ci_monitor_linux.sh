#!/usr/bin/env bash
# Live check of `monitor` against a running auditd: a removed rule must raise a
# regression and restoring it a recovery. Needs root; replaces the loaded audit
# rules, so run it only on a disposable machine.
# Usage: ci_monitor_linux.sh ./tracecheck
set -euo pipefail

bin=$(realpath "${1:-./tracecheck}")
tmp=$(mktemp -d)
trap 'auditctl -D >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT

die() { echo "FAIL: $*"; cat "$tmp/run.out" 2>/dev/null || true; exit 1; }

load() { auditctl -a always,exit -F arch=b64 -S execve,execveat -k tracecheck_exec >/dev/null; }

run() { # expected exit status
  rc=0
  "$bin" monitor --state "$tmp/state.json" --alert-log "$tmp/alerts.jsonl" \
    --once --only lin-exec-shell --timeout 5s >"$tmp/run.out" 2>&1 || rc=$?
  cat "$tmp/run.out"
  [ "$rc" -eq "$1" ] || die "exit status $rc, want $1"
}

auditctl -D >/dev/null
load
run 0
grep -q '1 covered' "$tmp/run.out" || die "baseline is not covered"

auditctl -D >/dev/null
run 1
grep -q REGRESSION "$tmp/run.out" || die "no regression alert"

load
run 0
grep -q RECOVERY "$tmp/run.out" || die "no recovery alert"

[ "$(wc -l <"$tmp/alerts.jsonl")" -eq 2 ] || die "alert log should hold two alerts"
echo "monitor: regression and recovery detected"
