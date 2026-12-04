#!/usr/bin/env bash
# Live check of `watch` against the running kernel: every containment mode and
# the allow-list. Needs root (fanotify). Usage: ci_watch_linux.sh ./tracecheck
set -euo pipefail

bin=$(realpath "${1:-./tracecheck}")
tmp=$(mktemp -d)
wpid=
cleanup() {
  [ -n "$wpid" ] && kill "$wpid" 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT
decoy=$tmp/decoys/passwords.txt

die() { echo "FAIL: $*"; cat "$tmp/watch.out" "$tmp/alerts.jsonl" 2>/dev/null || true; exit 1; }

start() { # containment mode, then extra flags
  rm -f "$tmp/alerts.jsonl"
  "$bin" watch --dir "$tmp/decoys" --contain "$1" --log "$tmp/alerts.jsonl" "${@:2}" >"$tmp/watch.out" 2>&1 &
  wpid=$!
  for _ in $(seq 100); do grep -q '^ready' "$tmp/watch.out" 2>/dev/null && return; sleep 0.1; done
  die "watch did not become ready"
}

stop() {
  kill -INT "$wpid"
  wait "$wpid" || die "watch exited with an error"
  wpid=
  [ ! -e "$decoy" ] || die "decoys were not removed on exit"
}

expect_alert() { # action
  sleep 0.5
  grep -q "\"action\":\"$1\"" "$tmp/alerts.jsonl" || die "no alert with action $1"
}

start alert
cat "$decoy" >/dev/null || die "alert mode blocked the read"
expect_alert allowed
grep -q '"exe":"[^"]*cat"' "$tmp/alerts.jsonl" || die "alert does not name the process"
stop
echo "ok: alert"

start deny
for _ in $(seq 10); do
  if cat "$decoy" >/dev/null 2>&1; then die "deny mode let the read through"; fi
done
expect_alert denied
stop
echo "ok: deny"

start kill
for _ in $(seq 25); do
  rc=0; cat "$decoy" >/dev/null 2>&1 || rc=$?
  [ "$rc" -eq 137 ] || die "kill mode: exit status $rc, want 137"
done
expect_alert killed
stop
echo "ok: kill"

start suspend
for _ in $(seq 25); do
  cat "$decoy" >/dev/null 2>&1 &
  p=$!
  state=
  for _ in $(seq 40); do
    state=$(awk '/^State:/{print $2}' "/proc/$p/status" 2>/dev/null || echo gone)
    case $state in T|gone|Z) break ;; esac
    sleep 0.05
  done
  kill -9 "$p" 2>/dev/null || true
  wait "$p" 2>/dev/null || true
  [ "$state" = T ] || die "suspend mode: process state '$state', want T (stopped)"
done
expect_alert suspended
stop
echo "ok: suspend"

start alert --allow-comm head
head -n1 "$decoy" >/dev/null || die "allow-listed read failed"
sleep 0.5
[ ! -s "$tmp/alerts.jsonl" ] || die "allow-listed process raised an alert"
stop
echo "ok: allow-comm"
echo "watch: all live checks passed"
