#!/usr/bin/env bash
# Ships the audit log to a second rsyslog over TCP, then checks that tracecheck
# tells apart a working shipper, one that drops records and one that is down.
# Needs root, a running auditd, rsyslog and jq. Use a disposable machine.
set -euo pipefail

bin=$(readlink -f "${1:?usage: ci_forward_linux.sh PATH/TO/tracecheck}")
port=${PORT:-15514}
audit_log=${AUDIT_LOG:-/var/log/audit/audit.log}
work=$(mktemp -d)
copy=$work/collector.log
collector=
shipper=

stop() { # stop PID
  [ -n "$1" ] || return 0
  kill "$1" 2>/dev/null || return 0
  wait "$1" 2>/dev/null || true
}
trap 'stop "$shipper"; stop "$collector"; auditctl -D >/dev/null 2>&1 || true' EXIT

# Ubuntu confines rsyslogd to its packaged paths.
if command -v apparmor_parser >/dev/null && [ -f /etc/apparmor.d/usr.sbin.rsyslogd ]; then
  apparmor_parser -R /etc/apparmor.d/usr.sbin.rsyslogd 2>/dev/null || true
fi

mkdir "$work/in" "$work/out"
cat >"$work/collector.conf" <<CONF
global(workDirectory="$work/in")
module(load="imtcp")
input(type="imtcp" address="127.0.0.1" port="$port")
action(type="omfile" file="$copy")
CONF

shipper_conf() { # shipper_conf RAINERSCRIPT_BEFORE_THE_ACTION
  cat >"$work/shipper.conf" <<CONF
global(workDirectory="$work/out")
module(load="imfile")
input(type="imfile" file="$audit_log" tag="audit:" freshStartTail="on")
$1
action(type="omfwd" target="127.0.0.1" port="$port" protocol="tcp")
CONF
}

start_shipper() {
  rsyslogd -n -f "$work/shipper.conf" -i "$work/shipper.pid" &
  shipper=$!
  sleep 2
  kill -0 "$shipper"
}

rsyslogd -n -f "$work/collector.conf" -i "$work/collector.pid" &
collector=$!
sleep 1
kill -0 "$collector"

auditctl -D >/dev/null
auditctl -b 8192 >/dev/null
"$bin" rules >"$work/tc.rules"
auditctl -R "$work/tc.rules" >/dev/null

verify() { # verify NAME [extra options]
  local name=$1
  shift
  "$bin" verify --level safe --timeout 10s --forwarded "$copy" --format json --out "$work/$name.json" "$@" 2>/dev/null
}
table() { jq -r '.results[] | "\(.id) \(.status) forwarded=\(.forwarded // "-") \(.forwarded_detail // "")"' "$work/$1.json"; }
expect() { # expect NAME JQ_CONDITION
  jq -e "$2" "$work/$1.json" >/dev/null || { echo "FAILED: $1: $2"; table "$1"; exit 1; }
}

echo "== shipper running"
shipper_conf ""
start_shipper
verify working --forward-timeout 30s --fail-on-blind --fail-on-unforwarded
table working
expect working '.summary.covered == .summary.total and .summary.forwarded == .summary.total'
expect working 'all(.results[]; .forwarded == "yes" and (.forwarded_hit.evidence | length) > 0)'

echo "== shipper drops SYSCALL records"
stop "$shipper"
shipper_conf 'if $msg contains "type=SYSCALL" then stop'
start_shipper
if verify partial --forward-timeout 5s --fail-on-unforwarded; then
  echo "FAILED: dropped records went unnoticed"
  exit 1
fi
table partial
expect partial '.summary.covered == .summary.total and .summary.not_forwarded > 0'
# without its SYSCALL record no event shows which process opened the password file
expect partial 'any(.results[]; .id == "lin-cred-shadow-read" and .forwarded == "no")'

echo "== monitor notices a shipper that stops"
stop "$shipper"
shipper_conf ""
start_shipper
monitor() {
  "$bin" monitor --once --state "$work/state.json" --alert-log "$work/alerts.jsonl" \
    --timeout 10s --forwarded "$copy" --forward-timeout "$1"
}
monitor 30s
stop "$shipper"
shipper=
if monitor 5s; then
  echo "FAILED: monitor did not report the stopped shipper"
  exit 1
fi
jq -es 'length > 0 and all(.[]; .kind == "regression" and .stage == "forwarding")' "$work/alerts.jsonl" >/dev/null
: >"$work/alerts.jsonl"
start_shipper
monitor 30s
jq -es 'length > 0 and all(.[]; .kind == "recovery" and .stage == "forwarding")' "$work/alerts.jsonl" >/dev/null

echo "== the host's own log is refused as a copy"
ln -s "$audit_log" "$work/link.log"
if "$bin" verify --only lin-exec-shell --forwarded "$work/link.log" >/dev/null 2>"$work/refused.txt"; then
  echo "FAILED: the local audit log was accepted"
  exit 1
fi
grep -q "own log files" "$work/refused.txt"

echo "forwarding checks passed"
