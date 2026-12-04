# Changelog

## 0.4.0

Added:

- `tracecheck cleanup [--dry-run] [--yes]` removes what a killed `verify --level full` left behind. It matches only the names the checks use and, for files, the canary comment inside; accounts must be system accounts without a login shell.
- CI runs the Linux steps on Ubuntu 22.04 (kernel 6.8), the current Ubuntu on x86-64 (7.0) and Ubuntu on arm64 (7.0), and compares the Sysmon answers with a Sysmon 15.22 installed on the Windows runner.

Fixed (found by those runs):

- On arm64, riscv64 and loong64 the generated chmod audit rule named `chmod`, which those architectures do not have, so `auditctl` rejected the whole rules file. It now names `fchmod,fchmodat` there.
- On Windows a busy log (a broad Sysmon registry rule produced thousands of events in a minute) could push a check's own event out of the 400 newest events read, and the check was reported `blind`. The window is now 3000 events, and a full window with no match is `unverifiable`.

## 0.3.0

Added:

- `--forwarded` on `verify` and `monitor` checks that each recorded action also
  reached a copy of the logs kept elsewhere, such as a collector's file or a SIEM
  export, and reports `forwarded` as `yes`, `no` or `unverifiable`.
  `--fail-on-unforwarded` fails the run, and `monitor` alerts when records stop
  arriving and again when they return.
- `sysmon --config FILE` says whether a Sysmon configuration records each Windows
  check, and which filter decides. `inspect` and `verify` take
  `--sysmon-config` to use the same answer in their predictions.

Fixed:

- Linux: auditctl before 3.1.5 (and 4.0.0 and 4.0.1), including the 3.1.2 in
  Ubuntu 24.04, lists a rule on `exe!=` as `exe=`. tracecheck read such a rule
  backwards and could predict `expected-seen` for actions the host does not
  record, or the reverse. The operators are now read from the kernel; if that
  fails, predictions that depend on an `exe` filter are `unknown`.
- Linux: a copied audit record wrapped by a log shipper, for example inside a
  JSON field, was not matched when the process ID or system call was the last
  value before the closing characters.

Changed:

- The CI actions are updated and still pinned by commit. New live checks cover
  forwarding on Linux, with rsyslog as shipper and collector, and on Windows.
- The Sysmon answers are covered by unit tests only. They have not been compared
  with a running Sysmon.

## 0.2.0

CI now builds and tests with the current stable Go release (checked with Go 1.26.8) instead of the unsupported 1.22.

Checked on a live Linux kernel with `scripts/audit_diff.py`, which loads audit
rules, performs the real actions and compares each prediction with the log.

Predictions:

- Linux predictions are worked out by evaluating the loaded rules the way the
  kernel does: rule order, `never` rules, file watches against system call
  rules, the `exclude` and task filters, and the fields a rule tests. They were
  guessed from patterns in the rule text, which could say `expected-seen` for an
  action the host did not record, or the reverse.
- A rule using something that is not evaluated gives `unknown`.
- A user who may not read the audit state now gets `unknown` instead of
  `expected-blind`.
- The `inspect` and `verify` JSON gain a `process` field: the identity the rules
  were evaluated for.

False results:

- Audit records stamped earlier in the same second as a check no longer count as
  its evidence. Only a 20 ms allowance for the kernel's coarse clock remains.
- Linux: a check could report `blind` when the log had been rotated away or
  truncated before it was searched, when it was being rotated at that moment,
  when the log existed but could not be read, or when the search of it failed.
  These are now `unverifiable`, with the reason. Rotated logs are searched.
- Linux: the shell and `uname` checks could be reported `covered` from an audit
  record of some other system call that repeated the command line. A program
  execution record is now required.
- Linux: the file checks could count a lookup of the path as a use of it.
- Linux: the connection check could be reported `covered` from the record of
  another system call, such as `getsockname`, that carried the same address.
  The record of the connection call is now required.
- Linux: the check window tolerates only the audit clock's granularity, so
  records from before a check no longer count.

Changed behaviour:

- The Linux connection check now makes a successful connection to a temporary
  listener on 127.0.0.1. It used to make a refused one, which rules filtering on
  success do not record.

## 0.1.2

Safety:

- Linux `watch`: a decoy opened from outside the watcher's PID namespace (for
  example from the host, when tracecheck runs in a container) is reported as
  process 0. In `kill` and `suspend` modes tracecheck signalled its own process
  group. Such opens are now refused without sending a signal.
- `watch` reuses an existing decoy only if it is a regular file with exactly the
  expected content, and no longer follows a link when marking it.

False results:

- A canary that never ran (an unwritable folder, a program that could not be
  started) could be reported as `blind`. It is now `skipped`, with the reason.

Command line:

- Unknown `--only` IDs, IDs that need `--level full`, unknown formats and
  leftover arguments are refused before anything runs. An unknown format no
  longer empties an existing `--out` file.
- `rules --from` rejects files that are not `verify` reports, and writes the
  rules for the platform named in the report.

## 0.1.1

Fixes from a review of 0.1.0.

False results:

- Linux: the `/etc/shadow` check could report `covered` from any older journal
  or syslog line mentioning the file. It, the permission-change check and the
  connection check are now confirmed from the audit log only.
- Linux: creating the temporary file could count as recording the permission
  change. The `chmod` system call itself is now required.
- Windows: the connection check matched the port number anywhere in an event,
  for example in a process ID. It now requires the destination address and
  port fields.
- Windows and journald queries now ignore events older than the check.
- An interrupted run reported unfinished checks as `blind`, and `monitor` saved
  that as a regression. They are now `skipped`, `monitor` keeps its previous
  state, and `verify` exits 2.

Safety:

- Ctrl-C during `--level full` could leave the created account, task, service or
  registry value behind. Creation and removal no longer stop on interrupt.
- Linux `watch`: in `suspend` and `kill` modes the kernel was answered before
  the signal was sent, so a fast process could carry on or exit first. The
  signal is now sent while its `open()` is still held.
- Windows `watch`: `kill` mode never targets tracecheck or its parent
  processes, and `watch` now refuses to start when "File System" auditing is off
  instead of reporting nothing.
- Windows `watch` could fail to set its audit rules when started from
  PowerShell 7, and the error did not say why. Windows PowerShell no longer
  inherits PowerShell 7's module path, and failed commands report their message.
- Windows `watch` with a relative `--dir` could never match an event; the path
  is now made absolute.
- A failed decoy deployment no longer leaves some decoys behind.

Other:

- Windows: the connection check's prediction ignored "Filtering Platform
  Connection" auditing, the setting its own suggested fix enables.
- The shipped systemd unit and scheduled task passed a `--level` flag that
  `monitor` does not have, so neither could start. The task XML was also
  malformed.
- Windows account check: the temporary password is now short enough that
  `net user` does not ask for confirmation.
- `watch` prints `ready` once touches are being reported.
- CI now runs `watch`, `monitor`, the full level and both service definitions,
  which 0.1.0's notes described as verified but CI did not run.

## 0.1.0

Initial release.

- `verify`: safe-level canaries for shell execution, system-information
  discovery, shadow-file read, file permission change, and loopback
  network connect (Linux); full-level canaries additionally for cron,
  systemd, profile.d persistence and account creation (Linux) and their
  Windows equivalents (scheduled task, Run key, service, account).
- Host-configuration reading and prediction for Linux (`auditctl`,
  `auditd.conf`, `journalctl`, syslog files) and Windows (`auditpol`,
  `reg query`, `wevtutil`, `sc query`).
- `rules`: generates deduplicated `auditd` rules / Windows commands from a
  verify report's blind checks, or for an explicit ID list. Never applies
  configuration itself.
- `watch`: decoy-file deception with four containment modes (`alert`,
  `deny`, `suspend`, `kill`) and an allow-list, backed by `fanotify`
  permission events on Linux and SACL + Security-log polling on Windows.
- `monitor`: persists per-check status between runs and raises an alert on
  regression (covered → not covered) and recovery.
- JSON, text, and single-file HTML report formats.
- Verified live against a real Linux kernel (auditd) end to end: a clean
  baseline run, generated-rule loading, a fully-covered re-run, live
  `watch` containment in all four modes, and live `monitor`
  regression/recovery detection. Windows is built, `go vet`-clean, and
  exercised live on GitHub Actions' `windows-latest` runner on every push.
- Unit tests across the matching, host-configuration, verification,
  monitor-comparison, rules-generation and report-rendering packages.

### Known gaps (see README for detail)

macOS support, direct eBPF/ETW telemetry verification independent of
auditd/Sysmon, SIEM-forwarding verification, and deep Sysmon-config-aware
prediction are not implemented yet.
