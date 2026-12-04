# tracecheck

Does this host really log what you think it logs?

tracecheck does a few small, harmless things that look like attacker activity (starts a shell, reads `/etc/shadow`, opens a loopback connection, creates and removes a scheduled job) and then looks for each one in the host's own logs. It also reads the logging configuration and says what it expects to find, so you can see where the configuration and reality disagree. If you give it a copy of the logs from your collector, it checks that the records arrived there too.

It runs on Linux (audit log, journal, syslog files) and Windows (Security, Sysmon, PowerShell, Task Scheduler and System event logs). It needs no SIEM or agent.

## Install and run

Go 1.22 or newer, no other dependencies.

```sh
git clone https://github.com/0xM44k/tracecheck
cd tracecheck
go build -o tracecheck ./cmd/tracecheck
```

Run it on Linux as root, or on Windows from an elevated prompt, so that it can read the logs:

```sh
sudo ./tracecheck inspect                                   # what the configuration says should be logged
sudo ./tracecheck verify --format json --out report.json    # do the checks and look for each one
sudo ./tracecheck rules --from report.json                  # print audit rules or Windows commands for the gaps
```

`verify` never changes the logging configuration, and `rules` only prints. You review the output and load it yourself (`auditctl -R`, `augenrules --load`, or the printed Windows commands).

## The checks

`tracecheck list` describes each one. The `safe` level, which is the default, leaves nothing behind:

| Linux | Windows |
| --- | --- |
| run a shell command | run a Command Prompt command |
| run `uname` | run a PowerShell command |
| read `/etc/shadow` (opened, not read) | run `whoami` |
| change a temporary file's permissions | connect to 127.0.0.1 |
| connect to 127.0.0.1 | |

`--level full --yes` adds checks that create real objects and remove them again: a cron file, a systemd unit, a login script and a local account on Linux; a scheduled task, a local account, a Run-key value and a service on Windows. Cleanup also runs after Ctrl-C, and a failure to clean up is reported with the name to remove by hand. A hard kill or power loss skips it. `tracecheck cleanup --dry-run` lists what such a run left behind (files named `tc-tc` plus ten hex digits that hold the canary comment, system accounts, tasks, Run values and services named like the checks') and `tracecheck cleanup --yes` removes it. Still, run this level on a machine you can afford to rebuild.

Each check ends as:

- **covered**: the log holds a record of it;
- **blind**: the logs were searched and hold none;
- **unverifiable**: the log could not answer, with the reason. It was rotated or truncated before it could be searched, could not be read, or the check has nothing unique to search for.

On Linux the prediction comes from evaluating the loaded audit rules the way the kernel does (rule order, `never` rules, file watches against system call rules, the `exclude` and task filters, and the fields each rule tests) for the user tracecheck runs as. Anything it does not evaluate gives `unknown`. Run it as the user whose activity you care about, because rules that filter on user IDs can answer differently for someone else.

`auditctl` before 3.1.5 (including Ubuntu 24.04's 3.1.2) lists a rule on `exe!=` as `exe=`. tracecheck reads those operators from the kernel instead, and says so in its notes.

## Did the records leave the host?

A record in the local log is of little use if the shipper stopped last week. Give `verify` or `monitor` a copy of this host's logs kept somewhere else, such as the file your collector writes or a search result exported from the SIEM:

```sh
sudo ./tracecheck verify --forwarded /mnt/collector/web01/*.log --fail-on-unforwarded
```

For every check the host recorded, tracecheck waits (`--forward-timeout`, one minute by default) for the record to appear in the copy and reports `forwarded` as `yes`, `no` or `unverifiable`.

- On Linux the copied audit event must be the same event, by its ID, and still contain the record that shows the action. A pipeline that keeps `PATH` records but drops `SYSCALL` records is reported as `no`. Most checks can also be matched by their unique marker in plain log lines.
- The `/etc/shadow` read, the permission change and the connection are recognised by the process and system call, so the copy needs raw audit records for them.
- On Windows it accepts `wevtutil qe /f:text` output, or one event per line as XML, JSON or `key=value` that names the event ID. The network check has no marker and is `unverifiable`.

The host's own log files are refused as a copy. Only the last 64 MB of each file is searched. tracecheck does not call any SIEM's API: it reads files.

## Reading a Sysmon configuration

What Sysmon records depends entirely on its configuration. `sysmon` reads the XML and says, for each Windows check that Sysmon could see, whether that configuration would record it and which filter decides:

```sh
./tracecheck sysmon --config sysmonconfig.xml                      # works on any operating system
./tracecheck sysmon --config sysmonconfig.xml --fail-on-unlogged   # for CI
.\tracecheck.exe verify --sysmon-config sysmonconfig.xml           # on the host, compare with the event logs
```

The answer is `yes`, `no` or `maybe`. It is `maybe` when the outcome depends on a value that is not known before the action happens, or on a part of the file that can be read two ways. The rules followed are the ones in [Microsoft's Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon): include and exclude filters, exclusion taking priority, rule groups, the filter conditions, and event types that stay off unless listed. Rules may name the path tracecheck runs from, so pass `--exe` when reading a host's file on another machine.

## Watching decoy files

```sh
sudo ./tracecheck watch --dir /tmp/decoys --contain alert --duration 10m
```

`watch` fills a folder with fake credential files (`aws_credentials.bak`, `id_rsa.old`, `passwords.txt`, `kubeconfig.old`, `.env.backup`) and reports whatever opens one. `--contain` can also `deny` the open, `suspend` the process or `kill` it. It only ever acts on a local process that opened a file tracecheck itself created, and never on tracecheck, its parent processes or system processes. Nothing in the tool reaches out to another machine.

- Linux uses `fanotify`, so the open is held until the decision is made. A process outside tracecheck's PID namespace, such as one on the host when tracecheck runs in a container, can be refused but not suspended or killed.
- Windows reads event 4663 after the fact, so containment lags by the polling interval. It needs "File System" auditing and refuses to start without it. In `kill` mode anything else that reads a decoy, including a virus scanner or indexer, is terminated unless allowed.
- `--allow-comm` matches the process name, which any program can choose. Use it to quiet a known backup agent, not as a security boundary.
- An existing file in the decoy folder is reused only if it is an unchanged decoy.

## Keeping watch over time

```sh
sudo ./tracecheck monitor --state /var/lib/tracecheck/state.json --interval 30m
```

`monitor` repeats the safe checks and raises an alert when something that was covered stops being covered, and again when it comes back. With `--forwarded` it also alerts when records stop arriving at the copy. A systemd unit and a Windows scheduled task are in [`deploy/`](deploy/).

## Commands

```
tracecheck list     [--level safe|full]
tracecheck cleanup  [--dry-run] [--yes]
tracecheck inspect  [--format text|json] [--sysmon-config FILE]
tracecheck verify   [--level safe|full] [--yes] [--dry-run] [--only ID,ID] [--timeout 12s]
                    [--format text|json|html] [--out FILE] [--fail-on-blind] [--hostname]
                    [--forwarded FILE]... [--forward-timeout 1m] [--fail-on-unforwarded]
                    [--sysmon-config FILE]
tracecheck rules    [--from report.json | --missing-only] [--only ID,ID]
tracecheck sysmon   --config FILE [--only ID,ID] [--exe PATH] [--format text|json]
                    [--fail-on-unlogged]
tracecheck watch    [--dir DIR] [--contain alert|deny|suspend|kill] [--allow-comm a,b]
                    [--log FILE] [--syslog] [--duration 10m] [--keep]
tracecheck monitor  [--state FILE] [--interval 30m] [--once] [--alert-log FILE] [--only ID,ID]
                    [--forwarded FILE]... [--forward-timeout 1m]
tracecheck version
```

`tracecheck <command> -h` lists every flag.

## How it was tested

Every push is built and tested on Ubuntu and Windows by [GitHub Actions](.github/workflows/ci.yml):

- **Linux, against a running `auditd`:** `verify` at both levels, first without rules and then with the rules tracecheck prints, which must leave nothing blind and no account or file behind; `watch` in all four modes; `monitor` raising and clearing a regression; the systemd unit.
- **Linux forwarding** ([`scripts/ci_forward_linux.sh`](scripts/ci_forward_linux.sh)): the audit log is shipped to a second rsyslog over TCP. All checks must arrive; a shipper that drops `SYSCALL` records must be reported; a stopped shipper must raise a monitor alert; a link to the local log must be refused.
- **Windows:** `verify` at both levels, `watch` in `alert` and `kill` mode, the scheduled task, and forwarding of process creation events from the Security log, complete and with those events missing ([`scripts/ci_forward_windows.ps1`](scripts/ci_forward_windows.ps1)).
- **Unit tests** for matching, rule evaluation, the Sysmon reader, forwarding, interruption and cleanup, and the reports.

The Sysmon reader loads all 444 XML files in [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) and [olafhartong/sysmon-modular](https://github.com/olafhartong/sysmon-modular) (checked 30 November 2026) without errors. That shows it can read them, not that its answers are right.

### Linux predictions against a live kernel

[`scripts/audit_diff.py`](scripts/audit_diff.py) loads a rule set, lets `verify --level full` perform its actions and compares each prediction with the audit log. It deletes the loaded rules, so run it only on a disposable machine. Results for this version on Linux 6.18 (x86-64), counting checks that ended `covered` or `blind`:

| Rule sets | Runs | Agreed | Wrong | Undetermined |
| --- | --- | --- | --- | --- |
| Random, seeds 2 to 4 | 120 | 1,046 | 0 | 34 |
| STIG, PCI DSS 3.1 and privileged-command rules from the audit project, the file `tracecheck rules` writes, and no rules at all, each as two users | 10 | 90 | 0 | 0 |

## Limits

- It tests a short, fixed list of techniques. A host where everything is covered can still miss an attack that looks like none of them.
- The Sysmon answers have been compared with one running Sysmon (15.22 on Windows Server 2025, 2 December 2026) and one small configuration, `scripts/ci_sysmon.xml`: all 8 Windows checks agreed. Other Sysmon versions and larger configurations have not been tried.
- Linux predictions have been compared with the kernel on the CI machines: 6.8 and 7.0 on x86-64 and 7.0 on arm64 (2 December 2026). Older kernels and 32-bit systems are untested.
- The Linux account check recognises the new account by the group record (`ADD_GROUP`), which carries its name. If your rules exclude that record type, the check can say `blind` although `ADD_USER`, which carries only a number, was written.
- A forwarded copy only shows that the record is in the file you named. It says nothing about parsing, indexing or detection rules further along.
- A hard kill during `--level full` leaves test objects behind. `tracecheck cleanup` finds and removes them (see below), but only by the names and contents the checks use.
- Only run it on machines you own or have written permission to test.

## Still to do

- macOS: EndpointSecurity and the unified log.
- Blocking decoy reads on Windows before they happen, which needs a signed kernel minifilter.

Reading kernel events directly through eBPF or ETW is deliberately left out: the question here is what reaches a log, and a probe would be far more invasive.

## Development

```sh
go vet ./...
go test ./...
```

The scripts in [`scripts/`](scripts/) are the live checks the CI runs. They change audit rules and policy, so use a throw-away machine.

MIT. Written by Maak ([0xM44k](https://github.com/0xM44k)).
