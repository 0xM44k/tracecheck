#!/usr/bin/env python3
"""Compare `tracecheck`'s configuration-based predictions with a live kernel.

For each rule set, the rules are loaded with auditctl, `tracecheck verify
--level full` performs its real actions, and every prediction is compared with
what the audit log shows. A definite prediction that turns out wrong is a bug.

    sudo python3 scripts/audit_diff.py ./tracecheck --rules my.rules
    sudo python3 scripts/audit_diff.py ./tracecheck --random 100 --seed 1

Needs Linux, root, a running auditd and unlocked audit rules. It DELETES the
loaded audit rules and creates and removes accounts and files: run it only on a
disposable machine.
"""
import argparse
import json
import os
import random
import subprocess
import sys
import tempfile

SYSCALLS = ["execve", "execve,execveat", "openat", "open,openat,openat2", "connect", "fchmodat",
            "chmod,fchmod,fchmodat", "unlink,unlinkat", "all"]
DIRS = ["/etc", "/etc/cron.d", "/etc/systemd/system", "/etc/profile.d", "/tmp", "/usr", "/usr/bin",
        "/usr/lib", "/var/log"]
FILES = ["/etc/shadow", "/etc/passwd", "/usr/bin/dash", "/usr/bin/uname", "/usr/sbin/useradd"]
FIELDS = ["auid>=1000", "auid!=-1", "auid=-1", "auid=1000", "auid<1000", "uid=0", "uid!=0", "euid=0",
          "gid=0", "success=0", "success=1", "exit=-EACCES", "exit=-EPERM", "exit=0", "exit!=0",
          "a2=0x10", "a2=0x1C", "a2&0x3", "a2&0x40", "a2&=0x240", "a0=0x3"]


def rule(rng, binary):
    action = "never" if rng.random() < 0.15 else "always"
    kind = rng.random()
    if kind < 0.04:
        return "-a always,exclude -F msgtype=" + rng.choice(["CWD", "PROCTITLE", "EXECVE", "SOCKADDR", "PATH"])
    if kind < 0.06:
        return "-a never,task"
    if kind < 0.24:
        perm = "".join(rng.sample("rwxa", rng.randint(1, 3)))
        return f"-w {rng.choice(DIRS + FILES)} -p {perm}"
    parts = [f"-a {action},exit"]
    if rng.random() < 0.7:
        parts.append("-F arch=" + ("b32" if rng.random() < 0.08 else "b64"))
    names = rng.choice(SYSCALLS)
    on_path = rng.random() < 0.3
    if "-F arch" not in " ".join(parts) and names != "all":
        parts.append("-F arch=b64")
    parts.append("-S " + names)
    if on_path:
        if rng.random() < 0.5:
            parts.append("-F dir=" + rng.choice(DIRS))
        else:
            parts.append("-F path=" + rng.choice(FILES))
        if rng.random() < 0.6:
            parts.append("-F perm=" + "".join(rng.sample("rwxa", rng.randint(1, 3))))
    for field in rng.sample(FIELDS, rng.choice([0, 0, 1, 1, 2])):
        parts.append("-F " + field)
    if rng.random() < 0.07:
        parts.append("-F exe" + rng.choice(["=", "!="]) + rng.choice([binary, "/usr/bin/dash"]))
    return " ".join(parts)


def sh(*args):
    return subprocess.run(args, capture_output=True, text=True)


def run(binary, rules, auid, timeout):
    sh("auditctl", "-D")
    with tempfile.NamedTemporaryFile("w", suffix=".rules", delete=False) as f:
        f.write("-i\n-b 8192\n" + "\n".join(rules) + "\n")
    try:
        sh("auditctl", "-R", f.name)
        loaded = sh("auditctl", "-l").stdout.strip().splitlines()
        command = [binary, "verify", "--level", "full", "--yes", "--format", "json", "--timeout", timeout]
        if auid is not None:
            command = ["sh", "-c", f'echo {auid} > /proc/self/loginuid && exec "$0" "$@"'] + command
        out = sh(*command)
        return loaded, json.loads(out.stdout)
    finally:
        sh("auditctl", "-D")
        os.unlink(f.name)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("tracecheck")
    ap.add_argument("--rules", nargs="+", help="rule files to load, one comparison per file")
    ap.add_argument("--random", type=int, default=0, help="number of random rule sets")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--timeout", default="3s")
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("needs root")
    binary = os.path.abspath(a.tracecheck)
    cases = []
    for path in a.rules or []:
        with open(path) as f:
            lines = [l.strip() for l in f if l.startswith(("-a", "-A", "-w"))]
        cases += [(path, lines, None), (path, lines, 1000)]
    rng = random.Random(a.seed)
    for i in range(a.random):
        lines = [rule(rng, binary) for _ in range(rng.randint(1, 7))]
        cases.append((f"random {i}", lines, rng.choice([None, 1000])))
    if not cases:
        ap.error("give --rules or --random")
    count = {"agree": 0, "disagree": 0, "undetermined": 0}
    for name, lines, auid in cases:
        loaded, report = run(binary, lines, auid, a.timeout)
        for r in report["results"]:
            if r["status"] not in ("covered", "blind"):
                continue
            count[r["agreement"]] += 1
            if r["agreement"] == "disagree":
                print(f"WRONG {name} auid={auid} {r['id']}: predicted {r['prediction']} "
                      f"({r['prediction_reason']}), observed {r['status']}")
                for line in loaded:
                    print("    " + line)
                for hit in r.get("hits") or []:
                    print("    seen: " + hit["evidence"][:200])
    sh("auditctl", "-b", "8192")
    print(f"{len(cases)} rule set run(s): {count['agree']} predictions agreed, {count['disagree']} wrong, "
          f"{count['undetermined']} left undetermined")
    return 1 if count["disagree"] else 0


if __name__ == "__main__":
    sys.exit(main())
