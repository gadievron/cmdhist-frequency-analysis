#!/usr/bin/env python3
"""cmdhist - baseline shell command usage, then alert on changes.

The first run counts how often each command appears in every user's shell
history and saves that as the baseline. Each later run (e.g. from cron every
M minutes) prints one line per alert and updates the baseline:

  new    a command never seen before on this system
  spike  a command used far more than its baseline share predicts
  watch  a command from --watch was used

The --state file is the analysis: one JSON document per machine (schema
"cmdhist/1": host, UTC time, command counts for the machine and each user),
so files collected from many machines compare directly.

Python 3 standard library only. Reads history files; writes only --state.

  cmdhist.py --watch ss,nc --state /var/lib/cmdhist.json [--syslog]
"""
import argparse
import errno
import glob
import json
import os
import pwd
import re
import shlex
import socket
import stat
import sys
import time
from collections import Counter

SCHEMA = "cmdhist/1"
SPIKE_MIN = 30          # a spike needs at least this many new uses
SPIKE_FACTOR = 10       # and this many times the uses its baseline share predicts
MAX_LINE = 1000         # only the start of a line is parsed: the program name is there
MAX_BYTES = 50 << 20    # larger history files are skipped (a sparse file could exhaust memory)

HOMES = ["/root", "/var/root", "/home/*", "/Users/*", "~"]
HISTORY_FILES = [".bash_history", ".zsh_history", ".histfile", ".history",
                 ".local/share/fish/fish_history",
                 ".local/share/powershell/PSReadLine/ConsoleHost_history.txt",
                 ".config/nushell/history.txt",
                 "Library/Application Support/nushell/history.txt"]
WRAPPERS = {"sudo", "doas", "env", "nohup", "time", "command", "exec", "nice", "builtin", "noglob"}
WRAPPER_ARG_FLAGS = {"-u", "-g", "-n", "-C", "-h", "-a"}


def history_files(homes=None):
    """Every known history file under the given home directories (globs allowed),
    mapped to the uid that owns its home. By default: HOMES plus every account's home."""
    if homes is None:
        homes = HOMES + sorted({glob.escape(p.pw_dir) for p in pwd.getpwall()})
    seen, out = set(), {}
    for pattern in homes:
        for home in sorted(glob.glob(os.path.expanduser(pattern))):
            for name in HISTORY_FILES:
                p = os.path.join(home, name)
                real = os.path.realpath(p)
                if os.path.isfile(p) and real not in seen:
                    seen.add(real)
                    out[p] = os.stat(home).st_uid
    return out


def read_history(path, uid=None):
    """Commands from a bash, zsh, fish, tcsh or plain one-per-line history file.
    With uid, the file must be a regular file owned by uid and not a symlink: checked on the
    open file, so a user cannot swap in a link to a file only root can read."""
    flags = os.O_RDONLY | (os.O_NOFOLLOW | os.O_NONBLOCK if uid is not None else 0)
    with os.fdopen(os.open(path, flags), "rb") as f:
        st = os.fstat(f.fileno())
        if uid is not None and not (stat.S_ISREG(st.st_mode) and st.st_uid == uid):
            raise OSError(errno.EPERM, "not a regular file owned by the home's account")
        if st.st_size > MAX_BYTES:
            raise OSError(errno.EFBIG, "larger than %d MB" % (MAX_BYTES >> 20))
        lines = f.read().decode("utf-8", "replace").splitlines()
    cmds, buf = [], ""
    for line in lines:
        if not buf:
            if re.match(r"#\+?\d{9,11}$|  when: |  paths:|    - ", line):
                continue                                  # timestamps, fish metadata
            line = re.sub(r"^(: \d+:\d+;|- cmd: )", "", line)  # zsh / fish prefixes
        buf += line
        if buf.endswith("\\") and not buf.endswith("\\\\"):
            buf = buf[:-1] + "\n"                         # multi-line command
            continue
        if buf.strip():
            cmds.append(buf)
        buf = ""
    return cmds


def base_command(line):
    """The program a command line runs: skips VAR=x, sudo/env/etc. and paths.
    Whitespace and control characters become '?', so each alert stays one line."""
    first = re.split(r"\|\||&&|[|;&]", line.strip()[:MAX_LINE], maxsplit=1)[0].strip()
    try:
        toks = shlex.split(first)
    except ValueError:
        toks = first.split()
    i, wrapper = 0, ""
    while i < len(toks):
        t = toks[i]
        if re.match(r"[A-Za-z_]\w*=", t):
            i += 1
        elif t in WRAPPERS:
            wrapper, i = t, i + 1
        elif wrapper and t.startswith("-"):
            i += 2 if t in WRAPPER_ARG_FLAGS else 1
        else:
            return re.sub(r"[\s\x00-\x1f\x7f]", "?", os.path.basename(t) or t)
    return wrapper


def user_name(uid):
    """Account name for a uid (falls back to the number)."""
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def summarize(counts):
    return {"total": sum(counts.values()), "unique": len(counts), "commands": dict(counts)}


def build(sources, host, now):
    """The standard document: sources is a list of (user, {cmd: count})."""
    machine, users = Counter(), {}
    for user, counts in sources:
        machine.update(counts)
        users.setdefault(user, Counter()).update(counts)
    return {
        "schema": SCHEMA,
        "host": host,
        "time": now,
        "machine": summarize(machine),
        "users": {u: summarize(c) for u, c in sorted(users.items())},
    }


def check(prev, cur, watch):
    """Alerts for document cur against document prev (None on the first run)."""
    first = prev is None
    prev = prev or {"machine": {"commands": {}}, "users": {}}
    baseline = Counter(prev["machine"]["commands"])
    alerts, delta = [], Counter()
    for user, summary in sorted(cur["users"].items()):
        old = prev["users"].get(user, {}).get("commands", {})
        for cmd, n in sorted(summary["commands"].items()):
            d = n if first else n - old.get(cmd, 0)
            if d <= 0:
                continue
            delta[cmd] += d
            if cmd in watch:
                alerts.append("alert=watch cmd=%s count=%d user=%s" % (cmd, d, user))
            elif not first and baseline[cmd] == 0:
                alerts.append("alert=new cmd=%s count=%d user=%s" % (cmd, d, user))
    total, new_total = sum(baseline.values()), sum(delta.values())
    for cmd, d in sorted(delta.items()):
        if baseline[cmd]:
            expected = new_total * baseline[cmd] / total
            if d >= SPIKE_MIN and d >= SPIKE_FACTOR * expected:
                alerts.append("alert=spike cmd=%s count=%d expected=%.1f" % (cmd, d, expected))
    return alerts


def main(argv=None):
    ap = argparse.ArgumentParser(description="Baseline shell command usage, then alert on changes.")
    ap.add_argument("-f", "--file", action="append", help="history file (repeatable; default: all users')")
    ap.add_argument("--state", default=os.path.expanduser("~/.cmdhist.json"),
                    help="analysis/baseline file, also the file to collect (default ~/.cmdhist.json)")
    ap.add_argument("--watch", default="", help="comma-separated commands to always alert on, e.g. ss,nc")
    ap.add_argument("--syslog", action="store_true", help="also send alerts to syslog")
    a = ap.parse_args(argv)

    files = {p: None for p in a.file} if a.file else history_files()
    sources = []
    for path, uid in files.items():
        try:
            counts = Counter(filter(None, map(base_command, read_history(path, uid))))
            sources.append((user_name(os.stat(path).st_uid if uid is None else uid), counts))
        except OSError as e:
            if a.file:
                ap.error(str(e))
            print("cmdhist: skipped %s: %s" % (path, e.strerror), file=sys.stderr)
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    cur = build(sources, socket.gethostname(), now)

    prev = None
    try:
        if os.path.exists(a.state):
            with open(a.state) as f:
                prev = json.load(f)
            if not isinstance(prev, dict) or prev.get("schema") != SCHEMA:
                raise ValueError("not a %s document" % SCHEMA)
        try:
            alerts = check(prev, cur, {w.strip() for w in a.watch.split(",") if w.strip()})
        except (KeyError, TypeError, AttributeError) as e:
            raise ValueError("malformed (%s: %s)" % (type(e).__name__, e))
        tmp = "%s.%d.tmp" % (a.state, os.getpid())     # per-run name: concurrent runs never collide
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644), "w") as f:
            json.dump(cur, f, indent=1, sort_keys=True)
        os.replace(tmp, a.state)
    except (OSError, ValueError) as e:
        ap.error("state file %s: %s" % (a.state, e))

    if prev is None:
        print("cmdhist: baseline saved to %s" % a.state)
    for alert in alerts:
        print(now, cur["host"], "cmdhist:", alert)
    if alerts and a.syslog:
        import syslog
        for alert in alerts:
            syslog.syslog(syslog.LOG_WARNING, alert)
    return 0


if __name__ == "__main__":
    sys.exit(main())
