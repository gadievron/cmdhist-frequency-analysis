#!/usr/bin/env python3
"""cmdhist - baseline shell command usage, then alert on changes.

The first run counts how often each command appears in every user's shell
history and saves that as the baseline. Each later run (e.g. from cron every
M minutes) prints one line per alert and updates the baseline:

  baseline first run, or the state file was lost
  new      a command never seen before on this system
  spike    a command used far more than its baseline share predicts
  watch    a command from --watch was used
  newuser  an account with no history on the last run now has some
  shrink   an account lost over a quarter of its history since the last run (wiped, cut or unreadable)
  skipped  a history file or home is not being checked (a link, unreadable, not the account's own or
           with too many different commands)
  partial  only the last 10 MB of a larger history file is being checked

The --state file is the analysis: one JSON document per machine (schema
"cmdhist/1": host, UTC time, command counts for the machine and each user,
the commands seen on the machine before, and the history files and homes skipped or partly checked),
so files collected from many machines compare directly.

Python 3 standard library only. Reads history files; writes only --state.

  cmdhist.py --watch ss,nc --state /var/lib/cmdhist.json [--syslog]
"""
import argparse
import contextlib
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
# catches bulk loss, not a few removed lines: those look like a shell's own trimming (zsh can drop about 20%)
SHRINK = 0.75           # alert when an account's history falls below this share of its last size
MAX_LINE = 1000         # only the start of a line is parsed: the program name is there
# WARNING: only this much of the end of a larger history file is checked (it raises partial once).
# Raise it for accounts with very large histories: parse time grows with it, and any user can fill
# a file up to it to slow root's run.
MAX_BYTES = 10 << 20
MAX_COMMANDS = 10000    # files with more distinct commands are skipped (they would flood alerts and the state)
MAX_SEEN = 50000        # past this, commands no longer in any history are forgotten (they may alert as new again)

HOMES = ["/root", "/var/root", "/home/*", "/Users/*", "~"]
HISTORY_FILES = [".bash_history", ".zsh_history", ".histfile", ".history",
                 ".local/share/fish/fish_history",
                 ".local/share/powershell/PSReadLine/ConsoleHost_history.txt",
                 ".config/nushell/history.txt",
                 "Library/Application Support/nushell/history.txt"]
# matched by name, so a script called ./time counts as what follows it
WRAPPERS = {"sudo", "doas", "env", "nohup", "time", "command", "exec", "nice", "builtin", "noglob"}
# with a flag not listed, its value is taken for the program: sudo -U bob, sudo --user bob, time -o file
WRAPPER_ARG_FLAGS = {"sudo": {"-u", "-g", "-C", "-h", "-a", "-p"}, "doas": {"-u", "-C", "-a"},
                     "env": {"-u", "-C", "-a"}, "nice": {"-n"}, "exec": {"-a"}}  # flags that take a value
# up to the first | ; or & that is not quoted or escaped; X=$(a;b) nc is cut at that ; so nc is missed
FIRST_COMMAND = re.compile(r"""(?:"(?:\\.|[^"\\])*"|'[^']*'|\\.|[^|;&])*""")


def history_files(homes=None):
    """Every known history file under the given home directories (globs allowed),
    mapped to the uid that owns its home. By default: HOMES plus every account's home.
    Only regular files owned by that uid count for de-duplication, so a user's symlink
    cannot hide another user's file; anything else is listed for read_history to refuse."""
    if homes is None:
        homes = HOMES + sorted({glob.escape(p.pw_dir) for p in pwd.getpwall()})
    seen, out = set(), {}
    for pattern in homes:
        for home in sorted(glob.glob(os.path.expanduser(pattern))):
            try:
                uid = os.stat(home).st_uid
            except OSError:
                continue                                  # broken link or unreachable home
            if not os.access(home, os.X_OK):              # e.g. NFS root_squash, even for root
                out[os.path.join(home, ".")] = uid        # listed once, for read_history to refuse
                continue
            for name in HISTORY_FILES:
                p = os.path.join(home, name)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue                              # absent, or in a closed subfolder: no skipped alert
                if stat.S_ISDIR(st.st_mode):
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_uid == uid:
                    if (st.st_dev, st.st_ino) in seen:
                        continue
                    seen.add((st.st_dev, st.st_ino))
                out[p] = uid
    return out


def read_history(path, uid=None):
    """Commands from a bash, zsh, fish, tcsh or plain one-per-line history file, and whether
    only its last MAX_BYTES were read (with uid; without, a larger file is an error).
    With uid, the file must be a regular file owned by uid and not a symlink: checked on the
    open file, so a user cannot swap in a link to a file only root can read."""
    flags = os.O_RDONLY | (os.O_NOFOLLOW | os.O_NONBLOCK if uid is not None else 0)
    with os.fdopen(os.open(path, flags), "rb") as f:
        st = os.fstat(f.fileno())
        if uid is not None and not (stat.S_ISREG(st.st_mode) and st.st_uid == uid):
            raise OSError(errno.EPERM, "not a regular file owned by the home's account")
        cut = uid is not None and st.st_size > MAX_BYTES
        if cut:
            f.seek(st.st_size - MAX_BYTES - 1)            # newest are last; 1 byte early keeps a whole first line
        data = f.read(MAX_BYTES + 1)                      # bounded: the file may grow or be a pipe
        if cut:
            # the first line may be half a line. edge case: deleting later lines brings older ones
            # back into view, and they count as new uses
            data = data.partition(b"\n")[2]
        elif len(data) > MAX_BYTES:
            raise OSError(errno.EFBIG, "larger than %d MB" % (MAX_BYTES >> 20))
        lines = [b.decode("utf-8", "replace") for b in data.splitlines()]   # bytes: only \n and \r end a line
    # edge cases: each line of multi-line quoted text counts as a command, and a comment that ends
    # in a backslash hides the next command
    cmds, parts = [], []
    for line in lines:
        if not parts:
            if re.match(r"#\+?\d{9,11}$|  when: |  paths:|    - ", line):
                continue                                  # timestamps, fish metadata
            line = re.sub(r"^(: \d+:\d+;|- cmd: )", "", line)  # zsh / fish prefixes
        if line.endswith("\\") and not line.endswith("\\\\"):
            parts.append(line[:-1])                       # multi-line command
            continue
        cmds.append("\n".join(parts + [line]))
        parts = []
    cmds.append("\n".join(parts))                         # a last line that ends in a backslash
    return [c for c in cmds if c.strip()], cut


def base_command(line):
    """The program a command line runs: skips VAR=x, sudo/env/etc. and paths.
    Whitespace and non-printable characters become '?', so each alert stays one line
    and shows what it holds."""
    first = FIRST_COMMAND.match(line.strip()[:MAX_LINE])[0]
    try:
        toks = shlex.split(first)
    except ValueError:
        toks = first.split()
    i, wrapper = 0, ""
    while i < len(toks):
        # edge cases: a quoted name is cut at < or >, and ((i=1)) is not counted
        t = re.split("[<>]", toks[i].strip("()"))[0] or toks[i]   # (nc), nc>file
        if re.match(r"[A-Za-z_]\w*=", t):
            i += 1
        elif os.path.basename(t) in WRAPPERS:
            wrapper, i = os.path.basename(t), i + 1
        elif wrapper == "command" and t in ("-v", "-V"):
            return wrapper                                # only looks the name up
        elif wrapper and t.startswith("-"):
            i += 2 if t in WRAPPER_ARG_FLAGS.get(wrapper, ()) else 1
        else:
            return "".join(c if c.isprintable() and not c.isspace() else "?" for c in os.path.basename(t) or t)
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


def check(prev, cur, watch, ignore=()):
    """Alerts for document cur against document prev (None on the first run).
    Commands in ignore never raise new or spike; watch still applies to them."""
    first = prev is None
    prev = prev or {"machine": {"commands": {}}, "users": {}}
    baseline = Counter(prev["machine"]["commands"])
    known = set(prev.get("seen", ())) | set(baseline)
    alerts, delta = ["alert=baseline"] if first else [], Counter()
    for user, summary in sorted(cur["users"].items()):
        was = prev["users"].get(user, {})
        old = was.get("commands", {})
        if not first and summary["total"] and not was.get("total"):
            alerts.append("alert=newuser count=%d user=%s" % (summary["total"], user))
        for cmd, n in sorted(summary["commands"].items()):
            d = n - old.get(cmd, 0)
            if d <= 0:
                continue
            delta[cmd] += d
            if cmd in watch:
                alerts.append("alert=watch cmd=%s count=%d user=%s" % (cmd, d, user))
            elif not first and cmd not in known and cmd not in ignore:
                alerts.append("alert=new cmd=%s count=%d user=%s" % (cmd, d, user))
    total, new_total = sum(baseline.values()), sum(delta.values())
    for cmd, d in sorted(delta.items()):
        if cmd in known and cmd not in ignore:
            expected = new_total * baseline[cmd] / max(total, 1)
            if d >= SPIKE_MIN and d >= SPIKE_FACTOR * expected:
                alerts.append("alert=spike cmd=%s count=%d expected=%.1f" % (cmd, d, expected))
    for user, summary in sorted(prev["users"].items()):
        left = cur["users"].get(user, {}).get("total", 0)
        if left < SHRINK * summary["total"]:
            alerts.append("alert=shrink count=%d was=%d user=%s" % (left, summary["total"], user))
    for kind in ("skipped", "partial"):
        for path, why in sorted(cur.get(kind, {}).items()):
            if prev.get(kind, {}).get(path) != why:       # once, until the reason changes
                alerts.append("alert=%s file=%s user=%s reason=%s" % (kind, path, why["user"], why["reason"]))
    return alerts


def save(path, doc):
    """Write doc as JSON to path in one step: a failed write leaves the old file as it was."""
    tmp = "%s.%d.tmp" % (path, os.getpid())               # per-run name: live runs never collide; a kill leaves it
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(doc, f, indent=1, sort_keys=True)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):                # keep the original error
            os.unlink(tmp)                                # only the file this run created
        raise


def names(text):
    """A comma-separated option as a set of command names."""
    return {n.strip() for n in text.split(",") if n.strip()}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Baseline shell command usage, then alert on changes.")
    ap.add_argument("-f", "--file", action="append", help="history file (repeatable; default: all users')")
    ap.add_argument("--state", default=os.path.expanduser("~/.cmdhist.json"),
                    help="analysis/baseline file, also the file to collect (default ~/.cmdhist.json)")
    ap.add_argument("--watch", type=names, default="", help="comma-separated commands to always alert on, e.g. ss,nc")
    ap.add_argument("--ignore", type=names, default="",
                    help="comma-separated commands that never raise new or spike alerts, e.g. ls,cd")
    ap.add_argument("--syslog", action="store_true", help="also send alerts to syslog")
    a = ap.parse_args(argv)

    files = {p: None for p in a.file} if a.file else history_files()
    sources, skipped, partial = [], {}, {}
    for path, uid in files.items():
        try:
            commands, cut = read_history(path, uid)
            counts = Counter(filter(None, map(base_command, commands)))
            del commands                                  # can be large: free it before the next file
            if len(counts) > MAX_COMMANDS:
                raise OSError(errno.EFBIG, "more than %d distinct commands" % MAX_COMMANDS)
            sources.append((user_name(os.stat(path).st_uid if uid is None else uid), counts))
            if cut:
                partial[path] = {"user": user_name(uid), "reason": "only the last %d MB checked" % (MAX_BYTES >> 20)}
        except OSError as e:
            if a.file:
                ap.error("%s: %s" % (path, e.strerror))
            # its account may shrink now; once readable again, all its commands count as new uses (can hide a spike)
            print("cmdhist: skipped %s: %s" % (path, e.strerror), file=sys.stderr)
            skipped[path] = {"user": user_name(uid), "reason": e.strerror}
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    cur = build(sources, socket.gethostname(), now)
    cur["skipped"], cur["partial"] = skipped, partial

    prev = None
    try:
        if os.path.exists(a.state):
            with open(a.state) as f:
                prev = json.load(f)
            if not isinstance(prev, dict) or prev.get("schema") != SCHEMA:
                raise ValueError("not a %s document" % SCHEMA)
        alerts = check(prev, cur, a.watch, a.ignore)
        seen = set(cur["machine"]["commands"])
        if prev:
            seen.update(prev.get("seen", ()), prev["machine"]["commands"])
        if len(seen) > MAX_SEEN:
            seen = set(cur["machine"]["commands"])
        cur["seen"] = sorted(seen)
    except (OSError, ValueError) as e:
        ap.error("state file %s: %s" % (a.state, e))
    except (KeyError, TypeError, AttributeError) as e:    # absurdly deep JSON still gives a traceback
        ap.error("state file %s: malformed (%s: %s)" % (a.state, type(e).__name__, e))

    # before saving: a failed run repeats its alerts. syslog first: a full or stalled log must not hold it up
    if alerts and a.syslog:
        import syslog
        for alert in sorted(alerts, key=lambda x: x.startswith("alert=new ")):    # a flood of new names goes last
            # escaped as on stdout: a path that is not UTF-8 must not stop the run
            syslog.syslog(syslog.LOG_WARNING, alert.encode(errors="backslashreplace").decode())
    for alert in alerts:
        print(now, cur["host"], "cmdhist:", alert)
    sys.stdout.flush()                                    # under cron output is buffered: fail now, not at exit

    try:
        save(a.state, cur)
    except OSError as e:
        ap.error("state file %s: %s" % (a.state, e))
    if prev is None:
        print("cmdhist: baseline saved to %s" % a.state)
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")     # a name the locale lacks must not stop the run
    sys.exit(main())
