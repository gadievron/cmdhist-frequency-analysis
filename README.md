# cmdhist-frequency-analysis

A simple vibe coded script to baseline shell commands for detection of oddities and anomalies, for ARTEX and AoF detection.

An alert is a smell to look into, not proof of compromise. `ss` and `zz` below are examples based on how ARTEX works,
and can be noisy: compare across your fleet before acting.

Baselines shell command usage on a system, then alerts on changes.
One file, Python 3 standard library only (tested on macOS and Ubuntu with Python 3.9, 3.12 and 3.14; written for BSD too).

- **First run:** counts each command in every user's shell history, saves the baseline and raises `baseline`
  (and reports `--watch` commands already in it, and anything it could not fully check).
- **Each later run:** prints one line per alert, then updates the baseline:
  - `baseline`: the state file was missing, so a new baseline was started
  - `new`: a command never seen before on this system
  - `spike`: used at least 30 times and at least 10x what its baseline share predicts
  - `watch`: a command from `--watch` was used
  - `newuser`: an account with no history on the last run now has some (e.g. a service account's first shell use)
  - `shrink`: an account lost over a quarter of its history since the last run (wiped, cut or unreadable)
  - `skipped`: a history file or home is not being checked (a link, unreadable, not the account's own or with
    too many different commands); raised once, and again if the reason changes
  - `partial`: only the last 10 MB of a larger history file is being checked; raised once

Later runs print nothing when there is nothing to report. Silence does not prove it is running: every
successful run updates `time` in the state file, so flag any machine whose `time` is old.

## Use

```sh
sudo python3 cmdhist.py --watch ss,zz --state /var/lib/cmdhist.json --syslog
```

Run it once for the baseline, then again to recheck, e.g. from root's crontab every 10 minutes
(adjust the paths; on FreeBSD Python is usually `/usr/local/bin/python3`):

```
*/10 * * * * /usr/bin/python3 /opt/cmdhist.py --watch ss,zz --state /var/lib/cmdhist.json --syslog >> /var/log/cmdhist.log || logger -p user.warning -t cmdhist.py "alert=failed"
```

The last part tells syslog when a run fails; while that repeats, the machine is not being checked. On Linux, start
the command with `timeout 300` so a hung run fails too. In syslog, search for `cmdhist.py: alert=`, because cron
may log the command line itself.

If the log file cannot be opened, the script does not start and only `alert=failed` is sent.
If syslog is enough, use `> /dev/null` instead.

The state file is mode 0644 for easy collection, but may hold a password mistyped at the prompt;
if you collect it as root, start the cron line with `umask 077;` to make it 0600.

Alert lines:

```
2026-12-22T03:11:19Z web01 cmdhist: alert=watch cmd=ss count=1 user=bob
2026-12-22T03:11:19Z web01 cmdhist: alert=new cmd=nmap count=1 user=bob
2026-12-22T03:11:19Z web01 cmdhist: alert=spike cmd=git count=35 expected=0.4
2026-12-22T03:11:19Z web01 cmdhist: alert=newuser count=3 user=postgres
2026-12-22T03:11:19Z web01 cmdhist: alert=shrink count=0 was=812 user=bob
2026-12-22T03:11:19Z web01 cmdhist: alert=skipped file=/home/bob/.bash_history user=bob reason=Permission denied
2026-12-22T03:11:19Z web01 cmdhist: alert=partial file=/home/amy/.bash_history user=amy reason=only the last 10 MB checked
```

## Options

| Option | Meaning |
|---|---|
| `--watch ss,zz` | commands that always alert when used |
| `--ignore ls,cd` | commands that never raise `new` or `spike` (still counted; `--watch` wins) |
| `--state FILE` | baseline and analysis file (default `~/.cmdhist.json`) |
| `--syslog` | also send alerts to syslog (warning level) |
| `-f FILE` | read only these history files (repeatable) |

By default it reads the history in every account's home directory (from the password
database, plus `/root`, `/var/root`, `/home/*` and `/Users/*` for directory-service users):
bash, zsh, fish, tcsh/csh, PowerShell and nushell (text). Run it as root to see them all.
History moved elsewhere with `HISTFILE` is not found; pass it with `-f`.

## The analysis file

`--state` is one JSON document per machine (shortened below); collect it from each machine to compare a fleet.

```json
{
 "schema": "cmdhist/1",
 "host": "web01",
 "time": "2026-12-22T03:13:18Z",
 "machine": {"total": 1200, "unique": 80, "commands": {"cd": 467, "ss": 2}},
 "users":   {"bob": {"total": 935, "unique": 61, "commands": {"cd": 400, "ss": 2}}},
 "seen":    ["cd", "nmap", "ss"],
 "skipped": {"/home/bob/.bash_history": {"user": "bob", "reason": "Permission denied"}},
 "partial": {"/home/amy/.bash_history": {"user": "amy", "reason": "only the last 10 MB checked"}}
}
```

- Counts are per program: `sudo`, `env`, `VAR=x` prefixes and paths are stripped, so
  `/usr/sbin/ss -tlnp` and `sudo ss` both count as `ss`.
- A user's counts combine all their history files; the user is the file's owner. Time is UTC.
- `seen` lists the commands seen before, so one that drops out of a full history file is not `new`
  when it comes back. Past 50,000 names, those no longer in any history are forgotten.
- `skipped` lists the history files and homes not checked on the last run, and why. A link shows as
  `Too many levels of symbolic links`.

## Limits

- **Warning: only the last 10 MB of a history file is checked.** A command with more than that added after it
  before the next run is missed, and `shrink` does not see older lines go. To check more, raise `MAX_BYTES` in
  `cmdhist.py`.
- Found history files that are symlinks or not owned by the home's account are skipped, so users cannot make
  root read other files. So are those with more than 10,000 distinct commands. A `-f` file with more than that,
  or over 10 MB, is an error.
- A history file unreadable on one run raises `skipped` and may raise `shrink`; once readable again,
  its commands count as new uses, so `watch`, `spike` or `newuser` may fire.
- A home that cannot be opened raises `skipped` once as `/home/bob/.`, then only a note on stderr each run, which
  cron mails. Expect it for other accounts' homes when not run as root, and even as root on network homes
  (NFS `root_squash`). A closed folder inside a home, such as `.config`, is missed without an alert.
- Only the first command on a line is counted: `cd /tmp && nmap` counts as `cd`, and `timeout 5 nmap`
  as `timeout`, so `--watch nmap` misses both.
- Shells usually write history when a session ends, so commands can show up late. To save after each command,
  set `PROMPT_COMMAND="history -a; $PROMPT_COMMAND"` (bash) or `setopt INC_APPEND_HISTORY` (zsh) system-wide;
  users can undo it.
- Running more often sends `watch` and `new` sooner, but `spike` needs its 30 uses within one run.
- Alerts go to syslog before the log, `new` ones last. Syslog can still lose them in a flood or an outage: forward
  over RELP, or TCP, with a disk queue. While the log is full, syslog gets the same alerts every run.
- Users can edit or turn off their own history; this is not an audit trail (use auditd).
  `shrink` catches bulk loss, not a few removed lines. A zsh set to drop repeats or not to append can raise it too.
- Counts reflect what the shell keeps: bash `ignoredups`/`erasedups` and zsh `hist_ignore_all_dups`
  drop repeats, so compare machines knowing their history settings.
- Full history files drop old lines, and a file over 10 MB moves them out of view; a use that coincides with
  an old one going is missed.
- Made-up names can still raise up to 10,000 `new` alerts per history file on each run: rotate the log by size.
- A hung network-mounted home blocks the run; check that runs are not piling up.
- Users can slow a run, and make it use a lot of memory, by filling their history files.
  If `timeout` then stops every run, nothing is checked: raise it, or lower `MAX_BYTES` so less of each file is read.

## License

MIT, see [LICENSE](LICENSE).
