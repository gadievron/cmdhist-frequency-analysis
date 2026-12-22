# cmdhist-frequency-analysis

A simple vibe coded script to baseline shell commands for detection of oddities and anomalies, for ARTEX and AoF detection.

Baselines shell command usage on a system, then alerts on changes.
One file, Python 3 standard library only (tested on 3.9 and 3.14, macOS; written for Linux and BSD too).

- **First run:** counts each command in every user's shell history and saves the baseline.
- **Each later run:** prints one line per alert, then updates the baseline:
  - `new`: a command never seen before on this system
  - `spike`: used at least 30 times and at least 10x what its baseline share predicts
  - `watch`: a command from `--watch` was used

Later runs print nothing when there is nothing to report.

## Use

```sh
sudo python3 cmdhist.py --watch ss,zz --state /var/lib/cmdhist.json --syslog
```

Run it once for the baseline, then again to recheck, e.g. from root's crontab every 10 minutes
(adjust the paths; on FreeBSD Python is usually `/usr/local/bin/python3`):

```
*/10 * * * * /usr/bin/python3 /opt/cmdhist.py --watch ss,zz --state /var/lib/cmdhist.json --syslog >> /var/log/cmdhist.log
```

Alert lines:

```
2026-12-22T03:11:19Z web01 cmdhist: alert=watch cmd=ss count=1 user=bob
2026-12-22T03:11:19Z web01 cmdhist: alert=new cmd=nmap count=1 user=bob
2026-12-22T03:11:19Z web01 cmdhist: alert=spike cmd=git count=35 expected=0.4
```

## Options

| Option | Meaning |
|---|---|
| `--watch ss,zz` | commands that always alert when used |
| `--state FILE` | baseline and analysis file (default `~/.cmdhist.json`) |
| `--syslog` | also send alerts to syslog (warning level) |
| `-f FILE` | read only these history files (repeatable) |

By default it reads the history in every account's home directory (from the password
database, plus `/root`, `/var/root`, `/home/*` and `/Users/*` for directory-service users):
bash, zsh, fish, tcsh/csh, PowerShell and nushell (text). Run it as root to see them all.
History moved elsewhere with `HISTFILE` is not found; pass it with `-f`.

## The analysis file

`--state` is one JSON document per machine; collect it from each machine to compare a fleet.

```json
{
 "schema": "cmdhist/1",
 "host": "web01",
 "time": "2026-12-22T03:13:18Z",
 "machine": {"total": 1200, "unique": 80, "commands": {"cd": 467, "ss": 2}},
 "users":   {"bob": {"total": 935, "unique": 61, "commands": {"cd": 400, "ss": 2}}}
}
```

- Counts are per program: `sudo`, `env`, `VAR=x` prefixes and paths are stripped, so
  `/usr/sbin/ss -tlnp` and `sudo ss` both count as `ss`.
- A user's counts combine all their history files; the user is the file's owner. Time is UTC.

## Limits

- Shells usually write history when a session ends, so commands can show up late.
- Users can edit or turn off their own history; this is not an audit trail (use auditd).
- Counts reflect what the shell keeps: bash `ignoredups`/`erasedups` and zsh `hist_ignore_all_dups`
  drop repeats, so compare machines knowing their history settings.
- Full history files drop old lines; a use that coincides with an old one dropping off is missed.
- A history file unreadable on one run is treated as all new when it becomes readable again.
- Found history files that are symlinks, not owned by the home's account, or over 50 MB are
  skipped with a note on stderr, so users cannot make root read other files (`-f` files over
  50 MB are an error).
- A hung network-mounted home blocks the run; check that runs are not piling up.

## License

MIT, see [LICENSE](LICENSE).
