# Changelog

Notable changes to cmdhist, newest first. Based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1] - 2026-12-26

_Upgrading: state files from 0.1a still load. Expect a one-time batch of alerts for what it missed or
counted under another name._

### Added

- Alerts:
  - `baseline`: first run, or the state file was lost
  - `newuser`: an account with no history on the last run now has some
  - `shrink`: an account lost over a quarter of its history since the last run
  - `skipped`: a history file or home is not being checked (skipped files were only noted on stderr)
  - `partial`: only the last 10 MB of a larger history file is being checked
- `--ignore`: commands that never raise `new` or `spike`.
- `seen`, `skipped` and `partial` in the state file.
- A cron line in the README that reports failed runs to syslog as `alert=failed`.

### Changed

- **Breaking:** `-f` refuses files over 10 MB (was 50 MB) or with more than 10,000 distinct commands.
- **Breaking:** history files with more than 10,000 distinct commands are skipped.
- Only the last 10 MB of a larger history file is checked. Files over 50 MB were skipped, and smaller ones read
  whole, so those may raise `shrink` once.
- A command that drops out of a full history file is not `new` when it returns, and a burst of it is a `spike`.
  Past 50,000 names, those no longer in any history are forgotten.
- Alerts go to syslog first (`new` ones last), then to the log, and then the state is saved, so a failed run repeats
  its alerts instead of losing them.
- The README says that an alert is a lead, not proof of compromise ([#1]).

### Fixed

- Commands counted under the wrong name, or not at all:
  - `sudo -n ss` is `ss`: each wrapper has its own list of flags that take a value
  - `/usr/bin/sudo nc` is `nc`, as are `nc>file`, `(nc)` and `X="a;b" nc`
  - `command -v nc` only looks up `nc`, so it is `command`
  - a last line that ends in a backslash is counted
  - form feeds and Unicode separators no longer split a line into two commands
- A command name that the locale cannot print no longer stops the run. Invisible characters show as `?`.
- A failed save no longer leaves a temporary file behind.
- `-f` errors always name the file, and a pipe given with `-f` is held to the size limit.

### Security

- A user could stall root's run with a long history of lines ending in a backslash.
- A user's symlink could hide another user's history.

## [0.1a] - 2026-12-22

_First release: baselines each user's commands, then alerts on `new`, `spike` and `--watch` commands._

[0.1]: https://github.com/gadievron/cmdhist-frequency-analysis/compare/0.1a...0.1
[0.1a]: https://github.com/gadievron/cmdhist-frequency-analysis/releases/tag/0.1a
[#1]: https://github.com/gadievron/cmdhist-frequency-analysis/issues/1
