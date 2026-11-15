# Security

For a reviewer: what ntpgeo defends against, how, and where it stops. Every
promise below is checked against the code by `tests/test_docs.sh`.

ntpgeo runs as three processes, each single-threaded: the capture process, the
main process and the database writer. Downloads are separate programs that
run from cron and share nothing with them. See [architecture.md](architecture.md)
for how they fit together.

## Threat model

The aim: a memory-safety bug triggered by any input below cannot change the
database, read other files, send packets, or keep root.

| Input | Who controls it | First handled by | What a compromise must not reach |
|---|---|---|---|
| Captured packets | Anyone on the network | The capture process | Everything but the packets themselves |
| Capture records | A compromised capture process | The main process, field by field | The database, other files |
| Downloaded files | Their sources, or anyone who tampers with them | The helper, then ntpgeo's parser in the main process | Root, the database's contents |
| Writer jobs | A compromised main process | The writer, field by field | Files outside the database directory |
| Stored rows | Anyone who supplies a copied or damaged database | The report process | Other files, the terminal |
| Control clients | Members of group wheel | The main process | Anything beyond the requests listed below |
| The view sent to `ntpgeoctl live` | A compromised main process | `attach.c` | The client's terminal, root |

## Boundaries

| Process | Runs as | Holds | Pledge | Unveil |
|---|---|---|---|---|
| Capture | `_ntpgeo`, chrooted to `/var/empty` | The BPF descriptor (or a capture file); parses packets | `stdio bpf`, or `stdio` with a capture file | None |
| Main | The database directory's owner | Accounting, reference data, analysis, the control socket, the live display | `stdio rpath`; `stdio rpath unix` with a control socket; `stdio rpath tty` for an interactive display; `stdio rpath unix tty` with both | The country and network files, the database directory read-only |
| Database writer | As main | The only connection that writes | `stdio rpath wpath cpath fattr flock` | The database directory `rwc` |

Other programs, each a single process:

| Program | Runs as | Pledge | Unveil |
|---|---|---|---|
| Reports (`ntpgeo top`, ...) | The database directory's owner, when started as root | `stdio rpath flock`, or `stdio rpath wpath cpath flock` with a private directory for SQLite's temporary files | The database directory read-only, the country file for reports that need it |
| `ntpgeoctl` | Root or wheel | `stdio` once connected | None |
| `ntpgeoctl live` | `_ntpgeo` (or `nobody`), after reading the configuration | `stdio rpath tty` while it reads its two files, then `stdio tty` | The PeeringDB and kinds directories read-only |

- The capture process gets no files and no network. A parser compromise can
  read packets and nothing else.
- Its descriptor is inbound only, rejects writes and is locked, so a
  compromise cannot send frames: pledge's `stdio` alone would allow `write(2)`
  on a descriptor it holds.
- Only the writer can change the database, and it accepts only jobs it can
  check, never pointers. The main process has no `wpath`, `cpath`, `fattr` or
  `flock`.
- The main process adds `tty` only when standard input or output is a terminal.
  Terminal status is read before the sandbox; redirected output uses an 80x24
  fallback without terminal ioctls.
- The writer needs `fattr` for SQLite's sidecar files; read-only reports do not.

## Start-up

What is done as root, in order, in `capture_startup` in `ntpgeo.c`:

1. `umask(077)`, first thing in `main`: the database and its sidecars hold
   client addresses, so they are owner-only.
2. The configuration is read.
3. `memory_budget_setup` raises `RLIMIT_DATA`, which the processes forked
   later inherit.
4. `capture_open` opens the BPF device and applies its filter, then limits the
   descriptor while still root: `BIOCSDIRFILT` drops outbound packets, `BIOCSETWF`
   installs a write filter that rejects everything, and `BIOCLOCK` fixes these.
   Any failure stops capture.
5. `capture_session_separate` forks the capture process. It keeps only the
   descriptor, its socket and `/dev/null` as stderr, chroots to `/var/empty`,
   becomes `_ntpgeo`, pledges, and starts reading only when told to.
6. `control_setup` makes the control socket, 0660 root:wheel.
7. `capture_session_drop_privileges` drops to the database directory's owner, and
   checks that root cannot be regained. Capture refuses to run with a
   directory, database or sidecar owned by root or by another user, and prints
   the `chown` command.

Then, without root:

8. `db_open_writer` forks the writer. It keeps only its socket, ignores stop
   signals, and opens the database itself, as SQLite handles must not cross
   `fork(2)`. Then it unveils and pledges.
9. The main process opens the country file and reads the reference files, each
   through `filecheck.c`.
10. `apply_sandbox` unveils and pledges.
11. Only now is the capture process told to start.

Report commands drop root before they parse anything, and `vacuum` does so
itself. `ntpgeoctl live` drops to `_ntpgeo` once it has read the configuration.

### Reading files without root

Every program drops root before it parses a file that is not root's own, and
every file is opened through `filecheck.c`: regular file, no symbolic link,
trusted owner, not writable by group or others, its directory likewise unless
sticky, all checked on the open descriptor.

| Program | Reads as root | Drops to | Then reads | Then |
|---|---|---|---|---|
| capture, live | The configuration | The database directory's owner | Country database, IPtoASN, PeeringDB, kinds, registration | `pledge`, `unveil` |
| Reports | The configuration | The database directory's owner | The database; kinds, registration and country database for `kinds` and `countries` | Report sandbox |
| `ntpgeoctl live` | The configuration | `_ntpgeo` (or `nobody`) | PeeringDB, kinds, with only their directories unveiled | `pledge` |
| vacuum | The configuration | The database directory's owner | The database | |

The configuration is trusted only from root or the running user; reference
files also from `_ntpgeo`, their writer. The country database is checked by
path just before libmaxminddb opens it, the one remaining check-then-use; the
directory check limits who could swap it.

## Channels

Each pair of processes has one `SOCK_STREAM` socketpair, and each message is an
imsg(3): its type says what it is, and the payload limit is set on both ends,
so a longer message is rejected whole and never truncated into a valid one.

- **Capture to main.** Batches of up to 256 fixed 64-byte records, 16 KB at
  most, plain data with no pointers. `capture_record.c` holds the encoding and
  every check, with no I/O, so that it can be fuzzed alone.
- **Main to writer.** One job at a time, `DB_PROC_JOB` then `DB_PROC_DATA`
  pieces, answered by `DB_PROC_DONE`. See below.
- **Control socket.** `/var/run/ntpgeo.sock`, 0660 root:wheel, made as root and
  never reachable by path afterwards: unveil names no socket. Up to 8
  connections, each with its own imsg buffer and a 1 MB send buffer. A
  connection is closed after 10 seconds in which it neither asks for
  anything nor takes any of what it is sent, and when a view is not taken
  60 seconds after it was asked for, so a client that stops reading holds a
  view's memory for at most that long. Before closing a connection on purpose
  capture sends `CONTROL_CLOSING` with the reason, when nothing else is
  queued ahead of it. The main process's pledge gains `unix` only when there
  is a socket.

A message that fails its checks is fatal to that channel: it is never
resynchronised. On the control socket, only that connection closes.

### The writer's input

The writer treats its jobs as untrusted, because the main process parses every
downloaded file.

- `db_job_receive()` takes a job's fixed part, refusing counts over
  `HISTORY_GROUP_LIMIT` or the payload limit, then its groups and address rows
  in pieces, refusing a piece longer than what remains. A malformed message
  stops the writer.
- `db_job_valid()` runs on a complete job before `writer_run()`:
  - fields: country codes (`""`, `??` or two capitals, terminated), families,
    minutes (not 0, not past the next one), times finite and not negative, the
    session id;
  - counts: each country slot's total is its IPv4 plus IPv6 packets; in each
    group and in the minute, requests are at most the data packets, versions and
    modes are counted on the same packets, and never more than the data, control
    and private ones; the minute's outcomes cover the sum of its groups' (equal,
    or more when groups past the limit went uncounted); interval minimum at most
    maximum.
  - Differences of packet times (intervals) need only be finite: a clock stepped
    back makes them negative and the minute is still real.
- A job that fails is answered as a failed write, logged with the reason, and
  nothing of it is written.
- The pointers in `struct flush_job` are the main process's and are cleared
  before the SQL layer sees the job.

### The control socket's requests

`CONTROL_SHOW_STATUS`, `CONTROL_SHOW_MEMORY` and `CONTROL_VIEW` are empty;
`CONTROL_TRACKING` and `CONTROL_MEMORY` carry one `uint64_t`. The type and exact
length are checked with no I/O (`control_request_valid`). A wrong one, an
unknown type, a tracking value other than 0 or 1, or a header over the imsg
limit closes only that connection. Changes go through the same function as the
`i` and `M` keys, and are logged.

A capture without root has a socket only when `-S` names one. A socket another
capture answers on is left alone; a stale one is replaced; anything else at the
path is an error. The file stays after exit, as ntpd's does: the unprivileged
process cannot remove it.

The view sent to `ntpgeoctl live` is one length-prefixed block
(`control_view.c`). The decoder checks every length against what arrived and
every string for termination before anything uses it, and replaces the pointers
in it with its own.

## Failure

| Event | Behaviour |
|---|---|
| Capture process dies | The main process reads what it sent last, logs its error or "capture process exited unexpectedly", makes its final flush and exits non-zero (`make test-ui-integration`, `make test-capture-channel`). |
| Writer dies | The main process logs it once and goes on counting. Minutes from then on are not saved, are counted as lost, and the exit status says so. |
| Writer stuck | The main process shuts down its sending side, and the writer's SQLite progress handler sees the socket readable and interrupts the job. If it is stuck in kernel I/O, the main process stops waiting and counts its minute lost; the writer exits by itself when the I/O returns. |
| Main process dies | The capture process and the writer see end of file on their sockets and exit. |
| SIGINT, SIGTERM | Handled by the main process only; the others ignore them. It flushes, closes the channels, and shutdown follows as end of file. |
| Malformed message | Fatal to that channel, as above. |
| Restart | Not automatic. Loss is visible in the shutdown line and on Health, and is never hidden by a silent respawn. |

## Input checks

Packets are checked in `packet_parse.c`; what is admitted is in
[measurement.md](measurement.md). Invalid and truncated packets do not enter successful
accounting or valid header tables. Valid control and private packets enter only
the version and mode tables, never the data-stratum or source tables.

Downloaded data is cleaned by its helper, checked again by the C parser, and
cleaned once more on its way out to a terminal or report:
[reference-data.md](reference-data.md).

## Syslog

No syslog line carries a client address. State changes are logged by
`log_events.c`, rate limited, so a flood cannot fill the log.

## How to check it

- BPF: only the capture process holds the descriptor (`fstat(1)` after start).
- SQLite's `-wal` and `-shm` files are created by the writer, under its unveil.
- Capture keeps SQLite's temporary data in memory, so no temporary files appear
  in the database directory. Reports use a private directory (mode 0700).
- A root rehearsal on scratch paths is part of a release when the capture path
  changes ([releasing.md](releasing.md)).
- `make test-db-proc` covers a writer start failure, a job larger than one imsg,
  cancel and a malformed message. `make test-capture-e2e` tests the capture
  path without root, by replaying a file through the same process.

## Known limits

What is not defended, and what has not been tried:

- **No signatures on downloads.** The helpers check TLS, hosts and content, but
  none of the sources sign their files. A compromised source can supply
  plausible false data, within the limits in
  [reference-data.md](reference-data.md).
- **The helpers have no pledge or unveil.** They are Python, which needs
  `prot_exec` and `tty` under pledge to start at all, so a launcher would have
  blocked little. `_ntpgeo` is their containment, and it owns the reference
  files, so a compromised helper can change any of them.
- **libmaxminddb is third-party C, and opens its file before the sandbox.** It
  runs as the database directory's owner, not root, in the main process, which
  is pledged by the time of any lookup. It is fuzzed with mutated files.
- **One architecture.** ntpgeo is tested on amd64 only. Byte order and alignment
  on other machines are unproved.
- **No AddressSanitizer on OpenBSD.** Guard-page malloc and UBSan run there;
  AddressSanitizer runs on Linux, in CI, against the libFuzzer targets, live
  accounting among them, and the test suite but for what tests OpenBSD
  itself: BPF capture, the sandbox, the stress and soak runs. Removed address
  records stay in their blocks for
  reuse, out of malloc's sight: test builds fill them with junk and check it
  on reuse.
- **Wheel can stop tracking.** The control socket has no finer permission: any
  member of wheel can change settings.
- **Evidence, not proof.** Spoofed packets are counted as sent. ntpgeo measures
  what arrives, and an attacker can forge a country or a network. See
  [measurement.md](measurement.md).
