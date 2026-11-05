# Privilege Separation Design

ntpgeo runs as three processes, each single-threaded: the capture process,
the main process and the database writer. Downloads are separate programs that
run from cron and share nothing with them. See "Process boundaries".

The sections headed with a version record how each boundary came about.

## Implemented in 3.35.0: the control socket

Modelled on ntpd and ntpctl (checked against the OpenBSD source):

- `ntpgeoctl` is a hard link to `ntpgeo`; `main()` runs `ctl_main()` when
  `getprogname()` is `ntpgeoctl`. It connects, pledges `stdio`, sends
  fixed-size imsg requests and reads each one's replies up to
  `CONTROL_END`.
- `capture` and `live` started as root make `/var/run/ntpgeo.sock` after
  forking the capture process and before dropping privileges
  (`control_open`: umask, bind, chmod 0660, chown root:wheel, listen), as
  ntpd's engine does before its chroot. Without root there is a socket only
  when `-S` names one. A socket another capture answers on is left alone
  (`-S`: an error); a stale one is replaced; anything else at the path is
  an error. The file stays after exit, as ntpd's: the unprivileged process
  cannot remove it.
- The main process accepts in its `poll()` loop with
  `accept4(SOCK_NONBLOCK)`, up to 8 connections, one imsgbuf each. Its
  pledge gains `unix` only when there is a socket; unveil leaves no socket
  path reachable. The database writer closes the inherited listening
  descriptor with every other one at its start.
- Requests: `CONTROL_SHOW_STATUS` and `CONTROL_SHOW_MEMORY` (empty),
  `CONTROL_TRACKING` and `CONTROL_MEMORY` (one `uint64_t`). The type and
  exact length are checked (`control_request_valid`, no I/O); a wrong one,
  an unknown type, a tracking value other than 0 or 1, or a header over the
  imsg limit closes only that connection. A connection silent for 10 s is
  closed. Changes go through the same function as the `i` and `M` keys and
  are logged.

## Implemented in 3.27.0

- The capture channel uses imsg(3) on a `SOCK_STREAM` socketpair, like the
  database writer. The imsg type is the message type and the payload its
  body; the old header (type, version, count) is gone, and a record
  message's count is its length divided by the 64-byte record size.
- Both ends set the imsg payload limit to one full batch (256 records,
  16 KB). imsg rejects a longer message whole while reading, so it is never
  truncated into a valid one.
- The main process reads nonblocking and keeps one message read ahead:
  imsg reads several messages at once, and `capture_channel_pending()`
  tells the poll loop not to wait while one is already here.
- `capture_record.c` holds the record encoding and every check, with no I/O.
  The channel fuzzer takes a 32-bit type followed by the body.

## Implemented in 3.26.0

- `db_proc.c`: during capture the main process forks a database writer.
  The writer keeps only its socket, ignores stop
  signals, opens and prepares the database itself (SQLite handles must not
  cross `fork(2)`), then unveils only the database directory (`rwc`) and
  promises `stdio rpath wpath cpath fattr flock`.
- The main process never opens the database during capture. It unveils the
  GeoIP and ASN files and the database directory read-only and promises
  `stdio rpath` (`tty` for an interactive live view): no `wpath`, `cpath`,
  `fattr` or `flock`. A compromise of the code that handles capture records
  can no longer write the database or create files.
- The main process's poll loop keeps the queue: it sends each
  minute to the writer process over imsg(3) (`DB_PROC_JOB`, then the
  groups and persist rows as `DB_PROC_DATA` pieces) and waits for
  `DB_PROC_DONE`. The writer checks counts against the existing limits and
  the received length against the announced one; anything else is a
  protocol error and it stops.
- Cancel without signals: the main process shuts down its sending side; the
  writer's SQLite progress handler sees the socket readable and interrupts
  the job. If the writer is stuck in kernel I/O, the main process stops
  waiting for it and reports the loss; the writer exits on its own when the
  I/O returns.
- `make test-db-proc` covers a start failure, a job larger than one imsg,
  cancel and a malformed message.

## Implemented in 3.14.0

- The BPF descriptor is limited before the fork, in the main process while
  it is still root: `BIOCSDIRFILT` drops outbound packets, `BIOCSETWF`
  installs a write filter that rejects everything (writes fail with
  `EPERM`), and `BIOCLOCK` fixes the filter, write filter and direction.
  Any failure stops capture. The capture process's `stdio` pledge allows
  `write(2)` on descriptors it holds, so before this a parser compromise
  could have sent frames on the interface.
- The capture process and the download helpers run as `_ntpgeo` or not at
  all; the fallback to `nobody` is gone.
- The main process refuses to start capture as root when the database
  directory, or the database or its sidecars, are owned by root or by
  another user. It used to keep root with a warning.
- `umask(077)` first thing in `main`, so the database and its sidecars are
  owner-only. A directory readable by others is a warning and shows on
  Health.
- Downloads are HTTPS only.
- The capture process's stderr is `/dev/null`; errors go over the socket.
- Users and the directory come from the package (`docs/packaging.md`).

## Downloads

Nothing that captures also downloads. The reference files are fetched by
Python helpers in `/usr/local/libexec/ntpgeo/`, run from `_ntpgeo`'s crontab,
over HTTPS, with redirects to anything else refused. Each writes to a
temporary file and renames it into place, so a failed run leaves the
earlier file. ntpgeo reads the result with its own parsers and file checks.
The helpers have no pledge or unveil; `_ntpgeo` is their containment.

## Implemented in 1.1.0

- `capture_channel.c`: fixed 64-byte records and HELLO, RECORDS, STATS,
  END, ERROR, START and STATS_REQUEST messages over `SOCK_SEQPACKET`
  (imsg(3) since 3.27.0). Every message and field is validated; a malformed
  message is fatal.
- `capture_child.c`: the capture process. It keeps only the capture
  descriptor, the socket and stderr, chroots to `/var/empty` and becomes
  `_ntpgeo` when started as root, pledges `stdio bpf`, and
  starts reading only after the parent sends START.
- The main process opens the capture as root, forks the child, drops to the
  database directory owner, and only then opens GeoIP and the reference
  files. The writer opens the database. The main process pledges without
  `bpf`.
- `capture -F file` replays a capture file through the same child, and
  `make test-capture-e2e` uses it to test the full pipeline without root.
- Verified as root with `fstat(1)`: the child held only `/dev/null`, stderr,
  `bpf0` and the socket, and the main process no BPF device.


## Threat model

Untrusted inputs are captured packets (anyone on the network), the files the
helpers download (their sources, or anyone who tampers with them), clients of
the control socket (limited to wheel), and stored database rows (reports may
be run against copied or damaged databases). The goal is that a memory-safety
bug triggered by any of these cannot write the database, read other files, or
keep root privileges.

## Process boundaries

| Process | Runs as | Holds | Pledge | Unveil |
|---|---|---|---|---|
| Capture | `_ntpgeo`, chrooted to `/var/empty` | the BPF descriptor (or a capture file); parses packets | `stdio bpf`, or `stdio` with a capture file | none |
| Main | the database directory's owner | accounting, GeoIP and reference data, analysis, the control socket, the live display | `stdio rpath`; `stdio rpath unix` with a control socket; `stdio rpath tty` for an interactive display; `stdio rpath unix tty` with both | GeoIP and network files, the database directory read-only |
| Database writer | as main | the only connection that writes | `stdio rpath wpath cpath fattr flock` | the database directory `rwc` |

- The capture process gets no files and no network. A parser compromise can
  read packets and nothing else.
- Only the writer can change the database, and it accepts only jobs it can
  check, never pointers.
- Reports stay single-process, promising `stdio rpath flock`, or
  `stdio rpath wpath cpath flock` with a private directory for SQLite's
  temporary files. They read only inside the sandbox.
- `ntpgeoctl` promises `stdio`, and `ntpgeoctl live` `stdio rpath tty` while it
  reads its two files, then `stdio tty`.

## Channels

- Each pair of processes has one `SOCK_STREAM` socketpair, and each message
  is an imsg(3): its type says what it is, and the payload limit is set on both
  ends, so a longer message is rejected whole.
- Capture to main: batches of up to 256 fixed 64-byte records, validated field
  by field (`capture_record.c`). Records are plain data with no pointers.
- Main to writer: one job at a time, as `DB_PROC_JOB` and `DB_PROC_DATA`
  pieces. The writer checks counts against its limits and the received length
  against the announced one.
- A message that fails these checks is fatal to that channel: it is never
  resynchronized.

## Failure semantics

| Event | Behaviour |
|---|---|
| Capture process dies | The main process sees the channel close, reports it, makes its final flush and exits non-zero. |
| Writer dies | The main process logs it once and goes on counting. Minutes from then on are not saved, are counted as lost, and the exit status says so. |
| Main process dies | The capture process and the writer see end of file on their sockets and exit. |
| SIGINT/SIGTERM | Handled by the main process only; the others ignore them. It flushes, closes the channels, and shutdown follows as end of file. |
| Malformed message | Fatal to that channel, as above. |
| Restart | Not automatic. Loss is visible in the shutdown line and on Health, and is never hidden by a silent respawn. |

## How to check it

- BPF: only the capture process holds the descriptor (`fstat(1)` after start).
- SQLite's `-wal` and `-shm` files are created by the writer, under its unveil.
- Capture keeps SQLite's temporary data in memory, so no temporary files appear
  in the database directory. Reports use a private directory (mode 0700).
- A root rehearsal on scratch paths is part of a release when the capture path
  changes (`docs/packaging.md`).

## Sandbox details

The descriptor the capture process inherits is inbound only, rejects writes and
is locked. It parses packets and sends fixed-size records that the main process
validates field by field before use. The main process never reads or parses
packets. If the database directory, the database or its sidecar files are owned
by root or by another user, capture refuses to start and prints the chown
command.

`live` adds `tty` when either standard input or standard output is a terminal.
Terminal status is cached before sandboxing; redirected standard output uses an
80x24 fallback without terminal ioctls. The writer promises `fattr` for SQLite's
WAL and shared-memory sidecar attributes; read-only reports do not.

Invalid and truncated packets do not enter successful accounting or valid header
tables. Valid control and private packets enter only the version and mode tables,
never the data-stratum or source tables.
