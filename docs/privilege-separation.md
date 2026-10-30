# Privilege Separation Design

Status: the capture/parse split (1.1.0), the ASN download child (1.2.0)
and the database writer process (3.26.0) are implemented. Analysis still
runs on a thread in the main process; see "Process boundaries".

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

- `db_proc.c`: during capture the main process forks a database writer
  before any thread starts. The writer keeps only its socket, ignores stop
  signals, opens and prepares the database itself (SQLite handles must not
  cross `fork(2)`), then unveils only the database directory (`rwc`) and
  promises `stdio rpath wpath cpath fattr flock`.
- The main process never opens the database during capture. It unveils the
  GeoIP and ASN files and the database directory read-only and promises
  `stdio rpath` (`tty` for an interactive live view): no `wpath`, `cpath`,
  `fattr` or `flock`. A compromise of the code that handles capture records
  can no longer write the database or create files.
- The writer thread in the main process stays as the queue: it sends each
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
- The capture and download processes run as `_ntpgeo` or not at all; the
  fallback to `nobody` is gone.
- The main process refuses to start capture as root when the database
  directory, or the database or its sidecars, are owned by root or by
  another user. It used to keep root with a warning.
- `umask(077)` first thing in `main`, so the database and its sidecars are
  owner-only. A directory readable by others is a warning and shows on
  Health.
- The default ASN file is inside the database directory, which the main
  process can write after dropping root. Downloads are HTTPS only.
- The capture process's stderr is `/dev/null`; errors go over the socket.
- Users and the directory come from the package (`docs/packaging.md`).

## Implemented in 1.2.0

- `asn_fetch.c`: the ASN refresh forks a child that drops to `_ntpgeo` (or
  `nobody`), unveils only `/etc/ssl`, `/etc/resolv.conf` and `/etc/hosts`
  read-only, pledges `stdio rpath inet dns`, downloads with libcurl
  (redirects to HTTPS only), inflates the gzip stream as it arrives, and
  writes plain text to a pipe. Download and output sizes are capped; an
  incomplete gzip stream is a failure.
- The main process writes the stream to a temporary file, validates it with
  `asn_table_parse`, and renames it into place. It no longer links any
  download or decompression code paths; an object check enforces this.
- `asn_table.c`: ASN parsing and lookup as a pure module with its own fuzzer.
- Verified as root against iptoasn.com: the restricted child fetched and
  decompressed the full database (45.8 MB, 723,505 rows).

## Implemented in 1.1.0

- `capture_channel.c`: fixed 64-byte records and HELLO, RECORDS, STATS,
  END, ERROR, START and STATS_REQUEST messages over `SOCK_SEQPACKET`
  (imsg(3) since 3.27.0). Every message and field is validated; a malformed
  message is fatal.
- `capture_child.c`: the capture process. It keeps only the capture
  descriptor, the socket and stderr, chroots to `/var/empty` and becomes
  `_ntpgeo` (or `nobody`) when started as root, pledges `stdio bpf`, and
  starts reading only after the parent sends START.
- The main process opens the capture as root, forks the child, drops to the
  database directory owner, and only then opens the database, GeoIP and ASN
  data. It pledges without `bpf`.
- `capture -F file` replays a capture file through the same child, and
  `make test-capture-e2e` uses it to test the full pipeline without root.
- Verified as root on loopback with `fstat(1)`: the child, running as
  `nobody` and chrooted, held only `/dev/null`, stderr, `bpf0` and the socket;
  the main process held the database and the socket and no BPF device.


## Current state (0.29.0)

- One process opens BPF, GeoIP, the ASN file and the database, then calls
  `unveil(2)` and `pledge(2)` before handling any packet.
- Capture promises `stdio rpath wpath cpath fattr bpf flock` (plus `tty` for
  an interactive live view). Reports promise `stdio rpath flock`. No mode
  promises `unix` or `inet`: ASN downloads and GeoIP setup finish first.
- Every report, including `population`, sandboxes itself before reading rows,
  because database contents are untrusted input.
- The process never changes user ID. If it is started as root for BPF access,
  the packet parser, GeoIP lookups and SQLite writer all run as root, limited
  only by pledge and unveil.
- The packet parser (`packet_parse.c`) is a pure function with no globals and
  links standalone, so it can move into its own process unchanged.

## Threat model

Untrusted inputs are captured packets (anyone on the network), the ASN and
GeoIP files (downloaded or administrator-supplied), and stored database rows
(reports may be run against copied or damaged databases). The goal is that a
memory-safety bug triggered by any of these cannot write the database,
read other files, or keep root privileges.

## Recommended first step: drop privileges without splitting

Before any process split, drop to a dedicated unprivileged user (for example
`_ntpgeo`) in the single process after opening BPF and before the sandbox:

1. Open BPF, GeoIP, the ASN file and the database as root.
2. `setgroups(1, &gid)`, `setresgid(gid, gid, gid)`, `setresuid(uid, uid, uid)`.
3. Then `unveil` and `pledge` exactly as today.

This removes root from the parser for little code. It requires the database
directory and its WAL sidecars to be owned by that user, so it is an
installation change that needs operator agreement before release.

## Process boundaries

| Process | Holds | Pledge | Unveil |
|---|---|---|---|
| Parent (monitor) | Child PIDs, signal handling, exit status | `stdio proc` | none |
| Capture/parse | BPF descriptor only; runs `packet_parse` | `stdio bpf` | none |
| Accounting/analysis | GeoIP and ASN tables, counters, snapshots, live UI | `stdio` (`tty` for live) | none; files opened before fork |
| Writer (3.26.0) | Database handle | `stdio rpath wpath cpath fattr flock` | database directory `rwc` |

- The capture child gets no files and no network. A parser compromise can read
  packets and nothing else.
- The accounting child holds GeoIP and ASN data opened before `fork(2)` and has
  no filesystem access afterwards.
- Only the writer can touch the database, and it accepts only fixed-size
  writer jobs, never pointers or text.
- Reports stay single-process and read-only, as today.

## IPC framing

- Unix-domain `socketpair(2)` per edge, `SOCK_SEQPACKET`, so record boundaries
  survive without a length parser.
- Every record starts with `uint16_t type`, `uint16_t version`,
  `uint32_t length`, and the receiver checks all three against a fixed table
  before reading the payload.
- Capture to accounting: one record per packet carrying `struct packet_parse`
  plus the capture timestamp. Records are plain data with no pointers.
- Accounting to writer: the existing `flush_job` serialized field by field,
  with source rows sent as `source_persist_row` arrays capped by the existing
  byte-admission limit.
- A record whose type, version or length does not match is a protocol error.
  The receiver logs it once, closes that socket and exits non-zero. It never
  resynchronizes.

## Failure semantics

| Event | Behaviour |
|---|---|
| EOF from capture | Accounting performs the normal final flush and exits. |
| EOF from accounting | Writer commits the job in progress, does not start another, closes the database and exits. |
| Partial record | Cannot occur with `SOCK_SEQPACKET`; a short read is treated as a protocol error. |
| Child exits | Parent records the status, sends SIGTERM to the remaining children, waits with the existing drain deadline, then exits with the existing shutdown status rules. |
| Parent exits | Children see EOF on their sockets and follow the rows above; none outlives the parent. |
| SIGINT/SIGTERM | Parent only; it closes the capture socket, so shutdown flows downstream as EOF. |
| Restart | Not automatic. A crashed child ends the run, so loss is visible in the shutdown report instead of being hidden by a respawn. |

## Verification checklist (Phase 7, step 6)

- BPF: only the capture child holds the descriptor (`fstat(1)` after start).
- SQLite WAL sidecars: `-wal` and `-shm` are created under the writer's
  unveil and owned by the service user; `make test-sandbox` already checks
  post-pledge attribute changes.
- GeoIP and ASN files: opened read-only before fork; no process can reopen
  them afterwards.
- Temporary files: SQLite uses `temp_store=MEMORY` on every handle, so no
  temporary files appear in the database directory or `/tmp`.
- Database directory: writable only by the writer; reports need read access.
- Accounting holds no privilege: no `rpath`, `wpath`, `inet` or `bpf`, and
  runs as the unprivileged user.

## Deployment gate (Phase 7, step 8)

Process separation ships only when these tests exist and pass:

- Framing tests for every record type: wrong type, version and length, and
  oversized records.
- Shutdown tests for each failure row above, with deadlines.
- Characterization goldens unchanged apart from the version header.
- Fault-injection and soak baselines no worse than the single-process
  baselines retained under `~/ntpgeo/0.24.0/soak`.

## Sandbox details (from the man page, 3.6.0)

This was the OPENBSD section of the man page before 3.6.0; the man page now has
a short SECURITY section that links here.

Capture runs as two processes. The capture process holds only the BPF device (or capture file) and a socketpair(2) to the main process. When started as root it chroots to `/var/empty`, becomes the unprivileged user "_ntpgeo" (capture does not start without it), and promises only "stdio bpf". The descriptor it inherits is inbound only, rejects writes and is locked (3.14.0). It parses packets and sends fixed-size records that the main process validates field by field before use. The main process never reads or parses packets; once the capture process is running it drops to the owner of the database directory and promises no "bpf". If that directory, the database, or its sidecar files are owned by root or by another user, capture refuses to start and prints the chown command. Refreshing the default ASN database also runs in a separate short-lived process. It drops to the same unprivileged user, can read only `/etc/ssl`, `/etc/resolv.conf` and `/etc/hosts`, promises "stdio rpath inet dns", downloads and decompresses the file, and streams plain text back. The main process validates it with the same parser used at load time before replacing the existing database. Redirects are followed only to HTTPS. OpenBSD, after initialization capture and reporting modes restrict their filesystem view with unveil(2) and apply mode-specific pledge(2) promises. Capture needs BPF access, read access to the GeoIP and ASN files when ASN mode is enabled; live additionally promises "tty" when either standard input or standard output is a terminal. Terminal status is cached before sandboxing; redirected standard output uses an 80x24 fallback without terminal ioctls. Fully redirected live and non-live capture omit the "tty" promise; capture also promises "fattr" for SQLite WAL/shared-memory sidecar attributes after initialization. Read-only reports omit file-attribute promises. Reporting modes need read access to the database directory; capture requires it to be writable by the runtime account. Worker shutdown and writer success/failure telemetry use atomic counters. Queue state and last commit duration are protected by the queue mutex. Invalid and truncated packets do not enter successful accounting or valid header tables. Valid control/private packets enter only version/mode tables, never data-stratum or source tables.
