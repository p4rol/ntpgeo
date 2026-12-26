# Architecture

How the pieces of ntpgeo fit together. Read this first; the other documents
go deeper on one subject each.

## What ntpgeo is

ntpgeo watches NTP traffic arriving at a server and reports where it comes
from. It is a passive observer: it reads a copy of the packets through
bpf(4), and never answers one or sends anything. It is not an NTP
implementation, and it has no effect on the time server beside it. If ntpgeo
stops, the server carries on.

Everything it knows comes from two things: the headers of the packets, and
reference files that say what an address is (its country, its network, its
kind). Those files are fetched by separate helper programs, and ntpgeo only
reads them.

## The processes

```text
             network
                |  bpf(4), inbound only, write-locked
                v
      +-------------------+
      | capture           |  _ntpgeo, chrooted, stdio bpf
      | decodes packets   |
      +-------------------+
                |  64-byte records, imsg(3)
                v
      +-------------------+      country, network, kind and
      | main              | <--- registration files, read once
      | counts, analyses, |      at start
      | draws the display |
      +-------------------+
        |              ^
        |  one job     |  control socket, /var/run/ntpgeo.sock
        |  at a time   v
        |        ntpgeoctl, ntpgeoctl live
        v
      +-------------------+
      | database writer   |  the only connection that writes
      +-------------------+
                |
                v
             SQLite  <---  ntpgeo top, countries, ...  (read-only reports)
```

Helpers run from cron as `_ntpgeo`, apart from all of this:

```text
      ntpgeo-dbip, ntpgeo-networks, ntpgeo-kinds, ntpgeo-registry,
      ntpgeo-peeringdb  --->  files in /var/db  --->  read by main
```

`ntpgeo capture` and `ntpgeo live` are the same program in the same three
processes; `live` also draws the display in the main process. A capture
started by `rcctl` has no terminal, and `ntpgeoctl live` draws the same pages
from what the main process sends it.

Why three: packets are parsed by a process that holds no files and no
network, so a parser bug reaches nothing. Only the writer can change the
database, and the code that handles everything else cannot. See
[security.md](security.md).

Every process is single-threaded. They share no memory, so there are no
locks. The main process's poll loop does everything in turn: records, keys,
control clients, the writer's queue, and one short analysis pass a second.

## The life of a packet

1. The kernel filter passes UDP to port 123. `capture_child.c` reads it from
   the BPF descriptor through libpcap.
2. `packet_parse.c` decodes the link, IP, UDP and NTP headers and decides the
   outcome: valid data, control, private, invalid or truncated. The main
   process never sees the raw packet.
3. The result becomes a fixed 64-byte record (`capture_record.c`). Up to 256
   records go to the main process as one imsg (`capture_channel.c`).
4. The main process checks every field of every record. `capture_dispatch` in
   `ntpgeo.c` hands the batch to `packet_record`, which calls `accounting.c`.
5. Accounting asks `geoip.c`, `asn_table.c`, `cloud_table.c` and
   `registry_table.c` what the address is, and counts the packet: by country,
   network, kind, version and mode, and in the address's own record
   (`source_store.h`, `seen_store.c`). `poll_scheduler.c` notes the interval
   since that address's last request, as evidence of how it polls. The
   packet is also added to its hour in `day_ring.h`, for the country, the
   network, the kind and in all: the last 24 hours that per-address ratios
   divide by the 24-hour address counts.
6. When a minute ends, `session_flush.c` freezes its counters as a job, and
   queues it for the writer.
7. `db_proc.c` sends the job over imsg. The writer checks it (`db_job.c`),
   writes one transaction (`db_writer_sql.c`), and answers.

What each count means, and what it cannot prove, is in
[measurement.md](measurement.md).

## The life of a screen

1. Once a second, `analysis_step` in the main process runs one pass of
   `analysis.c` over a copy of live state, so a redraw never walks the live
   tables. `analysis_bridge.c` does the copying, and `snapshot_store.c`
   publishes the finished result.
2. `live_redraw` collects a sample and the health figures (`collect_ui_health`)
   and passes them with the snapshot to `live_view.c`. Pages take their
   numbers only from this view, never from accounting.
3. `ui_page_dispatch.c` picks the page in `ui_context.c`'s state. The page writes
   text rows into a frame (`ui_frame.c`), and `ui_render.c` clips them to the
   terminal and adds the header, key line and colour.
4. `live_terminal.c` writes the frame, and reads the keys.

For `ntpgeoctl live`, step 2 goes over the control socket: `control.c` answers
a `CONTROL_VIEW` request with the snapshot, encoded by `control_view.c`. The
client in `attach.c` checks each length as it decodes, and from there the same
pages draw it. The client treats what arrives as untrusted.

## Reports

`ntpgeo top`, `countries` and the rest need no capture. `reports.c` opens the
database read-only through `history_query.c`, in a process of its own under
its own sandbox, and prints.

## Modules

The modules are in `src/`. The coordinator, `ntpgeo.c`, owns one instance of
each subsystem, wires them together through explicit hooks and pointers, runs
the capture loop and dispatches report commands.

### Capture process

| Module | Owns |
|---|---|
| `capture_child.c` | The unprivileged capture process |
| `packet_parse.c` | Decoding, in this process only |
| `capture_record.c` | The record format and its checks, with no I/O |

### Main process

| Module | Owns |
|---|---|
| `capture_io.c` | Opening and locking the capture device, as root |
| `capture_session.c` | The main process's side of capture: separation, channel statistics, delivery lag, kernel drops, the capture report, dropping root |
| `capture_channel.c` | The imsg(3) channel to the capture process |
| `packet_counters.c` | Outcome counters |
| `accounting.c` | Per-packet accounting: country and network attribution, live sources, the top-source heap, minute counters |
| `seen_store.c` | The 24-hour record behind distinct counts |
| `poll_scheduler.c` | Client polling evidence: recording, the dirty queue, rescans, analysis's batches |
| `session_flush.c` | Session history for the open minute, flushing minutes to the writer, the database and writer lifecycle |
| `analysis.c`, `analysis_bridge.c`, `snapshot_store.c` | Analysis in the capture loop over copies of live state, and the published snapshot |
| `settings.c` | Settings that change while capture runs: the memory budget, the live keys `i` and `M`, retention, and the answers to `ntpgeoctl` |
| `control.c`, `control_view.c` | The control socket in the poll loop, and the view sent over it |
| `sandbox.c` | The main process's final pledge(2) and unveil(2) |

### Reference data

| Module | Owns |
|---|---|
| `geoip.c` | Country lookup through libmaxminddb |
| `asn_table.c`, `asn_source.c` | The network table, and loading it from the file `ntpgeo-networks` keeps |
| `cloud_table.c` | The address kinds |
| `registry_table.c` | Registration ranges |
| `peeringdb.c` | Network names and types |
| `reference.c` | Loading these at start, and warning when one has gone stale |
| `filecheck.c` | Owner, mode and path checks on every file opened |

### Database

| Module | Owns |
|---|---|
| `db_proc.c` | The writer process, and the main process's side of its channel |
| `db_job.c` | Receiving a job and checking it |
| `db_writer.c`, `db_writer_sql.c` | The writer's queue and its SQL |
| `database.c` | The schema, upgrades and opening the file |
| `history_query.c` | Historical queries |
| `db_sql_context.c` | SQLite errors |
| `vacuum.c` | `ntpgeo vacuum` |

### Display

| Module | Owns |
|---|---|
| `live_terminal.c` | The terminal and keys |
| `live_view.c` | The figures one frame shows |
| `ui_context.c` | The display's state, and what each key does |
| `ui_page_dispatch.c` | Choosing the page |
| `ui_page_country.c`, `ui_page_networks.c`, `ui_page_sources.c`, `ui_page_protocol.c`, `ui_page_health.c`, `ui_page_kinds.c` | The six pages |
| `ui_render.c` | The header, tables, clipping and colour |
| `ui_frame.c`, `ui_output.c` | The frame buffer and writing it out |
| `ui_sort.c` | Sorting a table on any column |
| `ui_help.c` | The help text |
| `attach.c` | `ntpgeoctl live`: the client that draws a running capture |

### Everything else

| Module | Owns |
|---|---|
| `ntpgeo.c` | The coordinator, above |
| `options.c` | Command line: defaults, parsing, which options apply to which command |
| `parse.y` | `/etc/ntpgeo.conf`, read into the options before the command line (yacc, as in ntpd) |
| `ntpgeoctl.c` | `ntpgeoctl`, the same program under another name |
| `reports.c` | The report commands, read-only from the database |
| `log.c`, `log_events.c` | Messages and syslog; state changes in syslog |
| `diagnostics.c`, `shutdown_report.c` | Messages held for exit; the reports at exit |

Tests of the coordinator link `ntpgeo.c` built as `tests/coordinator.o`
through `coordinator.h`; every other test links only the modules it tests. No
test includes a `.c` file.

## Rules of the code

- **One process, one thread.** `tests/test_ownership.sh` fails if thread
  calls return.
- **One owner for each concern.** `tests/test_ownership.sh` keeps SQL, packet
  decoding, option parsing, pledges and reports out of `ntpgeo.c`, and each in
  the module above.
- **A small coordinator.** The same test holds `ntpgeo.c` to 1,650 lines.
- **Short functions.** `tests/test_style.sh` fails on a function over 80 lines
  outside `tests/`, and on new lines longer than style(9) allows.
- **Input is cleaned at the door, checked by the C parser, and cleaned again at
  the exit.** A helper writes only what it has checked, ntpgeo trusts no file
  it reads, and what is shown or printed passes through one more filter.
- **Nothing is hidden.** Loss is counted and shown; a process that dies is not
  silently restarted.
- **A fix ships with a test that fails without it.**
