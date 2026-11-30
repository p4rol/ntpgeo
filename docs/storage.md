# Storage

The database and the memory behind it: what is kept, how it is written, how
long it lasts, how it is read and what an upgrade does. This describes the
current release; what changed, and when, is at the end. Measured figures carry
the release they were measured on.

## The database

One SQLite file, by default `/var/db/ntpgeo/ntpgeo.db`, in WAL mode. The
schema version is 5 (`HISTORY_SCHEMA_VERSION` in `historical_stats.h`). Times
are UTC: a minute is seconds since the epoch divided by 60, and `*_us` columns
are microseconds since the epoch.

### Tables

| Table | Key | One row per | Holds |
|---|---|---|---|
| `schema_version` | `id` (always 1) | file | The schema version. |
| `capture_session` | `run` | capture run | Its random 32-hex `session_id`, start and end, whether it closed cleanly, and the jobs, packets and writes it lost. `run` is a small integer that keys every other per-run table. |
| `capture_minute` | `(minute, run)` | run and minute | Start, end and duration observed, whether the minute is closed and complete, its error bits (below), the packets seen at each stage, the requests, data, control, private, invalid and truncated outcomes, accepted poll intervals, and whether its address rows add up (`source_format`, `source_coverage`). |
| `capture_dimension` | `(minute, run, country, asn, family)` | run, minute, country, network and family | Requests, the five outcomes, data packets by NTP version (`v1`-`v4`) and by mode (`m1`-`m7`). |
| `capture_interval` | `(minute, run, bin)` | run, minute and poll-interval bin | How many accepted client poll intervals fell into each of the eleven bins in [measurement.md](measurement.md). |
| `source_hour` | `(minute, run, family, source)` | address, run and UTC hour | `minute` is the hour's first. Country, network, packets, mode-3 requests, first and last packet and request times, accepted intervals (count, sum and a packed eleven-bin histogram), the NTP versions it used, polling confidence flags and its first interval. |
| `source_history` | `(run, minute, family, source)` | address, run and minute | The same, a minute at a time. Written by 3.8.0 to 3.27.0; nothing writes it now, and retention empties it. |
| `traffic` | `(minute, country, family)` | minute, country and family | Accounted data packets. Read by `top`, `countries`, `country`, `rate` and `status`. |
| `minute_stats` | `minute` | minute | Accounted data packets, and so which minutes have data: the windows of `top`, `countries`, `country` and `rate` end at its newest. |

Every per-run table except `traffic` and `minute_stats` is `WITHOUT ROWID` and
keyed minute first: readers and retention select minute ranges, and the writer
knows both minute and run, so no further index is needed.

In address rows, the histogram is packed by `history_hist_pack()`: a
(bin byte, LEB128 count) pair for each non-zero bin, the empty blob for none.
In `source_history` only, NULL in `last_seen`, `client_first`, `client_last`
and `first_interval` means "the same as" `first_seen`, `first_seen`,
`last_seen` and `interval_sum`.

### Error bits

`capture_minute.errors` says why a minute is not complete. A minute with any
bit set is never counted as complete. Each bit describes only the minute it
happened in, so the minutes after a loss can be complete again.

| Bit | Meaning |
|---:|---|
| 1 | More than 3,072 country, network and family groups in the minute; the rest were not stored. |
| 2 | One of the minute's jobs failed to write, so its counts are short. |
| 4 | The clock: the minute ended before it began, the wall and monotonic clocks drifted over a second apart, or minutes were skipped before it. |
| 8 | Accounting, address or network tracking errors, or kernel drops, in the minute. |
| 16 | The writer's queue refused one of the minute's summaries. |
| 32 | Out of memory while building the job: its groups or address rows are missing. |
| 64 | A pause of over a second in reading packets during the minute, or capture failed in it. |
| 128 | An address was refused in the minute (the record limit, or allocation failures). |
| 256 | Set by the schema-4 upgrade on minutes from an older format that reports must not read. |

Two kinds of loss can belong to the minute before the one in which they are
seen, and a job then marks that earlier minute as well (its row loses
`complete`):

- Kernel drops are read about once a second, so drops found in a minute's
  first two seconds also mark the minute before.
- A pause that began in the previous minute marks it, and one noticed before
  the minute it ran into opened marks that one too.

Address rows that are missing in a later minute, because their address was
refused earlier, leave that minute's `source_coverage` at 0, so address
figures never use it. Minutes stored before 3.88.0 keep the bits they were
given.

### Views

Reports read only four views: `run_rows`, `minute_rows`, `dimension_rows` and
`source_rows`. `source_rows` joins `source_history` and `source_hour`, decodes
the "same as" NULLs, and adds `span`, the minutes a row covers (1 or 60).
`tests/test_ownership.sh` fails on a report query that names a stored table.
For a file of schema 2 or 3, `history_query.c` makes TEMP views of the same
shape, so old files read without an upgrade.

## Writing

Only the writer process (`db_proc.c`) opens the database for writing. The main
process sends it one job at a time; the checks it makes on a job are in
[security.md](security.md).

- **Every 10 seconds** the open minute's counts so far go as a job without
  address rows. Each table adds what arrives (an upsert that sums), so a
  minute is the sum of its jobs, and a restart within the same minute gets
  rows under its own run.
- **When a minute closes** a last job carries its address rows: the addresses
  active in the minute, each added into its hour's `source_hour` row
  (`ntpgeo_hist_add` adds the packed histograms). No SQL runs per packet.
- **One transaction a job**: the session row, `traffic`, the address rows,
  `minute_stats`, the minute row, dimension and interval rows, then the
  coverage check. A failed statement rolls back the whole job.
- **Complete** (`complete=1`) needs a closed minute that began and ended on
  its boundaries, with its address rows written and no error bit. Start-up
  and shutdown minutes are partial by nature. Health shows how many of the
  run's minutes were complete.
- **Coverage** (`source_coverage=1`) needs the minute's address rows to sum to
  its accounted packets and requests, with no tracking error. `stats` shows
  address figures only when every minute of its window has it.
- **The queue** holds 32 jobs and 256 MB. A summary it refuses keeps its
  counts and is offered again; a closing minute it refuses is discarded,
  logged with its minute, counted lost and reported at shutdown.
- **Connection**: WAL, `synchronous=NORMAL`, a 32 MiB page cache, and busy
  waits of at most 100 ms.

At shutdown the final partial minute is queued and the writer drained: up to
5 seconds, and up to 20 more while a job is being written. Then the writer is
cancelled: SQLite is interrupted, with a second's grace; a writer still in
kernel I/O is left to exit by itself, and its minute is counted lost. The
shutdown report, the line in syslog and the exit status count every lost
minute and packet, whether or not it reached the queue.

## Retention

After each minute it writes, the writer deletes history older than the
retention period: seven days, or `capture retention` in `/etc/ntpgeo.conf`, or
`-K`. It works in batches of 20,000 rows, each its own transaction, for at most
a second; what is left waits for the next minute, and Health shows deletion as
behind meanwhile. An hourly address row goes when its whole hour is past the
cutoff. A run goes once no minute or address row refers to it and it ended an
hour before the cutoff.

Most of the file is address rows, about 100 bytes each. At 2,300 requests a
second the file grows by about 1.5 GB a day; the production database held
7 days in 6.0 GiB on 2026-11-12. Health samples free space once a minute
(`disk_trend.h`) and estimates when the disk will be full.

## Reading

Report commands open the file read-only with SQLite's defensive settings, in
one read transaction, and never migrate, create or repair anything. A file
that is empty or not initialised is an error. Temporary data stays in memory:
the report sandbox lets no report write a file.

- **Windows** are half-open UTC minute ranges that end after the newest stored
  minute: `[newest + 1 - window, newest + 1)`. `stats` takes 5m, 1h, 6h, 24h,
  72h and 7d. Filters (`-c`, `-A`, `-4`/`-6`) apply to every section;
  coverage is always collector-wide, so a missing minute is not mistaken for
  zero filtered traffic.
- **The newest minute is often unfinished**: capture writes it every 10
  seconds, and a stop saves it partial. A minute is unfinished when a row is
  still open, a row does not cover all 60 seconds, or two runs share it.
  `stats` and `rate` then use the window that ends before it,
  when that window qualifies, and say so. They never go further back. When
  it does not qualify, the window keeps the newest minute and the totals
  keep every packet. Until 3.90.0 the unfinished minute stayed in the
  window, so the rates read N/A while capture ran.
- **Rates** are given only when every minute of the window is complete.
  Partial, missing or overlapping runs give N/A, never an extrapolation.
  `rate` counts packets in every minute, but gives a rate only when each
  minute of its window was watched whole; it shows the number of partial
  minutes. Its rolling rates end at the newest whole minute.
- **Address rows are hourly.** A row counts in a window when it overlaps it
  and its first and last packets fall inside, so address figures work in
  whole hours.
- **Runs stay apart.** Address counts combine runs; request buckets,
  lifetimes and polling keep each run separate, and an interval never
  bridges a restart.

What the figures mean is in [measurement.md](measurement.md).

## Address memory

Capture keeps one record per address it has seen, in memory, for the live
display and for each minute's address rows.

- **Records**: 576 bytes each, in blocks of 32 that never move, so pointers
  to them stay valid (`source_store.h`). An index of pointers finds them; when
  it grows, the new one fills four entries per packet and 64 per pass of the
  capture loop, and lookups use both until it is done. The old index's pages
  are released 64 at a time.
- **Budget**: `-M`, by default half of physical memory, counted as records of
  `accounting_source_record_bytes()` each. At the budget a new address drops
  the least recently seen one, never one active in the current minute, whose
  row is not yet written. If every kept address is active, the new one is not
  kept; its packets still count everywhere but in address figures, and Health
  counts it. `ntpgeoctl memory` and the `M` key change the budget while
  capture runs. Started as root, ntpgeo raises its data size limit to fit.
- **The 24-hour record** (`seen_store.c`): a small record per address seen in
  the last 24 hours, outside the budget, so distinct counts stay exact when
  full records are dropped. An address is counted once when its record is
  made, and subtracted when the record expires, 24 hours after its last
  packet by packet time.
- **Per network**: a 301-slot five-minute activity ring (4.8 KB) and a
  24-hour ring of hourly counts (`day_ring.h`, 576 bytes).
- **Tracking off** (`-N`, the `i` key): no records at all; distinct counts are
  estimated with `hll.h` in about 6 MB.

## Upgrades

Capture upgrades the file when the writer opens it; reports never do. Each
upgrade runs in transactions and resumes after a failure. No upgrade can be
undone: rolling back across one needs a backup ([releasing.md](releasing.md)).

- **To 2**: sessions, minutes, dimensions and intervals, keyed by session id.
  Older tables keep their values.
- **To 3 (3.8.0)**: address rows moved from `capture_source` to
  `source_history`, keyed by a small run number, with "same as" NULLs and the
  packed histogram, 30 minutes per transaction so the file did not grow. On a
  production copy, address storage went from 22.6 GB to 4.2 GB (98 bytes a row
  instead of 526); the move took 2,988 s, and reports before and after were
  byte-identical.
- **To 4 (3.9.0)**: `capture_session` keyed by `run`; per-run tables keyed
  minute first and `WITHOUT ROWID`; format tags replaced by error bit 256. On
  production data `capture_dimension` went from 158 to 43 bytes a row. A
  production snapshot upgraded in 0.1 s.
- **To 5 (3.28.0)**: `source_hour`, one address row per hour instead of per
  minute, about five times smaller. `source_history` stays readable until
  retention empties it.

## Measured performance

Synthetic runs on the build host, OpenBSD amd64. They show the shape of the
costs, not guarantees for a live server.

- **Page cache** (3.8.0): raising SQLite's cache from about 2 MiB to 32 MiB cut
  a 147,500-address minute's commit from 34.9 s to 19.3 s and page spills from
  513,797 to 11,293, for about 59 MiB more memory.
- **Replay** (before 3.31.0, with 744-byte records): paced runs reached 2,491,
  4,985 and 9,962 packets a second against targets of 2,500, 5,000 and 10,000.
  Growing the index for a million addresses took about 0.1 ms in the packet
  path instead of 4.8 s. 1.475 million addresses peaked near 1.45 GiB.
  The statistics added since cost about 32% of steady throughput against
  `b69c4c0`.
- `make bench-replay` runs the benchmark; `./tests/bench_replay --rate 2500
  --seconds 5` paces it, and `--sqlite` adds the database.

## What changed, and when

- 3.8.0: schema 3, smaller address rows; 32 MiB page cache.
- 3.9.0: schema 4, run-keyed tables.
- 3.28.0: schema 5, hourly address rows; the memory budget; retention
  enforced (it had never run).
- 3.29.0: the 24-hour record behind distinct counts.
- 3.31.0: address records of 576 bytes, with no copy of text.
- 3.86.0: 24-hour rings per country, network and kind.
- 3.87.0: shutdown counts minutes lost before they reached the queue.
- 3.88.0: error bits mark only the minute they happened in, and the minute
  before when found early; before, one loss left no complete minute for the
  rest of the run.
- 3.90.0: report windows leave out an unfinished newest minute when the
  window before it qualifies; `rate` counts partial minutes.
- 3.94.0: `population` removed, and with it the reports' private directory
  for temporary data and every reader of `source_minute`.
