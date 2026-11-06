# Storage

The database, and the memory behind it: what is kept, how it is written, how
long it lasts, and what an upgrade does. Sizes and timings carry the release
they were measured on.

## Phase 6 Safe SQLite History

Writer startup transactionally migrates legacy databases to `schema_version`
**2**, preserving `traffic`, `minute_stats`, `source_minute`, version-1 summary
tables and their old values. Old summaries default to unavailable source coverage.
Existing interval-format-0 text is unchanged, never decoded as format 1. Existing
format-1 rows retain their tag. Migrations are idempotent and roll back together
on failure. Unknown/future, corrupt, non-integer or multiple schema-version rows
are rejected before WAL/migration changes. Schema checks run again inside the
writer transaction to close the migration race.

New `capture_session` rows have independent session/metric/interval format tags,
random session IDs, observation start/end, closed state and loss diagnostics.
`capture_minute` is keyed by `(session_id, UTC minute)`, with actual start/end,
duration, open/closed state, completeness, errors and scalar outcome/interval
deltas. `capture_dimension` uses the same session/minute key plus
country/ASN/family and records requests, exclusive recognized-UDP123 outcomes,
and valid-header version/mode counts. `capture_interval` stores independently
tagged normalized eleven-bin **count deltas**, without raw packets. Restarting
in the same UTC minute creates distinct new rows, not replacement aggregates.
Legacy `source_minute` retains its prior same-minute replacement semantics;
new reports do not derive source uniques or cohorts from that unsafe mixed-run
source history.

`capture_source` is keyed by `(session_id, UTC minute, family, source)` and uses
`WITHOUT ROWID`. It stores replacement snapshots of **own-minute**, not lifetime,
data packets, accounted mode-3 requests and timestamps, country/ASN, eleven-bin
accepted interval counts/sum, the minute's observed-data version mask, confidence
flags, and the first accepted interval's predecessor/value. Source rows and
summaries commit atomically. `capture_minute.source_format/source_coverage` are
set only after source packet/request sums reconcile against the summary.

The periodic writer receives only current-minute protocol/dimension deltas,
bounded scalar interval deltas and nonzero current dimension entries, not a
copy of lifetime ASN arrays. A fixed 4,096-slot table permits up to 3,072 occupied
country/ASN/family groups per flush; capacity exhaustion marks observation
incomplete. Legacy and new source copying occurs at minute closure, not each
10-second summary. No SQLite statement or query runs per packet.

Only a closed, exactly full observed UTC minute, with its legacy source job
committed in the same transaction and no known loss/error/queue rejection, gets
`complete=1`. Startup, shutdown, current/open, clock-jump, skipped-minute and
failed-capture periods are explicitly incomplete. Protocol-invalid/truncated
observations are recorded outcomes, not by themselves collector failures.
Known BPF loss, source/ASN tracking allocation failure, accounting error, group
overflow, dispatch gaps over one second, failed enqueues or writes taint coverage.
Taint is conservative for the remaining session; it is never repaired by
guessing missing traffic. New completeness is separate from legacy
`minute_stats`, whose old semantics are unchanged.

```sh
./ntpgeo stats 5m -D /path/to/collector.sqlite
./ntpgeo stats 1h -c US -A 64500 -4 -D /path/to/collector.sqlite
./ntpgeo stats 7d -D /path/to/collector.sqlite
```

`stats WINDOW` accepts **5m, 1h, 6h, 24h, 72h, 7d**. All sections share a read
transaction and half-open UTC-minute window `[newest summary minute + 1 -
window, newest summary minute + 1)`, independent of filters. These are bucket
windows, not sub-minute reconstructions. Observation duration, missing,
partial/overlapping and incompatible minutes are printed; the newest current
minute stays partial. Totals show compatible observed mode-3 requests,
recognized outcomes, valid structural version/mode counts and known country/ASN
counts. `-c`, `-A`, `-f` apply to **every protocol/count section**; coverage remains
collector-wide so missing minutes are not mistaken for zero filtered traffic.
QPS is available only with one complete compatible session row per requested
minute. Partial, missing, overlapping-run or mixed-format coverage gives
**N/A**, not an extrapolation. Unknown country/ASN is retained as `??`/0.

All report commands now open `SQLITE_OPEN_READONLY`, configure `temp_store=MEMORY`
before OpenBSD pledge drops write promises, and use a consistent read transaction.
They never migrate, create missing databases/tables, update WAL mode or write
the main file. Read-only WAL access still requires SQLite-supported readable
WAL/shared-memory state; `immutable=1` is not used to hide concurrent changes.
Legacy `-s` commands retain their numeric reporting semantics and legacy labels.
Population filtering uses one filtered in-memory source selection for all
sections; legacy fallback also filters its lifetime, concentration and hourly
sections. No section silently reads unfiltered sources. Empty/uninitialized report databases now fail
instead of being implicitly initialized. Capture startup initializes/migrates.

Normal shutdown enqueues the final partial minute and drains the DB separately
from analysis stopping. Queue-space retry and drain each allow up to **5s**;
drain timeout cancels pending jobs, calls `sqlite3_interrupt`, and checks the
progress handler, with **1s** cancellation grace. SQLite busy waits in the writer
are limited to 100ms. If the writer process remains stuck in kernel I/O after
grace, the main process stops waiting for it and counts its minute lost; the
writer exits by itself when the I/O returns. Timeout
and lost job/accounted-packet counts are reported; bounded shutdown does not
promise unsaved data was persisted.

An enqueue failure retains counters until accepted. At rollover or final retry
exhaustion, an unavoidable discard counts lost jobs/packets, warns with the UTC
minute, taints session metadata and never produces a complete marker. Commit
failure rolls back legacy and new rows together, counts lost jobs/packets, and
taints future completeness. The writer runs retention by monotonic deadline once per
hour (including idle periods), deletes all new and legacy seven-day minute rows,
and removes orphan session metadata. No fabricated hourly/daily unique rollups
are created. DB duration/backlog and analysis duration/age highwater diagnostics
are kept in the main process's loop.

`population` reconstructs the same half-open newest-summary window as `stats`.
Country/ASN/family and optional population-only `-R SESSION_ID` filters apply to
every source section. Run IDs require exactly 32 lowercase hexadecimal digits.
Address uniques deduplicate `(family, source)` across runs; request/lifetime
buckets and polling cohorts retain `(session_id, family, source)` identity.
Polling intervals never bridge a restart. First appearances mean new/preexisting
in the selected **retained data**, not source survival or returning cohorts.
Concentration is exact for the selected observed data, not an assertion of
complete capture coverage.

Historical interval decoding requires tagged eleven-bin format 1. The first
interval crossing the lower window boundary is removed. Rows whose client
timestamps disagree with the window lose interval evidence and suppress models;
no raw timeline or sub-minute placement is invented. Packet-weighted P50 and
source-weighted cohort medians are separately labeled. Historical models require
complete compatible source coverage, one run, no incompatible/ambiguous rows,
and the same >=15m client-span/5-request/4-interval cohort with >=30 sources.
Qualified QPS uses that cohort's selected-window requests divided by the full
window duration. P25/P50/P90 are experimental bucket brackets, not confidence
intervals or device bounds. Stationarity/churn/NAT/outlier caveats remain; no
top-1% exclusion is applied.

Summary-only/legacy data explicitly reports unavailable client evidence. A
source-capable, completely covered zero-traffic window reports zero sources,
not legacy fallback. `stats` exposes source cardinalities only with complete
source coverage; `population` can disclose partial observed counts but never
fabricates a model from them. **Deferred:** source survival and ASN polling/churn
reconstruction, historical per-bin means/fingerprints, and complete-population
live concentration above the bounded snapshot. Five live pages are unchanged.

Measured amd64 additions: history protocol **152 bytes**, dimension entry **168**,
fixed dimension table **688,128**, period **416**, totals **168**, flush job
**8,664** (excluding owned arrays), historical result **288**, source-history
result **1,240**, and scalar snapshot **47,616** bytes. At most
3,072 sparse dimension entries (**516,096 bytes**) are copied per queued flush;
source rows now use **744-byte** records (+40 versus Phase 5), including queued
copies. Hash spare capacity, TEMP report tables and allocator overhead are extra.
DB write cost per accepted
job is one atomic transaction, one session upsert, one minute upsert, N nonzero
dimension upserts, up to eleven interval-bin upserts, plus legacy country/source
writes, and one replacement `capture_source` upsert per persisted source plus
source-coverage reconciliation. No lifetime ASN array is copied on the flush path.
Time/country/ASN source indexes and simultaneous legacy writes add substantial
disk and I/O cost. The writer now uses a bounded **32 MiB SQLite pager cache**
without changing WAL/NORMAL settings. In the final-schema synthetic OpenBSD
147,500-source case, increasing the cache from approximately 2 MiB to 32 MiB
reduced commit time from **34.9s to 19.3s** and spills from **513,797 to 11,293**.
Peak RSS increased by about **59 MiB**, including pager overhead. The databases
and every stored source row reconciled. This is an isolated benchmark, not a
production performance guarantee. The earlier rowid case was faster than the
later default-cache case; no `WITHOUT ROWID` speed or space benefit is claimed.
`make test-history` validates migrations, version rejection, rollback, restart,
partial/full coverage, read-only behavior, all windows/filters, retention, live
deltas, failed queue/commit coverage and normal/cancelled final writer jobs.
`make test-source-history` additionally verifies source migration/replacement,
run isolation, filters, packet/source weighting, boundary/format ambiguity,
model availability/suppression, source-write rollback, retention, drained/cancelled
source jobs, empty source-capable windows and real own-minute metadata resets.

Capture accepts `-b SIZE` to set the libpcap/BPF buffer before activation. Sizes
are bytes or use a `K`, `M`, or `G` suffix; the default is 16 MiB. After activation,
capture enables and verifies libpcap nonblocking mode; startup fails if this is
not possible. On OpenBSD, before sandboxing, it requests a 100 ms BPF partial-buffer
wait timeout (`BIOCSWTIMEOUT`) and reads the effective buffer size (`BIOCGBLEN`).
Failed timeout/buffer ioctls produce warnings rather than stopping capture.

Capture is serviced on fd readiness and by a 50 ms monotonic timer, including
when libpcap has no selectable fd. A full 512-packet dispatch schedules another
batch even if the fd is no longer readable. Each event-loop iteration performs
at most four batches with a cooperative 5 ms budget checked between batches;
one batch can exceed that budget. Pending capture work survives either limit,
but an empty or smaller batch clears continuation and idle capture waits rather
than spinning. Poll waits for the earliest service, redraw, or rate deadline.
These limits let keyboard, rendering, and accounting maintenance run between
capture bursts; they are not hard real-time guarantees.

Analysis copies live source state, computes top-source, top-ASN, and
population summaries, and publishes immutable snapshots for rendering. It
runs in the capture loop, which also owns keyboard input and terminal
rendering. Capture health displays analysis age/duration,
database backlog/last flush duration, and packet-batch duration. It also reports
nonblocking poll/timer mode, requested/effective buffer sizes, effective BPF wait
timeout, dispatch/full-batch counts, maximum dispatch-start gap, last/maximum
dispatch duration, and last/maximum packet delivery lag. An effective buffer of
0 or wait timeout of -1 means unknown (including unsupported platforms). Delivery
lag is the realtime callback time minus the packet timestamp, clamped to 0--60
seconds; clock changes or timestamp differences can distort this diagnostic.
It never controls scheduling or traffic accounting. Phase 3 uses a five-second
delivery-lag threshold to exclude late polling evidence and its stored intervals.

## Address history storage, schema 3 (3.8.0)

This supersedes the `capture_source` description and the legacy dual write in
the Phase 6 section above.

Measured on a production copy (723 captured minutes, 45.1M address rows,
101M requests), address storage was 22.6 GB: `capture_source` 14.6 GB, of which
7.4 GB were its country, ASN and time indexes, and `source_minute` 8.0 GB. Every
row and every index entry repeated the 32-character session id. Capture always
has a session, so `source_minute` was a second copy that no report read.

- `capture_run(run INTEGER PRIMARY KEY, session_id UNIQUE)` gives each session
  a small integer.
- `source_history` holds the same facts as `capture_source`, keyed by
  `(run, minute, family, source)` WITHOUT ROWID, with one index on `minute`.
  Reports filter by country and ASN after selecting the window by minute.
- NULL means "same as": `last_seen` (as `first_seen`), `client_first` (as
  `first_seen`), `client_last` (as `last_seen`) and `first_interval` (as
  `interval_sum`). Exact double equality, so it is lossless; 99.97% of rows
  have client times equal to packet times and 70% are a single packet.
- `interval_hist` is a sparse blob of (bin byte, LEB128 count) pairs; all-zero
  is the empty blob. Text that does not parse as eleven bins is kept as text so
  readers still count the row as incompatible.
- Readers only use the `source_rows` view, which decodes the NULLs, and treat
  `run` as opaque. On a schema-2 file, before or during the upgrade, readers
  create TEMP views of the same shape over `capture_source` (plus moved rows),
  with the session id as the run. `tests/test_ownership.sh` guards both rules,
  and that nothing writes `source_minute`.
- `source_minute` remains for databases that never had session history; the
  population report's legacy fallback reads it. Purge keeps expiring it.

The writer caches the current run's key and forgets it on rollback and purge.
Purge deletes `capture_run` rows with no session and no address rows.

Upgrade from schema 2 runs in `database_open`, after WAL is enabled:

1. One transaction creates the schema-3 objects; `schema_version` stays 2
   while `capture_source` exists.
2. If session history exists, `source_minute` is dropped and recreated empty,
   and the three `capture_source` secondary indexes are dropped. This frees
   pages before anything is written.
3. Each run moves in 30-minute transactions: insert into `source_history`,
   delete from `capture_source`. Freed pages are reused immediately and the
   WAL holds one chunk, so the file does not grow (the production host had
   3 GB free).
4. `capture_source` is dropped, `schema_version` becomes 3 and the WAL is
   truncated.

A failed step is rolled back, logged, and resumed at the next start; capture
continues with schema-3 writes in the meantime. The production-copy rehearsal
took 2,988 s, left the file size unchanged, passed `PRAGMA quick_check`, and
3.7.0, 3.8.0 before the upgrade and 3.8.0 after it printed byte-identical
`stats 1h`, `stats 24h`, `population -s 1` and `top -s 24` output. Address
storage became 4.2 GB (`source_history` 3.4 GB, its index 0.9 GB): 98 bytes per
row instead of 526, about 0.37 GB per captured hour instead of 1.97 GB.
Afterwards `VACUUM INTO` a file on another file system took 391 s and wrote a
4.06 GB database (from 23.97 GB) with identical `stats 24h` output.

## Run tables, schema 4 (3.9.0)

This supersedes the run-key description in the schema-3 section above
(`capture_run`) and the session-keyed per-run tables of Phase 6.

- `capture_session(run INTEGER PRIMARY KEY, session_id UNIQUE, ...)` is the
  only run table. Upgraded files keep the run numbers `capture_run` gave, so
  `source_history` is not rewritten.
- `capture_minute`, `capture_dimension` and `capture_interval` are WITHOUT
  ROWID with minute-first keys: `(minute, run)`, `(minute, run, country, asn,
  family)` and `(minute, run, bin)`. Every reader query and purge selects a
  minute range and writers know both columns, so no other index is needed.
  On 29 minutes of production traffic `capture_dimension` went from 5.08 MB
  (158 bytes per row with its two indexes) to 1.37 MB (43 bytes).
- Format tags are gone from sessions, minutes and intervals; `schema_version`
  says what a file holds. Minutes whose old tags were not all 1 carry
  `HISTORY_ERROR_INCOMPATIBLE` (256) in `errors`, which readers count exactly
  as they counted the tags; interval bins of another format are not kept (no
  report reads them). `capture_minute.interval_hist`, always empty, is gone.
- `source_history.interval_format` stays: removing it rewrites the largest
  table (a week of data and a WAL of the same size) to save one header byte
  per row, and NULL would cost the same byte.
- `source_minute` is not created in new files. Opening drops it when empty;
  purge drops it once it empties. The legacy population fallback reads it
  only when it exists and otherwise reports no legacy data.
- Readers use only the views `run_rows`, `minute_rows`, `dimension_rows` and
  `source_rows`. On schema 2 and 3 files `history_query.c` creates TEMP views
  of the same shape with the session id as the opaque run; address rows still
  in `capture_source` join `source_rows` on any schema.
  `tests/test_ownership.sh` rejects reader queries naming stored tables.

The writer upserts the session first, so every row in a job uses its run.
Purge deletes a session only when no minute or address row uses its run.

The upgrade runs inside the opening transaction: rename the old per-run
tables, create the schema-4 ones, copy (keeping `capture_run` keys, then
purge-leftover runs with address rows, then new numbers for the rest), drop
the old tables and `capture_run`. Failure rolls back and the open fails.
Any schema-2 `capture_source` rows then move as in 3.8.0. A snapshot of the
production database upgraded in 0.1 s, passed `PRAGMA quick_check`, and
3.8.0, 3.9.0 before and 3.9.0 after printed identical `stats 5m`, `stats 1h`,
`population -s 1`, `top`, `rate` and `status` output. That rehearsal found a
3.9.0 reader bug on finished schema-3 files (the compatibility view named its
run column `session_id`); `test_schema3_read_and_upgrade` now covers it.

## Address memory and storage (3.28.0)

- The address store (`source_store.h`) keeps records in recency order, an
  intrusive list moved on every packet. At the budget (`-M`, default half of
  physical memory, turned into a record count by
  `accounting_source_record_bytes()`), inserting a new address first drops
  the least recently seen one: out of the top heap and the per-address
  distributions, then out of its bucket chain; its slot is reused by the
  next insert. An address active in the current minute is never dropped
  (its row is not written yet), and nothing is dropped while the index
  migrates; a service pass catches up in slices of 256.
- Distinct counts (per country, network, version, and addresses without a
  network) are kept by the 24-hour record (`seen_store.c`, 3.29.0): one
  small record per address seen in the last 24 hours, linked to the full
  record while it is kept. An address is counted when its record is made;
  one that returns after its full record was dropped finds its record and
  is not counted again, taking back the versions already counted. A record
  expires 24 hours after its address was last seen, by packet time (so a
  capture file replays the same way), and its counts are subtracted then;
  an address still kept that returns later is counted afresh. The store is
  `source_store.h` instantiated for these records. The per-version check
  compares the counts with the number of records.
- A stored address (3.31.0) keeps no text: the address is formatted when
  shown (`live_source_text()`) and compared as bytes
  (`live_source_address_compare()`, IPv4 before IPv6), and the network name
  is a pointer into the ASN table, which stays loaded for the whole run.
  576 bytes instead of 752.
- Started as root, `memory_budget_setup()` raises `RLIMIT_DATA` to the
  budget plus 1 GB and 10%; the processes forked later inherit it.
- Address rows are hourly (schema 5, `source_hour`, keyed by the hour's
  first minute): the writer adds each minute into its hour's row with an
  upsert (`ntpgeo_hist_add` adds the packed histograms). Each minute's
  address rows are written once, when it closes. `source_rows` shows both
  tables with `span`, the minutes a row covers; readers select rows that
  overlap a window and whose first and last packets fall in it.
- Retention: after each minute the writer deletes history older than seven
  days in batches of 20,000 rows, each its own transaction, for at most one
  second; an hourly row goes when its whole hour is past the cutoff, a run an
  hour after that.
- Health samples free space once a minute (`disk_trend.h`) and estimates
  when the file system is full from the last day, or the last hour.

## Source Storage and Replay Validation

Source records stay in stable blocks of 32 records. Resizing migrates a
dual-generation chained pointer index, not all source records. Lookups consult
both generations until migration finishes; census, heap and minute persistence
visit each retained record once, independent of index migration. The callback
performs at most four migration work units; background/event-loop servicing
performs at most 64. A work unit moves one record or scans one empty bucket.
Retired index mappings release at most 64 pages per servicing chunk, outside
callbacks. Collision-heavy migration and allocation-failure recovery are
covered by `make test-source-growth`.

(Measured before 3.28.0; since 3.31.0 a stored source is 576 bytes and its
node 624: no address text or network name copy, see "Address memory and
storage" below. The figures below are the older ones.) On OpenBSD amd64 the
stored source was 744 bytes, its cold index wrapper 24 bytes, and a 32-record
block 24,592 bytes. Approximate steady-state block and pointer-index storage,
excluding allocator overhead, was:

| Retained sources | Blocks | Pointer index | Total |
|---:|---:|---:|---:|
| 100,000 | 73.3 MiB | 2 MiB | 75.3 MiB |
| 500,000 | 366.4 MiB | 8 MiB | 374.4 MiB |
| 1,000,000 | 732.9 MiB | 16 MiB | 748.9 MiB |
| 5,000,000 | 3,664.5 MiB | 64 MiB | 3,728.5 MiB |

Migration temporarily retains the previous pointer index. Polling queues,
country/ASN state, reference data, snapshots, database jobs and SQLite caches
are additional. Live source retention lasts for the process lifetime, not the
SQLite seven-day retention period. Actual RSS and write throughput must be
measured; these arithmetic budgets are not deployment guarantees.

`make test` includes the small real-callback replay reconciliation test.
`make bench-replay` runs the default unpaced synthetic population; use
`./tests/bench_replay --rate 2500 --seconds 5` for a paced run. Rates 5000 and
10000, forced growth with `--sources 190000`, and `--sqlite` are supported.
`--sqlite-cache-kib 32768` is a benchmark-only pager-cache comparison. Large
populations are guarded by physical/process memory limits; a rejected test is
not a successful performance result. Replay throughput is not measured BPF
receive capacity or proof of zero live capture loss. Keep benchmark SQLite
files isolated from production data.

Final OpenBSD offline runs achieved approximately 2,491 / 4,985 / 9,962
callbacks/sec at paced targets of 2,500 / 5,000 / 10,000. The forced index-growth
callback took about 100 microseconds rather than the previous 1.14 seconds.
In the million-source seed, index creation took about 95-108 microseconds
rather than 4.8 seconds; the maximum observed allocation callback was 4.75 ms.
The replay retained 1.475 million sources and peaked near 1.45 GiB RSS,
versus 2.23 GiB with the previous full-record hash table. A five-million-source
case was rejected before allocation for insufficient memory headroom.

There is still a CPU trade-off: equal-instrumentation basic replay against
`b69c4c0` showed about **32% lower steady-state throughput** with the additional
statistics. Reduced growth pauses and memory consumption do not erase that
regression. These short synthetic tests do not establish sustained live BPF
loss, storage capacity, or latency guarantees. Minute source snapshots still
require a census and owned copy; high-cardinality disk persistence remains
substantial even with the larger cache.

## Source storage and replay results

Source records remain at stable addresses in blocks of 32 records. A dual-generation pointer index migrates at most four work units per callback and 64 per servicing chunk. One work unit moves a record or scans an empty bucket. Retired indexes release at most 64 pages per chunk outside callbacks. Lookups use both generations until migration completes. Exact census, heap and minute persistence are independent of migration; no sources are evicted or sampled. On OpenBSD amd64, the stored source is 744 bytes, its cold wrapper is 24 bytes, and a 32-record block is 24592 bytes. Steady block and pointer-index storage is approximately 75.3 MiB for 100000 sources, 374.4 MiB for 500000, 748.9 MiB for one million, and 3728.5 MiB for five million. Allocator overhead, prior indexes during migration, writer jobs, SQLite caches, reference data and other statistics are additional. Live retention lasts for the process lifetime, not seven days. These arithmetic budgets are not RSS or deployment guarantees. The test suite includes real-callback replay reconciliation. The replay benchmark supports paced rates of 2500, 5000 and 10000 callbacks per second and larger source populations subject to memory guards. Replay throughput is not measured BPF capacity or proof of zero live loss. Paced offline targets of 2500, 5000 and 10000 achieved approximately 2491, 4985 and 9962 callbacks per second. The forced-growth callback took about 100 microseconds rather than 1.14 seconds. In the million-source seed, index creation took about 95-108 microseconds rather than 4.8 seconds; maximum observed allocation callback was 4.75ms. The replay retained 1.475 million sources and peaked near 1.45 GiB RSS, versus 2.23 GiB with the previous full-record table. The five-million-source case was rejected for insufficient memory headroom. The additional statistics still cost CPU: equal-instrumentation basic replay against b69c4c0 showed approximately 32 percent lower steady-state throughput. Smaller growth pauses and memory usage do not erase that regression. Source-minute persistence copies sources touched during the minute. If active-minute indexing allocation fails, it falls back to a retained-source census to preserve persistence semantics. Short replay tests do not establish sustained live capture or storage guarantees.

## Memory sizes measured on OpenBSD amd64

Fixed first-seen and last-seen tagged rings have 3601 and 7201 slots, respectively; last-seen retains two hours for departed comparisons. No slowly expiring 4096-source scan remains.

On OpenBSD amd64 fixed rings use 201744 bytes, country metadata 4096 bytes, request bucket counters 168 bytes, and lifetime counters 72 bytes. The worker uses a private 201744-byte ring copy. Phase 2 source entries were 480 bytes, up from 464 in Phase 1. Phase 3 entries are 688 bytes. Phase 2/3 ASN entries were 176 bytes; Phase 4 uses 296 bytes, plus a 4816-byte ring each. Phase 2 scalar snapshots were 13160 bytes; Phase 3 uses 14096 bytes and Phase 4 uses 47520 bytes, plus copied rows. Hash spare capacity, copied rows, writer snapshots, and allocator overhead are additional memory.

On OpenBSD amd64 source entries are 688 bytes, including a 256-byte cumulative profile. Minimal analysis input is 224 bytes, work record 264 bytes, and summary 976 bytes. The fixed queue uses 81920 bytes and polling worker scratch 67584 bytes, in addition to Phase 2's 201744-byte ring scratch. Those are prototype measurements before stable-block storage; spare pointer buckets no longer hold full source records. Current memory budgets are described under SOURCE STORAGE. No authoritative physical-device counts are provided.

On OpenBSD amd64 the one-byte mask occupies padding: source size remains 688 bytes. Cross-tabs use 2088 bytes, version population 128 bytes, shared packet/source version arrays 80 bytes per group, and outcomes 40 bytes per group. The Phase 4 global/snapshot block is 2704 bytes. ASN scalar entries grow from 176 to 296 bytes; activity rings stay 4816 bytes, including for validation-only ASN aggregates. Country metadata grows from 16 to 136 bytes per slot, or 34816 bytes total. Scalar snapshots are 47520 bytes plus copied source/ASN rows. Spare capacity, writer snapshots, and allocator overhead are additional.

On OpenBSD amd64 source entries are 704 bytes, client profile 272 bytes, summary 1056, and scalar snapshot 47600 bytes. The added per-source cache is two uint64_t scalars, 16 bytes, not an array. Two shared five-element uint64_t arrays total 80 bytes. The temporary result is 120 bytes; input/batch/dirty-queue sizes are unchanged. At one million retained sources the existing hash needs 2097152 slots, about 1.375 GiB raw source table and 32 MiB more than Phase 4. Spare capacity, copied rows, other buffers, and allocator overhead are extra.

On OpenBSD amd64 dimension entries are 168 bytes, fixed 4096-slot table 688128 bytes, period 416 bytes, totals 168 bytes, flush job 8664 bytes plus owned arrays, historical result 288, source-history result 1240, and scalar snapshot 47616 bytes. At most 3072 nonzero dimension groups, 516096 bytes, are copied per job. Source records are 744 bytes, 40 more than Phase 5; queued copies grow too. Spare capacity, report TEMP tables and allocator overhead are additional. Each accepted job performs one transaction, session and minute upserts, nonzero dimension upserts and up to eleven interval-bin upserts, plus legacy country/source writes, one new source upsert per persisted source, and source-coverage reconciliation. Additional time/country/ASN indexes and legacy dual writes increase disk/I/O cost. A synthetic 147500-source OpenBSD fixture with the final schema measured 34.9s per commit with the approximately 2 MiB default cache and 19.3s with a 32 MiB cache. The writer uses the bounded 32 MiB pager cache; WAL/NORMAL behavior is unchanged. Spills fell from 513797 to 11293; measured peak RSS increased about 59 MiB. All stored rows reconciled. These are isolated benchmarks, not production performance certification. No WITHOUT ROWID speed or space benefit is claimed.
