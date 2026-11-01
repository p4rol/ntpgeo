# ntpgeo Design and Measurement Semantics

How ntpgeo admits, accounts, analyses and stores NTP traffic. The README covers
building, running and reports; this document explains what the numbers mean
and the guarantees behind them. Privilege separation is described in
`privilege-separation.md`, releases in `release-and-rollback.md`.

## Phase 1 Admission Semantics

The capture filter selects UDP destination port 123, not exclusively client
requests. Capture uses a 512-byte snaplen and distinguishes captured bytes
(`caplen`) from the reported wire frame length (`len`). Declared IP/UDP/PPPoE
lengths must fit their wire envelope. Missing captured header/payload bytes are
capture truncation, not proof of malformed wire traffic. Incomplete UDP payloads
are not admitted, even if the base NTP header is visible; missing harmless
link-layer padding after a complete UDP payload does not prevent admission.

Only structurally valid data headers in modes 1-5 enter country, family, source,
and inter-arrival accounting. Versions 1-4 and data strata 0-16 are supported.
Shared mode labels are 0 reserved, 1 symmetric-active, 2 symmetric-passive,
3 client, 4 server, 5 broadcast, 6 control, and 7 private. Data stratum 0 means
unspecified (or KoD in an appropriate server response), 1 primary, 2-15 secondary,
and 16 unsynchronized. Stratum 16 is a structurally supported header, not a
claim of a usable time source.

Mode 6 needs its own 12-byte control header and a count that fits the UDP wire
payload. Mode 7 uses the ntpd private-format eight-byte header, 12-bit item count
and size, and zero reserved size bits; the declared item body must fit the wire
payload. Control/private flags, opcodes, and implementation IDs are not decoded
as data stratum or assumed to identify client requests. These packets are
classified separately and never enter source/inter-arrival inference. Admission
is structural only: checksums, authentication, extensions, opcode semantics,
and full protocol validity are not verified.

Page 6 (Health) prioritizes monotonic capture uptime, exclusive outcome counts, valid/
invalid/truncated percentages (denominator: recognized UDP123), and absolute
reconciliation gaps. Its equations are:

- `seen = pre-NTP reject + pre-NTP capture truncated + ignored + UDP123`
- `UDP123 = valid data + control + private + invalid + truncated`
- `valid data = accounted + accounting failed`

Country, family, source, mode/version, and data-stratum totals are checked separately. Zero gaps
do not establish DB durability or absence of BPF loss. Source allocation failures
can produce a source gap while country accounting succeeds. Detailed reasons
are shown when terminal height permits; reasons may overlap but are not added
to exclusive outcomes. Visible invalid fields or impossible declared wire
lengths take precedence over capture truncation; the separate capture-short
diagnostic records every callback with `caplen < len`.

`Requests (mode 3)` is a new session-only count of valid client headers before
accounting, distinct from admitted data packets and their packet-rate display.
Phase 1 did not change database schema or stored values. **Legacy SQLite rows are
untyped**: older collectors could account invalid/truncated/control/private
traffic. Historical packet counts and intervals cannot be reinterpreted as
validated data, mode-3 requests, or verified polling; reports may mix old and new
semantics in the same reporting window.

## Phase 2 Session Observability

Live metrics use callback-delivery monotonic time, not packet timestamps or wall
clock. The Health page rates view (`r`) shows separate lanes for valid mode-3 client requests (before
accounting) and successfully accounted data packets (modes 1-5). Each lane has
1/5/15-minute rolling counts and rates, session totals/rate, and an observed
peak trailing-minute count/rate with its monotonic session-relative ending time.
Rolling rates use exact counts in completed one-second buckets, ending at the
snapshot's second boundary; the current partial second contributes only to
session totals/rates. Rates are N/A until the full window consists of captured
complete seconds. Peak windows at capture startup may have partial collector
coverage; peaks count observed traffic, not an assertion about traffic before
capture. Session rates use actual nanosecond elapsed time. All metrics carry
one immutable snapshot as-of time and age; idle refresh still expires windows.

Activity windows of 1/5/15/30/60 minutes count retained data-source addresses.
They are exact at one-second resolution, include the current observed second,
and use `[asof - W + 1, asof]`. New means first retained observation in that
window. Departed means the latest observation is in the preceding W-second
window, with none in the current window; it does not mean permanently gone.
The displayed churn fraction is `(new + departed) / (active + departed)` and is
N/A until two activity windows have been observed. It does not count
returning old addresses as new. Observed returning is `active - new`, not a
survival cohort. Survival remains deferred. First-seen tags use 3,601 slots and last-seen
tags 7,201 slots, retaining two hours for the 60-minute departed comparison.
Updating a source removes its previous last-seen contribution only when the
slot's tag still matches. No 4,096-source expiration scan remains.

On page 5, `b` switches between the overview and bucket detail. Request/source
buckets use successfully accounted, retained **mode-3 requests**, not all data:
1, 2-5, 6-20, 21-100, 101-1000, 1001-10000, and >10000. Each row shows source,
mode-3 request, and data-packet counts with percentages. Their denominators are
respectively all retained mode-3 sources, all retained mode-3 requests, and all
accounted data packets. Sources with zero mode-3 requests are shown separately.
Nine observed-lifetime buckets use monotonic second-tick last-seen minus first-seen:
<1m, 1-5m, 5-15m, 15-30m, 30-60m, 1-6h, 6-12h, 12-24h, and >24h.
Exactly 24 hours belongs to 12-24h; longer buckets are N/A when capture is too
young. These are observed lifetimes, not source survival.

Country rows show insertion-only retained unique sources and successfully
accounted mode-3 requests/source (`M3/src`), N/A with zero sources. Country count
and top-2/top-5 packet shares exclude the `??` bucket from country ranking,
but use all accounted data as share denominator. ASN rows add exact
five-minute activity and data packets/source; `a` sorts active5 and `r` sorts
packets/source, preserving `s`, `P`, and `S`. Packet/source ordering uses exact
integer-ratio comparison. Known-ASN top-3/top-5/top-10 shares use all accounted
data as denominator, including traffic without a known ASN. Each ASN allocates
one 301-slot activity ring on first insertion, not per packet.

Source concentration uses the exact top-1,024 heap at one immutable as-of stamp,
with no source tracking allocation loss. Top 10/100/1,000 shares remain exact
for large populations. A rank containing the whole population has 100% share.
Top 1% is available when ceil(N/100) fits in the heap; bottom 90% is the exact
complement of the top ceil(N/10) when that rank fits. Only unavailable ranks
show N/A, including top 10,000 for populations larger than 10,000. No sampled
rank or missing tail is invented. Percentile ranks use ceil(N/100) and
floor(0.9*N); concentration describes accounted data, not qualified mode-3 QPS.
Activity/unique-source metrics describe retained addresses, not devices; source
allocation failures explicitly disclose incomplete tracking.

Page 6 (Health) reports IPv6 decoder availability, DLT, filter installation, and observed
IPv6 data separately. Zero observed IPv6 packets does not mean IPv6 is disabled.
The BPF filter remains `udp dst port 123`; IPv6 extension-header inclusion in the
filter is not guaranteed even when the decoder supports those headers.
Phase 2 statistics are session-only and did not change SQLite. Historical
reports retain Phase 1's legacy-data caveat. Phase 3 client polling evidence is
described below; no device estimator has been implemented. Experimental device
scenarios are removed, including historical scenarios based on legacy intervals.
The legacy hourly first-seen column is labeled `preexisting`, not a returning
cohort; its SQL calculation is unchanged.

Fixed global rings consume 201,744 bytes, country metadata 4,096 bytes,
request bucket counters 168 bytes, and lifetime counters 72 bytes. The worker
uses a 201,744-byte private ring copy; it scans fixed rings outside callbacks and
sorts only immutable source/ASN/country copies. Phase 2 source entries were 480 bytes
(Phase 1: 464; Phase 3/4: 688), ASN scalar entries were 176 bytes in Phase 2/3
(296 in Phase 4), plus a 4,816-byte activity ring per
tracked ASN on OpenBSD amd64. Hash-table spare capacity, copied source/ASN rows,
writer queue snapshots and allocator overhead are extra. Each published scalar
snapshot was 13,160 bytes in Phase 2 and 14,096 in Phase 3 (47,520 in Phase 4), plus copied rows.
`make test-stats` runs pure ring and real callback/snapshot integration tests,
including long idle gaps, tag reuse, bucket edges, 100,000 synthetic source
histogram updates and a 20,003-source capture-free integration population.

## Phase 3 Client Polling Evidence

On page 5, `p` cycles **observed client intervals**, **inferred source polling
cohorts**, and the Phase 2 overview; `b` still selects request/lifetime buckets.
Only structurally admitted, successfully accounted, retained **mode-3 client
observations** contribute intervals. Modes 1/2/4/5 do not change the client's
previous timestamp, and control/private/invalid/truncated packets do not enter
inference. The packet's capture timestamp defines the interval; dedicated
monotonic first/last client ticks define cohort observation span.

The eleven explicit second bins are <8, 8-16, 16-32, 32-64, 64-128, 128-256,
256-512, 512-1024, 1024-2048, 2048-3600, and >=3600. Interior ranges include their
lower bound and exclude their upper bound. The last bin is labeled overflow
and accepts long SNTP intervals through **24h inclusive**; intervals over 24h
are explicitly excluded and rebase the next comparison. Session count/sum/hist
and each source's cumulative count/sum/11-bin histogram never reset or subtract
at minute rollover. Separate minute counters/histograms are persisted, assigning
a cross-minute interval to the later client observation's minute.

Polling exclusions have explicit counters. Timestamp reversal is rejected while
retaining the previous high-water timestamp. Delivery lag over five seconds
excludes that observation and breaks the previous-timestamp chain, preventing a
bridge across late observations. Changed BPF/interface drop counters, sampled
outside callbacks once per second, advance a known-capture-gap epoch; the next
client comparison across a changed epoch is excluded and rebased. Loss detection
is delayed and does not retroactively repair previously accepted intervals.
Known gap epochs remain visible, so a current analysis is not a losslessness
claim. Subsecond/equal-timestamp intervals are accepted but explicitly flagged
low-confidence. Traffic admission, request rates and data accounting do not
depend on these polling exclusions.

Observed quantiles are **containing bucket ranges**, using the lower ordinal
quantile, never the old millisecond-doubling midpoint. Each eligible source gets
one median-bucket vote in every qualifying cohort. Eligibility requires at
least five retained mode-3 requests and four accepted intervals; additional
cohorts require a client observation span of >=5m with >=5 requests, >=15m with
>=5, >=30m with >=10, or >=1h with >=10. Idle time alone does not qualify a
source. These are cumulative session cohorts, not estimates of currently active
devices. The packet-weighted comparison uses **all accepted client intervals**
and has a different denominator from qualified-source votes.

Common 16/32/64/128/256/512/1024/2048-second candidates use +/-10% tolerance on
the mean of the source's median-containing bin. This is an explicitly
**approximate median representative**, not an exact median or protocol
fingerprint. Per-bin sums make constant 64/128/1024-second clients represent
their observed cadence rather than an arbitrary bin midpoint.

No median, cohort vote, or nominal matching is computed in a packet callback.
A fixed 4,096-key dirty queue feeds up to eight 256-source analysis batches per
worker pass. Minimal inputs are copied under `state_lock`; inference happens
outside it. Address keys survive source-table rehashing, and revisions requeue
sources that change during computation. Queue overflow triggers bounded
2,048-slot recovery scans, never a silent dropped vote or full-table copy per
render. Backlog, overflow events, recovery scan state/passes, analyzed sources,
latest copied-input age, observed as-of time, exclusion counters and confidence
counts are in immutable snapshots. Inference is labeled **PARTIAL/stale** while
work remains; mixed source-copy ages are not claimed to be one complete as-of.

SQLite adds `source_minute.interval_format` transactionally. Existing rows remain
format **0**, with their old histogram text unchanged. New minute writes use
format **1**: these eleven second bins, mode-3-only accepted intervals. A shape
constraint rejects a legacy 16-bin writer overwriting a tagged row. The row's
`packets` field still means accounted data, not mode-3 requests. Historical
polling/quantiles/cohorts remain **N/A without compatible session-keyed client rows**; old or mixed histograms are
never interpreted as the new format. No physical device counts are inferred;
Phase 4 tables and Phase 5 experimental association scenarios are described below.

OpenBSD amd64 measurements: source **688 bytes** (+208 versus Phase 2), including
a **256-byte** cumulative client profile; analysis input **224 bytes**, work
record **264 bytes**, summary **976 bytes**, and Phase 3 scalar snapshot **14,096 bytes**
(Phase 4: **47,520 bytes**).
The profile includes eleven `uint64_t` counts (88 bytes), eleven `double` bin
sums (88 bytes), a `uint64_t` count/`double` sum, one previous-client `double`
timestamp, monotonic `uint64_t` ticks/revisions, and compact confidence/vote flags.
The fixed dirty queue consumes **81,920 bytes**; worker polling scratch is
**67,584 bytes**, in addition to Phase 2's **201,744-byte** ring scratch.
Before the stable-block storage change, source-hash spare slots also held full
records. The Phase 3 prototype needed about 1.344 GiB of raw table storage for
one million sources, before queues, snapshots, ASN state or allocator cost.
The current storage layout and its memory budget are documented below.
`make test-polling` exercises the real callback/analysis/persistence/UI paths with
explicit clock/country/capture-stat stubs, dead pcap, and in-memory SQLite.

## Phase 4 Version And Validation Tables

On the Protocol page (4), `v` cycles the original vertical version/mode/stratum summary,
version x mode, stratum x mode, and stratum x version views. The cross-tabs are
fixed `uint64_t` arrays of 5x8, 17x8 and 17x5 cells. They count **structurally
admitted data modes 1-5 before accounting**. Reserved version 0 and mode 0, and
control/private columns, stay zero; control/private traffic has no data stratum.
All 17 stratum rows fit the alternate views at 80x24. The main view retains
the three vertical tables, compacting them when height requires it.

Version rows explicitly separate header counts (including valid control/private),
admitted data, tracked data, distinct retained sources and tracked packets/source.
A source stores one lower-four-bit observed-data version mask, never a per-source
version counter array. Only successfully accounted **and tracked valid data**
updates that mask. Global only-v1/only-v2/only-v3/only-v4 and mixed counts form an
exclusive partition of retained sources; distinct-per-version counts overlap.
An address becoming mixed is not evidence of multiple or changing physical
devices: NAT, spoofing, software changes and observation history are caveats.

On the Country (1) and Networks (2) pages, `v` cycles the primary table, the
NTP versions table (one row per country or network: addresses per version, Old
ver% and, when wide, packets per address) and validation detail. The Health
page's `r` view shows the completed-second request rate and the
rolling/session/peak and activity windows.
ASN `s/P/S/a/r` still orders all views by its selected
primary source/data/share/active5/data-packets-per-source metric. Country order
remains the primary accounted-data ranking. Version distributions show packets,
distinct retained sources and packets/source. Country version packets count
accounted data, while country version uniques belong to the source's insertion
country. ASN version packets/uniques count assigned tracked data. Uniques across
versions overlap; they are not a partition or a device count.

Validation rows contain exclusive recognized-UDP123 data/control/private/
invalid/truncated outcomes. `Invalid%` uses **all recognized UDP destination 123
traffic** as denominator, not accounted data. Data validation outcomes include
admitted headers whose subsequent accounting failed, so they need not equal
version-distribution packet totals. Attribution occurs only after a safely parsed
IP source and UDP destination are available. Unsafe/bad IP framing and pre-UDP
capture truncation remain pre-NTP outcomes and never acquire country/ASN blame.

Non-data attribution reuses a tracked source's known country/ASN where available,
otherwise uses local MMDB/range lookups. No source is inserted or touched for
invalid, truncated, control or private traffic: its version mask, activity,
polling timestamps and dirty-analysis queue are unchanged. Aggregate-only
country/ASN rows may be created, including countries with zero accounted data;
their slots are reserved so later traffic cannot overwrite validation counters.
The valid-data path performs exactly one MMDB lookup and reuses that result.
ASN lookup uses the existing source cache or already loaded local ranges;
there is no internet request, refresh or IXP enrichment in attribution.

Failed attribution is counted separately by outcome in `UNATTR`, including
missing GeoIP, ASN off/unrouted/not-found and aggregate allocation failure.
Unknown-country accounted version traffic still belongs to the `??` accounting
bucket, but unknown geographic validation attribution remains in `UNATTR`.
These are attribution limitations, not proof of a malformed or bad source.
Snapshot cross-tabs, version populations and country/ASN tables are immutable
and share one as-of stamp. Reconciliation separately checks cross-tab totals,
the source partition, tracked version packets and per-outcome attribution.
ASN polling means/churn are explicitly **N/A**, not inferred from unavailable
ASN polling cohorts. Phase 6 adds session-keyed source-history reconstruction;
the live Phase 5 model below retains its cumulative session semantics.

OpenBSD amd64 Phase 4 measurements: the one-byte mask occupies existing padding,
leaving source size **688 bytes** (Phase 5: **704**). Cross-tabs use **2,088 bytes**, version population **128 bytes**,
each shared version packet/source block **80 bytes**, and outcome block **40
bytes**. The Phase 4 global/snapshot block is **2,704 bytes**. ASN scalar entries
grow from 176 to **296 bytes**; their **4,816-byte** activity rings are unchanged,
including rings for validation-only ASN aggregates. Country metadata grows from
16 to **136 bytes per slot**, or **34,816 bytes** for 256 slots (+30,720).
The Phase 4 scalar snapshot is **47,520 bytes** (Phase 5: **47,600**), plus copied source/ASN rows. Array spare
capacity, writer snapshots and allocator overhead remain additional memory.
`make test-versions` runs 1,059 production-callback fixtures with synthetic
IPv4/IPv6 ASN ranges and explicit local country/clock stubs, including every
cross-tab cell, mixed masks, validation-only countries/ASNs, accounting failure,
unattributable traffic, immutable snapshots and 80x24 layouts. All earlier
parser, activity and polling gates remain in normal `make test`.

## Phase 5 Experimental Association Scenarios

On page 5, `m` toggles the model/overview view; `p` and `b` still select polling
and bucket views. The output is explicitly **EXPERIMENTAL traffic-association
scenarios**, not confidence intervals or finite physical-device bounds.
**Physical devices are not identifiable.** There is no central point device
estimate. ASN polling/churn models remain unavailable. Historical scenarios use
the separate Phase 6 same-window reconstruction described below.

The primary cohort is the existing >=15-minute observed client-span cohort:
each retained source has >=5 structurally valid, successfully accounted mode-3
requests and >=4 accepted intervals. At least **30 qualified sources** and a
capture session of at least **900 seconds** are required. Thirty is a documented
operational minimum, **not statistical proof**. The optional >=30m/10-request
comparison is not rendered; only one consistently defined cohort is modeled.

The analysis worker caches two scalar contributions per source, requests and
accepted intervals, alongside its analyzed cohort membership. Shared totals for
all five existing cohorts are updated by subtracting the previous analyzed
contribution and adding the copied input's contribution in the same locked update
as the source's median vote. A newly qualified source contributes its **whole
session request total**, including requests before qualification, not just the
request that crossed the threshold. No per-source model array, source scan per
render, raw interval list, new persistence schema or packet-callback model
calculation is added.

The scenario QPS is exactly `currently qualified cohort's cumulative retained
mode-3 requests / capture-session elapsed monotonic seconds`, at the immutable
snapshot's as-of stamp. The denominator is the entire observed session, not the
sum of source lifetimes or a rolling window. Non-client modes, other data
traffic and unqualified sources never enter the numerator. Median votes and
request totals use **the same as-of cohort membership and session window**.
These are cumulative historical-within-session cohorts, not currently active
populations. First requests, late joining and finite-window boundaries can bias
the stationarity interpretation even when the bookkeeping is exact.

Source-weighted P25/P50/P90 select containing buckets from one median-bucket vote
per qualified source. For each selected interval bucket `[L,U)`, the displayed
traffic-association scenario is `[qualified QPS * L, qualified QPS * U)`.
There is no within-bucket central point interpolation. The >=3600-second
overflow bucket produces `[QPS * 3600, open)`, **not a finite upper association
or device bound**, even though observed interval admission is limited to 24h.
Derived QPS/time output uses at most three significant figures and association
endpoints two; exact observed source/request/interval counters are separate.

The model is N/A with an explicit reason for missing/inconsistent snapshots,
capture age below 15m, fewer than 30 qualified sources, insufficient qualified
request/interval coverage, source-tracking loss, any known capture-loss epoch,
or low-confidence evidence in the selected cohort. **Any pending dirty work or
reanalysis makes it PARTIAL/stale and suppresses all scenarios.** A snapshot
older than five seconds is also N/A. Complete idle snapshots remain usable for
their explicitly cumulative session interpretation; idle time alone never makes
a source qualify.

Interpretation assumes stationary cadence and cohort membership. Churn,
outages, NAT/spoofing, mixed clients at one address, and high-volume outliers can
invalidate that interpretation. Source weighting prevents an outlier from
dominating the median votes but does **not** stop it dominating qualified QPS.
Top-1% exclusion is **not applied**. When concentration is unavailable it cannot
be excluded; even an available all-data concentration snapshot is not a
qualified-mode-3 trimming population. No trimmed result is fabricated.

Historical scenarios stay **N/A without same-window, version-aware client cohort
reconstruction**. Phase 6 now stores that evidence for new capture runs; legacy
interval histograms are not reinterpreted and no physical device count is claimed.

OpenBSD amd64 measurements: source **704 bytes** (+16 versus Phase 4), client
profile **272 bytes** (+16), polling summary **1,056 bytes** (+80), and scalar
snapshot **47,600 bytes** (+80). The two cached contributions are `uint64_t`
scalars; shared requests/interval arrays contain five `uint64_t` values each
(80 bytes total). The derived result is **120 bytes** of temporary rendering
state. Analysis inputs (224 bytes), batch scratch (67,584), dirty queue (81,920),
version mask, ASN and country arrays are unchanged. Before stable-block storage,
the Phase 5 prototype needed about **1.375 GiB** of raw table storage for one
million sources. Spare buckets now contain pointers, not full source records.
`make test-model` runs pure policy/boundary/rounding tests and real callback,
async-delta, snapshot, model-view and 80x24 fixtures through the existing C
polling harness with explicit clock/country/capture-stat stubs and dead pcap.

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
taints future completeness. Retention runs by worker monotonic deadline once per
hour (including idle periods), deletes all new and legacy seven-day minute rows,
and removes orphan session metadata. No fabricated hourly/daily unique rollups
are created. DB duration/backlog and analysis duration/age highwater diagnostics
use the queue/analysis mutexes.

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

An analysis worker copies live source state under a short mutex, computes
top-source, top-ASN, and population summaries, and publishes immutable
snapshots for rendering. The main thread remains the sole owner of keyboard
input and terminal rendering. Capture health displays analysis age/duration,
database backlog/last flush duration, and packet-batch duration. It also reports
nonblocking poll/timer mode, requested/effective buffer sizes, effective BPF wait
timeout, dispatch/full-batch counts, maximum dispatch-start gap, last/maximum
dispatch duration, and last/maximum packet delivery lag. An effective buffer of
0 or wait timeout of -1 means unknown (including unsupported platforms). Delivery
lag is the realtime callback time minus the packet timestamp, clamped to 0--60
seconds; clock changes or timestamp differences can distort this diagnostic.
It never controls scheduling or traffic accounting. Phase 3 uses a five-second
delivery-lag threshold to exclude late polling evidence and its stored intervals.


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


## Module Map

The coordinator, `ntpgeo.c`, owns one instance of each subsystem, wires them
together through explicit hooks and pointers, runs the capture loop and
dispatches report commands. It is kept under 1,650 lines by a guard in
`tests/test_ownership.sh`; the same test keeps each concern below in its
module.

| Module | Owns |
|---|---|
| `options.c` | Command line: defaults, parsing, which options apply to which command |
| `parse.y` | `/etc/ntpgeo.conf`, read into the options before the command line (yacc, as ntpd's) |
| `settings.c` | Settings that change while capture runs: the memory budget, the live keys `i` and `M`, retention, and the answers to `ntpgeoctl` |
| `control.c`, `ntpgeoctl.c` | The control socket in the main process's poll loop; `ntpgeoctl`, the same program under that name |
| `sandbox.c` | The main process's final pledge(2) and unveil(2) |
| `capture_io.c`, `capture_child.c`, `capture_channel.c`, `capture_record.c` | The capture device, the unprivileged capture process, the imsg(3) channel between them, and the record format with its checks |
| `capture_session.c` | The main process's side of capture: separation, channel statistics, delivery lag, kernel drops, the capture report, dropping root |
| `packet_parse.c`, `packet_counters.c` | Decoding (capture process only) and outcome counters |
| `accounting.c` | Per-packet accounting: country and network attribution, live sources, top-source heap, minute counters |
| `geoip.c`, `asn_table.c`, `asn_source.c`, `asn_fetch.c` | Country lookup; the ASN table, its loading and daily refresh through the download child |
| `poll_scheduler.c` | Client polling evidence: recording, the dirty queue, rescans, the worker's batches |
| `session_flush.c` | Session history for the open minute, flushing minutes to the writer, the database and writer lifecycle |
| `database.c`, `db_writer.c`, `db_writer_sql.c`, `history_query.c` | Schema, the writer queue (and, for tests, its thread), the SQL, historical queries |
| `db_proc.c` | The database writer process and the main process's side of its imsg(3) channel |
| `analysis.c`, `analysis_bridge.c`, `analysis_worker.c` | Analysis on a worker thread over copies of live state, and the published snapshot |
| `live_terminal.c`, `live_view.c`, `ui_*.c` | The live display: terminal and keys, frame composition, pages |
| `reports.c` | The report commands, read-only from the database |

The coordinator's own tests link `ntpgeo.c` built as `tests/coordinator.o`
through `coordinator.h`; every other test links only the modules it tests. No
test includes a `.c` file.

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

## The database writer's input (3.54.0, 3.56.0)

The writer process (`db_proc.c`) owns the only connection that writes the
database. Its jobs come over imsg from the main process, which parses every
downloaded file, so `db_job.c` treats them as untrusted:

- `db_job_receive()` takes a job's fixed part (`DB_PROC_JOB`), refusing
  counts over `HISTORY_GROUP_LIMIT` or the payload limit, then its groups
  and address rows in pieces (`DB_PROC_DATA`), refusing a piece longer than
  what remains. A malformed message stops the writer.
- `db_job_valid()` runs on a complete job before `writer_run()`:
  - fields: country codes (`""`, `??` or two capitals, terminated),
    families, minutes (not 0, not past the next one), times finite and not
    negative, the session id;
  - counts: each country slot's total is its IPv4 plus IPv6 packets; in
    each group and in the minute, requests are at most the data packets,
    versions and modes are counted on the same packets, and never more than
    the data, control and private ones; the minute's outcomes cover the
    sum of its groups' (equal, or more when groups past the limit went
    uncounted); interval minimum at most maximum.
  - Differences of packet times (intervals) need only be finite: a clock
    stepped back makes them negative and the minute is still real.
- A job that fails is answered as a failed write (`DB_PROC_DONE`, -1),
  logged with the reason, and nothing of it is written.
- The pointers in `struct flush_job` are the main process's and are
  cleared before the SQL layer sees the job.

## Testing

| What | Where | Runs |
|---|---|---|
| Unit and end-to-end tests | `tests/test_*.c`, `tests/test_*.sh` | `make test` |
| Deterministic fuzzers: packets, GeoIP with accounting, IPtoASN, PeeringDB, kinds, registration, configuration, view decoder, control socket, writer, history rows | `tests/fuzz_*.c` | `make test` (`test-fuzz`) |
| libFuzzer entry points under a deterministic driver, from generated seeds and trimmed real files (`tests/fuzz/corpus/`, `tests/fuzz/update_corpus.sh`); the control socket's drives the real dispatch | `tests/fuzz/` | `make test` (`test-fuzz-drivers`) |
| libFuzzer, coverage-guided, with AddressSanitizer: packet, IPtoASN, channel, kinds, registration, PeeringDB | `.github/workflows/fuzz.yml` | each push (5 min) and weekly (1 h) |
| Helpers against parsers: every line a helper writes is one ntpgeo accepts | `tests/test_differential.sh` | `make test` |
| Hostile names on every page | `tests/test_ui_pages.c` | `make test` |
| Spoofed flood through the capture path: 2,097,152 requests, the second half repeating the first's addresses, resident memory checked against the budget | `tests/test_flood.sh` | `make test-stress` |
| The whole suite under UBSan | `make test-ubsan` | each release |
| Clang's static analyzer (llvm package), against a baseline of warnings read and found false | `make test-analyze`, `tests/analyze-baseline` | each release |

The deterministic fuzzers build inputs from pieces of each format plus
random bytes, from a fixed seed (`./tests/fuzz_X ITERATIONS SEED` runs
more), and check what the parser accepts against an independent
reference: a brute-force longest match, a linear scan, a second parse, the
buffer's bounds. They are built with UBSan in trap mode and run with
`MALLOC_OPTIONS=CFGJS` (guard pages, junk, canaries). libFuzzer in CI
instead keeps whichever mutated input reaches new code, and its
AddressSanitizer finds overruns inside an allocation that OpenBSD's malloc
cannot.

## Reading files without root (3.50.0)

Every program drops root before it parses a file that is not root's own,
and every file is opened through `filecheck.c` (regular file, no symbolic
link, trusted owner, not writable by group or others, its directory
likewise unless sticky; checked on the open descriptor).

| Program | Reads as root | Drops to | Then reads | Then |
|---|---|---|---|---|
| capture, live | the configuration | the database directory's owner | country database, IPtoASN, PeeringDB, kinds, registration | `pledge`, `unveil` |
| reports | the configuration | the database directory's owner | the database; kinds, registration and country database for `kinds` and `countries` | report sandbox |
| `ntpgeoctl live` | the configuration | `_ntpgeo` (or `nobody`) | PeeringDB, kinds, with only their directories unveiled | `pledge("stdio tty")` |
| vacuum | the configuration | the database directory's owner | the database | |

The configuration is trusted only from root or the running user;
reference files also from `_ntpgeo`, their writer. The country database is
checked by path just before libmaxminddb opens it, the one remaining
check-then-use; the directory check limits who could swap it.

## Locking

Since 3.58.0 the capture runs no threads. The main process's poll loop
sends each finished minute to the database writer process (`db_proc.c`)
over imsg, one at a time, and handles its answer when the writer's socket
is readable (`session_flush_pump`, `session_flush_events`); analysis has run
in the same loop since 3.38.0. The locks below remain, uncontended, until
3.59.0 removes them; tests still start the writer thread and the analysis
worker to exercise them.

| Lock | Type | Guards |
|---|---|---|
| `state_lock` | `owned_lock` | Live accounting, sources, polling queue, session history. The capture thread writes; the analysis worker and UI take short copies. |
| `analysis_lock` | `ts_mutex` | The published analysis snapshot pointer and generation. |
| writer `queue.lock` | `ts_mutex` | The flush job queue, worker flags and the coordinator's loss counters. |
| diagnostic `lock` | `ts_mutex` | The diagnostic message ring; `dropped` is atomic so a busy lock never blocks a thread. |

The rules are checked at compile time. The Makefile builds with
`-Wthread-safety -Werror=thread-safety`. Locks are clang capabilities (see
`thread_safety.h`), data is `GUARDED_BY` its lock, and functions that need a
lock are `REQUIRES`, so a missing lock is a build error rather than a race.
`make test-thread-safety` proves the check is live with a file that must fail
to compile. `owned_lock` also asserts ownership at run time and measures
contention and hold time; these appear on the Health page.

C limits what can be expressed. A struct field can be `GUARDED_BY` a global
lock, but not by a lock in the same struct, so the module-owned locks (writer
queue, diagnostic sink) state their rules on functions instead of fields.

The map below is generated from the annotations by `tests/lock_map.sh`;
`make test-lock-map` fails if it no longer matches the code.

<!-- lock-map:begin -->
| Module | Guarded by `state_lock` | Functions that require it |
|---|---|---|
| `accounting.h` | accounting_rejection_events, active_minute_capacity, active_minute_count, active_minute_sources, active_minute_tracking_failed, asn_tracking_alloc_failures, asn_unknown, cloud_region_count, cloud_region_provider, estimate, estimate_next, estimate_round, estimate_total, last_accounted_minute, last_accounted_packet, last_parsed_minute, last_parsed_packet, live_asn_capacity, live_asn_count, live_asn_index, live_asn_index_capacity, live_asns, live_bucket_packets, live_bucket_requests, live_cloud_countries, live_cloud_regions, live_clouds, live_country_index, live_country_stats, live_lifetime, live_mem, live_observation, live_phase4, live_registry, live_registry_pairs, live_request_buckets, live_source_store, live_top_heap, live_top_heap_count, live_tracked_packets, live_unknown, mem, mem_country_index, mem_minute, packet_cloud, packet_cloud_region, packet_counts, packet_mono_tick, packet_registry, packet_timestamp, packets_accounted, packets_accounting_failed, packets_ipv4, packets_ipv6, packets_unknown, packets_untracked, registry_checked, registry_codes, registry_count, registry_unallocated, rollover_count, rollover_events, seen, seen_expired, seen_failures, seen_now, source_budget_bytes, source_budget_count, source_budget_refused, source_budget_short, source_capacity, source_evictions, source_growth_callback_max_units, source_growth_last_ns, source_growth_max_ns, source_release_last_ns, source_release_max_ns, source_tracking_alloc_failures, tracking_changed, tracking_disabled | accounting_apply, accounting_asn, accounting_begin_packet, accounting_dispose_sources, accounting_estimate_free, accounting_find_source, accounting_finish_packet, accounting_live_country_slot, accounting_phase4_copy, accounting_reset, accounting_reset_minute_sources, accounting_set_cloud_regions, accounting_set_registry_countries, accounting_set_source_budget, accounting_set_tracking, accounting_source_for, accounting_track_source |
| `coordinator.h` | - | packet_begin |
| `poll_scheduler.h` | live_interval_count, live_interval_hist, live_interval_sum, live_polling, packet_poll_late, poll_dirty_queue, poll_queue_count, poll_queue_head, poll_queue_tail, poll_scan_capacity, poll_scan_cursor, poll_source_cursor | poll_scheduler_forget_sources, poll_scheduler_record, poll_scheduler_reset |
| `reference.h` | - | reference_accounting_setup |
| `session_flush.h` | flush_attempts, session_history | session_flush_advance, session_flush_begin, session_flush_counters, session_flush_discard, session_flush_enqueue, session_flush_record |
<!-- lock-map:end -->

The capture thread never formats output while holding `state_lock`. Reports
and the live view copy what they need under the lock, then format from the
copy.

## Reference details moved from the man page (3.6.0)

The 3.6.0 man page describes how to use ntpgeo. These implementation details
and measurements were in the earlier page; they are kept here unchanged in
substance. Measurements are as recorded at the time and are not re-run.

### Live display formatting and colour

The footer includes context controls only when they fit. Foreground color is disabled for plain output, redirected stdout, TERM=dumb, or any present NO_COLOR value, including an empty value. Original stdin status flags are restored on exit. ASCII display aliases replace controls and non-ASCII bytes with ?; stored organization bytes are unchanged. Live formatting is centralized and locale-independent. Detailed integer values use thousands separators and remain exact. Existing percentages use one decimal at one percent and above, two below one percent, and less than 0.01 percent for a smaller positive value. Unknown denominators are N/A, not zero. Timings retain supplied precision with readable units; byte summaries use IEC units. Shortened fields have visible markers, with full addresses and original organization bytes available in detail views. Counts, sampling and model calculations are unchanged. Styles change foreground colors only, leaving the terminal background and palette in the user's control. Selected navigation and sort headings use cyan and bold; known healthy status is green, existing warning states amber, and existing capture failures red. No new loss threshold or health predicate is introduced. Monochrome retains literal statuses and the selected-sort marker. The standard ANSI subset also works on 256-color terminals. Plain and redirected output contain no color or cursor-control sequences. Presentation tests cover all six pages and their views at 80x24, 100x30, 120x40, 160x45 and 200x60, plus narrower detail-recovery cases. The UI benchmark uses immutable fixture values and a mock write sink, including existing ASN copy/sorting, but no packet acquisition, workers, database or external lookups. Sampled redesigned primary redraw means ranged from approximately 0.129ms to 2.490ms; presentation costs more than the prior renderer. Small samples do not establish live BPF loss or terminal/network tail latency. Capture and statistical calculations are unchanged.

### Capture scheduling and BPF diagnostics

Capture uses libpcap and installs the filter "udp dst port 123". The PPPoE decoder supports the OpenBSD 7.9 packet layout used by "pppoe0". The account running capture must be permitted to access the BPF device. After activation, libpcap nonblocking mode is enabled and verified; startup fails if nonblocking capture is unavailable. Capture is serviced on descriptor readiness and every 50 milliseconds using monotonic time, even without a selectable descriptor. A full 512-packet dispatch continues without requiring another readiness event. Each event-loop iteration allows at most four batches and a cooperative 5-millisecond work budget checked between batches; a single batch may exceed the budget. Pending work survives either limit, while an empty or smaller batch clears continuation so idle capture waits without spinning. Poll waits for the earliest capture service, redraw, or rate sample deadline. On OpenBSD, before sandboxing, capture requests a 100-millisecond BPF partial-buffer wait timeout with BIOCSWTIMEOUT and reads the effective buffer size with BIOCGBLEN. Failed ioctls warn but do not stop capture. Capture health, verbose periodic diagnostics, and unconditional shutdown diagnostics report nonblocking poll/timer mode, requested/effective buffer, effective wait timeout, dispatch/full-batch counts, maximum dispatch-start gap, last/maximum dispatch duration, and last/maximum timestamp delivery lag. Effective buffer 0 or wait timeout -1 means unknown or unsupported. Delivery lag is realtime callback time minus the packet timestamp, clamped to 0--60 seconds; clock changes and differing timestamp sources can distort it. This diagnostic never controls scheduling or traffic accounting. Phase 3 excludes polling evidence with delivery lag above five seconds.

### Live refresh and terminal handling

Refresh deadlines use monotonic time independently of wall-clock minute persistence. Instantaneous QPS samples accounted packets on an independent one-second monotonic timer using actual elapsed time; navigation and resize redraws reuse the last sample and do not reset sampling.

Terminal size is read with TIOCGWINSZ and SIGWINCH is handled without performing unsafe work in the signal handler.

### Source concentration

Source concentration uses the exact top-1024 heap at one immutable as-of stamp, with no source tracking allocation loss or capacity rejection. Top-10/100/1000 shares remain exact for large populations. A rank covering every source has 100 percent share. Top one percent is available when ceil(N/100) fits in the heap; bottom 90 percent is the exact complement of the top ceil(N/10) when that rank fits. Unavailable ranks are N/A, including top 10000 above 10000 sources. Percentile ranks use ceil(N/100) and floor(0.9*N). No sampled rank or missing tail is invented. Tracking allocation failures disclose incomplete source observation.

### Polling worker queue

Median, cohort, and nominal matching run outside callbacks and state_lock. The fixed dirty queue holds 4096 stable address keys. Each worker pass processes up to eight batches of 256 minimal copied inputs. Revisions requeue sources that change during computation. Overflow triggers bounded 2048-slot recovery scans; votes are not silently lost. There is no full source-table copy per render. Snapshots include observed as-of time, latest analyzed-input age, pending work, overflows, scan state/passes, source eligibility, errors, and confidence counts. Inference is marked PARTIAL/stale while work remains; mixed copy ages are not claimed to be one complete as-of.

### Memory sizes measured on OpenBSD amd64

Fixed first-seen and last-seen tagged rings have 3601 and 7201 slots, respectively; last-seen retains two hours for departed comparisons. No slowly expiring 4096-source scan remains.

On OpenBSD amd64 fixed rings use 201744 bytes, country metadata 4096 bytes, request bucket counters 168 bytes, and lifetime counters 72 bytes. The worker uses a private 201744-byte ring copy. Phase 2 source entries were 480 bytes, up from 464 in Phase 1. Phase 3 entries are 688 bytes. Phase 2/3 ASN entries were 176 bytes; Phase 4 uses 296 bytes, plus a 4816-byte ring each. Phase 2 scalar snapshots were 13160 bytes; Phase 3 uses 14096 bytes and Phase 4 uses 47520 bytes, plus copied rows. Hash spare capacity, copied rows, writer snapshots, and allocator overhead are additional memory.

On OpenBSD amd64 source entries are 688 bytes, including a 256-byte cumulative profile. Minimal analysis input is 224 bytes, work record 264 bytes, and summary 976 bytes. The fixed queue uses 81920 bytes and polling worker scratch 67584 bytes, in addition to Phase 2's 201744-byte ring scratch. Those are prototype measurements before stable-block storage; spare pointer buckets no longer hold full source records. Current memory budgets are described under SOURCE STORAGE. No authoritative physical-device counts are provided.

On OpenBSD amd64 the one-byte mask occupies padding: source size remains 688 bytes. Cross-tabs use 2088 bytes, version population 128 bytes, shared packet/source version arrays 80 bytes per group, and outcomes 40 bytes per group. The Phase 4 global/snapshot block is 2704 bytes. ASN scalar entries grow from 176 to 296 bytes; activity rings stay 4816 bytes, including for validation-only ASN aggregates. Country metadata grows from 16 to 136 bytes per slot, or 34816 bytes total. Scalar snapshots are 47520 bytes plus copied source/ASN rows. Spare capacity, writer snapshots, and allocator overhead are additional.

On OpenBSD amd64 source entries are 704 bytes, client profile 272 bytes, summary 1056, and scalar snapshot 47600 bytes. The added per-source cache is two uint64_t scalars, 16 bytes, not an array. Two shared five-element uint64_t arrays total 80 bytes. The temporary result is 120 bytes; input/batch/dirty-queue sizes are unchanged. At one million retained sources the existing hash needs 2097152 slots, about 1.375 GiB raw source table and 32 MiB more than Phase 4. Spare capacity, copied rows, other buffers, and allocator overhead are extra.

On OpenBSD amd64 dimension entries are 168 bytes, fixed 4096-slot table 688128 bytes, period 416 bytes, totals 168 bytes, flush job 8664 bytes plus owned arrays, historical result 288, source-history result 1240, and scalar snapshot 47616 bytes. At most 3072 nonzero dimension groups, 516096 bytes, are copied per job. Source records are 744 bytes, 40 more than Phase 5; queued copies grow too. Spare capacity, report TEMP tables and allocator overhead are additional. Each accepted job performs one transaction, session and minute upserts, nonzero dimension upserts and up to eleven interval-bin upserts, plus legacy country/source writes, one new source upsert per persisted source, and source-coverage reconciliation. Additional time/country/ASN indexes and legacy dual writes increase disk/I/O cost. A synthetic 147500-source OpenBSD fixture with the final schema measured 34.9s per commit with the approximately 2 MiB default cache and 19.3s with a 32 MiB cache. The writer uses the bounded 32 MiB pager cache; WAL/NORMAL behavior is unchanged. Spills fell from 513797 to 11293; measured peak RSS increased about 59 MiB. All stored rows reconciled. These are isolated benchmarks, not production performance certification. No WITHOUT ROWID speed or space benefit is claimed.

### Source storage and replay results

Source records remain at stable addresses in blocks of 32 records. A dual-generation pointer index migrates at most four work units per callback and 64 per servicing chunk. One work unit moves a record or scans an empty bucket. Retired indexes release at most 64 pages per chunk outside callbacks. Lookups use both generations until migration completes. Exact census, heap and minute persistence are independent of migration; no sources are evicted or sampled. On OpenBSD amd64, the stored source is 744 bytes, its cold wrapper is 24 bytes, and a 32-record block is 24592 bytes. Steady block and pointer-index storage is approximately 75.3 MiB for 100000 sources, 374.4 MiB for 500000, 748.9 MiB for one million, and 3728.5 MiB for five million. Allocator overhead, prior indexes during migration, writer jobs, SQLite caches, reference data and other statistics are additional. Live retention lasts for the process lifetime, not seven days. These arithmetic budgets are not RSS or deployment guarantees. The test suite includes real-callback replay reconciliation. The replay benchmark supports paced rates of 2500, 5000 and 10000 callbacks per second and larger source populations subject to memory guards. Replay throughput is not measured BPF capacity or proof of zero live loss. Paced offline targets of 2500, 5000 and 10000 achieved approximately 2491, 4985 and 9962 callbacks per second. The forced-growth callback took about 100 microseconds rather than 1.14 seconds. In the million-source seed, index creation took about 95-108 microseconds rather than 4.8 seconds; maximum observed allocation callback was 4.75ms. The replay retained 1.475 million sources and peaked near 1.45 GiB RSS, versus 2.23 GiB with the previous full-record table. The five-million-source case was rejected for insufficient memory headroom. The additional statistics still cost CPU: equal-instrumentation basic replay against b69c4c0 showed approximately 32 percent lower steady-state throughput. Smaller growth pauses and memory usage do not erase that regression. Source-minute persistence copies sources touched during the minute. If active-minute indexing allocation fails, it falls back to a retained-source census to preserve persistence semantics. Short replay tests do not establish sustained live capture or storage guarantees.

### IPtoASN database file and updates

ASN lookups use the IPtoASN combined TSV database, `/var/db/ntpgeo/ip2asn-combined.tsv`
by default; `-a off` disables them. Automatic provisioning uses libcurl and zlib.

- `-a path`: a local IPtoASN combined TSV for capture and live. Custom paths are
  never downloaded. Columns are range start, range end, ASN, country code and
  organization. When the default file is missing or older than 24 hours it is
  downloaded from `https://iptoasn.com/data/ip2asn-combined.tsv.gz`, validated and
  atomically replaced. A failed update falls back to the existing valid file; with
  no file at all, startup fails. Rows with ASN 0, country "None" and organization
  "Not routed" are valid unrouted ranges: their stored country is "??" and they are
  counted separately. Malformed rows are skipped and counted.
- `-U`: force an update of the default ASN database before capture starts.
- `-u url`: a different URL for those updates; HTTPS certificate and host
  verification stay on.
- `-b size`: the libpcap/BPF buffer is set before activation; dispatch is bounded
  so periodic accounting stays responsive.
- `/var/db/GeoIP/.ip2asn.lock` serializes automatic ASN updates.

## Reference details moved from the README (3.7.0)

### PPPoE decoding

The PPP_ETHER decoder expects the OpenBSD 7.9 layout observed on pppoe0:

```text
0..1   PPPoE version/type + code
2..3   session ID
4..5   payload length
6..7   PPP protocol
8..    IP packet
```

The kernel BPF filter is `udp dst port 123`.

### Startup and live data refresh

Capture and live report each preparation stage on stderr, then print
`startup complete; starting capture in 1 second` before the capture loop. Top
source rows are cached and refreshed less often than scalar counters; network
rows are refreshed on every Networks render. An ASN is marked MIXED when the TSV
range countries of its observed sources differ; that is range metadata,
separate from GeoIP source country.

### ASN downloads

Updates use HTTPS verification, bounded time, decompression and output sizes,
and an exclusive lock; a failed update leaves an existing valid file untouched.
Lookups use sorted in-memory IPv4/IPv6 ranges and perform no DNS or
worker-thread I/O.

### Sandbox notes

Writable capture promises `fattr` because SQLite may call `fchown`/`fchmod` for
WAL/shared-memory sidecars after startup; read-only reports do not. Every report
command opens the database and then sandboxes itself before reading any rows,
because stored rows are untrusted input. Reports promise only
`stdio rpath flock`; no mode promises `unix` or `inet`, because ASN downloads
and GeoIP setup finish before the sandbox.

### Live redraw benchmark (pre-3.1 five-page layout)

In an isolated OpenBSD comparison against `ae2abd2`, sampled primary-page
mean/p95/maximum redraw times were:

| Page | Baseline (ms) | Redesigned (ms) |
|---|---:|---:|
| Traffic | 0.193 / 0.421 / 0.487 | 1.516 / 1.751 / 2.105 |
| Networks | 0.928 / 1.090 / 1.491 | 2.490 / 2.738 / 2.969 |
| Protocol | 0.114 / 0.157 / 0.168 | 0.305 / 0.468 / 0.523 |
| Health | 0.116 / 0.169 / 0.171 | 0.143 / 0.153 / 0.274 |
| Population | 0.094 / 0.121 / 0.150 | 0.129 / 0.179 / 0.212 |

The comparison used identical fixture values and harness files, including the
real copy and sort of 1,000 ASNs. Small samples and a mock sink do not establish
terminal or network tail latency or live BPF loss.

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
