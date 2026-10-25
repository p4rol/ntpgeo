# ntpgeo

Native C/OpenBSD 7.9 CLI accounting tool for structurally admitted NTP data traffic.

## Build

Requires:

- libpcap
- libmaxminddb
- SQLite3
- libcurl
- zlib
- MaxMind GeoLite2 Country MMDB

On OpenBSD, install the required packages/ports as appropriate for your system.

```sh
make
```

## Release Verification

`sh release.sh` requires a clean tracked worktree, then builds that `git archive`
in a disposable directory and runs the
full test and stress gates, verifies the OpenBSD SHA-256 manifest, records the
version, and stages the binary without touching a production database. Set
`NTPGEO_PREVIOUS_BINARY` to verify a previous artifact can be copied back in a
disposable rollback directory. Promotion and service authorization remain
outside this script.

For fast feedback run `make test-quick` (build, ownership guards and unit-level
tests, well under a minute). The full suite is parallel safe: `make -j4 test`
takes about a minute, `make test` under three. `make ci-status` lists recent
GitHub Actions runs (OpenBSD build and tests, and the libFuzzer/ASan job); it
needs the GitHub CLI authenticated with `gh auth login`.

The OpenBSD build enables strict warnings. Run `make test` for CLI validation
smoke tests, real-parser/accounting C fixtures, capture-health layout regressions, and deterministic tests of the
capture scheduler used by the real event loop. `make test-schedule` runs only
the scheduling tests, without capture or external libraries. These cover
timer-only service, retained full batches,
idle waits, cooperative work limits, monotonic deadlines, and rate sampling
independent of navigation. `make test-parser` invokes the production `packet_cb`
with synthetic IPv4/IPv6 packets for every supported DLT, including options,
VLANs, extension headers, short control/private headers, wire/capture boundaries,
overlapping failure reasons, accounting failures, and reconciliation invariants.
Country lookup is explicitly stubbed; these tests need no capture, MMDB, database,
workers, or internet. Target-interface replay remains a separate integration test.

## Capture

For the user's PPPoE interface:

```sh
doas ./ntpgeo capture -i pppoe0
```

The PPP_ETHER decoder expects the OpenBSD 7.9 layout observed on pppoe0:

```text
0..1   PPPoE version/type + code
2..3   session ID
4..5   payload length
6..7   PPP protocol
8..    IP packet
```

The kernel BPF filter is:

```text
udp dst port 123
```

The program keeps counters in memory and hands minute snapshots to a bounded SQLite writer queue. The writer owns the capture database connection and reports backlog and commit duration on the live Capture health page. Phase 6 drains the queue on normal shutdown, with bounded cancellation and explicit unsaved-job diagnostics. Legacy UTC-minute/country/family buckets and source aggregates remain for compatibility; new session-keyed summary tables carry independently versioned metrics and explicit coverage. Retention is seven days, scheduled in the DB worker, never by blocking the capture thread. Capture performs no per-packet SQLite writes.

### Phase 1 Admission Semantics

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

Page 4 prioritizes monotonic capture uptime, exclusive outcome counts, valid/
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

### Phase 2 Session Observability

Live metrics use callback-delivery monotonic time, not packet timestamps or wall
clock. Page 5 shows separate lanes for valid mode-3 client requests (before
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

Page 4 reports IPv6 decoder availability, DLT, filter installation, and observed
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

### Phase 3 Client Polling Evidence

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

### Phase 4 Version And Validation Tables

On NTP page 3, `v` cycles the original vertical version/mode/stratum summary,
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

On country page 1 and ASN page 2, `v` cycles primary, version-distribution and
validation-detail views. Page 1 `r` toggles rate/activity detail, including the
completed-second mode-3 rate and rolling/session/peak and activity windows.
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

### Phase 5 Experimental Association Scenarios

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

### Phase 6 Safe SQLite History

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
./ntpgeo stats 5m -d /path/to/collector.sqlite
./ntpgeo stats 1h -c US -A 64500 -f 4 -d /path/to/collector.sqlite
./ntpgeo stats 7d -d /path/to/collector.sqlite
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
progress handler, with **1s** cancellation grace. SQLite busy waits in the worker
are limited to 100ms. If the thread remains stuck in kernel I/O after grace,
the process exits nonzero instead of freeing a still-live connection. Timeout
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

## Reports

```sh
./ntpgeo top -s 24
./ntpgeo top -s 1
./ntpgeo countries
./ntpgeo country US
./ntpgeo status
./ntpgeo population -s 24
./ntpgeo population -s 24 -c US -A 64500 -f 4
./ntpgeo population -s 6 -R aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
./ntpgeo live -i pppoe0
```

`status` prints the database filepath and its current size using a human-readable
binary unit, followed by the exact byte count, along with the stored row and
time-range information.

`top` accepts 1, 6, 12, 24, 48 and 72 hours.

`population` reports new session-keyed address counts, mode-3 request/source and
lifetime buckets, exact selected-data concentration, accepted polling quantiles,
source-weighted cohorts and guarded same-window association scenarios. Legacy
fallback preserves old packet/lifetime/hourly counts but explicitly lacks new
client evidence; it never reinterprets old intervals or ignores a run filter.
NAT, spoofing, outages, mixed data modes, and incomplete coverage are caveats.
Use `-c CODE`, `-A ASN`, `-f 4|6`, and optional `-R SESSION_ID`. `-n COUNT` is
accepted for legacy reporting; the new fixed bucket/cohort sections are not truncated.

`countries` prints all countries observed in the last 72 hours with the requested standard interval columns.

`rate` uses `minute_stats` for minute coverage. An incomplete interval reports unavailable average and peak-derived rates rather than treating missing minutes as zero traffic. A missing marker means that the collector did not durably report that minute; it does not prove that traffic was zero.

`live` keeps an exact, dynamically growing in-memory hash table of distinct
IPv4/IPv6 source addresses. Its display includes the total unique-source count,
the busiest source addresses with ASN (or `unknown`), packet shares, GeoIP country
and first/last-seen
times, family totals, NTP version/mode/stratum summaries, and malformed and
unknown-country counters. Source data is persisted as minute aggregates in
SQLite; detailed source records remain in memory for the live session.
Record-allocation failure means new sources cannot be retained and is reported
explicitly. Pointer-index growth failure can continue retaining exact records
in existing chains, with separate growth diagnostics. Normal operation has no
fixed source-count limit.

Capture health separates exclusive outcomes from overlapping invalid-version,
mode, data-stratum, short-wire-header, and control/private-format reasons.
Invalid/truncated packets do not enter successful country/source accounting or
valid header tables; control/private enter only version/mode tables. Non-UDP,
other ports, other link protocols, and complete fragments are ignored rather
than called malformed. No fragment reassembly is performed.

Live mode looks up each new source in an IPtoASN combined TSV database and
prints the ASN page with dynamically growing source counts, packets, share,
observed country, and organization. The page uses the latest analysis snapshot, so
all three counters advance together. Press `s` to sort by sources, `P` by
packets, `S` by share, `a` by active5, or `r` by packets/source; ties are
deterministic by ASN. ASN rows are not limited to the top 64. An ASN is marked
`multi` when the TSV range countries of observed sources differ; that column
is ASN range metadata, separate from GeoIP source country.
The default is `/var/db/GeoIP/ip2asn-combined.tsv`. When that default file is
missing or older than 24 hours, ntpgeo downloads and validates
`https://iptoasn.com/data/ip2asn-combined.tsv.gz`, then atomically replaces it.
Use `-U` to force an update or `-u URL` to select the download URL. Updates use
HTTPS verification, bounded time/decompression/output sizes, and an exclusive
lock; a failed update leaves an existing valid file untouched. `-a PATH`
selects a local database and disables automatic updates; `-a off` disables ASN
lookups. Rows with ASN 0, country `None`, and organization `Not routed` are
valid unrouted ranges; their stored country is `??` and they are reported
separately. Malformed rows are skipped with their own diagnostic counter. A
missing database remains fatal when ASN mode is enabled. Lookups use sorted in-memory
IPv4/IPv6 ranges and do not perform DNS or worker-thread I/O.

Capture and live startup report each preparation stage on stderr, then print
`startup complete; starting capture in 1 second` before entering the capture
loop. Live is a five-page interface: traffic/source summary with adaptive
country and source tables, ASN information, NTP version/mode/stratum tables,
capture health with exclusive outcomes and reconciliation, and a session-live
source-population dashboard with session rates, activity/churn windows and bucket
detail (`b` toggles overview/detail on page 5).
Press `1`-`5` to select a page, Tab or Right Arrow for next, Shift-Tab or Left
Arrow for previous, and `q` or Ctrl-C to quit. Keyboard input is nonblocking
and terminal settings are restored on every exit path. All layouts remain
adaptive to terminal width and height.

The shared header shows a local clock, monotonic session uptime, and selected
Traffic/Networks/Protocol/Health/Population tabs. The footer lists only controls
that fit; `?` opens page-specific help written for newcomers (Up/Down and Page
Up/Down scroll it), Esc closes it, and `C` toggles monochrome. On pages 1 and 2,
`/` starts a search: type a word such as `china`, an address, an organization, or
an ASN, press Enter to keep the filter, and Esc to remove it. Matching ignores
case and accepts full country names as well as codes; shares and totals still
describe all accounted traffic.
Existing navigation, view, sort, and quit keys are unchanged. Foreground-only
color is disabled for `-o plain`, redirected stdout, `TERM=dumb`, or any present
`NO_COLOR` value (including empty). Keyboard teardown restores original stdin
status flags as well as terminal settings. Display aliases use ASCII: controls
and non-ASCII bytes become `?`; stored organization bytes are not changed.

Live formatting is centralized and locale-independent. Detailed integer values
use thousands separators and remain exact. Existing percentage values use one
decimal at 1% and above, two decimals below 1%, and `<0.01%` for a positive value
smaller than 0.01%; an unknown denominator is `N/A`, not zero. Timings retain
their supplied precision and switch between `us`, `ms`, seconds, and longer
durations. Byte summaries use IEC units. Shortened text has a visible marker,
and full source addresses and original organization bytes remain accessible in
detail views. No renderer changes the underlying sampling, counts, or model.

Styles use terminal foreground colors only, so the user's background and palette
remain in control. Selected navigation/sort headers use cyan/bold, known healthy
status uses green, existing warning/unavailable states use amber, and existing
capture failure states use red. No new packet-loss threshold or health predicate
is introduced. Monochrome retains literal status labels and the `*` sort marker.
The standard ANSI subset also works on 256-color terminals; plain and redirected
output contain no color or cursor-control sequences.

`make test-ui-format`, `make test-ui-layout`, and `make test-ui-bench` cover
formatting, all views, navigation, styling, and exact-value/snapshot immutability.
The layout matrix includes 80x24, 100x30, 120x40, 160x45, and 200x60; additional
40-column and 20-row cases verify complete detail and matrix-cell recovery.
`make bench-ui` measures frame construction, final clipping/styling, and a mock
write sink without capture, workers, MMDB, SQLite, or live network operations.
`./tests/bench_ui --extended` adds detail/help/sort views.
`./tests/bench_ui --preview 1 120 40` prints a single deterministic, capture-free
page for visual inspection (page, columns, rows); it is fixture data, not live
traffic. The preview is plain output and never acquires packets or opens a
database.

In an isolated OpenBSD comparison against `ae2abd2`, sampled primary-page
mean/p95/maximum redraw times were:

| Page | Baseline (ms) | Redesigned (ms) |
|---|---:|---:|
| Traffic | 0.193 / 0.421 / 0.487 | 1.516 / 1.751 / 2.105 |
| Networks | 0.928 / 1.090 / 1.491 | 2.490 / 2.738 / 2.969 |
| Protocol | 0.114 / 0.157 / 0.168 | 0.305 / 0.468 / 0.523 |
| Health | 0.116 / 0.169 / 0.171 | 0.143 / 0.153 / 0.274 |
| Population | 0.094 / 0.121 / 0.150 | 0.129 / 0.179 / 0.212 |

The comparison uses identical fixture values and harness files, including the
real copy/sort of 1,000 ASNs. Presentation is measurably heavier, despite unchanged
capture/statistical code. Small samples and a mock sink do not establish actual
terminal/network tail latency or unchanged live BPF loss. No new dependency,
packet-path formatting, statistical calculation, or database operation is added.

Page 1 separates mode-3 `REQUESTS`, completed-second `REQS/s`, and the existing
request session average from accounted `DATA` and its latest rate sample.
Count columns are exact comma-grouped integers; share and ratio denominators
are unchanged, with unavailable denominators displayed as `N/A`. Country names
use a static common-code catalog with code fallback, not additional lookups.
`d` cycles diagnostics, source detail, country detail, and the overview;
`[`/`]` select detail records or scroll the `r`/`v` views; `{`/`}` scroll detail
text independently of record selection, including on 40x24 screens. Detail preserves full
addresses and reversibly escaped stored organization bytes. Narrow tables hide
lower-priority columns before shortening addresses or clipping text.

Page 2 keeps the existing descending `s/P/S/a/r` sorts and `v` views. The selected
column has `*` plus a trusted color span when color is enabled. `n` toggles the
small user-provided cosmetic ASN-name catalog (default on); these labels are not
ASN database facts. Off/unmapped rows use stored organization text safely clipped
for display. `d` shows the selected row's full escaped original, `[`/`]` select
ranked records, and `{`/`}` scroll long detail or oversized version groups.
Narrow version tables fold into complete per-value rows rather than clip counts.
CC/MIXED is ASN range metadata,
not physical geography. Known top-3/5/10 shares retain their original denominator.

Page 3 presents protocol outcomes separately from accounted data, with VERSION,
MODE, and STRATUM tables. Wide screens use three panels when exact fields fit;
otherwise tables stack. `[`/`]` scroll overview/diagnostics or page existing
cross-tab columns, `{`/`}` page matrix rows independently, and `d` opens full
protocol diagnostics. Row/column omission indicators keep every cell reachable,
including on 80x20 screens. Matrix membership and
cell values are unchanged, including zero columns for excluded data modes.
Version header counts include control/private; per-source ratios use tracked
data and overlapping version-source masks. Stratum 0 is context-dependent
(unspecified client / possible server KoD), not inherently an error. Reason
counters can overlap and are not summed into invalid outcomes.

Page 4 keeps the original health predicate and highwater update. `d` toggles the
complete technical view; `[`/`]` scroll, including rows that cannot fit the
overview. BPF drops/receive are raw platform counters, with NTP loss fraction
explicitly `N/A`; the delta is since the capture-stat baseline, not the last UI
frame. Performance uses supplied units: dispatch/DB integer milliseconds remain
coarse, while nanosecond peaks and measured millisecond doubles use readable
durations. Analysis completion age is wall-clock age, not monotonic snapshot age.
Source block/index/retired byte sizes are allocated-accounting values, not RSS.

Page 5 separates measured source-IP population/activity from inferred polling and
EXPERIMENTAL association scenarios. `b` toggles request/lifetime buckets, `p`
cycles observed intervals/cohorts/overview, `m` toggles the guarded model, and
`d` adds methodology/raw values. `[`/`]` scroll every view without changing its
sample or membership. Young activity windows display `N/A`; raw observations
remain in detail. Churn and all-data concentration retain their original
denominators and availability masks. Polling reports the original interval
ranges (not invented midpoint medians); source-weighted cohort means are not
retained and display `N/A`. Model brackets retain two significant figures and
are scenarios, not confidence intervals or physical-device counts.

Periodic live refresh uses monotonic time, independent of wall-clock changes
and UTC-minute database persistence. Instantaneous QPS samples accounted packets
on its own one-second monotonic timer, divided by actual elapsed sample time.
Page changes, sorting, and resize redraws display the last sample without
resetting it; `-r` changes display cadence, not the sampling interval.

Live output accepts `-o auto|compact|full|plain` (default `auto`). Auto uses a
terminal layout when stdout is a terminal and plain output otherwise. Terminal
width is read with `TIOCGWINSZ`; window changes are handled safely. Traffic page 1
places country and source tables side by side at widths of at least 110 columns
when not in compact mode; narrower or short auto layouts stack them. Top source rows are
cached and refreshed less often than scalar counters; ASN rows are refreshed
on every ASN-page render. Tables truncate organizations to terminal width and
use available height. Population values are session
estimates rather than unique-client identities; NAT, spoofing, outages, and
incomplete observation windows are material caveats.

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

On OpenBSD amd64 the stored source is 744 bytes, its cold index wrapper is 24
bytes, and a 32-record block is 24,592 bytes. Approximate steady-state block and
pointer-index storage, excluding allocator overhead, is:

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

## Notes

The reported country is the MaxMind country associated with the observed source IP. It is not proof of physical client location, and spoofed UDP source addresses are possible.

Capture diagnostics on stderr periodically report libpcap/BPF received and
dropped packet counts, cumulative and interval BPF drops, recognized UDP123 packets,
accounted packets, active minute, flush/rollover results, and the last
parsed/accounted packet timestamps. A final snapshot is printed at shutdown.
These values should be correlated before treating historical counters as
lossless; a missing minute is not proof of zero traffic.

On OpenBSD, capture and report modes lock their filesystem view with
`unveil(2)` after initialization and apply mode-specific `pledge(2)` promises.
Live additionally promises `tty` when either stdin or stdout is a terminal.
Terminal status is cached before sandboxing; redirected stdout uses an 80x24
fallback without terminal ioctls. Fully redirected live, non-live capture,
and report modes omit the `tty` promise.
Writable capture also promises `fattr`: SQLite may call `fchown`/`fchmod` for
WAL/shared-memory sidecars after startup. Read-only reports do not request it.
Every report command, including `population`, opens the database and then
sandboxes itself before reading any rows, because stored rows are untrusted
input. Reports promise only `stdio rpath flock`; no mode promises `unix` or
`inet`, because ASN downloads and GeoIP setup finish before the sandbox.
Capture is privilege separated. An unprivileged capture process, chrooted to
`/var/empty` when started as root, holds only the BPF device and parses
packets; the main process receives validated fixed-size records over a
`socketpair(2)` and drops to the owner of the database directory. See
`docs/privilege-separation.md`. `capture -F file.pcap` replays a capture file
through the same path, which needs no root.
The ASN database refresh downloads and decompresses in its own unprivileged
process, restricted to the CA and resolver files, and the main process only
validates and installs the result.
`make test-sandbox` exercises real post-pledge file attributes and SQLite writes
on isolated databases without opening a BPF device.
The database directory must be writable by the capture account; historical
reports require only read access. Automatic ASN
provisioning additionally requires libcurl and zlib and write access to the
default ASN database directory. Capture requires
the account running the program to have access to the BPF device and read access
to the ASN TSV when ASN mode is enabled.
