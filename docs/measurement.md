# Measurement

What each number ntpgeo shows means, and what it cannot prove. For how to
read the display, use the manual; this is for whoever has to trust the
figures.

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

Page 5 (Health) prioritizes monotonic capture uptime, exclusive outcome counts, valid/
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

## PPPoE decoding

The PPP_ETHER decoder expects the OpenBSD 7.9 layout observed on pppoe0:

```text
0..1   PPPoE version/type + code
2..3   session ID
4..5   payload length
6..7   PPP protocol
8..    IP packet
```

The kernel BPF filter is `udp dst port 123`.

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

`ntpgeo population` reports the request and lifetime buckets. Request/source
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

Page 5 (Health) reports IPv6 decoder availability, DLT, filter installation, and observed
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
request bucket counters 168 bytes, and lifetime counters 72 bytes. Analysis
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

`ntpgeo population` reports **observed client intervals** and **inferred source
polling cohorts**.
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
analysis pass. Minimal inputs are copied first; inference runs on the
copies. Address keys survive source-table rehashing, and revisions requeue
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
The fixed dirty queue consumes **81,920 bytes**; analysis polling scratch is
**67,584 bytes**, in addition to Phase 2's **201,744-byte** ring scratch.
Before the stable-block storage change, source-hash spare slots also held full
records. The Phase 3 prototype needed about 1.344 GiB of raw table storage for
one million sources, before queues, snapshots, ASN state or allocator cost.
The current storage layout and its memory budget are documented below.
`make test-polling` exercises the real callback/analysis/persistence/UI paths with
explicit clock/country/capture-stat stubs, dead pcap, and in-memory SQLite.

## Polling queue

Median, cohort, and nominal matching run outside callbacks, on copies. The fixed dirty queue holds 4096 stable address keys. Each analysis pass processes up to eight batches of 256 minimal copied inputs. Revisions requeue sources that change during computation. Overflow triggers bounded 2048-slot recovery scans; votes are not silently lost. There is no full source-table copy per render. Snapshots include observed as-of time, latest analyzed-input age, pending work, overflows, scan state/passes, source eligibility, errors, and confidence counts. Inference is marked PARTIAL/stale while work remains; mixed copy ages are not claimed to be one complete as-of.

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

## Source concentration

Source concentration uses the exact top-1024 heap at one immutable as-of stamp, with no source tracking allocation loss or capacity rejection. Top-10/100/1000 shares remain exact for large populations. A rank covering every source has 100 percent share. Top one percent is available when ceil(N/100) fits in the heap; bottom 90 percent is the exact complement of the top ceil(N/10) when that rank fits. Unavailable ranks are N/A, including top 10000 above 10000 sources. Percentile ranks use ceil(N/100) and floor(0.9*N). No sampled rank or missing tail is invented. Tracking allocation failures disclose incomplete source observation.

## Phase 5 Experimental Association Scenarios

`ntpgeo population` prints the model. The output is explicitly **EXPERIMENTAL traffic-association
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

Analysis caches two scalar contributions per source, requests and
accepted intervals, alongside its analyzed cohort membership. Shared totals for
all five existing cohorts are updated by subtracting the previous analyzed
contribution and adding the copied input's contribution in the same update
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

## Capture scheduling and BPF diagnostics

Capture uses libpcap and installs the filter "udp dst port 123". The PPPoE decoder supports the OpenBSD 7.9 packet layout used by "pppoe0". The account running capture must be permitted to access the BPF device. After activation, libpcap nonblocking mode is enabled and verified; startup fails if nonblocking capture is unavailable. Capture is serviced on descriptor readiness and every 50 milliseconds using monotonic time, even without a selectable descriptor. A full 512-packet dispatch continues without requiring another readiness event. Each event-loop iteration allows at most four batches and a cooperative 5-millisecond work budget checked between batches; a single batch may exceed the budget. Pending work survives either limit, while an empty or smaller batch clears continuation so idle capture waits without spinning. Poll waits for the earliest capture service, redraw, or rate sample deadline. On OpenBSD, before sandboxing, capture requests a 100-millisecond BPF partial-buffer wait timeout with BIOCSWTIMEOUT and reads the effective buffer size with BIOCGBLEN. Failed ioctls warn but do not stop capture. Capture health, verbose periodic diagnostics, and unconditional shutdown diagnostics report nonblocking poll/timer mode, requested/effective buffer, effective wait timeout, dispatch/full-batch counts, maximum dispatch-start gap, last/maximum dispatch duration, and last/maximum timestamp delivery lag. Effective buffer 0 or wait timeout -1 means unknown or unsupported. Delivery lag is realtime callback time minus the packet timestamp, clamped to 0--60 seconds; clock changes and differing timestamp sources can distort it. This diagnostic never controls scheduling or traffic accounting. Phase 3 excludes polling evidence with delivery lag above five seconds.

## Live refresh and terminal handling

Refresh deadlines use monotonic time independently of wall-clock minute persistence. Instantaneous QPS samples accounted packets on an independent one-second monotonic timer using actual elapsed time; navigation and resize redraws reuse the last sample and do not reset sampling.

Terminal size is read with TIOCGWINSZ and SIGWINCH is handled without performing unsafe work in the signal handler.

## Live display formatting and colour

The footer includes context controls only when they fit. Foreground color is disabled for plain output, redirected stdout, TERM=dumb, or any present NO_COLOR value, including an empty value. Original stdin status flags are restored on exit. ASCII display aliases replace controls and non-ASCII bytes with ?; stored organization bytes are unchanged. Live formatting is centralized and locale-independent. Detailed integer values use thousands separators and remain exact. Existing percentages use one decimal at one percent and above, two below one percent, and less than 0.01 percent for a smaller positive value. Unknown denominators are N/A, not zero. Timings retain supplied precision with readable units; byte summaries use IEC units. Shortened fields have visible markers, with full addresses and original organization bytes available in detail views. Counts, sampling and model calculations are unchanged. Styles change foreground colors only, leaving the terminal background and palette in the user's control. Selected navigation and sort headings use cyan and bold; known healthy status is green, existing warning states amber, and existing capture failures red. No new loss threshold or health predicate is introduced. Monochrome retains literal statuses and the selected-sort marker. The standard ANSI subset also works on 256-color terminals. Plain and redirected output contain no color or cursor-control sequences. Presentation tests cover all six pages and their views at 80x24, 100x30, 120x40, 160x45 and 200x60, plus narrower detail-recovery cases. The UI benchmark uses immutable fixture values and a mock write sink, including existing ASN copy/sorting, but no packet acquisition, workers, database or external lookups. Sampled redesigned primary redraw means ranged from approximately 0.129ms to 2.490ms; presentation costs more than the prior renderer. Small samples do not establish live BPF loss or terminal/network tail latency. Capture and statistical calculations are unchanged.

## Startup and live data refresh

Capture and live report each preparation stage on stderr, then print
`startup complete; starting capture in 1 second` before the capture loop. Top
source rows are cached and refreshed less often than scalar counters; network
rows are refreshed on every Networks render. An ASN is marked MIXED when the TSV
range countries of its observed sources differ; that is range metadata,
separate from GeoIP source country.

## ASN lookups

Lookups use sorted in-memory IPv4 and IPv6 ranges and perform no DNS or other
I/O.
