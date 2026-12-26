# Changelog

What changed for people who run ntpgeo. Each release adds an entry here;
`make test` checks that the current version has one.

## 3.95.2

- **The sources are in `src/` now.** The top of the repository keeps the
  README, the manuals, the licence and the Makefile. Nothing that ntpgeo
  does, prints or stores changes, and `make install` installs the same files.
- Tests: the checks that read the sources read them in `src/`.

## 3.95.1

- **ntpgeo is free software under the ISC licence.** `LICENSE` holds the
  text, and each source file, script and manual starts with the same notice.
  The manuals name the author. Apart from the aliases below, nothing that
  ntpgeo prints, counts or stores changes.
- **The built-in network aliases are examples now.** They use documentation
  AS numbers (RFC 5398), so they name no real network. A network shows its
  PeeringDB name, or else its registry name. To keep an alias, add it to
  `ui_catalog.h`. The manual no longer lists the aliases as a name source.
- The test data holds no copy of data whose terms do not allow one. The
  PeeringDB names in `tests/fixtures/networks.tsv` are invented, with the
  same length and shape. The fuzz seeds for the PeeringDB and address-kind
  files are invented rows in those formats. The IPtoASN rows (public
  domain) and the registries' delegations stay. The other tests and examples
  use invented networks on documentation AS numbers.
- `tests/fuzz/update_corpus.sh` copies only the registry and IPtoASN files.
- Tests: `tests/test_licence.sh` (`make test`) fails when a source file
  does not start with the notice in `LICENSE`. It also fails when OpenBSD's
  imsg files lose their own notice, or when an invented data file does not
  say so. It also fails when a shipped alias is not on a documentation AS
  number.

## 3.95.0

- **Completions for the fish shell.** The package puts `ntpgeo.fish` and
  `ntpgeoctl.fish` in `/usr/local/share/fish/vendor_completions.d`, where
  fish finds them. Nothing that ntpgeo prints, counts or stores changes.
- Tab completes the commands, and the options of each command only. It
  completes the windows of `stats`, the hours of `-s` and the layouts of
  `-o`.
- It completes interfaces for `-i`, files for the options that take one, and
  `off` for `-a`, `-p` and `-C`.
- The window of `stats` may come before or after its options, as ntpgeo
  reads it. No option is offered after a window that follows the options.
- For `ntpgeoctl`, Tab completes `tracking`, `memory` and `live`, the values
  of `-s` and `tracking`, and the options of `live`. It also works after
  `doas`.
- Tests: `tests/test_fish.sh` fails when a command, option or value of the
  usage is not completed. It also fails when a file's copy of a `getopt`
  string differs from the program's. With fish installed, it completes 42
  command lines. `tests/test_package.sh` and `pkg/deploy.sh` check that the
  package installs both files. `tests/test_docs.sh` holds their descriptions
  to the retired words and UK spelling.

## 3.94.0

- **Removed: `ntpgeo population` and `-R`.** Addresses cannot tell how many
  clients there are, and most of its figures were N/A or scenarios. It now
  gives the usage error of any unknown command.
- **`stats` shows the poll intervals**: the accepted intervals of the window
  in eleven bins, and the median bin. They are stored for all addresses only,
  so with `-c`, `-A`, `-4` or `-6` they read N/A.
- **`stats` shows the address concentration**: the share of the data packets
  that the busiest 10, 100 and 1000 addresses sent. Like the address count,
  it needs complete address rows in every minute of the window.
- Address rows are kept by the hour, so the address figures cover each whole
  hour the window touches. The manual now says so.
- **No report writes a file.** Only `population` kept SQLite's temporary data
  in a directory of its own, so the report sandbox no longer allows one.
- **The manual was wrong in four places.** `top` named `-n`, which is `-l`
  since 3.35.0. `stats` named `-f` for `-4` and `-6`, and listed a stratum it
  does not show. `kinds` named `-p`, which it refuses, and its synopsis and
  usage left out `-l`.
- Tests: new ones fail on 3.93.0. `population` and `-R` give the usage error,
  and neither the usage nor the manual names them. `stats` prints the poll
  intervals from the stored minutes, N/A when filtered, and leaves out a
  minute of an old format. The concentration is exact over six hours, with
  filters, with the newest minute unfinished and with incomplete address rows.
  Each report's COMMANDS entry names only options in its synopsis. The
  history fuzzer checks the new sums, and a seed with a 5-minute window
  reaches the address figures. A report that creates a file is killed, as
  it was on 3.93.0 without the population directory.

## 3.93.0

- **The NTP versions and validation tables start straight under the page
  header**, as the main tables have since 3.77.0. On Country and Networks,
  `v` no longer shows three or four lines above the table, so each view
  has room for more rows.
- Gone from the NTP versions tables: the line about addresses using
  several versions, the Old ver% line and the `Sorted by` line. Help (`?`)
  now says that the version columns overlap, and defines Old ver% on both
  pages.
- Gone from the validation tables: the UDP 123, Invalid and Truncated
  totals, the `Not attributed` line and the `Sorted by` line. Health has
  the Invalid and Truncated totals. Protocol's detail (5, then `d`) shows
  the packets with no country or network, by outcome.
- **The packet ranking is marked on Rank.** A versions table starts in the
  main table's order, which has no column of its own. Rank now shows it,
  as `Rank*`, or `Rank^` when reversed.
- **`r` on a versions table's ranking did nothing.** The `Sorted by` line
  said `reversed`, but the rows kept their order. Now the fewest packets
  come first.
- New tests fail on 3.92.0. Every view of Country and Networks starts with
  its header row, with one sort mark and no lines above it. The versions
  tables mark their ranking on Rank, and `r` reverses it. The layout property tests accept a
  marked Rank, with the ranks under the mark.

## 3.92.0

- **`ntpgeoctl live` ended with `capture stopped` while capture ran on.**
  Holding a key on a long table, on a busy host or with many networks,
  could end the display. Each redraw left little time to read the next
  view. Capture closed a connection that had not asked for anything for
  10 seconds, even while it was still reading its view.
- Taking a view now counts as activity. A connection is closed after 10
  seconds in which it neither asks for nor takes anything. It is also
  closed when a view is not taken 60 seconds after it was asked for.
- The display now reads all that has arrived before it redraws. Both ends
  use 1 MB socket buffers, so a view of megabytes takes a few reads.
- **The display says why it ended.** Capture sends its reason before it
  closes a connection. `capture stopped` now means capture stopped, with
  status 0. Otherwise the display says `capture closed the connection`
  and the reason, or `connection to the capture lost`, with status 1.
- New tests fail on 3.91.0. A client taking a view slowly stays
  connected, and one that takes too long is closed. Each close sends its
  reason. A display with 60,000 networks stays attached with Page Down
  held, and each way the display ends says so.

## 3.91.0

- **Sources starts as Networks does.** Page 3's columns now begin Rank,
  CC, Country, ASN, Network, as page 2's do. Address follows the name,
  then Packets, Share, Requests and Last seen as before.
- ASN is right-aligned on Sources, as on Networks.
- `s` and `S` visit the columns in the new order. On a narrow terminal
  the same columns go first, and Address is still the last one cut.
- The help for page 3 explains the columns in the new order.
- New tests fail on 3.90.0. They check that pages 2 and 3 start with the
  same columns. On Sources, ASN sorts by number and Address by address,
  and ASN lines up under its header. A help check now finds columns
  explained out of the table's order on pages 1 to 4.

## 3.90.0

- **`stats` and `population` give their figures while capture runs.** A
  report window ended after the newest stored minute. Capture writes that
  minute every 10 seconds, so it was almost always unfinished. The rate,
  the address counts and the model then read N/A, except in the seconds
  after a minute began.
- These reports, and `rate`, now end the window one minute earlier when
  the newest minute is unfinished and that earlier window is complete.
  They never go further back.
- Each report says so on a new line. In `stats` and `population` it reads
  `Newest minute N left out: it is not finished`. In `rate` it reads
  `Newest minute: left out (not finished)`.
- **`rate` gave rolling rates that were too low.** The 1-minute rate divided
  the open minute's packets so far by 60 seconds. Rolling rates now end at
  the newest whole minute.
- `rate` gives a rate only when capture watched each minute whole. A
  restart's first minute counted as whole before. A new line,
  `Partial minutes:`, shows how many there are.
- **The capture process passed on packets late under load.** One read from
  the kernel can hold more packets than a batch of 256. The rest waited for
  the next packet to arrive, at least 100 ms, and were not counted at a stop.
  They now follow at once.
- **Short of memory, an address was counted again on each packet.** When its
  24-hour record could not be made, every packet added it to the address
  counts again. It is now counted once its record exists, and the failure
  shows on Health.
- New tests fail on 3.89.0. They cover windows with an unfinished newest
  minute and partial minutes in `rate`. They also cover a burst from one
  kernel read and the 24-hour record short of memory.

## 3.89.0

- **Each word in the reports means one thing.** The reports used several
  names for one count. They now use the terms in "Words used" in the manual.
- **`rate` labelled packets as requests.** It counts every packet, as its
  manual says, but its labels said `req/sec`. The numbers are the same; the
  labels now say packets.
- **`countries` said requests too.** Its heading is now `NTP PACKETS BY
  COUNTRY`.
- A script that reads report output needs the new labels:

| Report | Old | New |
|---|---|---|
| `rate` | `Average req/sec`, `Peak req/sec`, `Peak req/min`, `req/sec` | `Average packets/sec`, `Peak packets/sec`, `Peak packets/min`, `packets/sec` |
| `countries` | `NTP REQUESTS BY COUNTRY` | `NTP PACKETS BY COUNTRY` |
| `population` | `SOURCE POPULATION` | `ADDRESS POPULATION` |
| `population` | `Observed address uniques=`, `mode3 requests=` | `Observed addresses=`, `requests=` |
| `population` | `Observation: packets N, sources N` | `Observation: packets N, addresses N` |
| `population` | `Source coverage:` | `Address coverage:` |
| `population` | `Request/source buckets`, `sources=` | `Requests per association buckets`, `associations=` |
| `population` | `zero-mode3 associations=` | `no-request associations=` |
| `population` | `Validated mode3 interval evidence` | `Validated request interval evidence` |
| `population` | `Source-weighted ...: sources=` | `Association-weighted ...: associations=` |
| `population` | `qualified QPS=`, `distort QPS` | `qualified requests/sec=`, `distort the rate` |
| `population` | `fewer than 30 qualified sources` | `fewer than 30 qualified associations` |
| `population`, old rows | `No source-minute data`, `new source history N/A`, `no compatible source history` | `No address-minute data`, `new address history N/A`, `no compatible address history` |
| `population`, old rows | `Packets/source buckets (sources,...)`, `not a mode-3 request count` | `Packets per address buckets (addresses,...)`, `not a request count` |
| `population`, old rows | `Top-source concentration (...; QPS excluding top)`, `qps=`, `Historical hourly source buckets` | `Top-address concentration (...; packets/sec excluding top)`, `packets/sec=`, `Historical hourly address buckets` |
| `stats` | `Observed mode3 requests`, `Request QPS` | `Observed requests`, `Requests/sec` |
| `stats` | `Address uniques=`, `Address uniques: N/A (... source coverage)`, `Source-weighted cohorts` | `Addresses=`, `Addresses: N/A (... address coverage)`, `Association-weighted cohorts` |
| Sources page, search | `N of M sources match` | `N of M addresses match` |

- The glossary gives each term one meaning. It adds **Association**: one
  address in one session.
- **GETTING STARTED is a list of steps**, one instruction to a step.
  Upgrading has its own steps.
- **The manual and the README name all five setup scripts.** From 3.52.0
  they named four, and left out `setup-networks.sh`, which fetches the
  network ranges.
- **DIAGNOSTICS gives the cause and the action** for more messages. New
  entries cover a missing interface, a busy control socket, `vacuum`, a
  database from a newer version, stale reference files and stopped processes.
- When the country database was missing, DIAGNOSTICS said to run
  `geoipupdate`. It now names `setup-dbip.sh`.
- The README's install section is a list of steps.
- The help's long sentences are split: none has more than 25 words.
- So are the long sentences in DIAGNOSTICS, CAVEATS, `ntpgeoctl(8)` and
  `ntpgeo.conf(5)`. `ntpgeoctl status` is described one item at a time.
- `docs/writing.md` holds the writing rules, taken from ASD-STE100
  (Simplified Technical English), and the list of retired words.
- Tests: retired words stay out of the program's strings, the manual and the
  README, and a faulty copy with one is noticed; the limits in writing.md
  are the ones the checks use; every numbered step in the man pages is one
  sentence of at most 20 words; DIAGNOSTICS, CAVEATS and the two companion
  pages have sentences of at most 25 words; GETTING STARTED and the README name every setup script;
  DIAGNOSTICS, `tests/diagnostics.list` and the program's messages agree both
  ways; help sentences have at most 25 words, and a faulty copy with a
  longer one is noticed; this entry's sentences have at most 25 words. The
  reports' tests expect the new labels. They fail on 3.88.0.

## 3.88.0

- **A loss marks only the minute it happened in.** A stored minute is
  "complete" only when nothing went wrong in it, and `stats` gives rates
  only over complete minutes. Until now one kernel drop, one pause of over
  a second, one failed write or one refused address marked every later
  minute of the run as incomplete too, so on a capture left running for
  weeks the rates read N/A until it restarted. Each loss now marks its own
  minute; minutes after it can be complete again.
- Drops are read about once a second, so drops found in a minute's first
  two seconds also mark the minute before, and a pause marks every minute
  it touched. Addresses refused earlier still keep a later minute's address
  figures out of reports, through the coverage check.
- Health's technical view shows **Complete minutes**: how many of the
  minutes written this run were complete.
- Minutes already stored keep the marks they were given.
- Tests: across eighteen minutes, each loss (accounting error, early and
  late drops, a short pause, pauses before and across a boundary, a refused
  address, a failed write) marks its minute, and the minute before when it
  should, and the next clean minute is complete; Health's count matches the
  rows; the writer marks an earlier minute and reports what it did; jobs
  with a malformed mark are refused. They fail on 3.87.0.

## 3.87.0

- **The shutdown report counts every lost minute.** A minute that could not
  be queued for the database (the queue full, or the writer stopped) was
  counted while capture ran, but the shutdown report, the line in syslog
  and the exit status said nothing was lost. They now add it in.
- **When the capture process stops, its reason is logged.** It sends its
  error and exits; ntpgeo treated the hang-up as its own poll error,
  stopped with "capture poll descriptor error", and never read the reason.
  It now reads the channel first, so the capture process's message, or
  "exited unexpectedly", is what you see.
- **Full batches count.** Health's Full batches compared each batch with
  512 records, but the capture process sends at most 256 at a time, so it
  was always 0, and a full batch did not ask for the next one at once.
  The two limits are now the same, and the build checks it.
- `make test-quick` runs again: since 3.52.0 it named a test that no longer
  existed and stopped. The document checks now catch that.
- The program uses no atomic types any more: every process has one thread
  and shares nothing, as the documents say. A test keeps them out.
- Tests: a minute refused at the final handoff is reported lost; a
  hang-up, with or without data, reads the channel; a full message is a
  full batch; no atomics in the program. Each fails on 3.86.0. A further
  check that the capture process's message is read before end of file
  pins what the channel already did.
- The developer documents are rewritten: `docs/storage.md` and
  `docs/measurement.md` describe this release only, page by page and table
  by table, with what changed listed at the end. Wrong statements are
  corrected (the Protocol page's number, how often retention runs, address
  records said to last the whole run, the batch size), and the document
  checks now catch page numbers written in any form, the batch size, make
  targets that do not exist and retired column names.

## 3.86.0

- **Reqs/addr and Pkts/addr no longer grow with uptime.** They divided
  every request or packet since capture started by the addresses of the
  last 24 hours, so after a month they read about 30 times too high. Both
  sides now cover the last 24 hours: the counts are kept by the hour for
  every country, network and kind, and in all. This applies on Country,
  Networks, Kinds, Protocol, the version tables and the detail views, and
  to sorting by those columns. Country detail also shows the requests of
  the last 24 hours. Each network costs about 600 bytes more.
- **A network's packets are counted whether or not its addresses are
  kept.** With address tracking off (`-N` or `i`), or for an address the
  memory budget refused, the network's Packets, NTP versions and Share
  stood still while the total grew.
- Packets, Requests and the NTP version columns still count the whole run.
- Tests: the 24-hour counts' window, idle hours, reuse and limits; ten
  addresses asking hourly for 30 days give 24 requests per address, not
  720, on every page that shows the ratios; one real analysis pass
  publishes the 24-hour figures and no live pointer; a network counts its
  packets with tracking off and past the budget; a kind's requests leave
  its ratio a day later.

## 3.85.0

Corrections to how the live display labels its figures. No count changes.

- **The loss and disk warnings send you to the right page.** The header on
  every page said `see 5 Health`; Health is page 6. The help's search said
  Protocol, Health and Kinds were pages 4, 5 and 6; they are 5, 6 and 4.
  Page numbers now come from the tabs, so they cannot drift again.
- **Networks: "Packets 5m" is now "Active 5m"**, which is what it always
  counted: the network's addresses that sent a packet in the last five
  minutes, not their packets. The help and the sort list say so.
- **Health: the "Drops since start" row is gone.** With `-v`, every
  periodic report reset it, so it showed drops since the last report.
  BPF drops above it already counts this run's drops.
- **A search keeps ranks.** On Country, Networks and Sources a row found by
  `/` shows its rank in the whole table, not its place among the matches.
- Kinds with address tracking off: a provider's Addresses is marked `~` as
  an estimate, as on Country, and its regions and countries show N/A
  instead of 0.
- Protocol detail's version population is headed as the addresses of the
  last 24 hours, which it is; the rates view's "Addresses kept this
  session" is "Addresses kept now", since the memory budget drops old ones.
- Tests: the warnings and the help's search name the page their tab shows;
  Active 5m counts one address sending 100 packets once and two addresses
  twice, and is labelled so; the technical view has no row a report can
  reset; a searched row keeps its rank on all three pages and in every
  Country table; Kinds marks estimates and shows N/A when tracking is off.

## 3.84.0

- **The capture interface has no built-in default any more.** It was
  `pppoe0`, which suits only PPPoE uplinks. `capture` and `live` now need
  `capture on` in `/etc/ntpgeo.conf`, or `-i`, and without either they stop
  at the start with `no capture interface: set "capture on" in
  /etc/ntpgeo.conf, or use -i`. The reports and `-F` need no interface.
- The example `/etc/ntpgeo.conf` now sets `capture on pppoe0`; every other
  setting is still commented out with its default. If you never edited the
  file, the upgrade replaces it and capture carries on as before. **If you
  edited it, don't set `capture on`, and don't give `-i` in the rc.d
  flags, add `capture on pppoe0` (or your interface) before upgrading.**
  Check with `ntpgeo -n`.
- The rc.d script, ntpgeo(8), ntpgeo.conf(5) and the README say where the
  interface is set.
- Tests: capture and live without an interface are refused, with the file
  they read named in the message; `capture on` in the file and `-i` are
  used; `-F` and the reports need no interface; `capture on ""` is refused;
  the example sets `capture on` and nothing else; the compiled-in default
  does not come back.

## 3.83.10

- Fixed a small memory leak when a history database could not be opened for
  reading. No command uses that path yet.
- The test suite now also runs under AddressSanitizer, LeakSanitizer and
  UBSan on Linux, in CI on every push and with `tests/linux/test_asan.sh` by
  hand, apart from the tests of OpenBSD itself: BPF capture, the sandbox and
  the stress and soak runs. It found the leak above, and two in the tests.
- The fuzzers' Linux builds now treat a missing error pointer to `strtonum`
  as OpenBSD does.

## 3.83.9

- Fixed the distinct address counts going wrong once a capture had run for
  more than a day. When the 24-hour record of addresses grew while some of
  its records were due to expire, the same record was taken off the counts
  again on every pass until the growth finished, so the address figures by
  country, network, kind and NTP version could wrap round to enormous
  numbers. Anyone able to send packets the capture sees could bring it on
  with enough new source addresses. The same record could later also cut
  another address's link to its 24-hour record.
- `ntpgeoctl tracking on` while tracking is already on now changes nothing.
  It used to empty the distinct address counts while keeping the 24-hour
  record, so a day later they fell below zero as those records expired.
- Live accounting is now fuzzed over time, in CI under AddressSanitizer and
  in `make test`: packets, floods of new addresses, the clock moving on by
  up to a day, the memory budget and tracking switching, with every count
  and link checked after each step. It found both faults above.
- Test builds fill a removed address record with junk until its slot is
  reused, and check the junk then, so a write through a stale pointer to
  one is caught; AddressSanitizer catches the access itself.
- The build now warns on format strings that are not literals and on
  variable-length arrays.

## 3.83.8

- The country database reader is now fuzzed with libFuzzer in CI. CI builds
  libmaxminddb 1.14.1, the version the server runs, from MaxMind's release
  (pinned by checksum) with the fuzzer's instrumentation, so mutation is
  guided through the library's own parsing. The seeds come from a small
  writer of the MaxMind format; a new test checks that the installed
  library reads each one as intended.

## 3.83.7

- The history rows that every report reads back are now fuzzed with
  libFuzzer in CI as well as on OpenBSD. The new target runs all 13 queries,
  including the three behind `ntpgeo countries`, `kinds` and `types` that the
  older fuzzer never called, and checks that each leaves no statement or
  transaction behind, never changes the file, stays within the room it was
  given and answers the same when asked twice.
- Removed an unused history query that could not have worked on any
  database ntpgeo writes (it read a column the table has never had), and two
  status fields nothing set.

## 3.83.6

- The live display's title line colours only the page's name; the version
  and runtime before it are in the ordinary text colour.

## 3.83.5

- `ntpgeo kinds` lines up its table of kinds: the Kind column is as wide as
  the longest category, so the Starlink row (satellite) no longer pushes its
  figures out of line.
- `make coverage` measures the suite: lines, functions and branches per
  file, and the functions no test reaches. The first figures and the reason
  for each function left are in docs/testing.md. It found nine functions
  nothing called, now removed, and gaps that now have tests.
- `make -j4 test` no longer starts the network helper test before ntpgeo is
  built; a build check now catches any test that runs ntpgeo without
  depending on it.
- `tests/mutate.sh` tests the tests: it changes a file one small step at a
  time and lists each change they still pass. Its first run, on the check
  that refuses files others can change, led to tests of the descriptor
  returned, errno, descriptors left open and, as root, other owners.

## 3.83.4

- The PeeringDB helper no longer takes JSON's true for a number. An
  organisation id of true was written as "True", and ntpgeo refused the whole
  names file; a true ASN or network id became 1. Such records are now left
  out, as other bad numbers are. Found by fuzzing the helpers.
- The helpers are fuzzed: mutated downloads go through the IPtoASN,
  registration, PeeringDB and kinds helpers, which must never show a
  traceback, and must either write a file ntpgeo accepts or keep the old one.

## 3.83.3

- Networks' version and validation views size Rank for the ranks on screen,
  as the main view has since 3.82.1: it starts at the left edge.
- On Networks, Country now comes before the Registry name column: the name
  shown up to 60 columns, then Country, then the registry text in its own
  column if it fits in full. With real network names at 237 columns, Country
  was left out by a column while the name shown took 20 columns of space.
- A new test draws every page, view and sort column for generated snapshots,
  and for about 2,000 real networks from public reference data, at seven
  widths and two heights, and checks the layout rules on each frame: nothing
  cut short from 80 columns, numbers under their headers, Rank at the left,
  Country where there is room, one sorted header.

## 3.83.2

- The database writer's job check no longer works out where a job's address
  rows start before it knows the job is complete: undefined behaviour on a
  job without its data, found by fuzzing. The writer only checks complete
  jobs, so this never happened in use. No change in what ntpgeo does.
- Every input ntpgeo decodes is now fuzzed in CI with AddressSanitizer: the
  live view, the configuration file, the database writer's jobs and the
  control socket join the packet, channel and reference-file targets.
- CI uses far fewer minutes: fuzzing runs on a push only when fuzzed code
  changes, ten minutes a target weekly, and a newer push cancels the run it
  replaces. Starting the OpenBSD VM is retried once after a GitHub outage.

## 3.83.1

- Reading registration ranges with only one family no longer hands qsort a null
  array: undefined behaviour, harmless on OpenBSD, found by the first fuzzing
  run in CI. No change in what ntpgeo does.
- CI works again: both workflows had failed since late October. The OpenBSD
  tests run as an ordinary user, then the paths capture takes as root; the
  fuzzers build on Linux and run.
- The release procedure waits for both workflows before deploying.

## 3.83.0

- Health's help explains every table on the page and every row and column in
  it, under a heading per table in capitals as on screen, and the traffic rates
  (r). The Status line lists each cause of LOSS/FAILURE.
- The Meaning column on Health is a few words a row, short enough to show in
  full where it fits, rather than a phrase cut off mid-way.
- The help's page list said 4 Protocol, 5 Health, 6 Kinds; it is 4 Kinds,
  5 Protocol, 6 Health.

## 3.82.1

- Networks' Rank column is as wide as the ranks on screen, so it starts at the
  left edge like Country's and Sources'. It was sized for the last network's
  rank even when that was not shown.
- Networks' Country column is no longer crowded out by long names: names have
  up to 60 columns, then Country its room, then names the rest.

## 3.82.0

- Rank is right-aligned on every page; Country and Sources had it on the left.
- Country, Networks and Sources start with Rank, CC and Country, then the page's
  own columns. Networks and Sources gain a Country column, the name of the code,
  shown when the names have taken the room they need; sorting on it keeps it. CC
  sorts by code and Country by name.
- Kind detail opens with a small table of the provider's figures, then a blank
  row before its regions and countries.
- Health's Lookups section has two tables: what the lookups found, and the
  reference data they use with each file's date.

## 3.81.0

- Kind detail shows regions and countries side by side when both fit, beside the
  table and in the view `d` opens.
- Help and the manual explain how regions and countries differ: a region is the
  provider's own label, and a country is where the country database puts the address.

## 3.80.0

- Kinds is now page 4, after Sources; Protocol is page 5 and Health page 6.
- Kinds lists only the kinds with traffic, and says so when there are none.
- On a wide terminal, Kinds shows the top row's detail beside the table. It follows
  the table as you scroll, and `d` still opens it on its own, with all of it.
- `n` works on Sources as well as Networks. The manual said it did, but it did not.
- `n` now names what it does: the Network column becomes Registry name, on every
  Networks view and on Sources. The line it added above the table has gone.
- `n` puts a table sorted or searched by name back in order straight away.
- Network names use the width there is, on Networks, its other views and Sources,
  instead of stopping at 80 columns. A table is only as wide as its longest name.
- Kinds' footer lists its sort and detail keys, which it left out.

## 3.79.1

- The Spamhaus credit is no longer shown on Health or printed by the kinds report.
  DROP's terms, read in full on 2026-11-07, ask for no credit; we had said they did.
  The man page keeps the copyright notice, and `docs/reference-data.md` records what
  the terms do ask. The credit disappears once `kinds.tsv` has been refreshed by the
  daily run and the capture restarted, because the capture reads the file at start-up.
- A credit a list's terms ask for still works: the kinds file can declare one, and the
  kinds report's printing of it now has a test. DB-IP's credit is unchanged.

## 3.79.0

- Help can be searched: with help open, `/` finds a word in the help of all
  six pages, starting on the one you are reading. Matches are highlighted as
  you type, `n` and `N` go to the next and previous one, across pages, and Esc
  clears the search.
- With help open, keys no longer act on the page behind it: `d`, `s`, `r`, `v`,
  `n` and `g` used to change it unseen.

## 3.78.0

- Every page's help now has the same six sections, explains every column and
  count on the page, and lists its keys the same way. Protocol's counts and
  all of Kinds' columns are explained for the first time. What the pages
  share, the top of the page, sorting and searching, is written once.
- Help's headings are bold on every page. Its other lines no longer pick up
  bold or colour by accident from the page behind it.
- Corrected: a loss warning points to page 5 in help, and Protocol's detail
  view sends reason counters to page 5, not to itself. Help no longer calls
  MaxMind the country database, or describes a Hosting networks line.
- UK spelling on screen, in reports, in the manual and in the documents.
  `recognised`, `unsynchronised` and `organisation` replace the American
  forms; in the reports, `Recognised UDP123` and `behaviour`. File names,
  options such as `--organizations` and `NO_COLOR` do not change.

## 3.77.0

- The Country, Networks, Sources and Kinds pages start with their tables,
  which gives each a few more rows. Gone from above the tables: the totals,
  the legends and the `Sorted by` line. The `*` or `^` in the table's header
  shows the sort, `?` explains the columns, and problems are still reported
  there.
- Network top 3, 5 and 10 shares are gone, and no longer computed.
- `Listed (cache full)` is gone from Sources: on a busy server it was always
  there, and said what the rest of the page does.
- The kinds count, unallocated packets, network types and categories are gone
  from Kinds. Health counts unallocated packets, and `ntpgeoctl status` gives
  the rest but the categories, which the table's Kind column names.
- The Spamhaus credit moves to Health's Lookups section.

## 3.76.0

- On a big terminal the Protocol page shows version by mode, stratum by mode
  and stratum by version beside the summary tables, with no key to press. It
  needs 49 rows and enough columns for every table whole, typically about
  180. The `v` views are unchanged, and smaller terminals see no difference.
- Protocol's table titles are now bold in the side-by-side layout, and the
  first row of a table is no longer bold by accident.

## 3.75.0

- The page header is shorter. The page title now follows the runtime on the
  first row, and the requests row starts with the requests. `Page N/6`, the
  local time and `attached` are gone: the tabs show the page, and the key
  line says `q Detach` when attached.
- `addresses off` moves to the end of the requests row, where it fits at 80
  columns beside the longest titles.

## 3.74.0

- Every helper now states that it checks certificates and host names and
  uses TLS 1.2 or later, and a test holds it to that.
- `ntpgeo-dbip` looks up 35 addresses from large networks in the old and
  new files, and refuses the new one if more than a quarter changed
  country. `--accept-change` installs it anyway.
- `ntpgeo-kinds` measures growth in IPv4 addresses: a kind more than
  doubling once it covers a /16, all kinds growing more than a quarter, or
  a new kind over 2% of IPv4. For now it only says on stderr what it would
  have refused, and leaves one line a run in `kinds.tsv.growth`. Refusing
  follows once two weeks of real figures show the limits fit.

## 3.73.0

- Downloaded data is checked harder.
  - `ntpgeo-dbip` stops unpacking at its size limit, so a small hostile
    file can no longer fill memory.
  - A country code from the DB-IP or IPtoASN files must be two letters. In
    the DB-IP file anything else reads as unknown; in the IPtoASN file the
    line is malformed.
  - `ntpgeo-networks` takes control and format characters out of network
    names, and ntpgeo treats a raw control byte in a name as malformed.
    Names in other scripts are unchanged.
  - `ntpgeo top` and `ntpgeo countries` clean stored country codes before
    printing them, as the live pages do, including rows already stored.
  - `ntpgeo-dbip` and `ntpgeo-networks` report a corrupt gzip stream in
    one line and keep the earlier file; they used to stop with a Python
    traceback.

## 3.72.0

- A detached capture now says in syslog when something goes wrong and when
  it has recovered: kernel drops, failing database writes, low disk, the
  retention purge falling behind, addresses refused at the memory limit,
  and packets stopping. One line going wrong, one after 10 clear minutes,
  nothing in between, at most 12 lines in any hour, and never a client's
  address. ntpgeo(8) lists them under DIAGNOSTICS.
- One line a day at midnight UTC, with the day's packets, drops and losses
  and anything unresolved. On a healthy day it is the only line.

## 3.71.0

- A quieter syslog for a detached capture; the terminal is unchanged.
  - Quiet minutes no longer log a line each.
  - Stopping leaves one line saying why, with the packets, kernel drops
    and losses: a warning if anything was lost. The full reports and
    start-up progress go out at debug priority, which syslog discards
    unless `syslog.conf` asks for `daemon.debug`.
  - Warnings that can repeat (control socket errors, refused and lost
    minutes, slow capture steps) log once in 10 minutes, and the next
    says how many were held back.

## 3.70.0

- **Removed:** the Population page. Health is now page 5 and Kinds page 6.
  The `ntpgeo population` report stays, with the same figures.
- Page names no longer move: each tab keeps room for its brackets.
- Page 3's Org column is now called Network, as on page 2, and takes up
  to 80 columns as it does there. It stopped at 40, whatever the terminal's
  width.
- The Kinds page is coloured as the other pages are: the selected row is
  underlined, and the summary line and detail tables' headings are bold.

## 3.69.0

- No change in behaviour: the terminal pages split into short functions,
  the last of four such releases. Together with 3.66.0 to 3.68.0 that is
  46 functions of more than 80 lines brought under it, the longest of
  305. `make test` now refuses any function over 80 lines outside
  `tests/`; the baseline no longer allows exceptions there.

## 3.68.0

- No change in behaviour: the minute's flush, the per-packet accounting,
  packet parsing, analysis and the capture process split into short
  functions (the third of four such releases). No function in those
  files is longer than 80 lines now. The privilege drop stays together in
  `restrict_child`. Packet throughput measured against 3.67.0: no
  measurable change.

## 3.67.0

- No change in behaviour: the history queries, reports and database code
  split into short functions (the second of four such releases). The
  queries in `history_query.c` that were written out again and again
  share two small helpers, and a filter passed as one value. No function
  in `history_query.c`, `reports.c`, `database.c` or `db_writer_sql.c`
  is longer than 80 lines now.

## 3.66.0

- No change in behaviour: the main process's longest functions split
  into short ones, each with one job (the first of four such releases).
  `run_capture` (305 lines) is now startup, one loop and shutdown, with
  startup's failures undone in one place instead of on eight paths;
  `collect_ui_health` (253) fills Health section by section;
  `capture_poll_ready`, `parse_flags` (one function per group of
  options) and `options_command` likewise. No function in `ntpgeo.c`
  or `options.c` is longer than 80 lines now. The golden replay, which
  records every report and screen on recorded traffic, is identical.

## 3.65.0

- **Fix:** the kinds helper now reads the network file `setup-networks.sh`
  writes, under `NTPGEO_DBDIR` when that is set. Before, it always read
  `/var/db/ntpgeo-networks`, so a rehearsal on scratch paths took its
  kinds by AS number from the live file.
- **Fix:** `deploy.sh` runs `setup-networks.sh` first. Before, the kinds
  were fetched before the network file existed on a fresh install, and the
  kinds by AS number were missing until the next day.
- **Fix:** the example `ntpgeo.conf` showed an old network database path,
  and a deprecated setting; both corrected.
- Documentation: the kinds and their sources are listed in one place,
  ntpgeo(8)'s FILES entry for the kinds file (now a list by category);
  ntpgeo(8)'s other sections, ntpgeo.conf(5), the Kinds help and the
  README describe the kinds instead of listing them, so new kinds no
  longer leave them out of date. ntpgeo(8) says the kinds by AS number
  follow ntpgeo-networks' file, whatever `network database` names.
- New regression tests, one for each fix above, and for three earlier
  fixes that had none: the helper's limit on prefixes in all, saved
  PeeringDB organization names cleaned again when read, and `ntpgeoctl
  status` before any packet ("network types: none counted yet").
  `make test` also checks that every kind is named in ntpgeo(8) and that
  each path setting's default matches ntpgeo.conf(5) and the example.

## 3.64.0

- New address kinds, added by the helper alone (3.63.0 made that
  possible):
  - **Tor relays:** every running relay, from the Tor Project's Onionoo
    (public domain). Exits stay "Tor exits". The list must hold 3,000 to
    30,000 relays and every address be an address and port; otherwise the
    earlier list is kept. 8,850 relays besides the exits on 2026-11-01.
  - **Crawlers:** Applebot, PerplexityBot and DuckDuckBot, from their
    official lists.
  - **Hosting by AS number:** Leaseweb (AS60781, AS28753), Scaleway
    (AS12876), Hostinger (AS47583) and Datacamp/CDN77 (AS60068), each
    checked first: held by the company named and declared Content in
    PeeringDB. Left out: IONOS (AS8560 announces nothing), Kamatera (not
    in PeeringDB), M247 (declares itself NSP, so its ranges include
    customers').
- 31 kinds and about 352,000 prefixes on the build host's files.
- RIPE Atlas probes are not added yet: their terms ask permission for
  commercial use.

## 3.63.0

- **The kinds file declares its kinds** (version 2): a `# kind` line for
  each, with its key, name, category and any credit its list's terms ask
  for. ntpgeo sizes everything to what the file holds, up to 255 kinds,
  and adding a kind is now a change to the helper alone. Each declaration
  is checked (key `[a-z0-9-]` up to 24, name printable up to 32, category
  `[a-z ]` up to 12, credit up to 160); a file declaring a kind twice, too
  many, none, or after its prefixes, or naming an undeclared kind, is
  refused with the line. Version 1 files still load with the 23 kinds
  built in.
- `ntpgeoctl live` names kinds as the capture does: the view carries the
  capture's kinds, and a local kinds file numbering them otherwise is no
  longer used for names. `ntpgeoctl status` gets the busiest kinds by
  name.
- Nothing is reserved for kinds that are not loaded: the analysis
  snapshot's fixed part shrinks from 279 KB to 62 KB, the per-kind parts
  allocated for the kinds loaded.
- The Kinds page's legend lists the categories loaded; every loaded
  kind's credit shows there and in `ntpgeo kinds`.
- On real data, `ntpgeo kinds` gives the same report, line for
  line, with 3.62.0 and the version 1 file as with 3.63.0 and the version
  2 file.

## 3.62.0

- **Kinds by AS number**, for networks that publish no address list:
  - **scanner:** Censys's internet-wide scanners (AS398705, AS398324);
  - **hosting:** Hetzner, OVHcloud, Contabo, Alibaba Cloud, Tencent Cloud
    and Huawei Cloud.
  The kinds helper turns each AS number's ranges in the IPtoASN network
  file into prefixes; ntpgeo still does one prefix lookup per packet.
  Each AS number was checked first against the network file and
  PeeringDB: held by the company named, and declared Content (hosting),
  so no ISP's home customers are labelled. AS398722, once listed for
  Censys, announces nothing and is left out. On the build host's files that
  is 3,811 more prefixes (333,120 in all).
- The helper reads the network file with ntpgeo's own checks: a regular
  file, not a symbolic link, owned by root or `_ntpgeo`, not writable by
  group or others, and less than 3 days old; otherwise the kinds by AS
  number keep their earlier ranges.
- A published list wins over an AS-derived one on the same prefix.

## 3.61.0

- **Spamhaus DROP** as an address kind ("abuse"): netblocks hijacked or
  leased by spam and crime operations, from Spamhaus's free JSON lists.
  - The Kinds page and `ntpgeo kinds` show it like any kind, with its
    credit, "DROP list (c) The Spamhaus Project SLU", wherever DROP
    figures appear.
  - The Protocol page shows the control and private packets from DROP
    netblocks and their share; that is where abuse shows.
  - The helper checks each list against its own metadata line (the
    record count must match, the date must be within 14 days) and keeps
    Spamhaus's copyright line in the kinds file. A DROP prefix is
    reported as DROP whatever else covers it.
- **Every kinds list is checked before it is used.** A prefix broader than
  /8 (IPv4) or /16 (IPv6), or more than 600,000 prefixes (iCloud Private
  Relay's is the largest, about 285,000), fails that provider, which keeps
  its earlier ranges; a file over the 1,000,000 ntpgeo reads is not
  written. An IPv6 zone ("%eth0") is not a prefix. Addresses that are not
  globally routed are left out. A broken or tampered source cannot label
  the whole Internet.
- A kind added later (DROP now) that cannot be fetched on its first run
  is left out, with a warning, instead of stopping the whole update.
- Room for 32 kinds (was 16), for the kinds by AS number next.
- GitHub Actions runners are not added: GitHub's `actions` ranges also
  cover Azure's and other clouds' shared pools, and GitHub advises
  against relying on them, so they would mislabel ordinary cloud traffic.

## 3.60.0

- **Network types.** What kind of network the traffic comes from, as each
  network declares its type in PeeringDB (Cable/DSL/ISP, NSP, Content,
  Enterprise, Educational/Research, and so on; "not given", "not in
  PeeringDB", "no network"), from the PeeringDB file ntpgeo already reads:
  - the Kinds page: the two busiest types and the rest, in place of the
    "Hosting networks" line;
  - `ntpgeo kinds`: a table of every type's networks, packets, requests
    and share over the window, from the per-minute network breakdown, so
    it counts traffic also while address tracking is off;
  - `ntpgeoctl status`: the three busiest types.
  Nobody checks the types; they are an approximate picture of who the
  clients are.

## 3.59.0

- Internal: **no threads or locks anywhere.** Every process was already
  single-threaded in capture; now the code that remained for threads is
  gone: the writer thread (kept for tests in 3.58.0), the unused analysis
  worker, the state lock and its run-time ownership checks, the other
  mutexes, clang's compile-time lock analysis, and `-pthread`. Tests write
  through the same queue and drain as capture. `docs/design.md` has a
  process map (who runs as whom, holds what, promises what, talks to
  whom) instead of the lock map, and the ownership test fails if threads
  return.
- The diagnostic messages "analysis worker stopped" read "analysis
  stopped".
- Testing: the slow-writer test's readers are processes, as reports are;
  `test_session_pump` also covers the extra wait for a minute still being
  written at shutdown. The soak's threaded backend benchmark is gone; its
  rounds are the replay alone.

## 3.58.0

- **No writer thread.** The capture's poll loop now sends each finished
  minute to the database writer process itself and handles its answer
  when it comes, one minute at a time as before. The capture runs no
  threads. The queue's limits, the counts of written, failed and lost
  minutes, the losses written with each minute and the shutdown report
  are unchanged. A large minute is written out across loop turns instead
  of holding up a thread. If the writer process exits during capture,
  the log says so and the remaining minutes are counted lost.
- Health no longer shows "State lock" and "Lock wait / hold peak", and
  `ntpgeoctl status`'s capture loop line shows only the longest gap: with
  one thread there is no contention to measure.

## 3.57.0

- Internal: clang's static analyzer runs at each release (`make
  test-analyze`). Of its 20 warnings, 15 were in yacc's own skeleton,
  now left out; the capture child's user record is now cleared on every
  path, and a table's widths start at zero; two remain, read and found
  false, in `tests/analyze-baseline`.
- Testing: a libFuzzer entry point for the control socket, driving the
  real request handling; fuzz seeds from trimmed real reference files,
  committed in `tests/fuzz/corpus/` and used on OpenBSD and in CI; the
  weekly CI run keeps the corpus it grew. The flood test doubles to
  2,097,152 requests, repeats its addresses in the second half, and checks
  the main process's resident memory: 33 MB with the 16M budget full, and
  at most 8 MB more after the same addresses again (a minute's flush
  between the halves takes a few MB once).

## 3.56.0

- **The writer checks that counts add up**, not only each field: a
  country's packets are its IPv4 and IPv6 ones, requests are data
  packets, versions and modes are counted on the same packets, and the
  minute's totals cover its networks'. Intervals need only be finite now:
  a clock stepped back makes them negative, and 3.54.0 would have refused
  that minute.
- `ntpgeoctl memory` says how many addresses the budget holds and how many
  are kept, and how many of the oldest go when it is lowered below that.
- Health shows "changed x%" for the network file (ntpgeo-networks now
  writes a header, which ntpgeo reads; older files still load) and for
  DB-IP's country database (ntpgeo-dbip writes `dbip-country-lite.mmdb.info`
  beside it).
- `validate-version.sh` runs `make test-ubsan`; `docs/packaging.md` lists
  the release checklist. A test shows a crafted database's view refused
  by a report's connection. The manual and `docs/design.md` describe the
  writer's checks, SQLite's settings and the tests.

## 3.55.0

- **Fixed: the address memory budget could be overrun.** While the address
  index was being enlarged, new addresses were kept even at the budget, so
  a flood of new addresses ran past it (by 31% in the new flood test). Now
  an address that finds no room is not kept, as the budget promises.
- **Fixed: the IPtoASN helper kept IPv6 addresses with a zone**
  (`fe80::1%eth0`), which ntpgeo's parser rejects.
- New tests: libFuzzer targets for the kinds, registration and PeeringDB
  parsers in CI (with the view, configuration and writer targets run by
  the OpenBSD driver); a check that every line each helper writes is one
  ntpgeo accepts; hostile names (escape sequences, C1 and bidirectional
  controls) on every page; a spoofed flood of a million new addresses
  through the capture path (`make test-stress`); and `make test-ubsan`,
  the whole suite under UBSan before each release (clean).

## 3.54.0

- **The database writer checks every row** before writing a job:
  country codes, address families, minutes (not zero, not in the future),
  requests within packets, times finite and not negative, session text.
  A job with a row out of range is not written and counts as a failed
  write. Its input comes from the main process, which parses every
  downloaded file, so it is no longer trusted.
- **SQLite takes files as untrusted.** Every connection runs in defensive
  mode; read-only ones (reports, history queries) also turn off trusted
  schema and check every page's cells.
- New fuzzers for the control socket's requests (input from any member of
  wheel) and the writer's jobs.

## 3.53.0

- **The helpers' downloads stay on HTTPS**: a redirect to any other
  address is refused, and the earlier file is kept. Python followed such
  redirects by default.
- **Implausible changes are refused.** Each helper compares its result
  with the file it would replace and keeps the earlier one when the new
  one shrank implausibly: a kinds provider losing half its prefixes or
  the list 30%; registration or network ranges falling 20%, or one in ten
  changing country or AS number; PeeringDB networks or organizations
  falling 10%; the country database 30% smaller. The run exits non-zero
  so cron mails root; `--accept-change` installs a real change.
- **Checksums**: the registration helper checks each registry's `.md5`.
- Health shows how much each reference file changed since the previous
  one (`changed 2.1%`), from the helpers' `# fetched` lines.

## 3.52.0

- **ntpgeo downloads nothing.** The IPtoASN file is kept by a new helper,
  `ntpgeo-networks`, running daily at 03:47 as `_ntpgeo` like the
  others: one HTTPS download, every line checked as ntpgeo will read it,
  the earlier file kept on any failure. It writes
  `/var/db/ntpgeo-networks/ip2asn-combined.tsv`; until that exists, the
  file ntpgeo downloaded itself (`/var/db/ntpgeo/`) is read. deploy.sh
  runs the new `setup-networks.sh`.
- The download child, which ran with the database owner's rights, is
  gone, and with it **libcurl**: it is no longer a dependency.
- `-U`, `-u` and `network database from` still parse but are ignored,
  with a warning; give another address to `ntpgeo-networks -u`.
- The default network file missing now means no network lookups with a
  warning naming the script, not a capture that refuses to start.

## 3.51.0

- New fuzzers, part of `make test`: the address kinds file, the
  registration file, the configuration parser and the `ntpgeoctl live`
  view decoder; the PeeringDB fuzzer covers the version 2 file. Each
  checks what it accepts as well as that it does not crash: every kinds
  lookup equals a brute-force longest match, registration ranges stay
  sorted and disjoint, an accepted configuration has every path
  terminated and every value in range, and a decoded view's pointers
  all lead into its own buffer. 500,000 extra cases found nothing.

## 3.50.0

- **Nothing is parsed as root.** `ntpgeoctl live` reads the configuration,
  then becomes `_ntpgeo` and can see only the PeeringDB and kinds files'
  directories before reading them. Reports run as root change to the
  database owner, as capture does, before they open anything.
- **Files others can change are refused.** The configuration and every
  reference file must be a regular file (not a symbolic link), owned by
  root, the running user or `_ntpgeo` (the configuration: root or the
  running user), and neither it nor its directory writable by group or
  others. The check is made on the open file. A refused default
  reference file is left out with a warning naming the fix; a file named
  explicitly stops ntpgeo.

## 3.49.0

- `ntpgeo countries` adds a table, with the registration ranges loaded:
  for the countries with the most located packets in the last day's
  address rows, the share registered in another country (located and
  looked up as the files are now).
- Network detail gives the network's share of located packets registered
  in another country; grouped organizations sum it.

## 3.48.0

- **More kinds** on page 7, each from its owner's own list: Vultr
  (cloud), Fastly (cdn; Cloudflare moves to cdn too), Starlink
  (satellite, by the city its users are near) and the crawlers Googlebot,
  Bingbot and GPTBot. Fifteen providers in all; the daily
  `ntpgeo-kinds` run fetches the six new lists.
- **Unallocated**: with the registration ranges loaded, packets from
  global addresses no regional registry has delegated are counted. They
  are almost certainly spoofed. Page 7, Health's checks and
  `ntpgeoctl -s status` show them. The registry file now keeps the blocks
  registered to EU, AP and ZZ, which are allocated but compared with no
  location.
- **Hosting networks**: page 7 gives the share of packets from networks
  PeeringDB lists as Content, an approximate measure of hosting for
  networks that publish no ranges.

## 3.47.0

- The setup scripts are in the package, in `/usr/local/share/ntpgeo/`,
  and `pkg/deploy.sh` runs them after every install. A script skips its
  download while its file is fresh (a day; 30 days for DB-IP), so a
  deploy does not spend PeeringDB's hourly allowance; `-f` fetches
  anyway.
- At startup ntpgeo warns, naming the script, when a default reference
  file (PeeringDB names, DB-IP, address kinds, registration ranges) is
  missing or older than 3 days (45 for the country database).
- `ntpgeoctl -f file` names the configuration whose PeeringDB names and
  kinds file `ntpgeoctl live` loads; by default /etc/ntpgeo.conf, as the
  capture reads it, rather than the default paths.
- The suite now presses 7 in an attached display (the check 3.42.0's bug
  needed).

## 3.46.0

- `ntpgeoctl live` loads the address kinds file too: its Kinds page said
  to run setup-kinds.sh even when the capture had the file, and its
  Sources and Country detail left out the kinds (since 3.42.0).

## 3.45.0

- **Registration beside location**: each packet's address is looked up in
  the five regional registries' delegations (AFRINIC, APNIC, ARIN, LACNIC,
  RIPE NCC) as well as located. Health's summary gains a Registration
  line, the share of located packets registered in another country, and
  its Checks section a row; country detail gives the country's share and
  the busiest other registered countries. It measures how far to trust
  the country figures; it is not an error. `ntpgeoctl -s status` has a
  registration line.
- The helper `ntpgeo-registry` merges the delegation files into
  `/var/db/ntpgeo-registry/registry.tsv` (about 213,000 ranges, 4 MB of
  memory); run `doas sh pkg/setup-registry.sh` once to fetch it now and
  daily at 06:13. `registry database` in ntpgeo.conf names another file,
  or `off`.
- Loading the reference files moved out of ntpgeo.c into reference.c.

## 3.44.0

- **Organizations**: `g` on the Networks page groups the networks by the
  organization PeeringDB records for them: one row per organization, its
  addresses, packets, versions and outcomes summed over its networks (an
  address is in one network, so the sums are exact), named with how many
  networks it has. Detail lists its networks, busiest first. Networks not
  in PeeringDB stay alone; `g` again shows the networks. Sorting, search
  and the versions and validation tables work on the groups.
- The PeeringDB helper writes a version 2 file with each network's
  organization; version 1 files still load (no grouping until the next
  daily run). The organization names come from a second daily run,
  `ntpgeo-peeringdb --organizations` at 05:47, since PeeringDB answers an
  anonymous client about one large request an hour: run
  `doas sh pkg/setup-peeringdb.sh` again after upgrading to add it.
  Network detail names the organization; searching an organization's
  name finds its networks and addresses.

## 3.43.0

- **More kinds**: iCloud Private Relay (Apple's egress ranges, by the
  city its users are roughly in) and Tor exits join the cloud providers
  on page 7, each row now naming its kind: cloud, relay or tor. Tor's
  list changes hourly and is fetched daily, so its figures are
  approximate.
- The helper is now `ntpgeo-kinds`, writing
  `/var/db/ntpgeo-kinds/kinds.tsv`; run `doas sh pkg/setup-kinds.sh` once
  after upgrading. It replaces the `ntpgeo-clouds` crontab line, and the
  old file still serves as the earlier lists. `/var/db/ntpgeo-clouds` can
  be removed afterwards.
- `kind database` in ntpgeo.conf; `cloud database` still works. Health
  calls them address kinds, `ntpgeoctl -s status` has a kinds line and
  the `ntpgeo kinds` report a Kind column.
- A kinds lookup is one binary search over the prefixes flattened at
  load: about 0.26 microseconds with the 322,000 prefixes of all nine
  lists, where looking up each prefix length took 6.7.

## 3.42.0

- **Page 7, Kinds**: traffic from addresses of known kinds, for now the
  cloud providers' published ranges. One row per provider with packets,
  requests, addresses (last 24 hours), requests per address and share,
  sortable like the other tables; `d` shows a provider's busiest regions
  and the countries its addresses are located in. `7` and Tab reach it,
  `ntpgeoctl live` shows it too.
- Country detail gives each provider's share of the country's packets;
  network detail the share of the network's packets from address kinds.
  The Clouds line on the Networks page moves to page 7.
- The report is now `ntpgeo kinds`; `ntpgeo clouds` still works.

## 3.41.0

- **Cloud providers.** How much of the traffic comes from machines in a
  cloud provider's network, from the address lists the providers publish
  themselves: AWS, Google Cloud, Azure, Oracle Cloud, Cloudflare, DigitalOcean and Linode. The new helper `ntpgeo-clouds`
  fetches them daily (set up once with `pkg/setup-clouds.sh`; no account,
  nothing about the traffic sent) into `/var/db/ntpgeo-clouds/clouds.tsv`,
  about 35,000 prefixes with their regions.
  - The Networks page has a Clouds line, each provider's share of the
    packets; source detail names the provider and region of the address.
  - `ntpgeoctl -s status` gives the same shares.
  - `ntpgeo clouds [-s hours]` reports packets, requests and addresses per
    provider and per region from the stored address rows.
  - Health shows the file, its prefixes and its age. `cloud database` in
    `ntpgeo.conf`, `-C` on the command line; `off` turns it off.

## 3.40.0

- **The manual is `ntpgeo(8)`**, as daemons' manuals are on OpenBSD
  (`ntpd(8)`, `bgpd(8)`). `man ntpgeo` finds it as before.
- Messages kept for later (the live display's diagnostics) no longer carry
  the program name twice in syslog; on standard error they start with it,
  as `err(3)` messages do.
- Code brought closer to style(9), with no change in behaviour: loop
  variables declared at the top of their function in the program (and
  most tests), `strtonum(3)` instead of `strtoull`, includes in order.

## 3.39.0

- **`ntpgeoctl live`: the live display of a running capture**, also of the
  one `rcctl` started, like `tmux attach` for a session. The same pages,
  keys, sorting, search and help as `ntpgeo live`; the header says
  "attached". `i` and `M` change the capture's tracking and memory budget;
  `q` and Ctrl-C detach at once and capture keeps running. `-o` and `-r`
  (1 to 5 seconds) as for `live`. When capture stops, the display ends with
  "capture stopped". Access as for `ntpgeoctl`: root and the wheel group.
- The capture sends the whole view each time, about 5 MB with ten thousand
  networks, one view in flight per display. The receiving side checks the
  version and every length, and rebuilds every pointer itself.

## 3.38.0

- **Analysis runs in the capture loop, once a second, instead of on a
  thread of its own.** Measured at real traffic (2,500 requests a
  second, about 10,000 networks a day), a pass takes under 10 ms, so a
  thread is not needed; one fewer thread shares the live state. Health's
  timings stay as they were, and a pass that holds up the loop for a
  second or more is reported like the other steps.

## 3.37.0

- **Address counts while tracking is off.** With `-N`, `address tracking
  no`, `i` in `live` or `ntpgeoctl tracking off`, the number of different
  addresses seen in the last 24 hours, per country and in all, is now
  estimated (HyperLogLog, within about 3%) instead of shown as 0: marked
  `~` on the Country page and on Health, and given by `ntpgeoctl -s
  status`. It takes about 6 MB while tracking is off and nothing while it
  is on. Addresses per network and other address figures stay N/A.

## 3.36.0

- **`ntpgeo vacuum`** gives the space freed by retention back to the disk:
  it writes a compact copy beside the database, puts it in its place and
  reports the size before and after. It needs free space for one copy and
  refuses while a capture uses the database. Useful after shortening
  `capture retention`.
- **One capture per database.** The database writer now holds a lock,
  `ntpgeo.db.lock` beside the database, for as long as it runs; a second
  capture on the same database stops at startup with "the database is in
  use by another capture or by ntpgeo vacuum" instead of competing for it.
- **`ntpgeoctl -s status`** also shows how long analysis passes take and
  the capture loop's longest gap, the figures Health shows.
- Network detail labels PeeringDB's type as "Declared type": networks
  choose it themselves. The record's page, linked there, lists contacts.
- Fix: when the database writer could not start, its reason (for example
  "cannot open the database") was replaced by "database writer failed to
  start".

## 3.35.0

- **A configuration file, `/etc/ntpgeo.conf`,** in the style of
  `ntpd.conf`: one setting per line, `#` comments, and errors reported with
  their line number. It has a setting for every capture option (`capture
  on`, `capture buffer`, `capture database`, `capture retention`, `country
  database`, `network database`, `network database from`, `network names`,
  `address tracking`, `address max-memory`), and the command line still
  overrides it. Every command reads it, so the reports use the database it
  names. `ntpgeo -n` checks it, as `ntpd -n` does; `-f` names another file.
  The package installs an example with every setting commented out, so
  nothing changes until you edit it. `ntpgeo.conf(5)` describes it.
- **`ntpgeoctl`, like `ntpctl`:** the same program under another name,
  talking to a running capture over `/var/run/ntpgeo.sock` (root and the
  wheel group). `ntpgeoctl -s status|memory|all` shows the state;
  `ntpgeoctl tracking on|off` and `ntpgeoctl memory SIZE` do what the `i`
  and `M` keys do in `live`, also for the daemon. `ntpgeoctl(8)` describes
  it.
- **How long history is kept is a setting:** `capture retention` or `-K`,
  1 day to 400 days, 7 days by default. Shortening it deletes the excess a
  little each minute, as before. Health shows the setting, and a report
  asking for more hours than are kept says so.
- **Changed options of the reports:** `-f 4|6` is now `-4` or `-6`, and
  `-n COUNT` is now `-l COUNT`, because `-f` and `-n` mean the
  configuration file and its check, as in ntpd. The old spellings say what
  replaced them. Update scripts that use them.

## 3.34.0

- Fix: the fall back to the GeoLite2 file when the DB-IP file is not there
  yet happened only for `capture` as a daemon; `capture -d`, `capture -F`
  and `live` stopped with "cannot open GeoIP database". It now applies to
  every command.

## 3.33.0

- **A current country database.** The default is now DB-IP's free country
  database in `/var/db/ntpgeo-dbip/`, fetched and kept current monthly by
  the new helper `ntpgeo-dbip` (set up once with `pkg/setup-dbip.sh`; it
  replaces the file only with a newer one that answers lookups). No account
  is needed. IP geolocation by DB-IP, CC BY 4.0, credited on Health and in
  the manual. Without that file ntpgeo uses the GeoLite2 file as before.
  On real traffic it leaves fewer countries unknown than the 2019
  GeoLite2 file (0.07% of packets instead of 0.15%).
- **`population` over 24 hours works on a busy server.** It no longer copies
  every address row of its window, looks up earlier activity in one pass
  instead of once per address, and keeps SQLite's temporary data in a
  private directory removed afterwards. On a production copy: 13 s and
  26 MB for 24 hours, where it used to run out of memory.
- **The memory budget is a hard limit.** When the budget is full of
  addresses active in the current minute (a flood of new or forged
  addresses), a new address is not kept: its packets still count in every
  total, address figures are marked incomplete and Health counts them as
  "Not kept". A replay of 2 million new addresses in one minute peaked at
  594 MB with a 256 MB budget, instead of 1.55 GB.
- **The program is 584 KB instead of 2.2 MB**: three large tables that are
  zero at startup are no longer stored in it.
- A model test of the address store (inserts, touches, removals and index
  migration against a simple reference).

## 3.32.0

- **Address tracking can be switched off.** `-N` starts capture without
  keeping individual addresses: packets are still counted by country,
  network and protocol, no address rows are saved (minutes stay complete,
  with no address coverage), address-based figures are N/A and memory stays
  small. In `live`, `i` turns tracking off (after y; kept addresses are
  discarded) or back on, starting from nothing. The header says "addresses
  off" while it is.
- **The memory for addresses can be changed in `live`.** `M` asks for a
  size (K/M/G): raising it applies at once, lowering it asks first and the
  oldest addresses go. The maximum is fixed at startup: root sets the data
  size limit for three quarters of physical memory, since the sandboxed
  process cannot raise it later.

## 3.31.0

- **Leaner addresses.** Each kept address takes 576 bytes instead of 752:
  the address is no longer stored as text (it is formatted when shown) and
  the network name is no longer copied into it (it points into the network
  table). A memory budget of 16 GB now holds about 25 million addresses
  instead of 21 million. Each packet also skips formatting its address.
- Addresses with the same packet count are ordered by address, IPv4 before
  IPv6, instead of as text.
- **Where analysis spends its time.** Health shows, for the slowest analysis
  pass, how much was the polling service, the copy of live state and the
  rest, to decide how analysis should run.

## 3.30.0

- **Every row on Health says what it means.** The Checks and Performance
  tables have a meaning column, the rows that had none have one, and when a
  table is too wide for its pane its meanings are shortened at a word
  instead of disappearing.
- **Old data on Health:** how old the oldest kept minute is, and whether
  deleting data older than seven days is keeping up.
- **A pause in the capture loop is reported.** Any step that holds the loop
  for a second or more is logged with its name (in `live`, in the report at
  the end), to find the cause of the 6-second dispatch gap seen once.
- `NTPGEO_SOURCE_LIMIT` is deprecated in favour of `-M`; using it warns.

## 3.29.0

- **Distinct address counts cover the last 24 hours, exactly.** A small
  record per address seen in the last 24 hours remembers what it was counted
  under, so an address whose full record was dropped for the memory budget
  is not counted again when it returns; 24 hours after an address was last
  seen it leaves the counts. Applies to the addresses per country, per
  network, per NTP version and without a network.
- Health shows the addresses in the 24-hour record and its memory ("Last
  24 h").

## 3.28.0

- **Memory is bounded.** Individual addresses are kept up to a memory
  budget, `-M size`, by default half of the machine's memory; when it is
  full, the address seen least recently is dropped from the live view (its
  rows are already in the database), never one active in the current
  minute. Started as root, ntpgeo raises its own data size limit to fit the
  budget. Before, every address stayed in memory for the whole run, and a
  busy server reached the 4 GB limit of the `daemon` login class after about
  20 hours; from then on minutes were lost. Health shows the budget, the
  period the kept addresses cover and how many were dropped.
- **A minute is never lost whole for lack of memory**: it is saved with its
  totals, and its coverage says the address rows are missing.
- **Address rows are hourly** (schema 5): one row per address per hour
  instead of per minute, about five times smaller. Existing per-minute rows
  stay readable until they age out. Reports of addresses work in whole
  hours; "active in the last 5 minutes" stays exact.
- **Seven-day retention is enforced.** It never ran: the database kept
  everything. The writer now deletes history older than seven days, in
  small batches after each minute, at most a second at a time.
- **Health shows when the disk will be full**, from how fast free space
  falls: yellow under three days, red under one, and the header warns on
  every page under one day.
- **`q` asks before quitting** ("Quit ntpgeo and stop capture? y/n"); `q` on
  the help page closes help. ^C still quits at once.

## 3.27.0

- **The capture process talks imsg(3) too.** Its messages to the main
  process (HELLO, packet records, counters, END, ERROR) and the main
  process's START and STATS_REQUEST now travel over imsg on a stream socket
  instead of a hand-framed `SOCK_SEQPACKET` protocol. The imsg type is the
  message type; each record is still checked field by field, and a
  malformed or oversized message still stops capture.
- The record format and its checks moved to `capture_record.c`, which has no
  I/O; the fuzzers and the seed generator build only that.
- No change in what is captured, stored or shown.

## 3.26.0

- **The database has its own process.** During capture a separate database
  writer process opens the database and writes each minute; it can see only
  the database directory. The main process, which handles everything the
  capture process sends and the live display, no longer opens the database
  and cannot write anywhere: it promises only `stdio rpath` (plus `tty` for
  `live`) and sees the database directory read-only.
- Minutes reach the writer over imsg(3). Stopping drains it as before; a
  writer stuck in I/O is cancelled and the loss is reported, as with the
  writer thread.
- `ps` shows it as `ntpgeo: database writer`.
- The analysis worker is still a thread in the main process.

## 3.25.0

- **The database option is now `-D`.** `-d` means what it means for
  OpenBSD's daemons: stay in the foreground and write messages to the
  terminal. A command still using `-d path` stops with "use -D path".
- `ntpgeo capture` on an interface is a daemon: it checks what it can
  (interface, country database, users, database owner), then detaches and
  logs to syslog (`/var/log/daemon`), including the report it writes when it
  stops. `capture -d`, `capture -F file` and `live` stay in the foreground.
- All messages go through one logger, as in OpenBSD's daemons; on the
  terminal they read exactly as before.
- The rc.d script no longer needs `rc_bg` or `daemon_logger`.
- The usage text names the program as it was run.

## 3.24.0

- ntpgeo is OpenBSD only, as it in practice always was: the `__OpenBSD__`
  conditionals and the do-nothing sandbox for other systems are gone, and
  the manual says so. No change in behaviour on OpenBSD.

## 3.23.0

- Internal: the two longest functions are split along their natural lines.
  Health's technical view has one function per section and a table that
  picks the section; the live key handler keeps the keys every page shares
  and hands the rest to one handler per page. `run_capture` is split when
  3.26 restructures it into processes. No change in behaviour.

## 3.22.0

- Internal: declarations at the top of their block, as style(9) asks.
  575 C99 loop declarations (`for (int i = ...`) and 223 declarations that
  followed statements moved up; 41 `(void)` statements that silenced
  warnings which could not occur are gone. The rest (203 loops, 132
  declarations in the program) are arrays, constants, initialiser lists,
  multi-name declarations or code inside `#if`, and are left as they are.
  No change in behaviour.

## 3.21.0

- Internal: every C file, sources and tests, is formatted in OpenBSD's KNF
  (style(9)): 80 columns, one statement per line, bodies on their own
  lines, four-space continuation lines and block comments in the style(9)
  form. A check proves the compiler sees exactly the same program as in
  3.20.0. `.clang-format` holds the configuration. No change in behaviour.

## 3.20.0

- Internal: the first step towards OpenBSD's style(9). Include files are in
  the usual order, arrays grow with reallocarray(3), and numbers are read
  with strtonum(3). `make test` now counts every style rule still being
  worked on and fails if any count goes up. No change in behaviour.

## 3.19.0

- Health's technical view colours each section's part of a line on its
  own. Before, a warning in one section (such as a stale "MaxMind built")
  coloured the whole screen line, including the unrelated row beside it
  (such as "IPv6 UDP"). Headings of side-by-side sections are bold each.

## 3.18.0

- Health shows the lookup data on a Lookups line: the MaxMind country
  database's type and build date, the IPtoASN ranges and file date, and the
  PeeringDB networks and file date, each with its age. One older than
  expected (45 days for the country database, 3 days for the daily files)
  is marked stale and shown as a warning. The technical view's Lookups
  section has the same in rows.

## 3.17.0

- On a wide terminal, the Networks table shows both names: the name shown
  (alias or PeeringDB) and, in a Registry name column beside it, the IPtoASN
  name where the two differ. The column appears only when every other column
  and both names fit in full, and not when `n` shows the IPtoASN names
  anyway. Sorting is unchanged: `s` and `S` step over it.

## 3.16.0

- Networks and Sources show PeeringDB names, chosen by the networks
  themselves, where IPtoASN has registry handles: "China Telecom" instead of
  "CHINANET-BACKBONE No.31,Jin-rong Street". The few built-in aliases still
  come first, and `n` shows the IPtoASN names. Search also finds PeeringDB
  names and other names ("chinanet", "Zeta Cable").
- Network and address detail show PeeringDB's name, type, scope and page.
  Health's technical view shows how many networks were loaded.
- The names come from a file that a small helper writes each night as
  `_ntpgeo`, with one download of the whole PeeringDB network list. Nothing
  about your traffic is sent. Run `doas sh pkg/setup-peeringdb.sh` once to
  fetch it and schedule it; ntpgeo reads it at startup (`-p`, or `-p off`).
- The package now depends on python3, for that helper.

## 3.15.0

- On a terminal at least 126 columns wide (three columns of sections),
  Health opens in the technical view; narrower terminals open the summary.
  `d` switches between them as before, and once pressed the choice stays
  for the session, also when the terminal is resized. The bottom line says
  `d Summary` in the technical view.

## 3.14.0

- ntpgeo is installed as an OpenBSD package (`make package`, then
  `pkg_add`). The package creates the users `_ntpgeo` (990) and `_ntpgeodb`
  (991) and `/var/db/ntpgeo` (mode 700, owned by `_ntpgeodb`), and installs
  the program, manual and rc.d script. Upgrades are `pkg_delete ntpgeo`
  then `pkg_add`; the users and database stay.
- The packet filter takes inbound packets only, rejects writes and is
  locked before the capture process starts, so even a compromised packet
  parser cannot send packets or see more. The host's own queries to its
  upstream NTP servers are no longer counted, so totals drop by that much.
  Health shows "inbound, locked" on the Capture line.
- Capture started as root no longer keeps root: it refuses a database
  directory or files owned by root, with the `chown` command to fix it.
  The capture process runs as `_ntpgeo` only; the fallback to `nobody` is
  gone.
- The database and its WAL files are readable by their owner only. A
  database directory others can read is a warning, also on Health.
- The network database moved to `/var/db/ntpgeo/ip2asn-combined.tsv`, where
  the unprivileged main process can refresh it. Downloads are HTTPS only;
  `-u` refuses `http://` addresses.
- Moving an existing installation: install the package, stop ntpgeo, run
  `pkg/migrate-3.14.sh` as root, start ntpgeo.

## 3.13.0

- Health's technical view (`d`) uses the width of the terminal: sections sit
  side by side in rows, as many columns as needed to fit the screen and no
  more, so the explanations stay when there is room. At 237 by 62 all nine
  sections fit without scrolling; at 120 columns two sit side by side, at 80
  one. `[` and `]` move a row of sections at a time, and the line above names
  the sections in the top row.

## 3.12.0

- The Health page fits one screen and says what matters in a line each:
  Status, Capture (BPF drops), Database, Writes, Memory, Checks, then the
  performance table.
- The database's file size, WAL size and the free space on its disk are
  shown live (read with `stat`, no SQL). With less than 1 GB or 10% free,
  Status says DISK LOW and every other page's header warns "disk nearly
  full".
- "Allocated blocks" is now "addresses kept in X": the memory holding the
  tracked addresses, not all of ntpgeo's memory.
- Checks collapse to "all clear" when every reconciliation check, accounting
  and address tracking are zero, and otherwise name the ones that are not.
- The technical view (`d`) is nine sections of one-line tables (packets,
  checks, performance, database, capture, memory, validation reasons, parser
  stages, lookups); `[` and `]` jump between sections and the line above
  them names the current one. The explanations that were interleaved with
  the values moved to `?` help.

## 3.11.0

- Sort any ranking table on any column: `s` moves the sort one column to the
  right, `S` one to the left, and `r` reverses it. Country (all three tables),
  Networks (all three) and Sources each remember their own sort. The sorted
  column is marked `*`, or `^` when reversed, and a line above the table says
  what it is sorted by. Numbers sort largest first, names A to Z, addresses
  in numeric order and Last seen newest first.
- Networks' old sort keys `P`, `a` and `r` (packets per address) are gone;
  `s` and `S` now move between columns.
- The validation tables are one ranked table instead of a block per country
  or network: UDP 123, Data, Control, Private, Invalid, Truncated, Invalid%
  and, on wide terminals, Valid%. They start with the most invalid packets;
  sorting on Invalid% lists senders with at least 100 packets first. Totals
  and the packets with no country or network are summed above the table.
- Country and network detail show packets by validation outcome. Detail
  steps through the table it was opened from, in that table's order, and `d`
  returns to that table.
- Protocol detail shows attribution as one small table.

## 3.10.0

- Up/Down and Page Up/Page Down scroll every view on every page: detail
  views, the validation tables, Protocol, Population, Health (including its
  technical view) and the rates view. Before, only the three main tables
  scrolled with them. `[` and `]` still choose the previous or next item in
  detail views; the bottom line now lists only the keys that differ.
- `/` searches from the NTP versions and validation tables too, and keeps
  the table on screen; the Country validation table follows the search.

## 3.9.0

- A simpler database (schema 4):
  - One table per capture run, with a small number as its key everywhere.
    The per-minute, per-country/network and interval tables are keyed by
    minute first and need no separate indexes; the per-country/network table
    is about 70% smaller (about 1.3 GB less per week at 2,300 requests per
    second).
  - Columns that were always the same value, or always empty, are gone.
  - New databases no longer contain the old, unused address table. An older
    database keeps it while it still holds rows; it is removed once expiry
    empties it.
- Report output is unchanged. Reports read databases from 3.8.0 and earlier
  as they are, before capture upgrades them.
- The first start upgrades the database in seconds. If the upgrade fails,
  the database is unchanged and capture does not start. Versions before
  3.9.0 cannot read the upgraded database; back it up first.
- `population` now says why when it cannot read the address history,
  instead of exiting silently.

## 3.8.0

- The database grows about five times more slowly: on a server receiving
  2,300 requests per second, about 0.4 GB per hour of capture instead of
  2 GB, or 60 GB for seven days instead of 330 GB.
  - Each address row is stored once instead of twice.
  - Rows are smaller: a run number instead of a 32-character session id,
    a compact interval histogram, and nothing stored for values that repeat
    another column.
  - Two indexes that no report needed are gone.
- Report output is unchanged.
- The first start on an older database upgrades it to schema 3. On a 24 GB
  database this took 50 minutes, during which capture waits. The upgrade
  does not grow the file and continues at the next start if stopped.
  Versions before 3.8.0 cannot read the upgraded database; back it up first.
- The manual explains the upgrade and how to return freed space to the disk.

## 3.7.0

- The README is short and practical: what ntpgeo is, a sample screen generated
  from the code, install, a quick start and where to read more.
- This changelog, and an index of the developer documents in `docs/`.
- `docs/design.md` describes the current six-page display.

## 3.6.0

- The manual (`man ntpgeo`) is rewritten around using ntpgeo: getting started,
  every command, the live display and its keys, reading the reports, measured
  database growth, troubleshooting and examples. It is about half the length.
- `ntpgeo country DE -s 24` works; the code no longer has to come last.
- Reports that cannot open the database now say why instead of exiting silently.
- `make install` installs to `/usr/local/sbin`, matching the rc.d script.

## 3.5.0

- One set of words on every screen: Packets, Addresses, Requests, Pkts/addr,
  Reqs/addr, Share, Packets 5m, Old ver%, Network. Page titles are in sentence
  case, and `?` help has a short glossary.
- The usage text lists commands in task order with all their options.
- `ntpgeo.rc` works with `rcctl start`: capture runs in the background, its
  messages go to syslog, and reload is disabled.

## 3.4.0

- The NTP versions views (`v` on Country and Networks) are one ranked table:
  addresses using each version, Old ver% and, when wide, packets per address.
- Country and network detail (`d`) show a per-version table.
- On Country, `d` opens the selected row instead of always the first.

## 3.3.0

- NTPv1 to NTPv4 packet columns, in version order, on Country and Networks.

## 3.2.0

- NTPv4 and NTPv3 packet columns on Country and Networks.

## 3.1.0

- Six named live pages: Country, Networks, Sources, Protocol, Population,
  Health. Country and Sources use the full width; Sources has search,
  scrolling and detail.
- Every page header shows the request count and rate, and a capture-loss
  warning when Health has one.
- The rates view moved to Health (`r`).

## 3.0.0

- Internal restructuring: the coordinator is split into modules, and locking is
  checked at compile time. No change in behaviour.

## 1.0.0 to 2.9.0

- 1.1: capture is privilege separated; packets are parsed in an unprivileged,
  chrooted process.
- 1.2: the IPtoASN download runs in its own restricted process.
- 1.3 to 2.9: hardening, fuzzing, end-to-end report tests, and the module
  split completed in 3.0.0.
