# Testing

What proves what, and how to add to it.

- `make test-quick`: build, guards and unit tests, about 40 seconds once
  built.
- `make -j4 test`: the full suite, about 12 minutes from a clean tree and 5
  once built (on the build host, 2026-11-12); it is parallel safe.
- `make test-man`: the manual lints clean and matches options, commands, keys,
  pages and defaults.
- `make test-docs`: these documents match the code.

## What runs

| What | Where | Runs |
|---|---|---|
| Unit and end-to-end tests | `tests/test_*.c`, `tests/test_*.sh` | `make test` |
| Deterministic fuzzers: packets, GeoIP with accounting, a mutated DB-IP file through libmaxminddb, IPtoASN, PeeringDB, kinds, registration, configuration, view decoder, control socket, writer, history rows | `tests/fuzz_*.c` | `make test` (`test-fuzz`) |
| libFuzzer entry points under a deterministic driver, from generated seeds, trimmed public files, and invented files in the PeeringDB and address-kind formats (`tests/fuzz/corpus/`, `tests/fuzz/update_corpus.sh`); the control socket's drives the real dispatch, and the accounting one live accounting over time. The history seeds must between them get data from every query (`tests/test_history_seeds.c`), and the country database seeds must give the installed libmaxminddb's answers they were written for (`tests/test_mmdb_seeds.c`) | `tests/fuzz/` | `make test` (`test-fuzz-drivers`) |
| libFuzzer, coverage-guided, with AddressSanitizer: packet, IPtoASN, channel, kinds, registration, PeeringDB, view decoder, configuration, writer, control socket (on Linux, with OpenBSD's imsg copied into `tests/fuzz/compat/`), history rows (with the system SQLite), country database (with libmaxminddb 1.14.1, the server's version, built from MaxMind's release with the same instrumentation so the fuzzer is guided through the library), live accounting over time (with removed address records poisoned) | `.github/workflows/fuzz.yml` | each push that changes fuzzed code (5 min), and weekly (10 min) |
| Helpers against parsers: every line a helper writes is one ntpgeo accepts | `tests/test_differential.sh` | `make test` |
| Mutated downloads through the helpers (IPtoASN, registration, PeeringDB, kinds): no traceback; a file written is one ntpgeo's parsers accept whole; a failure leaves the old file as it was, unless the kinds helper says it kept a provider's earlier list | `tests/fuzz_helpers.py` | `make test` (20 each), `.github/workflows/helpers.yml` (40 on a push that changes a helper, 300 weekly) |
| Hostile names on every page | `tests/test_ui_pages.c` | `make test` |
| Layout rules on every page, view and sort column, for generated snapshots and about 2,000 networks from IPtoASN with invented PeeringDB names (`tests/fixtures/networks.tsv`), at 7 widths and 2 heights: nothing cut short from 80 columns, numbers under their headers, Rank at the left, Country where there is room, one sorted header | `tests/test_ui_properties.c` | `make test` |
| Spoofed flood through the capture path: 2,097,152 requests, the second half repeating the first's addresses, resident memory checked against the budget | `tests/test_flood.sh` | `make test-stress` |
| The whole suite under UBSan, with removed address records poisoned (`SOURCE_STORE_POISON`) | `make test-ubsan` | each release |
| The suite under AddressSanitizer, LeakSanitizer and UBSan on Linux, with removed address records poisoned: see [On Linux](#on-linux) | `tests/linux/test_asan.sh`, `.github/workflows/asan.yml` | each push and pull request, and weekly |
| Clang's static analyzer (llvm package), against a baseline of warnings read and found false | `make test-analyze`, `tests/analyze-baseline` | each release |
| Line, function and branch coverage of the suite, and the functions no test reaches: see [Coverage](#coverage) | `make coverage` | before a release that touches a parser or the accounting, and monthly |
| Mutation testing, a file at a time: each change the tests still pass is listed. See [Mutation testing](#mutation-testing) | `tests/mutate.sh` | before a major release, for the files it changes |

The deterministic fuzzers build inputs from pieces of each format plus
random bytes, from a fixed seed (`./tests/fuzz_X ITERATIONS SEED` runs
more), and check what the parser accepts against an independent
reference: a brute-force longest match, a linear scan, a second parse, the
buffer's bounds. They are built with UBSan in trap mode and run with
`MALLOC_OPTIONS=CFGJS` (guard pages, junk, canaries). libFuzzer in CI
instead keeps whichever mutated input reaches new code, and its
AddressSanitizer finds overruns inside an allocation that OpenBSD's malloc
cannot.

The history target builds a database from its input (which tables exist,
then rows of any value, or of values capture would write) and runs every
query in `history_query.c` on it three times: twice on one connection and
once on a copy. Each must return 0 or -1, fill no more than the room it was
given, terminate its text, leave no statement or transaction behind and
the file unchanged, and answer the same all three times. Country text from
a damaged row is passed on as it is; the reports and screens clean it when
they print it.

The country database target's input is the addresses to look up and a
whole `.mmdb` file. Its seeds come from a small writer of the format
(`tests/fuzz/mmdb_write.h`), not from DB-IP's 8.5 MB file: 24-, 28- and
32-bit records, IPv4 and IPv6 trees, codes of other types and cases, and
pointers. Every answer must be two capitals and 1, or `??` and 0, and the
same when asked twice. `tests/fuzz_mmdb` still mutates the real DB-IP file
on OpenBSD.

The accounting target's input is a run of operations on live accounting:
packets from a few thousand addresses, bursts of new ones as a spoofed
flood would bring, the clock moving on by seconds, hours or a day, service
passes (the memory budget, 24-hour expiry, index growth), a memory budget,
and tracking off or on. After every operation but a packet, every count
must reconcile (all of `accounting_discrepancies` but the kept-address
check, which evictions move by design), the distinct count must be the
24-hour record count, and each kept address's record must name it back.
Its seeds include 768 records (three quarters of the first index) left to
expire while the next new address grows the index: the case behind 3.83.9's
fix.

The address stores keep removed records in their blocks for reuse, so a
stale pointer to one is invisible to malloc's checks and to
AddressSanitizer. Built with `SOURCE_STORE_POISON` (the fuzzers, `make
test-ubsan`, `tests/test_source_store`), a removed record is filled with
junk and poisoned for AddressSanitizer; an insert that reuses its slot
first checks the junk, so a write through a stale pointer fails there, and
under AddressSanitizer at the access itself.

The OpenBSD fuzz builds leave out UBSan's function check, as `make
test-ubsan` does: it reads the bytes before an indirect call's target, and
program text there is execute-only.

`tests/test_bpf_lock` needs root and opens `lo0`; `make test` runs it as a skip.
Run it with `doas ./tests/test_bpf_lock` during validation.

## Guards

- `tests/test_ownership.sh`: each concern stays in its module, and `ntpgeo.c`
  stays small.
- `tests/test_style.sh`: style(9), with a ratchet on long lines per file and a
  limit of 80 lines on a function outside `tests/`.
- `tests/test_man.sh`: the manual matches the program. Its numbered steps are
  one short instruction each, its DIAGNOSTICS agree with
  `tests/diagnostics.list` and the program's messages, and DIAGNOSTICS,
  CAVEATS and the two companion pages keep their sentences short.
- The writing rules in [writing.md](writing.md): `tests/sentence_check.awk`
  counts the words for the manual, help and CHANGELOG checks,
  `tests/man_prose.awk` gives it the manual's prose, and
  `tests/test_docs.sh` keeps the retired words out.
- `tests/test_docs.sh`: these documents match the program, and
  `tests/test_docs_broken.sh` proves each of its checks on a broken copy.
- `tests/test_help.sh`: every help page has the same sections, and explains
  every column, count and key on it; it proves each check on a broken copy.
- `tests/test_fish.sh`: `ntpgeo.fish` and `ntpgeoctl.fish` against the
  program. Each command and option of each usage line must be completed for
  that command and no other; the files' copies of the `getopt` strings
  (`OPTIONS_GETOPT`, `ntpgeoctl.c`, `attach.c`) must be the program's; the
  hours, windows, layouts and `-s` values must be those of the usage. Where
  fish is installed, fish must read both files, lay them out as
  `fish_indent` does, and complete 42 command lines as expected: the window
  of `stats` before or after its options, none after it, files and `off`
  for `-a`, `-p` and `-C`, the commands and values of `ntpgeoctl`.

## On Linux

OpenBSD's clang cannot build AddressSanitizer, so `tests/linux/test_asan.sh`
runs the suite under it on Linux, with LeakSanitizer and UBSan: each `test-`
target on its own, in a copy of the tree. It needs clang, bmake, byacc and
the libpcap, libmaxminddb and SQLite headers; on Ubuntu 26.04, as CI uses:

    sudo apt-get install clang llvm bmake byacc libpcap-dev libsqlite3-dev libmaxminddb-dev
    sh tests/linux/test_asan.sh                 # every target it runs
    sh tests/linux/test_asan.sh test-accounting # or some

bmake reads the OpenBSD Makefile unchanged through the two files in
`tests/linux/mk/`. `tests/linux/compat.h`, `tests/linux/stubs.c` and
`tests/linux/include/` stand in
for what Linux lacks, with the fuzzers' `tests/fuzz/compat.c` and imsg copy.
`pledge` and `unveil` succeed there and restrict nothing, `sysctl` fails, as
do the BPF ioctls. None of it is built on OpenBSD.

The script leaves out, and lists with reasons, the targets that test
OpenBSD itself (BPF, the sandbox, uvm memory figures), that run OpenBSD's
tools (`stat -f`, `md5`, `sha256`, `mandoc`, `make`) or check glibc's
`getopt` messages against OpenBSD's, that have a time budget the
sanitizers slow, or that only run other targets. A new target runs there
unless it is added to that list.

`tests/linux/lsan.supp` holds the one accepted leak: the configuration
parser's strings when a syntax error discards them, as in OpenBSD's other
`parse.y` grammars, since OpenBSD's yacc has no `%destructor`. A leak fixed
gets a test that fails on OpenBSD as well where it can, as
`tests/test_history_query.c` does by counting SQLite's memory.

## Adding a test

Every bug fixed or found gets a test that fails without the fix. To check it, undo
the fix in a full copy of the tree and run the test: it must fail, and for the
right reason, since a test that fails on a wrong message proves nothing. The same
goes for a new check: undo what it checks.

- A parser gets a fuzzer in `tests/`, with an independent reference to check
  what it accepts against.
- Live state that changes over time (accounting, the address stores) gets
  operations in the accounting target, with the invariants it must keep
  checked after each one.
- A helper's output goes through `tests/test_differential.sh`, and its input
  through `tests/fuzz_helpers.py`, which needs valid seeds for it.
- A change to report output is declared to the golden replay: see
  [releasing.md](releasing.md).
- A test does not depend on the time it takes, except for the budgets in
  `tests/test_ui_sort.c`, which assume full CPU speed.
- The UI tests check with `tests/check.h`: `CHECK` says where and what failed
  and carries on, `CHECK_STR` also shows the text that lacked the string, and
  `REQUIRE` stops, for a check what follows depends on. New tests elsewhere
  use it too.
- A new page, view or column is drawn by `tests/test_ui_properties.c` once
  it is in its lists; a new layout rule goes there, proved against a break.
- A function `make coverage` finds no test reaching gets a test, or its
  reason under Coverage; a change `tests/mutate.sh` finds surviving gets a
  test, or a line in `tests/mutate-equivalent`.

## Coverage

`make coverage` builds a copy of the tree with clang's source-based
coverage, runs `make test` in it, and prints lines, functions and branches
per file, then the functions no test reaches. It fails if a test fails
there; only `test-packet-parse` is expected to, since instrumented code
imports the profile runtime. `tests/coverage_runtime.c` writes each
process's profile, for two reasons:

- LLVM's own writer opens its file at exit, which pledge forbids. Each
  process opens its file at start and before pledge or unveil, and writes
  into it at exit or `_exit`.
- OpenBSD's profile runtime looks for the counters in a list it builds as
  functions start, but clang puts them in ELF sections, so it would find
  none.

Baseline, 2026-11-08 (3.83.5), as an ordinary user:

| | Covered |
|---|---|
| Lines | 89.5% |
| Functions | 99.1% (1,105 of 1,115) |
| Branches | 76.8% |

The parsers' lines: packets 95.6%, PeeringDB 93.5%, IPtoASN 93.4%, kinds
91.9%, registration 91.8%; the accounting 91.3%.

Functions no test reaches, and why:

- `capture_io_filter`, `capture_io_lock` and `capture_io_wait`: a live
  interface's BPF filter, lock and read timeout. `tests/test_bpf_lock` runs
  them as root.
- `capture_event`, `live_stop_key`, `live_requests`,
  `accounting_rollover_hook` and `send_error`: a live capture's log events,
  stop key, control requests, address-table rollover without session
  history, and the capture process's report of a failure. The suite captures
  only from files.
- `ntpgeo_main`: `main` renamed in the copy of `ntpgeo.c` the coordinator's
  tests link; the program's `main` is counted.
- `packet_counters_gap` and `distance`: the check `tests/fuzz_packet` makes.
  llvm-cov sets aside a function's copies built with other flags, and the
  fuzzers build theirs with UBSan, so code only they run shows as unreached.

The first report found nine functions nothing called, removed in 3.83.5, and
gaps that now have tests: `ntpgeo` with no arguments, `-M`, `log_warn`,
`log_debug`, `fatal` and `fatalx`, sorting by the version columns, the
regions in the kinds report, and loading a network file in a capture. One of
those tests found the kinds report's Kind column too narrow for
`satellite`; the instrumented build found `make -j4 test` starting the
networks helper test before `ntpgeo` was linked.

## Mutation testing

`sh tests/mutate.sh FILE TARGET ...` makes one small change to FILE at a
time, in a copy of the tree, and runs the make TARGETs. It lists each change
they still pass:

- comparisons flipped (`<` and `<=`, `>` and `>=`, `==` and `!=`);
- `&&` and `||` swapped;
- a whole number one more;
- a returned value made 0, or 1 for 0;
- a call or assignment left out.

Each survivor is a missing test, or a harmless change: those go in
`tests/mutate-equivalent` with the line before, the line, the line as
changed, and why. `-l` lists the changes without running them; `-b` sets a
time budget in seconds. Choose TARGETs that test FILE: a target that does
not leaves its changes all surviving. `make test` checks the list of changes
for a sample (`tests/test_mutate.sh`).

The first run, on `filecheck.c` with `test-filecheck`, found 44 survivors of
73. The test now checks that the descriptor is the file's and blocking,
errno, that a refusal leaves nothing open, a name with no directory, and an
unreadable directory, and as root, other owners. As an ordinary user 14
survive: the owner rules, which CI checks as root, and a file directly in
`/`.

## What is not covered

- No AddressSanitizer on OpenBSD; it runs on Linux (see [On Linux](#on-linux)),
  without the targets that test OpenBSD itself, so not the capture path
  through BPF, the sandbox, the stress and soak runs or the root tests.
- No MemorySanitizer or Valgrind: reads of uninitialised memory are found
  only where UBSan or a check happens to.
- Coverage counts the suite run as an ordinary user: not the root tests, nor
  a child forked after its parent's pledge.
- One architecture: amd64.
- A stress run is a synthetic load. It does not establish sustained live capture
  or capacity.
