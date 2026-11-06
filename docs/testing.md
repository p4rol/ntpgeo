# Testing

What proves what. A fix ships with a test that fails without it.

## Testing

| What | Where | Runs |
|---|---|---|
| Unit and end-to-end tests | `tests/test_*.c`, `tests/test_*.sh` | `make test` |
| Deterministic fuzzers: packets, GeoIP with accounting, a mutated DB-IP file through libmaxminddb, IPtoASN, PeeringDB, kinds, registration, configuration, view decoder, control socket, writer, history rows | `tests/fuzz_*.c` | `make test` (`test-fuzz`) |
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

## Live redraw benchmark (pre-3.1 five-page layout)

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
