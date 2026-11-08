#!/bin/sh
# make coverage: the suite on an instrumented copy of the tree, then a line
# and function figure per file and the functions no test reaches. Needs
# llvm-profdata and llvm-cov (both in base). Not part of make test.
set -u
for tool in llvm-profdata llvm-cov; do
	command -v "$tool" >/dev/null || { echo "coverage: no $tool" >&2; exit 1; }
done
d=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-coverage.XXXXXXXX") || exit 1
mkdir "$d/tree" "$d/prof"
{ git ls-files 2>/dev/null || find . -type f ! -path './.git/*'; } |
    grep -v '^\.kilo/' | tar -cf - -I - | (cd "$d/tree" && tar -xf -)
cc -c -o "$d/coverage_runtime.o" tests/coverage_runtime.c || exit 1
cd "$d/tree" || exit 1
make clean >/dev/null 2>&1
# The tests link with CFLAGS, the programs with LDFLAGS.
NTPGEO_COVERAGE_DIR=$d/prof make -k -j4 EXTRA_CFLAGS="-fprofile-instr-generate \
    -fcoverage-mapping -Qunused-arguments -Wl,$d/coverage_runtime.o" \
    LDFLAGS="-fprofile-instr-generate $d/coverage_runtime.o" test \
    >"$d/test.log" 2>&1

# Instrumented, packet_parse.o imports the profile runtime, which its own
# check forbids; any other failure is a real one.
failed=$(sed -n "s/^\*\*\* Error .* in target '\([^']*\)'.*/\1/p" "$d/test.log" |
    grep -vx 'test-packet-parse')

find "$d/prof" -type f -size 0 -exec rm -f {} +
find "$d/prof" -type f -name '*.profraw' >"$d/profiles"
if [ ! -s "$d/profiles" ]; then
	echo "coverage: no profiles written; see $d/test.log" >&2
	exit 1
fi
llvm-profdata merge -sparse -f "$d/profiles" -o "$d/all.profdata" || exit 1
objects=
for f in ntpgeo tests/*; do
	[ -f "$f" ] && [ -x "$f" ] &&
	    [ "$(dd if="$f" bs=4 count=1 2>/dev/null | tr -d '\177')" = ELF ] &&
	    objects="$objects -object $f"
done
# Program sources only: not the tests, nor the parser yacc writes.
ignore='(^|/)tests/|^/usr/|(^|/)parse\.c$'
# shellcheck disable=SC2086
llvm-cov report -instr-profile "$d/all.profdata" -ignore-filename-regex="$ignore" \
    $objects >"$d/report.txt" 2>"$d/cov.err" || { cat "$d/cov.err" >&2; exit 1; }
# shellcheck disable=SC2086
llvm-cov export -format=lcov -instr-profile "$d/all.profdata" \
    -ignore-filename-regex="$ignore" $objects 2>>"$d/cov.err" |
    awk '/^SF:/ { file = substr($0, 4); sub(".*/tree/", "", file) }
	/^FNDA:/ {
		# Each program lists its copy, a static one under the name of
		# the file that included it; reached if any of them ran it.
		count = substr($0, 6, index($0, ",") - 6)
		name = substr($0, index($0, ",") + 1)
		sub(".*:", "", name)
		f = file ": " name
		if (!(f in calls) || count + 0 > calls[f]) calls[f] = count + 0
	}
	END { for (f in calls) if (calls[f] == 0) print f }' |
    sort >"$d/unreached.txt"

cat "$d/report.txt"
echo
echo "$(wc -l <"$d/unreached.txt" | tr -d ' ') functions no test reaches: $d/unreached.txt"
echo "full log: $d/test.log; profile: $d/all.profdata"
if [ -n "$failed" ]; then
	echo "coverage: failed under instrumentation:" $failed >&2
	exit 1
fi
