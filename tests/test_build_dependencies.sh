#!/bin/sh
#
# Copyright (c) 2026 p4rol
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

set -eu

root=$(pwd)
targets=$(make -V APPLICATION_TESTS)
headers=$(make -V APPLICATION_HEADERS)
objects=$(make -V APPLICATION_OBJECTS)
test_objects=$(make -V APPLICATION_TEST_OBJECTS)
[ -n "$targets" ] && [ -n "$headers" ]

# Recipes that run ./ntpgeo depend on it, directly or through another
# target: make -j would otherwise start them before it is linked.
unbuilt=$(awk '
function reaches(t, seen,    n, i, list) {
	if (t == "${PROG}" || t == "ntpgeo")
		return 1
	if (t in seen)
		return 0
	seen[t] = 1
	n = split(deps[t], list, " ")
	for (i = 1; i <= n; i++)
		if (reaches(list[i], seen))
			return 1
	return 0
}
/^[^\t #][^=]*:/ && $0 !~ /^[^:]*=/ {
	ntargets = split(substr($0, 1, index($0, ":") - 1), current, " ")
	for (i = 1; i <= ntargets; i++)
		deps[current[i]] = deps[current[i]] " " substr($0, index($0, ":") + 1)
	next
}
/^[\t ]/ && ntargets > 0 && /\.\/(\$\{PROG\}|ntpgeo)([^-_a-zA-Z0-9.]|$)/ {
	for (i = 1; i <= ntargets; i++)
		runs[current[i]] = 1
	next
}
/^[^\t ]/ { ntargets = 0 }
END {
	for (t in runs) {
		delete seen
		if (!reaches(t, seen))
			print t
	}
}' "$root/Makefile")
if [ -n "$unbuilt" ]; then
	printf 'Runs ./ntpgeo without depending on it: %s\n' $unbuilt >&2
	exit 1
fi

tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-dependencies.XXXXXXXX")
trap 'rm -rf "$tmpdir"' 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$tmpdir/tests" "$tmpdir/src"

# Use empty, timestamped placeholders: the real Makefile is evaluated, but no
# source is compiled and the repository's files or binaries are never touched.
cd "$tmpdir"
touch -t 200001010000 src/ntpgeo.c $headers
for object in $objects; do
	# A yacc source is older than the C file made from it, which is
	# made here, not in src.
	if [ -f "$root/src/${object%.o}.y" ]; then
		touch -t 199901010000 "src/${object%.o}.y"
		touch -t 200001010000 "${object%.o}.c"
	else
		touch -t 200001010000 "src/${object%.o}.c"
	fi
	touch -t 200101010000 "$object"
done
for object in $test_objects; do
	touch -t 200101010000 "$object"
done
for target in $targets; do
	touch -t 200001010000 "$target.c"
	touch -t 200101010000 "$target"
done
touch -t 200101010000 ntpgeo.o
env MAKEFLAGS= make -f "$root/Makefile" -n ntpgeo.o $targets >baseline.log
if grep -qE -e " -o tests/" -e " -c ([^ ]*/)?src/ntpgeo\.c" baseline.log; then
	cat baseline.log >&2
	printf 'Unchanged application unexpectedly needs rebuilding\n' >&2
	exit 1
fi

for header in src/source_persist.h src/source_capacity.h src/analysis_snapshot.h src/shutdown_report.h src/shutdown_result.h; do
	touch -t 200201010000 "$header"
	env MAKEFLAGS= make -f "$root/Makefile" -n ntpgeo.o $targets >changed.log
	if ! grep -qE " -c ([^ ]*/)?src/ntpgeo\.c" changed.log; then
		cat changed.log >&2
		printf 'Header %s did not invalidate ntpgeo.o\n' "$header" >&2
		exit 1
	fi
	for target in $targets; do
		if ! grep -F -q -- " -o $target $target.c" changed.log; then
			cat changed.log >&2
			printf 'Header %s did not invalidate %s\n' "$header" "$target" >&2
			exit 1
		fi
	done
	touch -t 200001010000 "$header"
done
printf 'build dependency tests passed: five contracts invalidate application and integration tests; recipes running ntpgeo depend on it\n'
