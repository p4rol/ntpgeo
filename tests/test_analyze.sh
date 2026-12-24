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
#
# Clang's static analyzer over the program's sources: fails if any file's
# count of a checker's warnings rose above tests/analyze-baseline.
# "sh tests/test_analyze.sh baseline" rewrites the baseline from the tree;
# do that only when counts went down.
#
# Base clang is built without the analyzer; the llvm package has it. Without
# it the check is skipped. parse.c is yacc's output: its warnings are in the
# skeleton every OpenBSD parse.y shares, not in ntpgeo.
#
# The baseline holds the warnings read and found false (3.57.0):
#   accounting.c  unix.cstring.NullArg: live_asns is NULL only while its
#                 count and capacity are both 0, which grows it first.
# (3.59.0 removed the locks, and with them ntpgeo.c's false
# unix.BlockInCriticalSection.)
set -eu
mode=${1:-check}
baseline=tests/analyze-baseline
clang=
for c in ${ANALYZE_CC:-} /usr/local/llvm*/bin/clang; do
	if [ -x "$c" ]; then
		clang=$c
		break
	fi
done
if [ -z "$clang" ]; then
	echo "static analysis skipped: no clang with the analyzer (pkg_add llvm)"
	exit 0
fi
current=$(mktemp "${TMPDIR:-/tmp}/ntpgeo-analyze.XXXXXXXX")
trap 'rm -f "$current"' EXIT
for f in $(ls ./*.c | sed 's|^\./||' | grep -vx 'parse\.c'); do
	"$clang" --analyze -I/usr/local/include -o /dev/null "$f" 2>&1 |
	    sed -n 's/^\([^:]*\):[0-9]*:[0-9]*: warning: .*\[\([a-zA-Z.]*\)\]$/\2	\1/p'
done | sort | uniq -c | awk '{ printf "%s\t%s\t%d\n", $2, $3, $1 }' >"$current"

if [ "$mode" = baseline ]; then
	cp "$current" "$baseline"
	echo "analyzer baseline written: $(wc -l <"$baseline") checker/file counts"
	exit 0
fi
[ -f "$baseline" ] || { echo "static analysis: no $baseline" >&2; exit 1; }
fail=0
while IFS="	" read -r checker file count; do
	allowed=$(awk -F'\t' -v c="$checker" -v f="$file" \
	    '$1 == c && $2 == f { print $3 }' "$baseline")
	allowed=${allowed:-0}
	if [ "$count" -gt "$allowed" ]; then
		printf 'static analysis failed: %s in %s rose from %s to %s\n' \
		    "$checker" "$file" "$allowed" "$count" >&2
		"$clang" --analyze -I/usr/local/include -o /dev/null "$file" \
		    2>&1 | grep "warning:.*\[$checker\]" >&2 || true
		fail=1
	fi
done <"$current"
[ "$fail" = 0 ] || exit 1
echo "static analysis passed ($(awk -F'\t' '{ t += $3 } END { print t + 0 }' \
    "$current") known false warnings, $clang)"
