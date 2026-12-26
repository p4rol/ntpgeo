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
# Every source file starts with the notice in LICENSE: C sources and
# headers, the grammar, shell, awk and Python scripts (the download helpers
# by their #! line), the fish completions, the service script, the manuals
# and the makefiles. LICENSE covers the Markdown files, the workflows, the
# example configuration, the baselines and the test data. OpenBSD's imsg in
# tests/fuzz/compat keeps its own ISC notice; yacc's parse.c, parse.h and
# y.tab.h are build output.
#
# The test data whose source allows no copy is invented, and says so in its
# header: PeeringDB's names, and the address lists' prefixes.
#
#   sh tests/test_licence.sh [DIRECTORY]
set -u
dir=${1:-.}
fail=0
checked=0

# The text without comment marks, on one line, blanks squeezed.
norm() {
	awk '
	/^#!/ { next }
	{
		sub(/^\.\\" ?/, "")
		sub(/^\/\*$/, "")
		sub(/^ \*\/$/, "")
		sub(/^ \* ?/, "")
		sub(/^ \*$/, "")
		sub(/^# ?/, "")
		printf "%s ", $0
	}' | tr -s ' \t' '  '
}

if [ ! -f "$dir/LICENSE" ]; then
	echo "licence check failed: no LICENSE in $dir" >&2
	exit 1
fi
want=$(norm <"$dir/LICENSE")

list=$(find "$dir" -type f \( -name '*.[ch]' -o -name '*.y' -o -name '*.sh' \
    -o -name '*.awk' -o -name '*.py' -o -name '*.fish' -o -name '*.mk' \
    -o -name '*.rc' -o -name '*.[158]' -o -name Makefile \
    -o -path "$dir/pkg/ntpgeo-*" \) \
    ! -path '*/.git/*' ! -path '*/tests/fuzz/compat/*' \
    ! -name parse.c ! -name parse.h ! -name y.tab.h ! -name '*.o' | sort)
for f in $list; do
	checked=$((checked + 1))
	got=$(head -n 24 "$f" | norm)
	case $got in
	*"$want"*) ;;
	*)	echo "licence check failed: ${f#"$dir"/} does not start" \
		    "with the notice in LICENSE" >&2
		fail=$((fail + 1)) ;;
	esac
done

# OpenBSD's files keep their own notice, unchanged.
for f in "$dir"/tests/fuzz/compat/*.[ch]; do
	checked=$((checked + 1))
	grep -q 'Permission to use, copy, modify, and distribute' "$f" || {
		echo "licence check failed: ${f#"$dir"/} lost OpenBSD's notice" >&2
		fail=$((fail + 1))
	}
done

for f in tests/fixtures/networks.tsv tests/fuzz/corpus/peeringdb/invented.tsv \
    tests/fuzz/corpus/kinds/invented.tsv; do
	checked=$((checked + 1))
	head -n 8 "$dir/$f" 2>/dev/null | grep -q '^# .*[Ii]nvented' || {
		echo "licence check failed: $f does not say its rows are" \
		    "invented" >&2
		fail=$((fail + 1))
	}
done
for target in peeringdb kinds; do
	if [ -e "$dir/tests/fuzz/corpus/$target/real.tsv" ]; then
		echo "licence check failed: tests/fuzz/corpus/$target/real.tsv" \
		    "is a copy of data whose terms allow none" >&2
		fail=$((fail + 1))
	fi
done

# The aliases ui_catalog.h ships are examples on documentation AS numbers
# (RFC 5398: 64496-64511 and 65536-65551), never a real operator's
# networks.
aliases=$(awk '
	/^ui_asn_display_name\(/ { fn = 1 }
	fn && /names\[\] = \{/ { on = 1 }
	on {
		s = $0
		while (match(s, /\{[0-9]+,/)) {
			print substr(s, RSTART + 1, RLENGTH - 2)
			s = substr(s, RSTART + RLENGTH)
		}
	}
	on && /\};/ { exit }' "$dir/src/ui_catalog.h")
checked=$((checked + 1))
if [ -z "$aliases" ]; then
	echo "licence check failed: no aliases found in src/ui_catalog.h" >&2
	fail=$((fail + 1))
fi
for asn in $aliases; do
	if { [ "$asn" -ge 64496 ] && [ "$asn" -le 64511 ]; } ||
	    { [ "$asn" -ge 65536 ] && [ "$asn" -le 65551 ]; }; then
		continue
	fi
	echo "licence check failed: src/ui_catalog.h ships an alias for AS$asn," \
	    "not a documentation AS number" >&2
	fail=$((fail + 1))
done

if [ "$checked" -eq 0 ]; then
	echo "licence check failed: no source files under $dir" >&2
	exit 1
fi
if [ "$fail" -ne 0 ]; then
	echo "licence: $fail of $checked files fail" >&2
	exit 1
fi
echo "licence: $checked files carry the notice in LICENSE or their own"
