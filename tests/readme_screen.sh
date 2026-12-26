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
# The README's pictures of the six pages, docs/screens/*.svg, are drawn
# from the UI benchmark fixture with its invented kinds and health
# (bench_ui --sample), in the live display's colours (tests/screen_svg.awk).
# So they always match the code and never show real traffic. The README
# shows each picture exactly once, and docs/screens holds only these.
# "check" compares, "update" rewrites the pictures.

set -eu
bench=$1
mode=${2:-check}
readme=README.md
dir=docs/screens
pages="1:country 2:networks 3:sources 4:kinds 5:protocol 6:health"

work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-screen.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
fail=0
names=
for entry in $pages; do
	page=${entry%%:*}
	name=${entry#*:}
	names="$names $name"
	TZ=UTC NTPGEO_UI_VERSION=sample NTPGEO_UI_COLOR=1 \
	    "$bench" --preview "$page" 100 24 --sample >"$work/$name.txt"
	awk -v cols=100 -v title="ntpgeo live" -f tests/screen_svg.awk \
	    "$work/$name.txt" >"$work/$name.svg"
	count=$(grep -c "($dir/$name\.svg)" "$readme" || true)
	if [ "$count" != 1 ]; then
		echo "README.md shows $dir/$name.svg $count times; it needs 1" >&2
		fail=1
	fi
done
for file in "$dir"/*; do
	[ -e "$file" ] || continue
	case " $names " in
	*" $(basename "$file" .svg) "*) ;;
	*)
		echo "$file is not one of the README's pictures" >&2
		fail=1
		;;
	esac
done
[ "$fail" = 0 ] || exit 1

case $mode in
check)
	for name in $names; do
		if ! cmp -s "$work/$name.svg" "$dir/$name.svg"; then
			echo "$dir/$name.svg is out of date; run make readme-screen" >&2
			diff -u "$dir/$name.svg" "$work/$name.svg" >&2 || true
			fail=1
		fi
	done
	[ "$fail" = 0 ] || exit 1
	echo "README pictures match the code:$names"
	;;
update)
	mkdir -p "$dir"
	for name in $names; do
		cp "$work/$name.svg" "$dir/$name.svg"
	done
	echo "README pictures updated:$names"
	;;
*)
	echo "usage: readme_screen.sh BENCH [check|update]" >&2
	exit 2
	;;
esac
