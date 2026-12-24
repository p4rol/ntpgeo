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
# Writes tests/fuzz/corpus/<target>/real.tsv from the reference files on
# this host: each file's header lines and about 100 rows spread across it.
# Only two are copied: the registries' delegations, which are published
# facts, and IPtoASN, which is public domain (PDDL v1.0). PeeringDB's terms
# allow no copy, and the address lists' terms differ, so
# corpus/peeringdb/invented.tsv and corpus/kinds/invented.tsv hold invented
# rows in their formats; never replace them with real files. None holds a
# client address. Run after a format changes and commit the result; the
# fuzz drivers and CI start from it besides the generated seeds.
set -eu
corpus=tests/fuzz/corpus
trim() {
	src=$1 target=$2
	if [ ! -r "$src" ]; then
		echo "update_corpus: $src not readable; $target kept" >&2
		return 0
	fi
	mkdir -p "$corpus/$target"
	rows=$(grep -vc '^#' "$src" || true)
	step=$((rows / 100 + 1))
	{
		grep '^#' "$src" || true
		grep -v '^#' "$src" | awk -v s="$step" 'NR % s == 1'
	} >"$corpus/$target/real.tsv"
	echo "$target: $(wc -l <"$corpus/$target/real.tsv") lines from $src"
}
trim /var/db/ntpgeo-registry/registry.tsv registry
trim /var/db/ntpgeo-networks/ip2asn-combined.tsv asn
