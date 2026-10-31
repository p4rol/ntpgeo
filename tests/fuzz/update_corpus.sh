#!/bin/sh
# Writes tests/fuzz/corpus/<target>/real.tsv from the reference files on
# this host: each file's header lines and about 100 rows spread across it.
# All four are public data (cloud and Tor ranges, the registries'
# delegations, PeeringDB, IPtoASN); none holds a client address. Run after
# a format changes and commit the result; the fuzz drivers and CI start
# from it besides the generated seeds.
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
trim /var/db/ntpgeo-kinds/kinds.tsv kinds
trim /var/db/ntpgeo-registry/registry.tsv registry
trim /var/db/ntpgeo-peeringdb/networks.tsv peeringdb
trim /var/db/ntpgeo-networks/ip2asn-combined.tsv asn
