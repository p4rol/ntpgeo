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
# The ntpgeo-networks helper on saved downloads: the lines it keeps and
# leaves out, the file ntpgeo then loads, and every failure keeping the
# earlier file (too few ranges, broken gzip, a plain http URL). Needs
# python3; skips without it.
set -eu
helper=${1:?usage: test_networks_helper.sh HELPER [PROGRAM]}
prog=${2-}
python=$(command -v python3 || true)
if [ -z "$python" ]; then
	echo "networks helper test skipped: needs python3"
	exit 0
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-networks-helper.XXXXXXXX")
trap 'rm -rf "$work"' 0
fail=0
problem() { printf 'networks helper check failed: %s\n' "$*" >&2; fail=1; }
out=$work/ip2asn-combined.tsv

# Good rows of both families and an unrouted one; then a row with too few
# fields, reversed addresses, mixed families, a bad AS number, a bad
# country, a long name, and None on a routed range.
long=$(printf '%0130d' 0)
{
	printf '1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n'
	printf '1.0.4.0\t1.0.7.255\t38803\tAU\tWPL-AS-AP Wirefreebroadband Pty Ltd\n'
	printf '2001:200::\t2001:200:ffff:ffff:ffff:ffff:ffff:ffff\t2500\tJP\tWIDE-BB WIDE Project\n'
	printf '0.0.0.0\t0.255.255.255\t0\tNone\tNot routed\n'
	printf '1.0.8.0\t1.0.8.255\t4134\n'
	printf '1.0.9.255\t1.0.9.0\t4134\tCN\tReversed\n'
	printf '1.0.10.0\t2001::\t4134\tCN\tMixed\n'
	printf '1.0.11.0\t1.0.11.255\tAS4134\tCN\tBad number\n'
	printf '1.0.12.0\t1.0.12.255\t4134\tCHN\tBad country\n'
	printf '1.0.13.0\t1.0.13.255\t4134\tCN\t%s\n' "$long"
	printf '1.0.14.0\t1.0.14.255\t4134\tNone\tRouted without country\n'
} >"$work/source.tsv"
gzip -c "$work/source.tsv" >"$work/source.tsv.gz"

"$python" "$helper" -o "$out" --input "$work/source.tsv.gz" --minimum 1 2>"$work/err" ||
    problem "good file refused: $(cat "$work/err")"
[ "$(grep -vc '^#' "$out")" = 4 ] || problem "expected 4 ranges, got: $(cat "$out")"
head -1 "$out" | grep -qx '# ntpgeo-networks 1' || problem "no header"
sed -n 2p "$out" | grep -q '^# fetched 20[0-9-]*T[0-9:]*Z ranges 4$' || problem "second line: $(sed -n 2p "$out")"
# ntpgeo reads the file with its header: four ranges, nothing malformed,
# the date; and a file from before 3.56.0, without one, the same ranges.
if [ -x ./tests/differential_parse ]; then
	./tests/differential_parse networks-file <"$out" | grep -q '^4 0 20[0-9-]* -$' ||
	    problem "ntpgeo reads: $(./tests/differential_parse networks-file <"$out")"
	grep -v '^#' "$out" | ./tests/differential_parse networks-file | grep -qx '4 0 - -' ||
	    problem "a headerless file no longer loads"
fi
grep -q '^1.0.4.0	1.0.7.255	38803	AU	WPL-AS-AP' "$out" || problem "a good row was lost"
grep -q '	0	None	Not routed$' "$out" || problem "the unrouted row was lost"
grep -q '7 malformed lines left out' "$work/err" || problem "message: $(cat "$work/err")"
[ "$(stat -f %Lp "$out")" = 644 ] || problem "the file is not 0644"
if [ -n "$prog" ]; then
	printf 'network database "%s"\n' "$out" >"$work/ntpgeo.conf"
	chmod 600 "$work/ntpgeo.conf"
	"$prog" -n -f "$work/ntpgeo.conf" 2>/dev/null || problem "ntpgeo -n rejected the configuration"
fi

# Many ranges before, four now: refused, then --accept-change.
cp "$out" "$work/before"
{ cat "$out"; i=0; while [ $i -lt 20 ]; do printf '10.%d.0.0\t10.%d.255.255\t64500\tUS\tMany\n' $i $i; i=$((i + 1)); done; } >"$work/many.tsv"
cp "$work/many.tsv" "$out"
if "$python" "$helper" -o "$out" --input "$work/source.tsv.gz" --minimum 1 2>"$work/err"; then
	problem "a file losing most of its ranges was accepted"
fi
grep -q 'the ranges fell from 24 to 4' "$work/err" || problem "message: $(cat "$work/err")"
cmp -s "$work/many.tsv" "$out" || problem "a refused run changed the file"
"$python" "$helper" -o "$out" --input "$work/source.tsv.gz" --minimum 1 --accept-change >"$work/log" 2>"$work/err" ||
    problem "--accept-change did not install: $(cat "$work/err")"
grep -q 'changed [0-9.]*% since the previous file' "$work/log" || problem "no changed figure"
sed 1,2d "$work/before" >"$work/before.rows"
sed 1,2d "$out" | cmp -s "$work/before.rows" - || problem "--accept-change installed something else"
sed -n 2p "$out" | grep -q ' changed [0-9.]*%$' || problem "no changed figure on the fetched line"

cp "$out" "$work/before.accepted"
# Failures keep the earlier file and leave no temporary file.
if "$python" "$helper" -o "$out" --input "$work/source.tsv.gz" 2>"$work/err"; then
	problem "4 ranges accepted with the default minimum"
fi
grep -q 'only 4 ranges' "$work/err" || problem "message: $(cat "$work/err")"
printf 'not gzip' >"$work/broken.gz"
if "$python" "$helper" -o "$out" --input "$work/broken.gz" --minimum 1 2>"$work/err"; then
	problem "broken gzip accepted"
fi
grep -q 'not valid gzip data' "$work/err" || problem "message: $(cat "$work/err")"
if "$python" "$helper" -o "$out" -u http://example.invalid/x.gz -t 1 2>"$work/err"; then
	problem "a plain http URL accepted"
fi
grep -q 'must start with https://' "$work/err" || problem "message: $(cat "$work/err")"
cmp -s "$work/before.accepted" "$out" || problem "a failed run changed the file"
[ -z "$(find "$work" -name '.networks.*')" ] || problem "a temporary file was left"
printf '\037\213\010\000\000\000\000\000\000\003\377\377\377\377' >"$work/corrupt.gz"
if "$python" "$helper" -o "$out" --input "$work/corrupt.gz" --minimum 1 >"$work/log" 2>&1; then
	problem "a broken gzip stream accepted"
fi
grep -q '^ntpgeo-networks: not valid gzip data' "$work/log" ||
    problem "a broken stream: $(tail -1 "$work/log")"

# Names: an escape, a bidi override, C1 NEL and U+2028 go, and the row stays
# whole; letters stay. Then ntpgeo refuses a raw control byte by itself.
names=$work/names.tsv
printf '1.0.15.0\t1.0.15.255\t64500\tFR\tSoci\303\251t\303\251 \033[31mE\342\200\256v\302\205i\342\200\250l\n' >"$names.source"
gzip -c "$names.source" >"$names.gz"
"$python" "$helper" -o "$names" --input "$names.gz" --minimum 1 2>"$work/err" ||
    problem "a name to clean was refused: $(cat "$work/err")"
printf '1.0.15.0\t1.0.15.255\t64500\tFR\tSoci\303\251t\303\251 [31mEvil\n' >"$names.want"
sed 1,2d "$names" | cmp -s "$names.want" - || problem "name not cleaned: $(sed 1,2d "$names")"
if [ -x ./tests/differential_parse ]; then
	{
		printf '1.0.0.0\t1.0.0.255\t64500\tUS\tGood\n'
		printf '1.0.1.0\t1.0.1.255\t64500\tUS\tBad\033[31m\n'
		printf '1.0.2.0\t1.0.2.255\t64500\tUS\tBad\177\n'
		printf '1.0.3.0\t1.0.3.255\t64500\t\033[\tBad country\n'
		printf '1.0.4.0\t1.0.4.255\t64500\t12\tBad country\n'
		printf '1.0.5.0\t1.0.5.255\t0\t\303\251\tBad country\n'
	} >"$names.raw"
	./tests/differential_parse networks-file <"$names.raw" | grep -qx '1 5 - -' ||
	    problem "ntpgeo reads raw names: $(./tests/differential_parse networks-file <"$names.raw")"
fi

[ "$fail" = 0 ] || exit 1
echo "networks helper tests passed: rows kept and left out, names cleaned, failures keep the earlier file, https only"
