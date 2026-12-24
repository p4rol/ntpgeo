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
# The ntpgeo-peeringdb helper on a saved API response: the exact file it
# writes, cleaning of names, records it drops, refusing too few networks or
# a broken response while keeping the old file, and that ntpgeo's parser
# accepts the result. Needs python3; skips without it.
set -eu
helper=${1:?usage: test_peeringdb_helper.sh HELPER}
parser=./tests/test_peeringdb
python=$(command -v python3 || true)
if [ -z "$python" ]; then
	echo "PeeringDB helper test skipped: no python3"
	exit 0
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-peeringdb-helper.XXXXXXXX")
trap 'rm -rf "$work"' 0
fail=0
problem() { printf 'PeeringDB helper check failed: %s\n' "$*" >&2; fail=1; }

# Out of order, a tab and a newline in names, a non-ASCII name with an ASCII
# aka, one without, an aka equal to the name, a deleted record, a bad ASN,
# a repeated ASN (first kept) and missing fields. Zeta's organization is
# listed, Bluenet's deleted.
cat >"$work/response.json" <<'EOF'
{"data": [
 {"id": 2001, "asn": 64498, "name": "Zeta\tEX", "aka": "", "info_type": "Cable/DSL/ISP", "info_scope": "Middle East", "org_id": 7, "status": "ok"},
 {"id": 11, "asn": 64496, "name": "Bluenet  Communications\nCo", "aka": "B.Simple", "info_type": "Cable/DSL/ISP", "info_scope": "Global", "org_id": 8, "status": "ok"},
 {"id": 12, "asn": 64497, "name": "Sigma Fibre Link", "aka": "Sigma Fibre Link", "info_type": "", "info_scope": "Not Disclosed", "status": "ok"},
 {"id": 13, "asn": 100, "name": "Café Networks", "aka": "Cafe Networks", "info_type": "Content", "info_scope": "Europe", "status": "ok"},
 {"id": 14, "asn": 200, "name": "中国电信", "aka": "", "info_type": "NSP", "info_scope": "Asia Pacific", "status": "ok"},
 {"id": 15, "asn": 300, "name": "Gone", "aka": "", "info_type": "NSP", "info_scope": "Global", "status": "deleted"},
 {"id": 16, "asn": 0, "name": "Zero", "aka": "", "info_type": "NSP", "info_scope": "Global", "status": "ok"},
 {"id": 17, "asn": 64498, "name": "Second Zeta", "aka": "", "info_type": "NSP", "info_scope": "Global", "status": "ok"},
 {"id": 18, "asn": 400, "status": "ok"}
]}
EOF
cat >"$work/orgs.json" <<'EOF'
{"data": [
 {"id": 7, "name": "Zeta\tGroup", "status": "ok"},
 {"id": 8, "name": "Gone", "status": "deleted"}
]}
EOF
printf '%s\n' \
    '# ntpgeo-peeringdb 2' \
    "$(printf '100\tCafe Networks\t\tContent\tEurope\t13\t\t')" \
    "$(printf '200\t\t\tNSP\tAsia Pacific\t14\t\t')" \
    "$(printf '400\t\t\t\t\t18\t\t')" \
    "$(printf '64496\tBluenet Communications Co\tB.Simple\tCable/DSL/ISP\tGlobal\t11\t\t')" \
    "$(printf '64497\tSigma Fibre Link\t\t\tNot Disclosed\t12\t\t')" \
    "$(printf '64498\tZeta EX\t\tCable/DSL/ISP\tMiddle East\t2001\t7\tZeta Group')" >"$work/expected"

out=$work/networks.tsv
# Without saved names, the organization ids alone.
"$python" "$helper" --input "$work/response.json" -o "$out" --minimum 1 || problem "conversion failed"
grep -qxF "$(printf '64498\tZeta EX\t\tCable/DSL/ISP\tMiddle East\t2001\t7\t')" "$out" || problem "no bare organization id"
grep -qxF "$(printf '64496\tBluenet Communications Co\tB.Simple\tCable/DSL/ISP\tGlobal\t11\t8\t')" "$out" || problem "no bare organization id"
"$parser" "$out" >/dev/null 2>&1 || [ ! -x "$parser" ] || problem "ntpgeo's parser rejects ids without names"
# --organizations saves the names and fills them in, keeping the list.
fetched=$(sed -n 2p "$out")
"$python" "$helper" --organizations --org-input "$work/orgs.json" -o "$out" --minimum 1 || problem "organizations failed"
printf '# ntpgeo-peeringdb-organizations 1\n7\tZeta Group\n' | cmp -s - "$work/organizations.tsv" || problem "organizations file: $(cat "$work/organizations.tsv")"
[ "$(sed -n 2p "$out")" = "$fetched" ] || problem "the network list's date changed"
sed '2d' "$out" >"$work/actual"
cmp -s "$work/expected" "$work/actual" || { problem "filled file differs:"; diff "$work/expected" "$work/actual" >&2 || true; }
# The daily run reads the saved names.
"$python" "$helper" --input "$work/response.json" -o "$out" --minimum 1 || problem "conversion failed"
sed -n '2p' "$out" | grep -qE '^# fetched [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z networks 6 source https://www.peeringdb.com/api/net changed 0.0%$' ||
    problem "second line: $(sed -n '2p' "$out")"
sed '2d' "$out" >"$work/actual"
cmp -s "$work/expected" "$work/actual" || { problem "file differs:"; diff "$work/expected" "$work/actual" >&2 || true; }
[ "$(stat -f %Lp "$out")" = 644 ] || problem "mode $(stat -f %Lp "$out"), not 644"
[ ! -x "$parser" ] || "$parser" "$out" >/dev/null || problem "ntpgeo's parser rejects the helper's file"

# A saved name is cleaned again as it is read: an escape and doubled
# spaces written into organizations.tsv by hand come out as one space.
cp "$work/organizations.tsv" "$work/organizations.good"
printf '# ntpgeo-peeringdb-organizations 1\n7\tZeta\033[31m  Group\n' >"$work/organizations.tsv"
"$python" "$helper" --input "$work/response.json" -o "$out" --minimum 1 || problem "conversion failed"
grep -qxF "$(printf '64498\tZeta EX\t\tCable/DSL/ISP\tMiddle East\t2001\t7\tZeta[31m Group')" "$out" ||
    problem "a saved organization name was not cleaned: $(grep '^64498' "$out" | od -c | head -3)"
cp "$work/organizations.good" "$work/organizations.tsv"
"$python" "$helper" --input "$work/response.json" -o "$out" --minimum 1 || problem "conversion failed"

# Fewer networks than the previous file by more than 10%: refused.
printf '{"data": [{"id": 1, "asn": 64500, "name": "Only", "aka": "", "info_type": "NSP", "info_scope": "Global", "status": "ok"}]}\n' >"$work/one.json"
cp "$out" "$work/before"
if "$python" "$helper" --input "$work/one.json" -o "$out" --minimum 1 2>"$work/err"; then
	problem "a list losing most of its networks was accepted"
fi
grep -qF 'the networks fell from 6 to 1' "$work/err" || problem "message: $(cat "$work/err")"
cmp -s "$work/before" "$out" || problem "a refused run changed the file"
"$python" "$helper" --input "$work/response.json" -o "$out" --minimum 1 || problem "the same list again failed"
sed -n 2p "$out" | grep -qE ' changed 0\.0%$' || problem "no changed figure: $(sed -n 2p "$out")"

# Failures keep the previous file and leave no temporary files behind.
cp "$out" "$work/before"
if "$python" "$helper" --input "$work/response.json" -o "$out" 2>"$work/err"; then problem "accepted 6 networks with the default minimum"; fi
grep -qF 'only 6 networks' "$work/err" || problem "message: $(cat "$work/err")"
printf '{"data": [' >"$work/broken.json"
if "$python" "$helper" --input "$work/broken.json" -o "$out" --minimum 1 2>"$work/err"; then problem "accepted a broken response"; fi
grep -qF 'not a PeeringDB network list' "$work/err" || problem "message: $(cat "$work/err")"
cp "$work/organizations.tsv" "$work/organizations.before"
if "$python" "$helper" --organizations --org-input "$work/broken.json" -o "$out" --minimum 1 2>"$work/err"; then problem "accepted a broken organization list"; fi
grep -qF 'not a PeeringDB organization list' "$work/err" || problem "message: $(cat "$work/err")"
if "$python" "$helper" --organizations --org-input "$work/orgs.json" -o "$out" 2>"$work/err"; then problem "accepted 1 organization with the default minimum"; fi
cmp -s "$work/organizations.before" "$work/organizations.tsv" || problem "a failed run changed the organizations"
cmp -s "$work/before" "$out" || problem "a failed run changed the file"
[ -z "$(find "$work" -name '.networks.*')" ] || problem "temporary file left behind"

# JSON true is no number, though Python's bool is an int (found by
# tests/fuzz_helpers.py): a record with a true ASN or id is left out, and
# a true organization id is none. Without saved names the id was written
# as "True", and ntpgeo refused the whole file.
mkdir "$work/bools"
printf '{"data": [{"id": true, "asn": 64501, "name": "A", "status": "ok"}, {"id": 5, "asn": true, "name": "B", "status": "ok"}, {"id": 6, "asn": 64502, "name": "C", "org_id": true, "status": "ok"}]}\n' >"$work/bools.json"
"$python" "$helper" --input "$work/bools.json" -o "$work/bools/networks.tsv" --minimum 1 ||
    problem "a list with true numbers refused"
! grep -q True "$work/bools/networks.tsv" || problem "a JSON true written: $(grep True "$work/bools/networks.tsv")"
grep -qxF "$(printf '64502\tC\t\t\t\t6\t\t')" "$work/bools/networks.tsv" ||
    problem "the network with a true organization id: $(cat "$work/bools/networks.tsv")"
[ "$(grep -vc '^#' "$work/bools/networks.tsv")" = 1 ] || problem "a record with a true ASN or id kept"
"$parser" "$work/bools/networks.tsv" >/dev/null 2>&1 || [ ! -x "$parser" ] || problem "ntpgeo's parser refuses it"

[ "$fail" = 0 ] || exit 1
echo "PeeringDB helper tests passed: exact file, organizations saved apart and filled in, name cleaning, dropped records, old files kept on failure, JSON true is no number, parser accepts it"
