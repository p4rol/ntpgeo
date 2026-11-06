#!/bin/sh
# The ntpgeo-dbip helper on saved files: installs a DB-IP country database,
# leaves a current one alone, keeps the old file when given garbage, and
# refuses a database that is not DB-IP's. Needs python3; the checks on real
# databases also need mmdblookup and a DB-IP country file (DBIP) and skip
# without them.
set -eu
helper=${1:?usage: test_dbip_helper.sh HELPER}
source=${DBIP:-/var/db/dbip/dbip-country-lite.mmdb}
other=${GEOLITE:-/var/db/GeoIP/GeoLite2-Country.mmdb}
python=$(command -v python3 || true)
if [ -z "$python" ]; then
	echo "DB-IP helper test skipped: needs python3"
	exit 0
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-dbip-helper.XXXXXXXX")
trap 'rm -rf "$work"' 0
fail=0
problem() { printf 'DB-IP helper check failed: %s\n' "$*" >&2; fail=1; }
out=$work/dbip-country-lite.mmdb

# A small file that unpacks to twice the limit: refused while unpacking,
# within a memory limit that reading all of it would exceed.
dd if=/dev/zero bs=1048576 count=200 2>/dev/null | gzip -c >"$work/bomb.gz"
echo "in place" >"$out"
if (ulimit -d 300000; "$python" "$helper" -o "$out" --input "$work/bomb.gz") >"$work/log" 2>&1; then
	problem "a decompression bomb was accepted"
fi
grep -q '^ntpgeo-dbip: decompressed data larger than' "$work/log" ||
    problem "wrong refusal of the bomb: $(tail -1 "$work/log")"
# A gzip header over a broken stream: one line, not a traceback.
printf '\037\213\010\000\000\000\000\000\000\003\377\377\377\377' >"$work/corrupt.gz"
if "$python" "$helper" -o "$out" --input "$work/corrupt.gz" >"$work/log" 2>&1; then
	problem "a broken gzip stream was accepted"
fi
grep -q '^ntpgeo-dbip: not gzip' "$work/log" ||
    problem "wrong refusal of a broken stream: $(tail -1 "$work/log")"
[ "$(cat "$out")" = "in place" ] || problem "a refused file changed the old one"
rm -f "$out"

if [ ! -x /usr/local/bin/mmdblookup ] || [ ! -r "$source" ]; then
	[ "$fail" = 0 ] || exit 1
	echo "DB-IP helper tests partly skipped: bomb and broken stream refused; the rest needs mmdblookup and $source"
	exit 0
fi

gzip -c "$source" >"$work/good.gz"
"$python" "$helper" -o "$out" --input "$work/good.gz" >"$work/log" 2>&1 ||
    problem "a good file was refused: $(cat "$work/log")"
cmp -s "$out" "$source" || problem "the installed file differs from the input"
grep -q '^# fetched 20[0-9-]*T[0-9:]*Z built 20[0-9-]* bytes [0-9]*$' "$out.info" ||
    problem "no .info file: $(cat "$out.info" 2>/dev/null)"
grep -q "installed" "$work/log" || problem "no installed message"
"$python" "$helper" -o "$out" --input "$work/good.gz" >"$work/log" 2>&1 ||
    problem "the same file again failed"
grep -q "already current" "$work/log" || problem "the same file was not current"

echo "not a database" | gzip -c >"$work/bad.gz"
if "$python" "$helper" -o "$out" --input "$work/bad.gz" >"$work/log" 2>&1; then
	problem "garbage was accepted"
fi
cmp -s "$out" "$source" || problem "garbage replaced the old file"
[ -z "$(find "$work" -name '.dbip-*')" ] || problem "a temporary file was left"

if [ -r "$other" ]; then
	gzip -c "$other" >"$work/other.gz"
	if "$python" "$helper" -o "$out" --input "$work/other.gz" --force \
	    >"$work/log" 2>&1; then
		problem "a database that is not DB-IP's was accepted"
	fi
	grep -q "not DB-IP country" "$work/log" || problem "wrong refusal: $(cat "$work/log")"
fi
# Much smaller than the file in place: refused unless --accept-change.
dd if=/dev/zero of="$work/big.mmdb" bs=1024 count=$(($(wc -c <"$source") * 2 / 1024)) 2>/dev/null
cp "$work/big.mmdb" "$out"
if "$python" "$helper" -o "$out" --input "$work/good.gz" >"$work/log" 2>&1; then
	problem "a database half the size of the one in place was accepted"
fi
grep -q "accept-change" "$work/log" || problem "wrong refusal: $(cat "$work/log")"
cmp -s "$out" "$work/big.mmdb" || problem "a refused file replaced the old one"
"$python" "$helper" -o "$out" --input "$work/good.gz" --accept-change >"$work/log" 2>&1 ||
    problem "--accept-change did not install: $(cat "$work/log")"
cmp -s "$out" "$source" || problem "--accept-change installed something else"
grep -q ' changed [0-9.]*%$' "$out.info" || problem "the .info file has no changed figure: $(cat "$out.info")"
[ "$fail" = 0 ] || exit 1
echo "DB-IP helper tests passed: bomb and broken stream refused, install, already current, garbage refused, other databases refused, a much smaller file refused"
