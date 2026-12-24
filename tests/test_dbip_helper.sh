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

# Old and new compared, through a stand-in mmdblookup reading text files:
# 8 of the 35 sample addresses moved is within the limit, 9 is not.
stub=$work/mmdblookup
cat >"$stub" <<'EOF'
#!/bin/sh
file=$2
ip=$4
if [ "$3" = --verbose ]; then
	ip=$5
	echo "  Type: DBIP-Country-Lite"
	echo "  Build epoch: $(sed -n 's/^epoch //p' "$file")"
fi
line=$(grep "^$ip " "$file" || true)
[ -z "$line" ] || echo "  \"${line#* }\" <utf8_string>"
EOF
chmod 755 "$stub"
sed "s#^MMDBLOOKUP = .*#MMDBLOOKUP = \"$stub\"#" "$helper" >"$work/stand-in"
"$python" - "$helper" "$work" <<'PY'
import importlib.machinery
import importlib.util
import os
import sys

loader = importlib.machinery.SourceFileLoader("helper", sys.argv[1])
spec = importlib.util.spec_from_loader("helper", loader)
helper = importlib.util.module_from_spec(spec)
loader.exec_module(helper)


def database(name, epoch, moved):
    with open(os.path.join(sys.argv[2], name), "w", encoding="ascii") as f:
        f.write("epoch %d\n1.1.1.1 US\n" % epoch)
        for i, address in enumerate(helper.SAMPLE):
            f.write("%s %s\n" % (address, "DE" if i < moved else "US"))
        f.write("x" * 1200000 + "\n")


database("old", 100, 0)
database("within", 101, 8)
database("over", 101, 9)
PY
for name in within over; do gzip -c "$work/$name" >"$work/$name.gz"; done
cp "$work/old" "$out"
"$python" "$work/stand-in" -o "$out" --input "$work/within.gz" >"$work/log" 2>&1 ||
    problem "8 moved addresses were refused: $(cat "$work/log")"
cmp -s "$out" "$work/within" || problem "8 moved addresses: not installed"
cp "$work/old" "$out"
if "$python" "$work/stand-in" -o "$out" --input "$work/over.gz" >"$work/log" 2>&1; then
	problem "9 moved addresses were accepted"
fi
grep -q '^ntpgeo-dbip: 9 of 35 sample addresses changed country' "$work/log" ||
    problem "wrong refusal of moved addresses: $(cat "$work/log")"
cmp -s "$out" "$work/old" || problem "a refused file replaced the old one"
"$python" "$work/stand-in" -o "$out" --input "$work/over.gz" --accept-change >"$work/log" 2>&1 ||
    problem "--accept-change did not install moved addresses: $(cat "$work/log")"
cmp -s "$out" "$work/over" || problem "--accept-change installed something else"
rm -f "$out" "$out.info"

if [ ! -x /usr/local/bin/mmdblookup ] || [ ! -r "$source" ]; then
	[ "$fail" = 0 ] || exit 1
	echo "DB-IP helper tests partly skipped: bomb, broken stream and moved addresses refused; the rest needs mmdblookup and $source"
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
"$python" "$helper" -o "$out" --input "$work/good.gz" --force >"$work/log" 2>&1 ||
    problem "the real file compared with itself was refused: $(cat "$work/log")"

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
echo "DB-IP helper tests passed: bomb, broken stream and moved addresses refused, install, already current, garbage refused, other databases refused, a much smaller file refused"
