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
# The setup scripts without root: stand-ins for id, stat, su and crontab
# record what they would do. A missing or old file is fetched, a fresh one
# is not unless -f, the crontab keeps one line per job (two for PeeringDB)
# and the other users' lines, and setup-kinds.sh drops 3.41.0's line and
# names the network file setup-networks.sh writes, under NTPGEO_DBDIR.
set -eu
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-setup.XXXXXXXX")
trap 'rm -rf "$work"' 0
fail=0
problem() { printf 'setup script check failed: %s\n' "$*" >&2; fail=1; }

bin=$work/bin
mkdir -p "$bin" "$work/prefix/libexec/ntpgeo"
cat >"$bin/id" <<'EOF'
#!/bin/sh
echo 0
EOF
cat >"$bin/stat" <<'EOF'
#!/bin/sh
echo _ntpgeo
EOF
cat >"$bin/su" <<EOF
#!/bin/sh
# su -s /bin/sh _ntpgeo -c "HELPER -o FILE": record it, write the file.
echo "\$*" >>"$work/fetches"
printf '# header\n# fetched\n' >"\${5##*-o }"
EOF
cat >"$bin/crontab" <<EOF
#!/bin/sh
case "\$*" in
"-u _ntpgeo -l") cat "$work/crontab" 2>/dev/null ;;
"-u _ntpgeo -") cat >"$work/crontab.new" && mv "$work/crontab.new" "$work/crontab" ;;
*) echo "crontab \$*" >&2; exit 1 ;;
esac
EOF
chmod +x "$bin"/*
for helper in dbip kinds networks peeringdb registry; do
	printf '#!/bin/sh\n' >"$work/prefix/libexec/ntpgeo/ntpgeo-$helper"
	chmod +x "$work/prefix/libexec/ntpgeo/ntpgeo-$helper"
done
for dir in ntpgeo-dbip ntpgeo-kinds ntpgeo-networks ntpgeo-peeringdb ntpgeo-registry; do
	mkdir -p "$work/db/$dir"
done

run() {
	PATH=$bin:$PATH NTPGEO_PREFIX=$work/prefix NTPGEO_DBDIR=$work/db \
	    sh "pkg/setup-$1.sh" ${2-} >"$work/out" 2>&1 || problem "setup-$1.sh failed: $(cat "$work/out")"
}
fetches() { grep -c "ntpgeo-$1 " "$work/fetches" 2>/dev/null || true; }

printf '0 3 * * * /usr/bin/true\n%s\n' "41 5 * * * $work/prefix/libexec/ntpgeo/ntpgeo-clouds -o x" >"$work/crontab"
# No file yet: fetched.
for setup in dbip kinds networks peeringdb registry; do
	run $setup
	[ "$(fetches $setup)" = 1 ] || problem "setup-$setup.sh did not fetch a missing file"
done
grep -q 'ntpgeo-clouds' "$work/crontab" && problem "3.41.0's ntpgeo-clouds line was kept"
grep -qxF '0 3 * * * /usr/bin/true' "$work/crontab" || problem "another crontab line was lost"
[ "$(grep -c ntpgeo-peeringdb "$work/crontab")" = 2 ] || problem "PeeringDB needs its two lines"
grep -q -- '--organizations' "$work/crontab" || problem "no organizations line"
nets="--networks $work/db/ntpgeo-networks/ip2asn-combined.tsv -o"
grep "ntpgeo-kinds " "$work/fetches" | grep -qF -- "$nets" ||
    problem "the kinds run does not read this network file: $(grep ntpgeo-kinds "$work/fetches")"
grep "ntpgeo-kinds " "$work/crontab" | grep -qF -- "$nets" ||
    problem "the kinds crontab line does not read this network file: $(grep ntpgeo-kinds "$work/crontab")"
grep "ntpgeo-networks " "$work/fetches" | grep -qF -- "-o $work/db/ntpgeo-networks/ip2asn-combined.tsv" ||
    problem "the networks run writes elsewhere: $(grep ntpgeo-networks "$work/fetches")"
# Fresh files: not fetched, the lines kept once.
touch "$work/db/ntpgeo-dbip/dbip-country-lite.mmdb" "$work/db/ntpgeo-kinds/kinds.tsv" \
    "$work/db/ntpgeo-peeringdb/networks.tsv" "$work/db/ntpgeo-registry/registry.tsv" \
    "$work/db/ntpgeo-networks/ip2asn-combined.tsv"
printf 'h\nf\n' >"$work/db/ntpgeo-peeringdb/networks.tsv"
for setup in dbip kinds networks peeringdb registry; do
	run $setup
	[ "$(fetches $setup)" = 1 ] || problem "setup-$setup.sh fetched a fresh file"
	grep -q 'not fetched' "$work/out" || problem "setup-$setup.sh did not say why"
done
[ "$(wc -l <"$work/crontab" | tr -d ' ')" = 7 ] || problem "crontab lines doubled: $(cat "$work/crontab")"
# -f fetches anyway; an old file is fetched.
run kinds -f
[ "$(fetches kinds)" = 2 ] || problem "-f did not fetch"
touch -t 202001010000 "$work/db/ntpgeo-registry/registry.tsv" "$work/db/ntpgeo-dbip/dbip-country-lite.mmdb"
run registry
run dbip
[ "$(fetches registry)" = 2 ] || problem "an old registry file was not fetched"
[ "$(fetches dbip)" = 2 ] || problem "an old DB-IP file was not fetched"

[ "$fail" = 0 ] || exit 1
echo "setup script tests passed: missing and old files fetched, fresh ones kept, -f, crontab lines, the kinds' network file"
