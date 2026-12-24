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
# The ntpgeo-kinds helper on saved lists, one per provider in each
# provider's own format: the merged file, duplicates dropped (the first
# kind in the helper's order keeping a prefix), a failed provider keeping
# its earlier ranges, and no file without every provider. Every list is
# checked: a prefix broader than /8 or /16 fails its provider, addresses
# not globally routed are left out, and Spamhaus DROP's record count,
# and timestamp are checked. The kinds by AS number come
# from a network file read with ntpgeo's file checks.
# Needs python3; skips without it.
set -eu
helper=${1:?usage: test_kinds_helper.sh HELPER [PROGRAM]}
prog=${2-}
python=$(command -v python3 || true)
if [ -z "$python" ]; then
	echo "kinds helper test skipped: needs python3"
	exit 0
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-kinds-helper.XXXXXXXX")
trap 'rm -rf "$work"' 0
fail=0
problem() { printf 'kinds helper check failed: %s\n' "$*" >&2; fail=1; }
in=$work/in
out=$work/kinds.tsv
mkdir "$in"

cat >"$in/aws.json" <<'EOF'
{"prefixes": [{"ip_prefix": "3.5.140.0/22", "region": "ap-northeast-2", "service": "AMAZON"},
 {"ip_prefix": "3.5.140.0/22", "region": "ap-northeast-2", "service": "EC2"}],
 "ipv6_prefixes": [{"ipv6_prefix": "2600:1f00::/24", "region": "us-east-1", "service": "AMAZON"}]}
EOF
cat >"$in/google.json" <<'EOF'
{"prefixes": [{"ipv4Prefix": "34.1.208.0/20", "scope": "africa-south1"},
 {"ipv6Prefix": "2600:1900:8000::/44", "scope": "us-central1"}]}
EOF
cat >"$in/azure.html" <<'EOF'
<a href="https://download.microsoft.com/download/7/1/d/x/ServiceTags_Public_20261026.json">x</a>
EOF
cat >"$in/azure.json" <<'EOF'
{"values": [{"name": "AzureCloud.westeurope", "properties": {"region": "westeurope", "addressPrefixes": ["13.69.0.0/17", "2603:1020:200::/46"]}},
 {"name": "Storage", "properties": {"region": "", "addressPrefixes": ["20.0.0.0/8"]}}]}
EOF
cat >"$in/oracle.json" <<'EOF'
{"regions": [{"region": "eu-frankfurt-1", "cidrs": [{"cidr": "130.61.0.0/16"}]}]}
EOF
printf '173.245.48.0/20\n' >"$in/cloudflare-v4.txt"
printf '2400:cb00::/32\n' >"$in/cloudflare-v6.txt"
printf '5.101.96.0/21,NL,NL-NH,Amsterdam,1098 XH\n' >"$in/digitalocean.csv"
printf '# Linode geofeed\n2600:3c00::/32,US,US-TX,Richardson,\n' >"$in/linode.csv"
printf '172.224.226.0/27,GB,GB-EN,London,\n2a02:26f7:b3c0:4000::/64,DE,DE-BE,Berlin,\n' >"$in/relay.csv"
# A Tor exit inside an AWS range: the more specific kind keeps it.
printf '185.220.101.1\n3.5.140.0\n' >"$in/tor.txt"
printf '# Vultr GeoFeed\n45.32.0.0/21,US,US-NJ,Piscataway,08854\n' >"$in/vultr.csv"
printf '{"addresses":["23.235.32.0/20"],"ipv6_addresses":["2a04:4e40::/32"]}\n' >"$in/fastly.json"
printf '9.161.65.0/24,CA,CA-NU,Hope Bay,\n' >"$in/starlink.csv"
printf '{"creationTime":"x","prefixes":[{"ipv6Prefix":"2001:4860:4801:10::/64"},{"ipv4Prefix":"66.249.64.0/27"}]}\n' >"$in/googlebot.json"
printf '{"prefixes":[{"ipv4Prefix":"157.55.39.0/24"}]}\n' >"$in/bingbot.json"
# The same prefix as Bingbot's: the earlier provider keeps it.
printf '{"prefixes":[{"ipv4Prefix":"132.196.86.0/24"},{"ipv4Prefix":"157.55.39.0/24"}]}\n' >"$in/gptbot.json"
# Applebot, PerplexityBot and DuckDuckBot share the crawlers' format.
printf '{"creationTime":"x","prefixes":[{"ipv4Prefix":"17.241.208.160/27"}]}\n' >"$in/applebot.json"
printf '{"creationTime":"x","prefixes":[{"ipv4Prefix":"107.20.236.150/32"}]}\n' >"$in/perplexitybot.json"
printf '{"creationTime":"x","prefixes":[{"ipv4Prefix":"20.191.45.212/32"}]}\n' >"$in/duckduckbot.json"
# Onionoo: 3,000 relays, the fewest accepted; one IPv6, one an exit (also
# in the exit list, which keeps it as "tor").
onionoo() # relays
{
	"$python" - "$1" <<'PY'
import json, sys
n = int(sys.argv[1])
relays = [{"or_addresses": ["45.%d.%d.1:9001" % (i // 256, i % 256)]}
          for i in range(n)]
relays[0] = {"or_addresses": ["204.8.96.141:444", "[2620:7:6003::141]:81"],
             "exit_addresses": ["185.220.101.1"]}
print(json.dumps({"version": "8.0", "relays": relays, "bridges": []}))
PY
}
onionoo 3000 >"$in/onionoo.json"
# DROP: one object per line, then the metadata; 10.0.0.0/8 is private and
# left out; a DROP netblock inside AWS's ranges is reported as DROP.
# The network file: IPtoASN lines; each AS kind's ranges become CIDRs
# (88.198.0.0-88.198.2.255 is a /23 and a /24); other ASes are ignored.
nets=$work/networks.tsv
cat >"$nets" <<'EOF'
1.0.0.0	1.0.0.255	13335	US	CLOUDFLARENET
5.9.0.0	5.9.255.255	24940	DE	HETZNER-AS
88.198.0.0	88.198.2.255	24940	DE	HETZNER-AS
2a01:4f8::	2a01:4f8:ffff:ffff:ffff:ffff:ffff:ffff	24940	DE	HETZNER-AS
5.161.0.0	5.161.255.255	213230	US	HETZNER-CLOUD2-AS
66.132.148.0	66.132.148.255	398705	US	CENSYS-ARIN-02
162.142.125.0	162.142.125.255	398324	US	CENSYS-ARIN-01
51.38.0.0	51.38.255.255	16276	FR	OVH
5.189.128.0	5.189.191.255	51167	DE	CONTABO
144.126.128.0	144.126.159.255	40021	US	CONTABO-40021
47.74.0.0	47.74.255.255	45102	CN	ALIBABA-CN-NET
115.28.0.0	115.29.255.255	37963	CN	ALIBABA-CN-NET
43.128.0.0	43.128.255.255	132203	CN	TENCENT-NET-AP-CN
119.28.0.0	119.28.255.255	45090	CN	TENCENT-NET-AP
1.178.32.0	1.178.63.255	136907	HK	HWCLOUDS-AS-AP
5.79.64.0	5.79.127.255	60781	NL	LEASEWEB-NL-AMS-01
5.199.160.0	5.199.191.255	28753	DE	LEASEWEB-DE-FRA-10
51.15.0.0	51.15.255.255	12876	FR	Online SAS
2.57.62.0	2.57.63.255	47583	CY	AS-HOSTINGER
89.187.160.0	89.187.191.255	60068	GB	CDN77
EOF
chmod 644 "$nets"
now=$(date +%s)
drop_meta() # records timestamp
{
	printf '{"type":"metadata","timestamp":%s,"size":1,"records":%s,"copyright":"(c) 2026 The Spamhaus Project SLU","terms":"https://www.spamhaus.org/drop/terms/"}\n' "$2" "$1"
}
{
	printf '{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}\n'
	printf '{"cidr":"10.0.0.0/8","sblid":"SBL1","rir":"x"}\n'
	printf '{"cidr":"3.5.140.0/24","sblid":"SBL2","rir":"arin"}\n'
	drop_meta 3 "$now"
} >"$in/drop_v4.json"
{
	printf '{"cidr":"2a06:e480::/29","sblid":"SBL510000","rir":"ripencc"}\n'
	drop_meta 1 "$now"
} >"$in/drop_v6.json"

"$python" "$helper" --networks "$nets" -o "$out" --input "$in" >"$work/log" 2>&1 ||
    problem "good lists refused: $(cat "$work/log")"
head -1 "$out" | grep -qx '# ntpgeo-kinds 2' || problem "no header"
sed -n 2p "$out" | grep -q '^# fetched 20[0-9-]*T[0-9:]*Z providers 31$' || problem "no fetched line"
# Every kind declared, in display order; DROP's terms ask for no credit, and
# its metadata's copyright stays out of the file.
sed -n 3p "$out" | grep -qx '# kind aws	AWS	cloud' || problem "first declaration: $(sed -n 3p "$out")"
grep -qxF '# kind drop	Spamhaus DROP	abuse' "$out" ||
    problem "DROP's declaration: $(grep '^# kind drop' "$out")"
[ "$(grep -c '^# kind ' "$out")" = 31 ] || problem "declarations: $(grep -c '^# kind ' "$out")"
for line in "3.5.140.0/22	aws	ap-northeast-2" "2600:1f00::/24	aws	us-east-1" \
    "34.1.208.0/20	google	africa-south1" "13.69.0.0/17	azure	westeurope" \
    "130.61.0.0/16	oracle	eu-frankfurt-1" "173.245.48.0/20	cloudflare	-" \
    "5.101.96.0/21	digitalocean	Amsterdam, NL" "2600:3c00::/32	linode	Richardson, US" \
    "172.224.226.0/27	relay	London, GB" "2a02:26f7:b3c0:4000::/64	relay	Berlin, DE" \
    "185.220.101.1/32	tor	-" "3.5.140.0/32	tor	-" \
    "45.32.0.0/21	vultr	Piscataway, US" "23.235.32.0/20	fastly	-" \
    "2a04:4e40::/32	fastly	-" "9.161.65.0/24	starlink	Hope Bay, CA" \
    "2001:4860:4801:10::/64	googlebot	-" "66.249.64.0/27	googlebot	-" \
    "157.55.39.0/24	bingbot	-" "132.196.86.0/24	gptbot	-" \
    "1.10.16.0/20	drop	SBL256894" "2a06:e480::/29	drop	SBL510000" \
    "3.5.140.0/24	drop	SBL2" \
    "5.9.0.0/16	hetzner	DE" "88.198.0.0/23	hetzner	DE" \
    "88.198.2.0/24	hetzner	DE" "2a01:4f8::/32	hetzner	DE" \
    "5.161.0.0/16	hetzner	US" "66.132.148.0/24	censys	US" \
    "162.142.125.0/24	censys	US" "51.38.0.0/16	ovh	FR" \
    "5.189.128.0/18	contabo	DE" "144.126.128.0/19	contabo	US" \
    "47.74.0.0/16	alibaba	CN" "115.28.0.0/15	alibaba	CN" \
    "43.128.0.0/16	tencent	CN" "119.28.0.0/16	tencent	CN" \
    "1.178.32.0/19	huawei-cloud	HK" \
    "17.241.208.160/27	applebot	-" "107.20.236.150/32	perplexitybot	-" \
    "20.191.45.212/32	duckduckbot	-" "204.8.96.141/32	tor-relay	-" \
    "2620:7:6003::141/128	tor-relay	-" "45.11.183.1/32	tor-relay	-" \
    "5.79.64.0/18	leaseweb	NL" "5.199.160.0/19	leaseweb	DE" \
    "51.15.0.0/16	scaleway	FR" "2.57.62.0/23	hostinger	CY" \
    "89.187.160.0/19	datacamp	GB"; do
	grep -qxF "$line" "$out" || problem "missing: $line"
done
[ "$(grep -c '^3.5.140.0/22	' "$out")" = 1 ] || problem "a duplicate prefix was kept"
[ "$(grep -c '^157.55.39.0/24	' "$out")" = 1 ] || problem "a prefix two crawlers list was kept twice"
grep -q '^20.0.0.0/8' "$out" && problem "a non-regional Azure tag was kept"
grep -q '^10.0.0.0/8' "$out" && problem "a private network was kept"
grep -q '^1.0.0.0/24' "$out" && problem "an AS not in the table was kept"
# A Tor exit is also a relay: the exit list keeps it.
grep -qxF "185.220.101.1/32	tor	-" "$out" || problem "an exit was not kept as tor"
grep -q '^185.220.101.1/32	tor-relay' "$out" && problem "an exit was counted as a relay"
[ "$(stat -f %Lp "$out")" = 644 ] || problem "the file is not 0644"
if [ -n "$prog" ]; then
	printf 'kind database "%s"\n' "$out" >"$work/ntpgeo.conf"
	"$prog" -n -f "$work/ntpgeo.conf" 2>/dev/null || problem "ntpgeo -n rejected the written file"
fi

# One provider failing keeps its earlier ranges and says so.
cp "$in/oracle.json" "$work/oracle.json.saved"
rm "$in/oracle.json"
if "$python" "$helper" --networks "$nets" -o "$out" --input "$in" >"$work/log" 2>&1; then
	problem "a failed provider was not reported"
fi
grep -q 'kept the earlier list for oracle' "$work/log" || problem "no kept message"
grep -qxF "130.61.0.0/16	oracle	eu-frankfurt-1" "$out" || problem "the earlier oracle ranges were lost"

# The 3.41.0 clouds file serves as the earlier list too.
sed '1s/.*/# ntpgeo-clouds 1/' "$out" >"$work/old.tsv"
if "$python" "$helper" --networks "$nets" -o "$work/old.tsv" --input "$in" >"$work/log" 2>&1; then
	problem "a failed provider was not reported (old file)"
fi
grep -qxF "130.61.0.0/16	oracle	eu-frankfurt-1" "$work/old.tsv" || problem "the old file's oracle ranges were lost"
head -1 "$work/old.tsv" | grep -qx '# ntpgeo-kinds 2' || problem "the old file kept its header"

# A provider losing most of its prefixes: refused, then --accept-change.
cp "$out" "$work/before"
{ cat "$out"; i=0; while [ $i -lt 60 ]; do printf '52.%d.0.0/16\taws\tus-east-1\n' $i; i=$((i + 1)); done; } >"$work/big.tsv"
cp "$work/oracle.json.saved" "$in/oracle.json"
cp "$work/big.tsv" "$work/plaus.tsv"
if "$python" "$helper" --networks "$nets" -o "$work/plaus.tsv" --input "$in" >"$work/log" 2>&1; then
	problem "a provider losing most of its prefixes was accepted"
fi
grep -q 'aws fell from 62 to 2 prefixes' "$work/log" || problem "message: $(cat "$work/log")"
cmp -s "$work/big.tsv" "$work/plaus.tsv" || problem "a refused run changed the file"
"$python" "$helper" --networks "$nets" -o "$work/plaus.tsv" --input "$in" --accept-change >"$work/log" 2>&1 ||
    problem "--accept-change did not install: $(cat "$work/log")"
sed -n 2p "$work/plaus.tsv" | grep -q ' changed [0-9.]*%$' || problem "no changed figure"
rm "$in/oracle.json"

# A prefix broader than /8 fails its provider, which keeps its earlier
# ranges; so do a DROP list whose count disagrees with its metadata, one
# without metadata, and a stale one.
cp "$out" "$work/checked.tsv"
cp "$in/bingbot.json" "$work/bingbot.saved"
printf '{"prefixes":[{"ipv4Prefix":"0.0.0.0/4"}]}\n' >"$in/bingbot.json"
"$python" "$helper" --networks "$nets" -o "$work/checked.tsv" --input "$in" >"$work/log" 2>&1 &&
    problem "a prefix broader than /8 was accepted"
grep -q 'bingbot (0.0.0.0/4 is broader than /8)' "$work/log" || problem "broad: $(cat "$work/log")"
grep -qxF "157.55.39.0/24	bingbot	-" "$work/checked.tsv" || problem "bingbot's earlier ranges were lost"
cp "$work/bingbot.saved" "$in/bingbot.json"
cp "$in/drop_v4.json" "$work/drop.saved"
for bad in count missing stale; do
	case $bad in
	count) sed 's/"records":3/"records":4/' "$work/drop.saved" >"$in/drop_v4.json"; want='3 records, the metadata says 4' ;;
	missing) grep -v metadata "$work/drop.saved" >"$in/drop_v4.json"; want='no metadata line' ;;
	stale) sed "s/\"timestamp\":$now/\"timestamp\":$((now - 30 * 86400))/" "$work/drop.saved" >"$in/drop_v4.json"; want='is not recent' ;;
	esac
	"$python" "$helper" --networks "$nets" -o "$work/checked.tsv" --input "$in" >"$work/log" 2>&1 &&
	    problem "a DROP list with a $bad problem was accepted"
	grep -q "$want" "$work/log" || problem "DROP $bad: $(cat "$work/log")"
	grep -qxF "1.10.16.0/20	drop	SBL256894" "$work/checked.tsv" || problem "DROP's earlier ranges were lost ($bad)"
done
cp "$work/drop.saved" "$in/drop_v4.json"
# Onionoo: too few relays, or an address without a port, keeps the
# earlier relays.
cp "$in/onionoo.json" "$work/onionoo.saved"
for bad in few port; do
	case $bad in
	few) onionoo 2999 >"$in/onionoo.json"; want='2999 relays, not 3000 to 30000' ;;
	port) sed 's/"45.0.1.1:9001"/"45.0.1.1"/' "$work/onionoo.saved" >"$in/onionoo.json"; want='not an address and port' ;;
	esac
	"$python" "$helper" --networks "$nets" -o "$work/checked.tsv" --input "$in" >"$work/log" 2>&1 &&
	    problem "an Onionoo list with $bad was accepted"
	grep -q "$want" "$work/log" || problem "Onionoo $bad: $(cat "$work/log")"
	grep -qxF "204.8.96.141/32	tor-relay	-" "$work/checked.tsv" || problem "the earlier relays were lost ($bad)"
done
cp "$work/onionoo.saved" "$in/onionoo.json"
# The network file as ntpgeo reads reference files: a stale, a
# group-writable or a linked file, or one without an AS's ranges, keeps
# the kinds by AS number from the earlier file.
cp "$nets" "$work/nets.saved"
for bad in stale writable link missing-as; do
	cp "$work/nets.saved" "$nets"
	chmod 644 "$nets"
	case $bad in
	stale) touch -t 202001010000 "$nets"; want='older than 3 days' ;;
	writable) chmod 664 "$nets"; want='writable by group or others' ;;
	link) mv "$nets" "$nets.real"; ln -s "$nets.real" "$nets"; want='network file' ;;
	missing-as) grep -v '	136907	' "$work/nets.saved" >"$nets"; want='AS136907 has no ranges' ;;
	esac
	"$python" "$helper" --networks "$nets" -o "$work/checked.tsv" --input "$in" >"$work/log" 2>&1 &&
	    problem "a $bad network file was accepted"
	grep -q "$want" "$work/log" || problem "network file $bad: $(cat "$work/log")"
	grep -qxF "1.178.32.0/19	huawei-cloud	HK" "$work/checked.tsv" || problem "the earlier AS kinds were lost ($bad)"
	rm -f "$nets" "$nets.real"
done
cp "$work/nets.saved" "$nets"
chmod 644 "$nets"
# DROP came later: without it in the earlier file, it is left out and the
# rest is written.
grep -v '	drop	' "$out" >"$work/nodrop.tsv"
rm "$in/drop_v4.json"
"$python" "$helper" --networks "$nets" -o "$work/nodrop.tsv" --input "$in" >"$work/log" 2>&1 &&
    problem "a missing DROP list was not reported"
grep -q 'drop: .*left out until it can be fetched' "$work/log" || problem "optional: $(cat "$work/log")"
grep -qxF "130.61.0.0/16	oracle	eu-frankfurt-1" "$work/nodrop.tsv" || problem "the rest was not written without DROP"
grep -q '	drop	' "$work/nodrop.tsv" && problem "DROP ranges appeared from nowhere"
cp "$work/drop.saved" "$in/drop_v4.json"

# More prefixes in all than ntpgeo reads (MAX_TOTAL, lowered in a copy):
# refused, the earlier file kept.
sed 's/^MAX_TOTAL = .*/MAX_TOTAL = 10/' "$helper" >"$work/small-total"
cp "$out" "$work/total.tsv"
cp "$work/oracle.json.saved" "$in/oracle.json"
if "$python" "$work/small-total" --networks "$nets" -o "$work/total.tsv" --input "$in" >"$work/log" 2>&1; then
	problem "more prefixes than MAX_TOTAL were accepted"
fi
rm "$in/oracle.json"
grep -q 'kept the earlier list' "$work/log" && problem "MAX_TOTAL run had a failed provider: $(cat "$work/log")"
grep -q 'prefixes in all, more than ntpgeo reads (10); the earlier file is kept' "$work/log" ||
    problem "MAX_TOTAL: $(cat "$work/log")"
cmp -s "$out" "$work/total.tsv" || problem "a run over MAX_TOTAL changed the file"

# Growth in IPv4 addresses: one list taking in a /8 installs for now, with
# what would have been refused on stderr and a line in PATH.growth.
cp "$out" "$work/grown.tsv"
printf '{"regions": [{"region": "eu-frankfurt-1", "cidrs": [{"cidr": "130.0.0.0/8"}]}]}\n' >"$in/oracle.json"
"$python" "$helper" --networks "$nets" -o "$work/grown.tsv" --input "$in" >"$work/log" 2>&1 ||
    problem "growth stopped the update: $(cat "$work/log")"
rm "$in/oracle.json"
grep -q '^ntpgeo-kinds: would be refused: oracle grew from 65536 to 16777216 addresses$' "$work/log" ||
    problem "growth of a kind: $(cat "$work/log")"
grep -q '^ntpgeo-kinds: would be refused: all kinds grew from [0-9]* to [0-9]* addresses$' "$work/log" ||
    problem "growth of all kinds: $(cat "$work/log")"
grep -qxF "130.0.0.0/8	oracle	eu-frankfurt-1" "$work/grown.tsv" || problem "the grown list was not installed"
grep -q '^20[0-9T:-]*Z addresses [0-9]* all [0-9.]* largest oracle 256.000$' "$work/grown.tsv.growth" ||
    problem "growth line: $(cat "$work/grown.tsv.growth" 2>/dev/null)"
"$python" - "$helper" <<'PY'
import importlib.machinery
import importlib.util
import ipaddress
import sys

loader = importlib.machinery.SourceFileLoader("helper", sys.argv[1])
spec = importlib.util.spec_from_loader("helper", loader)
helper = importlib.util.module_from_spec(spec)
loader.exec_module(helper)
net = ipaddress.ip_network
# Overlaps count once, adjacent ranges both, IPv6 not at all.
assert helper.covered([net("10.0.0.0/24"), net("10.0.0.0/25"),
                       net("10.0.1.0/24"), net("2001:db8::/32")]) == 512
floor, limit = helper.GROWTH_FLOOR, helper.GROWTH_NEW_KIND
assert (floor, limit) == (65536, 85899345)  # a /16; 2% of IPv4
other = {"big": 10 ** 9}
g = lambda old, new: helper.growth(dict(other, **old), dict(other, **new))
assert g({"a": 100}, {"a": 500}) == []                 # small
assert g({"a": 100}, {"a": floor}) != []               # small, to a /16
assert g({"a": floor}, {"a": 2 * floor}) == []         # doubled exactly
assert g({"a": floor}, {"a": 2 * floor + 1}) != []
assert g({}, {"a": limit}) == []                       # new, at its limit
assert g({}, {"a": limit + 1}) != []
assert helper.growth({"a": 800, "b": 800}, {"a": 1000, "b": 1000}) == []
assert helper.growth({"a": 800, "b": 800}, {"a": 1001, "b": 1000}) != []
PY
rm -f "$work/grown.tsv.growth"
for i in 1 2 3; do printf 'old %s\n' "$i" >>"$work/grown.tsv.growth"; done
"$python" - "$helper" "$work/grown.tsv" <<'PY'
import datetime
import importlib.machinery
import importlib.util
import sys

loader = importlib.machinery.SourceFileLoader("helper", sys.argv[1])
spec = importlib.util.spec_from_loader("helper", loader)
helper = importlib.util.module_from_spec(spec)
loader.exec_module(helper)
helper.GROWTH_LINES = 2
helper.record_growth(sys.argv[2], {"a": 1}, {"a": 2},
                     datetime.datetime(2026, 11, 6))
PY
[ "$(wc -l <"$work/grown.tsv.growth")" -eq 2 ] && grep -q '^old 3$' "$work/grown.tsv.growth" ||
    problem "the growth file is not kept to its last lines"

# Without an earlier list, nothing is written.
cp "$out" "$work/before"
if "$python" "$helper" --networks "$nets" -o "$work/fresh.tsv" --input "$in" >"$work/log" 2>&1; then
	problem "a file was written without every provider"
fi
[ ! -e "$work/fresh.tsv" ] || problem "a partial file was written"
[ -z "$(find "$work" -name '.kinds.*')" ] || problem "a temporary file was left"

[ "$fail" = 0 ] || exit 1
echo "kinds helper tests passed: every provider's format, duplicates, a failed provider kept, broad prefixes and private networks, DROP's checks, no credit, kinds by AS number and the network file's checks, Tor relays and their checks, an optional provider, the total cap, growth reported, no partial file"
