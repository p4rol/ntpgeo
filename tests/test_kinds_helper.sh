#!/bin/sh
# The ntpgeo-kinds helper on saved lists, one per provider in each
# provider's own format: the merged file, duplicates dropped (the first
# kind in the helper's order keeping a prefix), a failed provider keeping
# its earlier ranges, and no file without every provider.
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

"$python" "$helper" -o "$out" --input "$in" >"$work/log" 2>&1 ||
    problem "good lists refused: $(cat "$work/log")"
head -1 "$out" | grep -qx '# ntpgeo-kinds 1' || problem "no header"
sed -n 2p "$out" | grep -q '^# fetched 20[0-9-]*T[0-9:]*Z providers 15$' || problem "no fetched line"
for line in "3.5.140.0/22	aws	ap-northeast-2" "2600:1f00::/24	aws	us-east-1" \
    "34.1.208.0/20	google	africa-south1" "13.69.0.0/17	azure	westeurope" \
    "130.61.0.0/16	oracle	eu-frankfurt-1" "173.245.48.0/20	cloudflare	-" \
    "5.101.96.0/21	digitalocean	Amsterdam, NL" "2600:3c00::/32	linode	Richardson, US" \
    "172.224.226.0/27	relay	London, GB" "2a02:26f7:b3c0:4000::/64	relay	Berlin, DE" \
    "185.220.101.1/32	tor	-" "3.5.140.0/32	tor	-" \
    "45.32.0.0/21	vultr	Piscataway, US" "23.235.32.0/20	fastly	-" \
    "2a04:4e40::/32	fastly	-" "9.161.65.0/24	starlink	Hope Bay, CA" \
    "2001:4860:4801:10::/64	googlebot	-" "66.249.64.0/27	googlebot	-" \
    "157.55.39.0/24	bingbot	-" "132.196.86.0/24	gptbot	-"; do
	grep -qxF "$line" "$out" || problem "missing: $line"
done
[ "$(grep -c '^3.5.140.0/22	' "$out")" = 1 ] || problem "a duplicate prefix was kept"
[ "$(grep -c '^157.55.39.0/24	' "$out")" = 1 ] || problem "a prefix two crawlers list was kept twice"
grep -q '^20.0.0.0/8' "$out" && problem "a non-regional Azure tag was kept"
[ "$(stat -f %Lp "$out")" = 644 ] || problem "the file is not 0644"
if [ -n "$prog" ]; then
	printf 'kind database "%s"\n' "$out" >"$work/ntpgeo.conf"
	"$prog" -n -f "$work/ntpgeo.conf" 2>/dev/null || problem "ntpgeo -n rejected the written file"
fi

# One provider failing keeps its earlier ranges and says so.
cp "$in/oracle.json" "$work/oracle.json.saved"
rm "$in/oracle.json"
if "$python" "$helper" -o "$out" --input "$in" >"$work/log" 2>&1; then
	problem "a failed provider was not reported"
fi
grep -q 'kept the earlier list for oracle' "$work/log" || problem "no kept message"
grep -qxF "130.61.0.0/16	oracle	eu-frankfurt-1" "$out" || problem "the earlier oracle ranges were lost"

# The 3.41.0 clouds file serves as the earlier list too.
sed '1s/.*/# ntpgeo-clouds 1/' "$out" >"$work/old.tsv"
if "$python" "$helper" -o "$work/old.tsv" --input "$in" >"$work/log" 2>&1; then
	problem "a failed provider was not reported (old file)"
fi
grep -qxF "130.61.0.0/16	oracle	eu-frankfurt-1" "$work/old.tsv" || problem "the old file's oracle ranges were lost"
head -1 "$work/old.tsv" | grep -qx '# ntpgeo-kinds 1' || problem "the old file kept its header"

# A provider losing most of its prefixes: refused, then --accept-change.
cp "$out" "$work/before"
{ cat "$out"; i=0; while [ $i -lt 60 ]; do printf '52.%d.0.0/16\taws\tus-east-1\n' $i; i=$((i + 1)); done; } >"$work/big.tsv"
cp "$work/oracle.json.saved" "$in/oracle.json"
cp "$work/big.tsv" "$work/plaus.tsv"
if "$python" "$helper" -o "$work/plaus.tsv" --input "$in" >"$work/log" 2>&1; then
	problem "a provider losing most of its prefixes was accepted"
fi
grep -q 'aws fell from 62 to 2 prefixes' "$work/log" || problem "message: $(cat "$work/log")"
cmp -s "$work/big.tsv" "$work/plaus.tsv" || problem "a refused run changed the file"
"$python" "$helper" -o "$work/plaus.tsv" --input "$in" --accept-change >"$work/log" 2>&1 ||
    problem "--accept-change did not install: $(cat "$work/log")"
sed -n 2p "$work/plaus.tsv" | grep -q ' changed [0-9.]*%$' || problem "no changed figure"
rm "$in/oracle.json"

# Without an earlier list, nothing is written.
cp "$out" "$work/before"
if "$python" "$helper" -o "$work/fresh.tsv" --input "$in" >"$work/log" 2>&1; then
	problem "a file was written without every provider"
fi
[ ! -e "$work/fresh.tsv" ] || problem "a partial file was written"
[ -z "$(find "$work" -name '.kinds.*')" ] || problem "a temporary file was left"

[ "$fail" = 0 ] || exit 1
echo "kinds helper tests passed: every provider's format, duplicates, a failed provider kept, no partial file"
