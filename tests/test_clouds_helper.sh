#!/bin/sh
# The ntpgeo-clouds helper on saved lists, one per provider in each
# provider's own format: the merged file, duplicates dropped, a failed
# provider keeping its earlier ranges, and no file without every provider.
# Needs python3; skips without it.
set -eu
helper=${1:?usage: test_clouds_helper.sh HELPER [PROGRAM]}
prog=${2-}
python=$(command -v python3 || true)
if [ -z "$python" ]; then
	echo "clouds helper test skipped: needs python3"
	exit 0
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-clouds-helper.XXXXXXXX")
trap 'rm -rf "$work"' 0
fail=0
problem() { printf 'clouds helper check failed: %s\n' "$*" >&2; fail=1; }
in=$work/in
out=$work/clouds.tsv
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

"$python" "$helper" -o "$out" --input "$in" >"$work/log" 2>&1 ||
    problem "good lists refused: $(cat "$work/log")"
head -1 "$out" | grep -qx '# ntpgeo-clouds 1' || problem "no header"
sed -n 2p "$out" | grep -q '^# fetched 20[0-9-]*T[0-9:]*Z providers 7$' || problem "no fetched line"
for line in "3.5.140.0/22	aws	ap-northeast-2" "2600:1f00::/24	aws	us-east-1" \
    "34.1.208.0/20	google	africa-south1" "13.69.0.0/17	azure	westeurope" \
    "130.61.0.0/16	oracle	eu-frankfurt-1" "173.245.48.0/20	cloudflare	-" \
    "5.101.96.0/21	digitalocean	Amsterdam, NL" "2600:3c00::/32	linode	Richardson, US"; do
	grep -qxF "$line" "$out" || problem "missing: $line"
done
[ "$(grep -c '^3.5.140.0/22	' "$out")" = 1 ] || problem "a duplicate prefix was kept"
grep -q '^20.0.0.0/8' "$out" && problem "a non-regional Azure tag was kept"
[ "$(stat -f %Lp "$out")" = 644 ] || problem "the file is not 0644"
if [ -n "$prog" ]; then
	printf 'cloud database "%s"\n' "$out" >"$work/ntpgeo.conf"
	"$prog" -n -f "$work/ntpgeo.conf" 2>/dev/null || problem "ntpgeo -n rejected the written file"
fi

# One provider failing keeps its earlier ranges and says so.
rm "$in/oracle.json"
if "$python" "$helper" -o "$out" --input "$in" >"$work/log" 2>&1; then
	problem "a failed provider was not reported"
fi
grep -q 'kept the earlier list for oracle' "$work/log" || problem "no kept message"
grep -qxF "130.61.0.0/16	oracle	eu-frankfurt-1" "$out" || problem "the earlier oracle ranges were lost"

# Without an earlier list, nothing is written.
cp "$out" "$work/before"
if "$python" "$helper" -o "$work/fresh.tsv" --input "$in" >"$work/log" 2>&1; then
	problem "a file was written without every provider"
fi
[ ! -e "$work/fresh.tsv" ] || problem "a partial file was written"
[ -z "$(find "$work" -name '.clouds.*')" ] || problem "a temporary file was left"

[ "$fail" = 0 ] || exit 1
echo "clouds helper tests passed: every provider's format, duplicates, a failed provider kept, no partial file"
