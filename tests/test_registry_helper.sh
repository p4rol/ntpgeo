#!/bin/sh
# The ntpgeo-registry helper on saved delegation files: blocks kept and
# left out, IPv4 counts that are not powers of two, IPv6 prefixes,
# neighbours merged, an address listed twice, no file without every
# registry, and that ntpgeo's parser accepts the result. Needs python3;
# skips without it.
set -eu
helper=${1:?usage: test_registry_helper.sh HELPER}
parser=./tests/test_registry_table
python=$(command -v python3 || true)
if [ -z "$python" ]; then
	echo "registry helper test skipped: needs python3"
	exit 0
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-registry-helper.XXXXXXXX")
trap 'rm -rf "$work"' 0
fail=0
problem() { printf 'registry helper check failed: %s\n' "$*" >&2; fail=1; }
in=$work/in
out=$work/registry.tsv
mkdir "$in"

cat >"$in/ripencc.txt" <<'EOF'
2|ripencc|20261030|5|19830705|20261030|+0100
ripencc|*|ipv4|*|3|summary
ripencc|NL|ipv4|5.0.0.0|512|20100101|allocated|x
ripencc|NL|ipv4|5.0.2.0|256|20100101|assigned|x
ripencc|DE|ipv4|5.0.3.0|768|20100101|allocated|x
ripencc|EU|ipv4|6.0.0.0|256|20100101|allocated|x
ripencc|NL|ipv6|2a00::|12|20100101|allocated|x
ripencc||ipv4|7.0.0.0|256|20100101|available|
ripencc|FR|asn|3215|1|20100101|allocated|x
EOF
cat >"$in/arin.txt" <<'EOF'
2|arin|20261030|3|19830705|20261030|-0400
arin|US|ipv4|8.0.0.0|1000|19921201|allocated|y
arin|US|ipv4|5.0.0.0|256|19921201|allocated|y
arin|US|ipv4|9.0.0.0|256|19921201|reserved|y
EOF
printf 'apnic|AU|ipv4|1.0.0.0|256|20110811|assigned|z\n' >"$in/apnic.txt"
printf 'lacnic|BR|ipv6|2801::|32|20110811|allocated|w\n' >"$in/lacnic.txt"
printf 'afrinic|ZA|ipv4|41.0.0.0|65536|20110811|allocated|v\n' >"$in/afrinic.txt"

"$python" "$helper" -o "$out" --input "$in" --minimum 1 >"$work/log" 2>&1 ||
    problem "good files refused: $(cat "$work/log")"
head -1 "$out" | grep -qx '# ntpgeo-registry 1' || problem "no header"
sed -n 2p "$out" | grep -q '^# fetched 20[0-9-]*T[0-9:]*Z ranges 9 registries 5$' ||
    problem "second line: $(sed -n 2p "$out")"
printf '%s\n' \
    "$(printf '1.0.0.0\t1.0.0.255\tAU')" \
    "$(printf '5.0.0.0\t5.0.0.255\tUS')" \
    "$(printf '5.0.1.0\t5.0.2.255\tNL')" \
    "$(printf '5.0.3.0\t5.0.5.255\tDE')" \
    "$(printf '6.0.0.0\t6.0.0.255\tEU')" \
    "$(printf '8.0.0.0\t8.0.3.231\tUS')" \
    "$(printf '41.0.0.0\t41.0.255.255\tZA')" \
    "$(printf '2801::\t2801:0:ffff:ffff:ffff:ffff:ffff:ffff\tBR')" \
    "$(printf '2a00::\t2a0f:ffff:ffff:ffff:ffff:ffff:ffff:ffff\tNL')" >"$work/expected"
sed '1,2d' "$out" | sort >"$work/actual"
sort "$work/expected" | cmp -s - "$work/actual" ||
    { problem "file differs:"; diff "$work/expected" "$work/actual" >&2 || true; }
[ "$(stat -f %Lp "$out")" = 644 ] || problem "the file is not 0644"
[ ! -x "$parser" ] || "$parser" "$out" >/dev/null ||
    problem "ntpgeo's parser rejects the helper's file"

# A registry missing: nothing replaced.
cp "$out" "$work/before"
rm "$in/lacnic.txt"
if "$python" "$helper" -o "$out" --input "$in" --minimum 1 >"$work/log" 2>&1; then
	problem "a missing registry was not reported"
fi
grep -q 'lacnic' "$work/log" || problem "no message: $(cat "$work/log")"
cmp -s "$work/before" "$out" || problem "a failed run changed the file"
[ -z "$(find "$work" -name '.registry.*')" ] || problem "a temporary file was left"

[ "$fail" = 0 ] || exit 1
echo "registry helper tests passed: blocks kept and dropped, counts, prefixes, merging, overlaps, no partial file"
