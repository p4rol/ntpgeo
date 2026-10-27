#!/bin/sh
# The package built by pkg/build.sh: both users with fixed ids, the program,
# manual and service script, the database directory owner-only and owned by
# _ntpgeodb, nothing else outside /usr/local, the program is this version,
# and the signature checks out when a public key is given.
set -eu
package=${1:?usage: test_package.sh PACKAGE PROGRAM [PUBLIC-KEY]}
prog=${2:?usage: test_package.sh PACKAGE PROGRAM [PUBLIC-KEY]}
pub=${3-}
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-package-test.XXXXXXXX")
trap 'rm -rf "$work"' 0
fail=0
problem() { printf 'package check failed: %s\n' "$*" >&2; fail=1; }

# The rc script is stored as etc/rc.d/ntpgeo; tar notes the stripped "/".
tar -xzf "$package" -C "$work" 2>&1 | grep -v 'Removing leading /' >&2 || true
contents=$work/+CONTENTS
[ -f "$contents" ] || { problem "no +CONTENTS"; exit 1; }
version=$("$prog" -V | awk '{print $2}')
for line in "@name ntpgeo-$version" \
    "@newgroup _ntpgeo:990" "@newgroup _ntpgeodb:991" \
    "@newuser _ntpgeo:990:_ntpgeo:daemon:ntpgeo capture:/var/empty:/sbin/nologin" \
    "@newuser _ntpgeodb:991:_ntpgeodb:daemon:ntpgeo database:/var/empty:/sbin/nologin" \
    "@cwd /usr/local" "@bin sbin/ntpgeo" "@man man/man1/ntpgeo.1" "@rcscript /etc/rc.d/ntpgeo"; do
	grep -qxF "$line" "$contents" || problem "missing: $line"
done
for stem in sqlite3 curl libmaxminddb; do
	grep -q "^@depend [a-z]*/$stem:$stem-\*:$stem-" "$contents" || problem "no dependency on $stem"
done
# The directory comes last, after its mode and owner.
tail -4 "$contents" | tr '\n' ' ' | grep -qxF '@mode 0700 @owner _ntpgeodb @group _ntpgeodb @sample /var/db/ntpgeo/ ' ||
    problem "database directory is not 0700 _ntpgeodb at the end: $(tail -4 "$contents" | tr '\n' ' ')"
# Every file is one of the three; absolute paths only for the rc script and directory.
files=$(grep -E '^@(file|bin|man|rcscript|lib|shell|so|static-lib|info) ' "$contents" | awk '{print $2}' | sort | tr '\n' ' ')
[ "$files" = "/etc/rc.d/ntpgeo man/man1/ntpgeo.1 sbin/ntpgeo " ] || problem "unexpected files: $files"
[ "$(grep -c '^@sample ' "$contents")" = 1 ] || problem "expected exactly one @sample"
# The packaged program is this build.
[ -f "$work/sbin/ntpgeo" ] || problem "sbin/ntpgeo not in the archive"
[ -f "$work/sbin/ntpgeo" ] && [ "$("$work/sbin/ntpgeo" -V)" = "ntpgeo $version" ] || problem "packaged program is not $version"
cmp -s "$work/etc/rc.d/ntpgeo" ntpgeo.rc || problem "packaged rc script differs from ntpgeo.rc"
cmp -s "$work/man/man1/ntpgeo.1" ntpgeo.1 || problem "packaged manual differs from ntpgeo.1"
if [ -n "$pub" ]; then
	signify -qVz -p "$pub" -x "$package" -m /dev/null || problem "signature does not verify with $pub"
fi
[ "$fail" = 0 ] || exit 1
echo "package checks passed: $(basename "$package"): users 990/991, program $version, manual, rc script, /var/db/ntpgeo 0700 _ntpgeodb${pub:+, signature}"
