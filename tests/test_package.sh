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
# The package built by pkg/build.sh: both users with fixed ids, the program,
# manual, service script and fish completions, the database directory
# owner-only and owned by _ntpgeodb, nothing else outside /usr/local, the
# program is this version, and the signature checks out when a public key is
# given.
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
    "@cwd /usr/local" "@bin sbin/ntpgeo" "@bin sbin/ntpgeoctl" "@man man/man8/ntpgeo.8" \
    "@man man/man5/ntpgeo.conf.5" "@man man/man8/ntpgeoctl.8" "@rcscript /etc/rc.d/ntpgeo" \
    "share/examples/ntpgeo/ntpgeo.conf" "@sample /etc/ntpgeo.conf" \
    "libexec/ntpgeo/" "libexec/ntpgeo/ntpgeo-peeringdb" "@sample /var/db/ntpgeo-peeringdb/"; do
	grep -qxF "$line" "$contents" || problem "missing: $line"
done
for stem in sqlite3 libmaxminddb; do
	grep -q "^@depend [a-z]*/$stem:$stem-\*:$stem-" "$contents" || problem "no dependency on $stem"
done
grep -q '^@depend lang/python/3:python->=3.9,<4:python-3' "$contents" || problem "no dependency on python 3"
# The PeeringDB directory is _ntpgeo's, 0755, right before the database directory.
grep -A8 -xF '@mode 0755' "$contents" | tr '\n' ' ' | grep -qF '@mode 0755 @owner _ntpgeo @group _ntpgeo @sample /var/db/ntpgeo-peeringdb/ @sample /var/db/ntpgeo-dbip/ @sample /var/db/ntpgeo-kinds/ @sample /var/db/ntpgeo-networks/ @sample /var/db/ntpgeo-registry/ @mode 0700' ||
    problem "PeeringDB, DB-IP, kinds and registry directory annotations"
cmp -s "$work/libexec/ntpgeo/ntpgeo-peeringdb" pkg/ntpgeo-peeringdb || problem "packaged helper differs from pkg/ntpgeo-peeringdb"
cmp -s "$work/libexec/ntpgeo/ntpgeo-dbip" pkg/ntpgeo-dbip || problem "packaged helper differs from pkg/ntpgeo-dbip"
cmp -s "$work/libexec/ntpgeo/ntpgeo-kinds" pkg/ntpgeo-kinds || problem "packaged helper differs from pkg/ntpgeo-kinds"
cmp -s "$work/libexec/ntpgeo/ntpgeo-registry" pkg/ntpgeo-registry || problem "packaged helper differs from pkg/ntpgeo-registry"
cmp -s "$work/libexec/ntpgeo/ntpgeo-networks" pkg/ntpgeo-networks || problem "packaged helper differs from pkg/ntpgeo-networks"
grep -q "^@depend net/curl" "$contents" && problem "curl is still a dependency"
# The directory comes last, after its mode and owner.
tail -4 "$contents" | tr '\n' ' ' | grep -qxF '@mode 0700 @owner _ntpgeodb @group _ntpgeodb @sample /var/db/ntpgeo/ ' ||
    problem "database directory is not 0700 _ntpgeodb at the end: $(tail -4 "$contents" | tr '\n' ' ')"
# Every file is one of the three; absolute paths only for the rc script and directory.
files=$(grep -E '^@(file|bin|man|rcscript|lib|shell|so|static-lib|info) ' "$contents" | awk '{print $2}' | sort | tr '\n' ' ')
[ "$files" = "/etc/rc.d/ntpgeo man/man5/ntpgeo.conf.5 man/man8/ntpgeo.8 man/man8/ntpgeoctl.8 sbin/ntpgeo sbin/ntpgeoctl " ] ||
    problem "unexpected files: $files"
[ "$(grep -c '^@sample ' "$contents")" = 7 ] || problem "expected six @sample directories and the configuration file"
cmp -s "$work/share/examples/ntpgeo/ntpgeo.conf" pkg/ntpgeo.conf || problem "packaged example differs from pkg/ntpgeo.conf"
# The setup scripts deploy.sh runs, and the warnings name.
for setup in dbip kinds networks peeringdb registry; do
	cmp -s "$work/share/ntpgeo/setup-$setup.sh" "pkg/setup-$setup.sh" || problem "packaged setup-$setup.sh differs"
done
# deploy.sh runs every setup script, the networks before the kinds that
# read its file.
order=$(sed -n 's/^for setup in \(.*\); do$/\1/p' pkg/deploy.sh)
for setup in pkg/setup-*.sh; do
	setup=${setup#pkg/setup-}
	case " $order " in *" ${setup%.sh} "*) ;; *) problem "deploy.sh does not run setup-$setup" ;; esac
done
case " $order " in *" networks "*" kinds "*) ;; *) problem "deploy.sh runs kinds before networks: $order" ;; esac
# The example is a valid configuration, and sets the interface, which has no
# default (3.84.0).
"$prog" -n -f pkg/ntpgeo.conf 2>/dev/null || problem "pkg/ntpgeo.conf does not check out"
grep -q '^capture on ' pkg/ntpgeo.conf || problem "pkg/ntpgeo.conf does not set capture on"
# The packaged program is this build.
[ -f "$work/sbin/ntpgeo" ] || problem "sbin/ntpgeo not in the archive"
[ -f "$work/sbin/ntpgeo" ] && [ "$("$work/sbin/ntpgeo" -V)" = "ntpgeo $version" ] || problem "packaged program is not $version"
cmp -s "$work/etc/rc.d/ntpgeo" ntpgeo.rc || problem "packaged rc script differs from ntpgeo.rc"
cmp -s "$work/man/man8/ntpgeo.8" ntpgeo.8 || problem "packaged manual differs from ntpgeo.8"
for name in ntpgeo ntpgeoctl; do
	fish=share/fish/vendor_completions.d/$name.fish
	grep -qxF "$fish" "$contents" || problem "missing: $fish"
	cmp -s "$work/$fish" "$name.fish" ||
	    problem "packaged fish completions differ from $name.fish"
done
if [ -n "$pub" ]; then
	signify -qVz -p "$pub" -x "$package" -m /dev/null || problem "signature does not verify with $pub"
fi
[ "$fail" = 0 ] || exit 1
echo "package checks passed: $(basename "$package"): users 990/991, program $version, manual, rc script, fish completions, PeeringDB and DB-IP helpers, /var/db/ntpgeo 0700 _ntpgeodb, /var/db/ntpgeo-peeringdb and -dbip 0755 _ntpgeo${pub:+, signature}"
