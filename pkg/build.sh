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
# Builds ntpgeo-VERSION.tgz in the current directory with pkg_create(1)
# from pkg/PLIST, without the ports tree, and signs it with pkg_sign(1)
# when the secret key exists. Dependencies are the installed versions of
# sqlite3, libmaxminddb and python 3 (for the helpers), as
# minimums.
set -eu
prog=${1:?usage: pkg/build.sh PROGRAM [SECRET-KEY]}
key=${2-}
version=$("$prog" -V | awk '{print $2}')
package=ntpgeo-$version.tgz
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-pkg.XXXXXXXX")
trap 'rm -rf "$work"' 0

fake=$work/fake
fish=usr/local/share/fish/vendor_completions.d
install -d "$fake/usr/local/sbin" "$fake/usr/local/man/man5" \
    "$fake/usr/local/man/man8" "$fake/etc/rc.d" "$fake/usr/local/libexec/ntpgeo" \
    "$fake/usr/local/share/examples/ntpgeo" "$fake/usr/local/share/ntpgeo" \
    "$fake/$fish"
install -c -s -m 555 "$prog" "$fake/usr/local/sbin/ntpgeo"
# Where fish finds the completions of the programs it does not come with.
install -c -m 444 ntpgeo.fish "$fake/$fish/ntpgeo.fish"
install -c -m 444 ntpgeoctl.fish "$fake/$fish/ntpgeoctl.fish"
# ntpgeoctl is the same program, as ntpctl is ntpd.
ln "$fake/usr/local/sbin/ntpgeo" "$fake/usr/local/sbin/ntpgeoctl"
install -c -m 444 ntpgeo.conf.5 "$fake/usr/local/man/man5/ntpgeo.conf.5"
install -c -m 444 ntpgeoctl.8 "$fake/usr/local/man/man8/ntpgeoctl.8"
install -c -m 644 pkg/ntpgeo.conf "$fake/usr/local/share/examples/ntpgeo/ntpgeo.conf"
install -c -m 555 pkg/ntpgeo-peeringdb "$fake/usr/local/libexec/ntpgeo/ntpgeo-peeringdb"
install -c -m 555 pkg/ntpgeo-dbip "$fake/usr/local/libexec/ntpgeo/ntpgeo-dbip"
install -c -m 555 pkg/ntpgeo-kinds "$fake/usr/local/libexec/ntpgeo/ntpgeo-kinds"
install -c -m 555 pkg/ntpgeo-networks "$fake/usr/local/libexec/ntpgeo/ntpgeo-networks"
install -c -m 555 pkg/ntpgeo-registry "$fake/usr/local/libexec/ntpgeo/ntpgeo-registry"
install -c -m 444 ntpgeo.8 "$fake/usr/local/man/man8/ntpgeo.8"
for setup in dbip kinds networks peeringdb registry; do
	install -c -m 555 "pkg/setup-$setup.sh" "$fake/usr/local/share/ntpgeo/setup-$setup.sh"
done
install -c -m 555 ntpgeo.rc "$fake/etc/rc.d/ntpgeo"

set --
for dependency in 'databases/sqlite3:sqlite3-*' 'net/libmaxminddb:libmaxminddb-*' \
    'lang/python/3:python->=3.9,<4'; do
	spec=${dependency#*:}
	installed=$(pkg_info -e "$spec" | sed -n 's/^inst://p' | head -1)
	[ -n "$installed" ] || { echo "pkg/build.sh: nothing installed matches $spec" >&2; exit 1; }
	set -- "$@" -P "$dependency:$installed"
done

rm -f "$package"
pkg_create -x -B "$fake" -p /usr/local -d pkg/DESCR -f pkg/PLIST \
    -D COMMENT="NTP client geography and traffic analysis" \
    -D FULLPKGPATH=local/ntpgeo -D PORTSDIR=/nonexistent -D RCDIR=/etc/rc.d \
    -D SYSCONFDIR=/etc \
    "$@" "$work/$package"

if [ -n "$key" ] && [ -f "$key" ]; then
	mkdir "$work/signed"
	pkg_sign -s signify2 -s "$key" -o "$work/signed" "$work/$package"
	mv "$work/signed/$package" "$package"
	echo "pkg/build.sh: $package signed with $(basename "$key" .sec)"
else
	mv "$work/$package" "$package"
	echo "pkg/build.sh: $package is unsigned (no key${key:+ at $key}); pkg_add needs -D unsigned"
fi
