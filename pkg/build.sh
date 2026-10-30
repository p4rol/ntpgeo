#!/bin/sh
# Builds ntpgeo-VERSION.tgz in the current directory with pkg_create(1)
# from pkg/PLIST, without the ports tree, and signs it with pkg_sign(1)
# when the secret key exists. Dependencies are the installed versions of
# sqlite3, curl, libmaxminddb and python 3 (for the PeeringDB helper), as
# minimums.
set -eu
prog=${1:?usage: pkg/build.sh PROGRAM [SECRET-KEY]}
key=${2-}
version=$("$prog" -V | awk '{print $2}')
package=ntpgeo-$version.tgz
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-pkg.XXXXXXXX")
trap 'rm -rf "$work"' 0

fake=$work/fake
install -d "$fake/usr/local/sbin" "$fake/usr/local/man/man1" "$fake/etc/rc.d" "$fake/usr/local/libexec/ntpgeo"
install -c -s -m 555 "$prog" "$fake/usr/local/sbin/ntpgeo"
install -c -m 555 pkg/ntpgeo-peeringdb "$fake/usr/local/libexec/ntpgeo/ntpgeo-peeringdb"
install -c -m 555 pkg/ntpgeo-dbip "$fake/usr/local/libexec/ntpgeo/ntpgeo-dbip"
install -c -m 444 ntpgeo.1 "$fake/usr/local/man/man1/ntpgeo.1"
install -c -m 555 ntpgeo.rc "$fake/etc/rc.d/ntpgeo"

set --
for dependency in 'databases/sqlite3:sqlite3-*' 'net/curl:curl-*' 'net/libmaxminddb:libmaxminddb-*' \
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
