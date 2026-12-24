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
# Replaces the installed ntpgeo package with PACKAGE: pkg_delete, then
# pkg_add, then checks the result and runs the setup scripts, which fetch
# a reference file only when it is missing or old and keep _ntpgeo's
# crontab lines. Run as root. It refuses while ntpgeo is running and never
# stops a capture itself.
set -eu
package=${1:?usage: doas sh pkg/deploy.sh ntpgeo-VERSION.tgz}
[ "$(id -u)" = 0 ] || { echo "deploy.sh: run as root (doas)" >&2; exit 1; }
[ -f "$package" ] || { echo "deploy.sh: $package not found" >&2; exit 1; }
if pids=$(pgrep -x ntpgeo); then
	echo "deploy.sh: ntpgeo is running (pid $(echo $pids)); quit it first (q in live, or rcctl stop ntpgeo)" >&2
	exit 1
fi
version=$(basename "$package" .tgz)
version=${version#ntpgeo-}
dir=/var/db/ntpgeo
db=$dir/ntpgeo.db
before=$(stat -f %z "$db" 2>/dev/null || echo none)

# A package signed with a key in /etc/signify installs as is; an unsigned
# one only when asked for.
flags=
if ! pkg_info -f "$package" >/dev/null 2>&1; then
	[ "${NTPGEO_UNSIGNED-}" = 1 ] || {
		echo "deploy.sh: $package is unsigned or its key is not in /etc/signify; set NTPGEO_UNSIGNED=1 to install anyway" >&2
		exit 1
	}
	flags="-D unsigned"
fi

if installed=$(pkg_info -e 'ntpgeo-*' | sed -n 's/^inst://p') && [ -n "$installed" ]; then
	echo "deploy.sh: removing $installed"
	pkg_delete ntpgeo
fi
echo "deploy.sh: adding ntpgeo-$version"
pkg_add $flags "$package"

fail=0
check() { if [ "$2" = "$3" ]; then echo "  ok   $1: $2"; else echo "  FAIL $1: $2 (expected $3)"; fail=1; fi; }
check "package" "$(pkg_info -e "ntpgeo-$version" | sed -n 's/^inst://p')" "ntpgeo-$version"
check "program" "$(/usr/local/sbin/ntpgeo -V)" "ntpgeo $version"
for name in ntpgeo ntpgeoctl; do
	check "$name.fish" "$(pkg_info -E \
	    "/usr/local/share/fish/vendor_completions.d/$name.fish" 2>/dev/null |
	    sed -n '1s/^.*: //p')" "ntpgeo-$version"
done
check "_ntpgeo" "$(id -u _ntpgeo 2>/dev/null || echo missing)" 990
check "_ntpgeodb" "$(id -u _ntpgeodb 2>/dev/null || echo missing)" 991
check "$dir" "$(stat -f '%Su %Lp' "$dir")" "_ntpgeodb 700"
check "database size" "$(stat -f %z "$db" 2>/dev/null || echo none)" "$before"
[ "$fail" = 0 ] || { echo "deploy.sh: checks failed" >&2; exit 1; }
# A failed fetch does not undo the install: the script says so, and the
# daily run or the next deploy tries again.
# Networks first: the kinds by AS number read its file.
for setup in networks dbip kinds peeringdb registry; do
	setup=/usr/local/share/ntpgeo/setup-$setup.sh
	sh "$setup" || echo "deploy.sh: $(basename "$setup") failed; run it again later" >&2
done
echo "deploy.sh: ntpgeo $version installed; start it with: ntpgeo live -r 1 (as root), or rcctl start ntpgeo"
