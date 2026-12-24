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
# After installing the package: fetch the PeeringDB names now and every day
# at 04:17 as _ntpgeo (never root), and the organizations' names every day
# at 05:47 (PeeringDB answers an anonymous client about one large request
# an hour). Run as root. ntpgeo reads the file at its next start. Safe to
# run again: a file less than a day old is not fetched again (-f fetches
# anyway) and the crontab lines are replaced. deploy.sh runs it after every
# install.
set -eu
[ "$(id -u)" = 0 ] || { echo "setup-peeringdb.sh: run as root (doas)" >&2; exit 1; }
force=0
[ "${1-}" = -f ] && force=1
prefix=${NTPGEO_PREFIX:-/usr/local}
helper=$prefix/libexec/ntpgeo/ntpgeo-peeringdb
out=${NTPGEO_DBDIR:-/var/db}/ntpgeo-peeringdb/networks.tsv
line="17 4 * * * $helper -o $out"
orgs="47 5 * * * $helper --organizations -o $out"
[ -x "$helper" ] || { echo "setup-peeringdb.sh: $helper missing; install the ntpgeo package" >&2; exit 1; }
[ "$(stat -f %Su "$(dirname "$out")")" = _ntpgeo ] ||
    { echo "setup-peeringdb.sh: $(dirname "$out") is not owned by _ntpgeo" >&2; exit 1; }

if [ "$force" = 0 ] && [ -n "$(find "$out" -mtime -1 2>/dev/null)" ]; then
	echo "setup-peeringdb.sh: $out is less than a day old; not fetched (-f fetches anyway)"
else
	echo "fetching the PeeringDB network list as _ntpgeo"
	su -s /bin/sh _ntpgeo -c "$helper -o $out"
	sed -n '1,2p' "$out"
	echo "$(($(wc -l <"$out") - 2)) networks in $out; organization names at 05:47"
fi

current=$(crontab -u _ntpgeo -l 2>/dev/null | grep -vF "$helper" || true)
{ [ -z "$current" ] || printf '%s\n' "$current"; printf '%s\n' "$line" "$orgs"; } | crontab -u _ntpgeo -
echo "crontab for _ntpgeo:"
crontab -u _ntpgeo -l
