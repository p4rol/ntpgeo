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
# After installing the package: fetch the DB-IP lite country database now
# and on the 3rd of every month at 05:23 as _ntpgeo (never root). Run as
# root. ntpgeo reads the file at its next start. Safe to run again: a file
# less than 30 days old is not fetched again (-f fetches anyway) and the
# crontab line is replaced. deploy.sh runs it after every install.
set -eu
[ "$(id -u)" = 0 ] || { echo "setup-dbip.sh: run as root (doas)" >&2; exit 1; }
force=0
[ "${1-}" = -f ] && force=1
prefix=${NTPGEO_PREFIX:-/usr/local}
helper=$prefix/libexec/ntpgeo/ntpgeo-dbip
out=${NTPGEO_DBDIR:-/var/db}/ntpgeo-dbip/dbip-country-lite.mmdb
line="23 5 3 * * $helper -o $out"
[ -x "$helper" ] || { echo "setup-dbip.sh: $helper missing; install the ntpgeo package" >&2; exit 1; }
[ "$(stat -f %Su "$(dirname "$out")")" = _ntpgeo ] ||
    { echo "setup-dbip.sh: $(dirname "$out") is not owned by _ntpgeo" >&2; exit 1; }

if [ "$force" = 0 ] && [ -n "$(find "$out" -mtime -30 2>/dev/null)" ]; then
	echo "setup-dbip.sh: $out is less than 30 days old; not fetched (-f fetches anyway)"
else
	echo "fetching the DB-IP lite country database as _ntpgeo"
	su -s /bin/sh _ntpgeo -c "$helper -o $out"
fi

current=$(crontab -u _ntpgeo -l 2>/dev/null | grep -vF "$helper" || true)
{ [ -z "$current" ] || printf '%s\n' "$current"; printf '%s\n' "$line"; } | crontab -u _ntpgeo -
echo "crontab for _ntpgeo:"
crontab -u _ntpgeo -l
