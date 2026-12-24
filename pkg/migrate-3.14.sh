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
# One time, from 3.13.0 or earlier to 3.14.0: give /var/db/ntpgeo to
# _ntpgeodb with owner-only modes, and copy the ASN file to its new place.
# Run as root after the package is installed and while ntpgeo is stopped.
set -eu
[ "$(id -u)" = 0 ] || { echo "migrate-3.14.sh: run as root (doas)" >&2; exit 1; }
if pids=$(pgrep -x ntpgeo); then
	echo "migrate-3.14.sh: ntpgeo is running (pid $(echo $pids)); quit it first" >&2
	exit 1
fi
id _ntpgeodb >/dev/null 2>&1 || { echo "migrate-3.14.sh: user _ntpgeodb missing; install the package first" >&2; exit 1; }
dir=/var/db/ntpgeo
old=/var/db/GeoIP/ip2asn-combined.tsv
new=$dir/ip2asn-combined.tsv
[ -d "$dir" ] || install -d -o _ntpgeodb -g _ntpgeodb -m 700 "$dir"
echo "before:"; ls -ld "$dir"; ls -l "$dir"
if [ -f "$old" ] && [ ! -f "$new" ]; then
	cp -p "$old" "$new"   # keeps its date, so the daily refresh stays on schedule
	echo "copied $old to $new (the old file is left in place)"
fi
chown -R _ntpgeodb:_ntpgeodb "$dir"
chmod 700 "$dir"
find "$dir" -type f -exec chmod 600 {} +
echo "after:"; ls -ld "$dir"; ls -l "$dir"
