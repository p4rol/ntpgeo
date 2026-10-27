#!/bin/sh
# One time, after installing the package: fetch the PeeringDB names now and
# every day at 04:17 as _ntpgeo (never root). Run as root. ntpgeo reads the
# file at its next start. Safe to run again: the crontab line is replaced.
set -eu
[ "$(id -u)" = 0 ] || { echo "setup-peeringdb.sh: run as root (doas)" >&2; exit 1; }
helper=/usr/local/libexec/ntpgeo/ntpgeo-peeringdb
out=/var/db/ntpgeo-peeringdb/networks.tsv
line="17 4 * * * $helper -o $out"
[ -x "$helper" ] || { echo "setup-peeringdb.sh: $helper missing; install the ntpgeo package" >&2; exit 1; }
[ "$(stat -f %Su "$(dirname "$out")")" = _ntpgeo ] ||
    { echo "setup-peeringdb.sh: $(dirname "$out") is not owned by _ntpgeo" >&2; exit 1; }

echo "fetching the PeeringDB network list as _ntpgeo"
su -s /bin/sh _ntpgeo -c "$helper -o $out"
sed -n '1,2p' "$out"
echo "$(($(wc -l <"$out") - 2)) networks in $out"

current=$(crontab -u _ntpgeo -l 2>/dev/null | grep -vF "$helper" || true)
{ [ -z "$current" ] || printf '%s\n' "$current"; printf '%s\n' "$line"; } | crontab -u _ntpgeo -
echo "crontab for _ntpgeo:"
crontab -u _ntpgeo -l
