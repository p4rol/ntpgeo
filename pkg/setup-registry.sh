#!/bin/sh
# One time, after installing the package: fetch where each address block is
# registered (the five regional registries' delegation files) now and daily
# at 06:13 as _ntpgeo (never root). Run as root. ntpgeo reads the file at
# its next start. Safe to run again: the crontab line is replaced.
set -eu
[ "$(id -u)" = 0 ] || { echo "setup-registry.sh: run as root (doas)" >&2; exit 1; }
helper=/usr/local/libexec/ntpgeo/ntpgeo-registry
out=/var/db/ntpgeo-registry/registry.tsv
line="13 6 * * * $helper -o $out"
[ -x "$helper" ] || { echo "setup-registry.sh: $helper missing; install the ntpgeo package" >&2; exit 1; }
[ "$(stat -f %Su "$(dirname "$out")")" = _ntpgeo ] ||
    { echo "setup-registry.sh: $(dirname "$out") is not owned by _ntpgeo" >&2; exit 1; }

echo "fetching the registries' delegation files as _ntpgeo"
su -s /bin/sh _ntpgeo -c "$helper -o $out"
sed -n '1,2p' "$out"

current=$(crontab -u _ntpgeo -l 2>/dev/null | grep -vF "$helper" || true)
{ [ -z "$current" ] || printf '%s\n' "$current"; printf '%s\n' "$line"; } | crontab -u _ntpgeo -
echo "crontab for _ntpgeo:"
crontab -u _ntpgeo -l
