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

set -eu

rounds=${NTPGEO_LIFECYCLE_ROUNDS-25}
case "$rounds" in
''|*[!0-9]*|0) printf '%s\n' 'NTPGEO_LIFECYCLE_ROUNDS must be a positive integer' >&2; exit 2;;
esac
tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-lifecycle.XXXXXXXX")
finish()
{
	status=$?
	trap - 0
	if [ "$status" -eq 0 ]; then
		rm -rf "$tmpdir"
	else
		printf 'Lifecycle validation failed; logs retained in %s\n' "$tmpdir" >&2
	fi
	exit "$status"
}
trap finish 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

: >"$tmpdir/lifecycle.log"
i=0
while [ "$i" -lt "$rounds" ]; do
	./tests/test_snapshot_store >>"$tmpdir/lifecycle.log" 2>&1
	./tests/test_ui_pages >>"$tmpdir/lifecycle.log" 2>&1
	./tests/test_ui_output >>"$tmpdir/lifecycle.log" 2>&1
	./tests/test_db_writer_context >>"$tmpdir/lifecycle.log" 2>&1
	i=$((i + 1))
done
printf 'lifecycle rounds=%s passed\n' "$rounds"
