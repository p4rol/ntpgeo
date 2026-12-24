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
# Every view longer than an 80x24 screen scrolls with the arrow and page
# keys, and Up/Page Up come back. Usage: test_ui_scroll.sh BENCH_UI
set -eu
bench=${1:?usage: test_ui_scroll.sh BENCH_UI}
export TZ=UTC NTPGEO_UI_VERSION=sample
tmp=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-scroll.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
checked=0

# page, keys that open the view, name
while read -r page keys name; do
	[ "$keys" = - ] && keys=
	"$bench" --preview "$page" 80 24 --keys "$keys" >"$tmp/top"
	"$bench" --preview "$page" 80 24 --keys "$keys<pgdn>" >"$tmp/down"
	"$bench" --preview "$page" 80 24 --keys "$keys<down>" >"$tmp/line"
	"$bench" --preview "$page" 80 24 --keys "$keys<pgdn><pgup>" >"$tmp/back"
	if cmp -s "$tmp/top" "$tmp/down" || cmp -s "$tmp/top" "$tmp/line"; then
		echo "scroll: $name (page $page) does not move with Down/Page Down" >&2
		exit 1
	fi
	if ! cmp -s "$tmp/top" "$tmp/back"; then
		echo "scroll: $name (page $page) does not return with Page Up" >&2
		diff "$tmp/top" "$tmp/back" >&2 || :
		exit 1
	fi
	checked=$((checked + 1))
done <<'EOF'
1 - country
1 v country-versions
1 vv country-validation
2 - networks
2 v network-versions
2 vv network-validation
2 d network-detail
3 - sources
5 - protocol
5 d protocol-detail
6 d health-detail
EOF
echo "scroll checks passed: $checked views move and return"
