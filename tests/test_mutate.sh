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
# tests/mutate.sh finds every mutant in a sample, and none in comments,
# strings, characters, preprocessor lines, declarations' sizes or hex.
set -eu
expected=$(mktemp "${TMPDIR:-/tmp}/ntpgeo-mutate-test.XXXXXXXX")
trap 'rm -f "$expected"' 0
cat >"$expected" <<'EOF'
tests/fixtures/mutate.c:26: < to <=
	if (a <= b && s != NULL)
tests/fixtures/mutate.c:26: && to ||
	if (a < b || s != NULL)
tests/fixtures/mutate.c:26: != to ==
	if (a < b && s == NULL)
tests/fixtures/mutate.c:27: return a to 0
	return 0;
tests/fixtures/mutate.c:28: >= to >
	if (a > 0x10 || b <= 2)
tests/fixtures/mutate.c:28: || to &&
	if (a >= 0x10 && b <= 2)
tests/fixtures/mutate.c:28: <= to <
	if (a >= 0x10 || b < 2)
tests/fixtures/mutate.c:28: 2 to 3
	if (a >= 0x10 || b <= 3)
tests/fixtures/mutate.c:29: statement left out
	(void)0;
tests/fixtures/mutate.c:30: 1 to 2
	a = b + 2;
tests/fixtures/mutate.c:30: statement left out
	(void)0;
tests/fixtures/mutate.c:31: 0 to 1
	p->next = 1; // b > a
tests/fixtures/mutate.c:32: return 0 to 1
	return 1;
EOF
if ! sh tests/mutate.sh -l tests/fixtures/mutate.c | cmp -s - "$expected"; then
	echo "mutate test failed: the sample's mutants differ:" >&2
	sh tests/mutate.sh -l tests/fixtures/mutate.c | diff "$expected" - >&2 || true
	exit 1
fi
echo "mutate tests passed: comparisons, && and ||, numbers, returns, statements; comments, strings, characters, declarations and hex left alone"
