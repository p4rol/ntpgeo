#!/bin/sh
# tests/mutate.sh finds every mutant in a sample, and none in comments,
# strings, characters, preprocessor lines, declarations' sizes or hex.
set -eu
expected=$(mktemp "${TMPDIR:-/tmp}/ntpgeo-mutate-test.XXXXXXXX")
trap 'rm -f "$expected"' 0
cat >"$expected" <<'EOF'
tests/fixtures/mutate.c:11: < to <=
	if (a <= b && s != NULL)
tests/fixtures/mutate.c:11: && to ||
	if (a < b || s != NULL)
tests/fixtures/mutate.c:11: != to ==
	if (a < b && s == NULL)
tests/fixtures/mutate.c:12: return a to 0
	return 0;
tests/fixtures/mutate.c:13: >= to >
	if (a > 0x10 || b <= 2)
tests/fixtures/mutate.c:13: || to &&
	if (a >= 0x10 && b <= 2)
tests/fixtures/mutate.c:13: <= to <
	if (a >= 0x10 || b < 2)
tests/fixtures/mutate.c:13: 2 to 3
	if (a >= 0x10 || b <= 3)
tests/fixtures/mutate.c:14: statement left out
	(void)0;
tests/fixtures/mutate.c:15: 1 to 2
	a = b + 2;
tests/fixtures/mutate.c:15: statement left out
	(void)0;
tests/fixtures/mutate.c:16: 0 to 1
	p->next = 1; // b > a
tests/fixtures/mutate.c:17: return 0 to 1
	return 1;
EOF
if ! sh tests/mutate.sh -l tests/fixtures/mutate.c | cmp -s - "$expected"; then
	echo "mutate test failed: the sample's mutants differ:" >&2
	sh tests/mutate.sh -l tests/fixtures/mutate.c | diff "$expected" - >&2 || true
	exit 1
fi
echo "mutate tests passed: comparisons, && and ||, numbers, returns, statements; comments, strings, characters, declarations and hex left alone"
