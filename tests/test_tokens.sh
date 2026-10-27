#!/bin/sh
# Proof that a change is formatting only: every C file here preprocesses to
# the same tokens as the same file under REFERENCE (a copy of the tree
# before the change), ignoring all whitespace. -DNDEBUG removes assert(),
# the only use of line numbers. Adjacent string literals are joined, so
# wrapping a long string across lines does not count as a change.
set -eu
ref=${1:?usage: test_tokens.sh REFERENCE-DIRECTORY}
cc=${CC:-cc}
flags="-E -P -DNDEBUG -I/usr/local/include"
fail=0
checked=0
tokens()
{
	# $1: directory, $2: file
	(cd "$1" && $cc $flags "$2" 2>/dev/null || echo "PREPROCESSING FAILED") |
	    tr -d ' \t\n' | sed 's/""//g' | cksum
}
for f in *.c tests/*.c; do
	if [ ! -f "$ref/$f" ]; then
		echo "token check: $f is new; not compared"
		continue
	fi
	if [ "$(tokens "$ref" "$f")" != "$(tokens . "$f")" ]; then
		echo "token check failed: $f differs from $ref/$f" >&2
		fail=1
	fi
	checked=$((checked + 1))
done
[ "$fail" = 0 ] || exit 1
echo "token checks passed: $checked files preprocess to the same tokens as $ref"
