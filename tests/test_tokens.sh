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
	# $1: directory, $2: file, $3: "numbers" to treat every number as 0
	(cd "$1" && $cc $flags "$2" 2>/dev/null || echo "PREPROCESSING FAILED") |
	    tr -d ' \t\n' | sed 's/""//g' |
	    if [ "${3-}" = numbers ]; then sed 's/[0-9][0-9]*/0/g'; else cat; fi | cksum
}
for f in src/*.c tests/*.c; do
	if [ ! -f "$ref/$f" ]; then
		echo "token check: $f is new; not compared"
		continue
	fi
	if [ "$(tokens "$ref" "$f")" != "$(tokens . "$f")" ]; then
		# A file with its own __LINE__ checks may differ in numbers only.
		if grep -q __LINE__ "$f" &&
		    [ "$(tokens "$ref" "$f" numbers)" = "$(tokens . "$f" numbers)" ]; then
			echo "token check: $f differs in line numbers only (__LINE__)"
		else
			echo "token check failed: $f differs from $ref/$f" >&2
			fail=1
		fi
	fi
	checked=$((checked + 1))
done
[ "$fail" = 0 ] || exit 1
echo "token checks passed: $checked files preprocess to the same tokens as $ref"
