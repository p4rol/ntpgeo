#!/bin/sh
set -eu

count=0
for header in "$@"; do
	# Each contract is the first project include and must tolerate reinclusion.
	printf '#include "%s"\n#include "%s"\n' "$header" "$header" |
	    ${CC:-cc} ${CPPFLAGS:-} ${CFLAGS:-} -Werror -I. -x c -fsyntax-only -
	count=$((count + 1))
done
[ "$count" -gt 0 ]
printf 'standalone header tests passed: %s contracts\n' "$count"
