#!/bin/sh
# Prints the lock map from the clang thread-safety annotations: which state
# each module guards with state_lock and which of its functions require it.
# docs/design.md embeds this output between markers; test-lock-map fails when
# they differ, so the documented map cannot drift from the code.
set -eu
# One declaration per line, comments removed.
statements()
{
	perl -0pe 's{/\*.*?\*/}{}gs; s/\s+/ /g; s/;/;\n/g' "$1"
}
list()
{
	sort -u | tr '\n' ' ' | sed 's/ $//; s/ /, /g'
}
printf '| Module | Guarded by `state_lock` | Functions that require it |\n|---|---|---|\n'
for h in $(grep -l 'state_lock)' *.h | grep -v '^thread_safety.h$' | sort); do
	fields=$(statements "$h" | grep 'GUARDED_BY(state_lock)' |
	    sed -E 's/(\[[^]]*\])* GUARDED_BY\(state_lock\).*//; s/.*[ *]//' | list)
	funcs=$(statements "$h" | grep 'REQUIRES(state_lock)' |
	    sed -E 's/\(.*//; s/.*[ *]//' | list)
	[ -n "$fields$funcs" ] || continue
	printf '| `%s` | %s | %s |\n' "$h" "${fields:--}" "${funcs:--}"
done
