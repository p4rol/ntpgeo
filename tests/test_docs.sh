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
# The developer documents must match the code: files they name exist, links
# work, every module is on the map, and the schema version, pledge promises,
# process count, page numbers and helpers are the program's. The man pages
# have tests/test_man.sh. Words for things that are gone stay out.
set -eu
docs="README.md docs/*.md"
fail=0
problem() { printf 'documentation check failed: %s\n' "$*" >&2; fail=1; }

# Named files exist.
for name in $(grep -ohE '`[A-Za-z0-9_./-]+\.(c|h|sh|py|md|y)`' $docs | tr -d '`' | sort -u); do
	[ -e "$name" ] || [ -e "src/$name" ] || [ -e "tests/$name" ] ||
	    [ -e "pkg/$name" ] || [ -e "docs/$name" ] || problem "$name is named but does not exist"
done

# Links resolve, from the document that holds them.
for file in $docs; do
	for link in $(grep -oE '\]\([^)#]+' "$file" | sed 's/^](//' | grep -v '^https\{0,1\}:' || true); do
		[ -e "$(dirname "$file")/$link" ] || problem "$file links to $link"
	done
done

# Every program module is in the module map.
for path in src/*.c; do
	file=${path#src/}
	grep -qF "\`$file\`" docs/architecture.md || problem "$file is not in architecture.md"
done

# The schema version.
schema=$(sed -n 's/.*VALUES(1,\([0-9]*\)).*/\1/p' src/database.c)
[ -n "$schema" ] || problem "no schema version in src/database.c"
grep -q "It is currently $schema\." docs/releasing.md ||
    problem "releasing.md does not give schema $schema"

# Every pledge string in the code, in the document about them.
for promises in $(grep -ohE '"stdio[a-z ]*"' src/sandbox.c src/capture_child.c src/attach.c src/ntpgeoctl.c |
    tr -d '"' | tr ' ' '_' | sort -u); do
	words=$(printf '%s' "$promises" | tr '_' ' ')
	grep -qF "\`$words\`" docs/security.md ||
	    problem "security.md does not list pledge \"$words\""
done

# One process for each fork, and the one that forks.
processes=$(($(cat src/*.c | grep -c '= fork()') + 1))
case $processes in
3) word=three ;;
*) word=$processes; problem "$processes processes: update this test and the documents" ;;
esac
grep -q "All $word processes" ntpgeo.8 || problem "ntpgeo.8 does not say $word processes"
grep -q "runs as $word processes" docs/security.md ||
    problem "security.md does not say $word processes"

# Page numbers: the enum's order, by the names on the tabs.
pages=$(awk '/UI_PAGE_COUNTRY = 1/ { on = 1; n = 0 }
    on && /UI_PAGE_COUNT =/ { exit }
    on { n++; sub(/^[ \t]*UI_PAGE_/, ""); sub(/[, =].*/, ""); print n, $0 }' src/ui_context.h)
[ -n "$pages" ] || problem "no pages read from src/ui_context.h"
for named in $(grep -ohE 'Page [0-9] \([A-Z][a-z]+\)' $docs | sed 's/Page \([0-9]\) (\(.*\))/\1:\2/' | sort -u); do
	number=${named%%:*}
	name=$(printf '%s' "${named#*:}" | tr 'a-z' 'A-Z')
	printf '%s\n' "$pages" | grep -qx "$number $name" ||
	    problem "documents say page $number is ${named#*:}"
done

# Other ways of naming a page: "6 Health" (tabs, headings) and "the Health
# page (6)". "The Protocol page (4)" passed the check above unseen (3.87.0).
# No \b with grep -o: OpenBSD's ignores it there.
for named in $(grep -ohE '(^|[^0-9A-Za-z])[1-9] (Country|Networks|Sources|Kinds|Protocol|Health)([^a-z]|$)' $docs |
    sed -E 's/^[^1-9]*([1-9]) ([A-Za-z]+).*/\1:\2/' | sort -u) $(grep -ohE '(Country|Networks|Sources|Kinds|Protocol|Health) page \([0-9]\)' $docs |
    sed 's/\(.*\) page (\([0-9]\))/\2:\1/' | sort -u); do
	number=${named%%:*}
	name=$(printf '%s' "${named#*:}" | tr 'a-z' 'A-Z')
	printf '%s\n' "$pages" | grep -qx "$number $name" ||
	    problem "documents say page $number is ${named#*:}"
done

# A full batch is a full message from the capture process.
batch=$(sed -n 's/^#define CAPTURE_BATCH \([0-9]*\).*/\1/p' src/capture_schedule.h)
grep -q "messages of at most $batch" docs/measurement.md ||
    problem "measurement.md does not give the batch size $batch"

# Every make target the documents name exists.
for target in $(grep -ohE 'make (test|bench)-[a-z0-9-]+' $docs | sed 's/^make //' | sort -u); do
	grep -qE "^$target:" Makefile || problem "make $target is named but does not exist"
done

# make test-quick, which the README recommends, runs: every target it needs
# exists. It named test-asn-fetch from 3.52.0, when that test went, to 3.87.0.
for target in $(sed -n 's/^QUICK_TESTS=//p' Makefile); do
	grep -qE "^$target:" Makefile || problem "test-quick needs $target, which does not exist"
done

# The capture process's failure: the row names what proves it.
grep -F '| Capture process dies |' docs/security.md | grep -qF 'make test-ui-integration' ||
    problem "security.md's capture failure row names no test"

# Every helper, in its document and in the package's description.
for helper in pkg/ntpgeo-*; do
	for document in reference-data releasing; do
		grep -qF "$(basename "$helper")" "docs/$document.md" ||
		    problem "$(basename "$helper") is not in $document.md"
	done
done

# Every host a helper fetches from.
for host in $(grep -ohE 'https://[a-z0-9-]+(\.[a-z0-9-]+)+' pkg/ntpgeo-* | sort -u); do
	grep -qF "$host" docs/reference-data.md || problem "$host is not in reference-data.md"
done

# The credit DB-IP's licence asks for; Spamhaus asks for none, and has a notice.
credit="IP geolocation by DB-IP"
tr -s ' \n' ' ' <pkg/ntpgeo-dbip | grep -qF "$credit" ||
    problem "no helper gives \"$credit\""
grep -qF "$credit" docs/reference-data.md || problem "\"$credit\" is not in reference-data.md"
grep -qF "The Spamhaus Project SLU" ntpgeo.8 || problem "the man page has no notice for DROP"
grep -qF "The Spamhaus Project SLU" docs/reference-data.md ||
    problem "reference-data.md has no notice for DROP"

# UK spelling, but for names that cannot change.
if grep -nE 'rganiz|ecogniz|ynchroniz|ehavior' $docs ntpgeo.8 ntpgeo.fish \
    ntpgeoctl.fish |
    grep -vE 'organizations\.tsv|--organizations|peeringdb-organizations' >&2; then
	problem "the documents use an American spelling"
fi

# Things that are gone.
if grep -nE 'lock map|thread-safety|asn_fetch|libcurl|Three threads|analysis worker|writer thread|on a thread|ip2asn\.lock|pthread|mutex|Phase [0-9]|\bworkers?\b|M3/src|active5|Packets 5m|Drops since start|process lifetime|insertion-only|512-packet' $docs >&2; then
	problem "the documents describe something that is gone"
fi
if grep -nE 'worker thread|[Cc]apture thread|any thread|under (the )?lock|take[s]? the lock|Phase [0-9]' src/*.c src/*.h >&2; then
	problem "comments describe something that is gone"
fi

# The README's install steps name every setup script the package installs:
# until 3.89.0 they left out setup-networks.sh.
for script in pkg/setup-*.sh; do
	grep -qF "doas sh $(basename "$script")" README.md ||
	    problem "README.md does not run $(basename "$script")"
done

# Retired words (docs/writing.md) stay out of what operators read: the code's
# string literals, the descriptions of the fish completions, the man pages
# and the README. Comments, identifiers and the developer documents may keep
# them.
retired=$(awk '/^## Retired words/ { on = 1; next } /^## / { on = 0 }
    on && /^\| `/ { sub(/^\| `/, ""); sub(/`.*/, ""); print }' docs/writing.md)
[ "$(printf '%s\n' "$retired" | grep -c .)" -ge 10 ] ||
    problem "retired words not read from writing.md: $retired"
readable="README.md ntpgeo.8 ntpgeoctl.8 ntpgeo.conf.5"
set --
while IFS= read -r retired_word; do
	[ -n "$retired_word" ] && set -- "$@" -e "$retired_word"
done <<EOF
$retired
EOF
# shellcheck disable=SC2086
found=$( { grep -noE '"([^"\\]|\\.)*"' src/*.c src/*.h;
    grep -HnoE -e "-d '[^']*'" -e '-d "[^"]*"' ntpgeo.fish ntpgeoctl.fish;
    grep -n '' $readable; } |
    grep -iF "$@" || true)
[ -z "$found" ] || problem "retired words (docs/writing.md): $found"

# The limits writing.md gives are the limits the checks use.
for pair in 20:tests/test_man.sh 25:tests/test_man.sh 25:tests/test_help.sh \
    25:tests/test_cli.sh; do
	grep -qF "limit=${pair%%:*} " "${pair#*:}" ||
	    problem "${pair#*:} does not check the limit of ${pair%%:*} words"
	grep -qF "at most ${pair%%:*} words" docs/writing.md ||
	    problem "writing.md does not give the limit of ${pair%%:*} words"
done

[ "$fail" = 0 ] || exit 1
echo "documentation checks passed: files, links, modules, schema $schema, promises, $word processes, pages, helpers, sources, credits, retired words, writing limits"
