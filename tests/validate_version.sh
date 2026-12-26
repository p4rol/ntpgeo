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
# validate_version.sh VERSION PREVIOUS_GOLDEN LABEL [DELTA_SCRIPT DELTA_FILES]
#
# Validates a release from the source tree (SRC, default the current
# directory) and keeps the evidence in RELEASES/VERSION (default
# $HOME/ntpgeo). The expected golden is the previous one with only the version
# header rewritten, plus any declared delta: DELTA_SCRIPT edits the expected
# cases, and DELTA_FILES lists every file it may change, relative to cases/.
# Then the full suite with three replays, stress, UBSan and the analyzer. In a
# Git checkout a dirty tree is refused and the commit recorded; otherwise the
# tree is recorded as a snapshot. See docs/releasing.md.
set -eu
version=$1
prev=$2
label=$3
delta_script=${4-}
delta_files=${5-}
src=${SRC:-$(pwd -P)}
dest=${RELEASES:-$HOME/ntpgeo}/$version
test ! -e "$dest"
test -f "$prev/SHA256"
(cd "$prev" && sha256 -c SHA256 >/dev/null)
oldver=$(sed -n 's/.*ntpgeo \([0-9][0-9.]*\).*/\1/p' "$prev/cases/empty/status.stdout" | head -1)
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-$version.XXXXXXXX")
cd "$src"
revision=working-snapshot
if [ -e .git ]; then
	if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
		echo "the Git tree has uncommitted changes" >&2
		exit 1
	fi
	revision=$(git rev-parse HEAD)
fi
grep -q "^#define VERSION \"$version\"" src/ntpgeo.c
make clean >/dev/null 2>&1 || :
make >"$work/build.log" 2>&1
if grep -E 'warning:|error:' "$work/build.log" >/dev/null; then
	echo "build produced warnings" >&2
	cat "$work/build.log" >&2
	exit 1
fi
test "$(./ntpgeo -V)" = "ntpgeo $version"

cp -R "$prev" "$work/expected-golden"
rm -f "$work/expected-golden/SHA256"
if [ "$oldver" != "$version" ]; then
	for f in "$work"/expected-golden/cases/*/status.stdout; do
		perl -pi -e "s/^ntpgeo \Q$oldver\E\b/ntpgeo $version/ if \$. == 1" "$f"
	done
fi
diff -r "$prev/cases" "$work/expected-golden/cases" >"$work/header-delta.diff" || :
if grep -E '^[<>]' "$work/header-delta.diff" |
    grep -vE "^[<>] ntpgeo ($oldver|$version)( |$)" >/dev/null; then
	echo "header rewrite changed more than the version header" >&2
	exit 1
fi
if [ -n "$delta_script" ]; then
	cp -R "$work/expected-golden" "$work/header-golden"
	sh "$delta_script" "$work/expected-golden/cases"
	diff -rq "$work/header-golden/cases" "$work/expected-golden/cases" |
	    sed -n -e "s|^Files $work/header-golden/cases/\([^ ]*\) and .*|\1|p" \
	    -e "s|^Binary files $work/header-golden/cases/\([^ ]*\) and .*|\1|p" |
	    sort >"$work/declared-changed.txt"
	echo "$delta_files" | tr ' ' '\n' | sed '/^$/d' | sort >"$work/declared-allowed.txt"
	if ! cmp -s "$work/declared-changed.txt" "$work/declared-allowed.txt"; then
		echo "declared delta mismatch (changed vs allowed):" >&2
		diff "$work/declared-changed.txt" "$work/declared-allowed.txt" >&2 || :
		exit 1
	fi
	diff -r "$work/header-golden/cases" "$work/expected-golden/cases" >"$work/declared-delta.diff" || :
	rm -rf "$work/header-golden"
fi
(cd "$work/expected-golden" && sha256 environment.txt artifact-identities.txt \
    cases/*/fixture.db cases/*/db.sha256 cases/*/*.stdout cases/*/*.stderr \
    cases/*/*.exit >SHA256)
diff -r "$prev/cases" "$work/expected-golden/cases" >"$work/expected-delta.diff" || :

if ! make -j4 -k test NTPGEO_CHARACTERIZATION_GOLDEN="$work/expected-golden" \
    NTPGEO_CHARACTERIZATION_OUTPUT="$work/replay-evidence" >"$work/test.log" 2>&1; then
	echo "full tests failed; see $work/test.log" >&2
	tail -40 "$work/test.log" >&2
	exit 1
fi
grep -F 'Golden baseline and three independent runs match' "$work/test.log" >/dev/null
if grep -nE '\*\*\* Error|assertion .* failed|Abort trap' "$work/test.log" >&2; then
	exit 1
fi
for step in stress ubsan analyze; do
	if ! make "test-$step" >"$work/$step.log" 2>&1; then
		echo "test-$step failed; see $work/$step.log" >&2
		tail -40 "$work/$step.log" >&2
		exit 1
	fi
done

mkdir -p "$dest"
cp ntpgeo "$dest/ntpgeo"
(cd "$dest" && sha256 ntpgeo >ntpgeo.sha256)
find . -type f \( -name '*.c' -o -name '*.h' -o -name '*.y' -o -name '*.sh' \
    -o -name '*.awk' -o -name Makefile -o -name '*.[1-9]' -o -name '*.md' \
    -o -name '*.rc' -o -name '*.yml' -o -path './pkg/*' \) \
    ! -path './obj/*' ! -path './pkg/__pycache__/*' ! -name 'parse.c' |
    sort >"$work/source.list"
tar -cf "$dest/source.tar" -I "$work/source.list"
(cd "$dest" && sha256 source.tar >source.sha256)
cp -R "$work/expected-golden" "$work/replay-evidence" "$dest/"
for f in declared-delta.diff declared-changed.txt; do
	if [ -f "$work/$f" ]; then cp "$work/$f" "$dest/"; fi
done
cp "$work/expected-delta.diff" "$work/test.log" "$work/stress.log" "$work/ubsan.log" \
    "$work/analyze.log" "$work/build.log" "$dest/"
./ntpgeo -V >"$dest/version.txt"
{
	printf 'version=%s\nlabel=%s\nsource=%s\n' "$version" "$label" "$revision"
	printf 'previous_golden=%s\n' "$prev"
	if [ -n "$delta_script" ]; then
		printf 'golden_comparison=passed\nallowed_delta=version-header-plus-declared: %s\n' "$delta_files"
	else
		printf 'golden_comparison=passed\nallowed_delta=version-header-only\n'
	fi
	printf 'full_tests=passed\nstress=passed\nubsan=passed\nanalyzer=passed\n'
	uname -sr
	cc --version | head -1
} >"$dest/BUILD.txt"
printf 'validated %s; artifacts in %s; work %s\n' "$version" "$dest" "$work"
