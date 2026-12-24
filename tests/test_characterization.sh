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
# Run from the source root. --record is an explicit baseline operation, never
# performed by --compare. Keep separate versioned goldens across migrations.
# CC/CFLAGS/CPPFLAGS/LDADD must describe the build used for BOTH executables.
set -eu
umask 077

if [ "$#" -ne 4 ]; then
	printf 'usage: %s --record|--compare GOLDEN_DIR CLI FIXTURE\n' "$0" >&2
	exit 2
fi
mode=$1
golden=$2
case $mode in --record|--compare) ;; *) exit 2 ;; esac
case $golden in /*) ;; *) echo 'GOLDEN_DIR must be absolute' >&2; exit 2 ;; esac
CC=${CC:-cc}
: "${CFLAGS?export the exact build CFLAGS}" "${CPPFLAGS?export the exact build CPPFLAGS}" "${LDADD?export the exact build LDADD}"
for tool in "$CC" cmp diff sha256 mktemp mkdir cp rm uname pkg_info grep; do
	command -v "$tool" >/dev/null 2>&1 || { printf 'missing required tool: %s\n' "$tool" >&2; exit 2; }
done
case $3 in /*) prog=$3 ;; *) prog=$PWD/$3 ;; esac
case $4 in /*) fixture=$4 ;; *) fixture=$PWD/$4 ;; esac
test -x "$prog"
test -x "$fixture"
if [ "$mode" = --record ]; then
	test ! -e "$golden"
	test ! -L "$golden"
	test -d "${golden%/*}"
else
	test -f "$golden/SHA256"
	(cd "$golden" && sha256 -c SHA256) >/dev/null
fi
if [ -n "${NTPGEO_CHARACTERIZATION_OUTPUT:-}" ]; then
	case $NTPGEO_CHARACTERIZATION_OUTPUT in /*) ;; *) echo 'OUTPUT must be absolute' >&2; exit 2 ;; esac
	test ! -e "$NTPGEO_CHARACTERIZATION_OUTPUT"
	test ! -L "$NTPGEO_CHARACTERIZATION_OUTPUT"
	test -d "${NTPGEO_CHARACTERIZATION_OUTPUT%/*}"
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-characterization.XXXXXXXX")
finish()
{
	status=$?
	trap - 0
	# Hash every artifact already produced, including partial failure captures.
	if ! (cd "$work" && for item in environment.txt artifact-identities.txt run*/*/fixture.db run*/*/db.sha256 \
	    run*/*/*.stdout run*/*/*.stderr run*/*/*.exit; do
		if [ -f "$item" ]; then sha256 "$item"; fi
	done) >"$work/SHA256"; then status=1; fi
	if [ -n "${NTPGEO_CHARACTERIZATION_OUTPUT:-}" ] && [ ! -e "$NTPGEO_CHARACTERIZATION_OUTPUT" ] &&
	    [ -d "${NTPGEO_CHARACTERIZATION_OUTPUT%/*}" ]; then
		if cp -R "$work" "$NTPGEO_CHARACTERIZATION_OUTPUT"; then
			printf 'Durable characterization evidence: %s\n' "$NTPGEO_CHARACTERIZATION_OUTPUT" >&2
		else
			status=1
		fi
	fi
	if [ "$status" -ne 0 ] || [ -n "${NTPGEO_CHARACTERIZATION_OUTPUT:-}" ]; then
		printf 'Characterization artifacts retained: %s\n' "$work" >&2
	else
		rm -rf "$work"
	fi
	exit "$status"
}
trap finish 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# No output rewriting: the same relative database path and fixed fixture times
# make status, ctime(), SQLite errors, and source windows comparable as bytes.
TZ=UTC
LC_ALL=C
NO_COLOR=1
TERM=dumb
export TZ LC_ALL NO_COLOR TERM
unset NTPGEO_SOURCE_LIMIT
{
	printf 'CC=%s\nCFLAGS=%s\nCPPFLAGS=%s\nLDADD=%s\nTZ=%s\nLC_ALL=%s\n' "$CC" "$CFLAGS" "$CPPFLAGS" "$LDADD" "$TZ" "$LC_ALL"
	uname -sr
	"$CC" --version
	# Only the packages ntpgeo builds against; other tools come and go.
	pkg_info -a | grep -E '^(curl|libmaxminddb|sqlite3)-'
} >"$work/environment.txt"
test -s "$work/environment.txt"
{
	sha256 "$prog" "$fixture"
	"$fixture" --exec "$prog" -V
} >"$work/artifact-identities.txt"

capture()
{
	label=$1
	expected=$2
	shift 2
	if "$fixture" --exec "$@" >"$label.stdout" 2>"$label.stderr"; then
		status=0
	else
		status=$?
	fi
	printf '%s\n' "$status" >"$label.exit"
	if [ "$status" -ne "$expected" ]; then
		printf '%s: expected exit %s, got %s (%s)\n' "$label" "$expected" "$status" "$PWD" >&2
		exit 1
	fi
}

compare_cases()
{
	left=$1
	right=$2
	for scenario in $scenarios; do
		for item in fixture.db db.sha256 fixture.stdout fixture.stderr fixture.exit \
		    status.stdout status.stderr status.exit top.stdout top.stderr top.exit \
		    countries.stdout countries.stderr countries.exit country.stdout country.stderr country.exit \
		    rate.stdout rate.stderr rate.exit stats.stdout stats.stderr stats.exit \
		    stats-filter.stdout stats-filter.stderr stats-filter.exit; do
			if ! cmp -s "$left/$scenario/$item" "$right/$scenario/$item"; then
				printf 'characterization mismatch: %s/%s\n' "$scenario" "$item" >&2
				if [ "$item" != fixture.db ]; then
					diff -u "$left/$scenario/$item" "$right/$scenario/$item" >&2 || :
				fi
				return 1
			fi
		done
	done
}

scenarios='empty legacy legacy-migrated schema-v2 malformed partial failed-write failed-commit cancelled concurrent'
for run in 1 2 3; do
	mkdir "$work/run$run"
	for scenario in $scenarios; do
		mkdir "$work/run$run/$scenario"
		(
			cd "$work/run$run/$scenario"
			capture fixture 0 "$fixture" "$scenario"
			test -s fixture.db
			test -s fixture.stdout
			sha256 -q fixture.db >db.sha256
			status_exit=0
			case $scenario in legacy|malformed) status_exit=1 ;; esac
			capture status "$status_exit" "$prog" status -D fixture.db
			capture top 0 "$prog" top -s 1 -l 5 -D fixture.db
			capture countries 0 "$prog" countries -D fixture.db
			capture country 0 "$prog" country -D fixture.db US
			capture rate 0 "$prog" rate -s 1 -D fixture.db
			capture stats 0 "$prog" stats 5m -D fixture.db
			capture stats-filter 0 "$prog" stats 1h -D fixture.db -c US -A 100 -4
			# Reports must never migrate or mutate their source database.
			sha256 -q fixture.db >db.after
			cmp db.sha256 db.after
			rm db.after
			grep -F 'Poll intervals: N/A' stats-filter.stdout >/dev/null
			case $scenario in
			partial)
				grep -F 'complete=2 partial/overlap=2 missing=1' stats.stdout >/dev/null ;;
			esac
		)
	done
	if [ "$run" -ne 1 ]; then compare_cases "$work/run1" "$work/run$run"; fi
done

if [ "$mode" = --record ]; then
	mkdir "$golden"
	cp "$work/environment.txt" "$work/artifact-identities.txt" "$golden/"
	cp -R "$work/run1" "$golden/cases"
	(cd "$golden" && sha256 environment.txt artifact-identities.txt cases/*/fixture.db cases/*/db.sha256 \
	    cases/*/*.stdout cases/*/*.stderr cases/*/*.exit >SHA256)
	printf 'Recorded three-run golden baseline: %s\n' "$golden"
else
	cmp "$golden/environment.txt" "$work/environment.txt"
	compare_cases "$golden/cases" "$work/run1"
	printf 'Golden baseline and three independent runs match: %s\n' "$golden"
fi
