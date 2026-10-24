#!/bin/sh
set -eu

# Build and verify a release in a disposable archive. This script never writes
# to a production database or installs an artifact.
root=$(pwd)
stage=${NTPGEO_RELEASE_STAGE-"$root/.release-stage"}
archive=${NTPGEO_RELEASE_ARCHIVE-"$stage/source.tar"}
previous=${NTPGEO_PREVIOUS_BINARY-}
case "$stage" in /*) ;; *) stage="$root/$stage" ;; esac
case "$archive" in /*) ;; *) archive="$root/$archive" ;; esac
if [ -n "$previous" ]; then
	case "$previous" in /*) ;; *) previous="$root/$previous" ;; esac
fi
tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-release.XXXXXXXX")
finish()
{
	status=$?
	trap - 0
	if [ "$status" -ne 0 ]; then
		printf 'release verification failed; workspace retained in %s\n' "$tmpdir" >&2
	else
		rm -rf "$tmpdir"
	fi
	exit "$status"
}
trap finish 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if ! git diff --quiet || ! git diff --cached --quiet; then
	printf '%s\n' 'release verification requires a clean tracked worktree; commit intended changes first' >&2
	exit 2
fi
mkdir -p "$stage"
git archive --format=tar --output="$archive" HEAD
mkdir "$tmpdir/source"
tar -xf "$archive" -C "$tmpdir/source"
cd "$tmpdir/source"
make clean
make test
make test-stress
sha256 ntpgeo >"$stage/ntpgeo.sha256"
sha256 -c "$stage/ntpgeo.sha256"
version=$(./ntpgeo -V)
cp ntpgeo "$stage/ntpgeo"
cp Makefile README.md ntpgeo.1 "$stage/"
if [ -n "$previous" ]; then
	[ -f "$previous" ]
	cp "$previous" "$stage/ntpgeo.previous"
	sha256 "$stage/ntpgeo.previous" >"$stage/ntpgeo.previous.sha256"
	mkdir "$tmpdir/rollback"
	cp "$stage/ntpgeo.previous" "$tmpdir/rollback/ntpgeo"
	cmp "$stage/ntpgeo.previous" "$tmpdir/rollback/ntpgeo"
	printf '%s\n' 'rollback artifact identity verified' >"$stage/rollback.txt"
fi
printf 'release verified: %s\n' "$version"
