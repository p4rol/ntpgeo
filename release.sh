#!/bin/sh
set -eu
umask 077

# Verification only: install and database paths are always inside our mktemp.
# Run from the source root. Archive mode deliberately makes no Git-clean claim.
root=$(pwd -P)
stage=${NTPGEO_RELEASE_STAGE:-"$root/.release-stage"}
archive=${NTPGEO_RELEASE_SOURCE_ARCHIVE-}
expected=${NTPGEO_RELEASE_SOURCE_SHA256-}
previous=${NTPGEO_PREVIOUS_BINARY-}
case $stage in /*) ;; *) stage="$root/$stage" ;; esac
case $archive in ''|/*) ;; *) archive="$root/$archive" ;; esac
case $previous in ''|/*) ;; *) previous="$root/$previous" ;; esac
case ${TMPDIR:-/tmp} in /*) scratch=${TMPDIR:-/tmp} ;; *) scratch="$root/$TMPDIR" ;; esac
work=$(mktemp -d "$scratch/ntpgeo-release.XXXXXXXX")
mkdir "$work/logs"
step=preflight
lock=
pending=
finish()
{
	status=$?
	trap - 0
	if [ -n "$lock" ]; then rmdir "$lock" || status=1; fi
	if [ "$status" -ne 0 ] && [ -n "$pending" ] && [ -f "$pending/COMPLETE" ]; then
		mv "$pending/COMPLETE" "$pending/INCOMPLETE" || :
	fi
	printf 'exit=%s\nstep=%s\nworkspace=%s\nstage=%s\npending=%s\n' \
	    "$status" "$step" "$work" "$stage" "$pending" >"$work/result.txt"
	if [ "$status" -ne 0 ]; then
		printf 'release verification failed at %s; evidence retained: %s\n' "$step" "$work" >&2
		if [ -n "$pending" ]; then printf 'partial stage retained: %s\n' "$pending" >&2; fi
	else
		rm -rf "$work"
	fi
	exit "$status"
}
trap finish 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
fail()
{
	printf '%s\n' "$*" >&2
	printf '%s\n' "$*" >>"$work/error.txt"
	exit 2
}
run()
{
	step=$1
	shift
	printf '%s\n' "$@" >"$work/logs/$step.command"
	if "$@" >"$work/logs/$step.stdout" 2>"$work/logs/$step.stderr"; then
		code=0
	else
		code=$?
	fi
	printf '%s\n' "$code" >"$work/logs/$step.exit"
	if [ "$code" -ne 0 ]; then
		printf '%s failed (exit %s); see %s/logs\n' "$step" "$code" "$work" >&2
		exit "$code"
	fi
}
elf()
{
	[ -f "$1" ] && [ ! -L "$1" ] && [ -x "$1" ] || fail "not a regular executable: $1"
	magic=$(od -An -tx1 -N4 "$1" | tr -d ' \n')
	[ "$magic" = 7f454c46 ] || fail "not an ELF executable: $1"
}
TZ=UTC
LC_ALL=C
NO_COLOR=1
TERM=dumb
export TZ LC_ALL NO_COLOR TERM
unset NTPGEO_SOURCE_LIMIT
printf 'root=%s\nstage=%s\nprevious_input=%s\nsource_input=%s\n' \
    "$root" "$stage" "$previous" "$archive" >"$work/context.txt"
for tool in sha256 tar awk od tr cmp file make cc uname pkg_info sed cat find perl; do
	command -v "$tool" >/dev/null 2>&1 || fail "missing required tool: $tool"
done

if [ -n "$archive" ]; then
	printf 'mode=immutable-source-archive\ninput=%s\nexpected_sha256=%s\n' \
	    "$archive" "$expected" >"$work/provenance.txt"
	[ "${#expected}" -eq 64 ] || fail 'archive mode requires NTPGEO_RELEASE_SOURCE_SHA256 (64 hex digits)'
	case $expected in *[!0-9a-fA-F]*) fail 'invalid source SHA256' ;; esac
	[ -f "$archive" ] || fail 'source archive is not a regular file'
	cp "$archive" "$work/source.tar"
	actual=$(sha256 -q "$work/source.tar")
	expected=$(printf '%s' "$expected" | tr A-F a-f)
	printf 'sha256=%s\n' "$actual" >>"$work/provenance.txt"
	[ "$actual" = "$expected" ] || fail 'source archive SHA256 mismatch (not extracted)'
	# Archive mode records the Git revision when given; a git-archive tarball
	# embeds its commit ID, which must then agree.
	revision=${NTPGEO_RELEASE_REVISION-}
	if [ -n "$revision" ]; then
		[ "${#revision}" -eq 40 ] || fail 'NTPGEO_RELEASE_REVISION must be a full 40-digit commit ID'
		case $revision in *[!0-9a-f]*) fail 'invalid NTPGEO_RELEASE_REVISION' ;; esac
		embedded=
		if command -v git >/dev/null 2>&1; then
			embedded=$(git get-tar-commit-id <"$work/source.tar" 2>/dev/null || :)
		fi
		[ -z "$embedded" ] || [ "$embedded" = "$revision" ] || fail 'source archive commit ID does not match NTPGEO_RELEASE_REVISION'
		printf 'revision=%s\nembedded_revision=%s\n' "$revision" "${embedded:-unavailable}" >>"$work/provenance.txt"
	fi
else
	[ -z "$expected" ] || fail 'source SHA256 requires NTPGEO_RELEASE_SOURCE_ARCHIVE'
	command -v git >/dev/null 2>&1 || fail 'Git is required in default source mode'
	[ "$(git rev-parse --show-toplevel)" = "$root" ] || fail 'run release.sh from the Git source root'
	printf 'mode=clean-git-HEAD\n' >"$work/provenance.txt"
	run git-worktree git diff --exit-code HEAD --
	run git-index git diff --cached --exit-code --
	# Include ignored files in this audit. Only explicitly named workspace and
	# compiler outputs may be omitted; in particular *.c/*.h are never ignored.
	run git-untracked git ls-files --others
	: >"$work/untracked-policy.txt"
	while IFS= read -r item; do
		case $item in *[!A-Za-z0-9_./+-]*) fail "unsafe untracked path: $item" ;; esac
		case $item in
		.kilo/*|.release-stage/*) policy=workspace-output ;;
		ntpgeo) elf "$root/$item"; policy=ELF-output ;;
		*.o|*.d)
			case $item in */*) fail "unapproved untracked output: $item" ;; esac
			policy=compiler-output ;;
		tests/test_*|tests/bench_*)
			case ${item##*/} in *.*) fail "untracked implementation file: $item" ;; esac
			elf "$root/$item"; policy=ELF-test-output ;;
		*) fail "untracked file would be omitted from HEAD: $item" ;;
		esac
		printf '%s %s\n' "$policy" "$item" >>"$work/untracked-policy.txt"
	done <"$work/logs/git-untracked.stdout"
	revision=$(git rev-parse HEAD)
	printf 'revision=%s\n' "$revision" >>"$work/provenance.txt"
	run git-archive git archive --format=tar --output="$work/source.tar" "$revision"
	source_hash=$(sha256 -q "$work/source.tar")
	printf 'sha256=%s\n' "$source_hash" >>"$work/provenance.txt"
fi

# Inspect BOTH names and types before extraction. Restrict names to portable
# source paths and reject all links, devices, duplicate paths and dot-dot.
# -P is listing-only: without it OpenBSD silently strips absolute prefixes
# even in listings. Extraction below intentionally does NOT use -P.
# This also rejects newline/whitespace names rather than parsing them unsafely.
run archive-names tar -Ptf "$work/source.tar"
run archive-types tar -Ptvf "$work/source.tar"
run archive-path-policy awk '
{
	name=$0
	if (name !~ /^[A-Za-z0-9_.+\/-]+$/ || name ~ /^\//) exit 1
	while (sub(/^\.\//, "", name)) {}
	sub(/\/$/, "", name)
	if (name == "." || name == "") next
	n=split(name, parts, "/")
	for (i=1; i<=n; i++) if (parts[i] == ".." || parts[i] == "." || parts[i] == "") exit 1
	if (seen[name]++) exit 1
	count++
}
END { if (!count) exit 1 }
' "$work/logs/archive-names.stdout"
run archive-type-policy awk '
substr($0,1,1) != "-" && substr($0,1,1) != "d" { exit 1 }
substr($0,2,9) !~ /^[rwxSsTt-]+$/ || substr($0,11,1) !~ /[ +.]/ { exit 1 }
# OpenBSD tar prints hardlinks as regular-file permissions plus " == ".
index($0, " == ") || index($0, " link to ") || index($0, " -> ") { exit 1 }
END { if (NR == 0) exit 1 }
' "$work/logs/archive-types.stdout"
[ -n "$previous" ] || fail 'NTPGEO_PREVIOUS_BINARY is required for strict disposable rollback verification'
elf "$previous"
previous_hash=$(sha256 -q "$previous")
printf 'previous_sha256=%s\nprevious_input=%s\n' "$previous_hash" "$previous" >"$work/identities.txt"
cp "$previous" "$work/ntpgeo.previous"
[ "$(sha256 -q "$work/ntpgeo.previous")" = "$previous_hash" ] || fail 'previous binary changed while copied'
mkdir "$work/source" "$work/disposable-install" "$work/database"
run extract tar -xf "$work/source.tar" -C "$work/source"
cd "$work/source"
run environment uname -a
run compiler cc --version
run packages pkg_info -a
run build-flags make -V CC -V CFLAGS -V CPPFLAGS -V LDFLAGS -V LDADD
run clean make clean
run build make ntpgeo
run full-test make test
run stress make test-stress
run characterization-build make tests/test_characterization
elf "$work/source/ntpgeo"
elf "$work/source/tests/test_characterization"
fixture="$work/source/tests/test_characterization"
candidate_hash=$(sha256 -q ntpgeo)
printf 'candidate_sha256=%s\n' "$candidate_hash" >>"$work/identities.txt"
run binary-types file "$work/ntpgeo.previous" "$work/source/ntpgeo" "$fixture"
run candidate-identity "$fixture" --exec "$work/source/ntpgeo" -V
version=$(sed -n 's/^ntpgeo \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)$/\1/p' "$work/logs/candidate-identity.stdout")
[ -n "$version" ] || fail 'candidate -V is not exactly ntpgeo DIGITS.DIGITS.DIGITS'
[ "$(printf 'ntpgeo %s\n' "$version")" = "$(cat "$work/logs/candidate-identity.stdout")" ] || fail 'ambiguous candidate version'
case $version in *[!0-9.]*|.*|*..*|*.) fail 'unsafe candidate version' ;; esac
printf 'version=%s\n' "$version" >>"$work/identities.txt"
final="$stage/$version"
[ ! -e "$final" ] && [ ! -L "$final" ] || fail "version destination already exists: $final"

cd "$work/database"
run fixture "$fixture" empty
[ -s fixture.db ] && [ ! -L fixture.db ] || fail 'fixture did not create a database'
database_hash=$(sha256 -q fixture.db)
printf 'database_sha256=%s\n' "$database_hash" >>"$work/identities.txt"
cp "$work/ntpgeo.previous" "$work/disposable-install/ntpgeo"
smoke()
{
	label=$1
	wanted=$2
	[ "$(sha256 -q "$work/disposable-install/ntpgeo")" = "$wanted" ] || fail "$label install checksum mismatch"
	run "$label-version" "$fixture" --exec "$work/disposable-install/ntpgeo" -V
	run "$label-status" "$fixture" --exec "$work/disposable-install/ntpgeo" status -d fixture.db
	[ -s "$work/logs/$label-version.stdout" ] && [ -s "$work/logs/$label-status.stdout" ] || fail "$label empty smoke output"
	[ "$(sha256 -q fixture.db)" = "$database_hash" ] || fail "$label mutated disposable database"
	# A read-only reader of a WAL database may leave SQLite's shared-memory
	# index and an EMPTY write-ahead log; a non-empty WAL means it wrote.
	# Anything else is unexpected. Remove both so every run starts identically.
	[ -z "$(find . ! -name . ! -name fixture.db ! -name fixture.db-shm ! -name fixture.db-wal -print)" ] ||
	    fail "$label left unexpected database sidecars"
	[ ! -s fixture.db-wal ] || fail "$label wrote to the disposable database WAL"
	[ ! -L fixture.db-wal ] && [ ! -L fixture.db-shm ] || fail "$label left linked database sidecars"
	ls -l >"$work/logs/$label-database-files.txt"
	rm -f fixture.db-wal fixture.db-shm
	printf '%s\n' "$wanted" >"$work/logs/$label-installed.sha256"
}
smoke previous "$previous_hash"
cp "$work/source/ntpgeo" "$work/disposable-install/ntpgeo"
smoke candidate "$candidate_hash"
cp "$work/ntpgeo.previous" "$work/disposable-install/ntpgeo"
smoke restored "$previous_hash"
run restored-bytes cmp "$work/ntpgeo.previous" "$work/disposable-install/ntpgeo"
run compare-restored-version cmp "$work/logs/previous-version.stdout" "$work/logs/restored-version.stdout"
run compare-restored-status cmp "$work/logs/previous-status.stdout" "$work/logs/restored-status.stdout"
run compare-restored-stderr cmp "$work/logs/previous-status.stderr" "$work/logs/restored-status.stderr"
[ "$(sha256 -q "$previous")" = "$previous_hash" ] || fail 'borrowed previous artifact changed'
[ "$(sha256 -q "$work/source/ntpgeo")" = "$candidate_hash" ] || fail 'candidate artifact changed'
printf '%s\n' 'previous/candidate/restored -V and read-only status passed; previous bytes/status restored; database unchanged' >"$work/rollback.txt"

# The lock serializes publishers of this version. Assemble on the destination
# filesystem, then rename once; never copy into an existing version directory.
step=publish
mkdir -p "$stage"
stage=$(cd "$stage" && pwd -P)
final="$stage/$version"
if mkdir "$stage/.release-lock-$version"; then lock="$stage/.release-lock-$version"; else fail 'version publish lock exists'; fi
[ ! -e "$final" ] && [ ! -L "$final" ] || fail "version destination already exists: $final"
pending=$(mktemp -d "$stage/.pending-$version.XXXXXXXX")
cp "$work/source/ntpgeo" "$pending/ntpgeo"
cp "$work/ntpgeo.previous" "$pending/ntpgeo.previous"
cp "$fixture" "$pending/test_characterization"
cp "$work/source.tar" "$work/provenance.txt" "$work/context.txt" "$work/identities.txt" "$work/rollback.txt" "$pending/"
if [ -f "$work/untracked-policy.txt" ]; then cp "$work/untracked-policy.txt" "$pending/"; fi
cp -R "$work/logs" "$work/database" "$pending/"
printf 'verified version=%s\nsource_mode=%s\n' "$version" "$(sed -n 's/^mode=//p' "$work/provenance.txt")" >"$pending/COMPLETE"
cd "$pending"
sha256 ntpgeo ntpgeo.previous test_characterization source.tar >BINARY-SHA256
run staged-checksums sha256 -c BINARY-SHA256
cp "$work/logs/staged-checksums."* logs/
find . -type f ! -name SHA256 -print >"$work/manifest-files.txt"
while IFS= read -r item; do sha256 "$item"; done <"$work/manifest-files.txt" >SHA256
run evidence-checksums sha256 -c SHA256
cd "$stage"
[ ! -e "$final" ] && [ ! -L "$final" ] || fail "version destination already exists: $final"
# Unlike mv, raw rename cannot nest a pending directory inside a destination
# that appeared concurrently. The version lock protects cooperating publishers.
perl -e '
use strict; use warnings;
my ($source, $target) = @ARGV;
die "version destination already exists: $target\n" if -e $target || -l $target;
rename($source, $target) or die "atomic publish rename: $!\n";
' "$pending" "$final"
pending=
[ -f "$final/COMPLETE" ] || fail 'publish rename did not produce expected version directory'
printf 'release verified (disposable only): %s\nartifacts and logs: %s\n' "$version" "$final"
