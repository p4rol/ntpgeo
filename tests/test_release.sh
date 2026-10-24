#!/bin/sh
# Workflow tests with a minimal native ELF/SQLite fixture, NOT real release proof.
# All generated repositories, binaries, archives and installs are disposable.
set -eu
umask 077
root=$(pwd -P)
release="$root/release.sh"
helper="$root/tests/test_release_fixture.c"
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-release-tests.XXXXXXXX")
finish()
{
	status=$?
	trap - 0
	if [ "$status" -ne 0 ]; then
		printf 'release workflow test evidence retained: %s\n' "$work" >&2
	else
		rm -rf "$work"
	fi
	exit "$status"
}
trap finish 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
unset NTPGEO_RELEASE_SOURCE_ARCHIVE NTPGEO_RELEASE_SOURCE_SHA256 NTPGEO_RELEASE_STAGE NTPGEO_PREVIOUS_BINARY NTPGEO_RELEASE_REVISION
unset WORKFLOW_FAILURE NTPGEO_CHARACTERIZATION_GOLDEN
mkdir "$work/source" "$work/source/tests"
printf 'synthetic fixture directory\n' >"$work/source/tests/.keep"
cp "$helper" "$work/source/helper.c"
cat >"$work/source/Makefile" <<'EOF'
CC=cc
CFLAGS=-Wall -Wextra -Werror -O2 -I/usr/local/include
LDADD=-L/usr/local/lib -lsqlite3
ntpgeo: helper.c
	@echo synthetic-build
	@test "${WORKFLOW_FAILURE}" != build
	${CC} ${CFLAGS} -DCANDIDATE=1 -o ntpgeo helper.c ${LDADD}
tests/test_characterization: helper.c
	${CC} ${CFLAGS} -o tests/test_characterization helper.c ${LDADD}
clean:
	rm -f ntpgeo tests/test_characterization
test:
	@echo synthetic-full-test
	@test "${WORKFLOW_FAILURE}" != test
test-stress:
	@echo synthetic-stress
	@test "${WORKFLOW_FAILURE}" != stress
.PHONY: clean test test-stress
EOF
cc -Wall -Wextra -Wshadow -Wconversion -Wpointer-arith -Wstrict-prototypes -Werror \
    -O2 -I/usr/local/include -o "$work/previous" "$helper" -L/usr/local/lib -lsqlite3
previous_hash=$(sha256 -q "$work/previous")
tar -cf "$work/source.tar" -C "$work/source" Makefile helper.c tests
source_hash=$(sha256 -q "$work/source.tar")
cases=0
new_case()
{
	cases=$((cases + 1))
	case_dir="$work/case-$cases-$1"
	mkdir "$case_dir" "$case_dir/tmp"
	NTPGEO_RELEASE_SOURCE_ARCHIVE="$work/source.tar"
	NTPGEO_RELEASE_SOURCE_SHA256=$source_hash
	NTPGEO_PREVIOUS_BINARY="$work/previous"
	NTPGEO_RELEASE_STAGE="$case_dir/stage"
	TMPDIR="$case_dir/tmp"
	export NTPGEO_RELEASE_SOURCE_ARCHIVE NTPGEO_RELEASE_SOURCE_SHA256 NTPGEO_PREVIOUS_BINARY NTPGEO_RELEASE_STAGE TMPDIR
	unset WORKFLOW_FAILURE
}
invoke()
{
	if sh "$release" >"$case_dir/stdout" 2>"$case_dir/stderr"; then actual=0; else actual=$?; fi
	printf '%s\n' "$actual" >"$case_dir/exit"
	[ "$(sha256 -q "$work/previous")" = "$previous_hash" ]
}
failed()
{
	[ "$actual" -ne 0 ]
	[ ! -e "$case_dir/stage/9.8.7/COMPLETE" ]
	evidence=
	for directory in "$case_dir"/tmp/ntpgeo-release.*; do
		[ -d "$directory" ] || continue
		[ -z "$evidence" ]
		evidence=$directory
	done
	[ -n "$evidence" ] && [ -s "$evidence/result.txt" ] && [ -s "$evidence/context.txt" ]
	grep -v '^exit=0$' "$evidence/result.txt" >/dev/null
	grep '^exit=[1-9]' "$evidence/result.txt" >/dev/null
	if [ "$#" -gt 0 ]; then
		[ -s "$evidence/logs/$1.exit" ]
		[ "$(cat "$evidence/logs/$1.exit")" -ne 0 ]
		[ -f "$evidence/logs/$1.stdout" ] && [ -f "$evidence/logs/$1.stderr" ]
	fi
}

new_case hash-mismatch
NTPGEO_RELEASE_SOURCE_SHA256=0000000000000000000000000000000000000000000000000000000000000000
invoke
failed
grep 'SHA256 mismatch' "$case_dir/stderr" >/dev/null
[ ! -d "$evidence/source" ]

new_case required-hash
unset NTPGEO_RELEASE_SOURCE_SHA256
invoke
failed
grep 'requires NTPGEO_RELEASE_SOURCE_SHA256' "$case_dir/stderr" >/dev/null

new_case invalid-revision
NTPGEO_RELEASE_REVISION=not-a-commit; export NTPGEO_RELEASE_REVISION
invoke
failed
grep 'full 40-digit commit ID' "$case_dir/stderr" >/dev/null
[ ! -d "$evidence/source" ]

new_case recorded-revision
NTPGEO_RELEASE_REVISION=0123456789abcdef0123456789abcdef01234567; export NTPGEO_RELEASE_REVISION
invoke
[ "$actual" -eq 0 ]
# The fixture archive is not from git archive, so no commit ID is embedded.
grep '^revision=0123456789abcdef0123456789abcdef01234567$' "$case_dir/stage/9.8.7/provenance.txt" >/dev/null
grep '^embedded_revision=unavailable$' "$case_dir/stage/9.8.7/provenance.txt" >/dev/null
unset NTPGEO_RELEASE_REVISION

for spec in 'link:2' 'hardlink:1' '../escape:0' '/tmp/ntpgeo-release-escape:0' 'a/../../escape:0' 'a//b:0' 'with space:0' 'a\b:0'; do
	new_case unsafe-archive
	"$work/previous" --tar "${spec%:*}" "${spec##*:}" >"$case_dir/unsafe.tar"
	NTPGEO_RELEASE_SOURCE_ARCHIVE="$case_dir/unsafe.tar"
	NTPGEO_RELEASE_SOURCE_SHA256=$(sha256 -q "$case_dir/unsafe.tar")
	invoke
	failed
	[ ! -d "$evidence/source" ]
	[ ! -f "$work/escape" ]
done

new_case missing-previous
unset NTPGEO_PREVIOUS_BINARY
invoke
failed
grep 'NTPGEO_PREVIOUS_BINARY is required' "$case_dir/stderr" >/dev/null

new_case non-ELF-previous
printf '#!/bin/sh\nexit 0\n' >"$case_dir/script"
chmod +x "$case_dir/script"
NTPGEO_PREVIOUS_BINARY="$case_dir/script"
invoke
failed
grep 'not an ELF' "$case_dir/stderr" >/dev/null

for failure in build test stress smoke mutate version; do
	new_case "failed-$failure"
	WORKFLOW_FAILURE=$failure
	export WORKFLOW_FAILURE
	invoke
	case $failure in
	build) failed build ;;
	test) failed full-test ;;
	stress) failed stress ;;
	smoke)
		failed candidate-status
		[ "$(cat "$evidence/logs/candidate-status.exit")" -eq 23 ]
		[ "$(cat "$evidence/logs/previous-status.exit")" -eq 0 ] ;;
	mutate) failed; grep 'mutated disposable database' "$case_dir/stderr" >/dev/null ;;
	version) failed; grep 'not exactly ntpgeo' "$case_dir/stderr" >/dev/null ;;
	esac
done

new_case existing-version
mkdir "$case_dir/stage" "$case_dir/stage/9.8.7"
printf 'preserve me\n' >"$case_dir/stage/9.8.7/old-artifact"
invoke
failed
[ "$(cat "$case_dir/stage/9.8.7/old-artifact")" = 'preserve me' ]
[ "$(find "$case_dir/stage/9.8.7" -type f | wc -l | tr -d ' ')" -eq 1 ]
grep 'version destination already exists' "$case_dir/stderr" >/dev/null

new_case successful-copy-smoke-restore
# Exercise resolution of all relative input/output paths before chdir.
cp "$work/source.tar" "$case_dir/source.tar"
cp "$work/previous" "$case_dir/previous"
NTPGEO_RELEASE_SOURCE_ARCHIVE=source.tar
NTPGEO_PREVIOUS_BINARY=previous
NTPGEO_RELEASE_STAGE=stage
(
	cd "$case_dir"
	invoke
	[ "$actual" -eq 0 ]
)
artifact="$case_dir/stage/9.8.7"
[ -f "$artifact/COMPLETE" ]
[ "$(sha256 -q "$artifact/ntpgeo.previous")" = "$previous_hash" ]
cmp "$artifact/logs/previous-status.stdout" "$artifact/logs/restored-status.stdout"
cmp "$artifact/logs/previous-version.stdout" "$artifact/logs/restored-version.stdout"
cmp "$artifact/source.tar" "$work/source.tar"
grep '^mode=immutable-source-archive$' "$artifact/provenance.txt" >/dev/null
grep "^sha256=$source_hash$" "$artifact/provenance.txt" >/dev/null
for label in clean build full-test stress characterization-build fixture previous-version previous-status candidate-version candidate-status restored-version restored-status; do
	[ "$(cat "$artifact/logs/$label.exit")" -eq 0 ]
done
(cd "$artifact" && sha256 -c SHA256 && sha256 -c BINARY-SHA256) >"$case_dir/manifest-check.stdout"
[ -z "$(find "$case_dir/tmp" ! -path "$case_dir/tmp" -print)" ]

# A synthetic Git HEAD exists ONLY in our disposable fixture, not the user's
# repository. No workspace changes are committed or required by release.sh.
git -C "$work/source" init -q
git -C "$work/source" add Makefile helper.c tests/.keep
tree=$(git -C "$work/source" write-tree)
commit=$(printf 'tree %s\nauthor Workflow <workflow@invalid> 1 +0000\ncommitter Workflow <workflow@invalid> 1 +0000\n\nsynthetic workflow fixture\n' "$tree" | git -C "$work/source" hash-object -t commit -w --stdin)
git -C "$work/source" update-ref HEAD "$commit"
for gate in dirty index untracked ignored; do
	new_case "git-$gate"
	unset NTPGEO_RELEASE_SOURCE_ARCHIVE NTPGEO_RELEASE_SOURCE_SHA256
	case $gate in
	dirty|index)
		printf '\n# synthetic dirty change\n' >>"$work/source/Makefile"
		if [ "$gate" = index ]; then git -C "$work/source" add Makefile; fi ;;
	untracked) printf '/* must not be omitted */\n' >"$work/source/new.c" ;;
	ignored)
		printf 'hidden.c\n' >"$work/source/.git/info/exclude"
		printf '/* even ignored implementation must not be omitted */\n' >"$work/source/hidden.c" ;;
	esac
	(
		cd "$work/source"
		invoke
		failed
	)
	case $gate in
	dirty|index) grep 'git-worktree failed' "$case_dir/stderr" >/dev/null ;;
	untracked) grep 'new.c' "$case_dir/stderr" >/dev/null ;;
	ignored) grep 'hidden.c' "$case_dir/stderr" >/dev/null ;;
	esac
	case $gate in
	dirty|index)
		git -C "$work/source" read-tree HEAD
		git -C "$work/source" checkout-index -f -- Makefile ;;
	untracked) rm "$work/source/new.c" ;;
	ignored) rm "$work/source/hidden.c" ;;
	esac
done

new_case git-clean-explicit-output-policy
unset NTPGEO_RELEASE_SOURCE_ARCHIVE NTPGEO_RELEASE_SOURCE_SHA256
mkdir "$work/source/.kilo" "$work/source/.release-stage"
printf 'workspace state\n' >"$work/source/.kilo/state"
printf 'old retained output\n' >"$work/source/.release-stage/evidence"
(
	cd "$work/source"
	invoke
	[ "$actual" -eq 0 ]
)
grep '^mode=clean-git-HEAD$' "$case_dir/stage/9.8.7/provenance.txt" >/dev/null
grep '^revision=' "$case_dir/stage/9.8.7/provenance.txt" >/dev/null
grep 'workspace-output .kilo/state' "$case_dir/stage/9.8.7/untracked-policy.txt" >/dev/null
printf 'release workflow tests passed: cases=%s (synthetic ELF/SQLite, not real ntpgeo release proof)\n' "$cases"
