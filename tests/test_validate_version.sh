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
# validate_version.sh against a small stand-in tree: it keeps the evidence of
# a good release, and refuses each thing it is there to refuse. The stand-in's
# make only prints what the real suite would, so this takes under a second.
set -eu
script=$(pwd -P)/tests/validate_version.sh
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-validate.XXXXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
fail() { printf 'validate_version check failed: %s\n' "$*" >&2; exit 1; }

mkdir -p "$work/tree/pkg" "$work/tree/src" "$work/golden/cases/empty" "$work/temp"
cat >"$work/tree/Makefile" <<'EOF'
all:
	@cp ntpgeo.in ntpgeo
	@chmod 755 ntpgeo
clean:
test:
	@echo Golden baseline and three independent runs match
	@mkdir -p ${NTPGEO_CHARACTERIZATION_OUTPUT}
	@test ! -e fail-test
test-stress test-ubsan test-analyze:
	@test ! -e fail-$@
EOF
cat >"$work/tree/ntpgeo.in" <<'EOF'
#!/bin/sh
echo ntpgeo 2.0.0
EOF
echo '#define VERSION "2.0.0"' >"$work/tree/src/ntpgeo.c"
echo '%%' >"$work/tree/src/parse.y"
echo manual >"$work/tree/ntpgeo.8"
echo helper >"$work/tree/pkg/ntpgeo-kinds"

printf 'ntpgeo 1.0.0\nrest\n' >"$work/golden/cases/empty/status.stdout"
for f in environment.txt artifact-identities.txt cases/empty/fixture.db \
    cases/empty/db.sha256 cases/empty/a.stderr cases/empty/a.exit; do
	echo same >"$work/golden/$f"
done
(cd "$work/golden" && sha256 environment.txt artifact-identities.txt \
    cases/*/fixture.db cases/*/db.sha256 cases/*/*.stdout cases/*/*.stderr \
    cases/*/*.exit >SHA256)

run()
{
	(cd "$work/tree" && TMPDIR=$work/temp RELEASES=$work/releases sh "$script" "$@")
}
refused()
{
	label=$1 want=$2
	shift 2
	if run "$@" >"$work/out" 2>&1; then fail "$label was accepted"; fi
	grep -qF "$want" "$work/out" || fail "$label: wrong reason: $(tail -1 "$work/out")"
	[ ! -e "$work/releases/2.0.0" ] || fail "$label left a release behind"
}

# Each failing step stops the release.
for step in test test-stress test-ubsan test-analyze; do
	touch "$work/tree/fail-$step"
	refused "failing $step" "failed" 2.0.0 "$work/golden" label
	rm "$work/tree/fail-$step"
done

# The wrong version, a program that disagrees, and a damaged golden.
if run 3.0.0 "$work/golden" label >/dev/null 2>&1; then fail "wrong version accepted"; fi
[ ! -e "$work/releases/3.0.0" ] || fail "wrong version left a release"
cp "$work/golden/environment.txt" "$work/environment.saved"
echo changed >"$work/golden/environment.txt"
if run 2.0.0 "$work/golden" label >/dev/null 2>&1; then fail "damaged golden accepted"; fi
cp "$work/environment.saved" "$work/golden/environment.txt"

# A delta that changes a file it did not declare.
cat >"$work/delta.sh" <<'EOF'
echo changed >>"$1/empty/status.stdout"
EOF
refused "undeclared delta" "declared delta mismatch" 2.0.0 "$work/golden" label \
    "$work/delta.sh" "empty/a.stderr"

# A good release, with its declared delta.
run 2.0.0 "$work/golden" "first label" "$work/delta.sh" "empty/status.stdout" >"$work/out" 2>&1 ||
    fail "good release refused: $(tail -3 "$work/out")"
kept=$work/releases/2.0.0
for f in ntpgeo ntpgeo.sha256 source.tar source.sha256 BUILD.txt version.txt \
    expected-delta.diff declared-delta.diff test.log stress.log ubsan.log analyze.log; do
	[ -f "$kept/$f" ] || fail "no $f in the release"
done
grep -qx 'label=first label' "$kept/BUILD.txt" || fail "no label in BUILD.txt"
grep -qx 'source=working-snapshot' "$kept/BUILD.txt" || fail "no source in BUILD.txt"
grep -qx 'analyzer=passed' "$kept/BUILD.txt" || fail "no analyzer line in BUILD.txt"
(cd "$kept" && sha256 -c ntpgeo.sha256 source.sha256 >/dev/null) || fail "checksums"
(cd "$kept/expected-golden" && sha256 -c SHA256 >/dev/null) || fail "new golden's checksums"
head -1 "$kept/expected-golden/cases/empty/status.stdout" | grep -qx 'ntpgeo 2.0.0' ||
    fail "version header not rewritten"
contents=$(tar -tf "$kept/source.tar")
for f in ./src/parse.y ./ntpgeo.8 ./pkg/ntpgeo-kinds ./src/ntpgeo.c ./Makefile; do
	printf '%s\n' "$contents" | grep -qxF "$f" || fail "$f not in the source archive"
done

# A release is never replaced.
if run 2.0.0 "$work/golden" label >/dev/null 2>&1; then fail "a second run replaced the release"; fi

# In a Git checkout: a dirty tree is refused, a clean one recorded by commit.
if command -v git >/dev/null; then
	rm -rf "$work/releases"
	(cd "$work/tree" && git init -q && git add src/ntpgeo.c ntpgeo.in Makefile &&
	    git -c user.name=t -c user.email=t@example.org commit -qm first)
	echo '/* changed */' >>"$work/tree/src/ntpgeo.c"
	refused "dirty tree" "uncommitted changes" 2.0.0 "$work/golden" label
	(cd "$work/tree" && git checkout -q src/ntpgeo.c)
	run 2.0.0 "$work/golden" label >/dev/null 2>&1 || fail "clean checkout refused"
	commit=$(cd "$work/tree" && git rev-parse HEAD)
	grep -qx "source=$commit" "$work/releases/2.0.0/BUILD.txt" || fail "commit not recorded"
fi
echo "validate_version checks passed: evidence kept; failed steps, damaged golden, undeclared delta, dirty tree refused"
