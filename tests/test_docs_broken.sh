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
# tests/test_docs.sh against a copy of the tree with one thing wrong at a time:
# each of its checks must fail, and for its own reason.
set -eu
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-docs.XXXXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
fail() { printf 'documentation test failed: %s\n' "$*" >&2; exit 1; }

mkdir "$work/tree" "$work/tree/src" "$work/tree/tests" "$work/tree/tests/fuzz"
cp src/*.c src/*.h src/*.y "$work/tree/src/"
cp ./*.md ./*.fish LICENSE ntpgeo.8 ntpgeoctl.8 ntpgeo.conf.5 Makefile "$work/tree/"
cp tests/*.c tests/*.h tests/*.sh tests/*.py "$work/tree/tests/"
cp tests/fuzz/*.sh tests/fuzz/*.h tests/fuzz/*.c "$work/tree/tests/fuzz/"
cp -R docs pkg "$work/tree/"
cp -R tests/linux "$work/tree/tests/"
cd "$work/tree"
sh tests/test_docs.sh >/dev/null || fail "the unbroken copy does not pass"

# broken LABEL WANT FILE COMMAND: COMMAND changes FILE, which is put back.
broken()
{
	label=$1 want=$2 file=$3 change=$4
	if [ -e "$file" ]; then cp "$file" "$work/saved"; else rm -f "$work/saved"; fi
	eval "$change"
	if sh tests/test_docs.sh >"$work/out" 2>&1; then fail "$label was not noticed"; fi
	grep -qF "$want" "$work/out" || fail "$label: wrong reason: $(tail -1 "$work/out")"
	if [ -e "$work/saved" ]; then cp "$work/saved" "$file"; else rm -f "$file"; fi
}

broken "a file that is not there" "gone.c is named" docs/testing.md \
    'echo "\`gone.c\`" >>docs/testing.md'
broken "a dead link" "links to nowhere.md" docs/testing.md \
    'echo "[x](nowhere.md)" >>docs/testing.md'
broken "a module off the map" "new_module.c is not in architecture.md" src/new_module.c \
    'touch src/new_module.c'
broken "the wrong schema" "does not give schema" docs/releasing.md \
    'sed "s/It is currently 5/It is currently 4/" "$work/saved" >docs/releasing.md'
broken "a new promise" 'does not list pledge "stdio rpath dns flock"' src/sandbox.c \
    'sed "s/\"stdio rpath flock\"/\"stdio rpath dns flock\"/" "$work/saved" >src/sandbox.c'
broken "another process" "processes: update this test" src/vacuum.c \
    'echo "x = fork();" >>src/vacuum.c'
broken "a page moved" "documents say page 2 is Health" docs/testing.md \
    'echo "Page 2 (Health)" >>docs/testing.md'
broken "a new helper" "ntpgeo-new is not in reference-data.md" pkg/ntpgeo-new \
    'touch pkg/ntpgeo-new'
broken "a new source" "https://example.org is not in reference-data.md" pkg/ntpgeo-kinds \
    'echo "# https://example.org/list" >>pkg/ntpgeo-kinds'
broken "a credit dropped" "is not in reference-data.md" docs/reference-data.md \
    'sed "s/IP geolocation by DB-IP/DB-IP/" "$work/saved" >docs/reference-data.md'
broken "the DROP notice dropped" "no notice for DROP" ntpgeo.8 \
    'sed "s/The Spamhaus Project SLU/Spamhaus/" "$work/saved" >ntpgeo.8'
broken "something gone, in a document" "describe something that is gone" docs/testing.md \
    'echo "linked with libcurl" >>docs/testing.md'
broken "a development phase" "describe something that is gone" docs/storage.md \
    'echo "Added in Phase 3." >>docs/storage.md'
broken "something gone, in a comment" "comments describe something that is gone" src/log.c \
    'echo "/* the worker thread */" >>src/log.c'
broken "a page number in a heading" "documents say page 4 is Protocol" \
    docs/measurement.md \
    'sed "s/### 5 Protocol/### 4 Protocol/" "$work/saved" >docs/measurement.md'
broken "a page number in brackets" "documents say page 4 is Protocol" \
    docs/testing.md 'echo "the Protocol page (4)" >>docs/testing.md'
broken "the batch size" "does not give the batch size" docs/measurement.md \
    'sed "s/at most 256/at most 512/" "$work/saved" >docs/measurement.md'
broken "a make target that is not there" \
    "make test-nothing is named but does not exist" docs/testing.md \
    'echo "make test-nothing" >>docs/testing.md'
broken "a failure without its test" "capture failure row names no test" \
    docs/security.md \
    'sed "s/make test-ui-integration/make test-docs/" "$work/saved" >docs/security.md'
broken "a retired column name" "describe something that is gone" \
    docs/testing.md 'echo "Packets 5m" >>docs/testing.md'
broken "a quick test that is gone" "test-quick needs test-gone" Makefile \
    'sed "s/^QUICK_TESTS= /QUICK_TESTS= test-gone /" "$work/saved" >Makefile'
broken "a retired word on screen" "retired words (docs/writing.md)" src/reports.c \
    'echo "static const char *x = \"Average req/sec\";" >>src/reports.c'
broken "a retired word in the manual" "retired words (docs/writing.md)" ntpgeoctl.8 \
    'echo "The reports call them address uniques." >>ntpgeoctl.8'
broken "a limit the checks do not use" "does not give the limit of 20 words" \
    docs/writing.md \
    'sed "s/at most 20 words/at most 30 words/" "$work/saved" >docs/writing.md'
broken "a setup script the README does not run" "README.md does not run setup-new.sh" \
    pkg/setup-new.sh 'touch pkg/setup-new.sh'
echo "documentation test passed: 24 kinds of wrong statement noticed"
