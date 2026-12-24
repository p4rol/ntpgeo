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
# The test suite under AddressSanitizer, LeakSanitizer and UBSan on Linux,
# which OpenBSD's clang cannot build. Run from the top of the tree on a
# Linux host with clang, bmake, byacc and the libpcap, libmaxminddb and
# SQLite headers: sh tests/linux/test_asan.sh [test-target ...]. With no
# targets, every test- target in the Makefile but those left out below.
#
# The Makefile is OpenBSD's, read by bmake through tests/linux/mk.
# tests/linux/compat.h and stubs.c stand in for what Linux lacks: pledge
# and unveil succeed and restrict nothing, so the sandbox is tested on
# OpenBSD only. Each target runs on its own, in a copy of the tree; a
# target fails on its exit status or on any error in its log, as bmake -k
# can exit 0 when a prerequisite failed.
set -u
command -v bmake >/dev/null || { echo "test_asan: no bmake" >&2; exit 1; }
command -v clang >/dev/null || { echo "test_asan: no clang" >&2; exit 1; }

# Left out, and why. OpenBSD's kernel interfaces: BPF, pledge and unveil,
# uvm. OpenBSD's tools in the scripts (stat -f, md5, sha256, mandoc,
# make), or glibc's getopt messages. Timing budgets, which the sanitizers
# slow. The instrumented packet_parse.o, which its dependency check
# forbids. And runs of other targets, or of the fuzzers, built in CI.
skip='test-bpf-lock test-sandbox test-replay test-stress test-soak
test-soak-validation test-clouds test-networks-helper test-peeringdb
test-registry test-validate-version test-man test-cli test-dependencies
test-ui-contracts test-ui-sort test-packet-parse test-analyze test-ubsan
test-characterization test-quick test-fuzz test-fuzz-drivers'

top=$PWD
d=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-asan.XXXXXXXX") || exit 1
mkdir "$d/tree" "$d/logs"
{ git ls-files 2>/dev/null || find . -type f ! -path './.git/*'; } |
    tar -cf - -T - | (cd "$d/tree" && tar -xf -)
cd "$d/tree" || exit 1
# Ubuntu's 002 leaves new files group-writable, which the file checks
# rightly refuse.
umask 022

if [ $# -gt 0 ]; then
	targets=$*
else
	targets=$(grep -oE '^test-[a-z0-9-]+:' Makefile | tr -d : | sort -u)
fi

san="-fsanitize=address,undefined -fno-sanitize=function \
-fno-sanitize-recover=all -fno-omit-frame-pointer -g"
compat="-D_GNU_SOURCE -DSOURCE_STORE_POISON -I$d/tree/tests/linux/include \
-I$d/tree/tests/fuzz/compat -include $d/tree/tests/linux/compat.h"
objects=
for f in tests/fuzz/compat.c tests/fuzz/compat/imsg.c \
    tests/fuzz/compat/imsg-buffer.c tests/linux/stubs.c; do
	o=$d/$(basename "$f" .c).o
	# shellcheck disable=SC2086
	clang $san $compat -O1 -c -o "$o" "$f" || exit 1
	objects="$objects -Wl,$o"
done

export ASAN_OPTIONS=detect_leaks=1:strict_string_checks=1:detect_stack_use_after_return=1:check_initialization_order=1
export LSAN_OPTIONS=suppressions=$d/tree/tests/linux/lsan.supp
export UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1
jobs=$(nproc 2>/dev/null || echo 2)
run_make() {
	bmake -m "$d/tree/tests/linux/mk" CC=clang \
	    EXTRA_CFLAGS="$san $compat -Qunused-arguments $objects" "$@"
}

run_make -k -j"$jobs" ntpgeo >"$d/logs/ntpgeo.log" 2>&1 ||
    { echo "test_asan: ntpgeo did not build; see $d/logs/ntpgeo.log" >&2; exit 1; }
passed=0 failed=
for t in $targets; do
	case " $(echo $skip) " in *" $t "*) continue ;; esac
	run_make -k -j"$jobs" "$t" >"$d/logs/$t.log" 2>&1
	if [ $? -ne 0 ] || grep -qE '^\*\*\* (Error|Signal)|not remade because of errors' \
	    "$d/logs/$t.log"; then
		failed="$failed $t"
		echo "FAIL $t"
		grep -m3 -E 'ERROR: [A-Za-z]+Sanitizer|runtime error:| error:|check failed|Assertion' \
		    "$d/logs/$t.log" | cut -c1-200 | sed 's/^/	/'
	else
		passed=$((passed + 1))
	fi
done
if [ -n "$failed" ]; then
	echo "test_asan: failed:$failed; logs in $d/logs"
	exit 1
fi
echo "test_asan: $passed targets passed under ASan, LeakSanitizer and UBSan"
cd "$top" && rm -rf "$d"
