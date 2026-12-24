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
# style(9) ratchet: counts, per file, each rule the code is being brought
# in line with, and fails if any count rose above tests/style-baseline.
# "sh tests/test_style.sh baseline" rewrites the baseline from the tree;
# do that only when counts went down. longfunc is absolute for the program:
# since 3.69.0 no function outside tests/ may pass 80 lines, baseline or not.
#
# Rules (C source and tests):
#   long        lines wider than 80 columns, tabs at 8
#   multi       more than one statement on a line
#   oneline     { ...; } on one line
#   ifbody      if/else/for/while with its body on the same line
#   c99for      for (int i ...) declarations
#   include     a local "..." include before a system <...> include
#   longfunc    function definitions longer than 80 lines
#   realloc     realloc(p, n * size) instead of reallocarray(3)
#   strtol      strtol/strtoul/strtoll/strtoull instead of strtonum(3)
#   stderr      "ntpgeo: ..." messages written by hand instead of log/err(3)
#   osguard     #ifdef __OpenBSD__
#   pthread     POSIX thread calls
set -eu
mode=${1:-check}
baseline=tests/style-baseline
# parse.c is yacc's output from parse.y.
files=$(ls ./*.c ./*.h tests/*.c tests/*.h 2>/dev/null | sed 's|^\./||' |
    grep -vx 'parse\.c' | sort)
current=$(mktemp "${TMPDIR:-/tmp}/ntpgeo-style.XXXXXXXX")
trap 'rm -f "$current"' 0

for f in $files; do
	awk -v file="$f" '
	function width(s,   i, c, col) {
		col = 0
		for (i = 1; i <= length(s); i++) {
			c = substr(s, i, 1)
			if (c == "\t") col = int(col / 8) * 8 + 8; else col++
		}
		return col
	}
	# Code only: comments, strings and character constants become spaces.
	function strip(s,   out, i, c, d) {
		out = ""
		for (i = 1; i <= length(s); i++) {
			c = substr(s, i, 1); d = substr(s, i, 2)
			if (incomment) {
				if (d == "*/") { incomment = 0; i++ }
				out = out " "; continue
			}
			if (d == "/*") { incomment = 1; i++; out = out " "; continue }
			if (c == "\"" || c == "\047") {
				q = c; out = out q; i++
				while (i <= length(s) && substr(s, i, 1) != q) {
					if (substr(s, i, 1) == "\\") i++
					i++
				}
				out = out q; continue
			}
			out = out c
		}
		return out
	}
	# Statements on a line: semicolons outside parentheses.
	function statements(s,   i, c, depth, n) {
		depth = 0; n = 0
		for (i = 1; i <= length(s); i++) {
			c = substr(s, i, 1)
			if (c == "(") depth++
			else if (c == ")") depth--
			else if (c == ";" && depth == 0) n++
		}
		return n
	}
	# After "if (...)": something other than "{" or nothing.
	function inline_body(s,   start, i, c, depth) {
		if (!match(s, /^[ \t]*(} *)?(else +)?(if|for|while) *\(/)) {
			if (match(s, /^[ \t]*(} *)?else +[^ {i]/)) return 1
			return 0
		}
		start = RSTART + RLENGTH - 1; depth = 0
		for (i = start; i <= length(s); i++) {
			c = substr(s, i, 1)
			if (c == "(") depth++
			else if (c == ")") { depth--; if (depth == 0) break }
		}
		if (depth != 0) return 0
		rest = substr(s, i + 1)
		# The line continuation of a macro is not a body.
		sub(/\\[ \t]*$/, "", rest)
		gsub(/^[ \t]+|[ \t]+$/, "", rest)
		return rest != "" && rest != "{" && rest != ";"
	}
	{
		raw = $0
		if (width(raw) > 80) count["long"]++
		code = strip(raw)
		if (code ~ /#[ \t]*include[ \t]*</) lastsys = NR
		if (code ~ /#[ \t]*include[ \t]*"/ && firstlocal == 0) firstlocal = NR
		if (raw ~ /__OpenBSD__/) count["osguard"]++
		if (code ~ /^[ \t]*#/) next
		if (statements(code) > 1 && code !~ /for[ \t]*\(/) count["multi"]++
		if (code ~ /\{[^{}]*;[^{}]*\}/) count["oneline"]++
		if (inline_body(code)) count["ifbody"]++
		if (code ~ /(^|[^A-Za-z0-9_])for[ \t]*\([ \t]*(const[ \t]+)?(int|unsigned|size_t|ssize_t|long|char|double|uint[0-9]*_t|int[0-9]*_t|time_t|pid_t|struct[ \t]+[a-z_]+)[ \t*]/) count["c99for"]++
		if (code ~ /realloc\([^;]*\*[ \t]*sizeof/) count["realloc"]++
		if (code ~ /strto(l|ul|ll|ull)\(/) count["strtol"]++
		if (file !~ /^tests\// && file !~ /^log\.[ch]$/ && raw ~ /"ntpgeo: /) count["stderr"]++
		if (code ~ /pthread_[a-z_]+\(/) count["pthread"]++
		if (file ~ /\.c$/ && raw ~ /^[a-z_][a-z_0-9]*\(/) start = NR
		if (file ~ /\.c$/ && raw ~ /^}/ && start) { if (NR - start > 80) count["longfunc"]++; start = 0 }
	}
	END {
		if (firstlocal && lastsys > firstlocal) count["include"] = 1
		for (r in count) printf "%s\t%s\t%d\n", r, file, count[r]
	}' "$f"
done | sort >"$current"

if [ "$mode" = baseline ]; then
	cp "$current" "$baseline"
	echo "style baseline written: $(wc -l <"$baseline") rule/file counts"
	exit 0
fi
[ -f "$baseline" ] || { echo "style check: no $baseline" >&2; exit 1; }
fail=0
improved=0
while IFS="	" read -r rule file count; do
	allowed=$(awk -F'\t' -v r="$rule" -v f="$file" '$1 == r && $2 == f { print $3 }' "$baseline")
	allowed=${allowed:-0}
	case $rule:$file in
	longfunc:tests/*) ;;
	longfunc:*) allowed=0 ;;
	esac
	if [ "$count" -gt "$allowed" ]; then
		printf 'style check failed: %s in %s rose from %s to %s\n' "$rule" "$file" "$allowed" "$count" >&2
		fail=1
	elif [ "$count" -lt "$allowed" ]; then improved=1
	fi
done <"$current"
awk -F'\t' 'NR == FNR { seen[$1 FS $2] = 1; next } !(($1 FS $2) in seen) && $3 > 0 { found = 1 } END { exit found ? 0 : 1 }' \
    "$current" "$baseline" && improved=1
[ "$fail" = 0 ] || exit 1
totals=$(awk -F'\t' '{ t[$1] += $3 } END { for (r in t) printf "%s %d, ", r, t[r] }' "$current" | sed 's/, $//')
note=
[ "$improved" = 0 ] || note="; counts went down: run make style-baseline"
echo "style checks passed (${totals:-all zero})$note"
