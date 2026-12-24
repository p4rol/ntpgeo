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
# Mutation testing, a file at a time: each small change to FILE that the
# make TARGETs still pass is a missing test, or a harmless change to list in
# tests/mutate-equivalent. Runs in a copy of the tree; takes a while, so
# before major releases, one file at a time.
#
#   sh tests/mutate.sh [-b budget] [-t timeout] FILE TARGET ...
#   sh tests/mutate.sh -l FILE      the mutants, without running them
#
# Changes: comparisons flipped (< and <=, > and >=, == and !=), && and ||
# swapped, a whole number one more, a returned value 0 (or 1 for 0), and a
# call or assignment statement left out. Strings, characters, comments,
# preprocessor lines and the sizes in declarations are left alone.
set -u
budget=0
timeout=300
list=0
while getopts b:lt: opt; do
	case $opt in
	b) budget=$OPTARG ;;
	l) list=1 ;;
	t) timeout=$OPTARG ;;
	*) echo "usage: mutate.sh [-l] [-b seconds] [-t seconds] FILE [TARGET ...]" >&2
	   exit 2 ;;
	esac
done
shift $((OPTIND - 1))
file=${1:?usage: mutate.sh [-l] [-b seconds] [-t seconds] FILE [TARGET ...]}
shift
[ -f "$file" ] || { echo "mutate: no $file" >&2; exit 2; }

# One line per mutant: line, column, length, replacement, description.
mutants()
{
	awk '
	function ident(c) { return c ~ /[A-Za-z0-9_]/ }
	function emit(col, len, repl, what) {
		printf "%d\t%d\t%d\t%s\t%s\n", NR, col, len, repl, what
	}
	BEGIN {
		flip["=="] = "!="; flip["!="] = "=="; flip["<="] = "<"
		flip[">="] = ">"; flip["&&"] = "||"; flip["||"] = "&&"
	}
	/^[ \t]*(\/\*|\*|\/\/|#)/ { next }
	{
		line = $0
		n = length(line)
		quote = ""
		# Sizes in a declaration: changing them is rarely a bug.
		decl = line ~ /^[ \t]*((static|const|unsigned|signed|struct|enum)[ \t]+)*(char|int|long|short|size_t|ssize_t|u?int[0-9]+_t|double|float|u_char|u_int|pid_t|time_t|off_t)[ \t*]/
		for (i = 1; i <= n; i++) {
			c = substr(line, i, 1)
			if (quote != "") {
				if (c == "\\")
					i++
				else if (c == quote)
					quote = ""
				continue
			}
			if (c == "\"" || c == "\047") {
				quote = c
				continue
			}
			two = substr(line, i, 2)
			if (two == "/*" || two == "//")
				break
			if (two == "<<" || two == ">>" || two == "->") {
				i++
				continue
			}
			if (two == "==" || two == "!=" || two == "<=" ||
			    two == ">=" || two == "&&" || two == "||") {
				emit(i, 2, flip[two], two " to " flip[two])
				i++
				continue
			}
			if (c == "<" || c == ">") {
				emit(i, 1, c "=", c " to " c "=")
				continue
			}
			if (c ~ /[0-9]/ && !decl && (i == 1 ||
			    !ident(substr(line, i - 1, 1)) &&
			    substr(line, i - 1, 1) != ".")) {
				for (j = i; j <= n && substr(line, j, 1) ~ /[0-9]/; j++)
					;
				next_c = substr(line, j, 1)
				if (j - i <= 9 && next_c !~ /[xX.A-Za-z_]/ ||
				    j - i <= 9 && next_c ~ /[uUlL]/) {
					value = substr(line, i, j - i)
					emit(i, j - i, value + 1,
					    value " to " value + 1)
				}
				i = j - 1
				continue
			}
			if (substr(line, i, 6) == "return" &&
			    (i == 1 || !ident(substr(line, i - 1, 1))) &&
			    match(substr(line, i), /^return[ \t]+[^;]+;/)) {
				value = substr(line, i + 7, RLENGTH - 8)
				sub(/^[ \t]+/, "", value)
				if (value != "NULL") {
					repl = value == "0" ? "1" : "0"
					emit(i, RLENGTH, "return " repl ";",
					    "return " value " to " repl)
				}
				# A number returned is changed once, above.
				if (value ~ /^[0-9]+$/)
					i += RLENGTH - 1
			}
		}
		if (line ~ /^[ \t]+[A-Za-z_][A-Za-z0-9_]*\(.*\);[ \t]*$/ ||
		    line ~ /^[ \t]+\**[A-Za-z_][A-Za-z0-9_>.\[\]-]*[ \t]*([-+*\/|&]?=[^=]|\+\+|--)/ &&
		    line ~ /;[ \t]*$/) {
			match(line, /^[ \t]+/)
			emit(RLENGTH + 1, n - RLENGTH, "(void)0;",
			    "statement left out")
		}
	}' "$1"
}

# FILE with one mutant applied.
apply()
{
	awk -v L="$line" -v C="$col" -v N="$len" -v R="$repl" \
	    'NR == L { $0 = substr($0, 1, C - 1) R substr($0, C + N) } { print }' \
	    "$1"
}
trim() { sed -e 's/^[ 	]*//' -e 's/[ 	]*$//'; }

if [ "$list" = 1 ]; then
	mutants "$file" | while IFS="	" read -r line col len repl what; do
		printf '%s:%s: %s\n\t%s\n' "$file" "$line" "$what" \
		    "$(apply "$file" | sed -n "${line}p" | trim)"
	done
	exit 0
fi
[ $# -gt 0 ] || { echo "mutate: name the make targets that test $file" >&2; exit 2; }

d=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-mutate.XXXXXXXX") || exit 1
{ git ls-files 2>/dev/null || find . -type f ! -path './.git/*'; } |
    tar -cf - -I - | (cd "$d" && tar -xf -)
cd "$d" || exit 1
make clean >/dev/null 2>&1
if ! make -j4 "$@" >clean.log 2>&1; then
	echo "mutate: $* fail without a mutation; see $d/clean.log" >&2
	exit 1
fi
mutants "$file" >mutants
cp "$file" original
start=$(date +%s)
# Each mutant a second newer, and later than anything built: make compares
# times, and a mutant written in the second its object was built would not
# be rebuilt.
stamp=$((start + 86400))
total=$(wc -l <mutants | tr -d ' ')
caught=0 survived=0 broken=0 equivalent=0 slow=0 tried=0
: >survivors
# The list on descriptor 3: the tests may read their standard input.
while IFS="	" read -r line col len repl what <&3; do
	if [ "$budget" -gt 0 ] && [ $(($(date +%s) - start)) -ge "$budget" ]; then
		break
	fi
	tried=$((tried + 1))
	apply original >"$file"
	stamp=$((stamp + 1))
	touch -t "$(date -r "$stamp" +%Y%m%d%H%M.%S)" "$file"
	context=$(sed -n "$((line - 1))p" original | trim)
	before=$(sed -n "${line}p" original | trim)
	after=$(sed -n "${line}p" "$file" | trim)
	timeout -s KILL "$timeout" make -j4 "$@" </dev/null >mutant.log 2>&1
	status=$?
	if [ "$status" -eq 0 ]; then
		# From the environment: awk -v would read backslashes.
		if F=$file P=$context B=$before A=$after awk -F '\t' '
		    $1 == ENVIRON["F"] && $2 == ENVIRON["P"] &&
		    $3 == ENVIRON["B"] && $4 == ENVIRON["A"] { found = 1 }
		    END { exit !found }' tests/mutate-equivalent; then
			equivalent=$((equivalent + 1))
		else
			survived=$((survived + 1))
			printf '%s:%s: %s\n  %s\n  %s\n  %s\n' "$file" "$line" \
			    "$what" "$context" "$before" "$after" >>survivors
		fi
	elif [ "$status" -eq 124 ] || [ "$status" -eq 137 ]; then
		slow=$((slow + 1))
	elif grep -q ': error:' mutant.log; then
		broken=$((broken + 1))
	else
		caught=$((caught + 1))
	fi
	cp original "$file"
done 3<mutants
cp original "$file"
cat survivors
echo "$file: $tried of $total mutants: $caught caught, $slow timed out," \
    "$broken did not build, $equivalent equivalent, $survived survived"
if [ "$survived" -eq 0 ]; then
	rm -rf "$d"
	exit 0
fi
echo "survivors: $d/survivors"
exit 1
