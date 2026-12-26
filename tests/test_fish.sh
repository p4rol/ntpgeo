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
# ntpgeo.fish and ntpgeoctl.fish against the program. Each command and each
# option of each usage line is completed for that command and no other;
# the files' copies of the getopt(3) strings are the program's; the hours,
# windows, layouts and -s values are those of the usage. Where fish is
# installed, fish reads both files and completes command lines as expected.
set -u
prog=${1:-./ntpgeo}
fail=0
lines=0
problem() { printf 'test_fish: %s\n' "$*" >&2; fail=1; }
export LC_ALL=C

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-fish.XXXXXXXX") || exit 1
trap 'rm -rf "$tmp"' 0
# An empty configuration file, so this machine's own does not matter.
: >"$tmp/empty.conf"
"$prog" -f "$tmp/empty.conf" -h >"$tmp/usage" 2>&1
grep -q '^  ntpgeo capture ' "$tmp/usage" || problem "no usage from $prog -h"
ln -s "$(cd "$(dirname "$prog")" && pwd)/$(basename "$prog")" \
    "$tmp/ntpgeoctl"
"$tmp/ntpgeoctl" -h >"$tmp/ctl-usage" 2>&1
grep -q '^usage: ntpgeoctl ' "$tmp/ctl-usage" ||
    problem "no usage from ntpgeoctl -h"

# Each usage line of ntpgeo as "COMMAND<tab>LINE", with its continuation
# lines; "-" for the lines that start with an option (-n, -V).
awk '/^  ntpgeo / { if (cmd != "") print cmd "\t" text
	text = $0; sub(/^  ntpgeo /, "", text); cmd = text; sub(/ .*/, "", cmd)
	if (cmd ~ /^-/) cmd = "-"; next }
    cmd != "" && /^ +\[/ { text = text " " $0; next }
    { if (cmd != "") print cmd "\t" text; cmd = "" }' "$tmp/usage" \
    >"$tmp/lines"
commands=$(cut -f 1 "$tmp/lines" | grep -v '^-$' | sort -u)
[ "$(printf '%s\n' "$commands" | grep -c .)" -ge 8 ] ||
    problem "commands not read from the usage: $commands"

# The option letters of a usage line's text, one a line, sorted: -dNv
# gives d, N and v.
letters_of_text() {
	printf '%s\n' "$1" | grep -oE -- '(^|[[ ])-[A-Za-z0-9]+' |
	    sed 's/^[[ ]//; s/^-//' | fold -w 1 | sort -u
}

# The letters of a getopt(3) string, one a line, sorted.
letters_of_getopt() {
	printf '%s' "$1" | tr -d ':' | fold -w 1 | sort
}

# The option letters a fish file completes for a command, one a line.
# $1 is the file, $2 the condition function, $3 the command.
letters_fish() {
	awk -v f="$2" -v c="$3" -v q="'" '
	index($0, "-n " q f " ") == 0 { next }
	{
		cond = substr($0, index($0, f " ") + length(f) + 1)
		cond = substr(cond, 1, index(cond, q) - 1)
		n = split(cond, cs, " ")
		if (!match($0, / -s [^ ]/))
			next
		letter = substr($0, RSTART + 4, 1)
		for (i = 1; i <= n; i++)
			if (cs[i] == c)
				print letter
	}' "$1" | sort
}

# The words after "echo" in a fish function: the copy of a getopt string.
echoed() {
	awk -v fn="$2" '$1 == "function" && $2 == fn { on = 1 }
	    on && /^end/ { exit } on && $1 == "echo" { print $2; exit }' "$1" |
	    tr -d "'"
}

# The values after the colon of a help line: "1, 6, 12, 24, 48 or 72"
# gives "1 6 12 24 48 72".
values_of() {
	sed 's/^[^:]*: //; s/ (default.*//; s/,//g; s/ or / /g'
}

# ntpgeo: the getopt string, the commands and each command's options.
c=$(sed -n 's/^#define OPTIONS_GETOPT "\(.*\)"$/\1/p' src/options.c)
f=$(echoed ntpgeo.fish __ntpgeo_optstring)
[ -n "$c" ] && [ "$c" = "$f" ] ||
    problem "OPTIONS_GETOPT is \"$c\", but ntpgeo.fish has \"$f\""
options=0
for command in $commands -; do
	[ "$command" = - ] || grep -q \
	    "^complete -c ntpgeo -n __ntpgeo_needs_command -a $command -d " \
	    ntpgeo.fish || problem "ntpgeo.fish does not complete $command"
	want=$(awk -F '\t' -v c="$command" '$1 == c { print $2 }' "$tmp/lines")
	want=$(letters_of_text "$want" | tr -d '\n')
	have=$(letters_fish ntpgeo.fish __ntpgeo_using "$command" | tr -d '\n')
	[ "$want" = "$have" ] ||
	    problem "ntpgeo $command: the usage has \"$want\", but ntpgeo.fish completes \"$have\""
	options=$((options + ${#want}))
done

# The values the usage gives: stats windows, report hours, live layouts.
windows=$(grep '^ *WINDOW: ' "$tmp/usage" | values_of)
hours=$(grep '^  -s HOURS ' "$tmp/usage" | values_of)
layouts=$(grep '^  -o MODE ' "$tmp/usage" | values_of)
grep -qF "'__ntpgeo_args stats 0' -a '$windows' " ntpgeo.fish ||
    problem "ntpgeo.fish does not complete the windows $windows"
grep -qF -- "-s s -x -a '$hours' " ntpgeo.fish ||
    problem "ntpgeo.fish does not complete the hours $hours"
for file in ntpgeo.fish ntpgeoctl.fish; do
	grep -qF -- "-s o -x -a '$layouts' " "$file" ||
	    problem "$file does not complete the layouts $layouts"
done

# ntpgeoctl: its getopt strings, commands, -s values and tracking values.
c=$(sed -n 's/.*getopt(argc, argv, "\([^"]*\)").*/\1/p' src/ntpgeoctl.c)
f=$(echoed ntpgeoctl.fish __ntpgeoctl_optstring)
[ -n "$c" ] && [ "$c" = "$f" ] ||
    problem "src/ntpgeoctl.c's getopt string is \"$c\", but ntpgeoctl.fish has \"$f\""
c=$(sed -n 's/.*getopt(argc, argv, "\([^"]*\)").*/\1/p' src/attach.c)
f=$(echoed ntpgeoctl.fish __ntpgeoctl_live_optstring)
[ -n "$c" ] && [ "$c" = "$f" ] ||
    problem "src/attach.c's getopt string is \"$c\", but ntpgeoctl.fish has \"$f\""
want=$(letters_of_getopt "$(echoed ntpgeoctl.fish __ntpgeoctl_optstring)" |
    tr -d '\n')
have=$(letters_fish ntpgeoctl.fish __ntpgeoctl_using - | tr -d '\n')
[ "$want" = "$have" ] ||
    problem "ntpgeoctl: the options are \"$want\", but ntpgeoctl.fish completes \"$have\""
want=$(letters_of_getopt "$(echoed ntpgeoctl.fish __ntpgeoctl_live_optstring)" |
    tr -d '\n')
have=$(letters_fish ntpgeoctl.fish __ntpgeoctl_using live | tr -d '\n')
[ "$want" = "$have" ] ||
    problem "ntpgeoctl live: the options are \"$want\", but ntpgeoctl.fish completes \"$have\""
ctl_commands=$(sed 's/^usage://; s/\[[^]]*\]//g' "$tmp/ctl-usage" |
    awk '$1 == "ntpgeoctl" && $2 !~ /^-/ { print $2 }' | sort -u)
[ "$(printf '%s\n' "$ctl_commands" | grep -c .)" -ge 3 ] ||
    problem "commands not read from ntpgeoctl's usage: $ctl_commands"
for command in $ctl_commands; do
	grep -q "^complete -c ntpgeoctl -n __ntpgeoctl_needs_command -a $command -d " \
	    ntpgeoctl.fish || problem "ntpgeoctl.fish does not complete $command"
done
shows=$(sed -n 's/.* -s \([a-z|]*\)$/\1/p' "$tmp/ctl-usage" | tr '|' ' ')
for show in $shows; do
	grep -qF "printf '%s\t%s\n' $show " ntpgeoctl.fish ||
	    problem "ntpgeoctl.fish does not complete -s $show"
done
for value in $(sed -n 's/.* tracking \([a-z|]*\)$/\1/p' "$tmp/ctl-usage" |
    tr '|' ' '); do
	grep -qF "'__ntpgeoctl_args tracking 0' -a $value " ntpgeoctl.fish ||
	    problem "ntpgeoctl.fish does not complete tracking $value"
done

n=$(printf '%s\n' $commands | grep -c .)
if ! command -v fish >/dev/null 2>&1; then
	[ "$fail" = 0 ] || exit 1
	echo "test_fish: no fish, so only the tables were checked: $n commands, $options options"
	exit 0
fi

for file in ntpgeo.fish ntpgeoctl.fish; do
	fish --no-execute "$file" || problem "fish cannot read $file"
	if command -v fish_indent >/dev/null 2>&1; then
		fish_indent --check "$file" ||
		    problem "$file is not laid out as fish_indent lays it out"
	fi
done

mkdir "$tmp/completions" "$tmp/none" "$tmp/work" "$tmp/work/sub"
cp ntpgeo.fish ntpgeoctl.fish "$tmp/completions/"
: >"$tmp/work/plain"

# What fish completes for the command line $1, in $tmp/work, with only
# these files' completions: one a line, with its description after a tab.
# fish sources the files: fish 4.2 (the Linux test host's) does not
# autoload completions for complete -C in fish -c, as 4.9 does.
# fish_complete_path is an empty directory, so no installed copy is loaded
# beside them.
completions() {
	(cd "$tmp/work" && env XDG_CONFIG_HOME="$tmp/config" \
	    XDG_DATA_HOME="$tmp/data" fish --no-config -c \
	    'set fish_complete_path $argv[1]; for f in $argv[3..]; source $f; end; complete -C $argv[2]' \
	    "$tmp/none" "$1" "$tmp/completions/ntpgeo.fish" \
	    "$tmp/completions/ntpgeoctl.fish") 2>"$tmp/err"
	[ ! -s "$tmp/err" ] ||
	    problem "\"$1\": fish wrote errors: $(cat "$tmp/err")"
}

# The completions for the command line $1 must be $2: the words only,
# sorted, separated by spaces.
expect() {
	lines=$((lines + 1))
	got=$(completions "$1" | cut -f 1 | sort | tr '\n' ' ')
	got=${got% }
	[ "$got" = "$2" ] || problem "\"$1\" gives \"$got\", not \"$2\""
}

sorted() { printf '%s\n' "$@" | sort | tr '\n' ' ' | sed 's/ $//'; }

# The options of a command, as fish shows them: "-4 -6 -A ...".
dashed() {
	want=$(awk -F '\t' -v c="$1" '$1 == c { print $2 }' "$tmp/lines")
	letters_of_text "$want" | sed 's/^/-/' | sort | tr '\n' ' ' |
	    sed 's/ $//'
}

expect "ntpgeo " "$(sorted $commands)"
expect "ntpgeo -" "$(dashed -)"
expect "ntpgeo -n -" "$(dashed -)"
for command in $commands; do
	expect "ntpgeo $command -" "$(dashed "$command")"
done

# stats and country take their argument before or after the options;
# getopt(3) stops at it when it comes after them.
expect "ntpgeo stats " "$(sorted $windows)"
expect "ntpgeo stats -4 -A 4134 " "$(sorted $windows)"
expect "ntpgeo stats -c DE -D x.db " "$(sorted $windows)"
expect "ntpgeo stats 24h " ""
expect "ntpgeo stats 24h -" "$(dashed stats)"
expect "ntpgeo stats -4 24h -" ""
expect "ntpgeo country " ""
expect "ntpgeo country DE -" "$(dashed country)"

expect "ntpgeo top -s " "$(sorted $hours)"
expect "ntpgeo kinds -l 5 -s " "$(sorted $hours)"
expect "ntpgeo live -o " "$(sorted $layouts)"
expect "ntpgeo capture -D " "plain sub/"
expect "ntpgeo capture -a " "off plain sub/"
expect "ntpgeo kinds -C " "off plain sub/"
expect "ntpgeo top -l " ""
expect "ntpgeo status " ""
[ -n "$(completions "ntpgeo capture -i ")" ] ||
    problem "\"ntpgeo capture -i \" gives no interfaces"

expect "ntpgeoctl " "$(sorted $ctl_commands)"
expect "ntpgeoctl -" "-S -f -s"
expect "ntpgeoctl -s " "$(sorted $shows)"
expect "ntpgeoctl -s all " ""
expect "ntpgeoctl -S sock " "$(sorted $ctl_commands)"
expect "ntpgeoctl tracking " "off on"
expect "ntpgeoctl tracking on " ""
expect "ntpgeoctl tracking -" ""
expect "ntpgeoctl memory " ""
expect "ntpgeoctl live -" "-o -r"
expect "ntpgeoctl -S sock live -r 5 -" "-o -r"
expect "ntpgeoctl live -o " "$(sorted $layouts)"
expect "ntpgeoctl -S " "plain sub/"

[ "$fail" = 0 ] || exit 1
echo "test_fish: $n commands, $options options, $lines command lines completed as expected"
