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
# The man page must match the program: lint clean, every option, command,
# live key and default documented (and nothing documented that is not real),
# the synopsis in step with the usage text, and the report examples runnable.

set -eu
prog=$1
fixture=${2:?usage: test_man.sh PROGRAM FIXTURE}
case $fixture in /*) ;; *) fixture=$PWD/$fixture ;; esac
man=ntpgeo.8
fail=0
problem() { printf 'man page check failed: %s\n' "$*" >&2; fail=1; }

# Lint, including style warnings, for this page and its two companions.
lint=$(mandoc -Tlint -Wstyle "$man" ntpgeo.conf.5 ntpgeoctl.8 2>&1 || true)
[ -z "$lint" ] || problem "mandoc -Tlint -Wstyle reports:
$lint"

# The text of one section, from its .Sh line to the next.
section() { awk -v s=".Sh $1" '$0 == s { on = 1; next } /^\.Sh / { on = 0 } on' "$man"; }

# Options: the getopt string and the OPTIONS entries name the same letters.
getopt_letters=$(sed -n 's/^#define OPTIONS_GETOPT "\([^"]*\)"$/\1/p' src/options.c |
    tr -d ':' | fold -w1 | sort | tr -d '\n')
man_letters=$(section OPTIONS | sed -n 's/^\.It Fl \([A-Za-z0-9]\).*/\1/p' | sort | tr -d '\n')
[ "$getopt_letters" = "$man_letters" ] || problem "options: getopt has '$getopt_letters', OPTIONS has '$man_letters'"

# Commands: options_parse and the COMMANDS entries name the same commands.
# Commands are matched with strcmp, or listed in a table with their enum.
code_commands=$(grep -oE 'strcmp\(cmd, "[a-z]*"\)|\{"[a-z]*", COMMAND_' src/options.c | sed 's/[^"]*"\([a-z]*\)".*/\1/' | sort -u | tr '\n' ' ')
man_commands=$(section COMMANDS | sed -n 's/^\.It Cm \([a-z]*\).*/\1/p' | sort -u | tr '\n' ' ')
[ "$code_commands" = "$man_commands" ] || problem "commands: code has '$code_commands', COMMANDS has '$man_commands'"

# Synopsis and usage list the same commands in the same order.
usage_commands=$("$prog" -h 2>&1 | grep -o '^  ntpgeo [A-Za-z-]*' | awk '{print $2}' | tr '\n' ' ' || true)
synopsis_commands=$(section SYNOPSIS | awk '/^\.Nm$/ { getline; if ($1 == ".Cm") print $2; else if ($1 == ".Fl") print "-" $2 }' | tr '\n' ' ')
[ "$usage_commands" = "$synopsis_commands" ] || problem "synopsis '$synopsis_commands' differs from usage '$usage_commands'"

# A report's COMMANDS entry names only options its synopsis lists. Until
# 3.94.0 top named -n (now -l), and kinds named -p, which it refuses, but not
# -l in its synopsis. The options of a synopsis line: "Fl x", "Fl xyz" and
# the "| 6" of "Fl 4 | 6".
flags_of() {
	awk -v cmd="$1" -v mode="$2" '
	mode == "synopsis" && /^\.Nm$/ { getline; on = ($1 == ".Cm" && $2 == cmd); next }
	mode == "commands" && /^\.It Cm / { on = ($3 == cmd || ($3 == "" && $2 == cmd)); next }
	mode == "commands" && /^\.It / { on = 0 }
	on {
		for (i = 1; i < NF; i++) {
			if ($i == "Fl" || $i == ".Fl") { w = $(i + 1); gsub(/[^A-Za-z0-9]/, "", w)
				for (k = 1; k <= length(w); k++) print substr(w, k, 1) }
			if ($i == "|" && $(i + 1) ~ /^[0-9A-Za-z]$/) print $(i + 1)
		}
	}' | sort -u | tr -d '\n'
}
for cmd in top countries country rate stats status vacuum kinds; do
	listed=$(section SYNOPSIS | flags_of "$cmd" synopsis)
	named=$(section COMMANDS | flags_of "$cmd" commands)
	for f in $(printf '%s' "$named" | fold -w1); do
		case $listed in *"$f"*) ;; *) problem "COMMANDS entry of $cmd names -$f, which its synopsis lacks ('$listed')" ;; esac
	done
done
# stats is narrowed with -4 and -6; until 3.94.0 its entry said -f.
case $(section COMMANDS | flags_of stats commands) in
*4*6*) ;; *) problem "the stats entry does not name -4 and -6" ;;
esac

# Live keys: every key the UI handles is in the key list, and every
# single-character key listed is handled. Named keys come from the terminal.
handled=$( { grep -o "c == '[^']*'" src/ui_context.c | sed "s/c == '\(.*\)'/\1/" | grep -v '^\\'; printf '1\n6\n'; } | sort -u | tr '\n' ' ')
listed=$(awk '/^\.Ss Keys/ { on = 1; next } /^\.S[sh] / { on = 0 } on && /^\.It Ic / { sub(/^\.It Ic /, ""); print }' "$man" |
    sed 's/\\&//g; s/ No - Ic / /; s/ Ic / /g; s/,/ /g' | tr ' ' '\n' | grep -x '.' | sort -u | tr '\n' ' ')
for key in $handled; do
	case " $listed " in *" $key "*) ;; *) problem "key '$key' is handled but not documented" ;; esac
done
for key in $listed; do
	case " $handled " in *" $key "*) ;; *) problem "key '$key' is documented but not handled" ;; esac
done

# Defaults in options.h appear in the page.
for name in DEFAULT_DB DEFAULT_GEOIP DEFAULT_ASN_MODE DEFAULT_ASN_URL DEFAULT_PEERINGDB DEFAULT_CONF DEFAULT_CONTROL DEFAULT_CLOUDS; do
	value=$(sed -n "s/^#define $name \"\(.*\)\"/\1/p" src/options.h)
	grep -qF -- "$value" "$man" || problem "default $name ($value) is not in the page"
done
grep -q 'default is 2 seconds' "$man" && grep -q 'DEFAULT_UPDATE_INTERVAL 2$' src/options.h ||
    problem "refresh default must be 2 seconds in both src/options.h and the page"
grep -q '^16M\.$' "$man" && grep -q 'DEFAULT_BPF_BUFFER (16U \* 1024U \* 1024U)' src/options.h ||
    problem "buffer default must be 16M in both src/options.h and the page"

# Each path setting's compiled default is the one ntpgeo.conf(5) gives and
# the example file shows (3.65.0: the example named an old path).
for pair in "capture database:DEFAULT_DB" "country database:DEFAULT_GEOIP" \
    "network database:DEFAULT_ASN_MODE" "network names:DEFAULT_PEERINGDB" \
    "kind database:DEFAULT_CLOUDS" "registry database:DEFAULT_REGISTRY"; do
	keyword=${pair%%:*}
	value=$(sed -n "s/^#define ${pair#*:} \"\(.*\)\"/\1/p" src/options.h)
	[ -n "$value" ] || problem "no ${pair#*:} in src/options.h"
	grep -qxF "#$keyword \"$value\"" pkg/ntpgeo.conf ||
	    problem "pkg/ntpgeo.conf: $keyword is not shown with its default $value"
	awk -v k=".It Ic $keyword Ar" -v v=".Pa $value" '
	    index($0, k) == 1 { on = 1; next } /^\.It / { on = 0 }
	    on && index($0, v) == 1 { found = 1 } END { exit !found }' ntpgeo.conf.5 ||
	    problem "ntpgeo.conf.5: $keyword does not give the default $value"
done
grep -q '^#network database from' pkg/ntpgeo.conf && problem "pkg/ntpgeo.conf shows a deprecated setting"

# The interface depends on the setup, so it has no compiled default
# (3.84.0): the example sets it, and is the only active line there.
grep -q 'DEFAULT_IFACE' src/options.h && problem "src/options.h has a compiled-in capture interface again"
active=$(grep -v '^[[:space:]]*#' pkg/ntpgeo.conf | grep -v '^[[:space:]]*$' || true)
printf '%s\n' "$active" | grep -qx 'capture on [A-Za-z0-9.]*' && [ "$(printf '%s\n' "$active" | wc -l | tr -d ' ')" = 1 ] ||
    problem "pkg/ntpgeo.conf must set capture on and nothing else: $active"
for f in "$man" ntpgeo.conf.5; do
	awk '/default is$/ { d = 1; next } d && /pppoe0/ { found = 1 } { d = 0 } END { exit !found }' "$f" &&
	    problem "$f still gives pppoe0 as the default interface"
done

# The kinds the helper writes are all named in FILES and in its own
# description; elsewhere kinds are described, not listed, so adding one
# changes only those two places.
files=$(section FILES | tr '\n' ' ')
doc=$(sed -n '/^"""/,/^"""/p' pkg/ntpgeo-kinds | tr '\n' ' ')
names=$(sed -n '/^KINDS = /,/))$/p' pkg/ntpgeo-kinds | grep -o '("[a-z0-9-]*", "[^"]*"' | sed 's/^("[^"]*", "//; s/"$//')
[ "$(printf '%s\n' "$names" | wc -l | tr -d ' ')" -ge 31 ] || problem "kinds not read from the helper: $names"
missing=$(printf '%s\n' "$names" | while IFS= read -r name; do
	# The prose says "Tor exit list" and "every running Tor relay".
	want=${name%s}
	printf '%s' "$files" | grep -qF -- "$want" || echo "kind $name is not in FILES"
	printf '%s' "$doc" | grep -qF -- "$want" || echo "kind $name is not in the helper's description"
done)
[ -z "$missing" ] || problem "$(printf '%s' "$missing" | tr '\n' ';')"
outside=$(awk '/^\.Sh FILES/ { on = 1 } /^\.Sh / && !/FILES/ { on = 0 } !on' "$man")
for name in "Oracle Cloud" DigitalOcean iCloud Googlebot GPTBot Hetzner Leaseweb Starlink Censys; do
	case $outside in *"$name"*) problem "ntpgeo.8 names $name outside FILES" ;; esac
	for f in ntpgeo.conf.5 src/ui_help.c README.md; do
		grep -qF "$name" "$f" && problem "$f names $name: describe kinds, list them only in ntpgeo.8 FILES"
	done
done

# Every state change a capture logs is documented.
events=$(grep -oE '"(capture|database|disk|addresses|daily|events): [^"%(]*' src/log_events.c | sed 's/^"//; s/ *$//')
[ "$(printf '%s\n' "$events" | wc -l | tr -d ' ')" -ge 12 ] || problem "syslog messages not read: $events"
undocumented=$(printf '%s\n' "$events" | while IFS= read -r message; do
	grep -qF -- "$message" "$man" || echo "$message"
done)
[ -z "$undocumented" ] || problem "syslog messages not in the page: $(printf '%s' "$undocumented" | tr '\n' ';')"

# Pages: the count in words, the list and the enum agree.
pages=$(section "LIVE DISPLAY" | grep -c '^\.It Sy [0-9]')
code_pages=$(awk '/UI_PAGE_COUNTRY = 1/ { on = 1 } on && /UI_PAGE_COUNT =/ { exit } on { n++ } END { print n }' src/ui_context.h)
[ "$pages" = "$code_pages" ] || problem "pages: LIVE DISPLAY lists $pages, src/ui_context.h has $code_pages"
word=$(echo one two three four five six seven eight nine | cut -d' ' -f"$pages")
if grep -E '(display with|display has) [a-z]+ pages' "$man" | grep -v " $word pages"; then
	problem "the page count in words is not $word"
fi

# Vocabulary: retired labels stay out of the page.
if grep -nE 'DataPkts|Data pkts|Pkt/src|Pkts/src|M3/src|Data%|Src%|ACTIVE5|SOURCES \(retained\)|Phase [0-9]' "$man"; then
	problem "retired labels or development phases in the page"
fi

# Each numbered step, in any of the three pages, is one instruction of at most
# 20 words (docs/writing.md). Only the step's own text counts: what follows its
# .Dl, .Bd or .Pp is the command and the notes on it.
steps()
{
	cat "$man" ntpgeoctl.8 ntpgeo.conf.5 | awk '
		function flush() { if (text != "") print text; text = ""; on = 0 }
		/^\.Bl -enum/ { list = 1; next }
		list && /^\.El/ { flush(); list = 0; next }
		list && /^\.It/ { flush(); on = 1; next }
		list && /^\.(Dl|Bd|Pp)/ { flush(); next }
		on {
			line = $0
			if (line ~ /^\./) {
				sub(/^\.[A-Za-z]+ */, "", line)
				gsub(/(^| )(Fl|Ar|Cm|Pa|Ic|Ql|Xr|Nm|Pq|Dq|Sx|Lk|Sy) /, " ", line)
				sub(/^ +/, "", line)
			}
			gsub(/\\&/, "", line)
			if (text == "" || line ~ /^[.,;:)]/) text = text line
			else text = text " " line
		}'
}
section "GETTING STARTED" | grep -q '^\.Bl -enum' ||
    problem "no numbered steps in GETTING STARTED"
[ -n "$(steps)" ] || problem "numbered steps not read"

# GETTING STARTED names every setup script the package installs, and counts
# them right: from 3.52.0 to 3.88.0 it said four, and there were five.
scripts=$(ls pkg/setup-*.sh | wc -l | tr -d ' ')
for script in pkg/setup-*.sh; do
	section "GETTING STARTED" | grep -qF "$(basename "$script")" ||
	    problem "GETTING STARTED does not name $(basename "$script")"
done
count=$(echo one two three four five six seven eight nine | cut -d' ' -f"$scripts")
section "GETTING STARTED" | grep -q "installs $count setup scripts" ||
    problem "GETTING STARTED does not say it installs $count setup scripts"
long=$(steps | awk -v limit=20 -v most=1 -v name="step" -f tests/sentence_check.awk)
[ -z "$long" ] || problem "$long"

# Sentences of at most 25 words in DIAGNOSTICS and CAVEATS, and in the whole of
# the two companion pages (docs/writing.md).
long=$(
	awk -v sections='^(DIAGNOSTICS|CAVEATS)$' -f tests/man_prose.awk "$man" |
	    awk -v limit=25 -v name="$man" -f tests/sentence_check.awk
	for page in ntpgeoctl.8 ntpgeo.conf.5; do
		awk -f tests/man_prose.awk "$page" |
		    awk -v limit=25 -v name="$page" -f tests/sentence_check.awk
	done)
[ -z "$long" ] || problem "$long"
prose=$(awk -v sections='^DIAGNOSTICS$' -f tests/man_prose.awk "$man" | grep -c .)
[ "$prose" -ge 30 ] || problem "DIAGNOSTICS prose not read: $prose paragraphs"

# DIAGNOSTICS and tests/diagnostics.list agree both ways, and each message
# listed is one the program prints, so an entry cannot outlive its message
# (docs/writing.md). The list's "-" marks a message that is not ntpgeo's own.
list=tests/diagnostics.list
tab=$(printf '\t')
items=$(awk '/^\.Sh DIAGNOSTICS/ { on = 1 } on && /^\.El/ { exit }
    on && /^\.It / { sub(/^\.It /, ""); gsub(/\\-/, "-")
	n = split($0, a, / , /); for (i = 1; i <= n; i++) print a[i] }' "$man")
strings=$(grep -ohE '"([^"\\]|\\.)*"' src/*.c)
diagnostics=$(
	printf '%s\n' "$items" | while IFS= read -r item; do
		grep -v '^#' "$list" | cut -f1 | grep -qxF -- "$item" ||
		    echo "DIAGNOSTICS explains \"$item\", which $list does not list;"
	done
	grep -v '^#' "$list" | while IFS="$tab" read -r item message; do
		printf '%s\n' "$items" | grep -qxF -- "$item" ||
		    echo "DIAGNOSTICS does not explain \"$item\";"
		[ "$message" = - ] || printf '%s\n' "$strings" | grep -qF -- "$message" ||
		    echo "the program has no message \"$message\";"
	done)
[ "$(printf '%s\n' "$items" | grep -c .)" -ge 15 ] || problem "DIAGNOSTICS entries not read: $items"
[ -z "$diagnostics" ] || problem "$diagnostics"

# Report examples run against a disposable database.
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-man.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
(cd "$work" && "$fixture" empty >/dev/null)
examples=$(section EXAMPLES | sed -nE 's/^\.Dl # ntpgeo ((top|countries|country|rate|stats|status)( .*)?)$/\1/p')
[ -n "$examples" ] || problem "no report examples found"
printf '%s\n' "$examples" | while read -r example; do
	# shellcheck disable=SC2086
	if ! "$prog" $example -D "$work/fixture.db" >"$work/out" 2>&1; then
		printf 'man page check failed: example "ntpgeo %s" exited non-zero:\n' "$example" >&2
		cat "$work/out" >&2
		exit 1
	fi
done || fail=1

[ "$fail" -eq 0 ] || exit 1
printf 'man page checks passed: lint, options, commands, synopsis, keys, pages, defaults, vocabulary, examples\n'
