#!/bin/sh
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
getopt_letters=$(sed -n 's/^#define OPTIONS_GETOPT "\([^"]*\)"$/\1/p' options.c |
    tr -d ':' | fold -w1 | sort | tr -d '\n')
man_letters=$(section OPTIONS | sed -n 's/^\.It Fl \([A-Za-z0-9]\).*/\1/p' | sort | tr -d '\n')
[ "$getopt_letters" = "$man_letters" ] || problem "options: getopt has '$getopt_letters', OPTIONS has '$man_letters'"

# Commands: options_parse and the COMMANDS entries name the same commands.
code_commands=$(grep -o 'strcmp(cmd, "[a-z]*")' options.c | sed 's/.*"\(.*\)".*/\1/' | sort -u | tr '\n' ' ')
man_commands=$(section COMMANDS | sed -n 's/^\.It Cm \([a-z]*\).*/\1/p' | sort -u | tr '\n' ' ')
[ "$code_commands" = "$man_commands" ] || problem "commands: code has '$code_commands', COMMANDS has '$man_commands'"

# Synopsis and usage list the same commands in the same order.
usage_commands=$("$prog" -h 2>&1 | grep -o '^  ntpgeo [A-Za-z-]*' | awk '{print $2}' | tr '\n' ' ' || true)
synopsis_commands=$(section SYNOPSIS | awk '/^\.Nm$/ { getline; if ($1 == ".Cm") print $2; else if ($1 == ".Fl") print "-" $2 }' | tr '\n' ' ')
[ "$usage_commands" = "$synopsis_commands" ] || problem "synopsis '$synopsis_commands' differs from usage '$usage_commands'"

# Live keys: every key the UI handles is in the key list, and every
# single-character key listed is handled. Named keys come from the terminal.
handled=$( { grep -o "c == '[^']*'" ui_context.c | sed "s/c == '\(.*\)'/\1/" | grep -v '^\\'; printf '1\n7\n'; } | sort -u | tr '\n' ' ')
listed=$(awk '/^\.Ss Keys/ { on = 1; next } /^\.S[sh] / { on = 0 } on && /^\.It Ic / { sub(/^\.It Ic /, ""); print }' "$man" |
    sed 's/\\&//g; s/ No - Ic / /; s/ Ic / /g; s/,/ /g' | tr ' ' '\n' | grep -x '.' | sort -u | tr '\n' ' ')
for key in $handled; do
	case " $listed " in *" $key "*) ;; *) problem "key '$key' is handled but not documented" ;; esac
done
for key in $listed; do
	case " $handled " in *" $key "*) ;; *) problem "key '$key' is documented but not handled" ;; esac
done

# Defaults in options.h appear in the page.
for name in DEFAULT_DB DEFAULT_GEOIP DEFAULT_ASN_MODE DEFAULT_ASN_URL DEFAULT_PEERINGDB DEFAULT_IFACE DEFAULT_CONF DEFAULT_CONTROL DEFAULT_CLOUDS; do
	value=$(sed -n "s/^#define $name \"\(.*\)\"/\1/p" options.h)
	grep -qF -- "$value" "$man" || problem "default $name ($value) is not in the page"
done
grep -q 'default is 2 seconds' "$man" && grep -q 'DEFAULT_UPDATE_INTERVAL 2$' options.h ||
    problem "refresh default must be 2 seconds in both options.h and the page"
grep -q '^16M\.$' "$man" && grep -q 'DEFAULT_BPF_BUFFER (16U \* 1024U \* 1024U)' options.h ||
    problem "buffer default must be 16M in both options.h and the page"

# Vocabulary: retired labels stay out of the page.
if grep -nE 'DataPkts|Data pkts|Pkt/src|Pkts/src|M3/src|Data%|Src%|ACTIVE5|SOURCES \(retained\)|Phase [0-9]' "$man"; then
	problem "retired labels or development phases in the page"
fi

# Report examples run against a disposable database.
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-man.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
(cd "$work" && "$fixture" empty >/dev/null)
examples=$(section EXAMPLES | sed -nE 's/^\.Dl # ntpgeo ((top|countries|country|rate|stats|population|status)( .*)?)$/\1/p')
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
printf 'man page checks passed: lint, options, commands, synopsis, keys, defaults, vocabulary, examples\n'
