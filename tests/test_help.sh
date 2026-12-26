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
# The help against the program: the same sections on every page, everything
# on screen and every key explained, page numbers right, and nothing that is
# gone. Then each check against a copy with one thing wrong: it must fail,
# and for its own reason.
set -eu
work=$(mktemp -d "${TMPDIR:-/tmp}/ntpgeo-help.XXXXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
fail() { printf 'help test failed: %s\n' "$*" >&2; exit 1; }

# The entries of one array in ui_help.c, one to a line.
entries()
{
	awk -v name="$1" '
		$0 ~ "^static const char \\*const " name "\\[\\]" { on = 1; next }
		on && /NULL};/ { exit }
		on {
			sub(/^ */, ""); ended = /",$/
			sub(/,$/, ""); sub(/^"/, ""); sub(/"$/, "")
			printf "%s%s", $0, ended ? "\n" : ""
		}' src/ui_help.c
}

# The strings of a C array of column names.
headers()
{
	awk -v name="$2" '
		index($0, name) { on = 1 }
		on { print }
		on && /};/ { exit }' "$1" | grep -oE '"[^"]+"' | tr -d '"'
}

# Lines of FILE's section NAME.
section()
{
	awk -v want="# $2" '/^# / { on = $0 == want } on && !/^# /' "$1"
}

# The characters a page's key function tests for.
page_keys()
{
	awk -v name="$1" '
		$0 ~ "^" name "\\(" { on = 1 }
		on { print }
		on && /^}/ { exit }' src/ui_context.c |
	    grep -oE "c == '[^']+'" | sed "s/c == '//; s/'\$//" | sort -u
}

check()
{
	for page in country networks sources protocol health kinds; do
		entries "${page}_help" >"$work/$page"
		[ -s "$work/$page" ] || echo "no ${page}_help"
		sections=$(grep '^# ' "$work/$page" | tr '\n' ';')
		want="# What this page shows;# A little background;# What's on screen;# Other views;# Good to know;# Keys on this page;"
		[ "$sections" = "$want" ] || echo "$page has other sections: $sections"
		section "$work/$page" "Keys on this page" | grep '^- ' |
		    grep -vE '^- [^:]+: ' | sed "s/^/$page key without a colon: /"
		section "$work/$page" "What's on screen" >"$work/screen"
		section "$work/$page" "Keys on this page" >"$work/keys"
		case $page in
		country) names=$(headers src/ui_page_country.c 'country_headers[') ;;
		networks) names=$(headers src/ui_page_networks.c 'network_labels[') ;;
		sources) names=$(headers src/ui_page_sources.c 'source_headers[') ;;
		kinds) names=$(headers src/ui_page_kinds.c 'headers[KINDS_COLUMNS]') ;;
		protocol) names=$({
			headers src/ui_page_protocol.c 'version_headers['
			sed -n '/^protocol_counts(/,/^}/p; /^protocol_drop(/,/^}/p' src/ui_page_protocol.c |
			    grep -oE '"[A-Z][A-Za-z0-9 +]+"'; } | tr -d '"') ;;
		health) names=$(grep -oE 'health_line\(ctx, "[A-Z][a-z]+"' src/ui_page_health.c |
			    sed 's/.*"\(.*\)"/\1/' | sort -u) ;;
		esac
		printf '%s\n' "$names" | while read -r name; do
			case $name in NTPv2 | NTPv3 | "") continue ;; esac
			grep -qF -- "$name" "$work/screen" || echo "$page does not explain $name"
		done
		# A ranked table's columns are explained in the order they appear.
		case $page in country | networks | sources | kinds)
			last=0
			printf '%s\n' "$names" | while read -r name; do
				case $name in NTPv2 | NTPv3 | NTPv4 | "") continue ;; esac
				at=$(awk -v n="- $name" 'index($0, n ":") == 1 ||
				    index($0, n " ") == 1 { print NR; exit }' "$work/screen")
				[ -n "$at" ] || continue
				[ "$at" -gt "$last" ] ||
				    echo "$page explains $name out of the table's order"
				last=$at
			done ;;
		esac
		printf '%s\n' "$(page_keys "${page}_key")" | while read -r key; do
			# { and } are in Moving around, for every page.
			case $key in "" | "{" | "}") continue ;; esac
			grep -qE "^- (.*[ ,])?$(printf '%s' "$key" | sed 's/[][]/\\&/g')[:, ]" "$work/keys" ||
			    echo "$page does not list its $key key"
		done
	done

	# Each "page N" names something that is on that page.
	for pair in 1:country 2:ASN 3:address 4:kinds 5:total 6:.; do
		number=${pair%%:*}
		word=${pair#*:}
		cat "$work"/country "$work"/networks "$work"/sources "$work"/protocol \
		    "$work"/health "$work"/kinds | grep -iE "page $number([^0-9]|$)" |
		    grep -viE "$word|pages" | sed "s/^/page $number named for something else: /"
	done
	grep -qF 'see Page 5' src/ui_page_protocol.c && echo "Protocol sends you to itself"

	# The page numbers in Moving around, in the order the pages have.
	order=$(entries moving_help | grep '^- 1 to 6:' |
	    grep -oE '[1-6] [A-Z][a-z]+' | sed 's/^[1-6] //' | tr 'A-Z' 'a-z' |
	    tr '\n' ' ')
	pages=$(awk '/UI_PAGE_COUNTRY = 1/ { on = 1 } on && /UI_PAGE_COUNT =/ { exit } on' \
	    src/ui_context.h | grep -oE 'UI_PAGE_[A-Z]+' | sed 's/UI_PAGE_//' |
	    tr 'A-Z' 'a-z' | tr '\n' ' ')
	[ "$order" = "$pages" ] ||
	    echo "Moving around lists the pages out of order: $order"

	# Health: every row and column of the technical view and the rates,
	# explained under Other views, and each table under its own heading.
	section "$work/health" "Other views" >"$work/technical"
	{
		grep -oE 'health_(count|value)_row\([^,]+, *"[^"]+"' src/ui_page_health.c
		grep -oE 'ui_pair\(ctx, "[^"]+"' src/ui_page_health.c
	} | sed 's/.*"\(.*\)"/\1/' >"$work/rows"
	for array in 'gap_names[]' 'snapshot_names[]' 'protocol[] =' \
	    'parser[] =' 'labels[] =' 'count_headers[]' 'value_headers[]' \
	    'check_headers[]' 'reason_headers[]' 'lookup_headers[]' \
	    'data_headers[]' '{"Metric"' '{"Window"'; do
		headers src/ui_page_health.c "$array"
	done >>"$work/rows"
	sort -u "$work/rows" | while read -r name; do
		grep -qF -- "$name" "$work/technical" ||
		    echo "health does not explain $name"
	done
	headers src/ui_page_health.c 'health_section_names[' | while read -r name; do
		grep -qxF "## $name" "$work/health" ||
		    echo "health has no heading for $name"
	done

	# Each cause of LOSS/FAILURE named in the Status line's help.
	status=$(grep '^- Status:' "$work/health")
	awk '/degraded = view\./ { on = 1 } on && /view\.health =/ { exit } on' \
	    src/ntpgeo.c | grep -oE 'view\.[a-z_0-9]+' | sed 's/view\.//' |
	    sort -u | while read -r field; do
		case $field in
		bpf_drop) word="BPF drops" ;;
		commits_failed) word="Writes failed" ;;
		dropped) word="Jobs dropped" ;;
		accounting_failed) word="Accounting failures" ;;
		asn_failures) word="Network allocation" ;;
		source_rejections) word="Rejected" ;;
		source_failures) word="address tracking failures" ;;
		gaps) word="first eight checks" ;;
		*) word="" ;;
		esac
		if [ -z "$word" ] || ! printf '%s\n' "$status" | grep -qF -- "$word"; then
			echo "Status does not explain $field"
		fi
	done

	# Said once, in the shared sections.
	[ "$(grep -c 'on the next column to the' src/ui_help.c)" -le 1 ] ||
	    echo "the sort is explained more than once"
	for name in top sorting searching words moving; do
		grep -qE "^(.*[ {])?${name}_help[,}]" src/ui_help.c ||
		    echo "$name is not on every page"
	done
	entries moving_help | grep -qF '{ and }:' || echo "Moving around has no { and }"

	# Things that are gone, and UK spelling.
	if grep -nE 'Hosting networks|geoipupdate|MaxMind|Categories line|Top 3|Busiest shown|organiz|ynchroniz|ecogniz|[^a-z_]color|ehavior' src/ui_help.c >&2; then
		echo "help names something gone, or spells it the American way"
	fi
	if grep -nE '"[^"]*(rganiz|ynchroniz|ecogniz|ehavior)[^"]*"' src/ui_*.c src/reports.c >&2; then
		echo "a string on screen is spelt the American way"
	fi

	# Sentences of at most 25 words (docs/writing.md), in every help array.
	for name in $(grep -oE '^static const char \*const [a-z_]+_help\[\]' src/ui_help.c |
	    sed -E 's/.* ([a-z_]+)\[\]$/\1/'); do
		entries "$name" | grep -v '^#' |
		    awk -v limit=25 -v name="$name" -f tests/sentence_check.awk
	done
	return 0
}

problems=$(check)
[ -z "$problems" ] || fail "$problems"

mkdir "$work/tree" "$work/tree/src" "$work/tree/tests"
cp src/*.c src/*.h "$work/tree/src/"
cp tests/test_help.sh tests/sentence_check.awk "$work/tree/tests/"
cd "$work/tree"

broken()
{
	label=$1 want=$2 file=$3 change=$4
	cp "$file" "$work/saved"
	eval "$change"
	if cmp -s "$file" "$work/saved"; then fail "$label: nothing was changed"; fi
	problems=$(check)
	case $problems in *"$want"*) ;; *) fail "$label: not noticed, or for another reason: $problems" ;; esac
	cp "$work/saved" "$file"
}

# shellcheck disable=SC2016
broken "a section gone" "kinds has other sections" src/ui_help.c \
    'sed "/kinds_help/,/NULL};/s/# Other views/# Elsewhere/" "$work/saved" >src/ui_help.c'
broken "a new column" "sources does not explain Port" src/ui_page_sources.c \
    'sed "s/\"ASN\", *\$/\"Port\", \"ASN\",/" "$work/saved" >src/ui_page_sources.c'
broken "columns explained out of order" "sources explains Network out of the table's order" src/ui_page_sources.c \
    'sed "s/\"Network\", \"Address\"/\"Address\", \"Network\"/" "$work/saved" >src/ui_page_sources.c'
broken "a new count" "protocol does not explain LOST" src/ui_page_protocol.c \
    'sed "s/ui_pair(ctx, \"INVALID\"/ui_pair(ctx, \"LOST packets\"/" "$work/saved" >src/ui_page_protocol.c'
broken "a new Health line" "health does not explain Fans" src/ui_page_health.c \
    'sed "s/health_line(ctx, \"Memory\"/health_line(ctx, \"Fans\"/" "$work/saved" >src/ui_page_health.c'
broken "a new technical row" "health does not explain Fan speed" src/ui_page_health.c \
    'sed "s/\"Full batches\"/\"Fan speed\"/" "$work/saved" >src/ui_page_health.c'
broken "a table without its heading" "health has no heading for Capture" src/ui_help.c \
    'sed "s/\"## Capture\",/\"Capture\",/" "$work/saved" >src/ui_help.c'
broken "the pages out of order" "lists the pages out of order" src/ui_help.c \
    'sed "s/\"Kinds, 5 Protocol, 6 Health\./\"Protocol, 5 Health, 6 Kinds./" "$work/saved" >src/ui_help.c'
broken "a new cause of LOSS/FAILURE" "Status does not explain ipv6_data" src/ntpgeo.c \
    'sed "s/view.asn_failures != 0 ||/view.asn_failures != 0 || view.ipv6_data != 0 ||/" "$work/saved" >src/ntpgeo.c'
broken "a new key" "networks does not list its x key" src/ui_context.c \
    "sed \"/^networks_key/,/^}/s/c == 'g'/c == 'x'/\" \"\$work/saved\" >src/ui_context.c"
broken "a key without a colon" "key without a colon" src/ui_help.c \
    'sed "/kinds_help/,/NULL};/s/- d: show the selected/- d shows the selected/" "$work/saved" >src/ui_help.c'
broken "the wrong page" "page 5 named for something else" src/ui_help.c \
    'sed "s/asking a client/asking a client on page 5/" "$work/saved" >src/ui_help.c'
broken "Protocol to itself" "Protocol sends you to itself" src/ui_page_protocol.c \
    'echo "/* see Page 5 */" >>src/ui_page_protocol.c'
broken "a shared section dropped" "searching is not on every page" src/ui_help.c \
    'sed "s/searching_help, words_help/words_help/" "$work/saved" >src/ui_help.c'
broken "the sort twice" "explained more than once" src/ui_help.c \
    'echo "/* on the next column to the */" >>src/ui_help.c'
broken "something gone" "something gone" src/ui_help.c \
    'echo "/* Run geoipupdate */" >>src/ui_help.c'
broken "American spelling" "American way" src/ui_help.c \
    'echo "/* organization */" >>src/ui_help.c'
broken "American on screen" "American way" src/ui_page_protocol.c \
    'sed "s/unsynchronised/unsynchronized/" "$work/saved" >src/ui_page_protocol.c'
broken "a long sentence" "kinds_help: 27 words (limit 25)" src/ui_help.c \
    'sed "s/data centre or a code\./data centre, a code or anything else the provider chose, or a name that only its own staff and tools understand./" "$work/saved" >src/ui_help.c'
echo "help checks passed: sections, columns and their order, counts, keys, pages, shared text, retired words, every Health row, page order, Status causes, sentence length; 19 kinds of wrong help noticed"
