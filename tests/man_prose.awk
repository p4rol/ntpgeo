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
# The prose of an mdoc page, one paragraph per line, for
# tests/sentence_check.awk. A paragraph ends at a section, a list item, a
# display or a .Pp. Displays (.Bd, .Dl, .D1) are commands and examples, not
# prose, so they are left out, and so are NAME and SYNOPSIS. Macro names are
# removed, a lone punctuation argument joins the word before it, Ns joins its
# neighbours, and an Nm with no name of its own is the page's name. With "sections", only the sections whose names match that
# regular expression are read.
#
#	awk -f tests/man_prose.awk ntpgeo.8
#	awk -v sections='^(DIAGNOSTICS|CAVEATS)$' -f tests/man_prose.awk ntpgeo.8

BEGIN {
	split("Ad An Ap Aq Ar Bq Brq Cd Cm Dq Dv Em Er Ev Fa Fl Fn Ft Ic Li " \
	    "Lk Mt Nm No Ns Op Pa Pq Ql Qq Sq Sx Sy Tn Ux Va Xr", m, " ")
	for (i in m)
		inline[m[i]] = 1
}

function flush()
{
	if (text ~ /[A-Za-z0-9]/)
		print text
	text = ""
}

function add(line,	n, i, w, out)
{
	gsub(/\\&/, "", line)
	gsub(/\\-/, "-", line)
	gsub(/\\\(em/, "-", line)
	gsub(/\\e/, "\\", line)
	if (line !~ /^\./) {
		text = text (text == "" ? "" : " ") line
		return
	}
	n = split(line, w, /[ \t]+/)
	out = ""
	glue = 0
	for (i = 2; i <= n; i++) {
		if (w[i] == "Nm" && (i == n || w[i + 1] ~ /^[.,;:)!?]+$/))
			w[i] = page
		else if (w[i] in inline) {
			if (w[i] == "Ns")
				glue = 1
			continue
		}
		if (w[i] ~ /^"/)
			gsub(/"/, "", w[i])
		if (w[i] ~ /^[.,;:)!?]+$/ || glue || out == "")
			out = out w[i]
		else
			out = out " " w[i]
		glue = 0
	}
	if (out == "")
		return
	if (text == "" || out ~ /^[.,;:)!?]/)
		text = text out
	else
		text = text " " out
}

/^\.\\"/ { next }
/^\.Dt / { page = tolower($2) }
/^\.Sh / {
	flush()
	name = $0
	sub(/^\.Sh /, "", name)
	on = name != "NAME" && name != "SYNOPSIS" &&
	    (sections == "" || name ~ sections)
	next
}
!on { next }
/^\.Bd/ { flush(); display = 1; next }
/^\.Ed/ { display = 0; next }
display { next }
/^\.(Dl|D1) / { flush(); next }
/^\.(Ss|Pp|It|Bl|El|Ta)( |$)/ {
	flush()
	if ($0 ~ /^\.It /) {
		# A tag's own text is a heading, not a sentence.
		next
	}
	next
}
{ add($0) }
END { flush() }
