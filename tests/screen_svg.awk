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
# Draws one frame of the live display, as bench_ui --preview prints it with
# NTPGEO_UI_COLOR set, as an SVG picture of a terminal window. Only the
# styles in ui_presentation.h are read: SGR 0, 1, 4, 31, 32, 33 and 36;
# the cursor controls are dropped. Each line keeps its blanks
# (white-space: pre) and is spaced to its exact width (textLength), so the
# columns line up whatever monospace font the browser picks.
# Usage: awk -v cols=100 -v title=TEXT -f screen_svg.awk

function esc(s) {
	gsub(/&/, "\\&amp;", s)
	gsub(/</, "\\&lt;", s)
	gsub(/>/, "\\&gt;", s)
	return s
}

# The attributes of the current style, for a tspan; "" when plain.
function attrs(    a) {
	a = ""
	if (fg != "")
		a = a " fill=\"" fg "\""
	else if (bold)
		a = a " fill=\"" bright "\""
	if (bold)
		a = a " font-weight=\"bold\""
	if (under)
		a = a " text-decoration=\"underline\""
	return a
}

function sgr(codes,    n, part, i) {
	n = split(codes, part, ";")
	if (n == 0) {
		n = 1
		part[1] = "0"
	}
	for (i = 1; i <= n; i++) {
		if (part[i] == "" || part[i] == "0") {
			bold = under = 0
			fg = ""
		} else if (part[i] == "1")
			bold = 1
		else if (part[i] == "4")
			under = 1
		else if (part[i] in color)
			fg = color[part[i]]
		else {
			print "screen_svg.awk: unknown style " part[i] > "/dev/stderr"
			failed = 1
			exit 1
		}
	}
}

BEGIN {
	if (cols == "")
		cols = 100
	if (title == "")
		title = "ntpgeo"
	color["31"] = "#e06c75"
	color["32"] = "#98c379"
	color["33"] = "#e5c07b"
	color["36"] = "#56b6c2"
	bright = "#ffffff"
	cw = 8.4
	lh = 18
	pad = 14
	bar = 30
	n = 0
}

{
	line = $0
	out = ""
	length_chars = 0
	open = 0
	while (line != "") {
		if (match(line, /\033\[[0-9;]*[A-Za-z]/)) {
			text = substr(line, 1, RSTART - 1)
			code = substr(line, RSTART + 2, RLENGTH - 3)
			kind = substr(line, RSTART + RLENGTH - 1, 1)
			line = substr(line, RSTART + RLENGTH)
		} else {
			text = line
			kind = ""
			line = ""
		}
		if (text != "") {
			a = attrs()
			out = out (a == "" ? esc(text) : "<tspan" a ">" esc(text) "</tspan>")
			length_chars += length(text)
		}
		if (kind == "m")
			sgr(code)
	}
	# Trailing blanks carry nothing and would stretch the line.
	while (out ~ / $/) {
		sub(/ $/, "", out)
		length_chars--
	}
	rows[++n] = out
	widths[n] = length_chars
}

END {
	if (failed)
		exit 1
	width = int(cols * cw + 2 * pad + 0.5)
	height = bar + pad + n * lh + pad
	printf "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"%d\" " \
	    "height=\"%d\" viewBox=\"0 0 %d %d\" role=\"img\" " \
	    "aria-label=\"%s\">\n", width, height, width, height, esc(title)
	printf "<rect width=\"%d\" height=\"%d\" rx=\"8\" fill=\"#1e2127\"/>\n",
	    width, height
	printf "<rect width=\"%d\" height=\"%d\" rx=\"8\" fill=\"#2c313a\"/>\n",
	    width, bar
	printf "<rect y=\"%d\" width=\"%d\" height=\"8\" fill=\"#2c313a\"/>\n",
	    bar - 8, width
	printf "<circle cx=\"18\" cy=\"15\" r=\"6\" fill=\"#ff5f56\"/>\n"
	printf "<circle cx=\"38\" cy=\"15\" r=\"6\" fill=\"#ffbd2e\"/>\n"
	printf "<circle cx=\"58\" cy=\"15\" r=\"6\" fill=\"#27c93f\"/>\n"
	printf "<text x=\"%d\" y=\"20\" fill=\"#9da5b4\" font-size=\"13\" " \
	    "text-anchor=\"middle\" font-family=\"sans-serif\">%s</text>\n",
	    width / 2, esc(title)
	printf "<g font-family=\"ui-monospace, SFMono-Regular, Menlo, " \
	    "Consolas, 'DejaVu Sans Mono', monospace\" font-size=\"14\" " \
	    "fill=\"#d7dae0\">\n"
	for (i = 1; i <= n; i++) {
		if (widths[i] <= 0)
			continue
		printf "<text x=\"%d\" y=\"%d\" textLength=\"%.1f\" " \
		    "lengthAdjust=\"spacing\" xml:space=\"preserve\" " \
		    "style=\"white-space:pre\">%s</text>\n", pad,
		    bar + pad + (i - 1) * lh + 13, widths[i] * cw, rows[i]
	}
	print "</g>"
	print "</svg>"
}
