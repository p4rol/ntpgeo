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
# Sentences longer than the limits in docs/writing.md. Each input line is one
# paragraph. A sentence ends at . ! or ? after a word, followed by a space or
# the line's end; a lone "?" (a key's name) ends nothing. A word is anything
# with a letter or a digit in it. Prints one line per problem, prefixed with
# "name", and nothing when there is none. With "most", a paragraph may hold
# at most that many sentences (1 for a step: one instruction).
#
#	awk -v limit=25 -v name=help -f tests/sentence_check.awk FILE
#	awk -v limit=20 -v most=1 -v name=step -f tests/sentence_check.awk FILE

function check(sentence,	n, i, words, count)
{
	n = split(sentence, words, /[ \t]+/)
	count = 0
	for (i = 1; i <= n; i++)
		if (words[i] ~ /[A-Za-z0-9]/)
			count++
	sub(/^[ \t]+/, "", sentence)
	sub(/[ \t]+$/, "", sentence)
	if (count > limit)
		printf "%s: %d words (limit %d): %s\n", name, count, limit,
		    sentence
	return count > 0
}

{
	text = $0
	sentences = 0
	while (match(text, /[^ \t][.!?]["')]*([ \t]|$)/)) {
		sentences += check(substr(text, 1, RSTART + RLENGTH - 1))
		text = substr(text, RSTART + RLENGTH)
	}
	if (text ~ /[A-Za-z0-9]/)
		sentences += check(text)
	if (most > 0 && sentences > most)
		printf "%s: %d sentences (limit %d): %s\n", name, sentences,
		    most, $0
}
