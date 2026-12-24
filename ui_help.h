/*
 * Copyright (c) 2026 p4rol
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
#ifndef NTPGEO_UI_HELP_H
#define NTPGEO_UI_HELP_H

#include <stddef.h>

#include "ui_frame.h"

/*
 * A search of the help: WORD, the current match's place among this page's
 * (HELP_NO_MATCH when it is on none), and its number among all TOTAL. PLACE
 * names the page shown; JUMP scrolls to the current match.
 */
#define HELP_NO_MATCH ((size_t)-1)
struct ui_help_search {
	const char *word, *place;
	size_t current, number, total;
	int editing, jump;
};

/* Draws one page of wrapped help in ROWS lines; *scroll is clamped in place. */
void ui_help_render(struct live_frame *, int page, int width, int rows,
    size_t *scroll, const struct ui_help_search *);
/*
 * Matches of WORD in a page's own help, or for page 0 in the sections every
 * page shares. They are found in the unwrapped text, so no width changes them.
 */
size_t ui_help_matches(int page, const char *word);

#endif
