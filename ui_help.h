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
