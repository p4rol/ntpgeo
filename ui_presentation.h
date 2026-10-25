#ifndef UI_PRESENTATION_H
#define UI_PRESENTATION_H

#include "ui_format.h"
#include "ui_context.h"

/* Capabilities use cached tty status. NO_COLOR presence includes an empty value;
 * monochrome never overrides the environment, and neither changes the locale.
 */
static inline int
ui_presentation_terminal(int stdout_tty, int plain, const char *term)
{
	return stdout_tty && !plain && (term == NULL || strcmp(term, "dumb") != 0);
}

static inline int
ui_presentation_color(int stdout_tty, int plain, const char *term,
    const char *no_color, int monochrome)
{
	return ui_presentation_terminal(stdout_tty, plain, term) &&
	    no_color == NULL && !monochrome;
}

enum ui_style {
	UI_STYLE_NONE, UI_STYLE_HEADING, UI_STYLE_SELECTED, UI_STYLE_FOCUS,
	UI_STYLE_HEALTHY, UI_STYLE_WARNING, UI_STYLE_FAILURE
};

/* Trusted foreground/bold only; each use must be closed with SGR 0. */
static inline const char *
ui_presentation_style(enum ui_style style)
{
	switch (style) {
	case UI_STYLE_HEADING: return "\033[1m";
	case UI_STYLE_SELECTED: return "\033[1;36m";
	case UI_STYLE_FOCUS: return "\033[4;36m";
	case UI_STYLE_HEALTHY: return "\033[32m";
	case UI_STYLE_WARNING: return "\033[33m";
	case UI_STYLE_FAILURE: return "\033[31m";
	default: return "";
	}
}

/* Style existing, explicit health labels, never infer a new healthy predicate. */
static inline enum ui_style
ui_presentation_row_style(int page, const char *row)
{
	while (*row == ' ' || *row == '\t') row++;
	if (page == UI_PAGE_COUNTRY || page == UI_PAGE_SOURCES || page == UI_PAGE_HEALTH) {
		if (strncmp(row, "REQUESTS ", 9) == 0 || strncmp(row, "REQS/s ", 7) == 0 ||
		    strncmp(row, "RATE ", 5) == 0 || strncmp(row, "DATA ", 5) == 0 ||
		    strncmp(row, "SOURCES ", 8) == 0 || strncmp(row, "Window ", 7) == 0)
			return UI_STYLE_HEADING;
		if (strncmp(row, "UDP123 ", 7) == 0 || strncmp(row, "V DataPkts ", 11) == 0)
			return UI_STYLE_HEADING;
		if (strncmp(row, "Partial source ", 15) == 0 ||
		    strncmp(row, "Source allocation loss recorded", 31) == 0)
			return UI_STYLE_WARNING;
	}
	if (page == UI_PAGE_PROTOCOL && (strcmp(row, "VERSION") == 0 || strcmp(row, "MODE") == 0 ||
	    strcmp(row, "STRATUM") == 0 || strncmp(row, "CAPTURE callbacks ", 18) == 0 ||
	    strncmp(row, "STRUCTURAL valid ", 17) == 0 || strncmp(row, "Version ", 8) == 0 ||
	    strncmp(row, "Mode ", 5) == 0 || strncmp(row, "Stratum ", 8) == 0 ||
	    strncmp(row, "v0 ", 3) == 0 || strncmp(row, "m0 ", 3) == 0 ||
	    strncmp(row, "s0 ", 3) == 0))
		return UI_STYLE_HEADING;
	if (page == UI_PAGE_HEALTH && strncmp(row, "Health: ", 8) == 0) {
		if (strstr(row, "Health: LOSS/FAILURE") != NULL) return UI_STYLE_FAILURE;
		if (strstr(row, "Health: WAITING/UNKNOWN") != NULL) return UI_STYLE_WARNING;
		if (strstr(row, "Health: OK") != NULL) return UI_STYLE_HEALTHY;
	}
	if (page == UI_PAGE_HEALTH && strncmp(row, "RAW_BPF_DROPS ", 14) == 0) {
		if (strncmp(row + 14, "N/A", 3) == 0) return UI_STYLE_WARNING;
		return row[14] == '0' && (row[15] == '\0' || row[15] == ' ') ? UI_STYLE_HEALTHY : UI_STYLE_FAILURE;
	}
	if (page == UI_PAGE_HEALTH && strcmp(row, "PERFORMANCE") == 0) return UI_STYLE_HEADING;
	if (page == UI_PAGE_HEALTH && strncmp(row, "Metric ", 7) == 0) return UI_STYLE_HEADING;
	if (page == UI_PAGE_POPULATION) {
		if (strncmp(row, "Inference PARTIAL/stale", 22) == 0 ||
		    strncmp(row, "Tracking loss ", 14) == 0 || strncmp(row, "Known capture-loss epochs ", 26) == 0)
			return UI_STYLE_WARNING;
		if (strncmp(row, "MEASURED SOURCE ACTIVITY", 24) == 0 ||
		    strncmp(row, "DATA CONCENTRATION", 18) == 0 || strncmp(row, "SESSION unique IPs ", 19) == 0)
			return UI_STYLE_HEADING;
		if (strncmp(row, "Scenario ", 9) == 0 || strncmp(row, "Mode3 bucket ", 13) == 0 ||
		    strncmp(row, "Lifetime ", 9) == 0 || strncmp(row, "Window ", 7) == 0 ||
		    strncmp(row, "Accepted interval range ", 24) == 0 ||
		    strncmp(row, "Cohort ", 7) == 0)
			return UI_STYLE_HEADING;
	}
	if (strncmp(row, "N/A:", 4) == 0 ||
	    strcmp(row, "BPF capture health: unavailable") == 0)
		return UI_STYLE_WARNING;
	if (strcmp(row, "Country ranking") == 0 ||
	    strcmp(row, "Top source addresses") == 0 ||
	    strncmp(row, "Statistic ", 10) == 0 || strncmp(row, "Rank ", 5) == 0 ||
	    strncmp(row, "BPF capture health:", 19) == 0)
		return UI_STYLE_HEADING;
	return UI_STYLE_NONE;
}

/* Raw organization detail for later views: reversible ASCII escaping, not the
 * '?' display alias. Backslashes are escaped too. Inputs/storage are untouched.
 * Returns required bytes; short buffers contain whole tokens followed by '...'.
 */
static inline size_t
ui_format_original(char *dst, size_t size, const char *source)
{
	static const char hex[] = "0123456789ABCDEF";
	const unsigned char *p;
	size_t needed = 0, used = 0, limit, token, dots;
	int clipped;
	if (source == NULL)
		source = "N/A";
	for (p = (const unsigned char *)source; *p != 0; p++)
		needed += *p == '\\' ? 2 : *p >= 0x20 && *p <= 0x7e ? 1 : 4;
	if (size == 0)
		return needed;
	clipped = needed >= size;
	dots = clipped ? (size - 1 < 3 ? size - 1 : 3) : 0;
	limit = size - 1 - dots;
	for (p = (const unsigned char *)source; *p != 0; p++) {
		token = *p == '\\' ? 2 : *p >= 0x20 && *p <= 0x7e ? 1 : 4;
		if (token > limit - used)
			break;
		if (token == 1) dst[used++] = (char)*p;
		else if (token == 2) { dst[used++] = '\\'; dst[used++] = '\\'; }
		else {
			dst[used++] = '\\'; dst[used++] = 'x';
			dst[used++] = hex[*p >> 4]; dst[used++] = hex[*p & 15];
		}
	}
	memset(dst + used, '.', dots);
	dst[used + dots] = '\0';
	return needed;
}

enum ui_key {
	UI_KEY_NONE = -1, UI_KEY_NEXT = 256, UI_KEY_PREVIOUS, UI_KEY_ESCAPE,
	UI_KEY_UP, UI_KEY_DOWN, UI_KEY_PAGE_UP, UI_KEY_PAGE_DOWN
};

struct ui_key_decoder {
	unsigned int state, length, parameter;
};

/* Streaming CSI/SS3 decoder, no burst queue. ESC is reported immediately, while
 * retaining prefix state; the UI preserves help context for completed arrows.
 * Malformed/overlong sequences have bounded state and cannot fill a buffer.
 */
static inline int
ui_presentation_key(struct ui_key_decoder *decoder, unsigned char c)
{
	unsigned int state = decoder->state;
	if (c == 0x1b) {
		decoder->state = 1;
		decoder->length = decoder->parameter = 0;
		return UI_KEY_ESCAPE;
	}
	if (c == 'q' || c == 3) {
		decoder->state = decoder->length = 0;
		return c;
	}
	if (state == 0)
		return c;
	if (state == 1) {
		decoder->state = c == '[' ? 2 : c == 'O' ? 3 : 0;
		return decoder->state ? UI_KEY_NONE : c;
	}
	if (state == 2 && c >= '0' && c <= '9') {
		decoder->parameter = decoder->parameter * 10 + (unsigned int)(c - '0');
		if (++decoder->length >= 31) decoder->state = decoder->length = decoder->parameter = 0;
		return UI_KEY_NONE;
	}
	if (c >= 0x40 && c <= 0x7e) {
		decoder->state = decoder->length = 0;
		if (c == 'C') return UI_KEY_NEXT;
		if (c == 'D' || (state == 2 && c == 'Z')) return UI_KEY_PREVIOUS;
		if (c == 'A') return UI_KEY_UP;
		if (c == 'B') return UI_KEY_DOWN;
		if (state == 2 && c == '~' && decoder->parameter == 5) return UI_KEY_PAGE_UP;
		if (state == 2 && c == '~' && decoder->parameter == 6) return UI_KEY_PAGE_DOWN;
		return UI_KEY_NONE;
	}
	if (c < 0x20 || c > 0x3f || ++decoder->length >= 32) {
		decoder->state = decoder->length = 0;
		return c < 0x20 ? c : UI_KEY_NONE;
	}
	return UI_KEY_NONE;
}

#endif
