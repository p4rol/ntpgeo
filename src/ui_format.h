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
#ifndef UI_FORMAT_H
#define UI_FORMAT_H

#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define UI_FORMAT_COUNT_SIZE \
	27 /* UINT64_MAX with commas and terminating NUL. */

/*
 * Presentation only: inputs are existing values, not samples or denominators.
 * Percent inputs are already percentages (82.399, not 0.82399). The caller
 * supplies availability, including whether a denominator is known/nonzero.
 * No locale changes, allocations, UTF-8 output, or ANSI sequences are used.
 * All functions return the required byte count, excluding NUL. With size > 0,
 * dst must be non-NULL and is always terminated. NULL is allowed with size 0.
 * Short buffers get a marked prefix, never an unmarked partial number.
 */
/*
 * Internal plain-string/numeric machinery; untrusted text uses sanitize/field.
 */
static inline size_t
ui_format_copy(char *dst, size_t size, const char *text)
{
	size_t len = strlen(text), n, dots;
	if (size == 0)
		return len;
	n = len < size - 1 ? len : size - 1;
	memcpy(dst, text, n);
	if (n < len) {
		dots = n < 3 ? n : 3;
		memset(dst + n - dots, '.', dots);
	}
	dst[n] = '\0';
	return len;
}

static inline size_t
ui_format_integer(char *dst, size_t size, uint64_t value, int grouped)
{
	char text[UI_FORMAT_COUNT_SIZE];
	size_t pos = sizeof(text) - 1;
	unsigned int digits = 0;
	text[pos] = '\0';
	do {
		if (grouped && digits != 0 && digits % 3 == 0)
			text[--pos] = ',';
		text[--pos] = (char)('0' + value % 10);
		value /= 10;
		digits++;
	} while (value != 0);
	return ui_format_copy(dst, size, text + pos);
}

static inline size_t
ui_format_count(char *dst, size_t size, uint64_t value)
{
	return ui_format_integer(dst, size, value, 1);
}

/*
 * Decimal construction, not %f: half-up on the supplied binary value.
 * Internal callers use at most two decimal places. Finite, nonnegative values
 * beyond the uint64 integer range are explicitly bounded, never cast to it.
 */
static inline size_t
ui_format_fixed(char *dst, size_t size, long double value,
    unsigned int decimals, int trim)
{
	char text[32];
	uint64_t whole;
	unsigned int scale = decimals == 2 ? 100 : decimals == 1 ? 10 : 1;
	unsigned int fraction;
	size_t len;
	if (!isfinite(value) || value < 0 || decimals > 2)
		return ui_format_copy(dst, size, "N/A");
	if (value >= 18446744073709551616.0L)
		return ui_format_copy(dst, size, ">=2^64");
	whole = (uint64_t)value;
	fraction = (unsigned int)((value - (long double)whole) * scale + 0.5L);
	if (fraction == scale) {
		if (whole == UINT64_MAX)
			return ui_format_copy(dst, size, ">=2^64");
		whole++;
		fraction = 0;
	}
	len = ui_format_integer(text, sizeof(text), whole, 0);
	if (decimals != 0) {
		text[len++] = '.';
		if (decimals == 2)
			text[len++] = (char)('0' + fraction / 10);
		text[len++] = (char)('0' + fraction % 10);
		if (trim) {
			while (text[len - 1] == '0')
				len--;
			if (text[len - 1] == '.')
				len--;
		}
	}
	text[len] = '\0';
	return ui_format_copy(dst, size, text);
}

/*
 * Optional summary only. Exact counts use ui_format_count. Decimal K/M/G,
 * one fractional digit (zero omitted), integer half-up, promoting 1000K/M.
 * Thus 999 stays 999, 999949 is 999.9K, and 999950 is 1M. G is the ceiling.
 */
static inline size_t
ui_format_compact(char *dst, size_t size, uint64_t value)
{
	static const char suffix[] = "KMG";
	uint64_t unit = 1000, tenths;
	unsigned int index = 0;
	char number[32], text[40];
	if (value < unit)
		return ui_format_integer(dst, size, value, 0);
	for (;;) {
		tenths = (value / unit) * 10 +
		    ((value % unit) + unit / 20) / (unit / 10);
		if (tenths < 10000 || index == 2)
			break;
		unit *= 1000;
		index++;
	}
	ui_format_integer(number, sizeof(number), tenths / 10, 0);
	if (tenths % 10 == 0)
		snprintf(text, sizeof(text), "%s%c", number, suffix[index]);
	else
		snprintf(text, sizeof(text), "%s.%u%c", number,
		    (unsigned int)(tenths % 10), suffix[index]);
	return ui_format_copy(dst, size, text);
}

static inline size_t
ui_format_percent(char *dst, size_t size, double value, int available)
{
	char number[32], text[40];
	if (!available || !isfinite(value) || value < 0)
		return ui_format_copy(dst, size, "N/A");
	if (value > 0 && value < 0.01)
		return ui_format_copy(dst, size, "<0.01%");
	ui_format_fixed(number, sizeof(number), (long double)value,
	    value == 0 || value >= 1 ? 1 : 2, 0);
	snprintf(text, sizeof(text), "%s%%", number);
	return ui_format_copy(dst, size, text);
}

/* A precomputed ratio, without a suffix or a new division. */
static inline size_t
ui_format_ratio(char *dst, size_t size, double value, int available)
{
	if (!available || !isfinite(value) || value < 0)
		return ui_format_copy(dst, size, "N/A");
	if (value > 0 && value < 0.01)
		return ui_format_copy(dst, size, "<0.01");
	return ui_format_fixed(dst, size, (long double)value, 2, 0);
}

/*
 * Existing per-second rate; decimal K/M/G, at most two decimal places.
 * Positive rates below display resolution are bounded rather than shown as 0.
 */
static inline size_t
ui_format_rate(char *dst, size_t size, double value, int available)
{
	static const char *const suffix[] = {"/s", "K/s", "M/s", "G/s"};
	long double scaled = (long double)value;
	unsigned int index = 0;
	char number[32], text[40];
	if (!available || !isfinite(value) || value < 0)
		return ui_format_copy(dst, size, "N/A");
	if (value > 0 && value < 0.01)
		return ui_format_copy(dst, size, "<0.01/s");
	while (index < 3 && scaled + 0.05L >= 1000) {
		scaled /= 1000;
		index++;
	}
	ui_format_fixed(number, sizeof(number), scaled,
	    value > 0 && value < 1 ? 2 : 1, 0);
	snprintf(text, sizeof(text), "%s%s", number, suffix[index]);
	return ui_format_copy(dst, size, text);
}

enum ui_time_unit {
	UI_TIME_NS,
	UI_TIME_US,
	UI_TIME_MS,
	UI_TIME_S,
	UI_TIME_MIN,
	UI_TIME_H,
	UI_TIME_D
};

/*
 * Caller MUST specify the input unit. Sub-minute durations use up to three
 * significant digits, with zero fractional digits trimmed, and promote after
 * rounding. Longer durations round to seconds (m/s), minutes (h/m), or hours
 * (d/h). ASCII us is used instead of a locale-dependent micro sign.
 */
static inline size_t
ui_format_duration(char *dst, size_t size, double value, enum ui_time_unit unit,
    int available)
{
	static const long double seconds[] = {1e-9L, 1e-6L, 1e-3L, 1, 60, 3600,
	    86400};
	static const char *const suffix[] = {"ns", "us", "ms", "s"};
	long double elapsed, scaled, rounded, days;
	uint64_t major;
	unsigned int index, decimals, minor;
	char number[32], text[48];
	if (!available || !isfinite(value) || value < 0 || unit < UI_TIME_NS ||
	    unit > UI_TIME_D)
		return ui_format_copy(dst, size, "N/A");
	elapsed = (long double)value * seconds[unit];
	if (value == 0)
		return ui_format_copy(dst, size, "0ns");
	if (elapsed < seconds[UI_TIME_NS])
		return ui_format_copy(dst, size, "<1ns");
	for (index = 0; index < 4; index++) {
		scaled = elapsed / seconds[index];
		decimals = scaled >= 100 ? 0 : scaled >= 10 ? 1 : 2;
		rounded = scaled +
		    (decimals == 0        ? 0.5L :
			    decimals == 1 ? 0.05L :
					    0.005L);
		if (rounded >= (index == 3 ? 60 : 1000))
			continue;
		ui_format_fixed(number, sizeof(number), scaled, decimals, 1);
		snprintf(text, sizeof(text), "%s%s", number, suffix[index]);
		return ui_format_copy(dst, size, text);
	}
	if (elapsed + 0.5L < 3600) {
		major = (uint64_t)(elapsed + 0.5L);
		minor = (unsigned int)(major % 60);
		ui_format_integer(number, sizeof(number), major / 60, 0);
		snprintf(text, sizeof(text), "%sm%us", number, minor);
	} else if (elapsed / 60 + 0.5L < 1440) {
		major = (uint64_t)(elapsed / 60 + 0.5L);
		minor = (unsigned int)(major % 60);
		ui_format_integer(number, sizeof(number), major / 60, 0);
		snprintf(text, sizeof(text), "%sh%um", number, minor);
	} else {
		days = elapsed / 86400;
		if (!isfinite(days) || days >= 18446744073709551616.0L)
			return ui_format_copy(dst, size, ">=2^64d");
		major = (uint64_t)days;
		minor = (unsigned int)((days - (long double)major) * 24 + 0.5L);
		if (minor == 24) {
			if (major == UINT64_MAX)
				return ui_format_copy(dst, size, ">=2^64d");
			major++;
			minor = 0;
		}
		ui_format_integer(number, sizeof(number), major, 0);
		snprintf(text, sizeof(text), "%sd%uh", number, minor);
	}
	return ui_format_copy(dst, size, text);
}

/* Integral elapsed seconds, with hours unbounded by a 24-hour clock. */
static inline size_t
ui_format_uptime(char *dst, size_t size, uint64_t seconds)
{
	char hours[UI_FORMAT_COUNT_SIZE], text[40];
	ui_format_integer(hours, sizeof(hours), seconds / 3600, 0);
	if (seconds / 3600 < 10)
		snprintf(text, sizeof(text), "0%s:%02u:%02u", hours,
		    (unsigned int)(seconds / 60 % 60),
		    (unsigned int)(seconds % 60));
	else
		snprintf(text, sizeof(text), "%s:%02u:%02u", hours,
		    (unsigned int)(seconds / 60 % 60),
		    (unsigned int)(seconds % 60));
	return ui_format_copy(dst, size, text);
}

/* Exact B below 1024; rounded IEC summary with just one decimal through EiB. */
static inline size_t
ui_format_bytes(char *dst, size_t size, uint64_t bytes)
{
	static const char *const suffix[] = {"B", "KiB", "MiB", "GiB", "TiB",
	    "PiB", "EiB"};
	uint64_t unit = 1;
	unsigned int index = 0;
	long double scaled;
	char number[32], text[40];
	while (index < 6 && bytes / unit >= 1024) {
		unit *= 1024;
		index++;
	}
	scaled = (long double)bytes / (long double)unit;
	if (index != 0 && index < 6 && scaled + 0.05L >= 1024) {
		unit *= 1024;
		index++;
		scaled = (long double)bytes / (long double)unit;
	}
	ui_format_fixed(number, sizeof(number), scaled, index == 0 ? 0 : 1, 0);
	snprintf(text, sizeof(text), "%s %s", number, suffix[index]);
	return ui_format_copy(dst, size, text);
}

/*
 * ASCII-only cell policy: each input byte becomes exactly one cell. Printable
 * ASCII is preserved; C0/DEL, ESC (including CSI/OSC), C1, and every non-ASCII
 * byte become '?'. UTF-8 is deliberately not interpreted: combining/wide and
 * invalid sequences cannot change width or introduce terminal controls.
 * Source is NUL-terminated, NULL means unavailable, and must not overlap dst.
 * Truncation uses '...' (or '.'/'..' at widths 1/2); exact fits have no marker.
 * Padding is plain text. Apply trusted styles only AFTER this layout step.
 */
static inline size_t
ui_format_layout(char *dst, size_t size, const char *source, size_t width,
    int right_align, int pad)
{
	size_t len, cells, used, offset, dots, i;
	if (source == NULL)
		source = "N/A";
	len = strlen(source);
	cells = pad ? width : (len < width ? len : width);
	if (size == 0)
		return cells;
	if (cells > size - 1)
		cells = size - 1;
	used = len < cells ? len : cells;
	offset = right_align ? cells - used : 0;
	memset(dst, ' ', cells);
	for (i = 0; i < used; i++) {
		unsigned char c = (unsigned char)source[i];
		dst[offset + i] = c >= 0x20 && c <= 0x7e ? (char)c : '?';
	}
	if (used < len) {
		dots = used < 3 ? used : 3;
		memset(dst + offset + used - dots, '.', dots);
	}
	dst[cells] = '\0';
	return pad ? width : len;
}

static inline size_t
ui_format_sanitize(char *dst, size_t size, const char *source)
{
	return ui_format_layout(dst, size, source, SIZE_MAX, 0, 0);
}

/* width is a maximum and a padded field width, not a minimum printf width. */
static inline size_t
ui_format_field(char *dst, size_t size, const char *source, size_t width,
    int right_align)
{
	return ui_format_layout(dst, size, source, width, right_align, 1);
}

#endif
