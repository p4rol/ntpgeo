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
#include <assert.h>
#include <float.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../src/ui_format.h"
#include "check.h"

#define GIVES(call, expected)                                            \
	do {                                                             \
		size_t result = (call);                                  \
		if (strcmp(out, (expected)) != 0) {                      \
			fprintf(stderr, "%s: got [%s], expected [%s]\n", \
			    #call, out, (expected));                     \
			CHECK(0);                                       \
		}                                                        \
		CHECK(result == strlen(expected));                      \
	} while (0)

/* Every numeric formatter shares the same marked, bounded output contract. */
#define CHECK_BOUNDS(call, expected)                                        \
	do {                                                                \
		char storage[128];                                          \
		size_t needed = strlen(expected);                           \
		for (size_t capacity = 0; capacity <= needed + 2;           \
		    capacity++) {                                           \
			char *dst = storage + 1;                            \
			size_t written, dots;                               \
			memset(storage, 'X', sizeof(storage));              \
			CHECK((call) == needed);                           \
			CHECK(storage[0] == 'X' &&                         \
			    storage[capacity + 1] == 'X');                  \
			if (capacity == 0) {                                \
				CHECK(dst[0] == 'X');                      \
				continue;                                   \
			}                                                   \
			written =                                           \
			    needed < capacity - 1 ? needed : capacity - 1;  \
			CHECK(dst[written] == '\0');                       \
			if (written == needed) {                            \
				CHECK(strcmp(dst, expected) == 0);         \
				continue;                                   \
			}                                                   \
			dots = written < 3 ? written : 3;                   \
			CHECK(memcmp(dst, expected, written - dots) == 0); \
			for (size_t i = written - dots; i < written; i++)   \
				CHECK(dst[i] == '.');                      \
		}                                                           \
	} while (0)

static void
test_counts(void)
{
	size_t size;
	char out[64], exact[UI_FORMAT_COUNT_SIZE];
	GIVES(ui_format_count(out, sizeof(out), 0), "0");
	GIVES(ui_format_count(out, sizeof(out), 999), "999");
	GIVES(ui_format_count(out, sizeof(out), 1000), "1,000");
	GIVES(ui_format_count(out, sizeof(out), 1234567890), "1,234,567,890");
	GIVES(ui_format_count(out, sizeof(out), UINT64_MAX),
	    "18,446,744,073,709,551,615");
	CHECK(ui_format_count(exact, sizeof(exact), UINT64_MAX) == 26);
	CHECK(strcmp(exact, out) == 0);
	CHECK(ui_format_count(NULL, 0, UINT64_MAX) == 26);
	for (size = 1; size <= sizeof(exact); size++) {
		memset(out, 'X', sizeof(out));
		CHECK(ui_format_count(out + 1, size, UINT64_MAX) == 26);
		CHECK(out[0] == 'X' && out[size + 1] == 'X');
		CHECK(out[size] == '\0');
		if (size > 1 && size < sizeof(exact))
			CHECK(out[size - 1] == '.');
	}
	memset(out, 'X', sizeof(out));
	CHECK(ui_format_count(out, 0, 0) == 1 && out[0] == 'X');
	CHECK(ui_format_count(out, 5, 123456) == 7);
	CHECK(strcmp(out, "1...") == 0);
}

static void
test_compact(void)
{
	char out[64];
	GIVES(ui_format_compact(out, sizeof(out), 0), "0");
	GIVES(ui_format_compact(out, sizeof(out), 999), "999");
	GIVES(ui_format_compact(out, sizeof(out), 1000), "1K");
	GIVES(ui_format_compact(out, sizeof(out), 1049), "1K");
	GIVES(ui_format_compact(out, sizeof(out), 1050), "1.1K");
	GIVES(ui_format_compact(out, sizeof(out), 1500), "1.5K");
	GIVES(ui_format_compact(out, sizeof(out), 9999), "10K");
	GIVES(ui_format_compact(out, sizeof(out), 99949), "99.9K");
	GIVES(ui_format_compact(out, sizeof(out), 99950), "100K");
	GIVES(ui_format_compact(out, sizeof(out), 999949), "999.9K");
	GIVES(ui_format_compact(out, sizeof(out), 999950), "1M");
	GIVES(ui_format_compact(out, sizeof(out), 1000000), "1M");
	GIVES(ui_format_compact(out, sizeof(out), 999949999), "999.9M");
	GIVES(ui_format_compact(out, sizeof(out), 999950000), "1G");
	GIVES(ui_format_compact(out, sizeof(out), 1000000000), "1G");
	GIVES(ui_format_compact(out, sizeof(out), UINT64_MAX),
	    "18446744073.7G");
	GIVES(ui_format_compact(out, sizeof(out), UINT64_C(999950000000)),
	    "1000G");
	CHECK(ui_format_compact(NULL, 0, 1500) == 4);
	CHECK(ui_format_compact(out, 4, 1500) == 4);
	CHECK(strcmp(out, "...") == 0);
}

static void
test_percent_ratio_rate(void)
{
	char out[64];
	GIVES(ui_format_percent(out, sizeof(out), 0, 1), "0.0%");
	GIVES(ui_format_percent(out, sizeof(out), -0.0, 1), "0.0%");
	GIVES(ui_format_percent(out, sizeof(out), 0.00012, 1), "<0.01%");
	GIVES(ui_format_percent(out, sizeof(out), DBL_MIN, 1), "<0.01%");
	GIVES(ui_format_percent(out, sizeof(out), 0.009999, 1), "<0.01%");
	GIVES(ui_format_percent(out, sizeof(out), 0.01, 1), "0.01%");
	GIVES(ui_format_percent(out, sizeof(out), 0.04328, 1), "0.04%");
	GIVES(ui_format_percent(out, sizeof(out), 0.125, 1), "0.13%");
	GIVES(ui_format_percent(out, sizeof(out), 0.99999, 1), "1.00%");
	GIVES(ui_format_percent(out, sizeof(out), 1, 1), "1.0%");
	GIVES(ui_format_percent(out, sizeof(out), 82.399, 1), "82.4%");
	GIVES(ui_format_percent(out, sizeof(out), 100, 1), "100.0%");
	GIVES(ui_format_percent(out, sizeof(out), 150, 1), "150.0%");
	GIVES(ui_format_percent(out, sizeof(out), 0, 0), "N/A"); /* Unknown/zero
								    denominator.
								  */
	GIVES(ui_format_percent(out, sizeof(out), 82.399, 0), "N/A");
	GIVES(ui_format_percent(out, sizeof(out), -1, 1), "N/A");
	GIVES(ui_format_percent(out, sizeof(out), NAN, 1), "N/A");
	GIVES(ui_format_percent(out, sizeof(out), INFINITY, 1), "N/A");
	GIVES(ui_format_percent(out, sizeof(out), -INFINITY, 1), "N/A");
	GIVES(ui_format_percent(out, sizeof(out), DBL_MAX, 1), ">=2^64%");
	GIVES(ui_format_percent(out, sizeof(out), 18446744073709549568.0, 1),
	    "18446744073709549568.0%");
	GIVES(ui_format_percent(out, sizeof(out), 18446744073709551616.0, 1),
	    ">=2^64%");
	GIVES(ui_format_ratio(out, sizeof(out), 0, 1), "0.00");
	GIVES(ui_format_ratio(out, sizeof(out), 0.00012, 1), "<0.01");
	GIVES(ui_format_ratio(out, sizeof(out), 0.01, 1), "0.01");
	GIVES(ui_format_ratio(out, sizeof(out), 1.125, 1), "1.13");
	GIVES(ui_format_ratio(out, sizeof(out), 82.399, 1), "82.40");
	GIVES(ui_format_ratio(out, sizeof(out), NAN, 1), "N/A");
	GIVES(ui_format_ratio(out, sizeof(out), INFINITY, 1), "N/A");
	GIVES(ui_format_ratio(out, sizeof(out), 0, 0), "N/A");
	GIVES(ui_format_ratio(out, sizeof(out), -1, 1), "N/A");
	GIVES(ui_format_rate(out, sizeof(out), 0, 1), "0.0/s");
	GIVES(ui_format_rate(out, sizeof(out), 0.00012, 1), "<0.01/s");
	GIVES(ui_format_rate(out, sizeof(out), 0.04328, 1), "0.04/s");
	GIVES(ui_format_rate(out, sizeof(out), 13.262, 1), "13.3/s");
	GIVES(ui_format_rate(out, sizeof(out), 999.94, 1), "999.9/s");
	GIVES(ui_format_rate(out, sizeof(out), 999.95, 1), "1.0K/s");
	GIVES(ui_format_rate(out, sizeof(out), 1000, 1), "1.0K/s");
	GIVES(ui_format_rate(out, sizeof(out), 999950, 1), "1.0M/s");
	GIVES(ui_format_rate(out, sizeof(out), 1000000000, 1), "1.0G/s");
	GIVES(ui_format_rate(out, sizeof(out), 0, 0), "N/A");
	GIVES(ui_format_rate(out, sizeof(out), INFINITY, 1), "N/A");
	GIVES(ui_format_rate(out, sizeof(out), -1, 1), "N/A");
	GIVES(ui_format_rate(out, sizeof(out), DBL_MAX, 1), ">=2^64G/s");
}

static void
test_duration_uptime(void)
{
	char out[64];
	GIVES(ui_format_duration(out, sizeof(out), 0, UI_TIME_NS, 1), "0ns");
	GIVES(ui_format_duration(out, sizeof(out), 0, UI_TIME_D, 1), "0ns");
	GIVES(ui_format_duration(out, sizeof(out), 0.01, UI_TIME_NS, 1),
	    "<1ns");
	GIVES(ui_format_duration(out, sizeof(out), DBL_MIN, UI_TIME_S, 1),
	    "<1ns");
	GIVES(ui_format_duration(out, sizeof(out), DBL_MIN * DBL_EPSILON,
		  UI_TIME_NS, 1),
	    "<1ns");
	GIVES(ui_format_duration(out, sizeof(out), 1, UI_TIME_NS, 1), "1ns");
	GIVES(ui_format_duration(out, sizeof(out), 13.262, UI_TIME_US, 1),
	    "13.3us");
	GIVES(ui_format_duration(out, sizeof(out), 13.262, UI_TIME_MS, 1),
	    "13.3ms");
	GIVES(ui_format_duration(out, sizeof(out), 1009.44, UI_TIME_MS, 1),
	    "1.01s");
	GIVES(ui_format_duration(out, sizeof(out), 104714, UI_TIME_MS, 1),
	    "1m45s");
	GIVES(ui_format_duration(out, sizeof(out), 999.4, UI_TIME_NS, 1),
	    "999ns");
	GIVES(ui_format_duration(out, sizeof(out), 999.5, UI_TIME_NS, 1),
	    "1us");
	GIVES(ui_format_duration(out, sizeof(out), 999.5, UI_TIME_US, 1),
	    "1ms");
	GIVES(ui_format_duration(out, sizeof(out), 999.5, UI_TIME_MS, 1), "1s");
	GIVES(ui_format_duration(out, sizeof(out), 59.94, UI_TIME_S, 1),
	    "59.9s");
	GIVES(ui_format_duration(out, sizeof(out), 59.96, UI_TIME_S, 1),
	    "1m0s");
	GIVES(ui_format_duration(out, sizeof(out), 60, UI_TIME_S, 1), "1m0s");
	GIVES(ui_format_duration(out, sizeof(out), 3599.5, UI_TIME_S, 1),
	    "1h0m");
	GIVES(ui_format_duration(out, sizeof(out), 1.5, UI_TIME_MIN, 1),
	    "1m30s");
	GIVES(ui_format_duration(out, sizeof(out), 1.5, UI_TIME_H, 1), "1h30m");
	GIVES(ui_format_duration(out, sizeof(out), 1.5, UI_TIME_D, 1), "1d12h");
	GIVES(ui_format_duration(out, sizeof(out), 86370, UI_TIME_S, 1),
	    "1d0h");
	GIVES(ui_format_duration(out, sizeof(out), 172799, UI_TIME_S, 1),
	    "2d0h");
	GIVES(ui_format_duration(out, sizeof(out), 1000000000000.0, UI_TIME_NS,
		  1),
	    "16m40s");
	GIVES(ui_format_duration(out, sizeof(out), 1000000, UI_TIME_D, 1),
	    "1000000d0h");
	GIVES(ui_format_duration(out, sizeof(out), DBL_MAX, UI_TIME_D, 1),
	    ">=2^64d");
	GIVES(ui_format_duration(out, sizeof(out), 0, UI_TIME_S, 0), "N/A");
	GIVES(ui_format_duration(out, sizeof(out), NAN, UI_TIME_S, 1), "N/A");
	GIVES(ui_format_duration(out, sizeof(out), INFINITY, UI_TIME_S, 1),
	    "N/A");
	GIVES(ui_format_duration(out, sizeof(out), -1, UI_TIME_S, 1), "N/A");
	GIVES(ui_format_duration(out, sizeof(out), 1, (enum ui_time_unit) - 1,
		  1),
	    "N/A");
	GIVES(ui_format_duration(out, sizeof(out), 1, (enum ui_time_unit)7, 1),
	    "N/A");
	GIVES(ui_format_uptime(out, sizeof(out), 0), "00:00:00");
	GIVES(ui_format_uptime(out, sizeof(out), 59), "00:00:59");
	GIVES(ui_format_uptime(out, sizeof(out), 3600), "01:00:00");
	GIVES(ui_format_uptime(out, sizeof(out), 86400), "24:00:00");
	GIVES(ui_format_uptime(out, sizeof(out), 360061), "100:01:01");
	GIVES(ui_format_uptime(out, sizeof(out), UINT64_MAX),
	    "5124095576030431:00:15");
}

static void
test_bytes(void)
{
	char out[64];
	GIVES(ui_format_bytes(out, sizeof(out), 0), "0 B");
	GIVES(ui_format_bytes(out, sizeof(out), 1), "1 B");
	GIVES(ui_format_bytes(out, sizeof(out), 1023), "1023 B");
	GIVES(ui_format_bytes(out, sizeof(out), 1024), "1.0 KiB");
	GIVES(ui_format_bytes(out, sizeof(out), 1536), "1.5 KiB");
	GIVES(ui_format_bytes(out, sizeof(out), 1048524), "1023.9 KiB");
	GIVES(ui_format_bytes(out, sizeof(out), 1048525), "1.0 MiB");
	GIVES(ui_format_bytes(out, sizeof(out), 1048576), "1.0 MiB");
	GIVES(ui_format_bytes(out, sizeof(out), UINT64_C(1) << 30), "1.0 GiB");
	GIVES(ui_format_bytes(out, sizeof(out), UINT64_C(1) << 40), "1.0 TiB");
	GIVES(ui_format_bytes(out, sizeof(out), UINT64_C(1) << 50), "1.0 PiB");
	GIVES(ui_format_bytes(out, sizeof(out), UINT64_C(1) << 60), "1.0 EiB");
	GIVES(ui_format_bytes(out, sizeof(out), UINT64_MAX), "16.0 EiB");
}

static void
test_text_layout(void)
{
	unsigned int c;
	size_t size;
	char out[512], source[256];
	GIVES(ui_format_sanitize(out, sizeof(out), "ASCII Org"), "ASCII Org");
	GIVES(ui_format_sanitize(out, sizeof(out), NULL), "N/A");
	GIVES(ui_format_sanitize(out, sizeof(out), "\tA\n\r\b\a\177"),
	    "?A?????");
	GIVES(ui_format_sanitize(out, sizeof(out), "\033[31mOrg\033[0m"),
	    "?[31mOrg?[0m");
	GIVES(ui_format_sanitize(out, sizeof(out), "\033]0;title\aOrg"),
	    "?]0;title?Org");
	GIVES(ui_format_sanitize(out, sizeof(out), "\033]8;;url\033\\Org"),
	    "?]8;;url?\\Org");
	GIVES(ui_format_sanitize(out, sizeof(out), "A\303\251"),
	    "A??"); /* Valid
		       UTF-8.
		     */
	GIVES(ui_format_sanitize(out, sizeof(out), "e\314\201"),
	    "e??"); /* Combining.
		     */
	GIVES(ui_format_sanitize(out, sizeof(out), "\347\225\214"),
	    "???"); /* Wide. */
	GIVES(ui_format_sanitize(out, sizeof(out), "\360\237\230\200"), "????");
	GIVES(ui_format_sanitize(out, sizeof(out), "\300\257\355\240\200\377"),
	    "??????");
	GIVES(ui_format_sanitize(out, sizeof(out), "\342\202"),
	    "??"); /* Incomplete.
		    */
	GIVES(ui_format_sanitize(out, sizeof(out), "\23331m\235title\234"),
	    "?31m?title?");
	for (c = 1; c <= 255; c++)
		source[c - 1] = (char)c;
	source[255] = '\0';
	CHECK(ui_format_sanitize(out, sizeof(out), source) == 255);
	CHECK(strlen(out) == 255);
	for (c = 1; c <= 255; c++)
		CHECK(out[c - 1] == (c >= 0x20 && c <= 0x7e ? (char)c : '?'));
	CHECK(ui_format_sanitize(out, 128, source) == 255);
	CHECK(strcmp(out + strlen(out) - 3, "...") == 0);
	GIVES(ui_format_field(out, sizeof(out), "Org", 3, 0), "Org");
	GIVES(ui_format_field(out, sizeof(out), "Org", 5, 0), "Org  ");
	GIVES(ui_format_field(out, sizeof(out), "Org", 5, 1), "  Org");
	GIVES(ui_format_field(out, sizeof(out), "Important Org", 8, 0),
	    "Impor...");
	GIVES(ui_format_field(out, sizeof(out), "Important Org", 8, 1),
	    "Impor...");
	GIVES(ui_format_field(out, sizeof(out), "Long", 3, 0), "...");
	GIVES(ui_format_field(out, sizeof(out), "Long", 2, 0), "..");
	GIVES(ui_format_field(out, sizeof(out), "Long", 1, 0), ".");
	GIVES(ui_format_field(out, sizeof(out), "Long", 0, 0), "");
	GIVES(ui_format_field(out, sizeof(out), "", 3, 1), "   ");
	GIVES(ui_format_field(out, sizeof(out), "\303\251", 2, 0), "??");
	GIVES(ui_format_field(out, sizeof(out), NULL, 5, 0), "N/A  ");
	CHECK(ui_format_sanitize(NULL, 0, "Org") == 3);
	CHECK(ui_format_field(NULL, 0, "Org", 12, 0) == 12);
	CHECK(ui_format_field(out, 5, "123456", 8, 1) == 8);
	CHECK(strcmp(out, "1...") == 0);
	CHECK(ui_format_field(out, 5, "Org", 8, 1) == 8);
	CHECK(strcmp(out, " Org") == 0);
	CHECK(ui_format_sanitize(out, 4, "Org") == 3);
	CHECK(strcmp(out, "Org") == 0);
	CHECK(ui_format_sanitize(out, 3, "Org") == 3);
	CHECK(strcmp(out, "..") == 0);
	for (size = 1; size <= 14; size++) {
		memset(out, 'X', sizeof(out));
		CHECK(ui_format_field(out + 1, size, "Important Org", 13, 0) ==
		    13);
		CHECK(out[0] == 'X' && out[size + 1] == 'X');
		CHECK(out[size] == '\0');
		if (size > 1 && size < 14)
			CHECK(out[size - 1] == '.');
	}
	ui_format_count(source, sizeof(source), 123456);
	GIVES(ui_format_field(out, sizeof(out), source, 12, 1), "     123,456");
	GIVES(ui_format_field(out, sizeof(out), source, 7, 1), "123,456");
	GIVES(ui_format_field(out, sizeof(out), source, 6, 1), "123...");
	ui_format_percent(source, sizeof(source), 82.399, 1);
	GIVES(ui_format_field(out, sizeof(out), source, 8, 1), "   82.4%");
}

static void
test_buffer_contracts(void)
{
	CHECK_BOUNDS(ui_format_count(dst, capacity, UINT64_MAX),
	    "18,446,744,073,709,551,615");
	CHECK_BOUNDS(ui_format_compact(dst, capacity, UINT64_MAX),
	    "18446744073.7G");
	CHECK_BOUNDS(ui_format_percent(dst, capacity, 82.399, 1), "82.4%");
	CHECK_BOUNDS(ui_format_percent(dst, capacity, 0.00012, 1), "<0.01%");
	CHECK_BOUNDS(ui_format_percent(dst, capacity, 0, 0), "N/A");
	CHECK_BOUNDS(ui_format_ratio(dst, capacity, 1.125, 1), "1.13");
	CHECK_BOUNDS(ui_format_rate(dst, capacity, 999950, 1), "1.0M/s");
	CHECK_BOUNDS(ui_format_duration(dst, capacity, 104714, UI_TIME_MS, 1),
	    "1m45s");
	CHECK_BOUNDS(ui_format_duration(dst, capacity, DBL_MAX, UI_TIME_D, 1),
	    ">=2^64d");
	CHECK_BOUNDS(ui_format_uptime(dst, capacity, UINT64_MAX),
	    "5124095576030431:00:15");
	CHECK_BOUNDS(ui_format_bytes(dst, capacity, UINT64_MAX), "16.0 EiB");
	CHECK_BOUNDS(ui_format_sanitize(dst, capacity, "Important Org"),
	    "Important Org");
	CHECK(ui_format_compact(NULL, 0, UINT64_MAX) == 14);
	CHECK(ui_format_percent(NULL, 0, 82.399, 1) == 5);
	CHECK(ui_format_ratio(NULL, 0, 1.125, 1) == 4);
	CHECK(ui_format_rate(NULL, 0, 999950, 1) == 6);
	CHECK(ui_format_duration(NULL, 0, 104714, UI_TIME_MS, 1) == 5);
	CHECK(ui_format_uptime(NULL, 0, UINT64_MAX) == 22);
	CHECK(ui_format_bytes(NULL, 0, UINT64_MAX) == 8);
}

int
main(void)
{
	test_counts();
	test_compact();
	test_percent_ratio_rate();
	test_duration_uptime();
	test_bytes();
	test_text_layout();
	test_buffer_contracts();
	puts("ntpgeo UI formatting tests passed");
	return 0;
}
