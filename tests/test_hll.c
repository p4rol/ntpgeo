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
/*
 * The HyperLogLog sketches on their own: the logarithm, accuracy from a
 * few to a million addresses, repeats not counted again, merging, and a
 * day of hourly sketches forgetting hours older than 24.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../src/hll.h"

static struct hll_day day;

/* Within fraction of the truth, with at least one address of slack. */
static void
near(double estimate, double truth, double fraction)
{
	double slack = truth * fraction > 1.0 ? truth * fraction : 1.0;

	if (estimate < truth - slack || estimate > truth + slack) {
		fprintf(stderr, "estimate %.0f for %.0f is off by more than "
				"%.0f\n",
		    estimate, truth, slack);
		assert(0);
	}
}

int
main(void)
{
	struct hll a, b;
	uint64_t i, n;
	static const uint64_t sizes[] = {1, 5, 100, 1000, 10000, 100000,
	    1000000};
	size_t s;

	/* The logarithm, against known values. */
	near(hll_ln(1.0) * 1e6, 0.0, 0.0);
	near(hll_ln(2.718281828459045) * 1e6, 1e6, 1e-6);
	near(hll_ln(1024.0) * 1e6, 6931471.8, 1e-6);
	near(hll_ln(3.0) * 1e6, 1098612.3, 1e-6);

	/*
	 * Empty, then accuracy: about 3% standard error (2% for a hundred),
	 * so 6% and 10% hold for these fixed inputs.
	 */
	memset(&a, 0, sizeof(a));
	assert(hll_estimate(&a) == 0.0);
	for (s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
		memset(&a, 0, sizeof(a));
		for (i = 0; i < sizes[s]; i++)
			hll_add(&a, i * 2654435761ULL + 17);
		near(hll_estimate(&a), (double)sizes[s],
		    sizes[s] < 1000 ? 0.06 : 0.10);
		/* Seeing them all again changes nothing. */
		memcpy(&b, &a, sizeof(a));
		for (i = 0; i < sizes[s]; i++)
			hll_add(&b, i * 2654435761ULL + 17);
		assert(memcmp(&a, &b, sizeof(a)) == 0);
	}

	/* Merging two halves is the whole. */
	memset(&a, 0, sizeof(a));
	memset(&b, 0, sizeof(b));
	n = 50000;
	for (i = 0; i < n; i++)
		hll_add(i < n / 2 ? &a : &b, i);
	hll_merge(&a, &b);
	near(hll_estimate(&a), (double)n, 0.10);

	/* A day of hours: 1,000 new addresses an hour for 30 hours. */
	for (i = 0; i < 30 * 1000; i++)
		hll_add(hll_day_hour(&day, 1000 + (int64_t)(i / 1000)), i);
	/* Hours 1006 to 1029: 24,000 addresses. */
	near((double)hll_day_estimate(&day, 1029), 24000.0, 0.10);
	/* From hour 1029 alone, an hour later: only 1,000 are left. */
	near((double)hll_day_estimate(&day, 1029 + 23), 1000.0, 0.10);
	assert(hll_day_estimate(&day, 1029 + 24) == 0);
	/* A slot reused for a new hour starts empty. */
	hll_add(hll_day_hour(&day, 1030 + 24), 1);
	near((double)hll_day_estimate(&day, 1030 + 24), 1.0, 0.0);

	printf("HyperLogLog tests passed: logarithm, accuracy to a million, "
	       "repeats, merge, hourly day\n");
	return 0;
}
