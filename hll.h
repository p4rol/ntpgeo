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
#ifndef NTPGEO_HLL_H
#define NTPGEO_HLL_H

#include <stdint.h>
#include <string.h>

/*
 * HyperLogLog distinct counts (Flajolet, Fusy, Gandouet and Meunier,
 * 2007): 1,024 one-byte registers, a standard error of about 3%. Used
 * while address tracking is off, when no address is kept: a day of hourly
 * sketches estimates how many different addresses were seen in the last
 * 24 hours. No libm: OpenBSD keeps it separate.
 */
#define HLL_BITS 10
#define HLL_REGISTERS (1U << HLL_BITS)
#define HLL_HOURS 24

struct hll {
	uint8_t reg[HLL_REGISTERS];
};

/* One sketch per hour of the last day; hour[i] is the hour sketch[i] is. */
struct hll_day {
	int64_t hour[HLL_HOURS];
	struct hll sketch[HLL_HOURS];
};

/* splitmix64's finalizer: every input bit reaches the top bits. */
static inline uint64_t
hll_mix(uint64_t x)
{
	x ^= x >> 30;
	x *= UINT64_C(0xbf58476d1ce4e5b9);
	x ^= x >> 27;
	x *= UINT64_C(0x94d049bb133111eb);
	return x ^ (x >> 31);
}

static inline void
hll_add(struct hll *h, uint64_t hash)
{
	uint64_t x = hll_mix(hash), rest = x << HLL_BITS;
	uint32_t index = (uint32_t)(x >> (64 - HLL_BITS));
	uint8_t rank = rest == 0 ? (uint8_t)(64 - HLL_BITS + 1) :
				   (uint8_t)(__builtin_clzll(rest) + 1);

	if (rank > h->reg[index])
		h->reg[index] = rank;
}

static inline void
hll_merge(struct hll *to, const struct hll *from)
{
	uint32_t i;

	for (i = 0; i < HLL_REGISTERS; i++)
		if (from->reg[i] > to->reg[i])
			to->reg[i] = from->reg[i];
}

/* ln(x) for x >= 1: x = 2^k y with y in [1, 2), then atanh's series. */
static inline double
hll_ln(double x)
{
	double t, t2, term, sum;
	int k = 0, n;

	while (x >= 2.0) {
		x /= 2.0;
		k++;
	}
	t = (x - 1.0) / (x + 1.0);
	t2 = t * t;
	term = t;
	sum = 0.0;
	for (n = 1; n < 40; n += 2) {
		sum += term / n;
		term *= t2;
	}
	return k * 0.69314718055994530942 + 2.0 * sum;
}

static inline double
hll_estimate(const struct hll *h)
{
	double m = HLL_REGISTERS, sum = 0.0, e;
	uint32_t i, zeros = 0;

	for (i = 0; i < HLL_REGISTERS; i++) {
		sum += 1.0 / (double)(UINT64_C(1) << h->reg[i]);
		zeros += h->reg[i] == 0;
	}
	e = 0.7213 / (1.0 + 1.079 / m) * m * m / sum;
	/* Few addresses: count the empty registers instead. */
	if (e <= 2.5 * m && zeros != 0)
		e = m * hll_ln(m / zeros);
	return e;
}

/* The sketch for hour, emptied first if it still holds an older hour. */
static inline struct hll *
hll_day_hour(struct hll_day *d, int64_t hour)
{
	size_t i = (size_t)(hour % HLL_HOURS);

	if (d->hour[i] != hour) {
		memset(&d->sketch[i], 0, sizeof(d->sketch[i]));
		d->hour[i] = hour;
	}
	return &d->sketch[i];
}

/* Different addresses in the 24 hours up to and including hour. */
static inline uint64_t
hll_day_estimate(const struct hll_day *d, int64_t hour)
{
	struct hll all;
	size_t i;
	int any = 0;

	memset(&all, 0, sizeof(all));
	for (i = 0; i < HLL_HOURS; i++)
		if (d->hour[i] > hour - HLL_HOURS && d->hour[i] <= hour) {
			hll_merge(&all, &d->sketch[i]);
			any = 1;
		}
	return any ? (uint64_t)(hll_estimate(&all) + 0.5) : 0;
}

#endif
