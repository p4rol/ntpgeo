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
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/control_view.h"

/*
 * Deterministic mutation fuzzing of the ntpgeoctl live view decoder: a
 * valid encoding with bytes flipped (most in the head, where the counts
 * and lengths are), cut short or grown. The decoder must refuse, or hand
 * back a view whose every pointer leads into its own buffer. Built with
 * UBSan in trap mode and run with guard-page malloc.
 */
#ifdef NDEBUG
#error "fuzz_control_view requires assertions"
#endif

static uint64_t state = UINT64_C(0x8ebc6af09c88c6e3);

static uint64_t
next(void)
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return state;
}

static struct analysis_result snapshot;
static struct live_source sources[3];
static struct live_asn asns[4];
/* Two declared kinds and the snapshot's arrays for them. */
static struct cloud_table kinds;
static struct cloud_stats clouds[3];
static uint64_t nondata[3];
static struct cloud_country_stats countries[3][NCOUNTRY];
static struct cloud_region_row regions[2];

static int
inside(const void *p, const void *buffer, size_t length)
{
	const unsigned char *b = buffer;

	return p == NULL ||
	    ((const unsigned char *)p >= b &&
		(const unsigned char *)p < b + length);
}

static void
check_view(const struct control_view *view, size_t length)
{
	const struct analysis_result *r = view->snapshot;
	const struct ui_health_view *h = &view->health;
	const char *const strings[] = {h->health, h->ipv6, h->filter,
	    h->wait_mode, h->peeringdb, h->geoip_type, h->clouds, h->registry,
	    h->registry_fetched, h->registry_changed, h->asn_changed,
	    h->geoip_changed};
	size_t i;

	assert(view->sample.version == NULL);
	for (i = 0; i < sizeof(strings) / sizeof(strings[0]); i++)
		assert(inside(strings[i], view->buffer, length) &&
		    (strings[i] == NULL || strlen(strings[i]) < 128));
	if (r == NULL)
		return;
	assert(inside(r, view->buffer, length));
	assert(inside(r->sources, view->buffer, length) &&
	    inside(r->asns, view->buffer, length));
	if (r->source_count != 0)
		assert(inside(r->sources + r->source_count - 1, view->buffer,
		    length));
	if (r->asn_count != 0)
		assert(inside(r->asns + r->asn_count - 1, view->buffer,
		    length));
	for (i = 0; i < r->source_count; i++)
		assert(r->sources[i].seen == NULL &&
		    inside(r->sources[i].asn_org, view->buffer, length));
	for (i = 0; i < r->asn_count; i++)
		assert(r->asns[i].activity == NULL &&
		    strlen(r->asns[i].org) < sizeof(r->asns[i].org));
	for (i = 0; i < r->asn_count; i++)
		assert(view->by_asn[i] >= r->asns &&
		    view->by_asn[i] < r->asns + r->asn_count);
	/* The kinds: declared within the limit, every string terminated. */
	assert(view->kind_count < CLOUD_KINDS_MAX &&
	    (view->kind_count == 0) == (view->kinds == NULL));
	for (i = 1; i <= view->kind_count; i++)
		assert(inside(&view->kinds[i], view->buffer, length) &&
		    strlen(view->kinds[i].key) < sizeof(view->kinds[i].key) &&
		    strlen(view->kinds[i].credit) <
			sizeof(view->kinds[i].credit));
	/* The per-kind arrays: none, or one slot more, all in the buffer. */
	assert(r->cloud_kinds == 0 || r->cloud_kinds == view->kind_count + 1);
	assert((r->cloud_kinds == 0) == (r->clouds == NULL));
	if (r->cloud_kinds != 0)
		assert(inside(r->clouds + r->cloud_kinds - 1, view->buffer,
			   length) &&
		    inside(r->cloud_countries + r->cloud_kinds - 1,
			view->buffer, length) &&
		    r->cloud_region_rows <=
			(r->cloud_kinds - 1) * CLOUD_REGION_TOP);
	for (i = 0; i < r->cloud_region_rows; i++)
		assert(inside(&r->cloud_regions[i], view->buffer, length) &&
		    strlen(r->cloud_regions[i].name) <
			sizeof(r->cloud_regions[i].name));
}

/* The two kinds, and the snapshot's arrays for them. */
static void
kinds_snapshot(void)
{
	assert(cloud_table_declare(&kinds, "aws", "AWS", "cloud", "", 4) == 0 &&
	    cloud_table_declare(&kinds, "drop", "Spamhaus DROP", "abuse",
		"DROP list (c) Spamhaus", 1) == 0);
	clouds[1].packets = 9;
	nondata[2] = 3;
	countries[2][7].packets = 5;
	regions[0].provider = 1;
	strlcpy(regions[0].name, "eu-west-1", sizeof(regions[0].name));
	regions[1].provider = 2;
	strlcpy(regions[1].name, "SBL1", sizeof(regions[1].name));
	snapshot.cloud_kinds = 3;
	snapshot.clouds = clouds;
	snapshot.cloud_nondata = nondata;
	snapshot.cloud_countries = countries;
	snapshot.cloud_regions = regions;
	snapshot.cloud_region_rows = 2;
}

int
main(int argc, char **argv)
{
	struct live_view_sample sample = {0};
	struct ui_health_view health = {0};
	struct control_view_settings settings = {0, 1U << 30, 4ULL << 30};
	struct control_view view;
	unsigned long i, iterations = argc > 1 ?
	    (unsigned long)strtonum(argv[1], 0, 10000000, NULL) :
	    2000;
	unsigned long decoded = 0, refused = 0;
	unsigned char *valid, *copy;
	size_t length, size, k, flips, at;
	char other[32];
	uint64_t seed;
	void *buffer;

	if (argc > 2)
		state = (uint64_t)strtonum(argv[2], 0, LLONG_MAX, NULL) | 1;
	seed = state;
	if (iterations == 0)
		return 2;
	health.health = "OK";
	health.peeringdb = "loaded";
	health.registry = "loaded";
	health.registry_fetched = "2026-10-31";
	for (k = 0; k < 4; k++) {
		asns[k].asn = (uint32_t)(100 * (k + 1));
		snprintf(asns[k].org, sizeof(asns[k].org), "Network %zu", k);
	}
	for (k = 0; k < 3; k++)
		sources[k].asn = (uint32_t)(100 * (k + 1));
	snapshot.sources = sources;
	snapshot.source_count = 3;
	snapshot.asns = asns;
	snapshot.asn_count = 4;
	kinds_snapshot();
	assert(control_view_encode("9.9.9", &sample, &health, &snapshot,
		   &settings, &kinds, &buffer, &length) == 0);
	valid = buffer;
	for (i = 0; i < iterations; i++) {
		size = length;
		switch (next() % 4) {
		case 0:
			size = (size_t)(next() % length);
			break;
		case 1:
			size = length + (size_t)(next() % 4096);
			break;
		}
		assert((copy = calloc(1, size + 1)) != NULL);
		memcpy(copy, valid, size < length ? size : length);
		flips = (size_t)(next() % 8);
		for (k = 0; k < flips && size != 0; k++) {
			/* Mostly the head: counts, lengths, strings. */
			at = (size_t)(next() % size);
			if (next() % 4)
				at %= size < 4096 ? size : 4096;
			copy[at] ^= (unsigned char)(1U << (next() % 8));
			if (next() % 8 == 0)
				copy[at] = (unsigned char)next();
		}
		if (control_view_decode("9.9.9", copy, size, &view, other,
			sizeof(other)) == CONTROL_VIEW_OK) {
			check_view(&view, size);
			control_view_free(&view);
			decoded++;
		} else {
			free(copy);
			refused++;
		}
	}
	free(valid);
	cloud_table_clear(&kinds);
	printf("view decoder fuzzing passed: %lu views (%lu decoded, %lu "
	       "refused), seed %llu\n",
	    iterations, decoded, refused, (unsigned long long)seed);
	return 0;
}
