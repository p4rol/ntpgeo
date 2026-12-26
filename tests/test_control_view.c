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
 * The view codec on its own: a round trip with every pointer rewired into
 * the buffer and a source's network name found by number; no snapshot;
 * and what is refused: another version, short and long buffers, too many
 * sources or networks, counts without a snapshot; the kinds by name, with
 * the snapshot's per-kind arrays, and their refusals.
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/control_view.h"

static struct analysis_result snapshot;
static struct live_source sources[2];
static struct live_asn asns[3];
static const char table_name[] = "From the ASN table";

static void
fixture(struct live_view_sample *sample, struct ui_health_view *health,
    struct control_view_settings *settings)
{
	memset(sample, 0, sizeof(*sample));
	sample->total = 12345;
	sample->version = "ignored";
	memset(health, 0, sizeof(*health));
	health->health = "OK";
	health->ipv6 = "enabled";
	health->filter = "udp dst 123";
	health->wait_mode = "poll+timer";
	health->peeringdb = "loaded";
	health->geoip_type = NULL;
	health->seen_count = 77;
	settings->tracking_off = 0;
	settings->budget_now = 1U << 30;
	settings->budget_max = 4ULL << 30;
	memset(&snapshot, 0, sizeof(snapshot));
	memset(sources, 0, sizeof(sources));
	memset(asns, 0, sizeof(asns));
	asns[0].asn = 300;
	strlcpy(asns[0].org, "Three Hundred", sizeof(asns[0].org));
	asns[0].activity = (struct obs_bin *)(void *)&snapshot;
	asns[1].asn = 100;
	strlcpy(asns[1].org, "One Hundred", sizeof(asns[1].org));
	asns[2].asn = 200;
	sources[0].asn = 100;
	sources[0].asn_org = table_name;
	sources[0].packets = 9;
	sources[0].seen = (struct seen_record *)(void *)&snapshot;
	sources[1].asn = 999; /* not among the networks */
	sources[1].asn_org = table_name;
	snapshot.sources = sources;
	snapshot.source_count = 2;
	snapshot.asns = asns;
	snapshot.asn_count = 3;
	snapshot.requests = 4321;
	snapshot.heap_owned = 1;
}

static void
test_round_trip(void)
{
	struct live_view_sample sample;
	struct ui_health_view health;
	struct control_view_settings settings;
	struct control_view view;
	unsigned char *start, *end;
	void *buffer;
	size_t length;

	fixture(&sample, &health, &settings);
	assert(control_view_encode("9.9.9", &sample, &health, &snapshot,
		   &settings, NULL, &buffer, &length) == 0);
	assert(control_view_decode("9.9.9", buffer, length, &view, NULL, 0) ==
	    CONTROL_VIEW_OK);
	start = buffer;
	end = start + length;
	assert(view.buffer == buffer && view.sample.total == 12345 &&
	    view.sample.version == NULL);
	assert(strcmp(view.health.health, "OK") == 0 &&
	    strcmp(view.health.filter, "udp dst 123") == 0 &&
	    strcmp(view.health.peeringdb, "loaded") == 0 &&
	    view.health.geoip_type == NULL && view.health.seen_count == 77);
	assert((const unsigned char *)view.health.wait_mode >= start &&
	    (const unsigned char *)view.health.wait_mode < end);
	assert(view.settings.budget_max == 4ULL << 30);
	assert(view.snapshot != NULL && view.snapshot->requests == 4321 &&
	    !view.snapshot->heap_owned);
	assert(view.snapshot->source_count == 2 &&
	    view.snapshot->asn_count == 3);
	assert((unsigned char *)view.snapshot->sources > start &&
	    (unsigned char *)(view.snapshot->sources + 2) <= end &&
	    (unsigned char *)(view.snapshot->asns + 3) == end);
	/* Names by network number; no stale pointer survives. */
	assert(strcmp(view.snapshot->sources[0].asn_org, "One Hundred") == 0);
	assert(view.snapshot->sources[1].asn_org == NULL);
	assert(view.snapshot->sources[0].seen == NULL &&
	    view.snapshot->sources[0].packets == 9);
	assert(view.snapshot->asns[0].activity == NULL &&
	    strcmp(view.snapshot->asns[0].org, "Three Hundred") == 0);
	control_view_free(&view);

	/* Before the first analysis pass: no snapshot. */
	assert(control_view_encode("9.9.9", &sample, &health, NULL, &settings,
		   NULL, &buffer, &length) == 0);
	assert(length == sizeof(struct control_view_head));
	assert(control_view_decode("9.9.9", buffer, length, &view, NULL, 0) ==
	    CONTROL_VIEW_OK);
	assert(view.snapshot == NULL);
	control_view_free(&view);
}

static void
test_refused(void)
{
	struct live_view_sample sample;
	struct ui_health_view health;
	struct control_view_settings settings;
	struct control_view view;
	struct control_view_head *head;
	unsigned char *bigger;
	char other[16];
	void *buffer;
	size_t length;

	fixture(&sample, &health, &settings);
	assert(control_view_encode("9.9.9", &sample, &health, &snapshot,
		   &settings, NULL, &buffer, &length) == 0);
	head = buffer;
	/* Another version: named, not read further. */
	assert(control_view_decode("9.9.8", buffer, length, &view, other,
		   sizeof(other)) == CONTROL_VIEW_VERSION &&
	    strcmp(other, "9.9.9") == 0);
	/* Too short for a version, a head, or the records it counts. */
	assert(control_view_decode("9.9.9", buffer, 4, &view, NULL, 0) ==
	    CONTROL_VIEW_MALFORMED);
	assert(control_view_decode("9.9.9", buffer, sizeof(*head) - 1, &view,
		   NULL, 0) == CONTROL_VIEW_MALFORMED);
	assert(control_view_decode("9.9.9", buffer, length - 1, &view, NULL,
		   0) == CONTROL_VIEW_MALFORMED);
	/* Longer than it says. */
	assert((bigger = calloc(1, length + 8)) != NULL);
	memcpy(bigger, buffer, length);
	assert(control_view_decode("9.9.9", bigger, length + 8, &view, NULL,
		   0) == CONTROL_VIEW_MALFORMED);
	free(bigger);
	/* Counts over the limits, or without a snapshot. */
	head->source_count = CONTROL_VIEW_SOURCES_MAX + 1;
	assert(control_view_decode("9.9.9", buffer, length, &view, NULL, 0) ==
	    CONTROL_VIEW_MALFORMED);
	head->source_count = 2;
	head->asn_count = CONTROL_VIEW_ASNS_MAX + 1;
	assert(control_view_decode("9.9.9", buffer, length, &view, NULL, 0) ==
	    CONTROL_VIEW_MALFORMED);
	head->asn_count = 3;
	head->has_snapshot = 0;
	assert(control_view_decode("9.9.9", buffer, length, &view, NULL, 0) ==
	    CONTROL_VIEW_MALFORMED);
	head->has_snapshot = 1;
	/* Unterminated strings are cut at their field's end. */
	memset(head->health_text, 'x', sizeof(head->health_text));
	assert(control_view_decode("9.9.9", buffer, length, &view, NULL, 0) ==
	    CONTROL_VIEW_OK);
	assert(strlen(view.health.health) == sizeof(head->health_text) - 1);
	control_view_free(&view);
}

/* Two kinds declared; the snapshot's arrays for them. */
static void
kinds_fixture(struct cloud_table *t, struct cloud_stats *clouds,
    uint64_t *nondata, struct cloud_country_stats (*countries)[NCOUNTRY],
    struct cloud_region_row *regions)
{
	memset(t, 0, sizeof(*t));
	assert(cloud_table_declare(t, "aws", "AWS", "cloud", "", 5) == 0 &&
	    cloud_table_declare(t, "drop", "Spamhaus DROP", "abuse",
		"DROP list (c) Spamhaus", 2) == 0);
	memset(clouds, 0, 3 * sizeof(*clouds));
	clouds[2].packets = 42;
	nondata[0] = nondata[1] = 0;
	nondata[2] = 7;
	memset(countries, 0, 3 * sizeof(*countries));
	countries[1][5].packets = 11;
	memset(regions, 0, 2 * sizeof(*regions));
	regions[0].provider = 1;
	/* Unterminated: cut at its field's end on decoding. */
	memset(regions[0].name, 'r', sizeof(regions[0].name));
	regions[1].provider = 2;
	strlcpy(regions[1].name, "SBL1", sizeof(regions[1].name));
	snapshot.cloud_kinds = 3;
	snapshot.clouds = clouds;
	snapshot.cloud_nondata = nondata;
	snapshot.cloud_countries = countries;
	snapshot.cloud_regions = regions;
	snapshot.cloud_region_rows = 2;
}

static void
test_kinds(void)
{
	static struct cloud_country_stats countries[3][NCOUNTRY];
	struct cloud_stats clouds[3];
	struct cloud_region_row regions[2];
	uint64_t nondata[3];
	struct live_view_sample sample;
	struct ui_health_view health;
	struct control_view_settings settings;
	struct control_view view;
	struct control_view_head *head;
	struct cloud_table t;
	unsigned char *start, *end;
	void *buffer;
	size_t length;

	fixture(&sample, &health, &settings);
	kinds_fixture(&t, clouds, nondata, countries, regions);
	assert(control_view_encode("9.9.9", &sample, &health, &snapshot,
		   &settings, &t, &buffer, &length) == 0);
	assert(control_view_decode("9.9.9", buffer, length, &view, NULL, 0) ==
	    CONTROL_VIEW_OK);
	start = buffer;
	end = start + length;
	assert(view.kind_count == 2 && strcmp(view.kinds[1].key, "aws") == 0 &&
	    strcmp(view.kinds[2].name, "Spamhaus DROP") == 0 &&
	    strcmp(view.kinds[2].credit, "DROP list (c) Spamhaus") == 0 &&
	    view.kinds[1].prefixes == 5);
	assert(view.snapshot->cloud_kinds == 3 &&
	    (unsigned char *)view.snapshot->clouds > start &&
	    (unsigned char *)(view.snapshot->cloud_regions + 2) == end);
	assert(view.snapshot->clouds[2].packets == 42 &&
	    view.snapshot->cloud_nondata[2] == 7 &&
	    view.snapshot->cloud_countries[1][5].packets == 11 &&
	    strcmp(view.snapshot->cloud_regions[1].name, "SBL1") == 0 &&
	    strlen(view.snapshot->cloud_regions[0].name) ==
		sizeof(regions[0].name) - 1);
	control_view_free(&view);

	/* Arrays for another number of kinds are not sent. */
	snapshot.cloud_kinds = 2;
	assert(control_view_encode("9.9.9", &sample, &health, &snapshot,
		   &settings, &t, &buffer, &length) == 0);
	assert(control_view_decode("9.9.9", buffer, length, &view, NULL, 0) ==
	    CONTROL_VIEW_OK);
	assert(view.kind_count == 2 && view.snapshot->cloud_kinds == 0 &&
	    view.snapshot->clouds == NULL);
	control_view_free(&view);
	snapshot.cloud_kinds = 3;

	/* Refused: kinds that disagree with the arrays, too many regions. */
	assert(control_view_encode("9.9.9", &sample, &health, &snapshot,
		   &settings, &t, &buffer, &length) == 0);
	head = buffer;
	head->snapshot.cloud_kinds = 4;
	assert(control_view_decode("9.9.9", buffer, length, &view, NULL, 0) ==
	    CONTROL_VIEW_MALFORMED);
	head->snapshot.cloud_kinds = 3;
	head->snapshot.cloud_region_rows = 2 * CLOUD_REGION_TOP + 1;
	assert(control_view_decode("9.9.9", buffer, length, &view, NULL, 0) ==
	    CONTROL_VIEW_MALFORMED);
	head->snapshot.cloud_region_rows = 2;
	head->kind_count = CLOUD_KINDS_MAX;
	assert(control_view_decode("9.9.9", buffer, length, &view, NULL, 0) ==
	    CONTROL_VIEW_MALFORMED);
	head->kind_count = 2;
	assert(control_view_decode("9.9.9", buffer, length, &view, NULL, 0) ==
	    CONTROL_VIEW_OK);
	control_view_free(&view);
	cloud_table_clear(&t);
	memset(&snapshot, 0, sizeof(snapshot));
}

int
main(void)
{
	test_round_trip();
	test_refused();
	test_kinds();
	printf("control view tests passed: round trip, pointers rewired, "
	       "names by network, no snapshot, refusals, kinds by name\n");
	return 0;
}
