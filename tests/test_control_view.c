/*
 * The view codec on its own: a round trip with every pointer rewired into
 * the buffer and a source's network name found by number; no snapshot;
 * and what is refused: another version, short and long buffers, too many
 * sources or networks, counts without a snapshot.
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../control_view.h"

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
		   &settings, &buffer, &length) == 0);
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
		   &buffer, &length) == 0);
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
		   &settings, &buffer, &length) == 0);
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

int
main(void)
{
	test_round_trip();
	test_refused();
	printf("control view tests passed: round trip, pointers rewired, "
	       "names by network, no snapshot, refusals\n");
	return 0;
}
