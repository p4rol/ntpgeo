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
#include <stdlib.h>
#include <string.h>

#include "control_view.h"

/* The declarations' bytes: slot 0 unused, none without kinds. */
static size_t
control_view_declared(size_t kinds)
{
	return kinds != 0 ? (kinds + 1) * sizeof(struct control_view_kind) : 0;
}

/* The bytes after the head: declarations, records, per-kind arrays. */
static size_t
control_view_tail(size_t kinds, size_t sources, size_t asns, size_t slots,
    size_t regions)
{
	return control_view_declared(kinds) +
	    sources * sizeof(struct live_source) +
	    asns * sizeof(struct live_asn) +
	    slots * (sizeof(struct cloud_stats) + sizeof(uint64_t) +
		sizeof(struct cloud_country_stats[NCOUNTRY])) +
	    regions * sizeof(struct cloud_region_row);
}

static void
control_view_kinds(struct control_view_kind *out,
    const struct cloud_table *t, size_t count)
{
	size_t k;

	for (k = 1; k <= count; k++) {
		strlcpy(out[k].key, cloud_kind_key(t, (int)k),
		    sizeof(out[k].key));
		strlcpy(out[k].name, cloud_kind_name(t, (int)k),
		    sizeof(out[k].name));
		strlcpy(out[k].category, cloud_kind_category(t, (int)k),
		    sizeof(out[k].category));
		strlcpy(out[k].credit, cloud_kind_credit(t, (int)k),
		    sizeof(out[k].credit));
		out[k].prefixes = t->providers[k];
	}
}

/* The snapshot's per-kind arrays, one after another at p. */
static void
control_view_kind_arrays(unsigned char *p, const struct analysis_result *r)
{
	size_t n = r->cloud_kinds;

	memcpy(p, r->clouds, n * sizeof(*r->clouds));
	p += n * sizeof(*r->clouds);
	memcpy(p, r->cloud_nondata, n * sizeof(*r->cloud_nondata));
	p += n * sizeof(*r->cloud_nondata);
	memcpy(p, r->cloud_countries, n * sizeof(*r->cloud_countries));
	p += n * sizeof(*r->cloud_countries);
	memcpy(p, r->cloud_regions,
	    r->cloud_region_rows * sizeof(*r->cloud_regions));
}

/* The Health view's strings, copied into the head's fields. */
static void
control_view_strings(struct control_view_head *head,
    const struct ui_health_view *health)
{
	head->health = *health;
	strlcpy(head->health_text, health->health ? health->health : "",
	    sizeof(head->health_text));
	strlcpy(head->ipv6, health->ipv6 ? health->ipv6 : "",
	    sizeof(head->ipv6));
	strlcpy(head->filter, health->filter ? health->filter : "",
	    sizeof(head->filter));
	strlcpy(head->wait_mode, health->wait_mode ? health->wait_mode : "",
	    sizeof(head->wait_mode));
	strlcpy(head->peeringdb, health->peeringdb ? health->peeringdb : "",
	    sizeof(head->peeringdb));
	strlcpy(head->geoip_type, health->geoip_type ? health->geoip_type : "",
	    sizeof(head->geoip_type));
	strlcpy(head->clouds, health->clouds ? health->clouds : "",
	    sizeof(head->clouds));
	strlcpy(head->registry, health->registry ? health->registry : "",
	    sizeof(head->registry));
	strlcpy(head->registry_fetched,
	    health->registry_fetched ? health->registry_fetched : "",
	    sizeof(head->registry_fetched));
	strlcpy(head->registry_changed,
	    health->registry_changed ? health->registry_changed : "",
	    sizeof(head->registry_changed));
	strlcpy(head->asn_changed, health->asn_changed ? health->asn_changed :
							   "",
	    sizeof(head->asn_changed));
	strlcpy(head->geoip_changed,
	    health->geoip_changed ? health->geoip_changed : "",
	    sizeof(head->geoip_changed));
}

int
control_view_encode(const char *version, const struct live_view_sample *sample,
    const struct ui_health_view *health, const struct analysis_result *snapshot,
    const struct control_view_settings *settings,
    const struct cloud_table *kinds, void **buffer, size_t *length)
{
	struct control_view_head *head;
	size_t sources = 0, asns = 0, size, slots = 0, regions = 0;
	size_t declared = kinds != NULL ? kinds->kind_count : 0;
	unsigned char *p, *tail;

	if (snapshot != NULL) {
		sources =
		    snapshot->sources != NULL ? snapshot->source_count : 0;
		asns = snapshot->asns != NULL ? snapshot->asn_count : 0;
		if (sources > CONTROL_VIEW_SOURCES_MAX)
			sources = CONTROL_VIEW_SOURCES_MAX;
		if (asns > CONTROL_VIEW_ASNS_MAX)
			asns = CONTROL_VIEW_ASNS_MAX;
		/* The arrays only when they match the declarations. */
		if (snapshot->clouds != NULL &&
		    snapshot->cloud_kinds == declared + 1) {
			slots = snapshot->cloud_kinds;
			regions = snapshot->cloud_region_rows;
		}
	}
	size = sizeof(*head) +
	    control_view_tail(declared, sources, asns, slots, regions);
	if ((p = calloc(1, size)) == NULL)
		return -1;
	head = (struct control_view_head *)(void *)p;
	strlcpy(head->version, version, sizeof(head->version));
	head->sample = *sample;
	head->sample.version = NULL;
	control_view_strings(head, health);
	head->settings = *settings;
	head->kind_count = declared;
	tail = p + sizeof(*head);
	control_view_kinds((struct control_view_kind *)(void *)tail, kinds,
	    declared);
	tail += control_view_declared(declared);
	if (snapshot != NULL) {
		head->has_snapshot = 1;
		memcpy(&head->snapshot, snapshot, sizeof(head->snapshot));
		head->snapshot.cloud_kinds = slots;
		head->snapshot.cloud_region_rows = regions;
		head->source_count = sources;
		head->asn_count = asns;
		if (sources != 0)
			memcpy(tail, snapshot->sources,
			    sources * sizeof(struct live_source));
		tail += sources * sizeof(struct live_source);
		if (asns != 0)
			memcpy(tail, snapshot->asns,
			    asns * sizeof(struct live_asn));
		tail += asns * sizeof(struct live_asn);
		if (slots != 0)
			control_view_kind_arrays(tail, snapshot);
	}
	*buffer = p;
	*length = size;
	return 0;
}

static int
control_view_asn_compare(const void *a, const void *b)
{
	const struct live_asn *x = *(const struct live_asn *const *)a;
	const struct live_asn *y = *(const struct live_asn *const *)b;

	return x->asn < y->asn ? -1 : x->asn > y->asn;
}

/* A string field ends inside its field; empty stays "". */
static const char *
control_view_text(char *field, size_t size)
{
	field[size - 1] = '\0';
	return field;
}

/* The snapshot's per-kind arrays, into the buffer; NULL without them. */
static void
control_view_rewire_kinds(struct analysis_result *r, unsigned char *p)
{
	size_t i, n = r->cloud_kinds;

	r->clouds = NULL;
	r->cloud_nondata = NULL;
	r->cloud_countries = NULL;
	r->cloud_regions = NULL;
	if (n == 0)
		return;
	r->clouds = (struct cloud_stats *)(void *)p;
	p += n * sizeof(*r->clouds);
	r->cloud_nondata = (uint64_t *)(void *)p;
	p += n * sizeof(*r->cloud_nondata);
	r->cloud_countries = (struct cloud_country_stats(*)[NCOUNTRY])(void *)p;
	p += n * sizeof(*r->cloud_countries);
	r->cloud_regions = (struct cloud_region_row *)(void *)p;
	for (i = 0; i < r->cloud_region_rows; i++)
		r->cloud_regions[i].name[sizeof(r->cloud_regions[i].name) - 1] =
		    '\0';
}

/* The capture's kinds: every string ends inside its field. */
static void
control_view_declarations(struct control_view *view,
    struct control_view_head *head, unsigned char *p)
{
	struct control_view_kind *k =
	    (struct control_view_kind *)(void *)(p + sizeof(*head));
	size_t i;

	for (i = 1; i <= head->kind_count; i++) {
		k[i].key[sizeof(k[i].key) - 1] = '\0';
		k[i].name[sizeof(k[i].name) - 1] = '\0';
		k[i].category[sizeof(k[i].category) - 1] = '\0';
		k[i].credit[sizeof(k[i].credit) - 1] = '\0';
	}
	view->kinds = head->kind_count != 0 ? k : NULL;
	view->kind_count = head->kind_count;
}

/* Every pointer of the snapshot and its records, into the buffer. */
static int
control_view_rewire(struct control_view *view, struct control_view_head *head,
    unsigned char *p)
{
	struct analysis_result *r = &head->snapshot;
	struct live_source *sources;
	struct live_asn *asns, key, *keyp, **found;
	unsigned char *kinds;
	size_t i;

	sources = (struct live_source *)(void *)(p + sizeof(*head) +
	    control_view_declared(head->kind_count));
	asns = (struct live_asn *)(void *)(sources + head->source_count);
	kinds = (unsigned char *)(asns + head->asn_count);
	control_view_rewire_kinds(r, kinds);
	r->sources = head->source_count != 0 ? sources : NULL;
	r->source_count = head->source_count;
	r->asns = head->asn_count != 0 ? asns : NULL;
	r->asn_count = head->asn_count;
	r->heap_owned = 0;
	for (i = 0; i < head->asn_count; i++) {
		asns[i].activity = NULL;
		asns[i].ring = NULL;
		asns[i].org[sizeof(asns[i].org) - 1] = '\0';
		asns[i].country[sizeof(asns[i].country) - 1] = '\0';
	}
	if (head->asn_count != 0) {
		view->by_asn = calloc(head->asn_count, sizeof(*view->by_asn));
		if (view->by_asn == NULL)
			return CONTROL_VIEW_MEMORY;
		for (i = 0; i < head->asn_count; i++)
			view->by_asn[i] = &asns[i];
		qsort(view->by_asn, head->asn_count, sizeof(*view->by_asn),
		    control_view_asn_compare);
	}
	/* A source's network name is that network's, found by number. */
	for (i = 0; i < head->source_count; i++) {
		sources[i].seen = NULL;
		sources[i].asn_org = NULL;
		sources[i].country[sizeof(sources[i].country) - 1] = '\0';
		if (view->by_asn == NULL || sources[i].asn == 0)
			continue;
		key.asn = sources[i].asn;
		keyp = &key;
		found = bsearch(&keyp, view->by_asn, head->asn_count,
		    sizeof(*view->by_asn), control_view_asn_compare);
		if (found != NULL && (*found)->org[0] != '\0')
			sources[i].asn_org = (*found)->org;
	}
	view->snapshot = r;
	return CONTROL_VIEW_OK;
}

/*
 * The snapshot's kinds: none, or one slot more than the declarations;
 * regions within CLOUD_REGION_TOP a kind, each of a declared kind.
 */
static int
control_view_kinds_valid(const struct control_view_head *head)
{
	const struct analysis_result *r = &head->snapshot;

	if (!head->has_snapshot)
		return 1;
	if (r->cloud_kinds == 0)
		return r->cloud_region_rows == 0;
	return r->cloud_kinds == head->kind_count + 1 &&
	    r->cloud_region_rows <=
	    (r->cloud_kinds - 1) * (uint64_t)CLOUD_REGION_TOP;
}

int
control_view_decode(const char *version, void *buffer, size_t length,
    struct control_view *view, char *other, size_t other_size)
{
	struct control_view_head *head = buffer;
	unsigned char *p = buffer;
	char sender[sizeof(head->version)];
	int rc;

	memset(view, 0, sizeof(*view));
	if (length < sizeof(head->version))
		return CONTROL_VIEW_MALFORMED;
	memcpy(sender, head->version, sizeof(sender));
	sender[sizeof(sender) - 1] = '\0';
	if (strcmp(sender, version) != 0) {
		if (other != NULL && other_size != 0)
			strlcpy(other, sender, other_size);
		return CONTROL_VIEW_VERSION;
	}
	if (length < sizeof(*head) || length > CONTROL_VIEW_BYTES_MAX ||
	    head->source_count > CONTROL_VIEW_SOURCES_MAX ||
	    head->asn_count > CONTROL_VIEW_ASNS_MAX ||
	    head->kind_count >= CLOUD_KINDS_MAX ||
	    (!head->has_snapshot &&
		(head->source_count != 0 || head->asn_count != 0)) ||
	    !control_view_kinds_valid(head) ||
	    length != sizeof(*head) +
		    control_view_tail(head->kind_count, head->source_count,
			head->asn_count,
			head->has_snapshot ? head->snapshot.cloud_kinds : 0,
			head->has_snapshot ? head->snapshot.cloud_region_rows :
					     0))
		return CONTROL_VIEW_MALFORMED;
	view->sample = head->sample;
	view->sample.version = NULL;
	view->health = head->health;
	view->health.health =
	    control_view_text(head->health_text, sizeof(head->health_text));
	view->health.ipv6 = control_view_text(head->ipv6, sizeof(head->ipv6));
	view->health.filter =
	    control_view_text(head->filter, sizeof(head->filter));
	view->health.wait_mode =
	    control_view_text(head->wait_mode, sizeof(head->wait_mode));
	view->health.peeringdb =
	    control_view_text(head->peeringdb, sizeof(head->peeringdb));
	view->health.geoip_type =
	    control_view_text(head->geoip_type, sizeof(head->geoip_type));
	if (view->health.geoip_type[0] == '\0')
		view->health.geoip_type = NULL;
	view->health.clouds =
	    control_view_text(head->clouds, sizeof(head->clouds));
	view->health.registry =
	    control_view_text(head->registry, sizeof(head->registry));
	view->health.registry_fetched = control_view_text(
	    head->registry_fetched, sizeof(head->registry_fetched));
	view->health.registry_changed = control_view_text(
	    head->registry_changed, sizeof(head->registry_changed));
	view->health.asn_changed =
	    control_view_text(head->asn_changed, sizeof(head->asn_changed));
	view->health.geoip_changed = control_view_text(head->geoip_changed,
	    sizeof(head->geoip_changed));
	view->settings = head->settings;
	control_view_declarations(view, head, p);
	if (head->has_snapshot &&
	    (rc = control_view_rewire(view, head, p)) != CONTROL_VIEW_OK) {
		free(view->by_asn);
		memset(view, 0, sizeof(*view));
		return rc;
	}
	view->buffer = buffer;
	return CONTROL_VIEW_OK;
}

void
control_view_free(struct control_view *view)
{
	free(view->by_asn);
	free(view->buffer);
	memset(view, 0, sizeof(*view));
}
