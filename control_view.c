#include <stdlib.h>
#include <string.h>

#include "control_view.h"

int
control_view_encode(const char *version, const struct live_view_sample *sample,
    const struct ui_health_view *health, const struct analysis_result *snapshot,
    const struct control_view_settings *settings, void **buffer,
    size_t *length)
{
	struct control_view_head *head;
	size_t sources = 0, asns = 0, size;
	unsigned char *p;

	if (snapshot != NULL) {
		sources =
		    snapshot->sources != NULL ? snapshot->source_count : 0;
		asns = snapshot->asns != NULL ? snapshot->asn_count : 0;
		if (sources > CONTROL_VIEW_SOURCES_MAX)
			sources = CONTROL_VIEW_SOURCES_MAX;
		if (asns > CONTROL_VIEW_ASNS_MAX)
			asns = CONTROL_VIEW_ASNS_MAX;
	}
	size = sizeof(*head) + sources * sizeof(struct live_source) +
	    asns * sizeof(struct live_asn);
	if ((p = calloc(1, size)) == NULL)
		return -1;
	head = (struct control_view_head *)(void *)p;
	strlcpy(head->version, version, sizeof(head->version));
	head->sample = *sample;
	head->sample.version = NULL;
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
	head->settings = *settings;
	if (snapshot != NULL) {
		head->has_snapshot = 1;
		memcpy(&head->snapshot, snapshot, sizeof(head->snapshot));
		head->source_count = sources;
		head->asn_count = asns;
		if (sources != 0)
			memcpy(p + sizeof(*head), snapshot->sources,
			    sources * sizeof(struct live_source));
		if (asns != 0)
			memcpy(p + sizeof(*head) +
				sources * sizeof(struct live_source),
			    snapshot->asns, asns * sizeof(struct live_asn));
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

/* Every pointer of the snapshot and its records, into the buffer. */
static int
control_view_rewire(struct control_view *view, struct control_view_head *head,
    unsigned char *p)
{
	struct analysis_result *r = &head->snapshot;
	struct live_source *sources;
	struct live_asn *asns, key, *keyp, **found;
	size_t i;

	sources = (struct live_source *)(void *)(p + sizeof(*head));
	asns = (struct live_asn *)(void *)(p + sizeof(*head) +
	    head->source_count * sizeof(struct live_source));
	r->sources = head->source_count != 0 ? sources : NULL;
	r->source_count = head->source_count;
	r->asns = head->asn_count != 0 ? asns : NULL;
	r->asn_count = head->asn_count;
	r->heap_owned = 0;
	for (i = 0; i < head->asn_count; i++) {
		asns[i].activity = NULL;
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
	    (!head->has_snapshot &&
		(head->source_count != 0 || head->asn_count != 0)) ||
	    length != sizeof(*head) +
		    head->source_count * sizeof(struct live_source) +
		    head->asn_count * sizeof(struct live_asn))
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
