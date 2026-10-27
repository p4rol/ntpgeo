#ifndef NTPGEO_SOURCE_PERSIST_H
#define NTPGEO_SOURCE_PERSIST_H

#include "source_persist_types.h"

static inline void
source_persist_project(struct source_persist_row *row,
    const struct live_source *src)
{
	memset(row, 0, sizeof(*row));
	row->family = src->family;
	row->addr4 = src->addr4;
	row->addr6 = src->addr6;
	strlcpy(row->country, src->country, sizeof(row->country));
	row->asn = src->asn;
	row->minute = src->minute;
	row->minute_packets = src->minute_packets;
	row->minute_client_requests = src->minute_client_requests;
	row->minute_first_seen = src->minute_first_seen;
	row->minute_last_seen = src->minute_last_seen;
	row->minute_client_first = src->minute_client_first;
	row->minute_client_last = src->minute_client_last;
	row->interval_count = src->interval_count;
	row->interval_sum = src->interval_sum;
	row->interval_min = src->interval_min;
	row->interval_max = src->interval_max;
	memcpy(row->interval_hist, src->interval_hist,
	    sizeof(row->interval_hist));
	row->minute_version_mask = src->minute_version_mask;
	row->poll_flags = src->poll.flags;
	row->minute_first_interval_prev = src->minute_first_interval_prev;
	row->minute_first_interval = src->minute_first_interval;
}

#endif
