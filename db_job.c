#include <sys/types.h>
#include <sys/queue.h>
#include <sys/socket.h>

#include <imsg.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "db_job.h"
#include "historical_stats.h"
#include "source_persist_types.h"

int
db_job_receive(struct writer_job *w, struct imsg *imsg)
{
	struct flush_job *job = &w->header.job;
	size_t len;

	switch (imsg_get_type(imsg)) {
	case DB_PROC_JOB:
		if (w->pending ||
		    imsg_get_data(imsg, &w->header, sizeof(w->header)) == -1)
			return -1;
		if (job->group_count > HISTORY_GROUP_LIMIT ||
		    job->source_count >
			DB_WRITER_PAYLOAD_LIMIT / sizeof(*job->persist_rows))
			return -1;
		w->expected = job->group_count * sizeof(*job->groups) +
		    job->source_count * sizeof(*job->persist_rows);
		free(w->payload);
		w->payload = w->expected != 0 ? malloc(w->expected) : NULL;
		if (w->expected != 0 && w->payload == NULL)
			return -1;
		w->received = 0;
		w->pending = 1;
		return 0;
	case DB_PROC_DATA:
		/* imsg_get_data() consumes: take the length first. */
		len = imsg_get_len(imsg);
		if (!w->pending || len > w->expected - w->received ||
		    imsg_get_data(imsg, w->payload + w->received, len) == -1)
			return -1;
		w->received += len;
		return 0;
	default:
		return -1;
	}
}

/* NUL-terminated within size, and printable. */
static int
text(const char *s, size_t size)
{
	size_t i;

	for (i = 0; i < size; i++) {
		if (s[i] == '\0')
			return 1;
		if (s[i] < 0x20 || s[i] > 0x7e)
			return 0;
	}
	return 0;
}

/* A country code as the writer stores it: "", "??" or two letters. */
static int
code(const char *s)
{
	if (!text(s, CODELEN))
		return 0;
	return s[0] == '\0' || strcmp(s, "??") == 0 ||
	    (s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z' &&
		s[2] == '\0');
}

/* A time in seconds: finite and not negative. */
static int
seconds(double t)
{
	return isfinite(t) && t >= 0;
}

/* A minute: after the epoch and not after the next one. */
static int
minute(uint64_t m, time_t now)
{
	return m != 0 && m <= (uint64_t)now / 60 + 1;
}

static int
row_valid(const struct source_persist_row *r, time_t now)
{
	return (r->family == AF_INET || r->family == AF_INET6) &&
	    code(r->country) && minute(r->minute, now) &&
	    r->minute_client_requests <= r->minute_packets &&
	    seconds(r->minute_first_seen) && seconds(r->minute_last_seen) &&
	    seconds(r->minute_client_first) && seconds(r->minute_client_last) &&
	    seconds(r->interval_sum) && seconds(r->interval_min) &&
	    seconds(r->interval_max) &&
	    seconds(r->minute_first_interval_prev) &&
	    seconds(r->minute_first_interval);
}

static int
group_valid(const struct history_group *g)
{
	return (g->family == 0 || g->family == AF_INET ||
		   g->family == AF_INET6) &&
	    code(g->country);
}

int
db_job_valid(const struct writer_job *w, time_t now, char *why, size_t size)
{
	const struct flush_job *job = &w->header.job;
	const struct history_group *groups =
	    (const struct history_group *)(const void *)w->payload;
	const struct source_persist_row *rows =
	    (const struct source_persist_row *)(const void *)(w->payload +
		job->group_count * sizeof(*groups));
	size_t i;

	if (!w->pending || w->received != w->expected) {
		snprintf(why, size, "incomplete job");
		return 0;
	}
	if (!minute(job->minute, now)) {
		snprintf(why, size, "minute %llu out of range",
		    (unsigned long long)job->minute);
		return 0;
	}
	for (i = 0; i < NCOUNTRY; i++)
		if (!code(job->countries[i].code)) {
			snprintf(why, size, "country slot %zu", i);
			return 0;
		}
	if (!text(job->history.session, sizeof(job->history.session))) {
		snprintf(why, size, "session id");
		return 0;
	}
	for (i = 0; i < job->group_count; i++)
		if (!group_valid(&groups[i])) {
			snprintf(why, size, "group %zu", i);
			return 0;
		}
	for (i = 0; i < job->source_count; i++)
		if (!row_valid(&rows[i], now)) {
			snprintf(why, size, "address row %zu", i);
			return 0;
		}
	return 1;
}
