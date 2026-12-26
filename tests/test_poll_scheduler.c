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
 * The poll scheduler on its own: accounting.o feeds it mode-3 requests through
 * the poll hook; the test plays the analysis worker. Checks queueing, overflow
 * recovery by rescan, draining, and re-queueing evidence that arrives while a
 * source is being analysed.
 */
#include <arpa/inet.h>

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/poll_scheduler.h"

static time_t now = 1760000000;
static uint64_t clock_ns = 1000000000ULL;
static struct poll_scheduler polls;

static int
country(void *c, const struct sockaddr *sa, char code[CODELEN])
{
	(void)c;
	(void)sa;
	strlcpy(code, "US", CODELEN);
	return 1;
}
static int
asn_off(void *c)
{
	(void)c;
	return 0;
}
static const struct asn_range *
no_asn(void *c, const struct sockaddr *sa)
{
	(void)c;
	(void)sa;
	return NULL;
}
static int
tracking(void *c)
{
	(void)c;
	return 1;
}
static time_t
wall(void *c)
{
	(void)c;
	return now;
}
static uint64_t
monotonic(void *c)
{
	(void)c;
	return clock_ns;
}
static uint64_t
scheduler_clock(void)
{
	return clock_ns;
}
static int
history(void *c, const char *cc, uint32_t asn, int f, enum packet_outcome o,
    unsigned int v, unsigned int m)
{
	(void)c;
	(void)cc;
	(void)asn;
	(void)f;
	(void)o;
	(void)v;
	(void)m;
	return 0;
}
static int
rollover(void *c)
{
	(void)c;
	return 1;
}
static void poll_client(void *c, struct live_source *src);

static struct accounting accounting = {.hooks = {.country = country,
					   .asn_enabled = asn_off,
					   .asn = no_asn,
					   .tracking = tracking,
					   .wall = wall,
					   .monotonic_ns = monotonic,
					   .history = history,
					   .rollover = rollover,
					   .poll_client = poll_client}};

static void
poll_client(void *c, struct live_source *src)
{
	(void)c;
	poll_scheduler_record(&polls, src, accounting.packet_mono_tick,
	    accounting.packet_timestamp);
}

/* One client request from 10.x.y.z (client index), at capture time t. */
static void
request(uint32_t client, double t)
{
	struct packet_parse r;
	memset(&r, 0, sizeof(r));
	r.outcome = PACKET_DATA;
	r.recognized = 1;
	r.source.sin.sin_family = AF_INET;
	r.source.sin.sin_addr.s_addr = htonl(0x0a000000U + client);
	r.version = 4;
	r.mode = 3;
	r.stratum = 0;
	polls.packet_poll_late = 0;
	accounting_begin_packet(&accounting, 0, (uint64_t)t, t);
	accounting_finish_packet(&accounting,
	    accounting_apply(&accounting, &r));
}

static struct poll_summary
summary(size_t *queued)
{
	struct poll_summary s = polls.live_polling;
	if (queued != NULL)
		*queued = polls.poll_queue_count;
	return s;
}

int
main(void)
{
	struct poll_summary s;
	uint32_t c;
	int i;
	struct poll_work *work = calloc(POLL_WORK_BATCH, sizeof(*work));
	size_t queued;
	assert(work != NULL);
	polls.monotonic_ns = scheduler_clock;
	accounting.mem_minute = (uint64_t)now / 60;

	/*
	 * Two requests 64 s apart give each client one interval and queue it
	 * once.
	 */
	for (c = 0; c < 100; c++)
		request(c, 1000.0);
	for (c = 0; c < 100; c++)
		request(c, 1064.0);
	s = summary(&queued);
	assert(queued == 100 && s.pending == 100 && s.client_sources == 100 &&
	    !s.rescan);
	assert(polls.live_interval_count == 100);

	/*
	 * The worker drains every pending source and records one analysis each.
	 */
	poll_scheduler_analyze(&polls, &accounting, work);
	s = summary(&queued);
	assert(queued == 0 && s.pending == 0 && s.analyzed_sources == 100);

	/*
	 * Evidence that arrives while a source is being analysed re-queues it.
	 */
	request(1, 1128.0);
	size_t taken = poll_scheduler_take(&polls, &accounting, work);
	assert(taken == 1);
	request(1, 1192.0);
	work[0].vote = poll_infer(&work[0].input);
	poll_scheduler_apply(&polls, &accounting, work, taken);
	s = summary(&queued);
	assert(s.pending == 1 && queued == 1);
	poll_scheduler_analyze(&polls, &accounting, work);
	s = summary(&queued);
	assert(s.pending == 0 && queued == 0);

	/*
	 * More dirty sources than the queue holds: overflow switches to
	 * rescans, which still analyse every source; no evidence is dropped.
	 */
	uint32_t clients = POLL_DIRTY_CAPACITY + 500;
	for (c = 1000; c < 1000 + clients; c++)
		request(c, 2000.0);
	for (c = 1000; c < 1000 + clients; c++)
		request(c, 2064.0);
	s = summary(&queued);
	assert(queued == POLL_DIRTY_CAPACITY && s.overflows == 500 &&
	    s.rescan && s.pending == clients);
	for (i = 0; i < 1000 && summary(NULL).pending != 0; i++)
		poll_scheduler_analyze(&polls, &accounting, work);
	s = summary(&queued);
	assert(s.pending == 0 && !s.rescan &&
	    s.analyzed_sources == 101 + clients - 1);

	poll_scheduler_reset(&polls);
	assert(polls.live_polling.pending == 0 && polls.poll_queue_count == 0 &&
	    polls.live_interval_count == 0);
	accounting_dispose_sources(&accounting);
	poll_scheduler_forget_sources(&polls);
	free(work);
	puts("poll scheduler tests passed: queue, drain, re-queue on new "
	     "evidence, overflow rescan");
	return 0;
}
