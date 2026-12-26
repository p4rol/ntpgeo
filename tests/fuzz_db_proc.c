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
#include <sys/types.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/uio.h>

#include <assert.h>
#include <imsg.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "../src/db_job.h"
#include "../src/historical_stats.h"
#include "../src/source_persist_types.h"

/*
 * Deterministic mutation fuzzing of the database writer's input: jobs sent
 * over a real imsg channel, as the main process sends them, with a field
 * of one row or group set out of range, counts inflated, pieces cut,
 * resized, sent after their job ended or before it began, and a second job
 * before the first is complete. The writer's receive must refuse what does
 * not add up, and its row check must refuse every job with a field out of
 * range and accept every clean one. No database: only the receiving side
 * runs. Built with UBSan in trap mode and run with guard-page malloc.
 */
#ifdef NDEBUG
#error "fuzz_db_proc requires assertions"
#endif

static uint64_t state = UINT64_C(0x2545f4914f6cdd1d);

static uint64_t
next(void)
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return state;
}

static time_t now = 1800000000;

static void
clean_job(struct db_proc_job *header, struct history_group *groups,
    size_t ng, struct source_persist_row *rows, size_t nr)
{
	size_t i;

	memset(header, 0, sizeof(*header));
	header->job.minute = (uint64_t)now / 60;
	strlcpy(header->job.countries[0].code, "US", CODELEN);
	strlcpy(header->job.countries[1].code, "??", CODELEN);
	strlcpy(header->job.history.session, "0123456789abcdef",
	    sizeof(header->job.history.session));
	header->job.group_count = ng;
	header->job.source_count = nr;
	header->job.countries[0].v4 = 7;
	header->job.countries[0].v6 = 2;
	header->job.countries[0].total = 9;
	/* Half the jobs mark the minute before (3.88.0). */
	if (next() % 2) {
		header->job.history.amend_minute = header->job.minute - 1;
		header->job.history.amend_errors = 8 | 64;
	}
	memset(groups, 0, ng * sizeof(*groups));
	for (i = 0; i < ng; i++) {
		struct history_protocol *c = &groups[i].counts;

		groups[i].family = i % 2 ? AF_INET6 : AF_INET;
		strlcpy(groups[i].country, i % 3 ? "NL" : "??", 3);
		groups[i].used = 1;
		/* Three data packets, two of them requests, one control. */
		c->outcomes[0] = 3;
		c->outcomes[1] = 1;
		c->requests = 2;
		c->versions[4] = 4;
		c->modes[3] = 3;
		c->modes[6] = 1;
		header->job.history.protocol.outcomes[0] += 3;
		header->job.history.protocol.outcomes[1] += 1;
		header->job.history.protocol.requests += 2;
		header->job.history.protocol.versions[4] += 4;
		header->job.history.protocol.modes[3] += 3;
		header->job.history.protocol.modes[6] += 1;
	}
	memset(rows, 0, nr * sizeof(*rows));
	for (i = 0; i < nr; i++) {
		rows[i].family = AF_INET;
		strlcpy(rows[i].country, "DE", CODELEN);
		rows[i].minute = header->job.minute;
		rows[i].minute_packets = 5;
		rows[i].minute_client_requests = 3;
		rows[i].minute_first_seen = (double)now;
		rows[i].minute_last_seen = (double)now + 30;
	}
}

/* Counts that do not add up, each field in range. */
static void
break_count(struct db_proc_job *header, struct history_group *groups,
    size_t ng, int which)
{
	struct history_protocol *p = &header->job.history.protocol;
	size_t g = ng ? (size_t)(next() % ng) : 0;

	switch (which) {
	case 0:
		header->job.countries[0].total = 8;
		break;
	case 1:
		if (ng) {
			groups[g].counts.requests = 4;
			break;
		}
		p->requests = 1;
		break;
	case 2:
		if (ng) {
			groups[g].counts.modes[3] = 9;
			break;
		}
		p->versions[0] = 1;
		break;
	default:
		/* The minute counts less than its groups. */
		if (ng) {
			p->outcomes[0] = p->requests = 0;
			p->versions[4] = p->modes[3] = p->modes[6] = 0;
			break;
		}
		header->job.countries[1].v4 = 1;
	}
}

/* An amendment of a later minute, of unknown bits, or of no minute. */
static void
break_amend(struct db_proc_job *header, int which)
{
	struct history_period *h = &header->job.history;

	h->amend_minute = header->job.minute - 1;
	h->amend_errors = 8;
	if (which == 0)
		h->amend_minute = header->job.minute;
	else if (which == 1)
		h->amend_errors = 256;
	else
		h->amend_minute = 0;
}

/* One field, WHICH of 0 to 11, set out of range somewhere. */
static void
break_field(struct db_proc_job *header, struct history_group *groups,
    size_t ng, struct source_persist_row *rows, size_t nr, int which)
{
	size_t r = nr ? (size_t)(next() % nr) : 0;
	size_t g = ng ? (size_t)(next() % ng) : 0;

	if (which == 9 && nr) {
		rows[r].interval_count = 2;
		rows[r].interval_min = 5;
		rows[r].interval_max = 1;
		return;
	}
	switch (which) {
	case 0:
		header->job.minute = 0;
		break;
	case 1:
		header->job.minute = (uint64_t)now / 60 + 100;
		break;
	case 2:
		memset(header->job.countries[next() % NCOUNTRY].code, 'X',
		    CODELEN);
		break;
	case 3:
		memset(header->job.history.session, 'a',
		    sizeof(header->job.history.session));
		break;
	case 4:
		if (ng) {
			groups[g].family = 99;
			break;
		}
		/* FALLTHROUGH */
	case 5:
		if (ng) {
			strlcpy(groups[g].country, "\x1b[", 3);
			break;
		}
		/* FALLTHROUGH */
	case 6:
		if (nr) {
			rows[r].family = 0;
			break;
		}
		header->job.minute = 0;
		break;
	case 7:
		if (nr) {
			rows[r].minute_client_requests = 6;
			break;
		}
		header->job.minute = 0;
		break;
	case 8:
		if (nr) {
			rows[r].minute_first_seen = NAN;
			break;
		}
		header->job.minute = 0;
		break;
	case 10:
		if (nr) {
			memcpy(rows[r].country, "de", CODELEN);
			break;
		}
		header->job.minute = 0;
		break;
	default:
		if (nr) {
			rows[r].minute = 0;
			break;
		}
		header->job.minute = 0;
	}
}

/*
 * Sends one job as the main process would, the framing sometimes wrong:
 * mode 0 inflates its row count, 1 leaves out its header, 2 sends the
 * header twice, 3 adds a piece too many, 4 an unknown message.
 */
static void
send_job(struct imsgbuf *out, struct db_proc_job *header,
    const unsigned char *payload, size_t length, int garbled, int mode)
{
	size_t offset, piece;

	if (garbled && mode == 0)
		header->job.source_count = (size_t)next();
	if (!(garbled && mode == 1))
		assert(imsg_compose(out, DB_PROC_JOB, 0, 0, -1, header,
		    sizeof(*header)) != -1);
	if (garbled && mode == 2)
		assert(imsg_compose(out, DB_PROC_JOB, 0, 0, -1, header,
		    sizeof(*header)) != -1);
	for (offset = 0; offset < length; offset += piece) {
		piece = 1 + (size_t)(next() % 600);
		if (piece > length - offset)
			piece = length - offset;
		assert(imsg_compose(out, DB_PROC_DATA, 0, 0, -1,
		    payload + offset, piece) != -1);
	}
	if (garbled && mode == 3)
		assert(imsg_compose(out, DB_PROC_DATA, 0, 0, -1, payload, 8) !=
		    -1);
	if (garbled && mode == 4)
		assert(imsg_compose(out, 99, 0, 0, -1, NULL, 0) != -1);
	assert(imsgbuf_flush(out) == 0);
}

/* Takes everything sent into w; 1 when a message was refused. */
static int
receive_job(struct imsgbuf *in, struct writer_job *w)
{
	struct imsg imsg;
	int bad = 0;

	w->pending = 0;
	while (!bad && imsgbuf_read(in) == 1)
		while (imsgbuf_get(in, &imsg) == 1) {
			bad = db_job_receive(w, &imsg) == -1;
			imsg_free(&imsg);
			assert(w->received <= w->expected);
			if (bad)
				break;
		}
	return bad;
}

/*
 * A job not yet received, with no payload and the largest counts, is
 * refused as incomplete before its counts are used: found by libFuzzer,
 * which saw the address rows' place worked out from a null payload. Under
 * UBSan (this program's build) that arithmetic traps.
 */
static void
incomplete_job(void)
{
	struct writer_job w;
	char why[96];

	memset(&w, 0, sizeof(w));
	w.header.job.group_count = SIZE_MAX / sizeof(struct history_group);
	w.header.job.source_count = 1;
	w.expected = 1;
	assert(!db_job_valid(&w, 1800000000, why, sizeof(why)) &&
	    strcmp(why, "incomplete job") == 0);
	w.pending = 1;
	assert(!db_job_valid(&w, 1800000000, why, sizeof(why)) &&
	    strcmp(why, "incomplete job") == 0);
}

/* One field out of range, counts that do not add up, or a bad amendment. */
static void
break_job(struct db_proc_job *header, struct history_group *groups,
    size_t ng, struct source_persist_row *rows, size_t nr)
{
	int which = (int)(next() % 19);

	if (which >= 16)
		break_amend(header, which - 16);
	else if (which >= 12)
		break_count(header, groups, ng, which - 12);
	else
		break_field(header, groups, ng, rows, nr, which);
}

int
main(int argc, char **argv)
{
	static struct history_group groups[64];
	static struct source_persist_row rows[64];
	struct db_proc_job header;
	struct imsgbuf out, in;
	struct writer_job w;
	unsigned long i, iterations = argc > 1 ?
	    (unsigned long)strtonum(argv[1], 0, 10000000, NULL) :
	    4000;
	unsigned long accepted = 0, refused = 0, malformed = 0;
	unsigned char payload[sizeof(groups) + sizeof(rows)];
	size_t ng, nr, length;
	uint64_t seed;
	int sv[2], broken, garbled, valid;
	char why[96];

	incomplete_job();
	if (argc > 2)
		state = (uint64_t)strtonum(argv[2], 0, LLONG_MAX, NULL) | 1;
	seed = state;
	if (iterations == 0)
		return 2;
	memset(&w, 0, sizeof(w));
	for (i = 0; i < iterations; i++) {
		assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
		assert(imsgbuf_init(&out, sv[0]) == 0 &&
		    imsgbuf_init(&in, sv[1]) == 0);
		ng = (size_t)(next() % 8);
		nr = (size_t)(next() % 8);
		clean_job(&header, groups, ng, rows, nr);
		if ((broken = next() % 2 == 0))
			break_job(&header, groups, ng, rows, nr);
		memcpy(payload, groups, ng * sizeof(*groups));
		memcpy(payload + ng * sizeof(*groups), rows,
		    nr * sizeof(*rows));
		length = ng * sizeof(*groups) + nr * sizeof(*rows);
		garbled = next() % 4 == 0;
		send_job(&out, &header, payload, length, garbled,
		    (int)(next() % 5));
		close(sv[0]);
		if (receive_job(&in, &w)) {
			malformed++;
		} else if (w.pending && w.received == w.expected) {
			valid = db_job_valid(&w, now, why, sizeof(why));
			/* A field out of range is always caught. */
			assert(!broken || (!valid && why[0] != '\0'));
			assert(broken || garbled || valid);
			if (valid)
				accepted++;
			else
				refused++;
		} else {
			/* Incomplete: never valid. */
			assert(!db_job_valid(&w, now, why, sizeof(why)));
			malformed++;
		}
		imsgbuf_clear(&out);
		imsgbuf_clear(&in);
		close(sv[1]);
	}
	free(w.payload);
	printf("writer input fuzzing passed: %lu jobs (%lu accepted, %lu "
	       "refused by the row check, %lu malformed), seed %llu\n",
	    iterations, accepted, refused, malformed,
	    (unsigned long long)seed);
	return 0;
}
