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
 * A stand-in capture for ntpgeoctl live (tests/test_control.sh): the real
 * control socket (control.c, built with a short idle limit) serving views
 * of NETWORKS networks made by the real encoder, as a busy capture's are.
 * Each view sent is a line on stdout, "view N SECONDS" by the monotonic
 * clock. SIGTERM stops it as capture stops: every client is told.
 *
 * usage: control_standin SOCKET NETWORKS VERSION
 */
#include <sys/types.h>
#include <sys/socket.h>

#include <err.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../src/control.h"
#include "../src/control_view.h"

static struct analysis_result snapshot;
static struct live_source sources[1024];
static const char *version;
static uint64_t views;
static volatile sig_atomic_t stopping;

static void
on_term(int sig)
{
	(void)sig;
	stopping = 1;
}

static uint64_t
now_ns(void)
{
	struct timespec ts;

	(void)clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void
standin_status(void *c, struct control_status *s)
{
	(void)c;
	strlcpy(s->version, version, sizeof(s->version));
}

static void
standin_memory(void *c, struct control_memory *m)
{
	(void)c;
	(void)m;
}

static void
standin_tracking(void *c, int on, struct control_end *end)
{
	(void)c;
	(void)on;
	(void)end;
}

static void
standin_budget(void *c, uint64_t bytes, struct control_end *end)
{
	(void)c;
	(void)bytes;
	(void)end;
}

static int
standin_view(void *c, void **buffer, size_t *length)
{
	struct live_view_sample sample;
	struct ui_health_view health;
	struct control_view_settings settings;
	uint64_t now = now_ns();

	(void)c;
	memset(&sample, 0, sizeof(sample));
	sample.total = snapshot.requests;
	memset(&health, 0, sizeof(health));
	health.health = "OK";
	health.ipv6 = "enabled";
	health.filter = "udp dst 123";
	health.wait_mode = "poll+timer";
	memset(&settings, 0, sizeof(settings));
	snapshot.asof_ns = now;
	if (control_view_encode(version, &sample, &health, &snapshot,
		&settings, NULL, buffer, length) == -1)
		return -1;
	printf("view %llu %.3f\n", (unsigned long long)++views,
	    (double)now / 1e9);
	fflush(stdout);
	return 0;
}

int
main(int argc, char **argv)
{
	static const struct control_handlers handlers = {standin_status,
	    standin_memory, standin_tracking, standin_budget, standin_view,
	    NULL};
	static struct control control;
	struct pollfd pfd[1 + CONTROL_CLIENTS];
	struct live_asn *asns;
	struct sigaction action;
	const char *errstr;
	size_t i, n, count;

	if (argc != 4)
		errx(1, "usage: control_standin SOCKET NETWORKS VERSION");
	count = (size_t)strtonum(argv[2], 1, CONTROL_VIEW_ASNS_MAX, &errstr);
	if (errstr != NULL)
		errx(1, "networks %s: %s", argv[2], errstr);
	version = argv[3];
	if ((asns = calloc(count, sizeof(*asns))) == NULL)
		err(1, NULL);
	/* As after a day: a busy head, then thousands with one packet. */
	for (i = 0; i < count; i++) {
		asns[i].asn = (uint32_t)(260000 + i);
		snprintf(asns[i].org, sizeof(asns[i].org),
		    "AS%u - Provedor de Internet e Telecomunicacoes LTDA",
		    asns[i].asn);
		strlcpy(asns[i].country, i % 7 ? "BR" : "AR",
		    sizeof(asns[i].country));
		asns[i].packets = i < 2000 ? (uint64_t)(2000 - i) * 1000 : 1;
		asns[i].sources = 1;
	}
	for (i = 0; i < 1024; i++) {
		sources[i].used = 1;
		sources[i].family = AF_INET;
		sources[i].packets = 2000 - i;
		sources[i].asn = (uint32_t)(260000 + i % count);
		strlcpy(sources[i].country, "BR", sizeof(sources[i].country));
	}
	snapshot.asns = asns;
	snapshot.asn_count = snapshot.asn_total = count;
	snapshot.sources = sources;
	snapshot.source_count = snapshot.source_total = 1024;
	snapshot.requests = 197833439;
	snapshot.start_ns = 1000000000ULL;
	memset(&action, 0, sizeof(action));
	action.sa_handler = on_term;
	sigemptyset(&action.sa_mask);
	sigaction(SIGTERM, &action, NULL);
	action.sa_handler = SIG_IGN;
	sigaction(SIGPIPE, &action, NULL);
	control_init(&control, &handlers);
	if (control_open(&control, argv[1]) != 0)
		errx(1, "cannot open %s", argv[1]);
	while (!stopping) {
		n = control_pollfds(&control, pfd, 1 + CONTROL_CLIENTS);
		/* Capture's loop waits at most 100 ms. */
		if (poll(pfd, (nfds_t)n, 100) == -1) {
			if (errno != EINTR)
				err(1, "poll");
			continue;
		}
		control_dispatch(&control, pfd, n, now_ns());
	}
	control_close(&control);
	free(asns);
	return 0;
}
