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
 * ntpgeoctl: a hard link to ntpgeo, run when started under that name, as
 * ntpctl is to ntpd. It connects to the control socket, pledges stdio,
 * sends its requests and prints the replies.
 */

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <err.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "cloud_table.h"
#include "control.h"
#include "options.h"
#include "peeringdb.h"
#include "ui_format.h"

__dead static void
ctl_usage(void)
{
	fprintf(stderr,
	    "usage: ntpgeoctl [-S socket] -s status|memory|all\n"
	    "       ntpgeoctl [-S socket] tracking on|off\n"
	    "       ntpgeoctl [-S socket] memory size\n"
	    "       ntpgeoctl [-f file] [-S socket] live [-o mode] "
	    "[-r seconds]\n");
	exit(1);
}

static void
ctl_retention(char *text, size_t size, uint32_t minutes)
{
	if (minutes % (24 * 60) == 0)
		snprintf(text, size, "%u day%s", minutes / (24 * 60),
		    minutes == 24 * 60 ? "" : "s");
	else
		snprintf(text, size, "%u hours", minutes / 60);
}

/* Each cloud provider's share of the packets. */
static void
ctl_clouds(const struct control_status *s)
{
	char line[1536], part[80], raw[sizeof(s->kinds[0].name)], name[80];
	int i;

	snprintf(line, sizeof(line), "kinds: %.2f%% of packets",
	    s->packets ? 100.0 * (double)s->kinds_packets / (double)s->packets :
			 0.0);
	for (i = 0; i < s->kind_count && i < (int)(sizeof(s->kinds) /
						sizeof(s->kinds[0]));
	    i++) {
		/* The name as the capture sent it: terminated, printable. */
		memcpy(raw, s->kinds[i].name, sizeof(raw));
		raw[sizeof(raw) - 1] = '\0';
		ui_format_sanitize(name, sizeof(name), raw);
		snprintf(part, sizeof(part), "%s%s %.2f%%",
		    strchr(line, '(') == NULL ? " (" : ", ", name,
		    s->packets ? 100.0 * (double)s->kinds[i].packets /
			    (double)s->packets :
				 0.0);
		strlcat(line, part, sizeof(line));
	}
	if (strchr(line, '(') != NULL)
		strlcat(line, ")", sizeof(line));
	printf("%s\n", line);
}

/* Where location and registration disagree. */
static void
ctl_registry(const struct control_status *s)
{
	printf("registration: %.2f%% of located packets registered in "
	       "another country\n",
	    s->registry_known ? 100.0 * (double)s->registry_elsewhere /
		    (double)s->registry_known :
				0.0);
	printf("unallocated: %" PRIu64 " packets (%.3f%%) from addresses no "
	       "registry has delegated\n",
	    s->registry_unallocated,
	    s->registry_checked ? 100.0 * (double)s->registry_unallocated /
		    (double)s->registry_checked :
				  0.0);
}

/* The busiest three PeeringDB network types, as declared, and the rest. */
static void
ctl_types(const struct control_status *s)
{
	char line[256], part[64];
	uint64_t shown = 0;
	int order[PEERINGDB_TYPE_ROWS], i, j, n = 0;

	if (s->type_total == 0) {
		printf("network types: none counted yet\n");
		return;
	}
	for (i = 0; i < PEERINGDB_TYPE_ROWS; i++) {
		if (s->type_packets[i] == 0)
			continue;
		for (j = n; j > 0 && s->type_packets[order[j - 1]] <
		    s->type_packets[i]; j--)
			order[j] = order[j - 1];
		order[j] = i;
		n++;
	}
	strlcpy(line, "network types:", sizeof(line));
	for (i = 0; i < n && i < 3; i++) {
		snprintf(part, sizeof(part), "%s %s %.1f%%", i ? "," : "",
		    peeringdb_type_label(order[i]),
		    100.0 * (double)s->type_packets[order[i]] /
			(double)s->type_total);
		strlcat(line, part, sizeof(line));
		shown += s->type_packets[order[i]];
	}
	if (shown < s->type_total) {
		snprintf(part, sizeof(part), "%s other %.1f%%", n ? "," : "",
		    100.0 * (double)(s->type_total - shown) /
			(double)s->type_total);
		strlcat(line, part, sizeof(line));
	}
	printf("%s (as declared in PeeringDB)\n", line);
}

/* The address kinds, network types and registration, when loaded. */
static void
ctl_reference(const struct control_status *s)
{
	if (s->clouds)
		ctl_clouds(s);
	if (s->network_types)
		ctl_types(s);
	if (s->registry)
		ctl_registry(s);
}

/* A length of time in seconds; under a second is 0s, not 0ns. */
static void
ctl_age(char *text, size_t size, uint64_t seconds)
{
	if (seconds == 0)
		strlcpy(text, "0s", size);
	else
		ui_format_duration(text, size, (double)seconds, UI_TIME_S, 1);
}

static void
ctl_status(const struct control_status *s)
{
	char a[48], b[48], c[48], d[48];

	ui_format_uptime(a, sizeof(a), s->uptime_s);
	printf("ntpgeo %s, up %s, health %s\n", s->version, a, s->health);
	ui_format_rate(a, sizeof(a), s->packets_per_second, 1);
	ui_format_count(b, sizeof(b), s->packets);
	ui_format_count(c, sizeof(c), s->kernel_drops);
	printf("capture %s: %s, %s packets, %s dropped by the kernel\n",
	    s->source, a, b, c);
	ui_format_count(a, sizeof(a), s->writes_ok);
	ui_format_count(b, sizeof(b), s->writes_failed);
	ui_format_count(c, sizeof(c), s->packets_lost);
	ui_format_count(d, sizeof(d), s->backlog);
	printf("database: %s minutes saved, %s failed, %s packets lost, "
	       "%s waiting\n",
	    a, b, c, d);
	if (s->db_known) {
		ui_format_bytes(a, sizeof(a), s->db_bytes);
		ui_format_bytes(b, sizeof(b), s->wal_bytes);
		printf("database file: %s, write-ahead log %s\n", a, b);
	}
	if (s->disk_known) {
		ui_format_bytes(a, sizeof(a), s->disk_free);
		ui_format_bytes(b, sizeof(b), s->disk_total);
		if (s->disk_window == 0)
			strlcpy(d, "measuring growth", sizeof(d));
		else if (s->disk_rate <= 0)
			strlcpy(d, "not growing", sizeof(d));
		else {
			ui_format_duration(c, sizeof(c),
			    (double)s->disk_free / s->disk_rate, UI_TIME_S, 1);
			snprintf(d, sizeof(d), "full in %s", c);
		}
		printf("disk: %s free of %s, %s\n", a, b, d);
	}
	ctl_retention(a, sizeof(a), s->retention_minutes);
	if (s->oldest_known)
		ctl_age(b, sizeof(b), s->oldest_age_minutes * 60);
	else
		strlcpy(b, "none yet", sizeof(b));
	printf("retention: %s, oldest data %s, deletion %s\n", a, b,
	    s->purge_behind ? "behind" : "up to date");
	if (s->tracking_off && s->addresses_24h != 0) {
		ui_format_count(a, sizeof(a), s->addresses_24h);
		printf("addresses: tracking off, about %s in the last 24 hours "
		       "(estimated)\n",
		    a);
	} else if (s->tracking_off)
		printf("addresses: tracking off\n");
	else {
		ui_format_count(a, sizeof(a), s->addresses_kept);
		ui_format_count(b, sizeof(b), s->addresses_24h);
		printf("addresses: tracking on, %s kept, %s in the last 24 "
		       "hours\n",
		    a, b);
	}
	ctl_reference(s);
	if (s->analysis_peak_ms > 0) {
		ui_format_duration(a, sizeof(a), s->analysis_ms, UI_TIME_MS, 1);
		ui_format_duration(b, sizeof(b), s->analysis_peak_ms,
		    UI_TIME_MS, 1);
		ui_format_duration(c, sizeof(c), s->analysis_peak_polling_ms,
		    UI_TIME_MS, 1);
		ui_format_duration(d, sizeof(d), s->analysis_peak_copy_ms,
		    UI_TIME_MS, 1);
		printf("analysis: last %s, peak %s (polling %s, copy %s)\n", a,
		    b, c, d);
	}
	ui_format_duration(a, sizeof(a), (double)s->gap_max_ns, UI_TIME_NS, 1);
	printf("capture loop: longest gap %s\n", a);
}

static void
ctl_memory(const struct control_memory *m)
{
	char a[48], b[48], c[48];

	ui_format_bytes(a, sizeof(a), m->budget);
	ui_format_bytes(b, sizeof(b), m->budget_max);
	ui_format_count(c, sizeof(c), m->budget_count);
	printf("address max-memory: %s (%s addresses), at most %s\n", a, c,
	    b);
	if (m->tracking_off) {
		printf("address tracking: off\n");
		return;
	}
	ui_format_count(a, sizeof(a), m->kept);
	ctl_age(b, sizeof(b), m->covers_s);
	if (m->kept == 0)
		printf("kept: 0 addresses\n");
	else
		printf("kept: %s addresses, the oldest seen %s ago%s\n", a, b,
		    m->budget_short ? " (budget full)" : "");
	ui_format_count(a, sizeof(a), m->evictions);
	ui_format_count(b, sizeof(b), m->refused);
	printf("dropped: %s over the budget, %s not kept\n", a, b);
	ui_format_count(a, sizeof(a), m->seen_count);
	ui_format_bytes(b, sizeof(b), m->seen_bytes);
	printf("last 24 hours: %s addresses, %s\n", a, b);
}

/* Prints one reply. 1 when it ends a request, 0 otherwise. */
static int
ctl_reply(struct imsg *imsg, int *failed)
{
	struct control_status status;
	struct control_memory memory;
	struct control_end end;

	switch (imsg_get_type(imsg)) {
	case CONTROL_SHOW_STATUS:
		if (imsg_get_data(imsg, &status, sizeof(status)) == -1)
			errx(1, "invalid status reply");
		status.version[sizeof(status.version) - 1] = '\0';
		status.health[sizeof(status.health) - 1] = '\0';
		status.source[sizeof(status.source) - 1] = '\0';
		ctl_status(&status);
		return 0;
	case CONTROL_SHOW_MEMORY:
		if (imsg_get_data(imsg, &memory, sizeof(memory)) == -1)
			errx(1, "invalid memory reply");
		ctl_memory(&memory);
		return 0;
	case CONTROL_END:
		if (imsg_get_data(imsg, &end, sizeof(end)) == -1)
			errx(1, "invalid reply");
		end.message[sizeof(end.message) - 1] = '\0';
		if (end.result != 0) {
			warnx("%s", end.message);
			*failed = 1;
		} else if (end.message[0] != '\0')
			printf("%s\n", end.message);
		return 1;
	case CONTROL_CLOSING:
		/* Capture closed the connection before answering: why. */
		if (imsg_get_data(imsg, &end, sizeof(end)) == -1)
			errx(1, "invalid reply");
		end.message[sizeof(end.message) - 1] = '\0';
		if (end.result == CONTROL_CLOSING_STOP)
			errx(1, "capture stopped");
		errx(1, "capture closed the connection: %s", end.message);
	default:
		errx(1, "unexpected reply %u", imsg_get_type(imsg));
	}
}

static size_t
ctl_requests(int argc, char **argv, const char *show, uint32_t *requests,
    struct control_set *set)
{
	size_t n = 0;
	long long bytes;

	if (show != NULL) {
		if (argc != 0)
			ctl_usage();
		if (strcmp(show, "status") == 0 || strcmp(show, "all") == 0)
			requests[n++] = CONTROL_SHOW_STATUS;
		if (strcmp(show, "memory") == 0 || strcmp(show, "all") == 0)
			requests[n++] = CONTROL_SHOW_MEMORY;
		if (n == 0) {
			warnx("unknown show modifier '%s'", show);
			ctl_usage();
		}
	} else if (argc == 2 && strcmp(argv[0], "tracking") == 0) {
		if (strcmp(argv[1], "on") == 0)
			set->value = 1;
		else if (strcmp(argv[1], "off") != 0)
			ctl_usage();
		requests[n++] = CONTROL_TRACKING;
	} else if (argc == 2 && strcmp(argv[0], "memory") == 0) {
		if (options_size(argv[1], LLONG_MAX, &bytes) == -1 ||
		    bytes < OPTIONS_MEMORY_MIN)
			errx(1, "invalid size: %s (16M or more, with K/M/G)",
			    argv[1]);
		set->value = (uint64_t)bytes;
		requests[n++] = CONTROL_MEMORY;
	} else
		ctl_usage();
	return n;
}

int
ctl_main(int argc, char **argv)
{
	struct sockaddr_un sun;
	struct imsgbuf ibuf;
	struct imsg imsg;
	struct control_set set = {0};
	const char *path = DEFAULT_CONTROL, *show = NULL, *conf = DEFAULT_CONF;
	uint32_t requests[2];
	size_t count, ends = 0, i;
	int ch, fd, failed = 0, explicit_conf = 0;
	ssize_t n;

	while ((ch = getopt(argc, argv, "f:s:S:")) != -1) {
		switch (ch) {
		case 'f':
			conf = optarg;
			explicit_conf = 1;
			break;
		case 's':
			show = optarg;
			break;
		case 'S':
			path = optarg;
			break;
		default:
			ctl_usage();
		}
	}
	/* ntpgeoctl live: the live display, attached to the capture. */
	if (show == NULL && optind < argc && strcmp(argv[optind], "live") == 0)
		return ctl_live(path, conf, explicit_conf, argc - optind,
		    argv + optind);
	count = ctl_requests(argc - optind, argv + optind, show, requests,
	    &set);

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	if (strlcpy(sun.sun_path, path, sizeof(sun.sun_path)) >=
	    sizeof(sun.sun_path))
		errx(1, "socket name too long");
	if ((fd = socket(AF_UNIX, SOCK_STREAM, 0)) == -1)
		err(1, "socket");
	if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == -1)
		err(1, "connect: %s", path);
	if (pledge("stdio", NULL) == -1)
		err(1, "pledge");
	if (imsgbuf_init(&ibuf, fd) == -1)
		err(1, NULL);
	for (i = 0; i < count; i++)
		if (imsg_compose(&ibuf, requests[i], 0, 0, -1,
			requests[i] >= CONTROL_TRACKING ? &set : NULL,
			requests[i] >= CONTROL_TRACKING ? sizeof(set) : 0) ==
		    -1)
			err(1, "imsg_compose");
	if (imsgbuf_flush(&ibuf) == -1)
		err(1, "write");
	while (ends < count) {
		if ((n = imsgbuf_read(&ibuf)) == -1)
			err(1, "read");
		if (n == 0)
			errx(1, "connection closed");
		for (;;) {
			if ((n = imsgbuf_get(&ibuf, &imsg)) == -1)
				err(1, "imsgbuf_get");
			if (n == 0)
				break;
			ends += (size_t)ctl_reply(&imsg, &failed);
			imsg_free(&imsg);
		}
	}
	imsgbuf_clear(&ibuf);
	close(fd);
	return failed;
}
