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
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>

#include <assert.h>
#include <imsg.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/control.h"

/*
 * Deterministic mutation fuzzing of the control socket's request path, the
 * one parser that takes input from another user (any member of wheel).
 * Each round, one to three clients write streams of frames: valid
 * requests, unknown types, wrong and inconsistent lengths, frames cut
 * short, random bytes, a view asked for twice. The server must answer only
 * with frames a client decodes, call the handlers only with valid values,
 * drop only the offending client, and still serve a fresh client after.
 * Built with UBSan in trap mode and run with guard-page malloc.
 */
#ifdef NDEBUG
#error "fuzz_control requires assertions"
#endif

static uint64_t state = UINT64_C(0x5851f42d4c957f2d);

static uint64_t
next(void)
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return state;
}

static char dir[] = "/tmp/ntpgeo-fuzz-control.XXXXXXXX";
static char path[PATH_MAX];
static struct control control;
static unsigned long tracking_calls, budget_calls;

static void
fake_status(void *context, struct control_status *s)
{
	(void)context;
	strlcpy(s->version, "fuzz", sizeof(s->version));
}

static void
fake_memory(void *context, struct control_memory *m)
{
	(void)context;
	m->budget = 1 << 30;
}

static void
fake_tracking(void *context, int on, struct control_end *end)
{
	(void)context;
	assert(on == 0 || on == 1);
	tracking_calls++;
	snprintf(end->message, sizeof(end->message), "tracking %d", on);
}

static void
fake_budget(void *context, uint64_t bytes, struct control_end *end)
{
	(void)context;
	(void)bytes;
	budget_calls++;
	end->result = -1;
	strlcpy(end->message, "not here", sizeof(end->message));
}

static int
fake_view(void *context, void **buffer, size_t *length)
{
	(void)context;
	*length = 1 + (size_t)(next() % 40000);
	if ((*buffer = calloc(1, *length)) == NULL)
		return -1;
	return 0;
}

static const struct control_handlers handlers = {fake_status, fake_memory,
    fake_tracking, fake_budget, fake_view, NULL};

static void
serve(int rounds)
{
	struct pollfd pfd[1 + CONTROL_CLIENTS];
	size_t n;
	int i;

	for (i = 0; i < rounds; i++) {
		n = control_pollfds(&control, pfd,
		    sizeof(pfd) / sizeof(pfd[0]));
		if (poll(pfd, (nfds_t)n, 1) <= 0)
			break;
		control_dispatch(&control, pfd, n, 1);
	}
}

static int
connect_client(void)
{
	struct sockaddr_un sun;
	int fd;

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strlcpy(sun.sun_path, path, sizeof(sun.sun_path));
	assert((fd = socket(AF_UNIX, SOCK_STREAM, 0)) != -1);
	assert(connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == 0);
	return fd;
}

/* One frame: an imsg header and a payload, often wrong on purpose. */
static void
write_frame(int fd)
{
	static const uint32_t types[] = {CONTROL_SHOW_STATUS,
	    CONTROL_SHOW_MEMORY, CONTROL_TRACKING, CONTROL_MEMORY, CONTROL_VIEW,
	    CONTROL_END, CONTROL_VIEW_DATA, 0, 99, UINT32_MAX};
	unsigned char frame[IMSG_HEADER_SIZE + 64];
	struct imsg_hdr hdr;
	size_t payload, i, size;

	memset(&hdr, 0, sizeof(hdr));
	hdr.type = types[next() % (sizeof(types) / sizeof(types[0]))];
	switch (next() % 4) {
	case 0:
		payload = 0;
		break;
	case 1:
		payload = sizeof(struct control_set);
		break;
	default:
		payload = (size_t)(next() % 64);
	}
	hdr.len = (uint16_t)(IMSG_HEADER_SIZE + payload);
	if (next() % 8 == 0) /* a length that disagrees with the bytes */
		hdr.len = (uint16_t)next();
	memcpy(frame, &hdr, sizeof(hdr));
	for (i = 0; i < payload; i++)
		frame[IMSG_HEADER_SIZE + i] = (unsigned char)(next() % 4 == 0 ?
			next() :
			i < 8 && hdr.type == CONTROL_TRACKING ?
			(i == 0 ? next() % 3 : 0) :
			0);
	size = IMSG_HEADER_SIZE + payload;
	if (next() % 10 == 0) /* cut short */
		size = (size_t)(next() % size);
	if (next() % 20 == 0) { /* random bytes instead */
		for (i = 0; i < size; i++)
			frame[i] = (unsigned char)next();
	}
	(void)send(fd, frame, size, MSG_NOSIGNAL);
}

/*
 * Whatever came back must decode as imsg frames of known types; a closing
 * notice is whole, gives a reason, and is the last.
 */
static void
check_replies(int fd)
{
	struct imsgbuf ibuf;
	struct imsg imsg;
	struct control_end end;
	ssize_t n;
	int closing = 0;

	assert(imsgbuf_init(&ibuf, fd) == 0);
	for (;;) {
		struct pollfd p = {fd, POLLIN, 0};
		if (poll(&p, 1, 0) <= 0)
			break;
		if ((n = imsgbuf_read(&ibuf)) != 1)
			break;
		while ((n = imsgbuf_get(&ibuf, &imsg)) == 1) {
			uint32_t type = imsg_get_type(&imsg);
			assert(!closing);
			assert(type == CONTROL_SHOW_STATUS ||
			    type == CONTROL_SHOW_MEMORY ||
			    type == CONTROL_END || type == CONTROL_VIEW_SIZE ||
			    type == CONTROL_VIEW_DATA ||
			    type == CONTROL_CLOSING);
			if (type == CONTROL_CLOSING) {
				assert(imsg_get_data(&imsg, &end,
					   sizeof(end)) == 0 &&
				    end.result == CONTROL_CLOSING_REFUSED &&
				    memchr(end.message, '\0',
					sizeof(end.message)) != NULL &&
				    end.message[0] != '\0');
				closing = 1;
			}
			imsg_free(&imsg);
		}
		assert(n == 0);
	}
	imsgbuf_clear(&ibuf);
}

int
main(int argc, char **argv)
{
	unsigned long i, iterations = argc > 1 ?
	    (unsigned long)strtonum(argv[1], 0, 10000000, NULL) :
	    2000;
	uint64_t seed;
	int fds[3], clients, c, frames, f;
	struct imsgbuf ibuf;
	struct imsg imsg;
	int got;

	if (argc > 2)
		state = (uint64_t)strtonum(argv[2], 0, LLONG_MAX, NULL) | 1;
	seed = state;
	if (iterations == 0 || mkdtemp(dir) == NULL)
		return 2;
	/* Notices go to clients that may have gone, as in capture. */
	signal(SIGPIPE, SIG_IGN);
	snprintf(path, sizeof(path), "%s/sock", dir);
	control_init(&control, &handlers);
	assert(control_open(&control, path) == 0);
	for (i = 0; i < iterations; i++) {
		clients = 1 + (int)(next() % 3);
		for (c = 0; c < clients; c++)
			fds[c] = connect_client();
		serve(4);
		for (c = 0; c < clients; c++) {
			frames = (int)(next() % 8);
			for (f = 0; f < frames; f++)
				write_frame(fds[c]);
		}
		serve(30);
		for (c = 0; c < clients; c++) {
			check_replies(fds[c]);
			close(fds[c]);
		}
		serve(4);
	}
	/* After all that, a fresh client still gets its status. */
	fds[0] = connect_client();
	serve(4);
	assert(imsgbuf_init(&ibuf, fds[0]) == 0);
	assert(imsg_compose(&ibuf, CONTROL_SHOW_STATUS, 0, 0, -1, NULL, 0) !=
	    -1);
	assert(imsgbuf_write(&ibuf) == 0);
	serve(10);
	got = 0;
	while (imsgbuf_read(&ibuf) == 1) {
		while (imsgbuf_get(&ibuf, &imsg) == 1) {
			got += imsg_get_type(&imsg) == CONTROL_END;
			imsg_free(&imsg);
		}
		if (got)
			break;
	}
	assert(got == 1);
	imsgbuf_clear(&ibuf);
	close(fds[0]);
	control_close(&control);
	unlink(path);
	rmdir(dir);
	printf("control request fuzzing passed: %lu rounds, %llu requests, "
	       "%llu refused, %lu tracking and %lu budget calls, seed %llu\n",
	    iterations, (unsigned long long)control.requests,
	    (unsigned long long)control.refused, tracking_calls, budget_calls,
	    (unsigned long long)seed);
	return 0;
}
