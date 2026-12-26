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
 * The control socket's server side, with its clients in the same process:
 * each reply, a change and a refusal, several requests on one connection,
 * malformed, unknown and oversized requests closing only their own
 * connection, no room for a ninth client, idle connections, and what
 * control_open does with what it finds at the path.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/control.h"

static char dir[] = "/tmp/ntpgeo-control.XXXXXXXX";
static char path[PATH_MAX];
static struct control control;
static uint64_t now_ns = 1;
static int tracking_on = 1;
static uint64_t budget = 64ULL << 20;

static void
fake_status(void *context, struct control_status *s)
{
	assert(context == &control);
	strlcpy(s->version, "test", sizeof(s->version));
	strlcpy(s->health, "OK", sizeof(s->health));
	s->addresses_kept = 42;
	s->tracking_off = !tracking_on;
}

static void
fake_memory(void *context, struct control_memory *m)
{
	(void)context;
	m->budget = budget;
	m->kept = 42;
}

static void
fake_tracking(void *context, int on, struct control_end *end)
{
	(void)context;
	tracking_on = on;
	snprintf(end->message, sizeof(end->message), "tracking %d", on);
}

static void
fake_budget(void *context, uint64_t bytes, struct control_end *end)
{
	(void)context;
	if (bytes < (16ULL << 20)) {
		end->result = -1;
		strlcpy(end->message, "too small", sizeof(end->message));
		return;
	}
	budget = bytes;
}

/* A view of view_size bytes, each its offset's low byte. */
static size_t view_size = 40000;

static int
fake_view(void *context, void **buffer, size_t *length)
{
	unsigned char *p;
	size_t i;

	(void)context;
	if ((p = malloc(view_size)) == NULL)
		return -1;
	for (i = 0; i < view_size; i++)
		p[i] = (unsigned char)i;
	*buffer = p;
	*length = view_size;
	return 0;
}

static const struct control_handlers handlers = {fake_status, fake_memory,
    fake_tracking, fake_budget, fake_view, &control};

/* Runs the server until nothing more is ready. */
static void
serve(void)
{
	struct pollfd pfd[1 + CONTROL_CLIENTS];
	size_t n;
	int i, ready;

	for (i = 0; i < 50; i++) {
		n = control_pollfds(&control, pfd,
		    sizeof(pfd) / sizeof(pfd[0]));
		ready = poll(pfd, (nfds_t)n, 20);
		assert(ready != -1);
		control_dispatch(&control, pfd, n, now_ns);
		if (ready == 0)
			break;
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

static void
send_request(struct imsgbuf *ibuf, uint32_t type, const void *data,
    size_t length)
{
	assert(imsg_compose(ibuf, type, 0, 0, -1, data, length) != -1);
	assert(imsgbuf_flush(ibuf) == 0);
}

/* The next reply: its type, its data copied into buf of exactly size. */
static uint32_t
reply(struct imsgbuf *ibuf, void *buf, size_t size)
{
	struct imsg imsg;
	uint32_t type;
	ssize_t n;

	for (;;) {
		assert((n = imsgbuf_get(ibuf, &imsg)) != -1);
		if (n == 1)
			break;
		serve();
		assert(imsgbuf_read(ibuf) == 1);
	}
	type = imsg_get_type(&imsg);
	if (size != 0)
		assert(imsg_get_data(&imsg, buf, size) == 0);
	else
		assert(imsg_get_len(&imsg) == 0);
	imsg_free(&imsg);
	return type;
}

/* The server has closed fd; what it sent before (a notice) is read past. */
static int
closed(int fd)
{
	struct pollfd pfd = {fd, POLLIN, 0};
	char buf[4096];
	ssize_t n;

	serve();
	for (;;) {
		if (poll(&pfd, 1, 1000) != 1)
			return 0;
		if ((n = read(fd, buf, sizeof(buf))) <= 0)
			return n == 0;
	}
}

/* The next message is a closing notice for REASON, saying WHY. */
static int
notice(struct imsgbuf *ibuf, int reason, const char *why)
{
	struct control_end end;

	return reply(ibuf, &end, sizeof(end)) == CONTROL_CLOSING &&
	    end.result == reason && strcmp(end.message, why) == 0;
}

static int
clients(void)
{
	int i, n = 0;

	for (i = 0; i < CONTROL_CLIENTS; i++)
		n += control.clients[i].fd != -1;
	return n;
}

static void
test_requests(void)
{
	struct imsgbuf ibuf;
	struct control_status status;
	struct control_memory memory;
	struct control_end end;
	struct control_set set;
	int fd = connect_client();

	assert(imsgbuf_init(&ibuf, fd) == 0);
	send_request(&ibuf, CONTROL_SHOW_STATUS, NULL, 0);
	assert(reply(&ibuf, &status, sizeof(status)) == CONTROL_SHOW_STATUS);
	assert(strcmp(status.version, "test") == 0 &&
	    status.addresses_kept == 42);
	assert(reply(&ibuf, &end, sizeof(end)) == CONTROL_END &&
	    end.result == 0);

	/* Two requests sent together, answered in order. */
	set.value = 0;
	assert(imsg_compose(&ibuf, CONTROL_TRACKING, 0, 0, -1, &set,
		   sizeof(set)) != -1);
	send_request(&ibuf, CONTROL_SHOW_MEMORY, NULL, 0);
	assert(reply(&ibuf, &end, sizeof(end)) == CONTROL_END &&
	    end.result == 0 && strcmp(end.message, "tracking 0") == 0);
	assert(tracking_on == 0);
	assert(reply(&ibuf, &memory, sizeof(memory)) == CONTROL_SHOW_MEMORY &&
	    memory.budget == budget);
	assert(reply(&ibuf, &end, sizeof(end)) == CONTROL_END);

	/* A change, and one the coordinator refuses. */
	set.value = 512ULL << 20;
	send_request(&ibuf, CONTROL_MEMORY, &set, sizeof(set));
	assert(reply(&ibuf, &end, sizeof(end)) == CONTROL_END &&
	    end.result == 0 && budget == 512ULL << 20);
	set.value = 1;
	send_request(&ibuf, CONTROL_MEMORY, &set, sizeof(set));
	assert(reply(&ibuf, &end, sizeof(end)) == CONTROL_END &&
	    end.result == -1 && strcmp(end.message, "too small") == 0);
	assert(budget == 512ULL << 20);
	assert(control.requests == 5 && control.refused == 0);

	/* The client closing frees its slot. */
	imsgbuf_clear(&ibuf);
	close(fd);
	serve();
	assert(clients() == 0);
}

/* Each bad request closes its connection; the other one carries on. */
static void
test_malformed(void)
{
	struct imsgbuf good, bad;
	struct control_memory memory;
	struct control_end end;
	struct control_set set = {2};
	struct imsg_hdr hdr;
	uint32_t wrong = 1;
	int good_fd = connect_client(), bad_fd;

	assert(imsgbuf_init(&good, good_fd) == 0);

	/* Wrong length, unknown type, tracking neither 0 nor 1. */
	bad_fd = connect_client();
	assert(imsgbuf_init(&bad, bad_fd) == 0);
	send_request(&bad, CONTROL_TRACKING, &wrong, sizeof(wrong));
	/* Each says why first (3.92.0). */
	assert(notice(&bad, CONTROL_CLOSING_REFUSED, "a malformed request"));
	assert(closed(bad_fd));
	imsgbuf_clear(&bad);
	close(bad_fd);

	bad_fd = connect_client();
	assert(imsgbuf_init(&bad, bad_fd) == 0);
	send_request(&bad, 99, NULL, 0);
	assert(closed(bad_fd));
	imsgbuf_clear(&bad);
	close(bad_fd);

	bad_fd = connect_client();
	assert(imsgbuf_init(&bad, bad_fd) == 0);
	send_request(&bad, CONTROL_TRACKING, &set, sizeof(set));
	assert(notice(&bad, CONTROL_CLOSING_REFUSED, "a malformed request"));
	assert(closed(bad_fd));
	assert(tracking_on == 0);
	imsgbuf_clear(&bad);
	close(bad_fd);

	/* A header claiming more than imsg allows. */
	bad_fd = connect_client();
	memset(&hdr, 0, sizeof(hdr));
	hdr.type = CONTROL_SHOW_STATUS;
	hdr.len = 1U << 20;
	assert(write(bad_fd, &hdr, sizeof(hdr)) == (ssize_t)sizeof(hdr));
	assert(closed(bad_fd));
	close(bad_fd);

	assert(control.refused == 4);
	send_request(&good, CONTROL_SHOW_MEMORY, NULL, 0);
	assert(reply(&good, &memory, sizeof(memory)) == CONTROL_SHOW_MEMORY);
	assert(reply(&good, &end, sizeof(end)) == CONTROL_END &&
	    end.result == 0);
	imsgbuf_clear(&good);
	close(good_fd);
	serve();
}

/* A view comes as its size, pieces of one imsg each, then CONTROL_END. */
static void
test_view(void)
{
	struct imsgbuf ibuf;
	struct imsg imsg;
	struct control_end end;
	unsigned char *view;
	uint64_t size = 0;
	size_t used = 0, i, pieces = 0, piece;
	uint64_t refused = control.refused;
	int fd = connect_client(), other;
	ssize_t n;

	assert(imsgbuf_init(&ibuf, fd) == 0);
	send_request(&ibuf, CONTROL_VIEW, NULL, 0);
	assert(reply(&ibuf, &size, sizeof(size)) == CONTROL_VIEW_SIZE &&
	    size == view_size);
	assert((view = malloc(view_size)) != NULL);
	for (;;) {
		while ((n = imsgbuf_get(&ibuf, &imsg)) == 0) {
			serve();
			assert(imsgbuf_read(&ibuf) == 1);
		}
		assert(n == 1);
		if (imsg_get_type(&imsg) == CONTROL_END) {
			assert(imsg_get_data(&imsg, &end, sizeof(end)) == 0 &&
			    end.result == 0);
			imsg_free(&imsg);
			break;
		}
		/* imsg_get_data consumes: the length first. */
		piece = imsg_get_len(&imsg);
		assert(imsg_get_type(&imsg) == CONTROL_VIEW_DATA &&
		    used + piece <= view_size);
		assert(imsg_get_data(&imsg, view + used, piece) == 0);
		used += piece;
		pieces++;
		imsg_free(&imsg);
	}
	assert(used == view_size && pieces >= 3);
	for (i = 0; i < view_size; i++)
		assert(view[i] == (unsigned char)i);
	free(view);
	/* Done reading: the next view may be asked for. */
	send_request(&ibuf, CONTROL_VIEW, NULL, 0);
	assert(reply(&ibuf, &size, sizeof(size)) == CONTROL_VIEW_SIZE);
	imsgbuf_clear(&ibuf);
	close(fd);
	serve();

	/*
	 * Two views asked for at once, the first unread: that client is
	 * closed, the other is not.
	 */
	view_size = 4U << 20;
	other = connect_client();
	fd = connect_client();
	assert(imsgbuf_init(&ibuf, fd) == 0);
	assert(imsg_compose(&ibuf, CONTROL_VIEW, 0, 0, -1, NULL, 0) != -1);
	send_request(&ibuf, CONTROL_VIEW, NULL, 0);
	serve();
	assert(control.refused == refused + 1 && clients() == 1);
	imsgbuf_clear(&ibuf);
	close(fd);
	close(other);
	serve();
	view_size = 40000;
}

static void
test_room_and_idle(void)
{
	struct imsgbuf ibuf;
	struct control_status status;
	struct control_end end;
	int fds[CONTROL_CLIENTS], extra, i;
	uint64_t refused = control.refused;

	for (i = 0; i < CONTROL_CLIENTS; i++) {
		fds[i] = connect_client();
		serve();
	}
	assert(clients() == CONTROL_CLIENTS);
	extra = connect_client();
	assert(closed(extra));
	close(extra);
	assert(control.refused == refused + 1);

	/* Activity keeps a client; silence past the limit closes it. */
	now_ns += CONTROL_IDLE_NS / 2;
	assert(imsgbuf_init(&ibuf, fds[0]) == 0);
	send_request(&ibuf, CONTROL_SHOW_STATUS, NULL, 0);
	assert(reply(&ibuf, &status, sizeof(status)) == CONTROL_SHOW_STATUS);
	assert(reply(&ibuf, &end, sizeof(end)) == CONTROL_END);
	now_ns += CONTROL_IDLE_NS / 2 + 1;
	serve();
	assert(clients() == 1);
	for (i = 1; i < CONTROL_CLIENTS; i++) {
		assert(closed(fds[i]));
		close(fds[i]);
	}
	now_ns += CONTROL_IDLE_NS + 1;
	serve();
	assert(clients() == 0 && closed(fds[0]));
	imsgbuf_clear(&ibuf);
	close(fds[0]);
}

/* A client of a large view, which asks for it and reads nothing yet. */
static int
view_client(struct imsgbuf *ibuf)
{
	int fd = connect_client();

	serve();
	assert(imsgbuf_init(ibuf, fd) == 0);
	send_request(ibuf, CONTROL_VIEW, NULL, 0);
	serve();
	assert(clients() == 1);
	return fd;
}

/*
 * What has arrived, as ntpgeoctl live takes it, without waiting for more
 * (Linux makes a socket writable again only once most of it is free).
 */
static void
take_some(int fd)
{
	static unsigned char buf[64 * 1024];
	size_t taken = 0;
	ssize_t n;

	while ((n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT)) > 0)
		taken += (size_t)n;
	assert(taken > 0);
}

/*
 * A view taken slowly keeps its client: it takes what has arrived every
 * half the idle limit, for three times the limit (until 3.92.0 only a
 * request counted, and it was closed mid-view). One that reads nothing is
 * still closed at the limit; one that takes too long, at CONTROL_VIEW_NS.
 * The view is larger than all the steps can take.
 */
static void
test_slow_view(void)
{
	struct imsgbuf ibuf;
	uint64_t asked, step_ns = CONTROL_IDLE_NS / 10 * 9;
	int fd, step;

	view_size = 32U << 20;
	fd = view_client(&ibuf);
	for (step = 0; step < 6; step++) {
		now_ns += CONTROL_IDLE_NS / 2;
		take_some(fd);
		serve();
		assert(clients() == 1);
	}
	imsgbuf_clear(&ibuf);
	close(fd);
	serve();
	assert(clients() == 0);

	/* Reads nothing: closed once the limit has passed, not before. */
	fd = view_client(&ibuf);
	now_ns += CONTROL_IDLE_NS;
	serve();
	assert(clients() == 1);
	now_ns += 1;
	serve();
	assert(clients() == 0 && closed(fd));
	imsgbuf_clear(&ibuf);
	close(fd);

	/* Takes some, too seldom to finish: closed at the view limit. */
	fd = view_client(&ibuf);
	asked = now_ns;
	while (now_ns - asked + step_ns <= CONTROL_VIEW_NS) {
		now_ns += step_ns;
		take_some(fd);
		serve();
		assert(clients() == 1);
	}
	now_ns += step_ns;
	take_some(fd);
	serve();
	assert(clients() == 0 && closed(fd));
	imsgbuf_clear(&ibuf);
	close(fd);
	view_size = 40000;
}

/*
 * Closing on purpose says why first: silence, and capture stopping (then
 * the socket reopens for the tests after).
 */
static void
test_notices(void)
{
	struct imsgbuf ibuf;
	char why[64];
	int fd = connect_client();

	serve();
	assert(imsgbuf_init(&ibuf, fd) == 0);
	now_ns += CONTROL_IDLE_NS + 1;
	snprintf(why, sizeof(why), "nothing asked or taken for %llu seconds",
	    (unsigned long long)(CONTROL_IDLE_NS / 1000000000ULL));
	assert(notice(&ibuf, CONTROL_CLOSING_IDLE, why) && closed(fd));
	imsgbuf_clear(&ibuf);
	close(fd);

	fd = connect_client();
	serve();
	assert(imsgbuf_init(&ibuf, fd) == 0 && clients() == 1);
	control_close(&control);
	assert(notice(&ibuf, CONTROL_CLOSING_STOP, "capture stopped") &&
	    closed(fd));
	imsgbuf_clear(&ibuf);
	close(fd);
	control_init(&control, &handlers);
	assert(control_open(&control, path) == 0);
}

static void
test_open(void)
{
	struct control other;
	struct stat st;
	char file[PATH_MAX];
	int fd;

	/* The socket: 0660. */
	assert(stat(path, &st) == 0 && S_ISSOCK(st.st_mode) &&
	    (st.st_mode & 0777) == 0660);
	/* Someone answering: in use, nothing made. */
	control_init(&other, &handlers);
	assert(control_open(&other, path) == 1 && other.fd == -1);
	/* Once closed, the file stays and the next one replaces it. */
	control_close(&control);
	assert(stat(path, &st) == 0);
	assert(control_open(&other, path) == 0 && other.fd != -1);
	control_close(&other);
	/* Anything but a socket at the path is left alone. */
	snprintf(file, sizeof(file), "%s/file", dir);
	assert((fd = open(file, O_CREAT | O_WRONLY, 0600)) != -1);
	close(fd);
	assert(control_open(&other, file) == -1 && other.fd == -1);
	assert(stat(file, &st) == 0 && S_ISREG(st.st_mode));
	unlink(file);
	/* Too long a name. */
	memset(file, 'x', sizeof(file) - 1);
	file[sizeof(file) - 1] = '\0';
	assert(control_open(&other, file) == -1);
}

int
main(void)
{
	assert(control_request_valid(CONTROL_SHOW_STATUS, 0));
	assert(!control_request_valid(CONTROL_SHOW_STATUS, 1));
	assert(control_request_valid(CONTROL_MEMORY,
	    sizeof(struct control_set)));
	assert(!control_request_valid(CONTROL_END, sizeof(struct control_end)));
	assert(!control_request_valid(0, 0));
	assert(control_request_valid(CONTROL_VIEW, 0) &&
	    !control_request_valid(CONTROL_VIEW_DATA, 1));

	/* Notices go to clients that may have gone, as in capture. */
	signal(SIGPIPE, SIG_IGN);
	assert(mkdtemp(dir) != NULL);
	snprintf(path, sizeof(path), "%s/control.sock", dir);
	control_init(&control, &handlers);
	assert(control_open(&control, path) == 0 && control.fd != -1);
	test_requests();
	test_malformed();
	test_view();
	test_room_and_idle();
	test_slow_view();
	test_notices();
	test_open();
	unlink(path);
	rmdir(dir);
	printf("control socket tests passed: replies, changes, refusals, "
	       "malformed requests, room, idle, slow views, notices, socket "
	       "file\n");
	return 0;
}
