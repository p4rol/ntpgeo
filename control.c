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
#include <sys/stat.h>
#include <sys/un.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "control.h"
#include "log.h"

/* The most of a view one imsg carries. */
#define CONTROL_PIECE (MAX_IMSGSIZE - IMSG_HEADER_SIZE)
/* A limit in whole seconds, for the notices. */
#define CONTROL_SECONDS(ns) ((unsigned long long)((ns) / 1000000000ULL))

void
control_init(struct control *c, const struct control_handlers *handlers)
{
	size_t i;

	memset(c, 0, sizeof(*c));
	c->fd = -1;
	for (i = 0; i < CONTROL_CLIENTS; i++)
		c->clients[i].fd = -1;
	c->handlers = *handlers;
}

static int
control_address(struct sockaddr_un *sun, const char *path)
{
	memset(sun, 0, sizeof(*sun));
	sun->sun_family = AF_UNIX;
	if (strlcpy(sun->sun_path, path, sizeof(sun->sun_path)) >=
	    sizeof(sun->sun_path)) {
		log_warnx("control socket %s: name too long", path);
		return -1;
	}
	return 0;
}

int
control_open(struct control *c, const char *path)
{
	struct sockaddr_un sun;
	struct stat st;
	mode_t old_umask;
	int fd;

	if (control_address(&sun, path) == -1)
		return -1;
	/* Like ntpd's control_check: someone answering is running. */
	if ((fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)) == -1) {
		log_warn("control socket");
		return -1;
	}
	if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == 0) {
		close(fd);
		return 1;
	}
	close(fd);
	/* Replace only a socket: never a file named by mistake. */
	if (lstat(path, &st) == 0) {
		if (!S_ISSOCK(st.st_mode)) {
			log_warnx("control socket %s: exists and is not a "
				  "socket",
			    path);
			return -1;
		}
		if (unlink(path) == -1) {
			log_warn("control socket %s: unlink", path);
			return -1;
		}
	} else if (errno != ENOENT) {
		log_warn("control socket %s", path);
		return -1;
	}
	if ((fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
		 0)) == -1) {
		log_warn("control socket");
		return -1;
	}
	old_umask = umask(S_IXUSR | S_IXGRP | S_IWOTH | S_IROTH | S_IXOTH);
	if (bind(fd, (struct sockaddr *)&sun, sizeof(sun)) == -1) {
		log_warn("control socket %s: bind", path);
		umask(old_umask);
		close(fd);
		return -1;
	}
	umask(old_umask);
	/* Root and the wheel group, as ntpd's. */
	if (chmod(path, S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP) == -1 ||
	    (geteuid() == 0 && chown(path, 0, 0) == -1) ||
	    listen(fd, 5) == -1) {
		log_warn("control socket %s", path);
		(void)unlink(path);
		close(fd);
		return -1;
	}
	c->fd = fd;
	return 0;
}

size_t
control_pollfds(const struct control *c, struct pollfd *pfd, size_t room)
{
	size_t i, n = 0;

	if (c->fd == -1 || room == 0)
		return 0;
	pfd[n++] = (struct pollfd){c->fd, POLLIN, 0};
	for (i = 0; i < CONTROL_CLIENTS && n < room; i++) {
		const struct control_client *cl = &c->clients[i];
		if (cl->fd == -1)
			continue;
		pfd[n++] = (struct pollfd){cl->fd,
		    (short)(POLLIN |
			(imsgbuf_queuelen((struct imsgbuf *)&cl->ibuf) > 0 ?
				POLLOUT :
				0)),
		    0};
	}
	return n;
}

static void
control_drop(struct control_client *cl)
{
	imsgbuf_clear(&cl->ibuf);
	close(cl->fd);
	cl->fd = -1;
}

/*
 * The reason for closing, queued and written. Only behind nothing (a
 * partly written view would cut it in two), unless ALWAYS: then it waits
 * behind what is queued (control_close gives that time).
 */
static void
control_notice(struct control_client *cl, int reason, const char *message,
    int always)
{
	struct control_end end;

	if (!always && imsgbuf_queuelen(&cl->ibuf) != 0)
		return;
	memset(&end, 0, sizeof(end));
	end.result = reason;
	strlcpy(end.message, message, sizeof(end.message));
	if (imsg_compose(&cl->ibuf, CONTROL_CLOSING, 0, 0, -1, &end,
		sizeof(end)) == -1)
		return;
	(void)imsgbuf_write(&cl->ibuf);
}

/* Closes a connection on purpose, saying why when it can. */
static void
control_close_client(struct control_client *cl, int reason,
    const char *message)
{
	control_notice(cl, reason, message, 0);
	control_drop(cl);
}

static void
control_accept(struct control *c, uint64_t now_ns)
{
	static struct log_limit limit;
	struct control_client *cl = NULL;
	size_t i;
	int fd;

	if ((fd = accept4(c->fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC)) ==
	    -1) {
		if (errno != EWOULDBLOCK && errno != EINTR &&
		    errno != ECONNABORTED)
			log_limited(&limit, now_ns,
			    "control socket: accept: %s",
			    strerror(errno));
		return;
	}
	for (i = 0; i < CONTROL_CLIENTS && cl == NULL; i++)
		if (c->clients[i].fd == -1)
			cl = &c->clients[i];
	if (cl == NULL || imsgbuf_init(&cl->ibuf, fd) == -1) {
		c->refused++;
		close(fd);
		return;
	}
	/* Room for a view to go in a few writes; the default if refused. */
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF,
	    &(int){CONTROL_SOCKET_BUFFER}, sizeof(int));
	cl->fd = fd;
	cl->active_ns = now_ns;
	cl->view_queued = 0;
	cl->view_ns = 0;
}

int
control_request_valid(uint32_t type, size_t length)
{
	switch (type) {
	case CONTROL_SHOW_STATUS:
	case CONTROL_SHOW_MEMORY:
	case CONTROL_VIEW:
		return length == 0;
	case CONTROL_TRACKING:
	case CONTROL_MEMORY:
		return length == sizeof(struct control_set);
	default:
		return 0;
	}
}

/*
 * The view in pieces of one imsg each. Only one view is in flight per
 * client: asking for another before the last is written closes it, so a
 * client holds at most one view's memory here.
 */
static int
control_view(struct control *c, struct control_client *cl,
    struct control_end *end)
{
	unsigned char *buffer;
	size_t length, offset, piece;
	uint64_t size;
	void *encoded;

	if (c->handlers.view == NULL ||
	    c->handlers.view(c->handlers.context, &encoded, &length) == -1) {
		end->result = -1;
		strlcpy(end->message, "no view to send", sizeof(end->message));
		return 0;
	}
	buffer = encoded;
	size = length;
	if (imsg_compose(&cl->ibuf, CONTROL_VIEW_SIZE, 0, 0, -1, &size,
		sizeof(size)) == -1) {
		free(buffer);
		return -1;
	}
	cl->view_queued = 1;
	/* Asked for now: the request set active_ns. */
	cl->view_ns = cl->active_ns;
	for (offset = 0; offset < length; offset += piece) {
		piece = length - offset < CONTROL_PIECE ? length - offset :
							  CONTROL_PIECE;
		if (imsg_compose(&cl->ibuf, CONTROL_VIEW_DATA, 0, 0, -1,
			buffer + offset, piece) == -1) {
			free(buffer);
			return -1;
		}
	}
	free(buffer);
	return 0;
}

/*
 * Answers one request: its reply, if any, then CONTROL_END. 0, or -1 with
 * *why saying what to tell the client (NULL: nothing, it cannot be told).
 */
static int
control_request(struct control *c, struct control_client *cl,
    struct imsg *imsg, const char **why)
{
	struct control_status status;
	struct control_memory memory;
	struct control_end end;
	struct control_set set = {0};
	uint32_t type = imsg_get_type(imsg);

	*why = NULL;
	if (!control_request_valid(type, imsg_get_len(imsg)) ||
	    (imsg_get_len(imsg) != 0 &&
		imsg_get_data(imsg, &set, sizeof(set)) == -1)) {
		*why = "a malformed request";
		return -1;
	}
	memset(&end, 0, sizeof(end));
	switch (type) {
	case CONTROL_SHOW_STATUS:
		memset(&status, 0, sizeof(status));
		c->handlers.status(c->handlers.context, &status);
		if (imsg_compose(&cl->ibuf, type, 0, 0, -1, &status,
			sizeof(status)) == -1)
			return -1;
		break;
	case CONTROL_SHOW_MEMORY:
		memset(&memory, 0, sizeof(memory));
		c->handlers.memory(c->handlers.context, &memory);
		if (imsg_compose(&cl->ibuf, type, 0, 0, -1, &memory,
			sizeof(memory)) == -1)
			return -1;
		break;
	case CONTROL_TRACKING:
		if (set.value > 1) {
			*why = "a malformed request";
			return -1;
		}
		c->handlers.tracking(c->handlers.context, set.value == 1,
		    &end);
		break;
	case CONTROL_MEMORY:
		c->handlers.budget(c->handlers.context, set.value, &end);
		break;
	case CONTROL_VIEW:
		if (cl->view_queued) {
			/* Queued behind that view, the notice is not sent. */
			*why = "a view asked for before the last was taken";
			return -1;
		}
		if (control_view(c, cl, &end) == -1)
			return -1;
		break;
	}
	end.message[sizeof(end.message) - 1] = '\0';
	return imsg_compose(&cl->ibuf, CONTROL_END, 0, 0, -1, &end,
	    sizeof(end));
}

/* A request that cannot be read: counted, and the client told. */
static void
control_malformed(struct control *c, struct control_client *cl)
{
	c->refused++;
	control_close_client(cl, CONTROL_CLOSING_REFUSED,
	    "a malformed request");
}

static void
control_client_ready(struct control *c, struct control_client *cl,
    short revents, uint64_t now_ns)
{
	struct imsg imsg;
	const char *why;
	ssize_t n;

	if (revents & POLLOUT) {
		/*
		 * Room again for what is queued: the client is taking its
		 * view, however slowly, so it is not idle (until 3.92.0 only
		 * a request counted, and a slow reader was closed mid-view).
		 */
		if (imsgbuf_queuelen(&cl->ibuf) > 0)
			cl->active_ns = now_ns;
		if (imsgbuf_write(&cl->ibuf) == -1) {
			control_drop(cl);
			return;
		}
		/* Written out: the client may ask for the next view. */
		if (imsgbuf_queuelen(&cl->ibuf) == 0)
			cl->view_queued = 0;
	}
	if (revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
		/*
		 * 0: the client closed. -1: an oversized request, or an error
		 * (then the notice cannot be written, and that is all).
		 */
		if ((n = imsgbuf_read(&cl->ibuf)) != 1) {
			if (n == -1)
				control_malformed(c, cl);
			else
				control_drop(cl);
			return;
		}
		for (;;) {
			if ((n = imsgbuf_get(&cl->ibuf, &imsg)) == -1) {
				control_malformed(c, cl);
				return;
			}
			if (n == 0)
				break;
			c->requests++;
			cl->active_ns = now_ns;
			n = control_request(c, cl, &imsg, &why);
			imsg_free(&imsg);
			if (n == -1) {
				c->refused++;
				if (why != NULL)
					control_close_client(cl,
					    CONTROL_CLOSING_REFUSED, why);
				else
					control_drop(cl);
				return;
			}
		}
		/* Small replies usually go at once; the rest on POLLOUT. */
		if (imsgbuf_write(&cl->ibuf) == -1)
			control_drop(cl);
		else if (imsgbuf_queuelen(&cl->ibuf) == 0)
			cl->view_queued = 0;
	}
}

void
control_dispatch(struct control *c, const struct pollfd *pfd, size_t count,
    uint64_t now_ns)
{
	size_t i, j;

	/* No socket: nothing to do, also before control_init. */
	if (c->fd == -1)
		return;
	for (i = 0; i < count; i++) {
		if (pfd[i].revents == 0)
			continue;
		if (pfd[i].fd == c->fd) {
			if (pfd[i].revents & POLLIN)
				control_accept(c, now_ns);
			continue;
		}
		for (j = 0; j < CONTROL_CLIENTS; j++)
			if (c->clients[j].fd == pfd[i].fd) {
				control_client_ready(c, &c->clients[j],
				    pfd[i].revents, now_ns);
				break;
			}
	}
	for (j = 0; j < CONTROL_CLIENTS; j++) {
		struct control_client *cl = &c->clients[j];
		char why[64];

		if (cl->fd == -1)
			continue;
		if (cl->view_queued && now_ns - cl->view_ns > CONTROL_VIEW_NS) {
			snprintf(why, sizeof(why),
			    "a view not taken within %llu seconds",
			    CONTROL_SECONDS(CONTROL_VIEW_NS));
			control_close_client(cl, CONTROL_CLOSING_SLOW, why);
		} else if (now_ns - cl->active_ns > CONTROL_IDLE_NS) {
			snprintf(why, sizeof(why),
			    "nothing asked or taken for %llu seconds",
			    CONTROL_SECONDS(CONTROL_IDLE_NS));
			control_close_client(cl, CONTROL_CLOSING_IDLE, why);
		}
	}
}

static uint64_t
control_clock_ms(void)
{
	struct timespec ts;

	(void)clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL +
	    (uint64_t)ts.tv_nsec / 1000000ULL;
}

/*
 * Up to CONTROL_CLOSE_WAIT_MS for every client to take what is queued for
 * it: a view in flight, then the notice behind it.
 */
static void
control_close_wait(struct control *c)
{
	struct pollfd pfd[CONTROL_CLIENTS];
	struct control_client *waiting[CONTROL_CLIENTS];
	uint64_t start = control_clock_ms(), now;
	size_t i, n;
	int ready;

	for (;;) {
		n = 0;
		for (i = 0; i < CONTROL_CLIENTS; i++) {
			struct control_client *cl = &c->clients[i];
			if (cl->fd == -1 || imsgbuf_queuelen(&cl->ibuf) == 0)
				continue;
			pfd[n] = (struct pollfd){cl->fd, POLLOUT, 0};
			waiting[n++] = cl;
		}
		now = control_clock_ms();
		if (n == 0 || now - start >= CONTROL_CLOSE_WAIT_MS)
			return;
		ready = poll(pfd, (nfds_t)n,
		    (int)(CONTROL_CLOSE_WAIT_MS - (now - start)));
		if (ready == -1 && errno == EINTR)
			continue;
		if (ready <= 0)
			return;
		for (i = 0; i < n; i++) {
			if (pfd[i].revents & (POLLHUP | POLLERR | POLLNVAL))
				control_drop(waiting[i]);
			else if ((pfd[i].revents & POLLOUT) &&
			    imsgbuf_write(&waiting[i]->ibuf) == -1)
				control_drop(waiting[i]);
		}
	}
}

/*
 * The socket file stays, as ntpd's: the unprivileged process cannot remove
 * it, and the next start replaces it.
 */
void
control_close(struct control *c)
{
	size_t i;

	/* Clients exist only while the socket does. */
	if (c->fd == -1)
		return;
	/* "capture stopped": the one close that is not a failure. */
	for (i = 0; i < CONTROL_CLIENTS; i++)
		if (c->clients[i].fd != -1)
			control_notice(&c->clients[i], CONTROL_CLOSING_STOP,
			    "capture stopped", 1);
	control_close_wait(c);
	for (i = 0; i < CONTROL_CLIENTS; i++)
		if (c->clients[i].fd != -1)
			control_drop(&c->clients[i]);
	close(c->fd);
	c->fd = -1;
}
