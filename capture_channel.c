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

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "capture_channel.h"

static void set_error(char *, size_t, const char *, ...)
    __attribute__((__format__(printf, 3, 4)));

static void
set_error(char *error, size_t size, const char *format, ...)
{
	va_list ap;
	if (error == NULL || size == 0)
		return;
	va_start(ap, format);
	(void)vsnprintf(error, size, format, ap);
	va_end(ap);
}

int
capture_channel_limit(struct imsgbuf *ibuf)
{
	return imsgbuf_set_maxsize(ibuf, CAPTURE_CHANNEL_MAX_PAYLOAD);
}

void
capture_channel_init(struct capture_channel *ch, int fd)
{
	int flags;

	memset(ch, 0, sizeof(*ch));
	ch->fd = fd;
	/* Dispatch must never wait: the descriptor is nonblocking. */
	if ((flags = fcntl(fd, F_GETFL)) == -1 ||
	    fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1 ||
	    imsgbuf_init(&ch->ibuf, fd) == -1 ||
	    capture_channel_limit(&ch->ibuf) == -1)
		ch->broken = errno != 0 ? errno : EINVAL;
}

/* The next message: read ahead, buffered, or read now. 1, 0 or -1. */
static int
channel_next(struct capture_channel *ch, struct imsg *imsg)
{
	ssize_t n;

	if (ch->has_next) {
		*imsg = ch->next;
		ch->has_next = 0;
		return 1;
	}
	if ((n = imsgbuf_get(&ch->ibuf, imsg)) != 0)
		return n == 1 ? 1 : -1;
	errno = 0;
	if ((n = imsgbuf_read(&ch->ibuf)) == 0) {
		/* EOF without END means the child died or quit mid-capture. */
		return set_error(ch->error, sizeof(ch->error),
			   "capture process exited unexpectedly"),
		       -1;
	}
	if (n == -1) {
		/* imsg rejects an oversized message whole; it never truncates.
		 */
		if (errno == 0 || errno == ERANGE || errno == EBADMSG)
			return set_error(ch->error, sizeof(ch->error),
				   "capture message too large or malformed"),
			       -1;
		return set_error(ch->error, sizeof(ch->error),
			   "capture channel: %s", strerror(errno)),
		       -1;
	}
	if ((n = imsgbuf_get(&ch->ibuf, imsg)) != 0)
		return n == 1 ? 1 : -1;
	return 0;
}

/* Validates one message and acts on it; see capture_channel_dispatch. */
static int
channel_apply(struct capture_channel *ch, uint32_t type,
    const unsigned char *body, size_t length, capture_record_fn apply,
    void *context)
{
	size_t i;

	if (capture_message_validate(type, body, length, ch->error,
		sizeof(ch->error)) == -1)
		return -1;
	if (type != CAPTURE_MSG_HELLO && !ch->hello_received)
		return set_error(ch->error, sizeof(ch->error),
			   "capture message before HELLO"),
		       -1;
	switch (type) {
	case CAPTURE_MSG_HELLO:
		if (ch->hello_received)
			return set_error(ch->error, sizeof(ch->error),
				   "duplicate HELLO"),
			       -1;
		memcpy(&ch->hello, body, sizeof(ch->hello));
		ch->hello_received = 1;
		return 0;
	case CAPTURE_MSG_STATS:
		memcpy(&ch->stats, body, sizeof(ch->stats));
		ch->stats_messages++;
		return 0;
	case CAPTURE_MSG_END:
		ch->ended = 1;
		return CAPTURE_CHANNEL_END;
	case CAPTURE_MSG_ERROR:
		set_error(ch->error, sizeof(ch->error), "capture process: %s",
		    (const char *)body);
		return -1;
	case CAPTURE_MSG_RECORDS:
		for (i = 0; i < length / sizeof(struct capture_record); i++) {
			struct capture_record r;
			memcpy(&r, body + i * sizeof(r), sizeof(r));
			apply(context, &r);
		}
		return (int)(length / sizeof(struct capture_record));
	default:
		return set_error(ch->error, sizeof(ch->error),
			   "capture message type %u not allowed here", type),
		       -1;
	}
}

int
capture_channel_dispatch(struct capture_channel *ch, capture_record_fn apply,
    void *context)
{
	static unsigned char body[CAPTURE_CHANNEL_MAX_PAYLOAD];
	struct imsg imsg;
	ssize_t got;
	uint32_t type;
	size_t length;
	int n;

	if (ch->fd < 0)
		return set_error(ch->error, sizeof(ch->error),
			   "capture channel closed"),
		       -1;
	if (ch->ended)
		return CAPTURE_CHANNEL_END;
	if (ch->broken)
		return set_error(ch->error, sizeof(ch->error),
			   "capture channel: %s", strerror(ch->broken)),
		       -1;
	ch->error[0] = '\0';
	if ((n = channel_next(ch, &imsg)) != 1) {
		if (n == -1 && ch->error[0] == '\0')
			set_error(ch->error, sizeof(ch->error),
			    "capture channel: %s", strerror(errno));
		return n;
	}
	type = imsg_get_type(&imsg);
	length = imsg_get_len(&imsg);
	if (length > sizeof(body) ||
	    (length != 0 && imsg_get_data(&imsg, body, length) == -1)) {
		imsg_free(&imsg);
		return set_error(ch->error, sizeof(ch->error),
			   "capture message too large or malformed"),
		       -1;
	}
	imsg_free(&imsg);
	n = channel_apply(ch, type, body, length, apply, context);
	/* Read ahead so the caller knows not to wait in poll(2). */
	if (n >= 0 && !ch->has_next) {
		if ((got = imsgbuf_get(&ch->ibuf, &ch->next)) == 1)
			ch->has_next = 1;
		else if (got == -1)
			ch->broken = errno != 0 ? errno : EBADMSG;
	}
	return n;
}

int
capture_channel_pending(const struct capture_channel *ch)
{
	return ch->fd >= 0 && !ch->ended && (ch->has_next || ch->broken);
}

static int
channel_send(struct capture_channel *ch, uint32_t type)
{
	if (ch->fd < 0 || ch->broken ||
	    imsg_compose(&ch->ibuf, type, 0, 0, -1, NULL, 0) == -1)
		return -1;
	return imsgbuf_flush(&ch->ibuf) == -1 ? -1 : 0;
}

/* Lets the capture process begin reading packets. */
int
capture_channel_start(struct capture_channel *ch)
{
	return channel_send(ch, CAPTURE_MSG_START);
}

int
capture_channel_request_stats(struct capture_channel *ch)
{
	return channel_send(ch, CAPTURE_MSG_STATS_REQUEST);
}

void
capture_channel_close(struct capture_channel *ch)
{
	if (ch->fd >= 0) {
		if (ch->has_next)
			imsg_free(&ch->next);
		ch->has_next = 0;
		imsgbuf_clear(&ch->ibuf);
		(void)close(ch->fd);
	}
	ch->fd = -1;
}
