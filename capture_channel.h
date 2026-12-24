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
#ifndef NTPGEO_CAPTURE_CHANNEL_H
#define NTPGEO_CAPTURE_CHANNEL_H

#include <sys/types.h>
#include <sys/queue.h>

#include <stddef.h>
#include <stdint.h>
#include <imsg.h>

#include "capture_record.h"

/*
 * Privilege separation for capture. An unprivileged child holds only the BPF
 * (or capture file) descriptor, parses packets with packet_parse, and sends
 * fixed-size records over imsg(3). The imsg type is the message type and the
 * payload its body; a record message carries one or more records and nothing
 * else. The parent validates every message and field before use; any
 * malformed message is fatal and is never resynchronized.
 */

struct capture_channel {
	int fd;
	struct imsgbuf ibuf;
	/*
	 * One message read ahead: imsg reads several at once, so the caller
	 * must not wait in poll(2) while one is already here.
	 */
	struct imsg next;
	int has_next, broken;
	struct capture_hello hello;
	struct capture_stats_message stats;
	int hello_received, ended;
	unsigned int stats_messages;
	char error[128];
};

typedef void (*capture_record_fn)(void *context, const struct capture_record *);

/*
 * Parent side. dispatch handles at most one message and returns the number of
 * records applied (0 when nothing is ready), CAPTURE_CHANNEL_END once the child
 * has finished a capture file or closed cleanly, or -1 with error set.
 */
enum {
	CAPTURE_CHANNEL_END = -2
};
void capture_channel_init(struct capture_channel *, int fd);
int capture_channel_dispatch(struct capture_channel *, capture_record_fn,
    void *context);
/* A message is already read and waiting: dispatch without polling. */
int capture_channel_pending(const struct capture_channel *);
int capture_channel_start(struct capture_channel *);
int capture_channel_request_stats(struct capture_channel *);
void capture_channel_close(struct capture_channel *);
/* Both sides: the imsg payload limit for this channel. */
int capture_channel_limit(struct imsgbuf *);

#endif
