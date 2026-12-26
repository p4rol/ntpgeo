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
#ifndef NTPGEO_CAPTURE_RECORD_H
#define NTPGEO_CAPTURE_RECORD_H

#include <stddef.h>
#include <stdint.h>

#include "packet_parse.h"

/*
 * What the capture process sends: message types, bodies and the parsed packet
 * record, with the validation the main process applies to every message. Plain
 * data and no I/O, so the fuzzers build it anywhere.
 */

enum {
	CAPTURE_CHANNEL_MAX_RECORDS = 256
};
/* The largest payload: a full batch of records. */
#define CAPTURE_CHANNEL_MAX_PAYLOAD \
	(CAPTURE_CHANNEL_MAX_RECORDS * sizeof(struct capture_record))

enum capture_message_type {
	CAPTURE_MSG_HELLO = 1, /* child -> parent: capture parameters */
	CAPTURE_MSG_RECORDS = 2, /* child -> parent: parsed packets */
	CAPTURE_MSG_STATS = 3, /* child -> parent: BPF counters */
	CAPTURE_MSG_END = 4, /* child -> parent: capture file finished */
	CAPTURE_MSG_ERROR = 5, /* child -> parent: capture failed */
	CAPTURE_MSG_STATS_REQUEST = 6, /* parent -> child: send STATS now */
	CAPTURE_MSG_START = 7 /* parent -> child: begin reading packets */
};

struct capture_hello {
	int32_t dlt, wait_timeout_ms;
	uint32_t effective_buffer, filter_installed;
};

struct capture_stats_message {
	uint32_t received, dropped, interface_dropped, valid;
};

/* One parsed packet. Plain data only; no pointers cross the boundary. */
struct capture_record {
	int64_t ts_sec, ts_usec; /* capture timestamp */
	int64_t delivered_usec; /* child CLOCK_REALTIME at delivery */
	uint32_t caplen, wirelen;
	uint32_t reasons;
	int8_t outcome;
	uint8_t recognized, family, version, mode, stratum;
	uint8_t address[16];
	uint8_t pad[6]; /* explicit and zero: no hidden padding */
};

/*
 * A message body as received for type: 0, or -1 with error set. Every record
 * field the main process indexes tables with is checked.
 */
int capture_message_validate(uint32_t type, const void *body, size_t length,
    char *error, size_t error_size);
void capture_record_from_parse(struct capture_record *,
    const struct packet_parse *, int64_t ts_sec, int64_t ts_usec,
    int64_t delivered_usec, uint32_t caplen, uint32_t wirelen);
void capture_record_to_parse(const struct capture_record *,
    struct packet_parse *);

#endif
