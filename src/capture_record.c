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

#include <netinet/in.h>

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "capture_record.h"

_Static_assert(sizeof(struct capture_record) == 64,
    "capture record layout changed");

#define CAPTURE_REASON_MASK ((PACKET_REASON_NTP_FORMAT << 1) - 1)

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

void
capture_record_from_parse(struct capture_record *record,
    const struct packet_parse *r, int64_t ts_sec, int64_t ts_usec,
    int64_t delivered_usec, uint32_t caplen, uint32_t wirelen)
{
	memset(record, 0, sizeof(*record));
	record->ts_sec = ts_sec;
	record->ts_usec = ts_usec;
	record->delivered_usec = delivered_usec;
	record->caplen = caplen;
	record->wirelen = wirelen;
	record->reasons = r->reasons;
	record->outcome = (int8_t)r->outcome;
	record->recognized = r->recognized != 0;
	if (r->recognized && r->source.sa.sa_family == AF_INET) {
		record->family = 4;
		memcpy(record->address, &r->source.sin.sin_addr, 4);
	} else if (r->recognized && r->source.sa.sa_family == AF_INET6) {
		record->family = 6;
		memcpy(record->address, &r->source.sin6.sin6_addr, 16);
	}
	record->version = (uint8_t)r->version;
	record->mode = (uint8_t)r->mode;
	record->stratum = (uint8_t)r->stratum;
}

void
capture_record_to_parse(const struct capture_record *record,
    struct packet_parse *r)
{
	memset(r, 0, sizeof(*r));
	r->outcome = (enum packet_outcome)record->outcome;
	r->reasons = record->reasons;
	r->recognized = record->recognized;
	if (record->family == 4) {
		r->source.sin.sin_family = AF_INET;
		memcpy(&r->source.sin.sin_addr, record->address, 4);
	} else if (record->family == 6) {
		r->source.sin6.sin6_family = AF_INET6;
		memcpy(&r->source.sin6.sin6_addr, record->address, 16);
	}
	r->version = record->version;
	r->mode = record->mode;
	r->stratum = record->stratum;
}

/*
 * The parent indexes protocol tables with these fields, so every invariant
 * packet_parse guarantees is re-checked here rather than trusted.
 */
static int
validate_record(const struct capture_record *r, char *error, size_t size)
{
	int header = r->outcome == PACKET_DATA ||
	    r->outcome == PACKET_CONTROL || r->outcome == PACKET_PRIVATE;
	if (r->outcome < PACKET_REJECT || r->outcome > PACKET_CAPTURE_TRUNCATED)
		return set_error(error, size, "record outcome %d out of range",
			   r->outcome),
		       -1;
	if ((r->reasons & ~(uint32_t)CAPTURE_REASON_MASK) != 0)
		return set_error(error, size, "record reason bits 0x%x unknown",
			   r->reasons),
		       -1;
	if (r->recognized > 1 ||
	    memcmp(r->pad, (const uint8_t[6]){0}, sizeof(r->pad)) != 0)
		return set_error(error, size, "record flags malformed"), -1;
	if (r->recognized ? (r->family != 4 && r->family != 6) : r->family != 0)
		return set_error(error, size,
			   "record address family %u invalid", r->family),
		       -1;
	if ((header || r->outcome == PACKET_INVALID ||
		r->outcome == PACKET_TRUNCATED) &&
	    !r->recognized)
		return set_error(error, size,
			   "record NTP outcome without a recognised source"),
		       -1;
	if (header && (r->version < 1 || r->version > 4))
		return set_error(error, size, "record version %u invalid",
			   r->version),
		       -1;
	if (r->outcome == PACKET_DATA &&
	    (r->mode < 1 || r->mode > 5 || r->stratum > 16))
		return set_error(error, size,
			   "record data mode/stratum invalid"),
		       -1;
	if (r->outcome == PACKET_CONTROL && r->mode != 6)
		return set_error(error, size, "record control mode invalid"),
		       -1;
	if (r->outcome == PACKET_PRIVATE && r->mode != 7)
		return set_error(error, size, "record private mode invalid"),
		       -1;
	if (r->ts_usec < 0 || r->ts_usec >= 1000000 || r->delivered_usec < 0)
		return set_error(error, size, "record timestamp invalid"), -1;
	return 0;
}

int
capture_message_validate(uint32_t type, const void *body, size_t length,
    char *error, size_t size)
{
	const unsigned char *bytes = body;
	size_t i, count;

	if (length != 0 && body == NULL)
		return set_error(error, size, "capture message without a body"),
		       -1;
	switch (type) {
	case CAPTURE_MSG_HELLO:
		if (length != sizeof(struct capture_hello))
			break;
		return 0;
	case CAPTURE_MSG_STATS:
		if (length != sizeof(struct capture_stats_message))
			break;
		return 0;
	case CAPTURE_MSG_END:
		if (length != 0)
			break;
		return 0;
	case CAPTURE_MSG_ERROR:
		if (length == 0 || length > 120 || bytes[length - 1] != '\0')
			break;
		return 0;
	case CAPTURE_MSG_RECORDS:
		count = length / sizeof(struct capture_record);
		if (count == 0 || count > CAPTURE_CHANNEL_MAX_RECORDS ||
		    length % sizeof(struct capture_record) != 0)
			break;
		for (i = 0; i < count; i++) {
			struct capture_record r;
			memcpy(&r, bytes + i * sizeof(r), sizeof(r));
			if (validate_record(&r, error, size) == -1)
				return -1;
		}
		return 0;
	default:
		/* START and STATS_REQUEST only go to the capture process. */
		return set_error(error, size, "capture message type %u unknown",
			   type),
		       -1;
	}
	return set_error(error, size,
		   "capture message type %u has invalid size %zu", type,
		   length),
	       -1;
}
