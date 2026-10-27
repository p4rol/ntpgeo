#include <sys/types.h>
#include <sys/socket.h>

#include <netinet/in.h>

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "capture_channel.h"

_Static_assert(sizeof(struct capture_record) == 64,
    "capture record layout changed");
_Static_assert(sizeof(struct capture_message_header) == 8,
    "capture header layout changed");

#define CAPTURE_REASON_MASK ((PACKET_REASON_NTP_FORMAT << 1) - 1)
#define CAPTURE_MESSAGE_MAX                      \
	(sizeof(struct capture_message_header) + \
	    CAPTURE_CHANNEL_MAX_RECORDS * sizeof(struct capture_record))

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
			   "record NTP outcome without a recognized source"),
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
capture_channel_validate(const void *message, size_t length, char *error,
    size_t size)
{
	struct capture_message_header h;
	const unsigned char *body = (const unsigned char *)message + sizeof(h);
	size_t payload;
	if (message == NULL || length < sizeof(h))
		return set_error(error, size,
			   "short capture message (%zu bytes)", length),
		       -1;
	memcpy(&h, message, sizeof(h));
	payload = length - sizeof(h);
	if (h.version != CAPTURE_CHANNEL_VERSION)
		return set_error(error, size,
			   "capture message version %u unsupported", h.version),
		       -1;
	switch (h.type) {
		uint32_t i;
	case CAPTURE_MSG_HELLO:
		if (h.count != 0 || payload != sizeof(struct capture_hello))
			break;
		return 0;
	case CAPTURE_MSG_STATS:
		if (h.count != 0 ||
		    payload != sizeof(struct capture_stats_message))
			break;
		return 0;
	case CAPTURE_MSG_END:
	case CAPTURE_MSG_STATS_REQUEST:
		if (h.count != 0 || payload != 0)
			break;
		return 0;
	case CAPTURE_MSG_ERROR:
		if (h.count != 0 || payload == 0 || payload > 120 ||
		    body[payload - 1] != '\0')
			break;
		return 0;
	case CAPTURE_MSG_RECORDS:
		if (h.count == 0 || h.count > CAPTURE_CHANNEL_MAX_RECORDS ||
		    payload != (size_t)h.count * sizeof(struct capture_record))
			break;
		for (i = 0; i < h.count; i++) {
			struct capture_record r;
			memcpy(&r, body + i * sizeof(r), sizeof(r));
			if (validate_record(&r, error, size) == -1)
				return -1;
		}
		return 0;
	default:
		return set_error(error, size, "capture message type %u unknown",
			   h.type),
		       -1;
	}
	return set_error(error, size,
		   "capture message type %u has invalid size or count", h.type),
	       -1;
}

void
capture_channel_init(struct capture_channel *ch, int fd)
{
	memset(ch, 0, sizeof(*ch));
	ch->fd = fd;
}

int
capture_channel_dispatch(struct capture_channel *ch, capture_record_fn apply,
    void *context)
{
	static unsigned char message[CAPTURE_MESSAGE_MAX + 1];
	struct capture_message_header h;
	ssize_t n;
	if (ch->fd < 0)
		return set_error(ch->error, sizeof(ch->error),
			   "capture channel closed"),
		       -1;
	if (ch->ended)
		return CAPTURE_CHANNEL_END;
	/*
	 * One extra byte detects an oversized message, which SEQPACKET
	 * truncates.
	 */
	n = recv(ch->fd, message, sizeof(message), MSG_DONTWAIT);
	if (n == -1) {
		if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
			return 0;
		return set_error(ch->error, sizeof(ch->error),
			   "capture channel: %s", strerror(errno)),
		       -1;
	}
	if (n == 0) {
		/* EOF without END means the child died or quit mid-capture. */
		return set_error(ch->error, sizeof(ch->error),
			   "capture process exited unexpectedly"),
		       -1;
	}
	if ((size_t)n > CAPTURE_MESSAGE_MAX)
		return set_error(ch->error, sizeof(ch->error),
			   "capture message too large"),
		       -1;
	if (capture_channel_validate(message, (size_t)n, ch->error,
		sizeof(ch->error)) == -1)
		return -1;
	memcpy(&h, message, sizeof(h));
	if (h.type != CAPTURE_MSG_HELLO && !ch->hello_received)
		return set_error(ch->error, sizeof(ch->error),
			   "capture message before HELLO"),
		       -1;
	switch (h.type) {
		uint32_t i;
	case CAPTURE_MSG_HELLO:
		if (ch->hello_received)
			return set_error(ch->error, sizeof(ch->error),
				   "duplicate HELLO"),
			       -1;
		memcpy(&ch->hello, message + sizeof(h), sizeof(ch->hello));
		ch->hello_received = 1;
		return 0;
	case CAPTURE_MSG_STATS:
		memcpy(&ch->stats, message + sizeof(h), sizeof(ch->stats));
		ch->stats_messages++;
		return 0;
	case CAPTURE_MSG_END:
		ch->ended = 1;
		return CAPTURE_CHANNEL_END;
	case CAPTURE_MSG_ERROR:
		set_error(ch->error, sizeof(ch->error), "capture process: %s",
		    (const char *)message + sizeof(h));
		return -1;
	case CAPTURE_MSG_RECORDS:
		for (i = 0; i < h.count; i++) {
			struct capture_record r;
			memcpy(&r, message + sizeof(h) + i * sizeof(r),
			    sizeof(r));
			apply(context, &r);
		}
		return (int)h.count;
	default:
		return set_error(ch->error, sizeof(ch->error),
			   "capture message type %u not allowed here", h.type),
		       -1;
	}
}

int
capture_channel_request_stats(struct capture_channel *ch)
{
	struct capture_message_header h = {CAPTURE_MSG_STATS_REQUEST,
	    CAPTURE_CHANNEL_VERSION, 0};
	if (ch->fd < 0)
		return -1;
	return send(ch->fd, &h, sizeof(h), MSG_DONTWAIT | MSG_NOSIGNAL) ==
		(ssize_t)sizeof(h) ?
	    0 :
	    -1;
}

void
capture_channel_close(struct capture_channel *ch)
{
	if (ch->fd >= 0)
		(void)close(ch->fd);
	ch->fd = -1;
}
