#ifndef NTPGEO_CAPTURE_CHANNEL_H
#define NTPGEO_CAPTURE_CHANNEL_H

#include <stddef.h>
#include <stdint.h>

#include "packet_parse.h"

/* Privilege separation for capture. An unprivileged child holds only the BPF
 * (or capture file) descriptor, parses packets with packet_parse, and sends
 * fixed-size records over a SOCK_SEQPACKET socketpair. The parent validates
 * every message and field before use; any malformed message is fatal and is
 * never resynchronized. */

enum {
	CAPTURE_CHANNEL_VERSION = 1,
	CAPTURE_CHANNEL_MAX_RECORDS = 256
};

enum capture_message_type {
	CAPTURE_MSG_HELLO = 1,         /* child -> parent: capture parameters */
	CAPTURE_MSG_RECORDS = 2,       /* child -> parent: parsed packets */
	CAPTURE_MSG_STATS = 3,         /* child -> parent: BPF counters */
	CAPTURE_MSG_END = 4,           /* child -> parent: capture file finished */
	CAPTURE_MSG_ERROR = 5,         /* child -> parent: capture failed */
	CAPTURE_MSG_STATS_REQUEST = 6, /* parent -> child: send STATS now */
	CAPTURE_MSG_START = 7          /* parent -> child: begin reading packets */
};

struct capture_message_header {
	uint16_t type, version;
	uint32_t count;               /* records, or 0 for non-record messages */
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
	int64_t ts_sec, ts_usec;      /* capture timestamp */
	int64_t delivered_usec;       /* child CLOCK_REALTIME at delivery */
	uint32_t caplen, wirelen;
	uint32_t reasons;
	int8_t outcome;
	uint8_t recognized, family, version, mode, stratum;
	uint8_t address[16];
	uint8_t pad[6];              /* explicit and zero: no hidden padding */
};

struct capture_channel {
	int fd;
	struct capture_hello hello;
	struct capture_stats_message stats;
	int hello_received, ended;
	unsigned int stats_messages;
	char error[128];
};

typedef void (*capture_record_fn)(void *context, const struct capture_record *);

/* Parent side. dispatch handles at most one message and returns the number of
 * records applied (0 when nothing is ready), CAPTURE_CHANNEL_END once the child
 * has finished a capture file or closed cleanly, or -1 with error set. */
enum { CAPTURE_CHANNEL_END = -2 };
void capture_channel_init(struct capture_channel *, int fd);
int capture_channel_dispatch(struct capture_channel *, capture_record_fn, void *context);
int capture_channel_request_stats(struct capture_channel *);
void capture_channel_close(struct capture_channel *);

/* Validation and encoding, exposed for tests and the child. */
int capture_channel_validate(const void *message, size_t length, char *error, size_t error_size);
void capture_record_from_parse(struct capture_record *, const struct packet_parse *,
    int64_t ts_sec, int64_t ts_usec, int64_t delivered_usec, uint32_t caplen, uint32_t wirelen);
void capture_record_to_parse(const struct capture_record *, struct packet_parse *);

#endif
