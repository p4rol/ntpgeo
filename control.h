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
#ifndef NTPGEO_CONTROL_H
#define NTPGEO_CONTROL_H

#include <sys/types.h>
#include <sys/queue.h>

#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <imsg.h>

/*
 * The control socket, as ntpd's: ntpgeoctl, a hard link to ntpgeo,
 * connects, sends fixed-size imsg(3) requests and reads each one's replies
 * up to CONTROL_END. Capture makes the socket as root before dropping
 * privileges, mode 0660, owner root, group wheel, and the main process
 * accepts on it in its poll(2) loop. A malformed request closes only that
 * connection. Before closing a connection on purpose, capture sends
 * CONTROL_CLOSING with the reason, when nothing else is still queued.
 */
#define CONTROL_CLIENTS 8
/*
 * A connection that neither asks for anything nor takes any of what it is
 * sent for this long is closed. Overridable for tests.
 */
#ifndef CONTROL_IDLE_NS
#define CONTROL_IDLE_NS (10ULL * 1000000000ULL)
#endif
/* A view not wholly taken this long after it was asked for: closed too. */
#ifndef CONTROL_VIEW_NS
#define CONTROL_VIEW_NS (60ULL * 1000000000ULL)
#endif
/* Each connection's socket buffer, both ways: a view in a few reads. */
#define CONTROL_SOCKET_BUFFER (1 << 20)
/* At shutdown, how long capture waits for the clients to take its notice. */
#define CONTROL_CLOSE_WAIT_MS 500

enum control_message {
	CONTROL_SHOW_STATUS = 1, /* empty; reply struct control_status */
	CONTROL_SHOW_MEMORY, /* empty; reply struct control_memory */
	CONTROL_TRACKING, /* struct control_set: 0 off, 1 on */
	CONTROL_MEMORY, /* struct control_set: address max-memory, bytes */
	CONTROL_END, /* reply struct control_end, after each request's */
	CONTROL_VIEW, /* empty; reply VIEW_SIZE, VIEW_DATA pieces, END */
	CONTROL_VIEW_SIZE, /* uint64_t: the view's length (control_view.h) */
	CONTROL_VIEW_DATA, /* the next piece of the view */
	/*
	 * struct control_end, result a control_closing reason: capture is
	 * closing this connection (3.92.0). Nothing follows it.
	 */
	CONTROL_CLOSING
};

/* Why capture closed a connection. */
enum control_closing {
	CONTROL_CLOSING_STOP = 1, /* capture is stopping */
	CONTROL_CLOSING_IDLE, /* nothing asked or taken for CONTROL_IDLE_NS */
	CONTROL_CLOSING_SLOW, /* a view not taken within CONTROL_VIEW_NS */
	CONTROL_CLOSING_REFUSED /* a request it would not answer */
};

struct control_set {
	uint64_t value;
};

struct control_status {
	char version[16];
	char health[24]; /* Health's verdict */
	char source[64]; /* the interface, or the capture file's name */
	uint64_t uptime_s;
	double packets_per_second;
	uint64_t packets, kernel_drops;
	uint64_t writes_ok, writes_failed, packets_lost, backlog;
	uint64_t db_bytes, wal_bytes, disk_free, disk_total;
	/* Free space falls this fast, over disk_window seconds (0 unknown). */
	double disk_rate;
	int64_t disk_window;
	uint64_t oldest_age_minutes;
	uint32_t retention_minutes;
	int db_known, disk_known, oldest_known, purge_behind;
	int tracking_off;
	uint64_t addresses_kept, addresses_24h;
	/* Analysis passes, ms: the last, the peak and the peak's parts. */
	double analysis_ms, analysis_peak_ms, analysis_peak_polling_ms,
	    analysis_peak_copy_ms;
	/* The capture loop's longest gap. */
	uint64_t gap_max_ns;
	/*
	 * Packets from address kinds: in all, and the CONTROL_KINDS busiest,
	 * by name, in the kinds' order (3.63.0: ntpgeoctl has no kinds table);
	 * clouds: ranges loaded.
	 */
	int clouds, kind_count;
	uint64_t kinds_packets;
	struct control_kind {
		char name[33]; /* cloud_table.h's CLOUD_NAME_MAX + 1 */
		uint32_t kind;
		uint64_t packets;
	} kinds[24];
	/*
	 * Located packets whose registration is known, and those registered
	 * in another country; registry: ranges loaded.
	 */
	int registry;
	uint64_t registry_known, registry_elsewhere;
	uint64_t registry_checked, registry_unallocated;
	/*
	 * Packets per PeeringDB network type (peeringdb.h's index, the last
	 * PeeringDB does not list) from the latest analysis, of type_total;
	 * network_types: PeeringDB names loaded and an analysis to read.
	 */
	int network_types;
	uint64_t type_packets[16], type_total;
};

struct control_memory {
	uint64_t budget, budget_max, budget_count;
	uint64_t kept, covers_s, evictions, refused;
	uint64_t seen_count, seen_bytes;
	int tracking_off, budget_short;
};

struct control_end {
	int result; /* 0 done, -1 refused: message says why */
	char message[128];
};

/* What the coordinator answers with; each fills or acts and returns. */
struct control_handlers {
	void (*status)(void *, struct control_status *);
	void (*memory)(void *, struct control_memory *);
	void (*tracking)(void *, int on, struct control_end *);
	void (*budget)(void *, uint64_t bytes, struct control_end *);
	/* The live display's input, encoded and allocated: 0 or -1. */
	int (*view)(void *, void **buffer, size_t *length);
	void *context;
};

struct control_client {
	int fd; /* -1: free */
	struct imsgbuf ibuf;
	/* Accepted, its last request, or the last time it took some output. */
	uint64_t active_ns;
	int view_queued; /* a view not yet written out */
	uint64_t view_ns; /* when that view was asked for */
};

struct control {
	int fd; /* listening, or -1 */
	struct control_client clients[CONTROL_CLIENTS];
	struct control_handlers handlers;
	uint64_t requests, refused; /* refused: malformed or no room */
};

void control_init(struct control *, const struct control_handlers *);
/*
 * As root, before the privilege drop. Another capture already answering
 * at path: 1 and nothing is made. A stale socket is replaced; anything
 * else at path is an error. 0, or -1 with a message logged.
 */
int control_open(struct control *, const char *path);
/* The descriptors to poll: the socket, then each client; how many. */
size_t control_pollfds(const struct control *, struct pollfd *, size_t room);
/* After poll(2), with the same pollfds; nothing without a socket. */
void control_dispatch(struct control *, const struct pollfd *, size_t count,
    uint64_t now_ns);
/*
 * Every client is sent CONTROL_CLOSING_STOP and given up to
 * CONTROL_CLOSE_WAIT_MS to take it, then the socket closes.
 */
void control_close(struct control *);
/* A request's type and length are well formed (no I/O; for tests). */
int control_request_valid(uint32_t type, size_t length);

/* This program's version: a view from another one is refused. */
extern const char coordinator_version[];

/* ntpgeoctl, and ntpgeoctl live (attach.c). */
int ctl_main(int argc, char **argv);
/*
 * ntpgeoctl live; conf_path is the configuration whose PeeringDB names and
 * address kinds it loads, explicit when -f named it (it must exist then).
 */
int ctl_live(const char *socket_path, const char *conf_path, int explicit_conf,
    int argc, char **argv);

#endif
