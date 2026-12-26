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
#include <sys/socket.h>

#include <arpa/inet.h>

#include <assert.h>
#include <errno.h>
#include <imsg.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "../src/capture_channel.h"
#include "../src/capture_child.h"
#include "../src/capture_io.h"
#include "../src/capture_schedule.h"
#include "../src/packet_parse.h"

#ifdef NDEBUG
#error "test_capture_channel requires assertions"
#endif

static size_t applied;
static struct capture_record last, kept[8];

static void
apply(void *context, const struct capture_record *r)
{
	(void)context;
	if (applied < 8)
		kept[applied] = *r;
	applied++;
	last = *r;
}

static void
put16(unsigned char *p, unsigned int v)
{
	p[0] = (unsigned char)(v >> 8);
	p[1] = (unsigned char)v;
}

/* Ethernet + IPv4/IPv6 + UDP to port 123 + 48-byte NTP header. */
static size_t
frame(unsigned char *b, size_t cap, int family, unsigned int first_byte,
    unsigned int stratum)
{
	size_t ip = 14, header = family == AF_INET ? 20 : 40, payload = 48, udp;
	memset(b, 0, cap);
	put16(b + 12, family == AF_INET ? 0x0800 : 0x86dd);
	if (family == AF_INET) {
		b[ip] = 0x45;
		put16(b + ip + 2, (unsigned int)(header + 8 + payload));
		b[ip + 9] = 17;
		b[ip + 12] = 192;
		b[ip + 13] = 0;
		b[ip + 14] = 2;
		b[ip + 15] = 7;
	} else {
		b[ip] = 0x60;
		put16(b + ip + 4, (unsigned int)(8 + payload));
		b[ip + 6] = 17;
		b[ip + 8] = 0x20;
		b[ip + 9] = 0x01;
		b[ip + 10] = 0x0d;
		b[ip + 11] = 0xb8;
		b[ip + 23] = 9;
	}
	udp = ip + header;
	put16(b + udp, 40000);
	put16(b + udp + 2, 123);
	put16(b + udp + 4, (unsigned int)(8 + payload));
	b[udp + 8] = (unsigned char)first_byte;
	b[udp + 9] = (unsigned char)stratum;
	return udp + 8 + payload;
}

static struct capture_record
valid_record(void)
{
	unsigned char b[256];
	size_t n = frame(b, sizeof(b), AF_INET, 0xe3, 2); /* v4 client */
	struct packet_parse r;
	struct capture_record rec;
	assert(packet_parse(1 /* DLT_EN10MB */, b, n, n, &r) == PACKET_DATA);
	capture_record_from_parse(&rec, &r, 1700000000, 5, 1700000000000010LL,
	    (uint32_t)n, (uint32_t)n);
	return rec;
}

static size_t
records_message(unsigned char *out, const struct capture_record *records,
    size_t count)
{
	memcpy(out, records, count * sizeof(*records));
	return count * sizeof(*records);
}

static int
valid(uint32_t type, const void *body, size_t length)
{
	char error[128];
	return capture_message_validate(type, body, length, error,
		   sizeof(error)) == 0;
}

static void
test_round_trip(void)
{
	int family;
	unsigned char b[256];
	struct packet_parse in, out;
	struct capture_record rec;
	for (family = 0; family < 2; family++) {
		size_t n =
		    frame(b, sizeof(b), family ? AF_INET6 : AF_INET, 0xe3, 2);
		assert(packet_parse(1, b, n, n, &in) == PACKET_DATA);
		capture_record_from_parse(&rec, &in, 1, 2, 3, (uint32_t)n,
		    (uint32_t)n);
		capture_record_to_parse(&rec, &out);
		assert(out.outcome == in.outcome && out.reasons == in.reasons &&
		    out.recognized == 1);
		assert(out.version == in.version && out.mode == in.mode &&
		    out.stratum == in.stratum);
		assert(out.source.sa.sa_family == in.source.sa.sa_family);
		if (family)
			assert(memcmp(&out.source.sin6.sin6_addr,
				   &in.source.sin6.sin6_addr, 16) == 0);
		else
			assert(out.source.sin.sin_addr.s_addr ==
			    in.source.sin.sin_addr.s_addr);
	}
	/* An ignored frame carries no source. */
	size_t n = frame(b, sizeof(b), AF_INET, 0xe3, 2);
	put16(b + 14 + 20 + 2, 53);
	assert(packet_parse(1, b, n, n, &in) == PACKET_IGNORED);
	capture_record_from_parse(&rec, &in, 1, 2, 3, (uint32_t)n, (uint32_t)n);
	assert(!rec.recognized && rec.family == 0);
}

static void
test_validation(void)
{
	size_t i;
	static unsigned char m[(CAPTURE_CHANNEL_MAX_RECORDS + 1) *
	    sizeof(struct capture_record)];
	struct capture_record good = valid_record(), bad;
	static struct capture_record many[CAPTURE_CHANNEL_MAX_RECORDS + 1];
	struct capture_hello hello = {1, 100, 4096, 1};
	size_t n = records_message(m, &good, 1);
	assert(valid(CAPTURE_MSG_RECORDS, m, n));
	assert(!valid(CAPTURE_MSG_RECORDS, m, n - 1) &&
	    !valid(CAPTURE_MSG_RECORDS, m, 0) &&
	    !valid(CAPTURE_MSG_RECORDS, NULL, n));
	/* Unknown types, and the types only the capture process accepts. */
	assert(!valid(99, m, n) && !valid(0, NULL, 0));
	assert(!valid(CAPTURE_MSG_START, NULL, 0) &&
	    !valid(CAPTURE_MSG_STATS_REQUEST, NULL, 0));
	for (i = 0; i < CAPTURE_CHANNEL_MAX_RECORDS + 1; i++)
		many[i] = good;
	assert(valid(CAPTURE_MSG_RECORDS, m,
	    records_message(m, many, CAPTURE_CHANNEL_MAX_RECORDS)));
	assert(!valid(CAPTURE_MSG_RECORDS, m,
	    records_message(m, many, CAPTURE_CHANNEL_MAX_RECORDS + 1)));
	/* Every record field the parent relies on. */
#define REJECT(mutation)                              \
	do {                                          \
		bad = good;                           \
		mutation;                             \
		assert(!valid(CAPTURE_MSG_RECORDS, m, \
		    records_message(m, &bad, 1)));    \
	} while (0)
	REJECT(bad.outcome = 9);
	REJECT(bad.outcome = -2);
	REJECT(bad.reasons = 1U << 20);
	REJECT(bad.recognized = 2);
	REJECT(bad.family = 5);
	REJECT(bad.recognized = 0); /* DATA without a source */
	REJECT(bad.version = 0);
	REJECT(bad.version = 5);
	REJECT(bad.mode = 6); /* DATA mode must be 1-5 */
	REJECT(bad.stratum = 17); /* would index past packet_counts.strata */
	REJECT(bad.outcome = PACKET_CONTROL); /* control needs mode 6 */
	REJECT(bad.outcome = PACKET_PRIVATE); /* private needs mode 7 */
	REJECT(bad.pad[3] = 1);
	REJECT(bad.ts_usec = 1000000);
	REJECT(bad.delivered_usec = -1);
#undef REJECT
	bad = good;
	bad.outcome = PACKET_IGNORED;
	bad.recognized = 0;
	bad.family = 0;
	memset(bad.address, 0, sizeof(bad.address));
	assert(valid(CAPTURE_MSG_RECORDS, m, records_message(m, &bad, 1)));
	/* Other messages: exact sizes, NUL-terminated errors. */
	assert(valid(CAPTURE_MSG_HELLO, &hello, sizeof(hello)) &&
	    !valid(CAPTURE_MSG_HELLO, &hello, sizeof(hello) - 1));
	assert(valid(CAPTURE_MSG_ERROR, "boom", 5) &&
	    !valid(CAPTURE_MSG_ERROR, "boom", 4) &&
	    !valid(CAPTURE_MSG_ERROR, NULL, 0));
	assert(
	    valid(CAPTURE_MSG_END, NULL, 0) && !valid(CAPTURE_MSG_END, "x", 1));
}

/* The capture process's end of a test channel; it may exceed the limit. */
static struct imsgbuf tx;

static void
open_pair(int sv[2], struct capture_channel *ch)
{
	int big = 1 << 20;

	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	/* Room for everything a test sends before it reads. */
	(void)setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &big, sizeof(big));
	(void)setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &big, sizeof(big));
	capture_channel_init(ch, sv[0]);
	assert(imsgbuf_init(&tx, sv[1]) == 0);
	assert(imsgbuf_set_maxsize(&tx, 1 << 20) == 0);
}

static void
close_pair(int sv[2], struct capture_channel *ch)
{
	capture_channel_close(ch);
	imsgbuf_clear(&tx);
	if (sv[1] != -1)
		close(sv[1]);
}

static void
send_msg(uint32_t type, const void *body, size_t length)
{
	assert(imsg_compose(&tx, type, 0, 0, -1, body, length) != -1);
	assert(imsgbuf_flush(&tx) == 0);
}

static void
test_dispatch(void)
{
	size_t i;
	static unsigned char
	    m[2 * CAPTURE_CHANNEL_MAX_RECORDS * sizeof(struct capture_record)];
	struct capture_channel ch;
	struct capture_record good = valid_record(),
			      many[3] = {good, good, good};
	struct capture_hello hello = {1, 100, 4096, 1};
	struct capture_stats_message stats = {10, 2, 1, 1};
	int sv[2];
	/* Records before HELLO are a protocol error. */
	open_pair(sv, &ch);
	/* nothing ready */
	assert(capture_channel_dispatch(&ch, apply, NULL) == 0);
	send_msg(CAPTURE_MSG_RECORDS, m, records_message(m, &good, 1));
	assert(capture_channel_dispatch(&ch, apply, NULL) == -1 &&
	    strstr(ch.error, "before HELLO"));
	close_pair(sv, &ch);
	/* Normal sequence: HELLO, records, stats, END. */
	open_pair(sv, &ch);
	send_msg(CAPTURE_MSG_HELLO, &hello, sizeof(hello));
	assert(capture_channel_dispatch(&ch, apply, NULL) == 0 &&
	    ch.hello_received && ch.hello.effective_buffer == 4096);
	applied = 0;
	send_msg(CAPTURE_MSG_RECORDS, m, records_message(m, many, 3));
	assert(capture_channel_dispatch(&ch, apply, NULL) == 3 &&
	    applied == 3 && last.stratum == 2);
	send_msg(CAPTURE_MSG_STATS, &stats, sizeof(stats));
	assert(capture_channel_dispatch(&ch, apply, NULL) == 0 &&
	    ch.stats.dropped == 2 && ch.stats_messages == 1);
	send_msg(CAPTURE_MSG_HELLO, &hello, sizeof(hello));
	assert(capture_channel_dispatch(&ch, apply, NULL) == -1 &&
	    strstr(ch.error, "duplicate"));
	close_pair(sv, &ch);
	/*
	 * Several messages read at once: one per dispatch, and pending says
	 * the rest are already here, so the caller must not wait in poll.
	 */
	open_pair(sv, &ch);
	send_msg(CAPTURE_MSG_HELLO, &hello, sizeof(hello));
	send_msg(CAPTURE_MSG_RECORDS, m, records_message(m, many, 2));
	send_msg(CAPTURE_MSG_END, NULL, 0);
	applied = 0;
	assert(capture_channel_dispatch(&ch, apply, NULL) == 0 &&
	    capture_channel_pending(&ch));
	assert(capture_channel_dispatch(&ch, apply, NULL) == 2 &&
	    applied == 2 && capture_channel_pending(&ch));
	assert(
	    capture_channel_dispatch(&ch, apply, NULL) == CAPTURE_CHANNEL_END);
	assert(!capture_channel_pending(&ch));
	assert(capture_channel_dispatch(&ch, apply, NULL) ==
	    CAPTURE_CHANNEL_END); /* sticky */
	close_pair(sv, &ch);
	/* EOF without END means the capture process died. */
	open_pair(sv, &ch);
	close(sv[1]);
	sv[1] = -1;
	assert(capture_channel_dispatch(&ch, apply, NULL) == -1 &&
	    strstr(ch.error, "exited unexpectedly"));
	close_pair(sv, &ch);
	/*
	 * An oversized message is rejected, never truncated into a valid one.
	 */
	open_pair(sv, &ch);
	send_msg(CAPTURE_MSG_HELLO, &hello, sizeof(hello));
	assert(capture_channel_dispatch(&ch, apply, NULL) == 0);
	static struct capture_record overflow[CAPTURE_CHANNEL_MAX_RECORDS + 8];
	for (i = 0; i < sizeof(overflow) / sizeof(overflow[0]); i++)
		overflow[i] = good;
	send_msg(CAPTURE_MSG_RECORDS, overflow, sizeof(overflow));
	while (capture_channel_dispatch(&ch, apply, NULL) == 0)
		;
	assert(strstr(ch.error, "too large"));
	close_pair(sv, &ch);
}

/*
 * The real capture process over a capture file: same records as in-process
 * parsing, END at the end of the file, clean exit when the parent closes.
 */
static void
test_child_end_to_end(void)
{
	int i;
	pcap_t *dead;
	int scenario;
	char path[] = "/tmp/ntpgeo-channel-test.XXXXXXXX";
	unsigned char frames[4][256];
	size_t lengths[4];
	struct packet_parse expected[4];
	int fd = mkstemp(path);
	assert(fd >= 0);
	close(fd);
	dead = pcap_open_dead(1, 512);
	pcap_dumper_t *dump = pcap_dump_open(dead, path);
	assert(dead != NULL && dump != NULL);
	/* v4 client data */
	lengths[0] = frame(frames[0], 256, AF_INET, 0xe3, 2);
	/* v6 server data */
	lengths[1] = frame(frames[1], 256, AF_INET6, 0xe4, 1);
	/* version 0: invalid */
	lengths[2] = frame(frames[2], 256, AF_INET, 0xc3, 2);
	lengths[3] = frame(frames[3], 256, AF_INET, 0xe6, 0); /* control */
	memset(frames[3] + 14 + 20 + 8 + 10, 0, 2);
	for (i = 0; i < 4; i++) {
		struct pcap_pkthdr h = {{(bpf_u_int32)(1700000000 + i),
					    (bpf_u_int32)(1000 * i)},
		    (bpf_u_int32)lengths[i], (bpf_u_int32)lengths[i]};
		pcap_dump((u_char *)dump, &h, frames[i]);
		(void)packet_parse(1, frames[i], lengths[i], lengths[i],
		    &expected[i]);
	}
	pcap_dump_close(dump);
	pcap_close(dead);

	for (scenario = 0; scenario < 2; scenario++) {
		struct capture_io io;
		struct capture_io_config config = {.savefile = path};
		struct capture_channel ch;
		struct pollfd p;
		pid_t pid;
		int channel, rc = 0;
		capture_io_init(&io);
		assert(capture_io_open(&io, &config) == 0);
		assert(capture_child_spawn(&io, 1, &pid, &channel) == 0);
		capture_io_release_handle(&io);
		capture_channel_init(&ch, channel);
		p = (struct pollfd){channel, POLLIN, 0};
		while (!ch.hello_received) {
			assert(capture_channel_pending(&ch) ||
			    poll(&p, 1, 5000) == 1);
			assert(capture_channel_dispatch(&ch, apply, NULL) == 0);
		}
		assert(ch.hello.dlt == 1 && ch.hello.filter_installed == 1);
		if (scenario == 1) {
			/*
			 * The parent goes away before START: the child exits
			 * cleanly.
			 */
			capture_channel_close(&ch);
			assert(capture_child_reap(pid, 3000) == 0);
			continue;
		}
		assert(capture_channel_start(&ch) == 0);
		applied = 0;
		while (rc != CAPTURE_CHANNEL_END) {
			size_t before;
			assert(capture_channel_pending(&ch) ||
			    poll(&p, 1, 5000) == 1);
			before = applied;
			rc = capture_channel_dispatch(&ch, apply, NULL);
			assert(rc >= 0 || rc == CAPTURE_CHANNEL_END);
			if (rc > 0)
				assert(applied == before + (size_t)rc &&
				    applied <= 4);
		}
		assert(applied == 4);
		for (i = 0; i < 4; i++) {
			struct packet_parse got;
			capture_record_to_parse(&kept[i], &got);
			assert(got.outcome == expected[i].outcome &&
			    got.reasons == expected[i].reasons);
			assert(got.recognized == expected[i].recognized &&
			    got.version == expected[i].version);
			assert(got.mode == expected[i].mode &&
			    got.stratum == expected[i].stratum);
			assert(kept[i].ts_sec == 1700000000 + i &&
			    kept[i].ts_usec == 1000 * i);
			assert(kept[i].caplen == lengths[i] &&
			    kept[i].wirelen == lengths[i]);
		}
		assert(expected[0].outcome == PACKET_DATA &&
		    expected[2].outcome == PACKET_INVALID &&
		    expected[3].outcome == PACKET_CONTROL);
		capture_channel_close(&ch);
		assert(capture_child_reap(pid, 3000) == 0);
	}
	assert(unlink(path) == 0);
}

/*
 * Fixture capture file for end-to-end tests: COUNT IPv4 client requests from
 * ten addresses, one IPv6 server reply, one invalid and one control packet.
 */
static int
write_pcap(const char *path, int count)
{
	int i;
	unsigned char b[256];
	pcap_t *dead = pcap_open_dead(1, 512);
	pcap_dumper_t *dump = dead != NULL ? pcap_dump_open(dead, path) : NULL;
	if (dump == NULL)
		return 1;
	for (i = 0; i < count + 3; i++) {
		size_t n = i < count ? frame(b, sizeof(b), AF_INET, 0xe3, 2) :
		    i == count       ? frame(b, sizeof(b), AF_INET6, 0xe4, 1) :
		    i == count + 1   ? frame(b, sizeof(b), AF_INET, 0xc3, 2) :
				       frame(b, sizeof(b), AF_INET, 0xe6, 0);
		if (i < count)
			b[14 + 15] = (unsigned char)(10 + i % 10);
		if (i == count + 2)
			memset(b + 14 + 20 + 8 + 10, 0, 2);
		struct pcap_pkthdr h = {{(bpf_u_int32)(time(NULL)),
					    (bpf_u_int32)(i % 1000000)},
		    (bpf_u_int32)n, (bpf_u_int32)n};
		pcap_dump((u_char *)dump, &h, b);
	}
	pcap_dump_close(dump);
	pcap_close(dead);
	return 0;
}

/*
 * A full message from the capture process is a full batch to the schedule:
 * it counts on Health and asks for another batch at once. Before 3.87.0
 * the schedule waited for 512 records, more than a message holds, so
 * neither ever happened.
 */
static void
test_full_batch(void)
{
	static unsigned char
	    m[CAPTURE_CHANNEL_MAX_RECORDS * sizeof(struct capture_record)];
	static struct capture_record full[CAPTURE_CHANNEL_MAX_RECORDS];
	struct capture_hello hello = {1, 100, 4096, 1};
	struct capture_schedule s;
	struct capture_channel ch;
	int sv[2], rc;
	size_t i;

	for (i = 0; i < CAPTURE_CHANNEL_MAX_RECORDS; i++)
		full[i] = valid_record();
	open_pair(sv, &ch);
	send_msg(CAPTURE_MSG_HELLO, &hello, sizeof(hello));
	assert(capture_channel_dispatch(&ch, apply, NULL) == 0);
	send_msg(CAPTURE_MSG_RECORDS, m,
	    records_message(m, full, CAPTURE_CHANNEL_MAX_RECORDS));
	rc = capture_channel_dispatch(&ch, apply, NULL);
	assert(rc == CAPTURE_CHANNEL_MAX_RECORDS);
	capture_schedule_init(&s, 1, 0);
	capture_schedule_result(&s, rc);
	assert(rc == CAPTURE_BATCH && s.capture_pending);
	capture_schedule_result(&s, rc - 1);
	assert(!s.capture_pending);
	close_pair(sv, &ch);
	/*
	 * The capture process's last words, then it exits: the first read
	 * gives its reason, not "exited unexpectedly".
	 */
	open_pair(sv, &ch);
	send_msg(CAPTURE_MSG_HELLO, &hello, sizeof(hello));
	send_msg(CAPTURE_MSG_ERROR, "boom", 5);
	close(sv[1]);
	sv[1] = -1;
	assert(capture_channel_dispatch(&ch, apply, NULL) == 0);
	assert(capture_channel_dispatch(&ch, apply, NULL) == -1 &&
	    strcmp(ch.error, "capture process: boom") == 0);
	close_pair(sv, &ch);
}

/*
 * libpcap's pcap_read as the capture process sees it: one read from the
 * kernel (here a byte from a pipe) yields BURST packets, handed out at most
 * cnt at a time; the rest wait in libpcap, and the descriptor is not
 * readable again for them.
 */
#define BURST 556
static int burst_fd = -1;

static int
burst_dispatch(pcap_t *p, int cnt, pcap_handler handler, u_char *user)
{
	static int left;
	unsigned char b[256], byte;
	size_t n = frame(b, sizeof(b), AF_INET, 0xe3, 2);
	struct pcap_pkthdr h = {{1700000000, 0}, (bpf_u_int32)n,
	    (bpf_u_int32)n};
	int given = 0;

	(void)p;
	if (left == 0 && read(burst_fd, &byte, 1) == 1)
		left = BURST;
	for (; left > 0 && given < cnt; left--, given++)
		handler(user, &h, b);
	return given;
}

/*
 * Every packet of one kernel read reaches the main process without
 * another wake-up. Until 3.90.0 the capture process waited on the
 * descriptor after each full batch, so the rest stayed in libpcap until
 * more traffic came, here never.
 */
static void
test_child_burst(void)
{
	struct capture_io io;
	struct capture_channel ch;
	struct pollfd p;
	struct timespec start, now;
	int pipe_fds[2], channel, rc;
	pid_t pid;

	assert(pipe(pipe_fds) == 0);
	capture_io_init(&io);
	io.handle = pcap_open_dead(1, 512);
	assert(io.handle != NULL);
	io.selectable_fd = burst_fd = pipe_fds[0];
	io.dlt = 1;
	io.dispatch_override = burst_dispatch;
	assert(capture_child_spawn(&io, 0, &pid, &channel) == 0);
	close(pipe_fds[0]);
	pcap_close(io.handle);
	capture_channel_init(&ch, channel);
	p = (struct pollfd){channel, POLLIN, 0};
	while (!ch.hello_received) {
		assert(capture_channel_pending(&ch) || poll(&p, 1, 5000) == 1);
		assert(capture_channel_dispatch(&ch, apply, NULL) == 0);
	}
	assert(capture_channel_start(&ch) == 0);
	applied = 0;
	assert(write(pipe_fds[1], "x", 1) == 1);
	clock_gettime(CLOCK_MONOTONIC, &start);
	do {
		if (capture_channel_pending(&ch) || poll(&p, 1, 200) == 1) {
			rc = capture_channel_dispatch(&ch, apply, NULL);
			assert(rc >= 0);
		}
		clock_gettime(CLOCK_MONOTONIC, &now);
	} while (applied < BURST && now.tv_sec - start.tv_sec < 3);
	assert(applied == BURST);
	close(pipe_fds[1]);
	capture_channel_close(&ch);
	assert(capture_child_reap(pid, 3000) == 0);
}

int
main(int argc, char **argv)
{
	if (argc == 4 && strcmp(argv[1], "--write-pcap") == 0)
		return write_pcap(argv[2], atoi(argv[3]));
	test_round_trip();
	test_validation();
	test_dispatch();
	test_full_batch();
	test_child_end_to_end();
	test_child_burst();
	puts("capture channel tests passed: record round trip, strict "
	     "validation, protocol order, read-ahead, END/EOF, oversized, real "
	     "child over a capture file, a burst of one read delivered whole");
	return 0;
}
