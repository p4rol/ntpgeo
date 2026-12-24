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
#ifndef NTPGEO_CAPTURE_IO_H
#define NTPGEO_CAPTURE_IO_H

#include <sys/types.h>

#include <pcap.h>
#include <stdint.h>

struct capture_io_config {
	const char *interface_name;
	const char *savefile; /* read packets from a capture file instead */
	uint32_t buffer_size;
	int buffer_option_seen;
};

struct capture_io {
	pcap_t *handle;
	int selectable_fd;
	int dlt;
	int filter_installed;
	/* Inbound only, writes rejected and the descriptor locked (OpenBSD). */
	int locked;
	unsigned int effective_buffer;
	int wait_timeout_ms;
	int (*stats_override)(pcap_t *, struct pcap_stat *);
	/* Tests: pcap_dispatch in place of libpcap's. */
	int (*dispatch_override)(pcap_t *, int, pcap_handler, u_char *);
	/*
	 * Remote mode: a capture process owns the handle; this side keeps its
	 * parameters and the latest counters it reported.
	 */
	int remote, remote_stats_valid;
	struct pcap_stat remote_stats;
};

void capture_io_init(struct capture_io *);
int capture_io_open(struct capture_io *, const struct capture_io_config *);
void capture_io_close(struct capture_io *);
int capture_io_is_open(const struct capture_io *);
int capture_io_fd(const struct capture_io *);
int capture_io_datalink(const struct capture_io *);
int capture_io_filter_installed(const struct capture_io *);
int capture_io_locked(const struct capture_io *);
unsigned int capture_io_effective_buffer(const struct capture_io *);
int capture_io_wait_timeout_ms(const struct capture_io *);
int capture_io_stats(struct capture_io *, struct pcap_stat *);
int capture_io_dispatch(struct capture_io *, int, pcap_handler, u_char *);
void capture_io_break(struct capture_io *);
void capture_io_break_active(void);
void capture_io_attach_remote(struct capture_io *, int fd, int dlt,
    int wait_timeout_ms, unsigned int effective_buffer, int filter_installed);
void capture_io_set_remote_stats(struct capture_io *, const struct pcap_stat *,
    int valid);
void capture_io_release_handle(struct capture_io *);

#endif
