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
#include <sys/ioctl.h>

#include <net/bpf.h>
#include <net/if.h>

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "capture_io.h"
#include "log.h"

#define CAPTURE_READ_TIMEOUT_MS 100

static struct capture_io *active_capture;

void
capture_io_init(struct capture_io *io)
{
	memset(io, 0, sizeof(*io));
	io->selectable_fd = -1;
	io->dlt = -1;
	io->wait_timeout_ms = -1;
}

static int
capture_io_open_file(struct capture_io *io, const char *path)
{
	char errbuf[PCAP_ERRBUF_SIZE];
	struct bpf_program filter;
	io->handle = pcap_open_offline(path, errbuf);
	if (io->handle == NULL) {
		log_warnx("cannot read capture file %s: %s", path, errbuf);
		return -1;
	}
	io->dlt = pcap_datalink(io->handle);
	if (pcap_compile(io->handle, &filter, "udp dst port 123", 1,
		PCAP_NETMASK_UNKNOWN) == -1 ||
	    pcap_setfilter(io->handle, &filter) == -1) {
		log_warnx("capture file filter: %s", pcap_geterr(io->handle));
		capture_io_close(io);
		return -1;
	}
	pcap_freecode(&filter);
	io->filter_installed = 1;
	active_capture = io;
	log_info("reading capture file %s, DLT=%d (%s)", path, io->dlt,
	    pcap_datalink_val_to_name(io->dlt));
	return 0;
}

/*
 * After the filter: inbound packets only, every write rejected, and no
 * further changes. A compromised capture process can then neither send
 * frames on the interface nor widen what it sees. Failing any of these
 * stops capture; there is no unlocked fallback.
 */
static int
capture_io_lock(struct capture_io *io)
{
	struct bpf_insn reject[] = {BPF_STMT(BPF_RET + BPF_K, 0)};
	struct bpf_program none = {1, reject};
	u_int direction = BPF_DIRECTION_OUT;
	int fd = pcap_fileno(io->handle);
	if (ioctl(fd, BIOCSDIRFILT, &direction) == -1) {
		log_warnx("BIOCSDIRFILT: %s", strerror(errno));
		return -1;
	}
	if (ioctl(fd, BIOCSETWF, &none) == -1) {
		log_warnx("BIOCSETWF: %s", strerror(errno));
		return -1;
	}
	if (ioctl(fd, BIOCLOCK) == -1) {
		log_warnx("BIOCLOCK: %s", strerror(errno));
		return -1;
	}
	io->locked = 1;
	log_info("bpf: inbound only, writes blocked, locked");
	return 0;
}

/*
 * The pcap handle for the interface, created, configured and activated:
 * -1 on a failure, with the handle closed.
 */
static int
capture_io_activate(struct capture_io *io,
    const struct capture_io_config *config)
{
	char errbuf[PCAP_ERRBUF_SIZE];
	int nonblock;

	io->handle = pcap_create(config->interface_name, errbuf);
	if (io->handle == NULL) {
		log_warnx("pcap_create: %s", errbuf);
		return -1;
	}
	if (pcap_set_snaplen(io->handle, 512) != 0 ||
	    pcap_set_promisc(io->handle, 0) != 0 ||
	    pcap_set_timeout(io->handle, CAPTURE_READ_TIMEOUT_MS) != 0) {
		log_warnx("pcap configuration failed");
		capture_io_close(io);
		return -1;
	}
	if (pcap_set_buffer_size(io->handle, (int)config->buffer_size) != 0) {
		if (config->buffer_option_seen) {
			log_warnx("pcap_set_buffer_size: %s",
			    pcap_geterr(io->handle));
			capture_io_close(io);
			return -1;
		}
		log_warnx("warning: pcap_set_buffer_size failed for default "
			  "16M buffer: %s; using system default",
		    pcap_geterr(io->handle));
	}
	if (pcap_activate(io->handle) != 0) {
		log_warnx("pcap_activate: %s", pcap_geterr(io->handle));
		capture_io_close(io);
		return -1;
	}
	if (pcap_setnonblock(io->handle, 1, errbuf) == -1) {
		log_warnx("cannot enable nonblocking capture: %s", errbuf);
		capture_io_close(io);
		return -1;
	}
	nonblock = pcap_getnonblock(io->handle, errbuf);
	if (nonblock != 1) {
		log_warnx("cannot verify nonblocking capture: %s",
		    nonblock == -1 ? errbuf :
				     "libpcap still reports blocking mode");
		capture_io_close(io);
		return -1;
	}
	return 0;
}

/* BPF's wait timeout and buffer size, as the kernel set them. */
static void
capture_io_wait(struct capture_io *io)
{
	struct timeval timeout = {0, 100000};
	int fd = pcap_fileno(io->handle);

	if (ioctl(fd, BIOCSWTIMEOUT, &timeout) == -1)
		log_warnx("warning: BIOCSWTIMEOUT: %s", strerror(errno));
	if (ioctl(fd, BIOCGWTIMEOUT, &timeout) == 0)
		io->wait_timeout_ms =
		    (int)(timeout.tv_sec * 1000 + timeout.tv_usec / 1000);
	else
		log_warnx("warning: BIOCGWTIMEOUT: %s", strerror(errno));
	if (ioctl(fd, BIOCGBLEN, &io->effective_buffer) == -1)
		log_warnx("warning: BIOCGBLEN: %s", strerror(errno));
}

/* The NTP filter: -1 on a failure, with the handle closed. */
static int
capture_io_filter(struct capture_io *io)
{
	struct bpf_program filter;

	if (pcap_compile(io->handle, &filter, "udp dst port 123", 1,
		PCAP_NETMASK_UNKNOWN) == -1) {
		log_warnx("pcap_compile: %s", pcap_geterr(io->handle));
		capture_io_close(io);
		return -1;
	}
	if (pcap_setfilter(io->handle, &filter) == -1) {
		log_warnx("pcap_setfilter: %s", pcap_geterr(io->handle));
		pcap_freecode(&filter);
		capture_io_close(io);
		return -1;
	}
	pcap_freecode(&filter);
	io->filter_installed = 1;
	return 0;
}

int
capture_io_open(struct capture_io *io, const struct capture_io_config *config)
{
	capture_io_init(io);
	if (config->savefile != NULL)
		return capture_io_open_file(io, config->savefile);
	if (if_nametoindex(config->interface_name) == 0) {
		log_warnx("interface %s not found", config->interface_name);
		return -1;
	}
	if (capture_io_activate(io, config) == -1)
		return -1;
	capture_io_wait(io);
	io->selectable_fd = pcap_get_selectable_fd(io->handle);
	if (io->selectable_fd == -1)
		log_warnx("pcap has no selectable fd; using 50ms service "
			  "timer");
	log_detail("capture mode=nonblocking/%s service_ms=50 "
		 "buffer_requested=%u buffer_effective=%u waittimeout_ms=%d",
	    io->selectable_fd == -1 ? "timer" : "poll+timer",
	    config->buffer_size, io->effective_buffer, io->wait_timeout_ms);
	io->dlt = pcap_datalink(io->handle);
	if (io->dlt < 0) {
		log_warnx("pcap_datalink: %s", pcap_geterr(io->handle));
		capture_io_close(io);
		return -1;
	}
	log_info("capturing NTP on %s, DLT=%d (%s)", config->interface_name,
	    io->dlt, pcap_datalink_val_to_name(io->dlt));
	if (capture_io_filter(io) == -1)
		return -1;
	if (capture_io_lock(io) == -1) {
		capture_io_close(io);
		return -1;
	}
	active_capture = io;
	return 0;
}

void
capture_io_close(struct capture_io *io)
{
	if (active_capture == io)
		active_capture = NULL;
	if (io->handle != NULL)
		pcap_close(io->handle);
	capture_io_init(io);
}

/* After fork the parent gives up its copy of the capture descriptor. */
void
capture_io_release_handle(struct capture_io *io)
{
	if (active_capture == io)
		active_capture = NULL;
	if (io->handle == NULL)
		return;
	/*
	 * A capture file's descriptor shares its offset with the capture
	 * process; fclose would rewind it to this side's buffer position. Close
	 * /dev/null in its place so the child's reading is undisturbed.
	 */
	if (pcap_file(io->handle) != NULL) {
		int null = open("/dev/null", O_RDONLY);
		if (null != -1) {
			(void)dup2(null, fileno(pcap_file(io->handle)));
			(void)close(null);
		}
	}
	pcap_close(io->handle);
	io->handle = NULL;
}

void
capture_io_attach_remote(struct capture_io *io, int fd, int dlt,
    int wait_timeout_ms, unsigned int effective_buffer, int filter_installed)
{
	capture_io_release_handle(io);
	capture_io_init(io);
	io->remote = 1;
	io->selectable_fd = fd;
	io->dlt = dlt;
	io->wait_timeout_ms = wait_timeout_ms;
	io->effective_buffer = effective_buffer;
	io->filter_installed = filter_installed;
}

void
capture_io_set_remote_stats(struct capture_io *io,
    const struct pcap_stat *stats, int valid)
{
	if (!io->remote)
		return;
	if (valid)
		io->remote_stats = *stats;
	io->remote_stats_valid = valid;
}
int
capture_io_is_open(const struct capture_io *io)
{
	return io->handle != NULL || io->remote;
}
int
capture_io_fd(const struct capture_io *io)
{
	return io->selectable_fd;
}
int
capture_io_datalink(const struct capture_io *io)
{
	return io->dlt;
}
int
capture_io_filter_installed(const struct capture_io *io)
{
	return io->filter_installed;
}
int
capture_io_locked(const struct capture_io *io)
{
	return io->locked;
}
unsigned int
capture_io_effective_buffer(const struct capture_io *io)
{
	return io->effective_buffer;
}
int
capture_io_wait_timeout_ms(const struct capture_io *io)
{
	return io->wait_timeout_ms;
}
int
capture_io_stats(struct capture_io *io, struct pcap_stat *stats)
{
	if (io->remote) {
		if (!io->remote_stats_valid)
			return -1;
		*stats = io->remote_stats;
		return 0;
	}
	return io->handle == NULL      ? -1 :
	    io->stats_override != NULL ? io->stats_override(io->handle, stats) :
					 pcap_stats(io->handle, stats);
}
int
capture_io_dispatch(struct capture_io *io, int count, pcap_handler handler,
    u_char *user)
{
	return io->dispatch_override != NULL ?
	    io->dispatch_override(io->handle, count, handler, user) :
	    pcap_dispatch(io->handle, count, handler, user);
}
void
capture_io_break(struct capture_io *io)
{
	if (io->handle != NULL)
		pcap_breakloop(io->handle);
}
void
capture_io_break_active(void)
{
	if (active_capture != NULL)
		capture_io_break(active_capture);
}
