#ifndef NTPGEO_CAPTURE_IO_H
#define NTPGEO_CAPTURE_IO_H

#include <pcap.h>
#include <stdint.h>
#include <sys/types.h>

struct capture_io_config {
	const char *interface_name;
	uint32_t buffer_size;
	int buffer_option_seen;
};

struct capture_io {
	pcap_t *handle;
	int selectable_fd;
	int dlt;
	int filter_installed;
	unsigned int effective_buffer;
	int wait_timeout_ms;
	int (*stats_override)(pcap_t *, struct pcap_stat *);
};

void capture_io_init(struct capture_io *);
int capture_io_open(struct capture_io *, const struct capture_io_config *);
void capture_io_close(struct capture_io *);
int capture_io_is_open(const struct capture_io *);
int capture_io_fd(const struct capture_io *);
int capture_io_datalink(const struct capture_io *);
int capture_io_filter_installed(const struct capture_io *);
unsigned int capture_io_effective_buffer(const struct capture_io *);
int capture_io_wait_timeout_ms(const struct capture_io *);
int capture_io_dispatch(struct capture_io *, int, pcap_handler, u_char *);
int capture_io_stats(struct capture_io *, struct pcap_stat *);
const char *capture_io_error(const struct capture_io *);
void capture_io_break(struct capture_io *);
void capture_io_break_active(void);

#endif
