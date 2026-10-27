#include <sys/ioctl.h>

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "../capture_io.h"
#ifdef __OpenBSD__
#include <net/bpf.h>
#endif

/*
 * Needs root: opens lo0 the way capture does and checks the descriptor is
 * inbound only, rejects writes and refuses changes, while statistics still
 * work. Without root (as in make test) it says so and passes.
 */
int
main(void)
{
#ifdef __OpenBSD__
	struct capture_io io;
	struct capture_io_config config = {.interface_name = "lo0",
	    .buffer_size = 1U << 20};
	struct bpf_insn accept[] = {BPF_STMT(BPF_RET + BPF_K, (u_int)-1)};
	struct bpf_program all = {1, accept};
	struct bpf_stat stats;
	u_int direction = 0;
	unsigned char frame[64] = {0};
	if (geteuid() != 0) {
		puts("BPF lock test skipped: needs root (run with doas)");
		return 0;
	}
	assert(capture_io_open(&io, &config) == 0);
	assert(capture_io_locked(&io));
	int fd = pcap_fileno(io.handle);
	errno = 0;
	assert(write(fd, frame, sizeof(frame)) == -1 && errno == EPERM);
	assert(ioctl(fd, BIOCSETF, &all) == -1 && errno == EPERM);
	assert(ioctl(fd, BIOCSETWF, &all) == -1 && errno == EPERM);
	assert(ioctl(fd, BIOCSDIRFILT, &direction) == -1 && errno == EPERM);
	assert(ioctl(fd, BIOCGDIRFILT, &direction) == 0 &&
	    direction == BPF_DIRECTION_OUT);
	assert(ioctl(fd, BIOCGSTATS, &stats) == 0);
	capture_io_close(&io);
	puts("BPF lock test passed: inbound only, writes rejected (EPERM), "
	     "filter, write filter and direction locked, statistics readable");
#else
	puts("BPF lock test skipped: OpenBSD only");
#endif
	return 0;
}
