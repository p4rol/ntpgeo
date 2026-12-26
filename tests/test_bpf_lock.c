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

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "../src/capture_io.h"

/*
 * Needs root: opens lo0 the way capture does and checks the descriptor is
 * inbound only, rejects writes and refuses changes, while statistics still
 * work. Without root (as in make test) it says so and passes.
 */
int
main(void)
{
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
	return 0;
}
