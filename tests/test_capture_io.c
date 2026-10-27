#include <assert.h>
#include <stdio.h>

#include "../capture_io.h"

int
main(void)
{
	struct capture_io io;
	struct capture_io_config invalid = {.interface_name =
						"ntpgeo-no-such-interface",
	    .buffer_size = 16U * 1024U * 1024U,
	    .buffer_option_seen = 0};
	capture_io_init(&io);
	assert(!capture_io_is_open(&io));
	assert(capture_io_fd(&io) == -1 && capture_io_datalink(&io) == -1);
	assert(capture_io_open(&io, &invalid) == -1);
	assert(!capture_io_is_open(&io));
	capture_io_break(&io);
	capture_io_break_active();
	capture_io_close(&io);
	puts("capture I/O tests passed: closed accessors, invalid interface, "
	     "break and idempotent close");
	return 0;
}
