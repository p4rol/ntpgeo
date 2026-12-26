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
#ifndef NTPGEO_CAPTURE_CHILD_H
#define NTPGEO_CAPTURE_CHILD_H

#include <sys/types.h>

#include "capture_io.h"

/*
 * The capture process: holds only the capture descriptor and the channel
 * socket. When started as root it chroots here and becomes this user.
 */
#define CAPTURE_CHILD_ROOT "/var/empty"
#define CAPTURE_CHILD_USER "_ntpgeo"

struct capture_child_identity {
	uid_t uid;
	gid_t gid;
	int valid;
	char name[32];
};

int capture_child_identity(struct capture_child_identity *);
/*
 * Forks the capture process for an open capture. The parent keeps *fd, the
 * channel socket; the child sends HELLO and waits for START
 * (capture_channel_start).
 */
int capture_child_spawn(struct capture_io *, int offline, pid_t *pid, int *fd);
/*
 * Waits up to timeout_ms; returns the exit status, 128+signal, -2 on timeout.
 */
int capture_child_reap(pid_t pid, unsigned int timeout_ms);

#endif
