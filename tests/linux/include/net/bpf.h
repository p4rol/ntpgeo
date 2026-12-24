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
#ifndef NTPGEO_LINUX_BPF_H
#define NTPGEO_LINUX_BPF_H

/*
 * OpenBSD's <net/bpf.h> as capture_io.c uses it: the filter program types
 * and DLT_ values from libpcap, and the BPF ioctl names with request
 * numbers no Linux device accepts, so each fails as on a non-BPF descriptor.
 * Capture itself does not work on Linux; its tests are left out.
 */
#include <pcap/bpf.h>

#define BPF_DIRECTION_IN	(1 << 0)
#define BPF_DIRECTION_OUT	(1 << 1)

#define BIOCSDIRFILT	0x4e470001UL
#define BIOCSETWF	0x4e470002UL
#define BIOCLOCK	0x4e470003UL
#define BIOCSWTIMEOUT	0x4e470004UL
#define BIOCGWTIMEOUT	0x4e470005UL
#define BIOCGBLEN	0x4e470006UL

#endif
