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
