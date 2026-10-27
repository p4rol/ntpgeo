#ifndef NTPGEO_ASN_FETCH_H
#define NTPGEO_ASN_FETCH_H

#include <sys/types.h>

#include <stdint.h>

/*
 * ASN database download in a short-lived unprivileged process, the
 * counterpart of OpenNTPD's DNS child: HTTPS, redirects and gzip
 * decompression of internet data never run in the main process. The child
 * writes the decompressed body to *fd and exits 0 only after a complete,
 * successful download.
 */
struct asn_fetch_limits {
	uint64_t max_download, max_output;
	long connect_timeout, timeout;
	/* curl protocol list; NULL is "https". Only tests use plain http. */
	const char *protocols;
};

int asn_fetch_spawn(const char *url, const struct asn_fetch_limits *,
    pid_t *pid, int *fd);

#endif
