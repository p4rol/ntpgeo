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
#ifndef NTPGEO_GEOIP_H
#define NTPGEO_GEOIP_H

#include <sys/socket.h>

#include <maxminddb.h>

/*
 * The MaxMind country database: open, close, and an ISO-3166 alpha-2 code
 * per address. Anything that is not exactly two letters reads as unknown.
 */
struct geoip {
	MMDB_s mmdb;
	int opened;
};

int geoip_open(struct geoip *, const char *path);
void geoip_close(struct geoip *);
/* Writes the upper-case code, or "??"; returns 1 when the country is known. */
int geoip_country(struct geoip *, const struct sockaddr *, char country[3]);

#endif
