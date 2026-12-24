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
#ifndef NTPGEO_SANDBOX_H
#define NTPGEO_SANDBOX_H

/*
 * The main process's final pledge(2)/unveil(2) state. Capture mode may read
 * the GeoIP and ASN files and write the database directory; report mode may
 * only read the database directory. With a control socket, capture also
 * pledges unix, to accept on it; unveil leaves no socket path reachable.
 */
struct sandbox_paths {
	const char *database; /* the database file; its directory is unveiled */
	const char *geoip;
	const char *asn; /* TSV path or "off" */
	/* Capture: accepts ntpgeoctl connections on its control socket. */
	int control;
};

/*
 * report: reads the database directory. capture: the main process of
 * capture and live, which reads the lookup files and the database
 * directory but never writes the database. writer: the database writer
 * process, the only one that may create and write files there.
 */
enum sandbox_mode {
	SANDBOX_REPORT,
	SANDBOX_CAPTURE,
	SANDBOX_WRITER
};

int sandbox_apply(const struct sandbox_paths *, enum sandbox_mode,
    int terminal_needed);

#endif
