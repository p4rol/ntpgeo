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
#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "country_code.h"
#include "filecheck.h"
#include "geoip.h"
#include "log.h"

int
geoip_open(struct geoip *g, const char *path)
{
	char error[1024];
	int status;

	/*
	 * libmaxminddb opens by name: the file and its directory are checked
	 * first, so only a trusted user could swap it in between.
	 */
	if (filecheck_path(path, FILECHECK_DATA, error, sizeof(error)) == -1) {
		log_warnx("cannot open GeoIP database: %s", error);
		return -1;
	}
	status = MMDB_open(path, MMDB_MODE_MMAP, &g->mmdb);
	if (status != MMDB_SUCCESS) {
		log_warnx("cannot open GeoIP database %s: %s", path,
		    MMDB_strerror(status));
		return -1;
	}
	g->opened = 1;
	return 0;
}

void
geoip_close(struct geoip *g)
{
	if (g->opened)
		MMDB_close(&g->mmdb);
	g->opened = 0;
}

int
geoip_country(struct geoip *g, const struct sockaddr *sa, char country[3])
{
	int error = MMDB_SUCCESS;
	MMDB_lookup_result_s result =
	    MMDB_lookup_sockaddr(&g->mmdb, sa, &error);
	MMDB_entry_data_s data;
	strlcpy(country, "??", 3);
	if (error != MMDB_SUCCESS || !result.found_entry ||
	    MMDB_get_value(&result.entry, &data, "country", "iso_code", NULL) !=
		MMDB_SUCCESS ||
	    !data.has_data || data.type != MMDB_DATA_TYPE_UTF8_STRING ||
	    !country_code_valid(data.utf8_string, data.data_size))
		return 0;
	country[0] = (char)toupper((unsigned char)data.utf8_string[0]);
	country[1] = (char)toupper((unsigned char)data.utf8_string[1]);
	country[2] = '\0';
	return 1;
}
