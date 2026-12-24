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
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "asn_source.h"
#include "filecheck.h"
#include "log.h"

int
asn_source_load(struct asn_table *t, const char *path, int report)
{
	char error[PATH_MAX + 128];
	FILE *f;
	int fd, rc;

	if ((fd = filecheck_open(path, FILECHECK_DATA, error, sizeof(error))) ==
	    -1) {
		log_warnx("unable to open ASN database: %s", error);
		return -1;
	}
	if ((f = fdopen(fd, "r")) == NULL) {
		log_warnx("unable to open ASN database %s: %s", path,
		    strerror(errno));
		close(fd);
		return -1;
	}
	rc = asn_table_parse(t, f);
	fclose(f);
	if (rc == ASN_TABLE_NO_MEMORY) {
		log_warnx("unable to allocate ASN database");
		return -1;
	}
	if (rc == ASN_TABLE_EMPTY) {
		log_warnx("ASN database %s contains no valid ranges "
			  "(empty or malformed-only)",
		    path);
		return -1;
	}
	if (report)
		log_info("loaded ASN database %s ranges=%llu unrouted=%llu "
			 "malformed=%llu",
		    path, (unsigned long long)t->count,
		    (unsigned long long)t->unrouted,
		    (unsigned long long)t->malformed);
	return 0;
}
