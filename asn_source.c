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
