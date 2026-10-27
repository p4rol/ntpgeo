#ifndef NTPGEO_ASN_SOURCE_H
#define NTPGEO_ASN_SOURCE_H

#include "asn_table.h"

/*
 * The IPtoASN table on disk: loading it, and refreshing the default copy
 * once a day through the sandboxed download child (asn_fetch.c). A refresh
 * writes the decompressed text to a temporary file, validates it with the
 * load-time parser and only then renames it into place.
 */

#define ASN_REFRESH_SECONDS (24 * 60 * 60)
#define ASN_MAX_DOWNLOAD (64ULL * 1024ULL * 1024ULL)
#define ASN_MAX_OUTPUT (512ULL * 1024ULL * 1024ULL)

/* Loads path into t; report prints the range counts. */
int asn_source_load(struct asn_table *, const char *path, int report);
/*
 * Refreshes path from url unless it is younger than a day (or force). t is
 * scratch for validation and is left empty.
 */
int asn_source_refresh(struct asn_table *, const char *path, const char *url,
    int force);

#endif
