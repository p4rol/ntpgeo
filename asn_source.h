#ifndef NTPGEO_ASN_SOURCE_H
#define NTPGEO_ASN_SOURCE_H

#include "asn_table.h"

/*
 * The IPtoASN table on disk: loading it. The ntpgeo-networks helper keeps
 * the file current (since 3.52.0 ntpgeo downloads nothing itself).
 */

/* Loads path into t; report prints the range counts. */
int asn_source_load(struct asn_table *, const char *path, int report);

#endif
