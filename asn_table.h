#ifndef NTPGEO_ASN_TABLE_H
#define NTPGEO_ASN_TABLE_H

#include <sys/types.h>
#include <sys/socket.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifndef CODELEN
#define CODELEN 3
#endif
#ifndef ASN_ORG_LEN
#define ASN_ORG_LEN 128
#endif

struct asn_range {
	int family;
	unsigned char start[16];
	unsigned char end[16];
	uint32_t asn;
	char country[CODELEN];
	char org[ASN_ORG_LEN];
};

/*
 * Sorted IP-to-ASN ranges parsed from an ip2asn-style TSV file. The file is
 * untrusted input: every row is validated and malformed rows are counted.
 */
struct asn_table {
	struct asn_range *ranges;
	size_t count, capacity;
	uint64_t malformed, unrouted;
	/* From ntpgeo-networks' "# fetched" line, or "". */
	char fetched[11], changed[16];
};

enum {
	ASN_TABLE_OK = 0,
	ASN_TABLE_NO_MEMORY = -1,
	ASN_TABLE_EMPTY = -2
};

/*
 * Replaces the table's contents with the valid rows of f, sorted for lookup.
 * Returns ASN_TABLE_OK, ASN_TABLE_NO_MEMORY, or ASN_TABLE_EMPTY when no row
 * is valid; on failure the table is left empty.
 */
int asn_table_parse(struct asn_table *, FILE *f);
void asn_table_clear(struct asn_table *);
const struct asn_range *asn_table_lookup(const struct asn_table *,
    const struct sockaddr *);
int asn_range_cmp(const void *, const void *);

#endif
