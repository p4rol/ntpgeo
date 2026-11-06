#ifndef NTPGEO_PEERINGDB_H
#define NTPGEO_PEERINGDB_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/*
 * PeeringDB network names, types and scopes, from the file the
 * ntpgeo-peeringdb helper writes (docs/reference-data.md). Loaded once at
 * startup, before any thread starts, and never changed afterwards, so
 * readers need no lock. Parsing is strict: any bad line rejects the file.
 */

/* Version 2 adds each network's organization; version 1 is still read. */
#define PEERINGDB_HEADER "# ntpgeo-peeringdb 1"
#define PEERINGDB_HEADER_ORGS "# ntpgeo-peeringdb 2"
#define PEERINGDB_TEXT_MAX 100 /* name and aka, printable ASCII */

enum peeringdb_type {
	PEERINGDB_TYPE_NONE,
	PEERINGDB_TYPE_NSP,
	PEERINGDB_TYPE_CONTENT,
	PEERINGDB_TYPE_ISP,
	PEERINGDB_TYPE_ENTERPRISE,
	PEERINGDB_TYPE_EDUCATION,
	PEERINGDB_TYPE_NONPROFIT,
	PEERINGDB_TYPE_ROUTE_SERVER,
	PEERINGDB_TYPE_SERVICES,
	PEERINGDB_TYPE_COLLECTOR,
	PEERINGDB_TYPE_GOVERNMENT,
	PEERINGDB_TYPE_OTHER,
	PEERINGDB_TYPES,
	/* For network-type totals: a network PeeringDB does not list. */
	PEERINGDB_TYPE_UNLISTED = PEERINGDB_TYPES,
	PEERINGDB_TYPE_ROWS
};

enum peeringdb_scope {
	PEERINGDB_SCOPE_NONE,
	PEERINGDB_SCOPE_UNDISCLOSED,
	PEERINGDB_SCOPE_REGIONAL,
	PEERINGDB_SCOPE_NORTH_AMERICA,
	PEERINGDB_SCOPE_ASIA_PACIFIC,
	PEERINGDB_SCOPE_EUROPE,
	PEERINGDB_SCOPE_SOUTH_AMERICA,
	PEERINGDB_SCOPE_AFRICA,
	PEERINGDB_SCOPE_AUSTRALIA,
	PEERINGDB_SCOPE_MIDDLE_EAST,
	PEERINGDB_SCOPE_GLOBAL,
	PEERINGDB_SCOPE_OTHER,
	PEERINGDB_SCOPES
};

/* name and aka are offsets into the table's text pool. */
struct peeringdb_entry {
	uint32_t asn, id;
	uint32_t name, aka;
	uint32_t org; /* the organization's PeeringDB id, or 0 */
	uint32_t org_name;
	uint8_t type, scope;
};

struct peeringdb_table {
	struct peeringdb_entry *entries;
	size_t count, capacity;
	char *pool;
	size_t pool_used, pool_capacity;
	char fetched[11]; /* YYYY-MM-DD from the file, or "" */
	char changed[16]; /* "2.1%" since the helper's previous file, or "" */
	int columns; /* 6, or 8 with the organizations */
};

/*
 * 0, or -1 with a message naming the line; the table is empty after an error.
 */
int peeringdb_parse(struct peeringdb_table *, FILE *, char *error, size_t size);
int peeringdb_load(struct peeringdb_table *, const char *path, char *error,
    size_t size);
void peeringdb_clear(struct peeringdb_table *);
const struct peeringdb_entry *peeringdb_find(const struct peeringdb_table *,
    uint32_t asn);
const char *peeringdb_name(const struct peeringdb_table *,
    const struct peeringdb_entry *);
const char *peeringdb_aka(const struct peeringdb_table *,
    const struct peeringdb_entry *);
/* The organization's name, or "" when the file has none for it. */
const char *peeringdb_org_name(const struct peeringdb_table *,
    const struct peeringdb_entry *);
const char *peeringdb_type_name(int type);
/*
 * Network types (3.60.0): a network's declared type, PEERINGDB_TYPE_UNLISTED
 * when the table does not list it; and each type's label for the totals
 * ("not given", "not in PeeringDB").
 */
int peeringdb_type_of(const struct peeringdb_table *, uint32_t asn);
const char *peeringdb_type_label(int type);
const char *peeringdb_scope_name(int scope);

#endif
