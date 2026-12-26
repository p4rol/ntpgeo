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
#ifndef NTPGEO_CLOUD_TABLE_H
#define NTPGEO_CLOUD_TABLE_H

#include <sys/types.h>
#include <sys/socket.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/*
 * Address kinds: the ranges clouds, CDNs, relays, crawlers and others
 * publish, from the file the ntpgeo-kinds helper writes: prefix, kind,
 * region. ("cloud" and "provider" in the names here mean a kind; clouds
 * were the first.) Version 2 files (3.63.0) declare their kinds in "# kind"
 * lines, key, name, category and an optional credit, so the helper can add
 * kinds without a new ntpgeo; version 1 files use the 23 built in. Loaded
 * once at startup and never changed. Parsing is strict: any bad line
 * rejects the file. Lookups take the longest matching prefix.
 */
#define CLOUD_HEADER_V2 "# ntpgeo-kinds 2"
#define CLOUD_HEADER "# ntpgeo-kinds 1"
/* The file 3.41.0 and 3.42.0 wrote, read the same way. */
#define CLOUD_HEADER_OLD "# ntpgeo-clouds 1"
#define CLOUD_REGION_MAX 48
/* Kinds are numbered 1 to CLOUD_KINDS_MAX - 1; 0 is none. */
#define CLOUD_KINDS_MAX 256
#define CLOUD_KEY_MAX 24
#define CLOUD_NAME_MAX 32
#define CLOUD_CATEGORY_MAX 12
#define CLOUD_CREDIT_MAX 160

/* Counts for one provider or region: packets, mode-3 requests, addresses. */
struct cloud_stats {
	uint64_t packets, requests, sources;
	/* A kind's requests in the last 24 hours, when copied; else 0. */
	uint64_t day_requests;
};

/* A provider's packets and addresses located in one country. */
struct cloud_country_stats {
	uint64_t packets, sources;
};

/*
 * A region in the analysis snapshot: named, so the display needs no copy
 * of the table. Each provider's busiest CLOUD_REGION_TOP regions at most.
 */
#define CLOUD_REGION_TOP 64
struct cloud_region_row {
	uint8_t provider;
	char name[CLOUD_REGION_MAX + 1];
	struct cloud_stats stats;
};

/* The kinds a version 1 file has, in its numbering. */
enum cloud_provider {
	CLOUD_NONE,
	CLOUD_AWS,
	CLOUD_GOOGLE,
	CLOUD_AZURE,
	CLOUD_ORACLE,
	CLOUD_CLOUDFLARE,
	CLOUD_DIGITALOCEAN,
	CLOUD_LINODE,
	CLOUD_RELAY,
	CLOUD_TOR,
	CLOUD_VULTR,
	CLOUD_FASTLY,
	CLOUD_STARLINK,
	CLOUD_GOOGLEBOT,
	CLOUD_BINGBOT,
	CLOUD_GPTBOT,
	CLOUD_DROP, /* Spamhaus DROP: hijacked and criminal netblocks */
	/* By AS number (3.62.0): */
	CLOUD_CENSYS, /* internet-wide scanners */
	CLOUD_HETZNER,
	CLOUD_OVH,
	CLOUD_CONTABO,
	CLOUD_ALIBABA,
	CLOUD_TENCENT,
	CLOUD_HUAWEI,
	CLOUD_BUILTIN_KINDS
};

/* A declared kind: offsets into the table's pool. */
struct cloud_kind {
	uint32_t key, name, category, credit;
};

struct cloud_entry {
	uint8_t family; /* AF_INET or AF_INET6 */
	uint8_t length; /* prefix length */
	uint8_t provider; /* the kind, 1 to kind_count */
	uint8_t address[16]; /* the network, host bits zero */
	uint32_t region; /* offset into the table's pool */
	uint32_t region_id; /* index into the table's regions */
};

/*
 * A boundary of the flattened prefixes: from this address up to the next
 * boundary, the longest prefix holding an address is entries[owner].
 */
struct cloud_bound {
	uint8_t address[16];
	uint32_t owner; /* or CLOUD_NO_OWNER */
};
#define CLOUD_NO_OWNER UINT32_MAX

/* A provider's region, numbered at load: counts are kept per region. */
struct cloud_region {
	uint8_t provider;
	uint32_t name; /* offset into the pool */
};

struct cloud_table {
	struct cloud_entry *entries; /* by family, length, address */
	size_t count, capacity;
	char *pool;
	size_t pool_used, pool_capacity;
	/* The prefixes flattened, [0] IPv4 and [1] IPv6: one search each. */
	struct cloud_bound *bounds[2];
	size_t bound_count[2];
	/* The kinds, 1 to kind_count, and each one's prefixes. */
	struct cloud_kind kinds[CLOUD_KINDS_MAX];
	size_t kind_count;
	size_t providers[CLOUD_KINDS_MAX];
	/* The kinds' numbers by key, for the entry lines. */
	uint8_t key_order[CLOUD_KINDS_MAX];
	/*
	 * Regions, ordered by provider then name, so a provider's regions are
	 * region_first[p] up to region_first[p + 1].
	 */
	struct cloud_region *regions;
	size_t region_count;
	size_t region_first[CLOUD_KINDS_MAX + 1];
	char fetched[11]; /* YYYY-MM-DD from the file, or "" */
	char changed[16]; /* "2.1%" since the helper's previous file, or "" */
};

/* 0, or -1 with a message naming the line; the table is empty then. */
int cloud_table_parse(struct cloud_table *, FILE *, char *error, size_t size);
int cloud_table_load(struct cloud_table *, const char *path, char *error,
    size_t size);
void cloud_table_clear(struct cloud_table *);
/* The longest prefix holding the address, or NULL. */
const struct cloud_entry *cloud_table_lookup(const struct cloud_table *,
    const struct sockaddr *);
const char *cloud_table_region(const struct cloud_table *,
    const struct cloud_entry *);
const char *cloud_table_region_name(const struct cloud_table *,
    size_t region_id);
/*
 * The number of kind slots, kind_count + 1 (0 is none): the length of
 * every per-kind array; 0 without a table.
 */
size_t cloud_kind_slots(const struct cloud_table *);
/* A kind's key ("aws"), name ("AWS"), category ("cloud") and credit. */
const char *cloud_kind_key(const struct cloud_table *, int);
const char *cloud_kind_name(const struct cloud_table *, int);
const char *cloud_kind_category(const struct cloud_table *, int);
const char *cloud_kind_credit(const struct cloud_table *, int);
/* The kind with this key, or 0. */
int cloud_table_find_kind(const struct cloud_table *, const char *key);
/*
 * Adds a kind, checked as a declaration line is, to a table without
 * prefixes (ntpgeoctl live: the capture's kinds, from its view), counting
 * prefixes for it. 0, or -1.
 */
int cloud_table_declare(struct cloud_table *, const char *key,
    const char *name, const char *category, const char *credit,
    size_t prefixes);

#endif
