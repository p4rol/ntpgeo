#ifndef NTPGEO_CLOUD_TABLE_H
#define NTPGEO_CLOUD_TABLE_H

#include <sys/types.h>
#include <sys/socket.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/*
 * Address kinds: the ranges cloud providers publish, iCloud Private Relay's
 * egress ranges and Tor's exits, from the file the ntpgeo-kinds helper
 * writes: prefix, provider, region. ("cloud" in the names here covers every
 * kind; it was the first.) Loaded once at startup and never changed, so
 * readers need no lock. Parsing is strict: any bad line rejects the file.
 * Lookups take the longest matching prefix.
 */
#define CLOUD_HEADER "# ntpgeo-kinds 1"
/* The file 3.41.0 and 3.42.0 wrote, read the same way. */
#define CLOUD_HEADER_OLD "# ntpgeo-clouds 1"
#define CLOUD_REGION_MAX 48

/* Counts for one provider or region: packets, mode-3 requests, addresses. */
struct cloud_stats {
	uint64_t packets, requests, sources;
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

/* A fixed list, so counts per provider are fixed arrays. */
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
	CLOUD_PROVIDERS
};
_Static_assert(CLOUD_PROVIDERS <= 32, "kinds: at most 32 slots");
#define CLOUD_REGION_ROWS ((CLOUD_PROVIDERS - 1) * CLOUD_REGION_TOP)

struct cloud_entry {
	uint8_t family; /* AF_INET or AF_INET6 */
	uint8_t length; /* prefix length */
	uint8_t provider; /* enum cloud_provider */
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
	size_t providers[CLOUD_PROVIDERS]; /* prefixes of each */
	/*
	 * Regions, ordered by provider then name, so a provider's regions are
	 * region_first[p] up to region_first[p + 1].
	 */
	struct cloud_region *regions;
	size_t region_count;
	size_t region_first[CLOUD_PROVIDERS + 1];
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
/* "AWS", "Google Cloud", ...; "" for none. */
const char *cloud_provider_name(int);
/* The file's key: "aws", "google", ... */
const char *cloud_provider_key(int);
/* What kind of address the provider's are: "cloud", "relay" or "tor". */
const char *cloud_provider_kind(int);

#endif
