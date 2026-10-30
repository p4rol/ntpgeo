#ifndef NTPGEO_OPTIONS_H
#define NTPGEO_OPTIONS_H

#include <net/if.h>

#include <limits.h>
#include <stdint.h>
#include <stdio.h>

/*
 * Command line: defaults, parsing, and the per-command rules about which
 * options apply. main() dispatches on the result; nothing else reads argv.
 */

#define DEFAULT_DB "/var/db/ntpgeo/ntpgeo.db"
/* DB-IP lite, kept current by ntpgeo-dbip; else MaxMind's old free file. */
#define DEFAULT_GEOIP "/var/db/ntpgeo-dbip/dbip-country-lite.mmdb"
#define FALLBACK_GEOIP "/var/db/GeoIP/GeoLite2-Country.mmdb"
#define DEFAULT_ASN_MODE "/var/db/ntpgeo/ip2asn-combined.tsv"
#define DEFAULT_ASN_URL "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
#define DEFAULT_PEERINGDB "/var/db/ntpgeo-peeringdb/networks.tsv"
#define DEFAULT_IFACE "pppoe0"
#define DEFAULT_UPDATE_INTERVAL 2
#define DEFAULT_BPF_BUFFER (16U * 1024U * 1024U)
#define OPTIONS_COUNTRY_LEN 3
#define OPTIONS_LIMIT_MAX 256

enum output_mode {
	OUTPUT_AUTO,
	OUTPUT_COMPACT,
	OUTPUT_FULL,
	OUTPUT_PLAIN
};

enum options_command {
	COMMAND_CAPTURE,
	COMMAND_LIVE,
	COMMAND_TOP,
	COMMAND_COUNTRIES,
	COMMAND_COUNTRY,
	COMMAND_RATE,
	COMMAND_STATUS,
	COMMAND_POPULATION,
	COMMAND_STATS
};

struct options {
	char db_path[PATH_MAX];
	char geoip_path[PATH_MAX];
	char asn_mode[PATH_MAX]; /* TSV path or "off" */
	char asn_url[PATH_MAX];
	char peeringdb_path[PATH_MAX]; /* PeeringDB names file or "off" */
	char iface_name[IFNAMSIZ];
	char capture_file[PATH_MAX]; /* -F; empty for a live interface */
	uint32_t bpf_buffer_size;
	int bpf_buffer_set; /* -b given: report the effective size */
	/* -M: memory for address records, bytes; 0 is half of memory */
	uint64_t memory_budget;
	int no_tracking; /* -N: count packets, keep no addresses */
	int geoip_set; /* -g given: no fallback to FALLBACK_GEOIP */
	enum output_mode output_mode;
	int update_interval;
	int verbose;
	int debug; /* -d: capture stays in the foreground */
	int asn_force_update;
	/* Reports */
	enum options_command command;
	int hours, limit;
	const char *stats_window; /* stats WINDOW */
	const char *country_code; /* country CODE */
	char population_country[OPTIONS_COUNTRY_LEN];
	int population_asn; /* -1: any */
	int population_family; /* 0, AF_INET or AF_INET6 */
	char population_session[33];
};

#define OPTIONS_INITIALIZER                             \
	{.db_path = DEFAULT_DB,                         \
	    .geoip_path = DEFAULT_GEOIP,                \
	    .asn_mode = DEFAULT_ASN_MODE,               \
	    .asn_url = DEFAULT_ASN_URL,                 \
	    .peeringdb_path = DEFAULT_PEERINGDB,        \
	    .iface_name = DEFAULT_IFACE,                \
	    .bpf_buffer_size = DEFAULT_BPF_BUFFER,      \
	    .output_mode = OUTPUT_AUTO,                 \
	    .update_interval = DEFAULT_UPDATE_INTERVAL, \
	    .hours = 24,                                \
	    .limit = 15,                                \
	    .population_asn = -1}

void options_init(struct options *);
void options_usage(FILE *);
/*
 * Parses argv[1] (the command) and its options. Returns 0 when main should
 * run options->command, or -1 when the outcome is already decided (bad
 * usage, -V): main then exits with *status.
 */
int options_parse(struct options *, int argc, char **argv, const char *version,
    int *status);

#endif
