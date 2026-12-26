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
#define DEFAULT_ASN_MODE "/var/db/ntpgeo-networks/ip2asn-combined.tsv"
/* Where ntpgeo itself kept the file before 3.52.0; read until replaced. */
#define OLD_ASN_MODE "/var/db/ntpgeo/ip2asn-combined.tsv"
#define DEFAULT_ASN_URL "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
#define DEFAULT_PEERINGDB "/var/db/ntpgeo-peeringdb/networks.tsv"
#define DEFAULT_CLOUDS "/var/db/ntpgeo-kinds/kinds.tsv"
#define DEFAULT_REGISTRY "/var/db/ntpgeo-registry/registry.tsv"
#define DEFAULT_CONF "/etc/ntpgeo.conf"
/* ntpgeoctl's socket, made by capture and live when run as root. */
#define DEFAULT_CONTROL "/var/run/ntpgeo.sock"
#define DEFAULT_UPDATE_INTERVAL 2
#define DEFAULT_BPF_BUFFER (16U * 1024U * 1024U)
#define OPTIONS_COUNTRY_LEN 3
#define OPTIONS_LIMIT_MAX 256
/* Below 16M the address budget would not hold one busy minute. */
#define OPTIONS_MEMORY_MIN (16LL * 1024 * 1024)
/* Retention: a day (the reports' default window) to 400 days. */
#define OPTIONS_RETENTION_MIN (24 * 60)
#define OPTIONS_RETENTION_MAX (400 * 24 * 60)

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
	COMMAND_STATS,
	COMMAND_VACUUM,
	COMMAND_CLOUDS
};

struct options {
	char db_path[PATH_MAX];
	char geoip_path[PATH_MAX];
	char asn_mode[PATH_MAX]; /* TSV path or "off" */
	char asn_url[PATH_MAX];
	char peeringdb_path[PATH_MAX]; /* PeeringDB names file or "off" */
	char cloud_path[PATH_MAX]; /* address kinds file or "off" */
	char registry_path[PATH_MAX]; /* registration file or "off" */
	char iface_name[IFNAMSIZ];
	char capture_file[PATH_MAX]; /* -F; empty for a live interface */
	uint32_t bpf_buffer_size;
	int bpf_buffer_set; /* -b given: report the effective size */
	/* -M: memory for address records, bytes; 0 is half of memory */
	uint64_t memory_budget;
	int no_tracking; /* -N: count packets, keep no addresses */
	int geoip_set; /* -g given: no fallback to FALLBACK_GEOIP */
	/* -K: minutes of history kept; 0 is HISTORY_RETENTION_MINUTES */
	unsigned int retention_minutes;
	/* -S: the control socket; empty is CONTROL_SOCKET when root */
	char control_path[PATH_MAX];
	char conf_path[PATH_MAX]; /* -f; empty is DEFAULT_CONF */
	int conf_check; /* -n: check the configuration and exit */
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
	/* stats: -c, -A, -4 and -6 */
	char filter_country[OPTIONS_COUNTRY_LEN];
	int filter_asn; /* -1: any */
	int filter_family; /* 0, AF_INET or AF_INET6 */
};

#define OPTIONS_INITIALIZER                             \
	{.db_path = DEFAULT_DB,                         \
	    .geoip_path = DEFAULT_GEOIP,                \
	    .asn_mode = DEFAULT_ASN_MODE,               \
	    .asn_url = DEFAULT_ASN_URL,                 \
	    .peeringdb_path = DEFAULT_PEERINGDB,        \
	    .cloud_path = DEFAULT_CLOUDS,               \
	    .registry_path = DEFAULT_REGISTRY,          \
	    .bpf_buffer_size = DEFAULT_BPF_BUFFER,      \
	    .output_mode = OUTPUT_AUTO,                 \
	    .update_interval = DEFAULT_UPDATE_INTERVAL, \
	    .hours = 24,                                \
	    .limit = 15,                                \
	    .filter_asn = -1}

void options_init(struct options *);
void options_usage(FILE *);
/*
 * Parses argv[1] (the command) and its options. Returns 0 when main should
 * run options->command, or -1 when the outcome is already decided (bad
 * usage, -V): main then exits with *status.
 */
int options_parse(struct options *, int argc, char **argv, const char *version,
    int *status);
/* Bytes, or a number with one K, M or G suffix, from 1 to max: 0 or -1. */
int options_size(const char *, long long max, long long *);
/* number days ('d') or hours ('h') as minutes, within range: 0 or -1. */
int options_retention(long long number, int unit, unsigned int *minutes);

/*
 * parse.y: reads a configuration file into the options. A missing file is
 * not an error unless must_exist. Errors are logged as file:line; -1 after
 * the whole file is read if there were any.
 */
int parse_config(const char *path, int must_exist, struct options *);

#endif
