#include <sys/socket.h>

#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <stdlib.h>
#include <string.h>

#include "options.h"

void
options_init(struct options *o)
{
	*o = (struct options)OPTIONS_INITIALIZER;
}

void
options_usage(FILE *f)
{
	fprintf(f,
	    "Usage:\n"
	    "  ntpgeo capture [-v] [-i interface [-b size] | -F file] [-d "
	    "database] [-g geoip]\n"
	    "                 [-a tsv|off] [-U] [-u url] [-p tsv|off]\n"
	    "  ntpgeo live [-v] [-i interface [-b size] | -F file] [-o mode] "
	    "[-r seconds]\n"
	    "              [-d database] [-g geoip] [-a tsv|off] [-U] [-u "
	    "url]\n"
	    "              [-p tsv|off]\n"
	    "  ntpgeo top [-s hours] [-n count] [-d database]\n"
	    "  ntpgeo countries [-s hours] [-d database]\n"
	    "  ntpgeo country CODE [-s hours] [-d database]\n"
	    "  ntpgeo rate [-s hours] [-d database]\n"
	    "  ntpgeo stats WINDOW [-c country] [-A asn] [-f 4|6] [-d "
	    "database]\n"
	    "    WINDOW: 5m, 1h, 6h, 24h, 72h or 7d\n"
	    "  ntpgeo population [-s hours] [-c country] [-A asn] [-f 4|6] [-R "
	    "session-id]\n"
	    "                    [-n count] [-d database]\n"
	    "  ntpgeo status [-d database]\n"
	    "  ntpgeo -V\n"
	    "\n"
	    "Options:\n"
	    "  -i IFACE   capture interface (default: %s)\n"
	    "  -F FILE    read packets from a pcap file instead of an "
	    "interface\n"
	    "  -b SIZE    capture buffer size, bytes or K/M/G (default: 16M)\n"
	    "  -o MODE    live layout: auto, compact, full or plain (default: "
	    "auto)\n"
	    "  -r SECONDS live display refresh interval (default: 2)\n"
	    "  -d FILE    SQLite database (default: %s)\n"
	    "  -g FILE    MaxMind GeoLite2 Country database (default: %s)\n"
	    "  -a PATH    IPtoASN TSV file, or off (default: %s)\n"
	    "  -U         download the IPtoASN file now (default path only)\n"
	    "  -u URL     IPtoASN download URL (default: %s)\n"
	    "  -p PATH    PeeringDB names file, or off (default: %s)\n"
	    "  -s HOURS   report period: 1, 6, 12, 24, 48 or 72\n"
	    "  -n COUNT   rows to show: countries for top, addresses for "
	    "population (default: 15)\n"
	    "  -c CODE    country filter for stats and population\n"
	    "  -A ASN     network filter for stats and population\n"
	    "  -f 4|6     address family filter for stats and population\n"
	    "  -R ID      population: one capture session (32 lowercase hex "
	    "digits)\n"
	    "  -v         verbose\n"
	    "  -V         print the version and exit\n",
	    DEFAULT_IFACE, DEFAULT_DB, DEFAULT_GEOIP, DEFAULT_ASN_MODE,
	    DEFAULT_ASN_URL, DEFAULT_PEERINGDB);
}

static int
parse_positive(const char *s, int *value, const char *what)
{
	const char *errstr;
	long long n;

	if (s == NULL || *s == '\0' || s[0] == '-')
		goto invalid;
	n = strtonum(s, 1, INT_MAX, &errstr);
	if (errstr != NULL)
		goto invalid;
	*value = (int)n;
	return 0;
invalid:
	fprintf(stderr, "ntpgeo: invalid %s: %s\n", what, s ? s : "(null)");
	return -1;
}

static int
validate_path(const char *path, const char *what)
{
	if (path == NULL || *path == '\0') {
		fprintf(stderr, "ntpgeo: %s path must not be empty\n", what);
		return -1;
	}
	if (strlen(path) >= PATH_MAX) {
		fprintf(stderr, "ntpgeo: %s path too long\n", what);
		return -1;
	}
	return 0;
}

static int
parse_bpf_size(const char *s, uint32_t *size)
{
	char number[32];
	const char *errstr;
	long long value, multiplier = 1;
	size_t length;
	if (s == NULL || *s == '\0' || s[0] == '-')
		goto invalid;
	/* A single K, M or G suffix multiplies the number before it. */
	length = strlen(s);
	if (length >= sizeof(number))
		goto invalid;
	memcpy(number, s, length + 1);
	switch (tolower((unsigned char)number[length - 1])) {
	case 'k':
		multiplier = 1024LL;
		break;
	case 'm':
		multiplier = 1024LL * 1024LL;
		break;
	case 'g':
		multiplier = 1024LL * 1024LL * 1024LL;
		break;
	default:
		break;
	}
	if (multiplier != 1)
		number[length - 1] = '\0';
	value = strtonum(number, 1, INT_MAX / multiplier, &errstr);
	if (errstr != NULL)
		goto invalid;
	*size = (uint32_t)(value * multiplier);
	return 0;
invalid:
	fprintf(stderr,
	    "ntpgeo: invalid BPF buffer size: %s (use bytes or K/M/G)\n",
	    s ? s : "(null)");
	return -1;
}

static int
parse_output_mode(const char *s, enum output_mode *mode)
{
	if (s == NULL)
		return -1;
	if (strcmp(s, "auto") == 0)
		*mode = OUTPUT_AUTO;
	else if (strcmp(s, "compact") == 0)
		*mode = OUTPUT_COMPACT;
	else if (strcmp(s, "full") == 0)
		*mode = OUTPUT_FULL;
	else if (strcmp(s, "plain") == 0)
		*mode = OUTPUT_PLAIN;
	else {
		fprintf(stderr,
		    "ntpgeo: output mode must be auto, compact, full, or "
		    "plain\n");
		return -1;
	}
	return 0;
}

/* Which options were given, for the per-command rules below. */
struct seen {
	int iface, refresh, geoip, bpf, output, asn, asn_update, peeringdb;
};

#define USAGE_FAIL()                   \
	do {                           \
		options_usage(stderr); \
		*status = 1;           \
		return -1;             \
	} while (0)
#define FAIL()               \
	do {                 \
		*status = 1; \
		return -1;   \
	} while (0)

static int
parse_flags(struct options *o, struct seen *seen, int argc, char **argv,
    const char *version, int *status)
{
	int ch;

	while ((ch = getopt(argc, argv,
		    "i:r:d:g:a:u:p:b:o:F:Us:n:c:A:f:R:vV")) != -1) {
		switch (ch) {
		case 'i':
			seen->iface = 1;
			if (optarg == NULL || *optarg == '\0' ||
			    strlcpy(o->iface_name, optarg,
				sizeof(o->iface_name)) >=
				sizeof(o->iface_name)) {
				fprintf(stderr,
				    "ntpgeo: interface name too long\n");
				FAIL();
			}
			break;
		case 'r':
			seen->refresh = 1;
			if (parse_positive(optarg, &o->update_interval,
				"refresh interval") == -1) {
				fprintf(stderr,
				    "ntpgeo: refresh interval must be >= 1 "
				    "second\n");
				FAIL();
			}
			break;
		case 'd':
			if (validate_path(optarg, "database") == -1 ||
			    strlcpy(o->db_path, optarg, sizeof(o->db_path)) >=
				sizeof(o->db_path)) {
				fprintf(stderr,
				    "ntpgeo: database path too long\n");
				FAIL();
			}
			break;
		case 'g':
			seen->geoip = 1;
			if (validate_path(optarg, "GeoIP") == -1 ||
			    strlcpy(o->geoip_path, optarg,
				sizeof(o->geoip_path)) >=
				sizeof(o->geoip_path)) {
				fprintf(stderr,
				    "ntpgeo: GeoIP path too long\n");
				FAIL();
			}
			break;
		case 'b':
			seen->bpf = 1;
			o->bpf_buffer_set = 1;
			if (parse_bpf_size(optarg, &o->bpf_buffer_size) == -1)
				FAIL();
			break;
		case 'o':
			seen->output = 1;
			if (parse_output_mode(optarg, &o->output_mode) == -1)
				FAIL();
			break;
		case 'a':
			seen->asn = 1;
			if (validate_path(optarg, "ASN database") == -1 ||
			    (optarg != NULL && strcmp(optarg, "off") != 0 &&
				strlcpy(o->asn_mode, optarg,
				    sizeof(o->asn_mode)) >=
				    sizeof(o->asn_mode))) {
				fprintf(stderr,
				    "ntpgeo: ASN mode must be a TSV path or "
				    "off\n");
				FAIL();
			}
			if (strcmp(optarg, "off") == 0)
				strlcpy(o->asn_mode, optarg,
				    sizeof(o->asn_mode));
			break;
		case 'p':
			seen->peeringdb = 1;
			if (validate_path(optarg, "PeeringDB names file") ==
				-1 ||
			    strlcpy(o->peeringdb_path, optarg,
				sizeof(o->peeringdb_path)) >=
				sizeof(o->peeringdb_path)) {
				fprintf(stderr,
				    "ntpgeo: PeeringDB names must be a file "
				    "path or off\n");
				FAIL();
			}
			break;
		case 'F':
			if (validate_path(optarg, "capture file") == -1 ||
			    strlcpy(o->capture_file, optarg,
				sizeof(o->capture_file)) >=
				sizeof(o->capture_file)) {
				fprintf(stderr,
				    "ntpgeo: capture file path too long\n");
				FAIL();
			}
			break;
		case 'U':
			o->asn_force_update = 1;
			seen->asn_update = 1;
			break;
		case 'u':
			seen->asn_update = 1;
			if (*optarg == '\0' ||
			    strlen(optarg) >= sizeof(o->asn_url)) {
				fprintf(stderr,
				    "ntpgeo: invalid ASN update URL\n");
				FAIL();
			}
			if (strncmp(optarg, "https://", 8) != 0) {
				fprintf(stderr,
				    "ntpgeo: the ASN update URL must start "
				    "with https://\n");
				FAIL();
			}
			strlcpy(o->asn_url, optarg, sizeof(o->asn_url));
			break;
		case 's':
			if (parse_positive(optarg, &o->hours, "hours") == -1)
				FAIL();
			if (o->hours != 1 && o->hours != 6 && o->hours != 12 &&
			    o->hours != 24 && o->hours != 48 &&
			    o->hours != 72) {
				fprintf(stderr,
				    "ntpgeo: hours must be one of: "
				    "1, 6, 12, 24, 48, 72\n");
				FAIL();
			}
			break;
		case 'n':
			if (parse_positive(optarg, &o->limit,
				"country count") == -1)
				FAIL();
			if (o->limit > OPTIONS_LIMIT_MAX)
				o->limit = OPTIONS_LIMIT_MAX;
			break;
		case 'c':
			if (validate_path(optarg, "country") == -1 ||
			    strlen(optarg) >= OPTIONS_COUNTRY_LEN)
				FAIL();
			strlcpy(o->population_country, optarg,
			    sizeof(o->population_country));
			break;
		case 'A':
			if (parse_positive(optarg, &o->population_asn, "ASN") ==
			    -1)
				FAIL();
			break;
		case 'f':
			if (strcmp(optarg, "4") == 0)
				o->population_family = AF_INET;
			else if (strcmp(optarg, "6") == 0)
				o->population_family = AF_INET6;
			else {
				fprintf(stderr,
				    "ntpgeo: family must be 4 or 6\n");
				FAIL();
			}
			break;
		case 'R':
			if (strlen(optarg) != 32 ||
			    strspn(optarg, "0123456789abcdef") != 32) {
				fprintf(stderr,
				    "ntpgeo: -R requires 32 lowercase hex "
				    "session ID\n");
				FAIL();
			}
			strlcpy(o->population_session, optarg,
			    sizeof(o->population_session));
			break;
		case 'v':
			o->verbose = 1;
			break;
		case 'V':
			printf("ntpgeo %s\n", version);
			*status = 0;
			return -1;
		default:
			USAGE_FAIL();
		}
	}
	return 0;
}

int
options_parse(struct options *o, int argc, char **argv, const char *version,
    int *status)
{
	int population;
	struct seen seen = {0};
	const char *cmd = argv[1];

	optind = 2;
	/*
	 * A leading positional argument may come before the options, as the
	 * synopsis shows: "stats 24h -A 4134", "country DE -s 24".
	 */
	if (strcmp(cmd, "stats") == 0 && argc > 2 && argv[2][0] != '-') {
		o->stats_window = argv[2];
		optind = 3;
	}
	if (strcmp(cmd, "country") == 0 && argc > 2 && argv[2][0] != '-') {
		o->country_code = argv[2];
		optind = 3;
	}
	if (parse_flags(o, &seen, argc, argv, version, status) == -1)
		return -1;

	if (o->population_session[0] && strcmp(cmd, "population") != 0) {
		fprintf(stderr, "ntpgeo: -R applies only to population\n");
		FAIL();
	}
	if (strcmp(cmd, "capture") == 0 || strcmp(cmd, "live") == 0) {
		if (strcmp(cmd, "capture") == 0 && seen.output) {
			fprintf(stderr, "ntpgeo: -o applies only to live\n");
			FAIL();
		}
		if (o->capture_file[0] && (seen.iface || seen.bpf)) {
			fprintf(stderr,
			    "ntpgeo: -F reads a capture file; it cannot be "
			    "combined with -i or -b\n");
			FAIL();
		}
		if (optind != argc)
			USAGE_FAIL();
		o->command =
		    strcmp(cmd, "live") == 0 ? COMMAND_LIVE : COMMAND_CAPTURE;
		return 0;
	}
	if (o->capture_file[0]) {
		fprintf(stderr,
		    "ntpgeo: -F applies only to capture and live\n");
		FAIL();
	}
	if (seen.asn || seen.asn_update || seen.peeringdb) {
		fprintf(stderr,
		    "ntpgeo: -a, -p, -U and -u apply only to capture and "
		    "live\n");
		FAIL();
	}
	population = strcmp(cmd, "population") == 0;
	if (!population && strcmp(cmd, "stats") != 0 &&
	    (o->population_country[0] || o->population_asn >= 0 ||
		o->population_family)) {
		fprintf(stderr,
		    "ntpgeo: -c, -A and -f apply only to stats and "
		    "population\n");
		FAIL();
	}
	if (population) {
		if (optind != argc)
			USAGE_FAIL();
		o->command = COMMAND_POPULATION;
		return 0;
	}
	if (strcmp(cmd, "stats") == 0) {
		if (!o->stats_window && optind < argc)
			o->stats_window = argv[optind++];
		if (!o->stats_window || optind != argc || seen.iface ||
		    seen.refresh || seen.geoip || seen.bpf || seen.output)
			USAGE_FAIL();
		o->command = COMMAND_STATS;
		return 0;
	}
	if (seen.bpf || seen.output) {
		fprintf(stderr,
		    "ntpgeo: -b and -o apply only to capture and live\n");
		FAIL();
	}
	if (strcmp(cmd, "top") == 0) {
		if (optind != argc)
			USAGE_FAIL();
		o->command = COMMAND_TOP;
		return 0;
	}
	if (strcmp(cmd, "countries") == 0) {
		if (optind != argc)
			USAGE_FAIL();
		o->command = COMMAND_COUNTRIES;
		return 0;
	}
	if (strcmp(cmd, "country") == 0) {
		if (!o->country_code && optind < argc)
			o->country_code = argv[optind++];
		if (!o->country_code) {
			fprintf(stderr, "ntpgeo: country requires a code\n");
			FAIL();
		}
		if (optind != argc)
			USAGE_FAIL();
		o->command = COMMAND_COUNTRY;
		return 0;
	}
	if (strcmp(cmd, "rate") == 0) {
		if (optind != argc || seen.iface || seen.refresh || seen.asn ||
		    seen.asn_update)
			USAGE_FAIL();
		if (seen.geoip) {
			fprintf(stderr,
			    "ntpgeo: rate does not accept -g; "
			    "use -s HOURS\\n");
			FAIL();
		}
		o->command = COMMAND_RATE;
		return 0;
	}
	if (strcmp(cmd, "status") == 0) {
		if (optind != argc)
			USAGE_FAIL();
		o->command = COMMAND_STATUS;
		return 0;
	}
	USAGE_FAIL();
}
