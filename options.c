#include <sys/socket.h>

#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <stdlib.h>
#include <string.h>

#include "options.h"
#include "log.h"

void
options_init(struct options *o)
{
	*o = (struct options)OPTIONS_INITIALIZER;
}

void
options_usage(FILE *f)
{
	const char *p = getprogname();

	fprintf(f, "Usage:\n");
	fprintf(f,
	    "  %s capture [-dv] [-i interface [-b size] | -F file] "
	    "[-M size] [-N]\n"
	    "                 [-D database] [-g geoip] [-a tsv|off] [-U] "
	    "[-u url]\n"
	    "                 [-p tsv|off]\n",
	    p);
	fprintf(f,
	    "  %s live [-v] [-i interface [-b size] | -F file] [-M size] "
	    "[-N] [-o mode]\n"
	    "              [-r seconds] [-D database] [-g geoip] "
	    "[-a tsv|off] [-U]\n"
	    "              [-u url] [-p tsv|off]\n",
	    p);
	fprintf(f, "  %s top [-s hours] [-n count] [-D database]\n", p);
	fprintf(f, "  %s countries [-s hours] [-D database]\n", p);
	fprintf(f, "  %s country CODE [-s hours] [-D database]\n", p);
	fprintf(f, "  %s rate [-s hours] [-D database]\n", p);
	fprintf(f,
	    "  %s stats WINDOW [-c country] [-A asn] [-f 4|6] "
	    "[-D database]\n"
	    "    WINDOW: 5m, 1h, 6h, 24h, 72h or 7d\n",
	    p);
	fprintf(f,
	    "  %s population [-s hours] [-c country] [-A asn] [-f 4|6]\n"
	    "                    [-R session-id] [-n count] [-D database]\n",
	    p);
	fprintf(f, "  %s status [-D database]\n", p);
	fprintf(f, "  %s -V\n", p);
	fprintf(f,
	    "\n"
	    "Options:\n"
	    "  -d         capture: stay in the foreground and log to standard "
	    "error\n"
	    "  -i IFACE   capture interface (default: %s)\n"
	    "  -F FILE    read packets from a pcap file instead of an "
	    "interface\n"
	    "  -b SIZE    capture buffer size, bytes or K/M/G (default: 16M)\n"
	    "  -M SIZE    memory for address records, K/M/G (default: half "
	    "of RAM)\n"
	    "  -N         count packets but keep no individual addresses\n"
	    "  -o MODE    live layout: auto, compact, full or plain (default: "
	    "auto)\n"
	    "  -r SECONDS live display refresh interval (default: 2)\n"
	    "  -D FILE    SQLite database (default: %s)\n"
	    "  -g FILE    country database, MaxMind DB format (default: %s)\n"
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
	log_warnx("invalid %s: %s", what, s ? s : "(null)");
	return -1;
}

static int
validate_path(const char *path, const char *what)
{
	if (path == NULL || *path == '\0') {
		log_warnx("%s path must not be empty", what);
		return -1;
	}
	if (strlen(path) >= PATH_MAX) {
		log_warnx("%s path too long", what);
		return -1;
	}
	return 0;
}

/* Bytes, or a number with one K, M or G suffix, from 1 to max bytes. */
static int
parse_size(const char *s, long long max, long long *size)
{
	char number[32];
	const char *errstr;
	long long value, multiplier = 1;
	size_t length;
	if (s == NULL || *s == '\0' || s[0] == '-')
		return -1;
	/* A single K, M or G suffix multiplies the number before it. */
	length = strlen(s);
	if (length >= sizeof(number))
		return -1;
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
	value = strtonum(number, 1, max / multiplier, &errstr);
	if (errstr != NULL)
		return -1;
	*size = value * multiplier;
	return 0;
}

static int
parse_bpf_size(const char *s, uint32_t *size)
{
	long long value;

	if (parse_size(s, INT_MAX, &value) == -1) {
		log_warnx("invalid BPF buffer size: %s (use bytes or K/M/G)",
		    s ? s : "(null)");
		return -1;
	}
	*size = (uint32_t)value;
	return 0;
}

/* At least 16M: below that the budget would not hold one busy minute. */
static int
parse_memory_size(const char *s, uint64_t *size)
{
	long long value;

	if (parse_size(s, LLONG_MAX, &value) == -1 ||
	    value < 16LL * 1024 * 1024) {
		log_warnx("invalid address memory: %s (use 16M or more, with "
			  "K/M/G)",
		    s ? s : "(null)");
		return -1;
	}
	*size = (uint64_t)value;
	return 0;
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
		log_warnx("output mode must be auto, compact, full, or "
			  "plain");
		return -1;
	}
	return 0;
}

/* Which options were given, for the per-command rules below. */
struct seen {
	int iface, refresh, geoip, bpf, output, asn, asn_update, peeringdb,
	    debug, memory, tracking;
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
		    "i:r:dD:g:a:u:p:b:M:No:F:Us:n:c:A:f:R:vV")) != -1) {
		switch (ch) {
		case 'i':
			seen->iface = 1;
			if (optarg == NULL || *optarg == '\0' ||
			    strlcpy(o->iface_name, optarg,
				sizeof(o->iface_name)) >=
				sizeof(o->iface_name)) {
				log_warnx("interface name too long");
				FAIL();
			}
			break;
		case 'r':
			seen->refresh = 1;
			if (parse_positive(optarg, &o->update_interval,
				"refresh interval") == -1) {
				log_warnx("refresh interval must be >= 1 "
					  "second");
				FAIL();
			}
			break;
		case 'd':
			seen->debug = 1;
			o->debug = 1;
			break;
		case 'D':
			if (validate_path(optarg, "database") == -1 ||
			    strlcpy(o->db_path, optarg, sizeof(o->db_path)) >=
				sizeof(o->db_path)) {
				log_warnx("database path too long");
				FAIL();
			}
			break;
		case 'g':
			seen->geoip = 1;
			o->geoip_set = 1;
			if (validate_path(optarg, "GeoIP") == -1 ||
			    strlcpy(o->geoip_path, optarg,
				sizeof(o->geoip_path)) >=
				sizeof(o->geoip_path)) {
				log_warnx("GeoIP path too long");
				FAIL();
			}
			break;
		case 'b':
			seen->bpf = 1;
			o->bpf_buffer_set = 1;
			if (parse_bpf_size(optarg, &o->bpf_buffer_size) == -1)
				FAIL();
			break;
		case 'N':
			seen->tracking = 1;
			o->no_tracking = 1;
			break;
		case 'M':
			seen->memory = 1;
			if (parse_memory_size(optarg, &o->memory_budget) == -1)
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
				log_warnx("ASN mode must be a TSV path or "
					  "off");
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
				log_warnx("PeeringDB names must be a file "
					  "path or off");
				FAIL();
			}
			break;
		case 'F':
			if (validate_path(optarg, "capture file") == -1 ||
			    strlcpy(o->capture_file, optarg,
				sizeof(o->capture_file)) >=
				sizeof(o->capture_file)) {
				log_warnx("capture file path too long");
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
				log_warnx("invalid ASN update URL");
				FAIL();
			}
			if (strncmp(optarg, "https://", 8) != 0) {
				log_warnx("the ASN update URL must start "
					  "with https://");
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
				log_warnx("hours must be one of: "
					  "1, 6, 12, 24, 48, 72");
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
				log_warnx("family must be 4 or 6");
				FAIL();
			}
			break;
		case 'R':
			if (strlen(optarg) != 32 ||
			    strspn(optarg, "0123456789abcdef") != 32) {
				log_warnx("-R requires 32 lowercase hex "
					  "session ID");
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
	/* -d used to name the database; say where that moved. */
	if (seen.debug && optind < argc && argv[optind][0] != '-' &&
	    strcmp(argv[optind - 1], "-d") == 0) {
		log_warnx("-d no longer takes the database: use -D %s",
		    argv[optind]);
		FAIL();
	}
	if (seen.debug && strcmp(cmd, "capture") != 0 &&
	    strcmp(cmd, "live") != 0) {
		log_warnx("-d applies only to capture and live; the database "
			  "is -D");
		FAIL();
	}

	if (o->population_session[0] && strcmp(cmd, "population") != 0) {
		log_warnx("-R applies only to population");
		FAIL();
	}
	if (strcmp(cmd, "capture") == 0 || strcmp(cmd, "live") == 0) {
		if (strcmp(cmd, "capture") == 0 && seen.output) {
			log_warnx("-o applies only to live");
			FAIL();
		}
		if (o->capture_file[0] && (seen.iface || seen.bpf)) {
			log_warnx("-F reads a capture file; it cannot be "
				  "combined with -i or -b");
			FAIL();
		}
		if (optind != argc)
			USAGE_FAIL();
		o->command =
		    strcmp(cmd, "live") == 0 ? COMMAND_LIVE : COMMAND_CAPTURE;
		return 0;
	}
	if (o->capture_file[0]) {
		log_warnx("-F applies only to capture and live");
		FAIL();
	}
	if (seen.asn || seen.asn_update || seen.peeringdb) {
		log_warnx("-a, -p, -U and -u apply only to capture and "
			  "live");
		FAIL();
	}
	population = strcmp(cmd, "population") == 0;
	if (!population && strcmp(cmd, "stats") != 0 &&
	    (o->population_country[0] || o->population_asn >= 0 ||
		o->population_family)) {
		log_warnx("-c, -A and -f apply only to stats and "
			  "population");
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
		    seen.refresh || seen.geoip || seen.bpf || seen.output ||
		    seen.memory || seen.tracking)
			USAGE_FAIL();
		o->command = COMMAND_STATS;
		return 0;
	}
	if (seen.bpf || seen.output || seen.memory || seen.tracking) {
		log_warnx("-b, -M, -N and -o apply only to capture and live");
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
			log_warnx("country requires a code");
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
			log_warnx("rate does not accept -g; "
				  "use -s HOURS");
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
