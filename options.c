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

static void options_help(FILE *);

void
options_usage(FILE *f)
{
	const char *p = getprogname();

	fprintf(f, "Usage:\n");
	fprintf(f,
	    "  %s capture [-dNv] [-i interface [-b size] | -F file] "
	    "[-M size] [-K time]\n"
	    "                 [-D database] [-g geoip] [-a tsv|off] [-U] "
	    "[-u url]\n"
	    "                 [-p tsv|off] [-S socket] [-f file]\n",
	    p);
	fprintf(f,
	    "  %s live [-Nv] [-i interface [-b size] | -F file] [-M size] "
	    "[-K time]\n"
	    "              [-o mode] [-r seconds] [-D database] [-g geoip]\n"
	    "              [-a tsv|off] [-U] [-u url] [-p tsv|off] "
	    "[-S socket] [-f file]\n",
	    p);
	fprintf(f, "  %s top [-s hours] [-l count] [-D database] [-f file]\n",
	    p);
	fprintf(f, "  %s countries [-s hours] [-D database] [-f file]\n", p);
	fprintf(f, "  %s country CODE [-s hours] [-D database] [-f file]\n", p);
	fprintf(f, "  %s rate [-s hours] [-D database] [-f file]\n", p);
	fprintf(f,
	    "  %s stats WINDOW [-4 | -6] [-c country] [-A asn] "
	    "[-D database] [-f file]\n"
	    "    WINDOW: 5m, 1h, 6h, 24h, 72h or 7d\n",
	    p);
	fprintf(f,
	    "  %s population [-4 | -6] [-s hours] [-c country] [-A asn]\n"
	    "                    [-R session-id] [-l count] [-D database] "
	    "[-f file]\n",
	    p);
	fprintf(f, "  %s status [-D database] [-f file]\n", p);
	fprintf(f, "  %s vacuum [-D database] [-f file]\n", p);
	fprintf(f, "  %s kinds [-s hours] [-C file] [-D database] [-f file]\n",
	    p);
	fprintf(f, "  %s -n [-f file]\n", p);
	fprintf(f, "  %s -V\n", p);
	options_help(f);
}

/* The options, one line each, with their defaults. */
static void
options_help(FILE *f)
{
	fprintf(f,
	    "\n"
	    "Options:\n"
	    "  -d         capture: stay in the foreground and log to standard "
	    "error\n"
	    "  -f FILE    configuration file (default: %s)\n"
	    "  -n         check the configuration file and exit\n"
	    "  -i IFACE   capture interface (default: %s)\n"
	    "  -F FILE    read packets from a pcap file instead of an "
	    "interface\n"
	    "  -b SIZE    capture buffer size, bytes or K/M/G (default: 16M)\n"
	    "  -M SIZE    memory for address records, K/M/G (default: half "
	    "of RAM)\n"
	    "  -N         count packets but keep no individual addresses\n"
	    "  -K TIME    history kept, days (7d) or hours (36h), 1 to 400 "
	    "days\n"
	    "             (default: 7d)\n"
	    "  -S PATH    control socket for ntpgeoctl (default when root: "
	    "%s)\n"
	    "  -o MODE    live layout: auto, compact, full or plain (default: "
	    "auto)\n"
	    "  -r SECONDS live display refresh interval (default: 2)\n"
	    "  -D FILE    SQLite database (default: %s)\n"
	    "  -g FILE    country database, MaxMind DB format (default: %s)\n"
	    "  -a PATH    IPtoASN TSV file, or off (default: %s)\n"
	    "  -U         deprecated and ignored: ntpgeo-networks keeps the "
	    "IPtoASN file\n"
	    "  -u URL     deprecated and ignored (was the download URL, %s)\n"
	    "  -p PATH    PeeringDB names file, or off (default: %s)\n"
	    "  -C PATH    clouds, relay and Tor ranges, or off (default:\n"
	    "             %s)\n"
	    "  -s HOURS   report period: 1, 6, 12, 24, 48 or 72\n"
	    "  -l COUNT   rows to show: countries for top, addresses for "
	    "population (default: 15)\n"
	    "  -c CODE    country filter for stats and population\n"
	    "  -A ASN     network filter for stats and population\n"
	    "  -4, -6     address family filter for stats and population\n"
	    "  -R ID      population: one capture session (32 lowercase hex "
	    "digits)\n"
	    "  -v         verbose\n"
	    "  -V         print the version and exit\n",
	    DEFAULT_CONF, DEFAULT_IFACE, DEFAULT_CONTROL, DEFAULT_DB,
	    DEFAULT_GEOIP, DEFAULT_ASN_MODE, DEFAULT_ASN_URL,
	    DEFAULT_PEERINGDB, DEFAULT_CLOUDS);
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

int
options_size(const char *s, long long max, long long *size)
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

	if (options_size(s, INT_MAX, &value) == -1) {
		log_warnx("invalid BPF buffer size: %s (use bytes or K/M/G)",
		    s ? s : "(null)");
		return -1;
	}
	*size = (uint32_t)value;
	return 0;
}

static int
parse_memory_size(const char *s, uint64_t *size)
{
	long long value;

	if (options_size(s, LLONG_MAX, &value) == -1 ||
	    value < OPTIONS_MEMORY_MIN) {
		log_warnx("invalid address memory: %s (use 16M or more, with "
			  "K/M/G)",
		    s ? s : "(null)");
		return -1;
	}
	*size = (uint64_t)value;
	return 0;
}

int
options_retention(long long number, int unit, unsigned int *minutes)
{
	long long value;

	if (number < 1 || number > OPTIONS_RETENTION_MAX)
		return -1;
	value = unit == 'd' ? number * 24 * 60 : number * 60;
	if (value < OPTIONS_RETENTION_MIN || value > OPTIONS_RETENTION_MAX)
		return -1;
	*minutes = (unsigned int)value;
	return 0;
}

/* -K: 7d, 36h, or a number of days. */
static int
parse_retention(const char *s, unsigned int *minutes)
{
	char number[16];
	const char *errstr;
	long long value;
	size_t length;
	int unit = 'd';

	length = s != NULL ? strlen(s) : 0;
	if (length == 0 || length >= sizeof(number))
		goto invalid;
	memcpy(number, s, length + 1);
	if (number[length - 1] == 'd' || number[length - 1] == 'h') {
		unit = number[length - 1];
		number[length - 1] = '\0';
	}
	value = strtonum(number, 1, OPTIONS_RETENTION_MAX, &errstr);
	if (errstr == NULL && options_retention(value, unit, minutes) == 0)
		return 0;
invalid:
	log_warnx("invalid retention: %s (use 1d to 400d, or 24h and more)",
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
		log_warnx("output mode must be auto, compact, full, or "
			  "plain");
		return -1;
	}
	return 0;
}

/* Which options were given, for the per-command rules below. */
struct seen {
	int iface, refresh, geoip, bpf, output, asn, asn_update, peeringdb,
	    debug, memory, tracking, retention, control, cloud;
};

#define OPTIONS_GETOPT "i:r:dD:g:a:u:p:b:M:No:F:Us:l:c:A:46R:K:S:C:f:nvV"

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

	while ((ch = getopt(argc, argv, OPTIONS_GETOPT)) != -1) {
		switch (ch) {
		case 'f':
		case 'n':
			/* Read first, before the file: config_flags. */
			break;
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
		case 'l':
			if (parse_positive(optarg, &o->limit,
				"country count") == -1)
				FAIL();
			if (o->limit > OPTIONS_LIMIT_MAX)
				o->limit = OPTIONS_LIMIT_MAX;
			break;
		case 'C':
			seen->cloud = 1;
			if (validate_path(optarg, "cloud ranges file") == -1 ||
			    strlcpy(o->cloud_path, optarg,
				sizeof(o->cloud_path)) >= sizeof(o->cloud_path))
				FAIL();
			break;
		case 'K':
			seen->retention = 1;
			if (parse_retention(optarg, &o->retention_minutes) ==
			    -1)
				FAIL();
			break;
		case 'S':
			seen->control = 1;
			if (validate_path(optarg, "control socket") == -1 ||
			    strlcpy(o->control_path, optarg,
				sizeof(o->control_path)) >=
				sizeof(o->control_path))
				FAIL();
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
		case '4':
			o->population_family = AF_INET;
			break;
		case '6':
			o->population_family = AF_INET6;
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

/*
 * First pass over the options: -f and -n, so that the configuration file
 * is read before the other options override it. Both letters used to mean
 * something else (address family, row count); those uses are explained.
 */
static int
config_flags(struct options *o, int argc, char **argv, int start, int *status)
{
	int ch;

	optreset = 1;
	optind = start;
	opterr = 0;
	while ((ch = getopt(argc, argv, OPTIONS_GETOPT)) != -1) {
		if (ch == 'f') {
			if (strcmp(optarg, "4") == 0 ||
			    strcmp(optarg, "6") == 0) {
				log_warnx("-f now names the configuration "
					  "file: use -%s for the address "
					  "family",
				    optarg);
				goto fail;
			}
			if (validate_path(optarg, "configuration file") ==
				-1 ||
			    strlcpy(o->conf_path, optarg,
				sizeof(o->conf_path)) >= sizeof(o->conf_path))
				goto fail;
		} else if (ch == 'n') {
			if (optind < argc && argv[optind][0] != '\0' &&
			    strspn(argv[optind], "0123456789") ==
				strlen(argv[optind])) {
				log_warnx("-n now checks the configuration: "
					  "use -l %s for the row count",
				    argv[optind]);
				goto fail;
			}
			o->conf_check = 1;
		}
	}
	opterr = 1;
	optreset = 1;
	optind = start;
	return 0;
fail:
	opterr = 1;
	*status = 1;
	return -1;
}

static int options_command(struct options *, const struct seen *,
    const char *, int, char **, int *);

int
options_parse(struct options *o, int argc, char **argv, const char *version,
    int *status)
{
	struct seen seen = {0};
	const char *cmd = argv[1];
	int start = 2;

	/* "ntpgeo -n [-f file]" checks the configuration file alone. */
	if (cmd[0] == '-')
		start = 1;
	/*
	 * A leading positional argument may come before the options, as the
	 * synopsis shows: "stats 24h -A 4134", "country DE -s 24".
	 */
	if (strcmp(cmd, "stats") == 0 && argc > 2 && argv[2][0] != '-') {
		o->stats_window = argv[2];
		start = 3;
	}
	if (strcmp(cmd, "country") == 0 && argc > 2 && argv[2][0] != '-') {
		o->country_code = argv[2];
		start = 3;
	}
	if (config_flags(o, argc, argv, start, status) == -1)
		return -1;
	if (parse_config(o->conf_path[0] ? o->conf_path : DEFAULT_CONF,
		o->conf_path[0] != '\0', o) == -1)
		FAIL();
	if (parse_flags(o, &seen, argc, argv, version, status) == -1)
		return -1;
	if (start == 1) {
		if (!o->conf_check || optind != argc)
			USAGE_FAIL();
	} else if (options_command(o, &seen, cmd, argc, argv, status) == -1)
		return -1;
	if (o->conf_check) {
		fprintf(stderr, "configuration OK\n");
		*status = 0;
		return -1;
	}
	return 0;
}

/* The per-command rules, after both passes over the options. */
static int
options_command(struct options *o, const struct seen *s, const char *cmd,
    int argc, char **argv, int *status)
{
	struct seen seen = *s;
	int population;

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
	if (seen.retention || seen.control) {
		log_warnx("-K and -S apply only to capture and live");
		FAIL();
	}
	/* kinds; clouds is its name from 3.41.0. */
	if (strcmp(cmd, "kinds") == 0 || strcmp(cmd, "clouds") == 0) {
		if (optind != argc || seen.iface || seen.refresh ||
		    seen.geoip || seen.bpf || seen.output || seen.memory ||
		    seen.tracking || seen.asn || seen.asn_update ||
		    seen.peeringdb)
			USAGE_FAIL();
		o->command = COMMAND_CLOUDS;
		return 0;
	}
	if (seen.cloud) {
		log_warnx("-C applies only to capture, live and kinds");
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
		log_warnx("-c, -A, -4 and -6 apply only to stats and "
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
	if (strcmp(cmd, "vacuum") == 0) {
		if (optind != argc)
			USAGE_FAIL();
		o->command = COMMAND_VACUUM;
		return 0;
	}
	USAGE_FAIL();
}
