/*
 * ntpgeo - GeoIP accounting for public NTP traffic on OpenBSD
 *
 * OpenBSD 7.9+
 * Capture: libpcap/BPF
 * GeoIP:  MaxMind MMDB / libmaxminddb
 * Store:   SQLite, one row per UTC minute/country/address-family
 */

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/udp.h>
#include <pcap.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>
#include <sys/file.h>
#include <curl/curl.h>
#include <zlib.h>
#ifdef __OpenBSD__
#include <err.h>
#endif

#ifdef __OpenBSD__
#include <grp.h>
#include <pwd.h>
#include <syslog.h>
#endif

#include <maxminddb.h>
#include <sqlite3.h>

#ifndef ETHERTYPE_IP
#define ETHERTYPE_IP 0x0800
#endif
#ifndef ETHERTYPE_IPV6
#define ETHERTYPE_IPV6 0x86dd
#endif
#ifndef DLT_PPP_ETHER
#define DLT_PPP_ETHER 51
#endif
#ifndef DLT_LOOP
#define DLT_LOOP 108
#endif
#ifndef DLT_PPP
#define DLT_PPP 9
#endif
#ifndef DLT_EN10MB
#define DLT_EN10MB 1
#endif

#define VERSION "0.2.0"
#define CODELEN 3
#define NCOUNTRY 256
#define DEFAULT_DB "/var/db/ntpgeo/ntpgeo.db"
#define DEFAULT_GEOIP "/var/db/GeoIP/GeoLite2-Country.mmdb"
#define DEFAULT_ASN_MODE "/var/db/GeoIP/ip2asn-combined.tsv"
#define DEFAULT_ASN_URL "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
#define ASN_REFRESH_SECONDS (24 * 60 * 60)
#define ASN_MAX_DOWNLOAD (64ULL * 1024ULL * 1024ULL)
#define ASN_MAX_OUTPUT (512ULL * 1024ULL * 1024ULL)
#define DEFAULT_IFACE "pppoe0"
#define FLUSH_INTERVAL 10
#define DEFAULT_UPDATE_INTERVAL 2
#define RETENTION_MINUTES (7 * 24 * 60)
#define MAX_SQL 512
#define INITIAL_LIVE_SOURCE_CAPACITY 1024
#define INITIAL_ASN_RANGE_CAPACITY 4096
#define TOP_LIVE_SOURCES 15
#define TOP_LIVE_ASNS 15
#define NTP_VERSION_MAX 5
#define NTP_MODE_MAX 8
#define ASN_ORG_LEN 128
#define DEFAULT_BPF_BUFFER (16U * 1024U * 1024U)
#define CAPTURE_BATCH 512
#define TOP_CACHE_REFRESH 10

enum output_mode { OUTPUT_AUTO, OUTPUT_COMPACT, OUTPUT_FULL, OUTPUT_PLAIN };

struct mem_country {
	char code[CODELEN];
	uint64_t v4;
	uint64_t v6;
	uint64_t total;
};

struct live_source {
	int used;
	int family;
	struct in_addr addr4;
	struct in6_addr addr6;
	char text[INET6_ADDRSTRLEN];
	char country[CODELEN];
	uint32_t asn;
	char asn_org[ASN_ORG_LEN];
	uint64_t packets;
	time_t first_seen;
	time_t last_seen;
};

struct live_asn {
	uint32_t asn;
	char org[128];
	uint64_t sources;
	uint64_t packets;
};

struct asn_range {
	int family;
	unsigned char start[16];
	unsigned char end[16];
	uint32_t asn;
	char country[CODELEN];
	char org[ASN_ORG_LEN];
};

static volatile sig_atomic_t stop_requested;
static volatile sig_atomic_t resize_requested;
static pcap_t *pcap_handle;
static sqlite3 *db;
static sqlite3_stmt *stmt_upsert;
static sqlite3_stmt *stmt_minute;
static struct mem_country mem[NCOUNTRY];
static struct mem_country live_mem[NCOUNTRY];
static struct live_source *live_sources;
static size_t live_source_capacity;
static size_t live_source_count;
static struct live_asn *live_asns;
static size_t live_asn_count;
static size_t live_asn_capacity;
static uint64_t packets_seen;
static uint64_t packets_ntp;
static uint64_t packets_accounted;
static uint64_t packets_accounting_failed;
static uint64_t packets_ipv4;
static uint64_t packets_ipv6;
static uint64_t packets_unknown;
static uint64_t live_unknown;
static uint64_t source_tracking_alloc_failures;
static uint64_t asn_unknown;
static uint64_t asn_tracking_alloc_failures;
static uint64_t asn_malformed_rows;
static uint64_t asn_unrouted_rows;
static uint64_t packets_malformed;
static uint64_t ntp_truncated;
static uint64_t ntp_invalid;
static uint64_t ntp_versions[NTP_VERSION_MAX];
static uint64_t ntp_modes[NTP_MODE_MAX];
static uint64_t ntp_strata[17];
static uint64_t last_flush;
static uint64_t mem_minute;
static uint64_t flush_attempts;
static uint64_t flush_successes;
static uint64_t flush_failures;
static uint64_t rollover_count;
static time_t last_parsed_packet;
static uint64_t last_parsed_minute;
static time_t last_accounted_packet;
static uint64_t last_accounted_minute;
static uint32_t bpf_buffer_size = DEFAULT_BPF_BUFFER;
static enum output_mode output_mode = OUTPUT_AUTO;
static int terminal_width = 80;
static int terminal_height = 24;
static time_t live_start;
static char db_path[PATH_MAX] = DEFAULT_DB;
static char geoip_path[PATH_MAX] = DEFAULT_GEOIP;
static char asn_mode[PATH_MAX] = DEFAULT_ASN_MODE;
static char iface_name[IFNAMSIZ] = DEFAULT_IFACE;
static MMDB_s mmdb;
static int mmdb_opened;
static struct asn_range *asn_ranges;
static size_t asn_range_count;
static size_t asn_range_capacity;
static int verbose;
static int update_interval = DEFAULT_UPDATE_INTERVAL;
static int live_mode;
static int geoip_option_seen;
static int asn_option_seen;
static int iface_option_seen;
static int refresh_option_seen;
static int bpf_option_seen;
static int output_option_seen;
static int asn_force_update;
static int asn_update_option_seen;
static char asn_url[PATH_MAX] = DEFAULT_ASN_URL;

static struct live_source cached_sources[TOP_LIVE_SOURCES];
static int cached_source_count;
static struct live_asn cached_asns[TOP_LIVE_ASNS];
static int cached_asn_count;
static time_t top_cache_time;
static uint32_t stats_last_bpf_drop;
static time_t stats_last_bpf_time;

static int
parse_positive(const char *s, int *value, const char *what)
{
	char *end;
	long n;

	if (s == NULL || *s == '\0' || s[0] == '-')
		goto invalid;
	errno = 0;
	n = strtol(s, &end, 10);
	if (errno == ERANGE || end == s || *end != '\0' ||
	    n < 1 || n > INT_MAX)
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

#ifdef __OpenBSD__
static int
apply_sandbox(int capture, int terminal_needed)
{
	char dbdir[PATH_MAX];
	char *slash;
	const char *promises;

	if (strlcpy(dbdir, db_path, sizeof(dbdir)) >= sizeof(dbdir))
		return -1;
	slash = strrchr(dbdir, '/');
	if (slash != NULL && slash != dbdir)
		*slash = '\0';
	else
		strlcpy(dbdir, ".", sizeof(dbdir));
	if ((capture && (unveil(geoip_path, "r") == -1 ||
	    (strcmp(asn_mode, "off") != 0 && unveil(asn_mode, "r") == -1))) ||
	    unveil(dbdir, "rwc") == -1 || unveil(NULL, NULL) == -1) {
		warn("unveil");
		return -1;
	}
	if (capture && terminal_needed)
		promises = "stdio rpath wpath cpath bpf unix flock tty";
	else if (capture)
		promises = "stdio rpath wpath cpath bpf unix flock";
	else
		promises = "stdio rpath wpath cpath unix flock";
	if (pledge(promises, NULL) == -1) {
		warn("pledge");
		return -1;
	}
	fprintf(stderr, "ntpgeo: sandbox active mode=%s\n",
	    capture ? "capture" : "report");
	return 0;
}
#else
static int
apply_sandbox(int capture, int terminal_needed)
{
	(void)capture;
	(void)terminal_needed;
	return 0;
}
#endif

static void
usage(FILE *f)
{
	fprintf(f,
	    "Usage:\n"
	    "  ntpgeo capture [-i interface] [-d database] [-g geoip] [-a mode]\n"
	    "  ntpgeo top [-s hours] [-n count] [-d database]\n\tntpgeo rate [-s hours] [-d database]\n"
	    "  ntpgeo countries [-s hours] [-d database]\n"
	    "  ntpgeo country CODE [-s hours] [-d database]\n"
	    "  ntpgeo status [-d database]\n"
	    "  ntpgeo live [-i interface] [-r seconds] [-d database] [-g geoip] [-a mode]\n"
	    "\n"
	    "Options:\n"
	    "  -i IFACE   capture interface (default: %s)\n"
	    "  -b SIZE    BPF buffer size, bytes or K/M/G (default: 16M)\n"
	    "  -o MODE    live layout: auto, compact, full, or plain (default: auto)\n"
	    "  -r SECONDS live display refresh interval (default: 2)\n"
	    "  -d FILE    SQLite database (default: %s)\n"
	    "  -g FILE    MaxMind country database (default: %s)\n"
	    "  -a PATH    local IPtoASN TSV, or off (default: %s)\n"
	    "  -U         force IPtoASN update (default path only)\n"
	    "  -u URL     IPtoASN download URL (default: %s)\n"
	    "  -s HOURS   reporting interval: 1, 6, 12, 24, 48, 72\n"
	    "  -n COUNT   number of countries (default: 15)\n"
	    "  -v         verbose\n"
	    "  -V         version\n",
	    DEFAULT_IFACE, DEFAULT_DB, DEFAULT_GEOIP, DEFAULT_ASN_MODE, DEFAULT_ASN_URL);
}

static void
on_signal(int sig)
{
	if (sig == SIGWINCH) {
		resize_requested = 1;
		return;
	}
	stop_requested = 1;
	if (pcap_handle != NULL)
		pcap_breakloop(pcap_handle);
}

static uint64_t
now_minute(void)
{
	return (uint64_t)(time(NULL) / 60);
}

static int
mkdir_parent(const char *path)
{
	char tmp[PATH_MAX];
	char *slash;

	if (strlcpy(tmp, path, sizeof(tmp)) >= sizeof(tmp))
		return -1;
	slash = strrchr(tmp, '/');
	if (slash == NULL || slash == tmp)
		return 0;
	*slash = '\0';

	if (mkdir(tmp, 0755) == -1 && errno != EEXIST)
		return -1;
	return 0;
}

static int
db_exec(const char *sql)
{
	char *err = NULL;
	int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
	if (rc != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: sqlite: %s\n",
		    err ? err : sqlite3_errmsg(db));
		sqlite3_free(err);
		return -1;
	}
	return 0;
}

static void db_close(void);

static int
db_open(void)
{
	if (mkdir_parent(db_path) == -1) {
		perror("ntpgeo: mkdir");
		return -1;
	}

	if (sqlite3_open(db_path, &db) != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: sqlite open %s: %s\n",
		    db_path, sqlite3_errmsg(db));
		sqlite3_close(db);
		db = NULL;
		return -1;
	}

	if (db_exec("PRAGMA journal_mode=WAL;") == -1 ||
	    db_exec("PRAGMA synchronous=NORMAL;") == -1 ||
	    db_exec(
	    "CREATE TABLE IF NOT EXISTS traffic ("
	    "minute INTEGER NOT NULL,"
	    "country TEXT NOT NULL,"
	    "family INTEGER NOT NULL,"
	    "packets INTEGER NOT NULL,"
	    "PRIMARY KEY(minute,country,family));") == -1 ||
	    db_exec(
	    "CREATE INDEX IF NOT EXISTS traffic_minute "
	    "ON traffic(minute);") == -1) {
		db_close();
		return -1;
	}
	if (db_exec(
	    "CREATE TABLE IF NOT EXISTS minute_stats ("
	    "minute INTEGER PRIMARY KEY,packets INTEGER NOT NULL);") == -1) {
		db_close();
		return -1;
	}

	const char *sql =
	    "INSERT INTO traffic(minute,country,family,packets) "
	    "VALUES(?,?,?,?) "
	    "ON CONFLICT(minute,country,family) DO UPDATE SET "
	    "packets=packets+excluded.packets";

	if (sqlite3_prepare_v2(db, sql, -1, &stmt_upsert, NULL) != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: sqlite prepare: %s\n",
		    sqlite3_errmsg(db));
		sqlite3_close(db);
		db = NULL;
		return -1;
	}
	if (sqlite3_busy_timeout(db, 5000) != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: sqlite busy timeout: %s\n",
		    sqlite3_errmsg(db));
		db_close();
		return -1;
	}
	sql =
	    "INSERT INTO minute_stats(minute,packets) VALUES(?,?) "
	    "ON CONFLICT(minute) DO UPDATE SET "
	    "packets=minute_stats.packets+excluded.packets";
	if (sqlite3_prepare_v2(db, sql, -1, &stmt_minute, NULL) != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: sqlite prepare minute_stats: %s\n",
		    sqlite3_errmsg(db));
		db_close();
		return -1;
	}
	return 0;
}

static void
db_close(void)
{
	if (stmt_upsert)
		sqlite3_finalize(stmt_upsert);
	stmt_upsert = NULL;
	if (stmt_minute)
		sqlite3_finalize(stmt_minute);
	stmt_minute = NULL;
	if (db)
		sqlite3_close(db);
	db = NULL;
}

static int
db_upsert(uint64_t minute, const char *country, int family, uint64_t packets)
{
	if (packets == 0)
		return 0;

	if (sqlite3_reset(stmt_upsert) != SQLITE_OK ||
	    sqlite3_clear_bindings(stmt_upsert) != SQLITE_OK ||
	    sqlite3_bind_int64(stmt_upsert, 1, (sqlite3_int64)minute) != SQLITE_OK ||
	    sqlite3_bind_text(stmt_upsert, 2, country, -1, SQLITE_STATIC) != SQLITE_OK ||
	    sqlite3_bind_int(stmt_upsert, 3, family) != SQLITE_OK ||
	    sqlite3_bind_int64(stmt_upsert, 4, (sqlite3_int64)packets) != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: sqlite bind: %s\n", sqlite3_errmsg(db));
		return -1;
	}

	if (sqlite3_step(stmt_upsert) != SQLITE_DONE) {
		fprintf(stderr, "ntpgeo: sqlite insert: %s\n",
		    sqlite3_errmsg(db));
		return -1;
	}
	return 0;
}

static int
db_mark_minute(uint64_t minute, uint64_t packets)
{
	if (sqlite3_reset(stmt_minute) != SQLITE_OK ||
	    sqlite3_clear_bindings(stmt_minute) != SQLITE_OK ||
	    sqlite3_bind_int64(stmt_minute, 1, (sqlite3_int64)minute) != SQLITE_OK ||
	    sqlite3_bind_int64(stmt_minute, 2, (sqlite3_int64)packets) != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: sqlite minute_stats bind: %s\n",
		    sqlite3_errmsg(db));
		return -1;
	}
	if (sqlite3_step(stmt_minute) != SQLITE_DONE) {
		fprintf(stderr, "ntpgeo: sqlite minute_stats: %s\n",
		    sqlite3_errmsg(db));
		return -1;
	}
	return 0;
}

static int
db_bind_window(sqlite3_stmt *st, uint64_t start, uint64_t end)
{
	if (sqlite3_bind_int64(st, 1, (sqlite3_int64)start) != SQLITE_OK ||
	    sqlite3_bind_int64(st, 2, (sqlite3_int64)end) != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
		return -1;
	}
	return 0;
}

static int
db_report_step(sqlite3_stmt *st)
{
	int rc = sqlite3_step(st);
	if (rc != SQLITE_ROW && rc != SQLITE_DONE) {
		fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
		return -1;
	}
	return rc;
}

static int
flush_counters(void)
{
        int i, rows = 0;
        uint64_t packets = 0;
        time_t now = time(NULL);

        flush_attempts++;

        if (mem_minute == 0) {
                last_flush = (uint64_t)now;
		if (verbose)
			fprintf(stderr, "ntpgeo: flush #%llu skipped; no active minute\n",
			    (unsigned long long)flush_attempts);
                return 0;
        }

        for (i = 0; i < NCOUNTRY; i++) {
                if (mem[i].total != 0) {
                        rows++;
                        packets += mem[i].total;
                }
        }

		if (verbose)
			fprintf(stderr,
			    "ntpgeo: flush #%llu begin minute=%llu wall_minute=%llu "
			    "rows=%d packets=%llu\n",
			    (unsigned long long)flush_attempts,
			    (unsigned long long)mem_minute,
			    (unsigned long long)now_minute(), rows,
			    (unsigned long long)packets);

        if (db_exec("BEGIN IMMEDIATE;") == -1) {
                flush_failures++;
                fprintf(stderr, "ntpgeo: flush #%llu failed at begin\n",
                    (unsigned long long)flush_attempts);
                return -1;
        }

        for (i = 0; i < NCOUNTRY; i++) {
                if (mem[i].total == 0)
                        continue;
                if (db_upsert(mem_minute, mem[i].code, AF_INET,
                    mem[i].v4) == -1 ||
                    db_upsert(mem_minute, mem[i].code, AF_INET6,
                    mem[i].v6) == -1) {
                        (void)db_exec("ROLLBACK;");
                        flush_failures++;
                        fprintf(stderr,
                            "ntpgeo: flush #%llu failed while writing minute=%llu\n",
                            (unsigned long long)flush_attempts,
                            (unsigned long long)mem_minute);
                        return -1;
                }
        }

	if (db_mark_minute(mem_minute, packets) == -1) {
		(void)db_exec("ROLLBACK;");
		flush_failures++;
		fprintf(stderr, "ntpgeo: flush #%llu failed at minute_stats\n",
		    (unsigned long long)flush_attempts);
		return -1;
	}

        if (db_exec("COMMIT;") == -1) {
                (void)db_exec("ROLLBACK;");
                flush_failures++;
                fprintf(stderr, "ntpgeo: flush #%llu failed at commit\n",
                    (unsigned long long)flush_attempts);
                return -1;
        }

        memset(mem, 0, sizeof(mem));
        last_flush = (uint64_t)now;
        flush_successes++;
		if (verbose)
			fprintf(stderr,
			    "ntpgeo: flush #%llu committed minute=%llu rows=%d packets=%llu\n",
			    (unsigned long long)flush_attempts,
			    (unsigned long long)mem_minute, rows,
			    (unsigned long long)packets);
        return 0;
}

static int
purge_old(void)
{
	char sql[MAX_SQL];
	uint64_t now = now_minute();
	uint64_t cutoff = now > RETENTION_MINUTES ?
	    now - RETENTION_MINUTES : 0;
	int deleted;

	if (db_exec("BEGIN IMMEDIATE;") == -1)
		return -1;

	if (snprintf(sql, sizeof(sql),
	    "DELETE FROM traffic WHERE minute < %llu;",
	    (unsigned long long)cutoff) >= (int)sizeof(sql)) {
		(void)db_exec("ROLLBACK;");
		return -1;
	}
	if (db_exec(sql) == -1) {
		(void)db_exec("ROLLBACK;");
		fprintf(stderr, "ntpgeo: purge failed cutoff=%llu\n",
		    (unsigned long long)cutoff);
		return -1;
	}
	deleted = sqlite3_changes(db);
	if (snprintf(sql, sizeof(sql),
	    "DELETE FROM minute_stats WHERE minute < %llu;",
	    (unsigned long long)cutoff) >= (int)sizeof(sql)) {
		(void)db_exec("ROLLBACK;");
		return -1;
	}
	if (db_exec(sql) == -1) {
		(void)db_exec("ROLLBACK;");
		return -1;
	}
	if (db_exec("COMMIT;") == -1) {
		(void)db_exec("ROLLBACK;");
		return -1;
	}
	fprintf(stderr, "ntpgeo: purge cutoff=%llu deleted=%d markers=%d\n",
	    (unsigned long long)cutoff, deleted, sqlite3_changes(db));
	return 0;
}

static int
country_slot(const char *code)
{
	int i;
	for (i = 0; i < NCOUNTRY; i++) {
		if (mem[i].total == 0) {
			strlcpy(mem[i].code, code, sizeof(mem[i].code));
			return i;
		}
		if (strncmp(mem[i].code, code, CODELEN) == 0)
			return i;
	}
	return -1;
}

static int
country_slot_live(const char *code)
{
        int i;

        for (i = 0; i < NCOUNTRY; i++) {
                if (live_mem[i].total == 0) {
                        strlcpy(live_mem[i].code, code,
                            sizeof(live_mem[i].code));
                        return i;
                }
                if (strncmp(live_mem[i].code, code, CODELEN) == 0)
                        return i;
        }

        return -1;
}

static void
update_terminal_size(void)
{
	struct winsize ws;
	if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col != 0) {
		terminal_width = ws.ws_col;
		terminal_height = ws.ws_row ? ws.ws_row : 24;
	}
	resize_requested = 0;
}

static int
parse_bpf_size(const char *s)
{
	char *end;
	unsigned long long value, multiplier = 1;
	if (s == NULL || *s == '\0' || s[0] == '-')
		goto invalid;
	errno = 0;
	value = strtoull(s, &end, 10);
	if (errno == ERANGE || end == s)
		goto invalid;
	if (*end != '\0') {
		if (end[1] != '\0')
			goto invalid;
		switch (tolower((unsigned char)*end)) {
		case 'k': multiplier = 1024ULL; break;
		case 'm': multiplier = 1024ULL * 1024ULL; break;
		case 'g': multiplier = 1024ULL * 1024ULL * 1024ULL; break;
		default: goto invalid;
		}
	}
	if (value == 0 || value > (unsigned long long)INT_MAX / multiplier)
		goto invalid;
	bpf_buffer_size = (uint32_t)(value * multiplier);
	return 0;
invalid:
	fprintf(stderr, "ntpgeo: invalid BPF buffer size: %s (use bytes or K/M/G)\n",
	    s ? s : "(null)");
	return -1;
}

static int
parse_output_mode(const char *s)
{
	if (s == NULL)
		return -1;
	if (strcmp(s, "auto") == 0) output_mode = OUTPUT_AUTO;
	else if (strcmp(s, "compact") == 0) output_mode = OUTPUT_COMPACT;
	else if (strcmp(s, "full") == 0) output_mode = OUTPUT_FULL;
	else if (strcmp(s, "plain") == 0) output_mode = OUTPUT_PLAIN;
	else {
		fprintf(stderr, "ntpgeo: output mode must be auto, compact, full, or plain\n");
		return -1;
	}
	return 0;
}

static void
parse_ntp_header(const u_char *payload, size_t len)
{
	uint8_t first, version, mode, stratum;

	if (len < 48) {
		ntp_truncated++;
		packets_malformed++;
		return;
	}
	first = payload[0];
	version = (first >> 3) & 7;
	mode = first & 7;
	stratum = payload[1];
	if (version == 0 || version >= NTP_VERSION_MAX || mode == 0 ||
	    mode >= NTP_MODE_MAX || stratum > 16) {
		ntp_invalid++;
		packets_malformed++;
		return;
	}
	ntp_versions[version]++;
	ntp_modes[mode]++;
	ntp_strata[stratum]++;
}

static uint64_t
live_source_hash(int family, const void *address, size_t address_len)
{
	const unsigned char *p = address;
	uint64_t hash = UINT64_C(1469598103934665603);

	hash ^= (unsigned char)family;
	hash *= UINT64_C(1099511628211);
	for (size_t i = 0; i < address_len; i++) {
		hash ^= p[i];
		hash *= UINT64_C(1099511628211);
	}
	return hash;
}

static struct live_source *
live_source_lookup(int family, const void *address, size_t address_len,
    uint64_t hash)
{
	size_t index;

	if (live_source_capacity == 0)
		return NULL;
	index = (size_t)hash & (live_source_capacity - 1);
	for (;;) {
		struct live_source *src = &live_sources[index];
		if (!src->used)
			return NULL;
		if (src->family == family &&
		    ((family == AF_INET && memcmp(&src->addr4, address,
		    address_len) == 0) ||
		    (family == AF_INET6 && memcmp(&src->addr6, address,
		    address_len) == 0)))
			return src;
		index = (index + 1) & (live_source_capacity - 1);
	}
}

static int
live_source_rehash(size_t new_capacity)
{
	struct live_source *new_sources;

	if (new_capacity < INITIAL_LIVE_SOURCE_CAPACITY ||
	    new_capacity > SIZE_MAX / sizeof(*new_sources)) {
		errno = ENOMEM;
		return -1;
	}
	errno = ENOMEM;
	new_sources = calloc(new_capacity, sizeof(*new_sources));
	if (new_sources == NULL)
		return -1;
	for (size_t i = 0; i < live_source_capacity; i++) {
		struct live_source *src = &live_sources[i];
		const void *address;
		size_t address_len, index;
		uint64_t hash;

		if (!src->used)
			continue;
		address = src->family == AF_INET ? (const void *)&src->addr4 :
		    (const void *)&src->addr6;
		address_len = src->family == AF_INET ? sizeof(src->addr4) :
		    sizeof(src->addr6);
		hash = live_source_hash(src->family, address, address_len);
		index = (size_t)hash & (new_capacity - 1);
		while (new_sources[index].used)
			index = (index + 1) & (new_capacity - 1);
		new_sources[index] = *src;
	}
	free(live_sources);
	live_sources = new_sources;
	live_source_capacity = new_capacity;
	return 0;
}

static int
live_source_ensure_capacity(void)
{
	size_t new_capacity;

	if (live_source_capacity != 0 &&
	    live_source_count + 1 <=
	    live_source_capacity - live_source_capacity / 4)
		return 0;
	if (live_source_capacity == 0)
		new_capacity = INITIAL_LIVE_SOURCE_CAPACITY;
	else {
		if (live_source_capacity > SIZE_MAX / 2) {
			errno = ENOMEM;
			return -1;
		}
		new_capacity = live_source_capacity * 2;
	}
	return live_source_rehash(new_capacity);
}

static int
asn_range_cmp(const void *a, const void *b)
{
	const struct asn_range *ra = a, *rb = b;
	if (ra->family != rb->family)
		return ra->family < rb->family ? -1 : 1;
	return memcmp(ra->start, rb->start, sizeof(ra->start));
}

static int asn_load(void);

static void
asn_clear(void)
{
	free(asn_ranges);
	asn_ranges = NULL;
	asn_range_count = 0;
	asn_range_capacity = 0;
}

struct asn_download {
	FILE *f;
	uint64_t bytes;
};

static size_t
asn_write_cb(char *ptr, size_t size, size_t nmemb, void *arg)
{
	struct asn_download *d = arg;
	size_t n;
	if (size != 0 && nmemb > SIZE_MAX / size)
		return 0;
	n = size * nmemb;
	if (d->bytes > ASN_MAX_DOWNLOAD || n > ASN_MAX_DOWNLOAD - d->bytes)
		return 0;
	if (fwrite(ptr, 1, n, d->f) != n)
		return 0;
	d->bytes += n;
	return n;
}

static int
asn_provision(void)
{
	struct stat st;
	char dir[PATH_MAX], gzpath[PATH_MAX], tmppath[PATH_MAX], lockpath[PATH_MAX];
	char oldpath[PATH_MAX];
	char *slash;
	int lockfd = -1, rc = -1;
	FILE *out = NULL;
	gzFile gz = NULL;
	CURL *curl = NULL;
	long response_code = 0;
	struct asn_download dl;
	unsigned char buf[32768];
	uint64_t output = 0;
	dl.f = NULL;
	dl.bytes = 0;

	if (strcmp(asn_mode, "off") == 0 ||
	    strcmp(asn_mode, DEFAULT_ASN_MODE) != 0)
		return 0;
	if (!asn_force_update && stat(asn_mode, &st) == 0 &&
	    st.st_mtime > time(NULL) - ASN_REFRESH_SECONDS)
		return 0;
	if (strlcpy(dir, asn_mode, sizeof(dir)) >= sizeof(dir)) return -1;
	slash = strrchr(dir, '/');
	if (slash == NULL) strlcpy(dir, ".", sizeof(dir));
	else if (slash == dir) slash[1] = '\0';
	else *slash = '\0';
	if (snprintf(lockpath, sizeof(lockpath), "%s/.ip2asn.lock", dir) >= (int)sizeof(lockpath) ||
	    snprintf(gzpath, sizeof(gzpath), "%s/.ip2asn.%ld.gz", dir, (long)getpid()) >= (int)sizeof(gzpath) ||
	    snprintf(tmppath, sizeof(tmppath), "%s/.ip2asn.%ld.tsv", dir, (long)getpid()) >= (int)sizeof(tmppath))
		return -1;
	lockfd = open(lockpath, O_CREAT | O_RDWR, 0600);
	if (lockfd == -1 || flock(lockfd, LOCK_EX) == -1) goto done;
	if (!asn_force_update && stat(asn_mode, &st) == 0 &&
	    st.st_mtime > time(NULL) - ASN_REFRESH_SECONDS) { rc = 0; goto done; }
	dl.f = fopen(gzpath, "wb");
	if (dl.f == NULL) goto done;
	curl = curl_easy_init();
	if (curl == NULL) goto done;
	curl_easy_setopt(curl, CURLOPT_URL, asn_url);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, asn_write_cb);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &dl);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
	curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 5L);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 15L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT, 120L);
	curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
	curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
	if (curl_easy_perform(curl) != CURLE_OK ||
	    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response_code) != CURLE_OK ||
	    response_code < 200 || response_code >= 300) goto done;
	if (fclose(dl.f) != 0) { dl.f = NULL; goto done; }
	dl.f = NULL;
	gz = gzopen(gzpath, "rb");
	out = fopen(tmppath, "wb");
	if (gz == NULL || out == NULL) goto done;
	for (;;) {
		int n = gzread(gz, buf, sizeof(buf));
		if (n < 0 || (n == 0 && !gzeof(gz))) goto done;
		if (n == 0) break;
		if (output > ASN_MAX_OUTPUT || (uint64_t)n > ASN_MAX_OUTPUT - output ||
		    fwrite(buf, 1, (size_t)n, out) != (size_t)n) goto done;
		output += (uint64_t)n;
	}
	if (fclose(out) != 0) { out = NULL; goto done; }
	out = NULL;
	/* Reuse the production parser to reject malformed downloads before commit. */
	strlcpy(oldpath, asn_mode, sizeof(oldpath));
	strlcpy(asn_mode, tmppath, sizeof(asn_mode));
	asn_clear();
	if (asn_load() == -1) { strlcpy(asn_mode, oldpath, sizeof(asn_mode)); asn_clear(); goto done; }
	asn_clear();
	strlcpy(asn_mode, oldpath, sizeof(asn_mode));
	if (rename(tmppath, asn_mode) == -1) goto done;
	rc = 0;
done:
	if (curl != NULL) curl_easy_cleanup(curl);
	if (dl.f != NULL) fclose(dl.f);
	if (gz != NULL) gzclose(gz);
	if (out != NULL) fclose(out);
	unlink(gzpath);
	if (rc != 0) { unlink(tmppath); fprintf(stderr, "ntpgeo: ASN update failed; using existing database if available\n"); }
	if (lockfd != -1) { flock(lockfd, LOCK_UN); close(lockfd); }
	return rc;
}

static int
asn_load(void)
{
	FILE *f;
	char line[4096];
	struct asn_range r;
	size_t line_no = 0;

	if (strcmp(asn_mode, "off") == 0)
		return 0;
	asn_malformed_rows = 0;
	asn_unrouted_rows = 0;
	asn_clear();
	f = fopen(asn_mode, "r");
	if (f == NULL) {
		fprintf(stderr, "ntpgeo: unable to open ASN database %s: %s\n",
		    asn_mode, strerror(errno));
		return -1;
	}
	while (fgets(line, sizeof(line), f) != NULL) {
		char *a, *n, *cc, *org, *save;
		char *fields[6];
		int nf = 0, family;
		unsigned char start[16], end[16];
		unsigned long number;
		line_no++;
		if (strchr(line, '\n') == NULL && !feof(f)) {
			asn_malformed_rows++;
			while (fgets(line, sizeof(line), f) != NULL && strchr(line, '\n') == NULL)
				;
			continue;
		}
		a = line;
		while (nf < 6 && (fields[nf] = strsep(&a, "\t\n\r")) != NULL)
			nf++;
		if (nf != 5 && nf != 6) { asn_malformed_rows++; continue; }
		n = fields[2]; cc = fields[3]; org = fields[4];
		family = strchr(fields[0], ':') != NULL ? AF_INET6 : AF_INET;
		if (inet_pton(family, fields[0], start) != 1 ||
		    inet_pton(family, fields[1], end) != 1 ||
		    memcmp(start, end, family == AF_INET ? 4 : 16) > 0) {
			asn_malformed_rows++; continue;
		}
		save = NULL;
		errno = 0; number = strtoul(n, &save, 10);
		if (errno == ERANGE || save == n || *save != '\0' || number > UINT32_MAX ||
		    strlen(org) >= ASN_ORG_LEN ||
		    (number != 0 && strlen(cc) != 2) ||
		    (number == 0 && strcmp(cc, "None") != 0 && strlen(cc) != 2)) {
			asn_malformed_rows++; continue;
		}
		if (number == 0)
			asn_unrouted_rows++;
		memset(&r, 0, sizeof(r)); r.family = family;
		memcpy(r.start, start, family == AF_INET ? 4 : 16);
		memcpy(r.end, end, family == AF_INET ? 4 : 16);
		r.asn = (uint32_t)number;
		if (number == 0 && strcmp(cc, "None") == 0)
			strlcpy(r.country, "??", sizeof(r.country));
		else {
			r.country[0] = toupper((unsigned char)cc[0]);
			r.country[1] = toupper((unsigned char)cc[1]);
		}
		strlcpy(r.org, org, sizeof(r.org));
		if (asn_range_count == asn_range_capacity) {
			size_t new_capacity;

			if (asn_range_capacity == 0)
				new_capacity = INITIAL_ASN_RANGE_CAPACITY;
			else {
				if (asn_range_capacity > SIZE_MAX / 2) {
					fprintf(stderr, "ntpgeo: unable to allocate ASN database\n");
					fclose(f); return -1;
				}
				new_capacity = asn_range_capacity * 2;
			}
			if (new_capacity > SIZE_MAX / sizeof(*asn_ranges)) {
				fprintf(stderr, "ntpgeo: unable to allocate ASN database\n");
				fclose(f); return -1;
			}
			struct asn_range *v = realloc(asn_ranges,
			    new_capacity * sizeof(*asn_ranges));
			if (v == NULL) {
				fprintf(stderr, "ntpgeo: unable to allocate ASN database\n");
				fclose(f); return -1;
			}
			asn_ranges = v;
			asn_range_capacity = new_capacity;
		}
		asn_ranges[asn_range_count++] = r;
	}
	fclose(f);
	if (asn_range_count == 0) {
		fprintf(stderr,
		    "ntpgeo: ASN database %s contains no valid ranges "
		    "(empty or malformed-only)\n", asn_mode);
		return -1;
	}
	qsort(asn_ranges, asn_range_count, sizeof(*asn_ranges), asn_range_cmp);
	fprintf(stderr, "ntpgeo: loaded ASN database %s ranges=%llu unrouted=%llu malformed=%llu\n",
	    asn_mode, (unsigned long long)asn_range_count,
	    (unsigned long long)asn_unrouted_rows,
	    (unsigned long long)asn_malformed_rows);
	(void)line_no;
	return 0;
}

static const struct asn_range *
asn_lookup(const struct sockaddr *sa)
{
	unsigned char address[16] = {0};
	int family = sa->sa_family, width = family == AF_INET ? 4 : 16;
	ssize_t lo = 0, hi = (ssize_t)asn_range_count - 1, best = -1;
	if (family == AF_INET) memcpy(address, &((const struct sockaddr_in *)sa)->sin_addr, 4);
	else if (family == AF_INET6) memcpy(address, &((const struct sockaddr_in6 *)sa)->sin6_addr, 16);
	else return NULL;
	while (lo <= hi) {
		ssize_t mid = lo + (hi - lo) / 2;
		const struct asn_range *r = &asn_ranges[mid];
		if (r->family < family) { lo = mid + 1; continue; }
		if (r->family > family) { hi = mid - 1; continue; }
		if (memcmp(r->start, address, width) <= 0) { best = mid; lo = mid + 1; }
		else hi = mid - 1;
	}
	if (best >= 0 && memcmp(address, asn_ranges[best].end, width) <= 0)
		return &asn_ranges[best];
	return NULL;
}

static void
track_source(const struct sockaddr *sa, const char *country, time_t seen)
{
	struct live_source *src;
	const void *address;
	size_t address_len;
	char text[INET6_ADDRSTRLEN];
	uint64_t hash;

	if (sa->sa_family == AF_INET) {
		address = &((const struct sockaddr_in *)sa)->sin_addr;
		address_len = sizeof(struct in_addr);
		if (inet_ntop(AF_INET, address, text, sizeof(text)) == NULL)
			return;
	} else if (sa->sa_family == AF_INET6) {
		address = &((const struct sockaddr_in6 *)sa)->sin6_addr;
		address_len = sizeof(struct in6_addr);
		if (inet_ntop(AF_INET6, address, text, sizeof(text)) == NULL)
			return;
	} else
		return;

	hash = live_source_hash(sa->sa_family, address, address_len);
	src = live_source_lookup(sa->sa_family, address, address_len, hash);
	if (src == NULL) {
		if (live_source_ensure_capacity() == -1) {
			source_tracking_alloc_failures++;
			if (source_tracking_alloc_failures == 1)
				fprintf(stderr, "ntpgeo: unable to grow live source table: %s\n",
				    strerror(errno));
			return;
		}
		src = live_source_lookup(sa->sa_family, address, address_len, hash);
		if (src == NULL) {
			size_t index = (size_t)hash & (live_source_capacity - 1);
			while (live_sources[index].used)
				index = (index + 1) & (live_source_capacity - 1);
			src = &live_sources[index];
			memset(src, 0, sizeof(*src));
			src->used = 1;
			src->family = sa->sa_family;
			if (sa->sa_family == AF_INET)
				memcpy(&src->addr4, address, sizeof(src->addr4));
			else
				memcpy(&src->addr6, address, sizeof(src->addr6));
			strlcpy(src->text, text, sizeof(src->text));
			strlcpy(src->country, country, sizeof(src->country));
			src->first_seen = seen;
			live_source_count++;
			if (strcmp(asn_mode, "off") != 0) {
				const struct asn_range *range = asn_lookup(sa);
				if (range != NULL) {
					src->asn = range->asn;
					strlcpy(src->asn_org, range->org, sizeof(src->asn_org));
					if (src->asn != 0 && live_asn_count == live_asn_capacity) {
						size_t cap = live_asn_capacity == 0 ? 64 : live_asn_capacity * 2;
						struct live_asn *v = realloc(live_asns, cap * sizeof(*v));
						if (v == NULL) { asn_tracking_alloc_failures++; src->asn = 0; }
						else { live_asns = v; live_asn_capacity = cap; }
					}
					if (src->asn != 0) {
						struct live_asn *asn = NULL;
						for (size_t i = 0; i < live_asn_count; i++)
							if (live_asns[i].asn == src->asn) { asn = &live_asns[i]; break; }
						if (asn == NULL) {
							asn = &live_asns[live_asn_count++]; memset(asn, 0, sizeof(*asn));
							asn->asn = src->asn; strlcpy(asn->org, src->asn_org, sizeof(asn->org));
						}
						asn->sources++;
					}
				}
				if (src->asn == 0) asn_unknown++;
			}
		}
	}
	src->packets++;
	src->last_seen = seen;
	if (src->asn != 0) {
		for (size_t i = 0; i < live_asn_count; i++)
			if (live_asns[i].asn == src->asn) {
				live_asns[i].packets++;
				break;
			}
	}
}

static int
account_packet(const struct sockaddr *sa)
{
char country[CODELEN] = "??";
int family = sa->sa_family;

if (mem_minute == 0)
        mem_minute = now_minute();
int mmdb_error = MMDB_SUCCESS;
MMDB_lookup_result_s result;
struct sockaddr_storage ss;
int slot;

memset(&ss, 0, sizeof(ss));
if (family == AF_INET)
memcpy(&ss, sa, sizeof(struct sockaddr_in));
else if (family == AF_INET6)
memcpy(&ss, sa, sizeof(struct sockaddr_in6));
else {
        packets_unknown++;
        live_unknown++;
        packets_accounting_failed++;
        return -1;
}

result = MMDB_lookup_sockaddr(&mmdb,
    (const struct sockaddr *)&ss, &mmdb_error);

if (mmdb_error != MMDB_SUCCESS || !result.found_entry) {
packets_unknown++;
live_unknown++;
} else {
MMDB_entry_data_s data;

if (MMDB_get_value(&result.entry, &data,
    "country", "iso_code", NULL) == MMDB_SUCCESS &&
    data.has_data &&
    data.type == MMDB_DATA_TYPE_UTF8_STRING &&
    data.data_size == 2) {
country[0] = toupper((unsigned char)data.utf8_string[0]);
country[1] = toupper((unsigned char)data.utf8_string[1]);
country[2] = '\0';
} else {
packets_unknown++;
live_unknown++;
}
}

if (mem_minute != 0 && mem_minute != now_minute()) {
if (flush_counters() == -1) {
        packets_accounting_failed++;
        fprintf(stderr,
            "ntpgeo: rollover dropped packet minute=%llu\n",
            (unsigned long long)now_minute());
        return -1;
}
rollover_count++;
fprintf(stderr,
    "ntpgeo: rollover #%llu old_minute=%llu new_minute=%llu\n",
    (unsigned long long)rollover_count,
    (unsigned long long)mem_minute,
    (unsigned long long)now_minute());
mem_minute = now_minute();
}

slot = country_slot(country);
if (slot < 0) {
        packets_malformed++;
        packets_accounting_failed++;
        fprintf(stderr,
            "ntpgeo: accounting rejected country=%s minute=%llu\n",
            country, (unsigned long long)mem_minute);
        return -1;
}

mem[slot].total++;
if (family == AF_INET)
        mem[slot].v4++;
else
        mem[slot].v6++;

slot = country_slot_live(country);
if (slot < 0) {
        packets_malformed++;
        packets_accounting_failed++;
        fprintf(stderr, "ntpgeo: live accounting rejected country=%s\n",
            country);
        return -1;
}

live_mem[slot].total++;
if (family == AF_INET)
        live_mem[slot].v4++;
else
        live_mem[slot].v6++;
 if (live_mode)
         track_source(sa, country, time(NULL));
 packets_accounted++;
last_accounted_packet = time(NULL);
last_accounted_minute = mem_minute;
return 0;
}

static int
parse_ipv4(const u_char *p, size_t len)
{
	struct ip iphdr;
	size_t ihl;
	size_t iplen, udplen;
	uint16_t sport, dport, udp_len, frag;
	struct sockaddr_in sin;

	if (len < sizeof(struct ip))
		return -1;
	memcpy(&iphdr, p, sizeof(iphdr));
	if (iphdr.ip_v != 4)
		return -1;
	ihl = (size_t)iphdr.ip_hl * 4;
	iplen = (size_t)ntohs(iphdr.ip_len);
	frag = ntohs(iphdr.ip_off);
	if (ihl < sizeof(struct ip) || ihl > len || iplen < ihl ||
	    iplen > len || iphdr.ip_p != IPPROTO_UDP)
		return -1;
	if ((frag & (IP_OFFMASK | IP_MF)) != 0)
		return 0;
	if (iplen - ihl < sizeof(struct udphdr))
		return -1;

	memcpy(&sport, p + ihl, sizeof(sport));
	memcpy(&dport, p + ihl + 2, sizeof(dport));
	memcpy(&udp_len, p + ihl + 4, sizeof(udp_len));
	udplen = (size_t)ntohs(udp_len);
	if (udplen < sizeof(struct udphdr) || udplen > iplen - ihl)
		return -1;
	(void)sport;
	if (ntohs(dport) != 123)
		return 0;
	packets_ntp++;
	parse_ntp_header(p + ihl + sizeof(struct udphdr),
	    udplen - sizeof(struct udphdr));
	last_parsed_packet = time(NULL);
	last_parsed_minute = now_minute();

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	memcpy(&sin.sin_addr, &iphdr.ip_src, sizeof(sin.sin_addr));
	account_packet((struct sockaddr *)&sin);
	packets_ipv4++;
	return 1;
}

static int
parse_ipv6(const u_char *p, size_t len)
{
	struct ip6_hdr ip6;
	uint8_t next;
	size_t off = sizeof(struct ip6_hdr);
	size_t payload_len, udplen;
	uint16_t dport, udp_len;
	struct sockaddr_in6 sin6;

	if (len < sizeof(ip6))
		return -1;
	memcpy(&ip6, p, sizeof(ip6));
	if ((ip6.ip6_vfc >> 4) != 6)
		return -1;
	payload_len = (size_t)ntohs(ip6.ip6_plen);
	if (payload_len > len - sizeof(ip6))
		return -1;
	next = ip6.ip6_nxt;

	/*
	 * Walk common IPv6 extension headers. Fragmented/non-first packets
	 * cannot contain a UDP header and are ignored.
	 */
	while (next == IPPROTO_HOPOPTS || next == IPPROTO_ROUTING ||
	    next == IPPROTO_DSTOPTS || next == IPPROTO_AH) {
		size_t hlen;
		if (off > len || len - off < 2 ||
		    off - sizeof(ip6) > payload_len)
			return -1;
		if (next == IPPROTO_AH)
			hlen = ((size_t)p[off + 1] + 2) * 4;
		else
			hlen = ((size_t)p[off + 1] + 1) * 8;
		if (hlen < 8 || hlen > len - off ||
		    hlen > payload_len - (off - sizeof(ip6)))
			return -1;
		next = p[off];
		off += hlen;
	}

	if (next == IPPROTO_FRAGMENT) {
		if (off > len || len - off < 8 ||
		    off - sizeof(ip6) > payload_len ||
		    8 > payload_len - (off - sizeof(ip6)))
			return -1;
		return 0;
	}
	if (next != IPPROTO_UDP || off > len || len - off < sizeof(struct udphdr) ||
	    off - sizeof(ip6) > payload_len)
		return -1;

	memcpy(&dport, p + off + 2, sizeof(dport));
	memcpy(&udp_len, p + off + 4, sizeof(udp_len));
	udplen = (size_t)ntohs(udp_len);
	if (udplen < sizeof(struct udphdr) ||
	    udplen > payload_len - (off - sizeof(ip6)))
		return -1;
	if (ntohs(dport) != 123)
		return 0;
	packets_ntp++;
	parse_ntp_header(p + off + sizeof(struct udphdr),
	    udplen - sizeof(struct udphdr));
	last_parsed_packet = time(NULL);
	last_parsed_minute = now_minute();

	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_family = AF_INET6;
	memcpy(&sin6.sin6_addr, &ip6.ip6_src, sizeof(sin6.sin6_addr));
	account_packet((struct sockaddr *)&sin6);
	packets_ipv6++;
	return 1;
}

static int
parse_packet(const struct pcap_pkthdr *h, const u_char *p)
{
	int dlt = pcap_datalink(pcap_handle);
	size_t off = 0;
	uint16_t proto;

	if (h == NULL || p == NULL || h->caplen > h->len)
		return -1;
	packets_seen++;

	if (dlt == DLT_PPP_ETHER) {
		/*
		 * OpenBSD pppoe0/PPP_ETHER capture observed on OpenBSD 7.9:
		 *   0..1  PPPoE version/type + code
		 *   2..3  session ID
		 *   4..5  PPPoE payload length
		 *   6..7  PPP protocol (0x0021 IPv4 / 0x0057 IPv6)
		 *   8..   network packet
		 */
		uint16_t payload_len;
		if (h->caplen < 8)
			return -1;
		payload_len = ((uint16_t)p[4] << 8) | p[5];
		if (payload_len < 2 || (size_t)payload_len > h->caplen - 6)
			return -1;
		proto = ((uint16_t)p[6] << 8) | p[7];
		off = 8;
		if (proto == 0x0021)
			return parse_ipv4(p + off, (size_t)payload_len - 2);
		if (proto == 0x0057)
			return parse_ipv6(p + off, (size_t)payload_len - 2);
		return 0;
	}

	if (dlt == DLT_PPP) {
		if (h->caplen < 2)
			return -1;
		proto = ((uint16_t)p[0] << 8) | p[1];
		off = 2;
		if (proto == 0x0021)
			return parse_ipv4(p + off, h->caplen - off);
		if (proto == 0x0057)
			return parse_ipv6(p + off, h->caplen - off);
		return 0;
	}

	if (dlt == DLT_LOOP) {
		uint32_t af;
		if (h->caplen < 4)
			return -1;
		memcpy(&af, p, sizeof(af));
		off = 4;
		af = ntohl(af);
		if (af == AF_INET)
			return parse_ipv4(p + off, h->caplen - off);
		if (af == AF_INET6)
			return parse_ipv6(p + off, h->caplen - off);
		return 0;
	}

	if (dlt == DLT_EN10MB) {
		if (h->caplen < 14)
			return -1;
		proto = ((uint16_t)p[12] << 8) | p[13];
		off = 14;
		/* Handle one or more VLAN/QinQ headers. */
		while (proto == 0x8100 || proto == 0x88a8 || proto == 0x9100) {
			if (h->caplen < off + 4)
				return -1;
			proto = ((uint16_t)p[off + 2] << 8) | p[off + 3];
			off += 4;
		}
		if (proto == ETHERTYPE_IP)
			return parse_ipv4(p + off, h->caplen - off);
		if (proto == ETHERTYPE_IPV6)
			return parse_ipv6(p + off, h->caplen - off);
		return 0;
	}

	return -1;
}

static void
packet_cb(u_char *user, const struct pcap_pkthdr *h, const u_char *p)
{
	(void)user;
	if (parse_packet(h, p) < 0)
		packets_malformed++;
}

static int
geoip_open(void)
{
	int status = MMDB_open(geoip_path, MMDB_MODE_MMAP, &mmdb);
	if (status != MMDB_SUCCESS) {
		fprintf(stderr, "ntpgeo: cannot open GeoIP database %s: %s\n",
		    geoip_path, MMDB_strerror(status));
		return -1;
	}
	mmdb_opened = 1;
	return 0;
}

static void
geoip_close(void)
{
	if (mmdb_opened)
		MMDB_close(&mmdb);
	mmdb_opened = 0;
}

static int
capture_open(void)
{
	char errbuf[PCAP_ERRBUF_SIZE];
	struct bpf_program fp;
	int dlt;
	if (if_nametoindex(iface_name) == 0) {
		fprintf(stderr, "ntpgeo: interface %s not found\n", iface_name);
		return -1;
	}

	pcap_handle = pcap_create(iface_name, errbuf);
	if (pcap_handle == NULL) {
		fprintf(stderr, "ntpgeo: pcap_create: %s\n", errbuf);
		return -1;
	}

	if (pcap_set_snaplen(pcap_handle, 128) != 0 ||
	    pcap_set_promisc(pcap_handle, 0) != 0 ||
	    pcap_set_timeout(pcap_handle, 1000) != 0) {
		fprintf(stderr, "ntpgeo: pcap configuration failed\n");
		pcap_close(pcap_handle);
		pcap_handle = NULL;
		return -1;
	}
	if (pcap_set_buffer_size(pcap_handle, (int)bpf_buffer_size) != 0) {
		if (bpf_option_seen) {
			fprintf(stderr, "ntpgeo: pcap_set_buffer_size: %s\n",
			    pcap_geterr(pcap_handle));
			pcap_close(pcap_handle);
			pcap_handle = NULL;
			return -1;
		}
		fprintf(stderr,
		    "ntpgeo: warning: pcap_set_buffer_size failed for default "
		    "16M buffer: %s; using system default\n",
		    pcap_geterr(pcap_handle));
	}

	if (pcap_activate(pcap_handle) != 0) {
		fprintf(stderr, "ntpgeo: pcap_activate: %s\n",
		    pcap_geterr(pcap_handle));
		pcap_close(pcap_handle);
		pcap_handle = NULL;
		return -1;
	}

	dlt = pcap_datalink(pcap_handle);
	if (dlt < 0) {
		fprintf(stderr, "ntpgeo: pcap_datalink: %s\n",
		    pcap_geterr(pcap_handle));
		pcap_close(pcap_handle);
		pcap_handle = NULL;
		return -1;
	}

	fprintf(stderr, "ntpgeo: capturing NTP on %s, DLT=%d (%s)\n",
	    iface_name, dlt, pcap_datalink_val_to_name(dlt));

	if (pcap_compile(pcap_handle, &fp,
	    "udp dst port 123", 1, PCAP_NETMASK_UNKNOWN) == -1) {
		fprintf(stderr, "ntpgeo: pcap_compile: %s\n",
		    pcap_geterr(pcap_handle));
		return -1;
	}
	if (pcap_setfilter(pcap_handle, &fp) == -1) {
		fprintf(stderr, "ntpgeo: pcap_setfilter: %s\n",
		    pcap_geterr(pcap_handle));
		pcap_freecode(&fp);
		return -1;
	}
	pcap_freecode(&fp);
	return 0;
}

static void
capture_stats(const char *reason)
{
	struct pcap_stat ps;
	uint32_t interval_drop = 0;

	if (pcap_handle == NULL || pcap_stats(pcap_handle, &ps) != 0)
		return;
	if (stats_last_bpf_time != 0 && ps.ps_drop >= stats_last_bpf_drop)
		interval_drop = ps.ps_drop - stats_last_bpf_drop;
	stats_last_bpf_drop = ps.ps_drop;
	stats_last_bpf_time = time(NULL);
	fprintf(stderr,
	    "ntpgeo: pcap stats reason=%s recv=%u drop=%u drop_interval=%u "
	    "parsed=%llu accounted=%llu current_minute=%llu\n",
	    reason, ps.ps_recv, ps.ps_drop, interval_drop,
	    (unsigned long long)packets_ntp,
	    (unsigned long long)packets_accounted,
	    (unsigned long long)mem_minute);
}

static void
capture_close(void)
{
	if (pcap_handle != NULL) {
		capture_stats("shutdown");
		pcap_close(pcap_handle);
	}
	pcap_handle = NULL;
	free(live_sources);
	live_sources = NULL;
	live_source_capacity = 0;
	live_source_count = 0;
	free(live_asns);
	live_asns = NULL;
	live_asn_capacity = 0;
	live_asn_count = 0;
	free(asn_ranges);
	asn_ranges = NULL;
	asn_range_count = 0;
	asn_range_capacity = 0;
}

static void print_live_countries(uint64_t *, time_t *, uint32_t *, time_t *);

static int
run_capture(int live)
{
        live_mode = live;
        time_t last_report = 0;
        time_t rate_time = 0;
        uint64_t rate_total = 0;
		uint32_t last_bpf_drop = 0;
		time_t bpf_drop_time = 0;
		time_t last_stats = 0;
		int fatal = 0;

		fprintf(stderr, "ntpgeo: opening SQLite database\n");
		if (db_open() == -1)
			return 1;
		fprintf(stderr, "ntpgeo: opening GeoIP database\n");
		if (geoip_open() == -1) {
			db_close();
			return 1;
		}
		fprintf(stderr, "ntpgeo: checking/updating ASN database\n");
		(void)asn_provision();
		fprintf(stderr, "ntpgeo: loading ASN ranges\n");
		if (asn_load() == -1) {
			geoip_close(); db_close(); return 1;
		}
		fprintf(stderr, "ntpgeo: opening packet capture\n");
		if (capture_open() == -1) {
			geoip_close();
			db_close();
			return 1;
		}
		last_flush = (uint64_t)time(NULL);
		mem_minute = now_minute();
		live_start = time(NULL);
		fprintf(stderr, "ntpgeo: applying sandbox\n");
		if (apply_sandbox(1, live) == -1) {
			capture_close();
			geoip_close();
			db_close();
			return 1;
		}
		fprintf(stderr, "ntpgeo: startup complete; starting capture in 1 second\n");
		sleep(1);

        while (!stop_requested) {
				int rc = pcap_dispatch(pcap_handle, CAPTURE_BATCH, packet_cb, NULL);
                time_t now = time(NULL);

			if (rc < 0 && rc != PCAP_ERROR_BREAK) {
				fprintf(stderr, "ntpgeo: pcap_dispatch: %s\n",
				    pcap_geterr(pcap_handle));
				fatal = 1;
				break;
			}
			if (verbose)
				fprintf(stderr, "ntpgeo: pcap_dispatch returned %d\n", rc);

                if (live && now - last_report >= update_interval) {
                        print_live_countries(&rate_total, &rate_time, &last_bpf_drop, &bpf_drop_time);
                        last_report = now;
                }

			if (mem_minute != 0 && mem_minute != now_minute()) {
				if (flush_counters() == -1)
				{
					fatal = 1;
					break;
				}
				fprintf(stderr,
				    "ntpgeo: idle minute advance old_minute=%llu "
				    "new_minute=%llu\n",
				    (unsigned long long)mem_minute,
				    (unsigned long long)now_minute());
				mem_minute = now_minute();
			}

                if ((uint64_t)now - last_flush >= FLUSH_INTERVAL) {
				if (flush_counters() == -1) {
					fatal = 1;
					break;
				}

				if ((uint64_t)now % 3600 < FLUSH_INTERVAL)
					if (purge_old() == -1)
						fatal = 1;
			}

			if (now - last_stats >= FLUSH_INTERVAL) {
				if (verbose)
					capture_stats("periodic");
				last_stats = now;
			}
		}

		if (flush_counters() == -1) {
			fatal = 1;
			fprintf(stderr, "ntpgeo: shutdown flush failed\n");
		}
		fprintf(stderr,
		    "ntpgeo: stopped seen=%llu parsed=%llu accounted=%llu "
		    "accounting_failed=%llu flushes=%llu/%llu failures=%llu "
		    "rollovers=%llu last_parsed=%lld/%llu last_accounted=%lld/%llu\n",
		    (unsigned long long)packets_seen,
		    (unsigned long long)packets_ntp,
		    (unsigned long long)packets_accounted,
		    (unsigned long long)packets_accounting_failed,
		    (unsigned long long)flush_successes,
		    (unsigned long long)flush_attempts,
		    (unsigned long long)flush_failures,
		    (unsigned long long)rollover_count,
		    (long long)last_parsed_packet,
		    (unsigned long long)last_parsed_minute,
		    (long long)last_accounted_packet,
		    (unsigned long long)last_accounted_minute);

        if (live)
                printf("\n");

        capture_close();
        geoip_close();
        db_close();
		return fatal ? 1 : 0;
}

struct row {
	char country[CODELEN];
	uint64_t count;
	double pct;
};

static int
cmp_row_desc(const void *a, const void *b)
{
	const struct row *ra = a, *rb = b;
	if (ra->count < rb->count) return 1;
	if (ra->count > rb->count) return -1;
	return strcmp(ra->country, rb->country);
}

static int
cmp_source_desc(const void *a, const void *b)
{
	const struct live_source *const *sa = a, *const *sb = b;
	if ((*sa)->packets < (*sb)->packets)
		return 1;
	if ((*sa)->packets > (*sb)->packets)
		return -1;
	return strcmp((*sa)->text, (*sb)->text);
}

static int
cmp_asn_desc(const void *a, const void *b)
{
	const struct live_asn *const *aa = a, *const *bb = b;
	if ((*aa)->packets < (*bb)->packets)
		return 1;
	if ((*aa)->packets > (*bb)->packets)
		return -1;
	return (*aa)->asn > (*bb)->asn ? 1 : (*aa)->asn < (*bb)->asn ? -1 : 0;
}

/* Return a string field width that cannot extend beyond the terminal row. */
static int
live_field_width(int available, int minimum)
{
	if (available < minimum)
		return available > 0 ? available : 0;
	return available;
}

static void
refresh_live_top_cache(time_t now)
{
	const struct live_source *sources[TOP_LIVE_SOURCES];
	const struct live_asn *asns[TOP_LIVE_ASNS];
	int nsources = 0, nasns = 0;
	if (top_cache_time != 0 && now - top_cache_time < TOP_CACHE_REFRESH)
		return;
	for (size_t i = 0; i < live_source_capacity; i++) {
		const struct live_source *src = &live_sources[i];
		if (!src->used) continue;
		if (nsources < TOP_LIVE_SOURCES)
			sources[nsources++] = src;
		else if (cmp_source_desc(&src, &sources[nsources - 1]) < 0)
			sources[nsources - 1] = src;
		qsort(sources, (size_t)nsources, sizeof(sources[0]), cmp_source_desc);
	}
	for (size_t i = 0; i < live_asn_count; i++) {
		const struct live_asn *asn = &live_asns[i];
		if (nasns < TOP_LIVE_ASNS)
			asns[nasns++] = asn;
		else if (cmp_asn_desc(&asn, &asns[nasns - 1]) < 0)
			asns[nasns - 1] = asn;
		qsort(asns, (size_t)nasns, sizeof(asns[0]), cmp_asn_desc);
	}
	for (int i = 0; i < nsources; i++) cached_sources[i] = *sources[i];
	for (int i = 0; i < nasns; i++) cached_asns[i] = *asns[i];
	cached_source_count = nsources;
	cached_asn_count = nasns;
	top_cache_time = now;
}

static void
print_live_countries(uint64_t *last_total, time_t *last_time, uint32_t *last_bpf_drop, time_t *bpf_drop_time)
{
	struct row rows[NCOUNTRY];
	const struct live_source *sources[TOP_LIVE_SOURCES];
	const struct live_asn *asns[TOP_LIVE_ASNS];
	int nrows = 0;
	int nsources = 0;
	int nasns = 0;
        uint64_t total = 0;
        uint64_t live_v4 = 0;
        uint64_t live_v6 = 0;
	uint32_t bpf_recv = 0;
	uint32_t bpf_drop = 0;
	uint32_t bpf_drop_interval = 0;
		double bpf_drop_rate = 0.0;
		double bpf_drop_pct = 0.0;
        double instant_rate = 0.0;
		time_t now = time(NULL);
	int compact, wide, top_limit;

	if (resize_requested || top_cache_time == 0)
		update_terminal_size();
	if (output_mode == OUTPUT_AUTO)
		compact = !isatty(STDOUT_FILENO) || terminal_height < 40;
	else
		compact = output_mode == OUTPUT_COMPACT || output_mode == OUTPUT_PLAIN;
	wide = !compact && (output_mode == OUTPUT_FULL || terminal_width >= 140);
	top_limit = compact ? 8 : 15;
	refresh_live_top_cache(now);
	for (int i = 0; i < cached_source_count; i++) sources[nsources++] = &cached_sources[i];
	for (int i = 0; i < cached_asn_count; i++) asns[nasns++] = &cached_asns[i];


        for (int i = 0; i < NCOUNTRY; i++) {
                if (live_mem[i].total == 0)
                        continue;

                strlcpy(rows[nrows].country, live_mem[i].code,
                    sizeof(rows[nrows].country));
                rows[nrows].count = live_mem[i].total;
                total += live_mem[i].total;
                live_v4 += live_mem[i].v4;
                live_v6 += live_mem[i].v6;
                nrows++;
        }

        for (int i = 0; i < nrows; i++)
                rows[i].pct = ((double)rows[i].count * 100.0) /
                    (double)total;

        qsort(rows, (size_t)nrows, sizeof(rows[0]), cmp_row_desc);

        if (*last_time != 0 && now > *last_time &&
            total >= *last_total) {
                instant_rate = (double)(total - *last_total) /
                    (double)(now - *last_time);
        }

        *last_total = total;
        *last_time = now;

        if (pcap_handle != NULL) {
                struct pcap_stat ps;

                if (pcap_stats(pcap_handle, &ps) == 0) {
                        bpf_recv = ps.ps_recv;
                        bpf_drop = ps.ps_drop;
                        if ((uint64_t)bpf_recv + bpf_drop != 0)
                                bpf_drop_pct = (double)bpf_drop * 100.0 /
                                    (double)((uint64_t)bpf_recv + bpf_drop);
if (*bpf_drop_time != 0 &&
    now > *bpf_drop_time &&
    bpf_drop >= *last_bpf_drop) {
					bpf_drop_interval = bpf_drop - *last_bpf_drop;
					bpf_drop_rate =
    (double)(bpf_drop - *last_bpf_drop) /
    (double)(now - *bpf_drop_time);
}

*last_bpf_drop = bpf_drop;
*bpf_drop_time = now;
                }
        }

	if (output_mode != OUTPUT_PLAIN && isatty(STDOUT_FILENO))
		printf("\033[H\033[J");
	if (total == 0)
		printf("Waiting for NTP requests...\n\n");

        printf("Requests: %llu",
            (unsigned long long)total);

        if (live_start != 0) {
                unsigned long long elapsed =
                    (now > live_start) ?
                    (unsigned long long)(now - live_start) : 1ULL;
                double avg_rate = (double)total / (double)elapsed;

                printf("    Rate: %.0f/sec avg    %.0f/sec now",
                    avg_rate, instant_rate);
        }

        printf("\n\n");

        printf("%-4s %-10s %16s %10s\n",
            "Rank", "Country", "Requests", "Share");
        printf("%-4s %-10s %16s %10s\n",
            "----", "----------", "----------------", "----------");

	int limit = nrows < (compact ? 8 : 15) ? nrows : (compact ? 8 : 15);

        for (int i = 0; i < limit; i++) {
                printf("%-4d %-10s %16llu %9.2f%%\n",
                    i + 1,
                    rows[i].country,
                    (unsigned long long)rows[i].count,
                    rows[i].pct);
        }

	printf("\nTraffic/source summary\n");
	printf("%-32s %s\n", "Statistic", "Value");
	printf("%-32s %s\n", "--------------------------------", "----------------");
	printf("%-32s %llu\n", "IPv4 requests",
            (unsigned long long)live_v4);
	printf("%-32s %llu\n", "IPv6 requests",
            (unsigned long long)live_v6);
	printf("%-32s %llu\n", "GeoIP unknown",
            (unsigned long long)live_unknown);
	printf("%-32s %llu\n", "Unique sources", (unsigned long long)live_source_count);
	printf("%-32s %llu\n", "Source allocation failures",
            (unsigned long long)source_tracking_alloc_failures);
	printf("%-32s %llu\n", "ASN unknown sources", (unsigned long long)asn_unknown);
	printf("%-32s %llu\n", "ASN allocation failures",
            (unsigned long long)asn_tracking_alloc_failures);
	printf("%-32s %llu\n", "ASN malformed database rows",
            (unsigned long long)asn_malformed_rows);
	printf("%-32s %llu\n", "ASN unrouted database rows",
            (unsigned long long)asn_unrouted_rows);

	if (!wide) {
	int org_width = live_field_width(terminal_width - 59, 1);
	printf("\nTop ASNs:\n");
	printf("%-4s %-12s %12s %9s %12s %.*s\n", "Rank", "ASN", "Sources",
	    "Packets", "Share", org_width, "Organization");
	for (int i = 0; i < nasns; i++)
		printf("%-4d %-12u %12llu %9llu %11.2f%% %.*s\n", i + 1,
		    asns[i]->asn, (unsigned long long)asns[i]->sources,
		    (unsigned long long)asns[i]->packets,
		    total == 0 ? 0.0 : (double)asns[i]->packets * 100.0 /
		    (double)total, org_width,
		    asns[i]->org[0] ? asns[i]->org : "unknown");

	printf("\nTop source addresses:\n");
	int source_width = live_field_width(terminal_width - 105, 1);
	int source_timestamps = terminal_width >= 105;
	printf("%-4s %-*.*s %12s %12s %9s %-7s", "Rank", source_width,
	    source_width, "Source",
	    "ASN", "Packets", "Share", "Country");
	if (source_timestamps)
		printf(" %19s %19s", "First seen", "Last seen");
	printf("\n");
	for (int i = 0; i < nsources && i < top_limit; i++) {
		char asn[16], first_seen[32], last_seen[32];
		struct tm tm_seen;
		if (sources[i]->asn != 0)
			snprintf(asn, sizeof(asn), "%u", sources[i]->asn);
		else
			strlcpy(asn, "unknown", sizeof(asn));
		if (localtime_r(&sources[i]->first_seen, &tm_seen) != NULL)
			strftime(first_seen, sizeof(first_seen), "%Y-%m-%d %H:%M:%S", &tm_seen);
		else
			strlcpy(first_seen, "unknown", sizeof(first_seen));
		if (localtime_r(&sources[i]->last_seen, &tm_seen) != NULL)
			strftime(last_seen, sizeof(last_seen), "%Y-%m-%d %H:%M:%S", &tm_seen);
		else
			strlcpy(last_seen, "unknown", sizeof(last_seen));
		printf("%-4d %-*.*s %12s %12llu %8.2f%% %-7s", i + 1,
		    source_width, source_width,
		    sources[i]->text, asn, (unsigned long long)sources[i]->packets,
		    total == 0 ? 0.0 : (double)sources[i]->packets * 100.0 /
		    (double)total, sources[i]->country);
		if (source_timestamps)
			printf(" %19s %19s", first_seen, last_seen);
		printf("\n");
	}
	} else {
		int panel_width = (terminal_width - 3) / 2;
		int left_org_width = live_field_width(panel_width - 53, 1);
		int right_source_width = live_field_width(panel_width - 49, 1);
		int show_timestamps = panel_width >= 105;
		if (show_timestamps)
			right_source_width = live_field_width(panel_width - 87, 1);
		printf("\n%-*s %-*s\n", panel_width, "Top ASNs", panel_width,
		    "Top source addresses");
		printf("%-4s %-10s %9s %9s %8s %-*s   %-4s %-*s %8s %8s %7s %-2s",
		    "Rank", "ASN", "Sources", "Packets", "Share", left_org_width,
		    "Organization", "Rank", right_source_width, "Source", "ASN",
		    "Packets", "Share", "Country");
		if (show_timestamps)
			printf(" %19s %19s", "First seen", "Last seen");
		printf("\n");
		for (int i = 0; i < top_limit && (i < nasns || i < nsources); i++) {
			if (i < nasns) {
				printf("%-4d %-10u %9llu %9llu %7.2f%% %-*.*s", i + 1,
				    asns[i]->asn, (unsigned long long)asns[i]->sources,
				    (unsigned long long)asns[i]->packets,
				    total == 0 ? 0.0 : (double)asns[i]->packets * 100.0 /
				    (double)total, left_org_width, left_org_width,
				    asns[i]->org[0] ? asns[i]->org : "unknown");
			} else
				printf("%*s", panel_width, "");
			if (i < nsources) {
				char asn[16], first_seen[32], last_seen[32];
				struct tm tm_seen;
				if (sources[i]->asn != 0)
					snprintf(asn, sizeof(asn), "%u", sources[i]->asn);
				else
					strlcpy(asn, "unknown", sizeof(asn));
				if (localtime_r(&sources[i]->first_seen, &tm_seen) != NULL)
					strftime(first_seen, sizeof(first_seen), "%Y-%m-%d %H:%M:%S", &tm_seen);
				else
					strlcpy(first_seen, "unknown", sizeof(first_seen));
				if (localtime_r(&sources[i]->last_seen, &tm_seen) != NULL)
					strftime(last_seen, sizeof(last_seen), "%Y-%m-%d %H:%M:%S", &tm_seen);
				else
					strlcpy(last_seen, "unknown", sizeof(last_seen));
				printf("   %-4d %-*.*s %8s %8llu %6.2f%% %-7s", i + 1,
				    right_source_width, right_source_width, sources[i]->text, asn,
				    (unsigned long long)sources[i]->packets,
				    total == 0 ? 0.0 : (double)sources[i]->packets * 100.0 /
				    (double)total, sources[i]->country);
				if (show_timestamps)
					printf(" %19s %19s", first_seen, last_seen);
			}
			printf("\n");
		}
	}

	printf("\nNTP summary\n");
	printf("%-32s %s\n", "Statistic", "Value");
	printf("%-32s %s\n", "--------------------------------", "----------------");
	{
		char versions[256] = "", modes[256] = "", strata[512] = "";
		size_t used;

		for (int i = 1; i < NTP_VERSION_MAX; i++)
			if (ntp_versions[i] != 0) {
				used = strlen(versions);
				snprintf(versions + used, sizeof(versions) - used,
				    "%sv%d=%llu", used ? " " : "", i,
				    (unsigned long long)ntp_versions[i]);
			}
		for (int i = 1; i < NTP_MODE_MAX; i++)
			if (ntp_modes[i] != 0) {
				used = strlen(modes);
				snprintf(modes + used, sizeof(modes) - used,
				    "%sm%d=%llu", used ? " " : "", i,
				    (unsigned long long)ntp_modes[i]);
			}
		for (int i = 0; i <= 16; i++)
			if (ntp_strata[i] != 0) {
				used = strlen(strata);
				snprintf(strata + used, sizeof(strata) - used,
				    "%ss%d=%llu", used ? " " : "", i,
				    (unsigned long long)ntp_strata[i]);
			}
		if (versions[0] == '\0') strlcpy(versions, "none", sizeof(versions));
		if (modes[0] == '\0') strlcpy(modes, "none", sizeof(modes));
		if (strata[0] == '\0') strlcpy(strata, "none", sizeof(strata));
		printf("%-32s %s\n", "Versions", versions);
		printf("%-32s %s\n", "Modes", modes);
		printf("%-32s %s\n", "Strata", strata);
	}

	printf("%-32s %llu\n", "Packets seen",
            (unsigned long long)packets_seen);
	printf("%-32s %llu\n", "NTP packets",
            (unsigned long long)packets_ntp);
	printf("%-32s %llu\n", "Malformed",
            (unsigned long long)packets_malformed);
	printf("%-32s %llu\n", "NTP truncated",
            (unsigned long long)ntp_truncated);
	printf("%-32s %llu\n", "NTP invalid",
            (unsigned long long)ntp_invalid);

	printf("\nCapture health\n");
	printf("%-32s %s\n", "Statistic", "Value");
	printf("%-32s %s\n", "--------------------------------", "----------------");
	printf("%-32s %u\n", "BPF ps_recv", bpf_recv);
	printf("%-32s %u\n", "BPF ps_drop", bpf_drop);
	printf("%-32s %u\n", "BPF drops this interval", bpf_drop_interval);
	printf("%-32s %.2f/sec\n", "BPF drop rate", bpf_drop_rate);
	printf("%-32s %.4f%%\n", "BPF drop pct", bpf_drop_pct);

        fflush(stdout);
}

static int
valid_hours(int h)
{
	return h == 1 || h == 6 || h == 12 || h == 24 || h == 48 || h == 72;
}

static int
query_rows(int hours, struct row *rows, int *nrows, uint64_t *total)
{
	uint64_t newest = 0;
	uint64_t cutoff;
	uint64_t end;
	*nrows = 0;
	*total = 0;

	/*
	 * Anchor historical reports to the newest complete minute
	 * actually present in the database. This prevents the report
	 * window from moving ahead of the captured data when capture
	 * has recently stopped or the database is being flushed.
	 */
	{
		const char *latest_sql =
			"SELECT MAX(minute) FROM minute_stats";
		sqlite3_stmt *latest;

		if (sqlite3_prepare_v2(db, latest_sql, -1, &latest, NULL) !=
		    SQLITE_OK) {
			fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
			return -1;
		}

		int latest_rc = sqlite3_step(latest);
		if (latest_rc == SQLITE_ROW &&
		    sqlite3_column_type(latest, 0) != SQLITE_NULL)
			newest = (uint64_t)sqlite3_column_int64(latest, 0);
		else if (latest_rc != SQLITE_ROW && latest_rc != SQLITE_DONE) {
			fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
			sqlite3_finalize(latest);
			return -1;
		}

		sqlite3_finalize(latest);
	}

	if (newest == 0)
		return 0;

	end = newest + 1;
	cutoff = newest > (uint64_t)hours * 60 ?
	    newest - (uint64_t)hours * 60 : 0;
	sqlite3_stmt *st;
	const char *sql =
	    "SELECT country,SUM(packets) FROM traffic "
	    "WHERE minute >= ? AND minute < ? GROUP BY country";

	if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
		return -1;
	}
	if (sqlite3_bind_int64(st, 1, (sqlite3_int64)cutoff) != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
		sqlite3_finalize(st);
		return -1;
	}
	if (sqlite3_bind_int64(st, 2, (sqlite3_int64)end) != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
		sqlite3_finalize(st);
		return -1;
	}

	int rc;
	while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
		const unsigned char *c = sqlite3_column_text(st, 0);
		uint64_t n = (uint64_t)sqlite3_column_int64(st, 1);
		if (*nrows < NCOUNTRY) {
			strlcpy(rows[*nrows].country, c ? (const char *)c : "??",
			    sizeof(rows[*nrows].country));
			rows[*nrows].count = n;
			(*nrows)++;
		}
		*total += n;
	}
	sqlite3_finalize(st);
	if (rc != SQLITE_DONE) {
		fprintf(stderr, "ntpgeo: sqlite query: %s\n", sqlite3_errmsg(db));
		return -1;
	}

	for (int i = 0; i < *nrows; i++)
		rows[i].pct = *total ? (100.0 * rows[i].count / *total) : 0.0;

	qsort(rows, *nrows, sizeof(rows[0]), cmp_row_desc);
	return 0;
}

static int
report_top(int hours, int limit)
{
	struct row rows[NCOUNTRY];
	int n;
	uint64_t total;

	if (!valid_hours(hours)) {
		fprintf(stderr, "ntpgeo: hours must be one of 1,6,12,24,48,72\n");
		return 1;
	}
	if (db_open() == -1)
		return 1;
	if (apply_sandbox(0, 0) == -1) {
		db_close();
		return 1;
	}
	if (query_rows(hours, rows, &n, &total) == -1) {
		db_close();
		return 1;
	}

	printf("NTP REQUEST ORIGINS - LAST %dh\n\n", hours);
	printf("%-4s %-8s %16s %10s\n", "Rank", "Country", "Requests", "Share");
	printf("%-4s %-8s %16s %10s\n", "----", "--------", "----------------", "----------");

	if (limit > n) limit = n;
	for (int i = 0; i < limit; i++)
		printf("%-4d %-8s %16llu %9.2f%%\n", i + 1,
		    rows[i].country, (unsigned long long)rows[i].count,
		    rows[i].pct);

	printf("\nTotal requests: %llu\n", (unsigned long long)total);
	db_close();
	return 0;
}

static int
report_countries(void)
{
        const int periods[6] = {1, 6, 12, 24, 48, 72};
        const char *period_names[6] =
            {"1h", "6h", "12h", "24h", "48h", "72h"};

        struct country_report {
                char code[CODELEN];
                uint64_t values[6];
        };

        struct country_report countries[NCOUNTRY];
        uint64_t totals[6] = {0};
        uint64_t coverage[6] = {0};
        uint64_t now = 0;
        uint64_t oldest = 0;
        uint64_t newest = 0;
        uint64_t present_minutes = 0;
        int nc = 0;
        int valid_windows = 0;
        int sort_period = -1;
        int top_n = 15;
        sqlite3_stmt *q;

        /*
         * countries currently has no option parser of its own, so
         * keep the historical report at the default top 15.
         *
         * The full data remains in SQLite and can be queried directly.
         */
        (void)top_n;

        if (db_open() == -1)
                return 1;
	if (apply_sandbox(0, 0) == -1) {
		db_close();
		return 1;
	}

        /*
         * Find the actual history range.
         */
		if (sqlite3_prepare_v2(db,
		    "SELECT MIN(minute),MAX(minute) FROM minute_stats",
            -1, &q, NULL) != SQLITE_OK) {
			fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
			db_close();
			return 1;
		}

                int rc = sqlite3_step(q);
                if (rc == SQLITE_ROW) {
                        if (sqlite3_column_type(q, 0) != SQLITE_NULL)
                                oldest = (uint64_t)
                                    sqlite3_column_int64(q, 0);

                        if (sqlite3_column_type(q, 1) != SQLITE_NULL)
                                newest = (uint64_t)
                                    sqlite3_column_int64(q, 1);
                }

                sqlite3_finalize(q);
                if (rc != SQLITE_ROW && rc != SQLITE_DONE) {
				fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
				db_close();
				return 1;
			}

        /*
         * Anchor historical reporting to the newest bucket actually
         * present in the database, rather than the current wall clock.
         *
         * The SQL windows use an exclusive upper bound, so adding one
         * minute includes the newest recorded bucket.
         */
        if (newest != 0)
                now = newest + 1;
        else
                now = now_minute();

        /*
         * Count minute buckets in each reporting window.
         *
         * A window is valid only when every expected minute bucket
         * exists. Missing buckets are never fabricated as zeroes.
         */
        for (int j = 0; j < 6; j++) {
                const char *sql =
					"SELECT COUNT(DISTINCT minute) FROM minute_stats "
                    "WHERE minute >= ? AND minute < ?";

                if (sqlite3_prepare_v2(db, sql, -1, &q, NULL) !=
                    SQLITE_OK) {
				fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
				db_close();
				return 1;
			}

                if (sqlite3_bind_int64(q, 1,
                    (sqlite3_int64)(now - periods[j] * 60)) != SQLITE_OK ||
                    sqlite3_bind_int64(q, 2,
                    (sqlite3_int64)now) != SQLITE_OK) {
				fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
				sqlite3_finalize(q);
				db_close();
				return 1;
			}

                int rc = sqlite3_step(q);
                if (rc == SQLITE_ROW)
                        coverage[j] =
                            (uint64_t)sqlite3_column_int64(q, 0);

                sqlite3_finalize(q);
				if (rc != SQLITE_ROW && rc != SQLITE_DONE) {
					fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
					db_close();
					return 1;
				}

                if (coverage[j] >=
                    (uint64_t)(periods[j] * 60)) {
                        valid_windows++;

                        /*
                         * The shortest complete window is used for
                         * ranking. Normally this is the 1h window.
                         */
                        if (sort_period == -1)
                                sort_period = j;
                }
        }

        /*
         * Number of recorded buckets in the 72-hour retention window.
         */
	        if (sqlite3_prepare_v2(db,
				"SELECT COUNT(DISTINCT minute) FROM minute_stats "
            "WHERE minute >= ? AND minute < ?",
            -1, &q, NULL) != SQLITE_OK) {
				fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
				db_close();
				return 1;
		}

                if (sqlite3_bind_int64(q, 1,
                    (sqlite3_int64)(now - 72 * 60)) != SQLITE_OK ||
                    sqlite3_bind_int64(q, 2,
                    (sqlite3_int64)now) != SQLITE_OK) {
				fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
				sqlite3_finalize(q);
				db_close();
				return 1;
			}

                if (sqlite3_step(q) == SQLITE_ROW)
                        present_minutes =
                            (uint64_t)sqlite3_column_int64(q, 0);

                sqlite3_finalize(q);

        printf("NTP REQUESTS BY COUNTRY\n\n");

        if (newest >= oldest && newest != 0) {
                uint64_t minutes = newest - oldest + 1;

                printf("History span:       %llu h %llu m\n",
                    (unsigned long long)(minutes / 60),
                    (unsigned long long)(minutes % 60));
        } else {
                printf("History span:       0 m\n");
        }

        printf("Recorded minutes:    %8llu\n",
            (unsigned long long)present_minutes);

        printf("72h coverage:        %8.1f%%\n\n",
            100.0 * (double)present_minutes / 4320.0);

        if (valid_windows == 0) {
                printf("No complete reporting windows available yet.\n\n");
                printf("The 1h window requires 60 consecutive "
                    "minute buckets.\n");
                printf("Continue collecting data until a complete "
                    "window is available.\n");

                db_close();
                return 0;
        }

        /*
         * Build the country list from all traffic in the 72-hour
         * history currently retained.
         */
        if (sqlite3_prepare_v2(db,
            "SELECT country FROM traffic "
            "WHERE minute >= ? AND minute < ? "
            "GROUP BY country",
            -1, &q, NULL) != SQLITE_OK) {
			fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
			db_close();
			return 1;
		}

                if (sqlite3_bind_int64(q, 1,
                    now > 72 * 60 ? (sqlite3_int64)(now - 72 * 60) : 0) != SQLITE_OK ||
                    sqlite3_bind_int64(q, 2, (sqlite3_int64)now) != SQLITE_OK) {
				fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
				sqlite3_finalize(q);
				db_close();
				return 1;
			}

                int list_rc = SQLITE_OK;
                while ((list_rc = sqlite3_step(q)) == SQLITE_ROW) {

                        const unsigned char *c =
                            sqlite3_column_text(q, 0);

						if (c && nc < NCOUNTRY)
                                strlcpy(countries[nc++].code,
                                    (const char *)c, CODELEN);
                }

                sqlite3_finalize(q);
				if (list_rc != SQLITE_DONE) {
					fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
					db_close();
					return 1;
				}

        /*
         * Fetch the totals for each complete reporting window.
         */
        for (int i = 0; i < nc; i++) {
                memset(countries[i].values, 0,
                    sizeof(countries[i].values));

                for (int j = 0; j < 6; j++) {
                        const char *sql =
                            "SELECT COALESCE(SUM(packets),0) "
                            "FROM traffic "
                            "WHERE country=? "
                            "AND minute>=? AND minute<?";

                        if (coverage[j] <
                            (uint64_t)(periods[j] * 60))
                                continue;

                        if (sqlite3_prepare_v2(db, sql, -1,
                            &q, NULL) != SQLITE_OK) {
						fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
						db_close();
						return 1;
					}

                        if (sqlite3_bind_text(q, 1,
                            countries[i].code, -1, SQLITE_STATIC) != SQLITE_OK ||
                            sqlite3_bind_int64(q, 2,
                            (sqlite3_int64)(now - periods[j] * 60)) != SQLITE_OK ||
                            sqlite3_bind_int64(q, 3,
                            (sqlite3_int64)now) != SQLITE_OK) {
						fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
						sqlite3_finalize(q);
						db_close();
						return 1;
					}

                        int rc = db_report_step(q);
                        if (rc == SQLITE_ROW)
                                countries[i].values[j] =
                                    (uint64_t)
                                    sqlite3_column_int64(q, 0);

                        sqlite3_finalize(q);
						if (rc < 0) {
							db_close();
							return 1;
						}
                }
        }

        /*
         * Sort descending by the shortest complete window.
         */
        if (sort_period >= 0) {
                for (int i = 0; i < nc - 1; i++) {
                        for (int j = i + 1; j < nc; j++) {
                                if (countries[j].values[sort_period] >
                                    countries[i].values[sort_period]) {
                                        struct country_report tmp;

                                        tmp = countries[i];
                                        countries[i] = countries[j];
                                        countries[j] = tmp;
                                }
                        }
                }
        }

        printf("Complete windows:");

        for (int j = 0; j < 6; j++) {
                if (coverage[j] >=
                    (uint64_t)(periods[j] * 60))
                        printf(" %s", period_names[j]);
        }

        printf("\n\n");

        /*
         * Print only the complete windows.
         */
        printf("%-8s", "Country");

        for (int j = 0; j < 6; j++) {
                if (coverage[j] >=
                    (uint64_t)(periods[j] * 60))
                        printf(" %14s", period_names[j]);
        }

        printf("\n");

        printf("%-8s", "--------");

        for (int j = 0; j < 6; j++) {
                if (coverage[j] >=
                    (uint64_t)(periods[j] * 60))
                        printf(" %14s", "--------------");
        }

        printf("\n");

        /*
         * Show the top 15 countries.
         */
        int printed = 0;

        for (int i = 0; i < nc && printed < 15; i++) {
                if (sort_period >= 0 &&
                    countries[i].values[sort_period] == 0)
                        continue;

                printf("%-8s", countries[i].code);

                for (int j = 0; j < 6; j++) {
                        if (coverage[j] >=
                            (uint64_t)(periods[j] * 60)) {
                                printf(" %14llu",
                                    (unsigned long long)
                                    countries[i].values[j]);

                                totals[j] +=
                                    countries[i].values[j];
                        }
                }

                printf("\n");
                printed++;
        }

        /*
         * Calculate and display traffic represented by countries
         * outside the displayed top 15.
         */
        int have_other = 0;

        for (int j = 0; j < 6; j++) {
                if (coverage[j] <
                    (uint64_t)(periods[j] * 60))
                        continue;

                uint64_t grand_total = 0;

                if (sqlite3_prepare_v2(db,
                    "SELECT COALESCE(SUM(packets),0) "
                    "FROM traffic WHERE minute>=? AND minute<?",
                    -1, &q, NULL) != SQLITE_OK)
                        continue;

                sqlite3_bind_int64(q, 1,
                    (sqlite3_int64)(now - periods[j] * 60));
                sqlite3_bind_int64(q, 2,
                    (sqlite3_int64)now);

                if (sqlite3_step(q) == SQLITE_ROW)
                        grand_total =
                            (uint64_t)sqlite3_column_int64(q, 0);

                sqlite3_finalize(q);

                if (grand_total > totals[j])
                        have_other = 1;
        }

        if (have_other) {
                printf("%-8s", "Other");

                for (int j = 0; j < 6; j++) {
                        if (coverage[j] >=
                            (uint64_t)(periods[j] * 60)) {

                                uint64_t grand_total = 0;

                                if (sqlite3_prepare_v2(db,
                                    "SELECT COALESCE(SUM(packets),0) "
                                    "FROM traffic "
                                    "WHERE minute>=? AND minute<?",
                                    -1, &q, NULL) != SQLITE_OK) {
                                        printf(" %14s", "?");
                                        continue;
                                }

                                sqlite3_bind_int64(q, 1,
                                    (sqlite3_int64)
                                    (now - periods[j] * 60));
                                sqlite3_bind_int64(q, 2,
                                    (sqlite3_int64)now);

                                if (sqlite3_step(q) == SQLITE_ROW)
                                        grand_total =
                                            (uint64_t)
                                            sqlite3_column_int64(q, 0);

                                sqlite3_finalize(q);

                                printf(" %14llu",
                                    (unsigned long long)
                                    (grand_total > totals[j] ?
                                    grand_total - totals[j] : 0));
                        }
                }

                printf("\n");
        }

        printf("\n");

        db_close();
        return 0;
}

static int
report_country(const char *code)
{
	sqlite3_stmt *st;
	uint64_t end = 0;
	const char *sql =
	    "SELECT COALESCE(SUM(packets),0) FROM traffic "
	    "WHERE country=? AND minute>=? AND minute<?";

	if (strlen(code) != 2 ||
	    !isalpha((unsigned char)code[0]) ||
	    !isalpha((unsigned char)code[1])) {
		fprintf(stderr, "ntpgeo: country code must be ISO-3166 alpha-2\n");
		return 1;
	}

	char cc[CODELEN];
	cc[0] = toupper((unsigned char)code[0]);
	cc[1] = toupper((unsigned char)code[1]);
	cc[2] = '\0';

	if (db_open() == -1)
		return 1;
	if (apply_sandbox(0, 0) == -1) {
		db_close();
		return 1;
	}
	if (sqlite3_prepare_v2(db, "SELECT MAX(minute) FROM minute_stats",
	    -1, &st, NULL) != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
		db_close();
		return 1;
	}
	int marker_rc = sqlite3_step(st);
	if (marker_rc == SQLITE_ROW &&
	    sqlite3_column_type(st, 0) != SQLITE_NULL)
		end = (uint64_t)sqlite3_column_int64(st, 0) + 1;
	sqlite3_finalize(st);
	if (marker_rc != SQLITE_ROW && marker_rc != SQLITE_DONE) {
		fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
		db_close();
		return 1;
	}
	if (end == 0) {
		printf("%s\n\nNo traffic data available.\n", cc);
		db_close();
		return 0;
	}

	printf("%s\n\n", cc);
	for (int i = 0; i < 6; i++) {
		static const int h[] = {1,6,12,24,48,72};
		uint64_t n = 0;
		if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) {
			fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
			db_close();
			return 1;
		}
		if (sqlite3_bind_text(st, 1, cc, -1, SQLITE_STATIC) != SQLITE_OK ||
		    sqlite3_bind_int64(st, 2, end > (uint64_t)h[i] * 60 ?
		    (sqlite3_int64)(end - (uint64_t)h[i] * 60) : 0) != SQLITE_OK ||
		    sqlite3_bind_int64(st, 3, (sqlite3_int64)end) != SQLITE_OK) {
			fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
			sqlite3_finalize(st);
			db_close();
			return 1;
		}
		int rc = db_report_step(st);
		if (rc == SQLITE_ROW)
			n = (uint64_t)sqlite3_column_int64(st, 0);
		sqlite3_finalize(st);
		if (rc < 0) {
			db_close();
			return 1;
		}
		printf("%2dh  %llu\n", h[i], (unsigned long long)n);
	}
	db_close();
	return 0;
}


static int
report_rate(int hours)
{
uint64_t newest = 0;
uint64_t oldest = 0;
uint64_t total = 0;
uint64_t minutes = 0;
uint64_t peak_packets = 0;
uint64_t peak_minute = 0;
uint64_t expected_minutes;
uint64_t missing_minutes;
uint64_t end;
uint64_t start;
sqlite3_stmt *st;

if (!valid_hours(hours)) {
fprintf(stderr,
    "ntpgeo: hours must be one of 1,6,12,24,48,72\n");
return 1;
}

if (db_open() == -1)
return 1;
	if (apply_sandbox(0, 0) == -1) {
		db_close();
		return 1;
	}

/*
 * minute is stored as Unix epoch minutes.
 * Anchor reporting to the newest recorded bucket.
 */
if (sqlite3_prepare_v2(db,
    "SELECT MIN(minute),MAX(minute) FROM minute_stats",
    -1, &st, NULL) != SQLITE_OK) {
db_close();
return 1;
}

int rc = db_report_step(st);
if (rc == SQLITE_ROW) {
if (sqlite3_column_type(st, 0) != SQLITE_NULL)
oldest = (uint64_t)sqlite3_column_int64(st, 0);

if (sqlite3_column_type(st, 1) != SQLITE_NULL)
newest = (uint64_t)sqlite3_column_int64(st, 1);
}

sqlite3_finalize(st);
if (rc < 0) {
db_close();
return 1;
}

if (newest == 0 || oldest == 0) {
printf("NTP TRAFFIC RATE - LAST %dh\n\n", hours);
printf("No traffic data available.\n");
db_close();
return 0;
}

/*
 * SQL uses an exclusive upper bound.
 * newest + 1 therefore includes the newest bucket.
 */
end = newest + 1;
start = end > (uint64_t)hours * 60 ?
    end - (uint64_t)hours * 60 : 0;
expected_minutes = (uint64_t)hours * 60;

/*
 * Count actual minute buckets.
 */
if (sqlite3_prepare_v2(db,
    "SELECT COUNT(*) FROM minute_stats "
    "WHERE minute >= ? AND minute < ?",
    -1, &st, NULL) != SQLITE_OK) {
	fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
	db_close();
	return 1;
}

if (db_bind_window(st, start, end) == -1) {
	sqlite3_finalize(st);
	db_close();
	return 1;
}

rc = db_report_step(st);
if (rc == SQLITE_ROW)
minutes = (uint64_t)sqlite3_column_int64(st, 0);

sqlite3_finalize(st);
if (rc < 0) {
	db_close();
	return 1;
}

/*
 * Total traffic.
 */
if (sqlite3_prepare_v2(db,
    "SELECT COALESCE(SUM(packets),0) FROM traffic "
    "WHERE minute >= ? AND minute < ?",
    -1, &st, NULL) != SQLITE_OK) {
	fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
	db_close();
	return 1;
}

if (db_bind_window(st, start, end) == -1) {
	sqlite3_finalize(st);
	db_close();
	return 1;
}

rc = db_report_step(st);
if (rc == SQLITE_ROW)
total = (uint64_t)sqlite3_column_int64(st, 0);

sqlite3_finalize(st);
if (rc < 0) {
	db_close();
	return 1;
}

/*
 * Busiest minute.
 */
if (sqlite3_prepare_v2(db,
    "SELECT minute,SUM(packets) FROM traffic "
    "WHERE minute >= ? AND minute < ? "
    "GROUP BY minute "
    "ORDER BY SUM(packets) DESC LIMIT 1",
    -1, &st, NULL) != SQLITE_OK) {
	fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
	db_close();
	return 1;
}

if (db_bind_window(st, start, end) == -1) {
	sqlite3_finalize(st);
	db_close();
	return 1;
}

rc = db_report_step(st);
if (rc == SQLITE_ROW) {
peak_minute =
    (uint64_t)sqlite3_column_int64(st, 0);
peak_packets =
    (uint64_t)sqlite3_column_int64(st, 1);
}

sqlite3_finalize(st);
if (rc < 0) {
	db_close();
	return 1;
}

printf("NTP TRAFFIC RATE - LAST %dh\n\n", hours);
	{
		time_t start_time = (time_t)(start * 60);
		time_t end_time = (time_t)(end * 60);
		printf("Start:              %s", ctime(&start_time));
		printf("End:                %s", ctime(&end_time));
	}

printf("Recorded minutes: %llu / %d\n",
    (unsigned long long)minutes, hours * 60);
missing_minutes = expected_minutes > minutes ?
    expected_minutes - minutes : 0;
printf("Coverage:           %.1f%%\n",
    expected_minutes ? 100.0 * (double)minutes /
    (double)expected_minutes : 0.0);
printf("Missing minutes:     %llu\n",
    (unsigned long long)missing_minutes);

printf("Total requests:   %llu\n",
    (unsigned long long)total);

if (minutes == (uint64_t)hours * 60) {
printf("Average req/sec:  %.2f\n",
    (double)total /
    ((double)hours * 3600.0));
} else {
printf("Average req/sec:  unavailable\n");
printf("                  incomplete window\n");
}

if (peak_minute != 0) {
time_t t = (time_t)(peak_minute * 60);

printf("Peak req/min:     %llu\n",
    (unsigned long long)peak_packets);

if (minutes == expected_minutes)
    printf("Peak req/sec:     %.2f\n", (double)peak_packets / 60.0);
else
    printf("Peak req/sec:     unavailable\n");

printf("Peak minute:      %s", ctime(&t));
} else {
printf("Peak req/min:     0\n");
printf("Peak req/sec:     unavailable\n");
}

/*
 * Rolling rates ending at the newest recorded bucket.
 * Only report a rate when every minute in that window exists.
 */
printf("\nRolling rates:\n");

{
static const int windows[] = {1, 5, 15, 60};
static const char *names[] = {
"1 minute",
"5 minutes",
"15 minutes",
"1 hour"
};

for (int i = 0; i < 4; i++) {
uint64_t w = (uint64_t)windows[i];
uint64_t rs;
uint64_t count = 0;
uint64_t bucket_count = 0;

if (w > (uint64_t)hours * 60)
continue;

rs = end - w;

if (sqlite3_prepare_v2(db,
    "SELECT COUNT(DISTINCT minute),"
    "COALESCE((SELECT SUM(packets) FROM traffic "
    "WHERE minute >= ? AND minute < ?),0) "
    "FROM minute_stats "
    "WHERE minute >= ? AND minute < ?",
    -1, &st, NULL) != SQLITE_OK)
continue;

if (sqlite3_bind_int64(st, 1, (sqlite3_int64)rs) != SQLITE_OK ||
    sqlite3_bind_int64(st, 2, (sqlite3_int64)end) != SQLITE_OK ||
    sqlite3_bind_int64(st, 3, (sqlite3_int64)rs) != SQLITE_OK ||
    sqlite3_bind_int64(st, 4, (sqlite3_int64)end) != SQLITE_OK) {
fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
sqlite3_finalize(st);
db_close();
return 1;
}

int rc = sqlite3_step(st);
if (rc == SQLITE_ROW) {
bucket_count =
    (uint64_t)sqlite3_column_int64(st, 0);
count =
    (uint64_t)sqlite3_column_int64(st, 1);
}

sqlite3_finalize(st);
if (rc != SQLITE_ROW && rc != SQLITE_DONE) {
fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
db_close();
return 1;
}

if (bucket_count == w) {
printf("  %-10s %10.2f req/sec\n",
    names[i],
    (double)count /
    ((double)w * 60.0));
} else {
printf("  %-10s unavailable "
    "(%llu/%llu minutes, %.1f%% coverage)\n",
    names[i],
    (unsigned long long)bucket_count,
    (unsigned long long)w,
    100.0 * (double)bucket_count / (double)w);
}
}
}

db_close();
return 0;
}

static int
report_status(void)
{
	sqlite3_stmt *st;
	struct stat db_stat;
	static const char *const size_units[] = {
		"bytes", "KiB", "MiB", "GiB", "TiB"
	};
	double size_value;
	size_t size_unit;
	unsigned long long size_bytes;
	uint64_t rows = 0, oldest = 0, newest = 0;

	if (db_open() == -1)
		return 1;
	if (apply_sandbox(0, 0) == -1) {
		db_close();
		return 1;
	}
	if (stat(db_path, &db_stat) == -1) {
		fprintf(stderr, "ntpgeo: cannot stat database %s: %s\n",
		    db_path, strerror(errno));
		db_close();
		return 1;
	}

	if (sqlite3_prepare_v2(db,
	    "SELECT COUNT(*),COALESCE(MIN(minute),0),COALESCE(MAX(minute),0) "
	    "FROM traffic", -1, &st, NULL) == SQLITE_OK) {
		int rc = sqlite3_step(st);
		if (rc == SQLITE_ROW) {
			rows = (uint64_t)sqlite3_column_int64(st, 0);
			oldest = (uint64_t)sqlite3_column_int64(st, 1);
			newest = (uint64_t)sqlite3_column_int64(st, 2);
		}
		sqlite3_finalize(st);
		if (rc != SQLITE_ROW && rc != SQLITE_DONE) {
			fprintf(stderr, "ntpgeo: sqlite status: %s\n", sqlite3_errmsg(db));
			db_close();
			return 1;
		}
	} else {
		fprintf(stderr, "ntpgeo: sqlite status prepare: %s\n",
		    sqlite3_errmsg(db));
		db_close();
		return 1;
	}

	printf("ntpgeo %s\n", VERSION);
	printf("database: %s\n", db_path);
	size_bytes = (unsigned long long)db_stat.st_size;
	size_value = (double)size_bytes;
	size_unit = 0;
	while (size_value >= 1024.0 &&
	    size_unit + 1 < sizeof(size_units) / sizeof(size_units[0])) {
		size_value /= 1024.0;
		size_unit++;
	}
	if (size_unit == 0)
		printf("size:     %llu %s\n", size_bytes, size_units[size_unit]);
	else
		printf("size:     %.1f %s (%llu bytes)\n", size_value,
		    size_units[size_unit], size_bytes);
	printf("rows:     %llu\n", (unsigned long long)rows);
        if (oldest) {
                time_t t = (time_t)(oldest * 60);
                char *stamp = ctime(&t);
                if (stamp != NULL)
                        stamp[strcspn(stamp, "\n")] = '\0';
                printf("oldest:   %llu (%s)\n", (unsigned long long)oldest,
                    stamp ? stamp : "unknown");
        }
        if (newest) {
                time_t t = (time_t)(newest * 60);
                char *stamp = ctime(&t);
                if (stamp != NULL)
                        stamp[strcspn(stamp, "\n")] = '\0';
                printf("newest:   %llu (%s)\n", (unsigned long long)newest,
                    stamp ? stamp : "unknown");
        }
	db_close();
	return 0;
}

int
main(int argc, char **argv)
{
	const char *cmd;
	int ch, hours = 24, limit = 15;

	if (argc < 2) {
		usage(stderr);
		return 1;
	}
	if (argc == 2 && strcmp(argv[1], "-V") == 0) {
		printf("ntpgeo %s\n", VERSION);
		return 0;
	}

	cmd = argv[1];

	optind = 2;
	while ((ch = getopt(argc, argv, "i:r:d:g:a:u:b:o:Us:n:vV")) != -1) {
		switch (ch) {
		case 'i':
			iface_option_seen = 1;
			if (optarg == NULL || *optarg == '\0' ||
			    strlcpy(iface_name, optarg, sizeof(iface_name)) >= sizeof(iface_name)) {
				fprintf(stderr, "ntpgeo: interface name too long\n");
				return 1;
			}
			break;
		case 'r':
			refresh_option_seen = 1;
			if (parse_positive(optarg, &update_interval, "refresh interval") == -1) {
				fprintf(stderr,
				    "ntpgeo: refresh interval must be >= 1 second\n");
				return 1;
			}
			break;

		case 'd':
			if (validate_path(optarg, "database") == -1 ||
			    strlcpy(db_path, optarg, sizeof(db_path)) >= sizeof(db_path)) {
				fprintf(stderr, "ntpgeo: database path too long\n");
				return 1;
			}
			break;
		case 'g':
			geoip_option_seen = 1;
			if (validate_path(optarg, "GeoIP") == -1 ||
			    strlcpy(geoip_path, optarg, sizeof(geoip_path)) >= sizeof(geoip_path)) {
				fprintf(stderr, "ntpgeo: GeoIP path too long\n");
				return 1;
			}
			break;
		case 'b':
			bpf_option_seen = 1;
			if (parse_bpf_size(optarg) == -1)
				return 1;
			break;
		case 'o':
			output_option_seen = 1;
			if (parse_output_mode(optarg) == -1)
				return 1;
			break;
		case 'a':
			asn_option_seen = 1;
			if (validate_path(optarg, "ASN database") == -1 ||
			    (optarg != NULL && strcmp(optarg, "off") != 0 &&
			    strlcpy(asn_mode, optarg, sizeof(asn_mode)) >= sizeof(asn_mode))) {
				fprintf(stderr, "ntpgeo: ASN mode must be a TSV path or off\n");
				return 1;
			}
			if (strcmp(optarg, "off") == 0)
				strlcpy(asn_mode, optarg, sizeof(asn_mode));
			break;
		case 'U':
			asn_force_update = 1;
			asn_update_option_seen = 1;
			break;
		case 'u':
			asn_update_option_seen = 1;
			if (*optarg == '\0' || strlen(optarg) >= sizeof(asn_url)) {
				fprintf(stderr, "ntpgeo: invalid ASN update URL\n");
				return 1;
			}
			strlcpy(asn_url, optarg, sizeof(asn_url));
			break;
	case 's':
		if (parse_positive(optarg, &hours, "hours") == -1)
			return 1;

		if (hours != 1 && hours != 6 && hours != 12 &&
		    hours != 24 && hours != 48 && hours != 72) {
			fprintf(stderr,
			    "ntpgeo: hours must be one of: "
			    "1, 6, 12, 24, 48, 72\n");
			return 1;
		}

		break;
		case 'n':
			if (parse_positive(optarg, &limit, "country count") == -1)
				return 1;
			if (limit > NCOUNTRY)
				limit = NCOUNTRY;
			break;
		case 'v':
			verbose = 1;
			break;
		case 'V':
			printf("ntpgeo %s\n", VERSION);
			return 0;
		default:
			usage(stderr);
			return 1;
		}
	}

	if (strcmp(cmd, "capture") == 0 || strcmp(cmd, "live") == 0) {
		if (strcmp(cmd, "capture") == 0 && output_option_seen) {
			fprintf(stderr, "ntpgeo: -o applies only to live\n");
			return 1;
		}
		if (optind != argc) {
			usage(stderr);
			return 1;
		}
		struct sigaction sa;
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = on_signal;
		sigemptyset(&sa.sa_mask);
		sigaction(SIGINT, &sa, NULL);
		sigaction(SIGTERM, &sa, NULL);
		sigaction(SIGWINCH, &sa, NULL);
		return run_capture(strcmp(cmd, "live") == 0);
	}
	if (asn_option_seen || asn_update_option_seen) {
		fprintf(stderr, "ntpgeo: -a applies only to capture and live\n");
		return 1;
	}
	if (bpf_option_seen || output_option_seen) {
		fprintf(stderr, "ntpgeo: -b and -o apply only to capture and live\n");
		return 1;
	}

	if (strcmp(cmd, "top") == 0)
		if (optind != argc) {
			usage(stderr);
			return 1;
		}
	if (strcmp(cmd, "top") == 0)
		return report_top(hours, limit);
	if (strcmp(cmd, "countries") == 0)
		if (optind != argc) {
			usage(stderr);
			return 1;
		}
	if (strcmp(cmd, "countries") == 0)
		return report_countries();
	if (strcmp(cmd, "country") == 0) {
		if (optind >= argc) {
			fprintf(stderr, "ntpgeo: country requires a code\n");
			return 1;
		}
		if (optind + 1 != argc) {
			usage(stderr);
			return 1;
		}
		return report_country(argv[optind]);
	}
	if (strcmp(cmd, "rate") == 0) {
		if (optind != argc || iface_option_seen || refresh_option_seen ||
		    asn_option_seen || asn_update_option_seen) {
			usage(stderr);
			return 1;
		}
		if (geoip_option_seen) {
			fprintf(stderr,
			    "ntpgeo: rate does not accept -g; "
			    "use -s HOURS\\n");
			return 1;
		}
		return report_rate(hours);
	}

	if (strcmp(cmd, "status") == 0)
		if (optind != argc) {
			usage(stderr);
			return 1;
		}
	if (strcmp(cmd, "status") == 0)
		return report_status();

	usage(stderr);
	return 1;
}
