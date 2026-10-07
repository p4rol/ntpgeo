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
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <poll.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/file.h>
#include <curl/curl.h>
#include <zlib.h>
#ifdef __OpenBSD__
#include <err.h>
#include <net/bpf.h>
#endif

#ifdef __OpenBSD__
#include <grp.h>
#include <pwd.h>
#include <syslog.h>
#endif

#include <maxminddb.h>
#include <sqlite3.h>
#include "capture_schedule.h"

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
#define LIVE_SOURCE_CACHE_MIN 64
#define LIVE_SOURCE_CACHE_MAX 1024
#define NTP_VERSION_MAX 5
#define NTP_MODE_MAX 8
#define ASN_ORG_LEN 128
#define DEFAULT_BPF_BUFFER (16U * 1024U * 1024U)
#define TOP_CACHE_REFRESH 10
#define MAX_INTERVAL_GAP 3600.0
#define HIST_BINS 16
#define DB_QUEUE_CAPACITY 32
#define ANALYSIS_INTERVAL 1
#define ACTIVE_SOURCE_SCAN_LIMIT 4096
#define CAPTURE_READ_TIMEOUT_MS 100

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
	char asn_country[8];
	uint64_t packets;
	time_t first_seen;
	time_t last_seen;
	uint64_t minute;
	uint64_t minute_packets;
	double minute_first_seen;
	double minute_last_seen;
	double previous_seen;
	uint64_t interval_count;
	double interval_sum, interval_min, interval_max;
	uint64_t interval_hist[HIST_BINS];
	unsigned char active;
	size_t top_heap_index;
};

struct live_asn {
	uint32_t asn;
	char country[8];
	int multi_country;
	char org[ASN_ORG_LEN];
	uint64_t sources;
	uint64_t packets;
};

struct asn_index_entry {
	uint32_t asn;
	size_t index;
	unsigned char used;
};

struct flush_job {
	uint64_t minute;
	struct mem_country countries[NCOUNTRY];
	uint64_t packets;
	struct live_source *sources;
	size_t source_count;
	int persist_sources;
};

struct analysis_result {
	struct live_source *sources;
	size_t source_count;
	uint64_t source_total;
	struct live_asn *asns;
	size_t asn_count;
	struct mem_country countries[NCOUNTRY];
	uint64_t requests, active, intervals, request_buckets[5];
	uint64_t lifetime[4], hist[HIST_BINS];
	double interval_sum, quantiles[5], top10;
	uint64_t live_v4, live_v6, live_unknown;
	uint64_t source_tracking_alloc_failures;
	uint64_t asn_unknown, asn_tracking_alloc_failures;
	uint64_t asn_malformed_rows, asn_unrouted_rows;
	time_t completed_at;
	double duration_ms;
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
static int capture_selectable_fd = -1;
static struct capture_schedule capture_schedule;
static unsigned int capture_effective_buffer;
static int capture_wait_timeout_ms = -1;
static uint64_t capture_dispatches, capture_full_batches;
static uint64_t capture_last_dispatch_ns, capture_max_gap_ns;
static uint64_t capture_max_duration_ns;
static double capture_lag_ms, capture_max_lag_ms;
static sqlite3 *db;
static sqlite3_stmt *stmt_upsert;
static sqlite3_stmt *stmt_minute;
static sqlite3_stmt *stmt_source_minute;
static struct mem_country mem[NCOUNTRY];
static struct mem_country live_mem[NCOUNTRY];
static struct live_source *live_sources;
static size_t live_source_capacity;
static size_t live_source_count;
static uint64_t live_active_count;
static size_t live_active_scan;
static time_t live_active_count_time;
static struct live_asn *live_asns;
static size_t live_asn_count;
static size_t live_asn_capacity;
static struct asn_index_entry *live_asn_index;
static size_t live_asn_index_capacity;
static size_t live_top_heap[LIVE_SOURCE_CACHE_MAX];
static size_t live_top_heap_count;
static uint16_t mem_country_index[UINT16_MAX + 1];
static uint16_t live_country_index[UINT16_MAX + 1];
static uint64_t live_request_buckets[5];
static uint64_t live_lifetime[4];
static uint64_t live_interval_count;
static double live_interval_sum;
static uint64_t live_interval_hist[HIST_BINS];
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
static uint64_t malformed_dlt;
static uint64_t malformed_link;
static uint64_t malformed_ipv4_header;
static uint64_t malformed_ipv4_length;
static uint64_t malformed_ipv4_protocol;
static uint64_t malformed_ipv4_udp;
static uint64_t malformed_ipv6_header;
static uint64_t malformed_ipv6_extension;
static uint64_t malformed_ipv6_fragment;
static uint64_t malformed_ipv6_udp;
static uint64_t ntp_truncated;
static uint64_t ntp_invalid_version;
static uint64_t ntp_invalid_mode;
static uint64_t ntp_invalid_stratum;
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
static int live_stdin_tty;
static int live_stdout_tty;
static int terminal_width = 80;
static int terminal_height = 24;
static int terminal_size_initialized;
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
static char population_country[CODELEN];
static int population_asn = -1;
static int population_family;
static int population_command;
static double packet_timestamp;
static double population_interval_p50;
static double population_interval_p90;

static struct live_source *cached_sources;
static size_t cached_source_capacity;
static int cached_source_count;
static struct live_asn *cached_asns;
static size_t cached_asn_capacity;
static int cached_asn_count;
static time_t top_cache_time;
static uint32_t stats_last_bpf_drop;
static time_t stats_last_bpf_time;
static int live_page = 1;
static int live_tty_enabled;
static int live_tty_saved;
static struct termios live_tty_original;
static unsigned char live_key_buffer[16];
static size_t live_key_buffer_len;
static int live_redraw_requested;

struct live_frame {
	char *data;
	size_t length;
	size_t capacity;
	int failed;
};

static struct live_frame *active_live_frame;

static int
live_frame_reserve(struct live_frame *frame, size_t extra)
{
	size_t needed, capacity;
	char *data;

	if (frame->length == SIZE_MAX ||
	    extra > SIZE_MAX - frame->length - 1)
		return -1;
	needed = frame->length + extra + 1;
	if (needed <= frame->capacity)
		return 0;
	capacity = frame->capacity != 0 ? frame->capacity : 4096;
	while (capacity < needed) {
		if (capacity > SIZE_MAX / 2) {
			capacity = needed;
			break;
		}
		capacity *= 2;
	}
	data = realloc(frame->data, capacity);
	if (data == NULL)
		return -1;
	frame->data = data;
	frame->capacity = capacity;
	return 0;
}

static int
live_frame_vprintf(const char *fmt, va_list ap)
{
	va_list copy;
	int needed;

	if (active_live_frame == NULL || active_live_frame->failed)
		return -1;
	va_copy(copy, ap);
	needed = vsnprintf(NULL, 0, fmt, copy);
	va_end(copy);
	if (needed < 0 || live_frame_reserve(active_live_frame, (size_t)needed) == -1) {
		active_live_frame->failed = 1;
		return -1;
	}
	va_copy(copy, ap);
	(void)vsnprintf(active_live_frame->data + active_live_frame->length,
	    active_live_frame->capacity - active_live_frame->length, fmt, copy);
	va_end(copy);
	active_live_frame->length += (size_t)needed;
	return 0;
}

static int
live_frame_printf(const char *fmt, ...)
{
	va_list ap;
	int rc;

	va_start(ap, fmt);
	rc = live_frame_vprintf(fmt, ap);
	va_end(ap);
	return rc;
}

static int
live_frame_write(const struct live_frame *frame)
{
	size_t offset = 0;
	ssize_t written;

	if (frame->failed)
		return -1;
	while (offset < frame->length) {
		written = write(STDOUT_FILENO, frame->data + offset,
		    frame->length - offset);
		if (written > 0) {
			offset += (size_t)written;
			continue;
		}
		if (written == -1 && errno == EINTR)
			continue;
		return -1;
	}
	return 0;
}

/* Capture owns live state; workers only receive copies and publish snapshots. */
static pthread_mutex_t state_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t analysis_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t db_queue_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t db_queue_cond = PTHREAD_COND_INITIALIZER;
static struct flush_job db_queue[DB_QUEUE_CAPACITY];
static size_t db_queue_head, db_queue_tail, db_queue_count;
static pthread_t db_thread, analysis_thread;
static int db_thread_started, analysis_thread_started;
static volatile sig_atomic_t workers_stop;
static struct analysis_result *published_analysis;
static uint64_t db_backlog_highwater, db_jobs_dropped, db_last_flush_ms;
static int db_worker_busy;
static time_t analysis_last_completed;
static double analysis_last_ms;
static int analysis_updating;
static uint64_t capture_batch_ms;

static uint64_t
monotonic_ns(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == -1) {
		fprintf(stderr, "ntpgeo: CLOCK_MONOTONIC: %s\n", strerror(errno));
		exit(1);
	}
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void
analysis_result_free(struct analysis_result *r)
{
	if (r == NULL)
		return;
	free(r->sources);
	free(r->asns);
	free(r);
}

static void
workers_request_stop(void)
{
	pthread_mutex_lock(&db_queue_lock);
	workers_stop = 1;
	while (db_queue_count != 0) {
		free(db_queue[db_queue_head].sources);
		memset(&db_queue[db_queue_head], 0, sizeof(db_queue[db_queue_head]));
		db_queue_head = (db_queue_head + 1) % DB_QUEUE_CAPACITY;
		db_queue_count--;
	}
	db_queue_tail = db_queue_head;
	pthread_cond_broadcast(&db_queue_cond);
	pthread_mutex_unlock(&db_queue_lock);
}

enum asn_sort_mode { ASN_SORT_PACKETS, ASN_SORT_SOURCES, ASN_SORT_SHARE };
static enum asn_sort_mode asn_sort_mode = ASN_SORT_PACKETS;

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
	    "  ntpgeo population [-s hours] [-c country] [-A asn] [-f 4|6] [-n count] [-d database]\n"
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
	    "  -n COUNT   report limit (top countries or population sources; default: 15)\n"
	    "  -c CODE    population country filter\n"
	    "  -A ASN     population ASN filter\n"
	    "  -f 4|6     population address family filter\n"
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
	if (db_exec(
	    "CREATE TABLE IF NOT EXISTS source_minute ("
	    "minute INTEGER NOT NULL,family INTEGER NOT NULL,source BLOB NOT NULL,"
	    "country TEXT NOT NULL,asn INTEGER NOT NULL,packets INTEGER NOT NULL,"
	    "first_seen REAL NOT NULL,last_seen REAL NOT NULL,interval_count INTEGER NOT NULL,"
	    "interval_sum REAL NOT NULL,interval_min REAL NOT NULL,interval_max REAL NOT NULL,"
	    "interval_hist TEXT NOT NULL,PRIMARY KEY(minute,family,source));") == -1 ||
	    db_exec("CREATE INDEX IF NOT EXISTS source_minute_minute ON source_minute(minute);") == -1 ||
	    db_exec("CREATE INDEX IF NOT EXISTS source_minute_country_minute ON source_minute(country,minute);") == -1 ||
	    db_exec("CREATE INDEX IF NOT EXISTS source_minute_asn_minute ON source_minute(asn,minute);") == -1 ||
	    db_exec("CREATE INDEX IF NOT EXISTS source_minute_family_source ON source_minute(family,source);") == -1) {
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
	sql = "INSERT INTO source_minute(minute,family,source,country,asn,packets,first_seen,last_seen,"
	    "interval_count,interval_sum,interval_min,interval_max,interval_hist) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) "
	    "ON CONFLICT(minute,family,source) DO UPDATE SET country=excluded.country,asn=excluded.asn,"
	    "packets=excluded.packets,first_seen=excluded.first_seen,last_seen=excluded.last_seen,"
	    "interval_count=excluded.interval_count,interval_sum=excluded.interval_sum,"
	    "interval_min=excluded.interval_min,interval_max=excluded.interval_max,interval_hist=excluded.interval_hist";
	if (sqlite3_prepare_v2(db, sql, -1, &stmt_source_minute, NULL) != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: sqlite prepare source_minute: %s\n", sqlite3_errmsg(db));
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
	if (stmt_source_minute)
		sqlite3_finalize(stmt_source_minute);
	stmt_source_minute = NULL;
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
db_source_minute(const struct live_source *src)
{
	char hist[256];
	int n = 0;
	if (src->minute_packets == 0)
		return 0;
	for (int i = 0; i < HIST_BINS; i++)
		n += snprintf(hist + n, sizeof(hist) - (size_t)n, "%s%llu", i ? "," : "",
		    (unsigned long long)src->interval_hist[i]);
	if (sqlite3_reset(stmt_source_minute) != SQLITE_OK || sqlite3_clear_bindings(stmt_source_minute) != SQLITE_OK ||
	    sqlite3_bind_int64(stmt_source_minute, 1, (sqlite3_int64)src->minute) != SQLITE_OK ||
	    sqlite3_bind_int(stmt_source_minute, 2, src->family) != SQLITE_OK ||
	    sqlite3_bind_blob(stmt_source_minute, 3, src->family == AF_INET ? (const void *)&src->addr4 : (const void *)&src->addr6,
	        src->family == AF_INET ? sizeof(src->addr4) : sizeof(src->addr6), SQLITE_STATIC) != SQLITE_OK ||
	    sqlite3_bind_text(stmt_source_minute, 4, src->country, -1, SQLITE_STATIC) != SQLITE_OK ||
	    sqlite3_bind_int64(stmt_source_minute, 5, (sqlite3_int64)src->asn) != SQLITE_OK ||
	    sqlite3_bind_int64(stmt_source_minute, 6, (sqlite3_int64)src->minute_packets) != SQLITE_OK ||
	    sqlite3_bind_double(stmt_source_minute, 7, src->minute_first_seen) != SQLITE_OK ||
	    sqlite3_bind_double(stmt_source_minute, 8, src->minute_last_seen) != SQLITE_OK ||
	    sqlite3_bind_int64(stmt_source_minute, 9, (sqlite3_int64)src->interval_count) != SQLITE_OK ||
	    sqlite3_bind_double(stmt_source_minute, 10, src->interval_sum) != SQLITE_OK ||
	    sqlite3_bind_double(stmt_source_minute, 11, src->interval_count ? src->interval_min : 0.0) != SQLITE_OK ||
	    sqlite3_bind_double(stmt_source_minute, 12, src->interval_count ? src->interval_max : 0.0) != SQLITE_OK ||
	    sqlite3_bind_text(stmt_source_minute, 13, hist, -1, SQLITE_TRANSIENT) != SQLITE_OK)
		return -1;
	if (sqlite3_step(stmt_source_minute) != SQLITE_DONE)
		return -1;
	return 0;
}

static int
db_write_job(struct flush_job *job)
{
	int i;
	if (db_exec("BEGIN IMMEDIATE;") == -1)
		return -1;
	for (i = 0; i < NCOUNTRY; i++) {
		if (job->countries[i].total == 0)
			continue;
		if (db_upsert(job->minute, job->countries[i].code, AF_INET,
		    job->countries[i].v4) == -1 ||
		    db_upsert(job->minute, job->countries[i].code, AF_INET6,
		    job->countries[i].v6) == -1)
			goto rollback;
	}
	if (job->persist_sources)
		for (i = 0; (size_t)i < job->source_count; i++)
			if (db_source_minute(&job->sources[i]) == -1)
				goto rollback;
	if (db_mark_minute(job->minute, job->packets) == -1)
		goto rollback;
	if (db_exec("COMMIT;") == -1)
		goto rollback;
	return 0;
rollback:
	(void)db_exec("ROLLBACK;");
	return -1;
}

static void *
db_worker(void *arg)
{
	struct flush_job job;
	(void)arg;
	for (;;) {
		struct timespec start, end;
		pthread_mutex_lock(&db_queue_lock);
		while (db_queue_count == 0 && !workers_stop)
			pthread_cond_wait(&db_queue_cond, &db_queue_lock);
		if (workers_stop) {
			pthread_mutex_unlock(&db_queue_lock);
			break;
		}
		job = db_queue[db_queue_head];
		db_queue_head = (db_queue_head + 1) % DB_QUEUE_CAPACITY;
		db_queue_count--;
		db_worker_busy = 1;
		pthread_cond_broadcast(&db_queue_cond);
		pthread_mutex_unlock(&db_queue_lock);
		clock_gettime(CLOCK_MONOTONIC, &start);
		if (db_write_job(&job) == -1) {
			pthread_mutex_lock(&db_queue_lock);
			flush_failures++;
			pthread_mutex_unlock(&db_queue_lock);
			fprintf(stderr, "ntpgeo: asynchronous flush failed minute=%llu\n",
			    (unsigned long long)job.minute);
		} else {
			pthread_mutex_lock(&db_queue_lock);
			flush_successes++;
			pthread_mutex_unlock(&db_queue_lock);
		}
		clock_gettime(CLOCK_MONOTONIC, &end);
		db_last_flush_ms = (uint64_t)((end.tv_sec - start.tv_sec) * 1000 +
		    (end.tv_nsec - start.tv_nsec) / 1000000);
		free(job.sources);
		pthread_mutex_lock(&db_queue_lock);
		db_worker_busy = 0;
		pthread_cond_broadcast(&db_queue_cond);
		pthread_mutex_unlock(&db_queue_lock);
	}
	return NULL;
}

static void
db_wait_idle(void)
{
	pthread_mutex_lock(&db_queue_lock);
	while (db_queue_count != 0 || db_worker_busy)
		pthread_cond_wait(&db_queue_cond, &db_queue_lock);
	pthread_mutex_unlock(&db_queue_lock);
}

static int
enqueue_flush(int persist_sources)
{
	struct flush_job job;
	uint64_t packets = 0;
	int i;
	memset(&job, 0, sizeof(job));
	job.minute = mem_minute;
	job.persist_sources = persist_sources;
	for (i = 0; i < NCOUNTRY; i++) {
		job.countries[i] = mem[i];
		packets += mem[i].total;
	}
	job.packets = packets;
	if (persist_sources) {
		for (size_t j = 0; j < live_source_capacity; j++)
			if (live_sources[j].used && live_sources[j].minute == mem_minute)
				job.source_count++;
		if (job.source_count != 0) {
			job.sources = calloc(job.source_count, sizeof(*job.sources));
			if (job.sources == NULL)
				return -1;
		}
		job.source_count = 0;
		for (size_t j = 0; j < live_source_capacity; j++)
			if (live_sources[j].used && live_sources[j].minute == mem_minute)
				job.sources[job.source_count++] = live_sources[j];
	}
	memset(mem, 0, sizeof(mem));
	memset(mem_country_index, 0, sizeof(mem_country_index));
	pthread_mutex_lock(&db_queue_lock);
	if (db_queue_count == DB_QUEUE_CAPACITY || workers_stop) {
		if (db_queue_count == DB_QUEUE_CAPACITY)
			db_jobs_dropped++;
		pthread_mutex_unlock(&db_queue_lock);
		free(job.sources);
		return -1;
	}
	db_queue[db_queue_tail] = job;
	db_queue_tail = (db_queue_tail + 1) % DB_QUEUE_CAPACITY;
	db_queue_count++;
	if (db_queue_count > db_backlog_highwater)
		db_backlog_highwater = db_queue_count;
	pthread_cond_signal(&db_queue_cond);
	pthread_mutex_unlock(&db_queue_lock);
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
flush_counters(int persist_sources)
{
	if (mem_minute == 0)
		return 0;
	flush_attempts++;
	if (enqueue_flush(persist_sources) == -1) {
		flush_failures++;
		return -1;
	}
	last_flush = (uint64_t)time(NULL);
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
	if (snprintf(sql, sizeof(sql), "DELETE FROM source_minute WHERE minute < %llu;",
	    (unsigned long long)cutoff) >= (int)sizeof(sql) || db_exec(sql) == -1) {
		(void)db_exec("ROLLBACK;");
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
country_key(const char *code)
{
	return ((unsigned char)code[0] << 8) | (unsigned char)code[1];
}

static int
country_slot(const char *code)
{
	int key = country_key(code);
	uint16_t value = mem_country_index[key];
	int i;

	if (value != 0)
		return (int)value - 1;
	for (i = 0; i < NCOUNTRY; i++) {
		if (mem[i].total == 0) {
			strlcpy(mem[i].code, code, sizeof(mem[i].code));
			mem_country_index[key] = (uint16_t)(i + 1);
			return i;
		}
	}
	return -1;
}

static int
country_slot_live(const char *code)
{
	int key = country_key(code);
	uint16_t value = live_country_index[key];
	int i;

	if (value != 0)
		return (int)value - 1;
	for (i = 0; i < NCOUNTRY; i++) {
		if (live_mem[i].total == 0) {
			strlcpy(live_mem[i].code, code, sizeof(live_mem[i].code));
			live_country_index[key] = (uint16_t)(i + 1);
			return i;
		}
	}
	return -1;
}

static void
update_terminal_size(void)
{
	struct winsize ws;
	if (!live_stdout_tty) {
		terminal_width = 80;
		terminal_height = 24;
	} else if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col != 0) {
		terminal_width = ws.ws_col;
		terminal_height = ws.ws_row ? ws.ws_row : 24;
	}
	terminal_size_initialized = 1;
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
	int invalid = 0;

	if (len < 48) {
		ntp_truncated++;
		packets_malformed++;
		return;
	}
	first = payload[0];
	version = (first >> 3) & 7;
	mode = first & 7;
	stratum = payload[1];
	if (version == 0 || version >= NTP_VERSION_MAX) {
		ntp_invalid_version++;
		invalid = 1;
	}
	if (mode == 0 || mode >= NTP_MODE_MAX) {
		ntp_invalid_mode++;
		invalid = 1;
	}
	if (stratum > 16) {
		ntp_invalid_stratum++;
		invalid = 1;
	}
	if (invalid) {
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
		if (src->top_heap_index != SIZE_MAX)
			live_top_heap[src->top_heap_index] = index;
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

static size_t
asn_index_hash(uint32_t asn)
{
	uint32_t x = asn;

	x ^= x >> 16;
	x *= UINT32_C(0x7feb352d);
	x ^= x >> 15;
	x *= UINT32_C(0x846ca68b);
	x ^= x >> 16;
	return (size_t)x;
}

static int
asn_index_rehash(size_t new_capacity)
{
	struct asn_index_entry *new_index;

	if (new_capacity < 128 ||
	    new_capacity > SIZE_MAX / sizeof(*new_index)) {
		errno = ENOMEM;
		return -1;
	}
	new_index = calloc(new_capacity, sizeof(*new_index));
	if (new_index == NULL)
		return -1;
	for (size_t i = 0; i < live_asn_count; i++) {
		size_t slot = asn_index_hash(live_asns[i].asn) &
		    (new_capacity - 1);
		while (new_index[slot].used)
			slot = (slot + 1) & (new_capacity - 1);
		new_index[slot].used = 1;
		new_index[slot].asn = live_asns[i].asn;
		new_index[slot].index = i;
	}
	free(live_asn_index);
	live_asn_index = new_index;
	live_asn_index_capacity = new_capacity;
	return 0;
}

static int
asn_index_ensure_capacity(void)
{
	size_t new_capacity;

	if (live_asn_index_capacity != 0 &&
	    live_asn_count + 1 <= live_asn_index_capacity -
	    live_asn_index_capacity / 4)
		return 0;
	if (live_asn_index_capacity == 0)
		new_capacity = 128;
	else {
		if (live_asn_index_capacity > SIZE_MAX / 2) {
			errno = ENOMEM;
			return -1;
		}
		new_capacity = live_asn_index_capacity * 2;
	}
	return asn_index_rehash(new_capacity);
}

static struct live_asn *
live_asn_lookup(uint32_t asn)
{
	size_t slot;

	if (live_asn_index_capacity == 0)
		return NULL;
	slot = asn_index_hash(asn) & (live_asn_index_capacity - 1);
	for (;;) {
		struct asn_index_entry *entry = &live_asn_index[slot];
		if (!entry->used)
			return NULL;
		if (entry->asn == asn)
			return &live_asns[entry->index];
		slot = (slot + 1) & (live_asn_index_capacity - 1);
	}
}

static struct live_asn *
live_asn_get_or_add(uint32_t asn, const char *country, const char *org)
{
	struct live_asn *entry;

	entry = live_asn_lookup(asn);
	if (entry != NULL) {
		if (!entry->multi_country && strcmp(entry->country, country) != 0) {
			strlcpy(entry->country, "multi", sizeof(entry->country));
			entry->multi_country = 1;
		}
		return entry;
	}
	if (live_asn_count == live_asn_capacity) {
		size_t cap;
		struct live_asn *v;

		if (live_asn_capacity == 0)
			cap = 64;
		else {
			if (live_asn_capacity > SIZE_MAX / 2) {
				errno = ENOMEM;
				return NULL;
			}
			cap = live_asn_capacity * 2;
		}
		if (cap > SIZE_MAX / sizeof(*v)) {
			errno = ENOMEM;
			return NULL;
		}
		v = realloc(live_asns, cap * sizeof(*v));
		if (v == NULL)
			return NULL;
		live_asns = v;
		live_asn_capacity = cap;
	}
	if (asn_index_ensure_capacity() == -1)
		return NULL;
	entry = &live_asns[live_asn_count];
	memset(entry, 0, sizeof(*entry));
	entry->asn = asn;
	strlcpy(entry->country, country, sizeof(entry->country));
	strlcpy(entry->org, org, sizeof(entry->org));
	{
		size_t slot = asn_index_hash(asn) & (live_asn_index_capacity - 1);
		while (live_asn_index[slot].used)
			slot = (slot + 1) & (live_asn_index_capacity - 1);
		live_asn_index[slot].used = 1;
		live_asn_index[slot].asn = asn;
		live_asn_index[slot].index = live_asn_count;
	}
	live_asn_count++;
	return entry;
}

static int
top_source_worse(const struct live_source *a, const struct live_source *b)
{
	if (a->packets != b->packets)
		return a->packets < b->packets;
	return strcmp(a->text, b->text) > 0;
}

static void
live_top_swap(size_t a, size_t b)
{
	size_t slot = live_top_heap[a];

	live_top_heap[a] = live_top_heap[b];
	live_top_heap[b] = slot;
	live_sources[live_top_heap[a]].top_heap_index = a;
	live_sources[live_top_heap[b]].top_heap_index = b;
}

static void
live_top_sift_up(size_t index)
{
	while (index != 0) {
		size_t parent = (index - 1) / 2;
		if (!top_source_worse(&live_sources[live_top_heap[index]],
		    &live_sources[live_top_heap[parent]]))
			break;
		live_top_swap(index, parent);
		index = parent;
	}
}

static void
live_top_sift_down(size_t index)
{
	for (;;) {
		size_t child = index * 2 + 1;

		if (child >= live_top_heap_count)
			return;
		if (child + 1 < live_top_heap_count &&
		    top_source_worse(&live_sources[live_top_heap[child + 1]],
		    &live_sources[live_top_heap[child]]))
			child++;
		if (!top_source_worse(&live_sources[live_top_heap[child]],
		    &live_sources[live_top_heap[index]]))
			return;
		live_top_swap(index, child);
		index = child;
	}
}

static void
live_top_update(struct live_source *src)
{
	size_t slot = (size_t)(src - live_sources);

	if (src->top_heap_index != SIZE_MAX) {
		live_top_sift_down(src->top_heap_index);
		return;
	}
	if (live_top_heap_count < LIVE_SOURCE_CACHE_MAX) {
		src->top_heap_index = live_top_heap_count;
		live_top_heap[live_top_heap_count++] = slot;
		live_top_sift_up(src->top_heap_index);
		return;
	}
	if (top_source_worse(&live_sources[live_top_heap[0]], src)) {
		live_sources[live_top_heap[0]].top_heap_index = SIZE_MAX;
		live_top_heap[0] = slot;
		src->top_heap_index = 0;
		live_top_sift_down(0);
	}
}

static void
track_source(const struct sockaddr *sa, const char *country, time_t seen)
{
	struct live_source *src;
	const void *address;
	size_t address_len;
	char text[INET6_ADDRSTRLEN];
	uint64_t hash;
	int new_source = 0;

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
			src->top_heap_index = SIZE_MAX;
			src->family = sa->sa_family;
			if (sa->sa_family == AF_INET)
				memcpy(&src->addr4, address, sizeof(src->addr4));
			else
				memcpy(&src->addr6, address, sizeof(src->addr6));
			strlcpy(src->text, text, sizeof(src->text));
			strlcpy(src->country, country, sizeof(src->country));
			src->first_seen = seen;
			new_source = 1;
			live_source_count++;
			if (strcmp(asn_mode, "off") != 0) {
				const struct asn_range *range = asn_lookup(sa);
				if (range != NULL) {
					src->asn = range->asn;
					strlcpy(src->asn_org, range->org, sizeof(src->asn_org));
					strlcpy(src->asn_country, range->country, sizeof(src->asn_country));
					if (src->asn != 0) {
						struct live_asn *asn = live_asn_get_or_add(src->asn,
						    src->asn_country, src->asn_org);
						if (asn == NULL) {
							asn_tracking_alloc_failures++;
							src->asn = 0;
						} else {
							asn->sources++;
						}
					}
				}
				if (src->asn == 0) asn_unknown++;
			}
		}
	}
	if (!src->active) {
		src->active = 1;
		live_active_count++;
	}
	if (src->packets != 0) {
		int old_bucket = src->packets == 1 ? 0 :
		    src->packets <= 5 ? 1 : src->packets <= 20 ? 2 :
		    src->packets <= 100 ? 3 : 4;
		live_request_buckets[old_bucket]--;
	}
	src->packets++;
	{
		int new_bucket = src->packets == 1 ? 0 :
		    src->packets <= 5 ? 1 : src->packets <= 20 ? 2 :
		    src->packets <= 100 ? 3 : 4;
		live_request_buckets[new_bucket]++;
	}
	{
		int old_bucket = src->last_seen - src->first_seen < 60 ? 0 :
		    (src->last_seen - src->first_seen < 300) ? 1 :
		    (src->last_seen - src->first_seen < 1800) ? 2 : 3;
		int new_bucket;
		if (!new_source)
			live_lifetime[old_bucket]--;
		src->last_seen = seen;
		new_bucket = src->last_seen - src->first_seen < 60 ? 0 :
		    src->last_seen - src->first_seen < 300 ? 1 :
		    src->last_seen - src->first_seen < 1800 ? 2 : 3;
		live_lifetime[new_bucket]++;
	}
	if (src->minute != mem_minute) {
		live_interval_count -= src->interval_count;
		live_interval_sum -= src->interval_sum;
		for (int b = 0; b < HIST_BINS; b++)
			live_interval_hist[b] -= src->interval_hist[b];
		src->minute = mem_minute;
		src->minute_packets = 0;
		src->minute_first_seen = packet_timestamp;
		src->interval_count = 0;
		src->interval_sum = src->interval_min = src->interval_max = 0.0;
		memset(src->interval_hist, 0, sizeof(src->interval_hist));
	}
	src->minute_packets++;
	if (src->minute_packets == 1)
		src->minute_first_seen = packet_timestamp;
	src->minute_last_seen = packet_timestamp;
	if (src->previous_seen > 0.0 && packet_timestamp >= src->previous_seen &&
	    packet_timestamp - src->previous_seen <= MAX_INTERVAL_GAP) {
		double interval = packet_timestamp - src->previous_seen;
		int bin = 0;
		double edge = 0.001;
		src->interval_count++;
		src->interval_sum += interval;
		if (src->interval_count == 1 || interval < src->interval_min) src->interval_min = interval;
		if (src->interval_count == 1 || interval > src->interval_max) src->interval_max = interval;
		while (bin + 1 < HIST_BINS && interval > edge) { edge *= 2.0; bin++; }
		src->interval_hist[bin]++;
		live_interval_count++;
		live_interval_sum += interval;
		live_interval_hist[bin]++;
	}
	if (packet_timestamp >= src->previous_seen)
		src->previous_seen = packet_timestamp;
	if (src->asn != 0) {
		struct live_asn *asn = live_asn_lookup(src->asn);
		if (asn != NULL)
			asn->packets++;
	}
	live_top_update(src);
}

/* Expire a bounded slice of source entries so redraws never hold state_lock
 * across a full scan of a potentially very large source table. */
static void
refresh_live_active_count_locked(time_t now)
{
	time_t cutoff;
	size_t scan_count;

	if (live_active_count_time == now)
		return;
	if (live_source_capacity == 0) {
		live_active_count = 0;
		live_active_scan = 0;
		live_active_count_time = now;
		return;
	}
	if (live_active_scan >= live_source_capacity)
		live_active_scan = 0;
	scan_count = live_source_capacity < ACTIVE_SOURCE_SCAN_LIMIT ?
	    live_source_capacity : ACTIVE_SOURCE_SCAN_LIMIT;
	cutoff = now - 300;
	for (size_t n = 0; n < scan_count; n++) {
		struct live_source *src = &live_sources[live_active_scan];
		if (src->used && src->active && src->last_seen < cutoff) {
			src->active = 0;
			if (live_active_count != 0)
				live_active_count--;
		}
		live_active_scan++;
		if (live_active_scan == live_source_capacity)
			live_active_scan = 0;
	}
	live_active_count_time = now;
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
	if (flush_counters(1) == -1) {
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
	  /* Source tracking is part of capture persistence, not just live display. */
	  if (pcap_handle != NULL)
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

	if (len < sizeof(struct ip)) {
		malformed_ipv4_header++;
		return -1;
	}
	memcpy(&iphdr, p, sizeof(iphdr));
	if (iphdr.ip_v != 4) {
		malformed_ipv4_header++;
		return -1;
	}
	ihl = (size_t)iphdr.ip_hl * 4;
	iplen = (size_t)ntohs(iphdr.ip_len);
	frag = ntohs(iphdr.ip_off);
	if (ihl < sizeof(struct ip) || ihl > len || iplen < ihl || iplen > len) {
		malformed_ipv4_length++;
		return -1;
	}
	if (iphdr.ip_p != IPPROTO_UDP) {
		malformed_ipv4_protocol++;
		return -1;
	}
	if ((frag & (IP_OFFMASK | IP_MF)) != 0)
		return 0;
	if (iplen - ihl < sizeof(struct udphdr)) {
		malformed_ipv4_udp++;
		return -1;
	}

	memcpy(&sport, p + ihl, sizeof(sport));
	memcpy(&dport, p + ihl + 2, sizeof(dport));
	memcpy(&udp_len, p + ihl + 4, sizeof(udp_len));
	udplen = (size_t)ntohs(udp_len);
	if (udplen < sizeof(struct udphdr) || udplen > iplen - ihl) {
		malformed_ipv4_udp++;
		return -1;
	}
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

	if (len < sizeof(ip6)) {
		malformed_ipv6_header++;
		return -1;
	}
	memcpy(&ip6, p, sizeof(ip6));
	if ((ip6.ip6_vfc >> 4) != 6) {
		malformed_ipv6_header++;
		return -1;
	}
	payload_len = (size_t)ntohs(ip6.ip6_plen);
	if (payload_len > len - sizeof(ip6)) {
		malformed_ipv6_header++;
		return -1;
	}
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
		{
			malformed_ipv6_extension++;
			return -1;
		}
		if (next == IPPROTO_AH)
			hlen = ((size_t)p[off + 1] + 2) * 4;
		else
			hlen = ((size_t)p[off + 1] + 1) * 8;
		if (hlen < 8 || hlen > len - off ||
		    hlen > payload_len - (off - sizeof(ip6)))
		{
			malformed_ipv6_fragment++;
			return -1;
		}
		next = p[off];
		off += hlen;
	}

	if (next == IPPROTO_FRAGMENT) {
		if (off > len || len - off < 8 ||
		    off - sizeof(ip6) > payload_len ||
		    8 > payload_len - (off - sizeof(ip6)))
		{
			malformed_ipv6_fragment++;
			return -1;
		}
		return 0;
	}
	if (next != IPPROTO_UDP || off > len || len - off < sizeof(struct udphdr) ||
	    off - sizeof(ip6) > payload_len) {
		malformed_ipv6_udp++;
		return -1;
	}

	memcpy(&dport, p + off + 2, sizeof(dport));
	memcpy(&udp_len, p + off + 4, sizeof(udp_len));
	udplen = (size_t)ntohs(udp_len);
	if (udplen < sizeof(struct udphdr) ||
	    udplen > payload_len - (off - sizeof(ip6))) {
		malformed_ipv6_udp++;
		return -1;
	}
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

	if (h == NULL || p == NULL || h->caplen > h->len) {
		malformed_link++;
		return -1;
	}
	packet_timestamp = (double)h->ts.tv_sec + (double)h->ts.tv_usec / 1000000.0;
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
		if (h->caplen < 8) {
			malformed_link++;
			return -1;
		}
		payload_len = ((uint16_t)p[4] << 8) | p[5];
		if (payload_len < 2 || (size_t)payload_len > h->caplen - 6) {
			malformed_link++;
			return -1;
		}
		proto = ((uint16_t)p[6] << 8) | p[7];
		off = 8;
		if (proto == 0x0021)
			return parse_ipv4(p + off, (size_t)payload_len - 2);
		if (proto == 0x0057)
			return parse_ipv6(p + off, (size_t)payload_len - 2);
		return 0;
	}

	if (dlt == DLT_PPP) {
		if (h->caplen < 2) {
			malformed_link++;
			return -1;
		}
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
		if (h->caplen < 4) {
			malformed_link++;
			return -1;
		}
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
		if (h->caplen < 14) {
			malformed_link++;
			return -1;
		}
		proto = ((uint16_t)p[12] << 8) | p[13];
		off = 14;
		/* Handle one or more VLAN/QinQ headers. */
		while (proto == 0x8100 || proto == 0x88a8 || proto == 0x9100) {
			if (h->caplen < off + 4) {
				malformed_link++;
				return -1;
			}
			proto = ((uint16_t)p[off + 2] << 8) | p[off + 3];
			off += 4;
		}
		if (proto == ETHERTYPE_IP)
			return parse_ipv4(p + off, h->caplen - off);
		if (proto == ETHERTYPE_IPV6)
			return parse_ipv6(p + off, h->caplen - off);
		return 0;
	}

	malformed_dlt++;
	return -1;
}

static void
packet_cb(u_char *user, const struct pcap_pkthdr *h, const u_char *p)
{
	struct timespec delivered;
	(void)user;
	if (h != NULL && clock_gettime(CLOCK_REALTIME, &delivered) == 0) {
		capture_lag_ms = capture_delivery_lag_ms((double)delivered.tv_sec +
		    (double)delivered.tv_nsec / 1000000000.0,
		    (double)h->ts.tv_sec + (double)h->ts.tv_usec / 1000000.0);
		if (capture_lag_ms > capture_max_lag_ms)
			capture_max_lag_ms = capture_lag_ms;
	}
	pthread_mutex_lock(&state_lock);
	if (parse_packet(h, p) < 0)
		packets_malformed++;
	pthread_mutex_unlock(&state_lock);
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
	int dlt, nonblock;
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
	    pcap_set_timeout(pcap_handle, CAPTURE_READ_TIMEOUT_MS) != 0) {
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
	if (pcap_setnonblock(pcap_handle, 1, errbuf) == -1) {
		fprintf(stderr, "ntpgeo: cannot enable nonblocking capture: %s\n", errbuf);
		pcap_close(pcap_handle);
		pcap_handle = NULL;
		return -1;
	}
	nonblock = pcap_getnonblock(pcap_handle, errbuf);
	if (nonblock != 1) {
		fprintf(stderr, "ntpgeo: cannot verify nonblocking capture: %s\n",
		    nonblock == -1 ? errbuf : "libpcap still reports blocking mode");
		pcap_close(pcap_handle);
		pcap_handle = NULL;
		return -1;
	}
#ifdef __OpenBSD__
	{
		struct timeval wait_timeout = {0, 100000};
		int fd = pcap_fileno(pcap_handle);
		/* BPF's partial-buffer delivery timeout is separate from read timeout. */
		if (ioctl(fd, BIOCSWTIMEOUT, &wait_timeout) == -1)
			fprintf(stderr, "ntpgeo: warning: BIOCSWTIMEOUT: %s\n", strerror(errno));
		if (ioctl(fd, BIOCGWTIMEOUT, &wait_timeout) == 0)
			capture_wait_timeout_ms = (int)(wait_timeout.tv_sec * 1000 +
			    wait_timeout.tv_usec / 1000);
		else
			fprintf(stderr, "ntpgeo: warning: BIOCGWTIMEOUT: %s\n", strerror(errno));
		if (ioctl(fd, BIOCGBLEN, &capture_effective_buffer) == -1)
			fprintf(stderr, "ntpgeo: warning: BIOCGBLEN: %s\n", strerror(errno));
	}
#endif
	capture_selectable_fd = pcap_get_selectable_fd(pcap_handle);
	if (capture_selectable_fd == -1)
		fprintf(stderr,
		    "ntpgeo: pcap has no selectable fd; using 50ms service timer\n");
	fprintf(stderr, "ntpgeo: capture mode=nonblocking/%s service_ms=50 "
	    "buffer_requested=%u buffer_effective=%u waittimeout_ms=%d "
	    "(0 buffer/-1 timeout means unknown)\n",
	    capture_selectable_fd == -1 ? "timer" : "poll+timer",
	    bpf_buffer_size, capture_effective_buffer, capture_wait_timeout_ms);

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

	if (pcap_handle == NULL)
		return;
	fprintf(stderr, "ntpgeo: capture health reason=%s mode=nonblocking/%s "
	    "buffer_requested=%u buffer_effective=%u waittimeout_ms=%d "
	    "dispatches=%llu full_batches=%llu max_gap_ms=%.3f "
	    "dispatch_ms=%llu max_dispatch_ms=%.3f lag_ms=%.3f max_lag_ms=%.3f\n",
	    reason, capture_selectable_fd == -1 ? "timer" : "poll+timer",
	    bpf_buffer_size, capture_effective_buffer, capture_wait_timeout_ms,
	    (unsigned long long)capture_dispatches,
	    (unsigned long long)capture_full_batches,
	    (double)capture_max_gap_ns / 1000000.0,
	    (unsigned long long)capture_batch_ms,
	    (double)capture_max_duration_ns / 1000000.0,
	    capture_lag_ms, capture_max_lag_ms);
	if (pcap_stats(pcap_handle, &ps) != 0)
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
	capture_selectable_fd = -1;
	free(live_sources);
	live_sources = NULL;
	live_source_capacity = 0;
	live_source_count = 0;
	live_active_count = 0;
	live_active_scan = 0;
	live_active_count_time = 0;
	free(live_asns);
	live_asns = NULL;
	live_asn_capacity = 0;
	live_asn_count = 0;
	free(live_asn_index);
	live_asn_index = NULL;
	live_asn_index_capacity = 0;
	live_top_heap_count = 0;
	memset(mem_country_index, 0, sizeof(mem_country_index));
	memset(live_country_index, 0, sizeof(live_country_index));
	memset(live_request_buckets, 0, sizeof(live_request_buckets));
	memset(live_lifetime, 0, sizeof(live_lifetime));
	live_interval_count = 0;
	live_interval_sum = 0.0;
	memset(live_interval_hist, 0, sizeof(live_interval_hist));
	free(cached_asns);
	cached_asns = NULL;
	cached_asn_capacity = 0;
	cached_asn_count = 0;
	pthread_mutex_lock(&analysis_lock);
	if (cached_sources != NULL &&
	    (published_analysis == NULL ||
	    cached_sources != published_analysis->sources))
		free(cached_sources);
	cached_sources = NULL;
	cached_source_capacity = 0;
	cached_source_count = 0;
	analysis_result_free(published_analysis);
	published_analysis = NULL;
	analysis_updating = 0;
	pthread_mutex_unlock(&analysis_lock);
	free(asn_ranges);
	asn_ranges = NULL;
	asn_range_count = 0;
	asn_range_capacity = 0;
}

static void print_live_countries(void);
static void live_terminal_restore(void);
static int live_terminal_setup(void);
static void live_keyboard_poll(void);
static void *analysis_worker(void *);

static int
run_capture(int live)
{
        live_mode = live;
		time_t last_stats = 0;
		int fatal = 0;

		/* isatty may issue terminal ioctls; cache both probes before pledge. */
		live_stdin_tty = isatty(STDIN_FILENO);
		live_stdout_tty = isatty(STDOUT_FILENO);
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
		if (apply_sandbox(1, live && (live_stdin_tty || live_stdout_tty)) == -1) {
			capture_close();
			geoip_close();
			db_close();
			return 1;
		}
		if (live && live_terminal_setup() == -1) {
			fprintf(stderr, "ntpgeo: cannot configure live terminal: %s\n", strerror(errno));
			capture_close();
			geoip_close();
			db_close();
			return 1;
		}
		if (pthread_create(&db_thread, NULL, db_worker, NULL) != 0) {
			fprintf(stderr, "ntpgeo: unable to start database worker\n");
			live_terminal_restore(); capture_close(); geoip_close(); db_close();
			return 1;
		}
		db_thread_started = 1;
		if (pthread_create(&analysis_thread, NULL, analysis_worker, NULL) != 0) {
			fprintf(stderr, "ntpgeo: unable to start analysis worker\n");
			workers_request_stop();
			pthread_join(db_thread, NULL); db_thread_started = 0;
			live_terminal_restore(); capture_close(); geoip_close(); db_close();
			return 1;
		}
		analysis_thread_started = 1;
		fprintf(stderr, "ntpgeo: startup complete; starting capture in 1 second\n");
		sleep(1);
		capture_schedule_init(&capture_schedule, monotonic_ns(), packets_accounted);

		while (!stop_requested) {
			struct pollfd pollfds[2];
		nfds_t poll_count = 0;
		int stdin_index = -1, pcap_index = -1;
		int poll_timeout, poll_rc, ready = 0, rc;
		uint64_t mono_now, work_start, batch_start, batch_end;
		unsigned int batches = 0;
		time_t now;

		if (live && live_tty_enabled) {
			stdin_index = (int)poll_count;
			pollfds[poll_count].fd = STDIN_FILENO;
			pollfds[poll_count].events = POLLIN;
			pollfds[poll_count].revents = 0;
			poll_count++;
		}
		if (capture_selectable_fd != -1) {
			pcap_index = (int)poll_count;
			pollfds[poll_count].fd = capture_selectable_fd;
			pollfds[poll_count].events = POLLIN;
			pollfds[poll_count].revents = 0;
			poll_count++;
		}
		poll_timeout = capture_schedule_timeout(&capture_schedule, monotonic_ns(),
		    live, live_redraw_requested || resize_requested);
		poll_rc = poll(pollfds, poll_count, poll_timeout);
		if (poll_rc == -1) {
			if (errno != EINTR) {
				fprintf(stderr, "ntpgeo: poll: %s\n", strerror(errno));
				fatal = 1;
				break;
			}
			/* No revents are valid after EINTR; still service elapsed deadlines. */
			if (stdin_index != -1)
				pollfds[stdin_index].revents = 0;
			if (pcap_index != -1)
				pollfds[pcap_index].revents = 0;
		}
		if (stdin_index != -1 &&
		    (pollfds[stdin_index].revents & POLLNVAL) != 0) {
			fprintf(stderr, "ntpgeo: poll: invalid stdin descriptor\n");
			fatal = 1;
			break;
		}
		if (stdin_index != -1 &&
		    (pollfds[stdin_index].revents & (POLLIN | POLLHUP | POLLERR)) != 0)
			live_keyboard_poll();
		if (stdin_index != -1 &&
		    (pollfds[stdin_index].revents & (POLLHUP | POLLERR)) != 0) {
			/* A disconnected terminal must not leave an always-ready poll fd. */
			fprintf(stderr, "ntpgeo: live input disconnected; disabling keyboard\n");
			live_tty_enabled = 0;
		}
		if (stop_requested)
			break;
		if (pcap_index != -1) {
			if ((pollfds[pcap_index].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
				fprintf(stderr, "ntpgeo: capture poll descriptor error: revents=0x%x\n",
				    (unsigned int)pollfds[pcap_index].revents);
				fatal = 1;
				break;
			}
			ready = (pollfds[pcap_index].revents & POLLIN) != 0;
		}
		mono_now = monotonic_ns();
		if (capture_schedule_due(&capture_schedule, mono_now, ready)) {
			work_start = mono_now;
			capture_schedule_begin(&capture_schedule, mono_now);
			do {
				batch_start = monotonic_ns();
				if (capture_last_dispatch_ns != 0 &&
				    batch_start - capture_last_dispatch_ns > capture_max_gap_ns)
					capture_max_gap_ns = batch_start - capture_last_dispatch_ns;
				capture_last_dispatch_ns = batch_start;
				rc = pcap_dispatch(pcap_handle, CAPTURE_BATCH, packet_cb, NULL);
				batch_end = monotonic_ns();
				capture_batch_ms = (batch_end - batch_start) / 1000000ULL;
				if (batch_end - batch_start > capture_max_duration_ns)
					capture_max_duration_ns = batch_end - batch_start;
				capture_dispatches++;
				batches++;
				if (rc == CAPTURE_BATCH)
					capture_full_batches++;
				capture_schedule_result(&capture_schedule, rc);
				if (rc < 0) {
					if (rc != PCAP_ERROR_BREAK) {
						fprintf(stderr, "ntpgeo: pcap_dispatch: %s\n",
						    pcap_geterr(pcap_handle));
						fatal = 1;
					} else
						stop_requested = 1;
					break;
				}
				if (verbose)
					fprintf(stderr, "ntpgeo: pcap_dispatch returned %d\n", rc);
			} while (!stop_requested && capture_schedule_continue(&capture_schedule,
			    batches, work_start, monotonic_ns()));
		}
		if (fatal || stop_requested)
			break;

		mono_now = monotonic_ns();
		(void)capture_schedule_sample(&capture_schedule, mono_now, packets_accounted);
		now = time(NULL);
		if (live && capture_schedule_redraw(&capture_schedule, mono_now,
		    live_redraw_requested || resize_requested,
		    (uint64_t)update_interval * 1000000000ULL)) {
			print_live_countries();
			live_redraw_requested = 0;
		}

			if (mem_minute != 0 && mem_minute != now_minute()) {
				if (flush_counters(1) == -1)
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
				if (flush_counters(0) == -1) {
					fatal = 1;
					break;
				}

				if ((uint64_t)now % 3600 < FLUSH_INTERVAL) {
					db_wait_idle();
					if (purge_old() == -1)
						fatal = 1;
				}
			}

			if (now - last_stats >= FLUSH_INTERVAL) {
				if (verbose)
					capture_stats("periodic");
				last_stats = now;
			}
		}

		if (flush_counters(1) == -1) {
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

		workers_request_stop();
		if (analysis_thread_started) {
			pthread_join(analysis_thread, NULL);
			analysis_thread_started = 0;
		}
		if (db_thread_started) {
			pthread_join(db_thread, NULL);
			db_thread_started = 0;
		}
		live_terminal_restore();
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
	const struct live_source *sa = a, *sb = b;
	if (sa->packets < sb->packets)
		return 1;
	if (sa->packets > sb->packets)
		return -1;
	return strcmp(sa->text, sb->text);
}

static int
cmp_asn_desc(const void *a, const void *b)
{
	const struct live_asn *aa = a, *bb = b;
	uint64_t av, bv;

	if (asn_sort_mode == ASN_SORT_SOURCES) {
		av = aa->sources;
		bv = bb->sources;
	} else {
		/* Share has the same ordering as packets for one snapshot total. */
		av = aa->packets;
		bv = bb->packets;
	}
	if (av < bv)
		return 1;
	if (av > bv)
		return -1;
	if (asn_sort_mode == ASN_SORT_SOURCES) {
		if (aa->packets < bb->packets)
			return 1;
		if (aa->packets > bb->packets)
			return -1;
	}
	return aa->asn > bb->asn ? 1 : aa->asn < bb->asn ? -1 : 0;
}

static void *
analysis_worker(void *arg)
{
	(void)arg;
	while (!workers_stop) {
		struct analysis_result *r = calloc(1, sizeof(*r));
		struct timespec start, end;
		pthread_mutex_lock(&analysis_lock);
		analysis_updating = 1;
		pthread_mutex_unlock(&analysis_lock);
		if (r == NULL) {
			pthread_mutex_lock(&analysis_lock);
			analysis_updating = 0;
			pthread_mutex_unlock(&analysis_lock);
			break;
		}
		clock_gettime(CLOCK_MONOTONIC, &start);
		pthread_mutex_lock(&state_lock);
		refresh_live_active_count_locked(time(NULL));
		memcpy(r->countries, live_mem, sizeof(r->countries));
		r->requests = packets_accounted;
		r->source_total = live_source_count;
		r->active = live_active_count;
		r->live_v4 = packets_ipv4;
		r->live_v6 = packets_ipv6;
		r->live_unknown = live_unknown;
		r->source_tracking_alloc_failures = source_tracking_alloc_failures;
		r->asn_unknown = asn_unknown;
		r->asn_tracking_alloc_failures = asn_tracking_alloc_failures;
		r->asn_malformed_rows = asn_malformed_rows;
		r->asn_unrouted_rows = asn_unrouted_rows;
		memcpy(r->request_buckets, live_request_buckets,
		    sizeof(r->request_buckets));
		memcpy(r->lifetime, live_lifetime, sizeof(r->lifetime));
		r->intervals = live_interval_count;
		r->interval_sum = live_interval_sum;
		memcpy(r->hist, live_interval_hist, sizeof(r->hist));
		r->source_count = live_top_heap_count;
		if (r->source_count != 0) {
			r->sources = calloc(r->source_count, sizeof(*r->sources));
			if (r->sources != NULL)
				for (size_t i = 0; i < r->source_count; i++)
					r->sources[i] = live_sources[live_top_heap[i]];
			else
				r->source_count = 0;
		}
		if (live_asn_count != 0) {
			r->asns = calloc(live_asn_count, sizeof(*r->asns));
			if (r->asns != NULL) {
				memcpy(r->asns, live_asns, live_asn_count * sizeof(*r->asns));
				r->asn_count = live_asn_count;
			}
		}
		pthread_mutex_unlock(&state_lock);
		if (workers_stop) {
			analysis_result_free(r);
			return NULL;
		}
		if (r->source_count > 1)
			qsort(r->sources, r->source_count, sizeof(*r->sources),
			    cmp_source_desc);
		if (r->source_count != 0) {
			for (size_t i = 0; i < r->source_count && i < 10; i++)
				r->top10 += r->sources[i].packets;
		}
		clock_gettime(CLOCK_MONOTONIC, &end);
		r->completed_at = time(NULL);
		r->duration_ms = (end.tv_sec - start.tv_sec) * 1000.0 +
		    (end.tv_nsec - start.tv_nsec) / 1000000.0;
		pthread_mutex_lock(&analysis_lock);
		if (workers_stop) {
			pthread_mutex_unlock(&analysis_lock);
			analysis_result_free(r);
			return NULL;
		}
		/* ASN pages sort a private copy of the immutable aggregate snapshot. */
		free(cached_asns);
		cached_asns = NULL;
		cached_asn_capacity = 0;
		cached_asn_count = 0;
		/* cached_sources aliases the currently published bounded top-N data. */
		cached_sources = r->sources;
		cached_source_capacity = r->source_count;
		cached_source_count = (int)r->source_count;
		analysis_last_completed = r->completed_at;
		analysis_last_ms = r->duration_ms;
		analysis_updating = 0;
		analysis_result_free(published_analysis);
		published_analysis = r;
		top_cache_time = r->completed_at;
		pthread_mutex_unlock(&analysis_lock);
		sleep(ANALYSIS_INTERVAL);
	}
	return NULL;
}

static void
live_terminal_restore(void)
{
	if (live_tty_saved) {
		(void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &live_tty_original);
		live_tty_saved = 0;
	}
}

static int
live_terminal_setup(void)
{
	struct termios raw;

	if (!live_stdin_tty || !live_stdout_tty ||
	    output_mode == OUTPUT_PLAIN)
		return 0;
	if (tcgetattr(STDIN_FILENO, &live_tty_original) == -1)
		return -1;
	raw = live_tty_original;
	cfmakeraw(&raw);
	raw.c_oflag = live_tty_original.c_oflag;
	if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) == -1)
		return -1;
	if (fcntl(STDIN_FILENO, F_SETFL, fcntl(STDIN_FILENO, F_GETFL) | O_NONBLOCK) == -1) {
		(void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &live_tty_original);
		return -1;
	}
	live_tty_saved = 1;
	live_tty_enabled = 1;
	return 0;
}

static void
live_key(unsigned char c)
{
	if (c == 'q' || c == 3) {
		stop_requested = 1;
		if (pcap_handle != NULL)
			pcap_breakloop(pcap_handle);
		return;
	}
	if (c == '\t') {
		live_page = live_page % 5 + 1;
		live_redraw_requested = 1;
	} else if (c >= '1' && c <= '5') {
		live_page = c - '0';
		live_redraw_requested = 1;
	}
	else if (live_page == 2 && (c == 's' || c == 'P' || c == 'S')) {
		asn_sort_mode = c == 's' ? ASN_SORT_SOURCES :
		    c == 'P' ? ASN_SORT_PACKETS : ASN_SORT_SHARE;
		cached_asn_count = 0;
		top_cache_time = 0;
		live_redraw_requested = 1;
	}
}

static void
live_keyboard_poll(void)
{
	unsigned char buf[32];
	ssize_t n;

	if (!live_tty_enabled)
		return;
	while ((n = read(STDIN_FILENO, buf, sizeof(buf))) > 0) {
		for (ssize_t i = 0; i < n; i++) {
			if (live_key_buffer_len < sizeof(live_key_buffer))
				live_key_buffer[live_key_buffer_len++] = buf[i];
		}
	}
	while (live_key_buffer_len != 0) {
		unsigned char c = live_key_buffer[0];
		if (c != 0x1b) {
			live_key_buffer_len--;
			memmove(live_key_buffer, live_key_buffer + 1, live_key_buffer_len);
			live_key(c);
			continue;
		}
		if (live_key_buffer_len < 2)
			return;
		if (live_key_buffer[1] != '[') {
			live_key_buffer_len -= 2;
			memmove(live_key_buffer, live_key_buffer + 2, live_key_buffer_len);
			continue;
		}
		if (live_key_buffer_len < 3)
			return;
		size_t sequence_len = 0;
		for (size_t j = 2; j < live_key_buffer_len; j++)
			if (live_key_buffer[j] >= 0x40 && live_key_buffer[j] <= 0x7e) {
				sequence_len = j + 1;
				break;
			}
		if (sequence_len == 0)
			return;
		c = live_key_buffer[sequence_len - 1];
		if (c == 'C') {
			live_page = live_page % 5 + 1;
			live_redraw_requested = 1;
			live_key_buffer_len -= sequence_len;
			memmove(live_key_buffer, live_key_buffer + sequence_len, live_key_buffer_len);
			continue;
		}
		if (c == 'Z') {
			live_page = live_page > 1 ? live_page - 1 : 5;
			live_redraw_requested = 1;
			live_key_buffer_len -= sequence_len;
			memmove(live_key_buffer, live_key_buffer + sequence_len, live_key_buffer_len);
			continue;
		}
		if (c == 'D') {
			live_page = live_page > 1 ? live_page - 1 : 5;
			live_redraw_requested = 1;
			live_key_buffer_len -= sequence_len;
			memmove(live_key_buffer, live_key_buffer + sequence_len, live_key_buffer_len);
			continue;
		}
		/* Discard a complete, bounded CSI sequence without interpreting it. */
		live_key_buffer_len -= sequence_len;
		memmove(live_key_buffer, live_key_buffer + sequence_len, live_key_buffer_len);
	}
}

/* Copy a display field without allowing input control characters to break rows. */
static void
live_clean_field(char *dst, size_t dstlen, const char *src)
{
	size_t i;
	if (dstlen == 0)
		return;
	for (i = 0; i + 1 < dstlen && src != NULL && src[i] != '\0'; i++)
		dst[i] = (unsigned char)src[i] < 0x20 || src[i] == 0x7f ? ' ' : src[i];
	dst[i] = '\0';
}

static void
live_ellipsis_field(char *dst, size_t dstlen, const char *src)
{
	size_t len;
	if (dstlen == 0)
		return;
	live_clean_field(dst, dstlen, src);
	len = strlen(dst);
	if (len + 1 < dstlen)
		return;
	if (dstlen <= 4) {
		dst[dstlen - 1] = '\0';
		return;
	}
	dst[dstlen - 4] = '.';
	dst[dstlen - 3] = '.';
	dst[dstlen - 2] = '.';
	dst[dstlen - 1] = '\0';
}

static int
live_source_org_width(int width)
{
	/* Match the source-row format and retain one terminal safety column. */
	int orgw = width - (4 + 1 + 16 + 1 + 1 + 5 + 1 + 10 + 1 + 6 + 1 + 1 + 2) - 1;
	return orgw < 1 ? 1 : orgw;
}

static void
live_country_header(char *dst, size_t dstlen, int requests_width)
{
	snprintf(dst, dstlen, "%4s %-8.8s %*s %5s", "Rank", "Country",
	    requests_width, "Requests", "Share");
}

static void
live_source_header(char *dst, size_t dstlen, int width)
{
	char org[ASN_ORG_LEN];
	int orgw = live_source_org_width(width);
	size_t orglen = (size_t)(orgw + 1) < sizeof(org) ? (size_t)(orgw + 1) : sizeof(org);

	/* Keep the long organization label in the same bounded field as rows. */
	live_ellipsis_field(org, orglen, "ASN organization");
	snprintf(dst, dstlen, "%4s %-16.16s %-*.*s %5s %10s %6s %-2.2s",
	    "Rank", "Source", orgw, orgw, org, "ASN", "Packets", "Share", "Country");
}

static void
refresh_live_top_cache(const struct analysis_result *snapshot, time_t now,
    int requested_rows)
{
	(void)requested_rows;
	if (snapshot != NULL) {
		cached_sources = snapshot->sources;
		cached_source_capacity = snapshot->source_count;
		cached_source_count = (int)snapshot->source_count;
	} else {
		cached_sources = NULL;
		cached_source_capacity = 0;
		cached_source_count = 0;
	}
	top_cache_time = now;
}

/* ASN rows are refreshed on every ASN-page render so counters never age out. */
static void
refresh_live_asn_cache(const struct analysis_result *snapshot, uint64_t *total)
{
	size_t asn_count;

	/* Copy only the small immutable ASN aggregate snapshot; never scan sources. */
	if (snapshot == NULL) {
		*total = 0;
		cached_asn_count = 0;
		return;
	}
	asn_count = snapshot->asn_count;
	*total = snapshot->requests;
	if (asn_count > cached_asn_capacity) {
		struct live_asn *v;
		size_t cap = cached_asn_capacity == 0 ? 64 : cached_asn_capacity;
		while (cap < asn_count) {
			if (cap > SIZE_MAX / 2) {
				cap = asn_count;
				break;
			}
			cap *= 2;
		}
		if (cap > SIZE_MAX / sizeof(*cached_asns)) {
			cached_asn_count = 0;
			return;
		}
		v = realloc(cached_asns, cap * sizeof(*cached_asns));
		if (v == NULL) {
			cached_asn_count = 0;
			return;
		}
		cached_asns = v;
		cached_asn_capacity = cap;
	}
	if (asn_count != 0)
		memcpy(cached_asns, snapshot->asns,
		    asn_count * sizeof(*cached_asns));
	cached_asn_count = (int)asn_count;
	if (asn_count > 1)
		qsort(cached_asns, asn_count, sizeof(cached_asns[0]), cmp_asn_desc);
}

static void
live_page_begin(const char *name)
{
	char line[256];
	if (output_mode != OUTPUT_PLAIN && live_stdout_tty)
		live_frame_printf("\033[H\033[J");
	snprintf(line, sizeof(line), "Page %d/5 | %s | 1-5 select Tab/right next Shift-Tab/left previous q/Ctrl-C quit%s",
	    live_page, name, live_page == 2 ? " | ASN sort: s sources P packets S share" : "");
	live_frame_printf("%.*s\n\n", terminal_width > 0 ? terminal_width : 80, line);
}

/* Keep dashboard rows bounded even when a terminal is very narrow. */
static void
live_row3(const char *a, unsigned long long value, const char *meaning)
{
	char line[512];
	int width = terminal_width > 0 ? terminal_width : 80;
	snprintf(line, sizeof(line), "%-18s %12llu  %s", a, value, meaning);
	live_frame_printf("%.*s\n", width, line);
}

static void
live_text(const char *text)
{
	live_frame_printf("%.*s\n", terminal_width > 0 ? terminal_width : 80, text);
}

static void
live_share_row(const char *label, uint64_t value, uint64_t total, const char *meaning)
{
	char text[128];
	snprintf(text, sizeof(text), "%s (%.1f%%)", meaning, total ? 100.0 * (double)value / (double)total : 0.0);
	live_row3(label, (unsigned long long)value, text);
}

static void
live_limited_text(const char *fmt, ...)
{
	char line[512];
	va_list ap;
	int width = terminal_width > 0 ? terminal_width : 80;
	va_start(ap, fmt);
	vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	live_frame_printf("%.*s\n", width, line);
}

static int
live_budget(int used)
{
	int height = terminal_height > 0 ? terminal_height : 24;
	return height - used - 3 > 0 ? height - used - 3 : 0;
}

static void
render_live_asn_page(const struct analysis_result *snapshot)
{
	uint64_t total = 0, unknown, allocation_failures;
	refresh_live_asn_cache(snapshot, &total);
	unknown = snapshot != NULL ? snapshot->asn_unknown : 0;
	allocation_failures = snapshot != NULL ?
	    snapshot->asn_tracking_alloc_failures : 0;
	live_page_begin("ASN information");
	live_frame_printf("ASNs sorted by %s (sources, packets, share, country, organization)\n",
	    asn_sort_mode == ASN_SORT_SOURCES ? "sources" :
	    asn_sort_mode == ASN_SORT_SHARE ? "share" : "packets");
	live_frame_printf("Rank Country ASN              Sources       Packets     Share Organization\n");
	/* Diagnostics follow the ranked rows when space remains. */
	int rows = live_budget(3);
	if (rows < 0) rows = 0;
	int org_width = terminal_width - 61;
	if (org_width < 1) org_width = 1;
	for (int i = 0; i < cached_asn_count && i < rows; i++) {
		char line[512];
		snprintf(line, sizeof(line), "%4d %-7s %-12u %12llu %12llu %8.2f%% %.*s", i + 1,
		    cached_asns[i].country[0] ? cached_asns[i].country : "??",
		    cached_asns[i].asn, (unsigned long long)cached_asns[i].sources,
		    (unsigned long long)cached_asns[i].packets,
		    total ? 100.0 * cached_asns[i].packets / total : 0.0,
		    org_width, cached_asns[i].org[0] ? cached_asns[i].org : "unknown");
		live_frame_printf("%.*s\n", terminal_width, line);
	}
	if (rows > cached_asn_count && live_budget(3 + cached_asn_count) >= 4) {
		live_row3("Unknown sources", (unsigned long long)unknown, "not matched by ASN ranges");
		live_row3("Allocation failures", (unsigned long long)allocation_failures, "source tracking could not grow");
		live_row3("Malformed rows", (unsigned long long)(snapshot != NULL ?
		    snapshot->asn_malformed_rows : 0), "skipped while loading database");
		live_row3("Unrouted rows", (unsigned long long)(snapshot != NULL ?
		    snapshot->asn_unrouted_rows : 0), "valid ASN 0 ranges");
	}
}

static void
render_live_ntp_page(void)
{
	int compact = terminal_height <= 0 || terminal_height < 45;
	live_page_begin("NTP summary");
	live_row3("Packets seen", packets_seen, "captured before parsing");
	live_row3("NTP packets", packets_ntp, "UDP destination port 123");
	live_row3("IPv4 packets", packets_ipv4, "accounted IPv4 requests");
	live_row3("IPv6 packets", packets_ipv6, "accounted IPv6 requests");
	live_row3("Packets accounted", packets_accounted, "written to in-memory counters");
	live_row3("NTP truncated", ntp_truncated, "payload shorter than 48 bytes");
	live_row3("NTP invalid", ntp_invalid, "unsupported header fields");
	uint64_t version_total = 0, mode_total = 0, stratum_total = 0;
	for (int i = 1; i < NTP_VERSION_MAX; i++) version_total += ntp_versions[i];
	for (int i = 1; i < NTP_MODE_MAX; i++) mode_total += ntp_modes[i];
	for (int i = 0; i <= 16; i++) stratum_total += ntp_strata[i];
	if (compact) {
		int compact_gap_budget = live_budget(4) - 10;
		#define NTP_COMPACT_GAP() do { \
			if (compact_gap_budget > 0) { live_text(""); compact_gap_budget--; } \
		} while (0)
		char line[2048];
		NTP_COMPACT_GAP();
		int used = snprintf(line, sizeof(line), "Versions:");
		for (int i = 1; i < NTP_VERSION_MAX; i++) if (ntp_versions[i] != 0)
			used += snprintf(line + used, sizeof(line) - (size_t)used, " v%d=%llu(%.1f%%)", i,
			    (unsigned long long)ntp_versions[i], version_total ? 100.0 * ntp_versions[i] / version_total : 0.0);
		if (used == 9) snprintf(line, sizeof(line), "Versions: none");
		live_text(line);
		NTP_COMPACT_GAP();
		used = snprintf(line, sizeof(line), "Modes:");
		for (int i = 1; i < NTP_MODE_MAX; i++) if (ntp_modes[i] != 0)
			used += snprintf(line + used, sizeof(line) - (size_t)used, " m%d=%llu(%.1f%%)", i,
			    (unsigned long long)ntp_modes[i], mode_total ? 100.0 * ntp_modes[i] / mode_total : 0.0);
		if (used == 6) snprintf(line, sizeof(line), "Modes: none");
		live_text(line);
		NTP_COMPACT_GAP();
		used = snprintf(line, sizeof(line), "Strata:");
		for (int i = 0; i <= 16; i++) if (ntp_strata[i] != 0)
			used += snprintf(line + used, sizeof(line) - (size_t)used, " s%d=%llu(%.1f%%)", i,
			    (unsigned long long)ntp_strata[i], stratum_total ? 100.0 * ntp_strata[i] / stratum_total : 0.0);
		if (used == 7) snprintf(line, sizeof(line), "Strata: none");
		live_text(line);
		#undef NTP_COMPACT_GAP
		return;
	}
	int rows = live_budget(11);
	#define NTP_FULL_GAP() do { \
		if (rows > 1) { live_text(""); rows--; } \
	} while (0)
	NTP_FULL_GAP();
	live_text("Versions (value/count/share)");
	for (int i = 1; i < NTP_VERSION_MAX && rows-- > 0; i++)
		{ char label[16]; snprintf(label, sizeof(label), "v%d", i);
		live_share_row(label, ntp_versions[i], version_total, "NTP version"); }
	NTP_FULL_GAP();
	live_text("Modes (value/count/share; 1 client 2 server 3 sym-active 4 sym-passive 5 broadcast 6 control 7 private)");
	for (int i = 1; i < NTP_MODE_MAX && rows-- > 0; i++)
		{ char label[16]; snprintf(label, sizeof(label), "m%d", i);
		live_share_row(label, ntp_modes[i], mode_total, i == 1 ? "client" : i == 2 ? "server" : i == 3 ? "symmetric active" : i == 4 ? "symmetric passive" : i == 5 ? "broadcast" : i == 6 ? "control" : "private"); }
	NTP_FULL_GAP();
	if (rows > 0) {
		live_frame_printf("Strata (value/count/share)\n");
		for (int i = 0; i <= 16 && rows-- > 0; i++)
			{ char label[16]; snprintf(label, sizeof(label), "s%d", i);
			live_share_row(label, ntp_strata[i], stratum_total, i <= 1 ? "reference/server" : "downstream"); }
	}
	#undef NTP_FULL_GAP
}

static void
render_live_health_page(void)
{
	struct pcap_stat ps;
	size_t backlog;
	uint64_t flush_ms;
	time_t analysis_age;
	pthread_mutex_lock(&db_queue_lock);
	backlog = db_queue_count;
	flush_ms = db_last_flush_ms;
	pthread_mutex_unlock(&db_queue_lock);
	analysis_age = analysis_last_completed ? time(NULL) - analysis_last_completed : 0;
	live_page_begin("Capture health");
	if (terminal_height < 45) {
		live_limited_text("Mode: nonblocking/%s buf(req/eff)=%u/%uB wait=%dms service=50ms budget=4/5ms",
		    capture_selectable_fd == -1 ? "timer" : "poll+timer",
		    bpf_buffer_size, capture_effective_buffer, capture_wait_timeout_ms);
		live_limited_text("Dispatch=%llu full=%llu gap(max)=%.3fms dur(last/max)=%llu/%.3fms lag(last/max)=%.3f/%.3fms",
		    (unsigned long long)capture_dispatches, (unsigned long long)capture_full_batches,
		    (double)capture_max_gap_ns / 1000000.0, (unsigned long long)capture_batch_ms,
		    (double)capture_max_duration_ns / 1000000.0, capture_lag_ms, capture_max_lag_ms);
	} else {
		live_limited_text("Mode: nonblocking/%s, service 50ms, budget 4 batches/5ms",
		    capture_selectable_fd == -1 ? "timer" : "poll+timer");
		live_limited_text("Buffer: requested %u effective %u bytes; waittimeout %dms",
		    bpf_buffer_size, capture_effective_buffer, capture_wait_timeout_ms);
		live_limited_text("Dispatches: %llu full batches: %llu max gap: %.3fms",
		    (unsigned long long)capture_dispatches, (unsigned long long)capture_full_batches,
		    (double)capture_max_gap_ns / 1000000.0);
		live_limited_text("Dispatch: last %llums max %.3fms; lag: last %.3f max %.3fms",
		    (unsigned long long)capture_batch_ms,
		    (double)capture_max_duration_ns / 1000000.0, capture_lag_ms, capture_max_lag_ms);
		live_row3("Packet batch ms", capture_batch_ms, "latest bounded pcap dispatch duration");
	}
	live_row3("DB backlog", backlog, "queued minute snapshots");
	live_row3("DB flush ms", flush_ms, "latest asynchronous commit duration");
	if (terminal_height < 45)
		live_limited_text("Analysis: age %llds duration %.3fms (latest published snapshot)",
		    (long long)analysis_age, analysis_last_ms);
	else {
		live_row3("Analysis age s", analysis_age, "age of published immutable snapshot");
		live_row3("Analysis ms", (uint64_t)analysis_last_ms, "latest ranking/population calculation");
	}
	live_frame_printf("\n");
	live_text("Parser stages (count and discard semantics)");
	live_row3("DLT/link", malformed_dlt + malformed_link, "unsupported/truncated link framing; discarded");
	live_row3("IPv4 header", malformed_ipv4_header, "bad version/header; discarded");
	live_row3("IPv4 length", malformed_ipv4_length, "inconsistent lengths; discarded");
	live_row3("IPv4 protocol", malformed_ipv4_protocol, "not UDP; discarded");
	live_row3("IPv4 UDP", malformed_ipv4_udp, "bad UDP length; discarded");
	live_row3("IPv6 header", malformed_ipv6_header, "bad header/payload length; discarded");
	live_row3("IPv6 extension", malformed_ipv6_extension, "bad extension bounds; discarded");
	live_row3("IPv6 fragment", malformed_ipv6_fragment, "fragment cannot identify UDP; discarded");
	live_row3("IPv6 UDP", malformed_ipv6_udp, "not UDP/bad length; discarded");
	live_frame_printf("\n");
	live_text("NTP validation (count and discard semantics)");
	live_row3("Version invalid", ntp_invalid_version, "bad version; packet discarded; categories may overlap");
	live_row3("Mode invalid", ntp_invalid_mode, "bad mode; packet discarded; categories may overlap");
	live_row3("Stratum invalid", ntp_invalid_stratum, "bad stratum; packet discarded; categories may overlap");
	live_row3("Truncated", ntp_truncated, "NTP payload shorter than 48 bytes; discarded");
	live_row3("Total invalid", ntp_invalid, "any bad header field; discarded once per packet");
	live_row3("Accounting failures", packets_accounting_failed, "database/accounting error; not counted");
	live_row3("Packets seen", packets_seen, "accepted by capture callback");
	if (terminal_height >= 20 && pcap_handle != NULL && pcap_stats(pcap_handle, &ps) == 0) {
		double pct = (ps.ps_recv + ps.ps_drop) ? 100.0 * ps.ps_drop / (ps.ps_recv + ps.ps_drop) : 0.0;
		live_frame_printf("\n");
		live_text("BPF capture health");
		live_frame_printf("BPF receive: %u\nBPF drop: %u\nBPF delta: %u\nBPF drop percentage: %.4f%%\n",
		    ps.ps_recv, ps.ps_drop,
		    ps.ps_drop >= stats_last_bpf_drop ? ps.ps_drop - stats_last_bpf_drop : 0,
		    pct);
	}
	live_frame_printf("\n");
	live_text("ASN/database diagnostics");
	live_row3("ASN unknown", asn_unknown, "source has no matching range");
	live_row3("ASN allocation", asn_tracking_alloc_failures, "ASN aggregate could not grow");
	live_row3("ASN malformed", asn_malformed_rows, "database row skipped");
	live_row3("ASN unrouted", asn_unrouted_rows, "valid ASN 0 range");
}

static void
render_live_population_page(const struct analysis_result *snapshot)
{
	uint64_t requests = 0, snapshot_requests = 0, active = 0;
	uint64_t intervals = 0, request_buckets[5] = {0};
	uint64_t lifetime[4] = {0}, hist[HIST_BINS] = {0};
	double sum = 0.0, top = 0.0;
	double quantiles[5] = {0};
	size_t sources = 0;
	time_t now = time(NULL), analysis_age = 0;
	int analysis_is_updating;
	static const int quantile_percent[] = {50, 75, 90, 95, 99};

	/* All population values come from one immutable snapshot. This avoids
	 * copying or rescanning the capture source table during redraws. */
	if (snapshot != NULL) {
		requests = snapshot->requests;
		sources = snapshot->source_total;
		active = snapshot->active;
	} else {
		pthread_mutex_lock(&state_lock);
		requests = packets_accounted;
		sources = live_source_count;
		refresh_live_active_count_locked(now);
		active = live_active_count;
		pthread_mutex_unlock(&state_lock);
	}
	analysis_age = analysis_last_completed != 0 && now >= analysis_last_completed ?
	    now - analysis_last_completed : 0;
	analysis_is_updating = analysis_updating;
	if (snapshot != NULL) {
		snapshot_requests = snapshot->requests;
		intervals = snapshot->intervals;
		memcpy(request_buckets, snapshot->request_buckets, sizeof(request_buckets));
		memcpy(lifetime, snapshot->lifetime, sizeof(lifetime));
		memcpy(hist, snapshot->hist, sizeof(hist));
		sum = snapshot->interval_sum;
		top = snapshot->top10;
	} else
		analysis_is_updating = 1;
	if (intervals) {
		uint64_t rank, seen;
		for (int q = 0; q < 5; q++) {
			rank = ((intervals - 1) * (uint64_t)quantile_percent[q]) / 100;
			seen = 0;
			for (int b = 0; b < HIST_BINS; b++) {
				if (seen + hist[b] > rank) {
					quantiles[q] = 0.001 * (double)(1ULL << b) * 1.414213562;
					break;
				}
				seen += hist[b];
			}
		}
	}
	live_page_begin("Client population summary");
	if (terminal_height <= 0 || terminal_height < 40) {
		char line[2048];
		int used;
		int compact_gap_budget = live_budget(4) - 9;
#define POP_COMPACT_GAP() do { if (compact_gap_budget > 0) { live_text(""); compact_gap_budget--; } } while (0)
		live_text("Overview: session estimates, not unique-client identities");
		live_limited_text("Requests=%llu Sources=%llu Active(5m)=%llu", (unsigned long long)requests,
		    (unsigned long long)sources, (unsigned long long)active);
		if (analysis_last_completed != 0)
			live_limited_text("Analysis age: %llu seconds", (unsigned long long)analysis_age);
		else
			live_text("Analysis age: unavailable (no immutable snapshot yet)");
		live_limited_text("Analysis status: %s", analysis_is_updating ? "updating" : "current");
		POP_COMPACT_GAP();
		used = snprintf(line, sizeof(line), "Requests/source snapshot: 1=%llu 2-5=%llu 6-20=%llu 21-100=%llu >100=%llu",
		    (unsigned long long)request_buckets[0], (unsigned long long)request_buckets[1],
		    (unsigned long long)request_buckets[2], (unsigned long long)request_buckets[3],
		    (unsigned long long)request_buckets[4]);
		live_text(line);
		POP_COMPACT_GAP();
		used = snprintf(line, sizeof(line), "Lifetime snapshot: <1m=%llu 1-5m=%llu 5-30m=%llu >30m=%llu",
		    (unsigned long long)lifetime[0], (unsigned long long)lifetime[1],
		    (unsigned long long)lifetime[2], (unsigned long long)lifetime[3]);
		live_text(line);
		POP_COMPACT_GAP();
		if (intervals) {
			used = snprintf(line, sizeof(line), "Intervals snapshot: count=%llu mean=%.3fs",
			    (unsigned long long)intervals, sum / intervals);
			for (int q = 0; q < 5; q++)
				used += snprintf(line + used, sizeof(line) - (size_t)used, " P%d=%.3fs", quantile_percent[q], quantiles[q]);
		} else {
			snprintf(line, sizeof(line), "Intervals snapshot: count=0 mean=unavailable P50/P75/P90/P95/P99=unavailable");
		}
		live_text(line);
		POP_COMPACT_GAP();
		live_limited_text("Concentration snapshot: top10=%.1f%% of snapshot requests", snapshot_requests ? 100.0 * top / snapshot_requests : 0.0);
		POP_COMPACT_GAP();
		if (intervals) {
			double qps = (double)snapshot_requests / (double)(now - live_start + 1);
			live_limited_text("Equivalent estimate snapshot: mean=%.2f median=%.2f P90=%.2f clients (QPS*interval)",
			    qps * (sum / intervals), qps * quantiles[0], qps * quantiles[2]);
		} else {
			live_text("Equivalent estimate snapshot: unavailable until repeated source observations");
		}
		#undef POP_COMPACT_GAP
		return;
	}
	int budget = live_budget(4);
#define POP_HEAD(text) do { if (budget > 0) { live_text(text); budget--; } } while (0)
#define POP_ROW(label, value, meaning) do { if (budget > 0) { live_row3(label, value, meaning); budget--; } } while (0)
#define POP_GAP() do { if (budget > 1) { live_text(""); budget--; } } while (0)
	if (budget > 0) {
		if (analysis_last_completed != 0)
			live_limited_text("Analysis age: %llu seconds", (unsigned long long)analysis_age);
		else
			live_text("Analysis age: unavailable (no immutable snapshot yet)");
		budget--;
	}
	if (budget > 0) {
		live_limited_text("Analysis status: %s", analysis_is_updating ? "updating" : "current");
		budget--;
	}
	POP_HEAD("Overview (session estimates, not unique-client identities)");
	POP_ROW("Requests", requests, "observed during this live session");
	POP_ROW("Sources", sources, "distinct addresses retained in memory");
	POP_ROW("Active (5m)", active, "source seen in last five minutes");
	POP_GAP();
	POP_HEAD("Requests/source buckets (snapshot; exact source counts)");
	POP_ROW("1", request_buckets[0], "snapshot: exactly one request");
	POP_ROW("2-5", request_buckets[1], "snapshot: two through five requests");
	POP_ROW("6-20", request_buckets[2], "snapshot: six through twenty requests");
	POP_ROW("21-100", request_buckets[3], "snapshot: twenty-one through one hundred");
	POP_ROW(">100", request_buckets[4], "snapshot: more than one hundred requests");
	POP_GAP();
	POP_HEAD("Lifetime buckets (snapshot; exact source counts)");
	POP_ROW("<1m", lifetime[0], "snapshot: observed lifetime");
	POP_ROW("1-5m", lifetime[1], "snapshot: observed lifetime");
	POP_ROW("5-30m", lifetime[2], "snapshot: observed lifetime");
	POP_ROW(">30m", lifetime[3], "snapshot: observed lifetime");
	POP_GAP();
	POP_HEAD("Polling interval statistics and quantiles (snapshot)");
	if (intervals) {
		POP_ROW("Intervals", intervals, "snapshot: observed source intervals");
		POP_ROW("Mean ms", (unsigned long long)(sum / intervals * 1000.0), "snapshot: mean interval");
		for (int q = 0; q < 5; q++) {
			char label[16];
			snprintf(label, sizeof(label), "P%d ms", quantile_percent[q]);
			if (budget > 0) { live_row3(label, (unsigned long long)(quantiles[q] * 1000.0), "snapshot: histogram estimate"); budget--; }
		}
	} else POP_HEAD("No interval observations yet; snapshot quantiles unavailable");
	POP_GAP();
	POP_HEAD("Top-source concentration (snapshot)");
	if (budget > 0) { live_limited_text("Top 10: %.1f%% of snapshot requests", snapshot_requests ? 100.0 * top / snapshot_requests : 0.0); budget--; }
	POP_GAP();
	POP_HEAD("Equivalent-client estimates (snapshot QPS * observed interval)");
	if (intervals) {
		double qps = (double)snapshot_requests / (double)(now - live_start + 1);
		if (budget > 0) { live_limited_text("Mean %.2f clients (snapshot estimate)", qps * (sum / intervals)); budget--; }
		if (budget > 0) { live_limited_text("Median %.2f clients (snapshot estimate)", qps * quantiles[0]); budget--; }
		if (budget > 0) { live_limited_text("P90 %.2f clients (snapshot estimate)", qps * quantiles[2]); budget--; }
	} else POP_HEAD("Snapshot unavailable until repeated source observations");
#undef POP_HEAD
#undef POP_ROW
#undef POP_GAP
}

static void
print_live_countries(void)
{
	struct live_frame frame = {0};
	struct mem_country live_countries[NCOUNTRY];
	struct row rows[NCOUNTRY];
	const struct live_source *sources;
	const struct analysis_result *snapshot;
	int nrows = 0;
	int nsources = 0;
	uint64_t total;
	uint64_t live_v4;
	uint64_t live_v6;
	uint64_t live_unknown_count;
	uint64_t live_source_total;
	uint64_t live_source_failures;
	uint64_t live_asn_unknown;
	uint64_t live_asn_failures;
	uint64_t live_asn_malformed;
	uint64_t live_asn_unrouted;
		time_t now = time(NULL);
	int compact, wide;
	int width, height, used, rows_left;
	/* Capture one short-lived live snapshot; never format while state_lock is held. */
	pthread_mutex_lock(&state_lock);
	total = packets_accounted;
	live_v4 = packets_ipv4;
	live_v6 = packets_ipv6;
	live_unknown_count = live_unknown;
	live_source_total = live_source_count;
	live_source_failures = source_tracking_alloc_failures;
	live_asn_unknown = asn_unknown;
	live_asn_failures = asn_tracking_alloc_failures;
	live_asn_malformed = asn_malformed_rows;
	live_asn_unrouted = asn_unrouted_rows;
	memcpy(live_countries, live_mem, sizeof(live_countries));
	pthread_mutex_unlock(&state_lock);

	/* Hold the immutable snapshot only while formatting; terminal I/O follows. */
	pthread_mutex_lock(&analysis_lock);
	snapshot = published_analysis;
	active_live_frame = &frame;
	if (resize_requested || !terminal_size_initialized)
		update_terminal_size();

	if (live_page == 2) { render_live_asn_page(snapshot); goto frame_done; }
	if (live_page == 3) { render_live_ntp_page(); goto frame_done; }
	if (live_page == 4) { render_live_health_page(); goto frame_done; }
	if (live_page == 5) { render_live_population_page(snapshot); goto frame_done; }

	width = terminal_width > 0 ? terminal_width : 80;
	height = terminal_height > 0 ? terminal_height : 24;
	if (output_mode == OUTPUT_AUTO)
		compact = !live_stdout_tty || terminal_height < 40;
	else
		compact = output_mode == OUTPUT_COMPACT || output_mode == OUTPUT_PLAIN;
	wide = !compact && width >= 110;


	for (int i = 0; i < NCOUNTRY; i++) {
		if (live_countries[i].total == 0)
			continue;

		strlcpy(rows[nrows].country, live_countries[i].code,
		    sizeof(rows[nrows].country));
		rows[nrows].count = live_countries[i].total;
		nrows++;
	}

        for (int i = 0; i < nrows; i++)
                rows[i].pct = ((double)rows[i].count * 100.0) /
                    (double)total;

        qsort(rows, (size_t)nrows, sizeof(rows[0]), cmp_row_desc);

	live_page_begin("Traffic/source summary");
	char line[512];
	unsigned long long elapsed = live_start && now > live_start ? (unsigned long long)(now - live_start) : 1ULL;
	snprintf(line, sizeof(line), "Requests: %llu  Rate: %.0f/sec avg %.0f/sec now", (unsigned long long)total,
	    (double)total / (double)elapsed, capture_schedule.instant_qps);
	live_frame_printf("%.*s\n\n", width, line);
	used = 4;
	live_text("Traffic/source summary");
	live_text("Statistic                         Value");
	used += 2;
	{
		static const char *labels[] = { "IPv4 requests", "IPv6 requests", "GeoIP unknown", "Unique sources", "Source allocation failures", "ASN unknown sources", "ASN allocation failures", "ASN malformed database rows", "ASN unrouted database rows" };
		uint64_t values[] = { live_v4, live_v6,
		    live_unknown_count, live_source_total, live_source_failures,
		    live_asn_unknown, live_asn_failures, live_asn_malformed,
		    live_asn_unrouted };
		int count = height - used - 3;
		if (count < 0) count = 0;
		if (count > 9) count = 9;
		for (int i = 0; i < count; i++) {
			snprintf(line, sizeof(line), "%-32s %llu", labels[i], (unsigned long long)values[i]);
			live_frame_printf("%.*s\n", width, line);
			used++;
		}
	}
	rows_left = height - used - 3;
	if (rows_left < 0) rows_left = 0;
	/* Keep the summary visually separate from both lower panels. */
	live_frame_printf("\n");
	used++;
	rows_left--;
	if (rows_left < 0) rows_left = 0;
	refresh_live_top_cache(snapshot, now, rows_left);
	sources = snapshot != NULL ? snapshot->sources : NULL;
	nsources = snapshot != NULL ? (int)snapshot->source_count : 0;
	{
		int country_limit = nrows;
		int source_limit = nsources;
		int cache_limited = (uint64_t)source_limit < live_source_total &&
		    source_limit == LIVE_SOURCE_CACHE_MAX;
		if (wide) {
			int left = (width - 3) / 2, right = width - 3 - left;
			int pair, orgw;
			char lbuf[512], rbuf[512], source[INET6_ADDRSTRLEN], org[ASN_ORG_LEN], country[CODELEN], asn[16];
			live_frame_printf("%-*.*s | %-*.*s\n", left, left, "Country ranking", right, right, "Top source addresses");
			used++;
			orgw = live_source_org_width(right);
			live_source_header(rbuf, sizeof(rbuf), right);
			live_country_header(lbuf, sizeof(lbuf), 10);
			live_frame_printf("%-*.*s | %-*.*s\n", left, left, lbuf, right, right, rbuf);
			used++;
			pair = country_limit > source_limit ? country_limit : source_limit;
			if (pair > rows_left) pair = rows_left;
			for (int i = 0; i < pair; i++) {
				lbuf[0] = rbuf[0] = '\0';
				if (i < country_limit) {
					live_clean_field(country, sizeof(country), rows[i].country);
					snprintf(lbuf, sizeof(lbuf), "%4d %-8.8s %10llu %5.1f%%", i + 1, country,
					    (unsigned long long)rows[i].count, rows[i].pct);
				}
				if (i < source_limit) {
					char source_country[CODELEN];
					live_ellipsis_field(source, 17, sources[i].text);
					live_clean_field(source_country, sizeof(source_country), sources[i].country);
					live_ellipsis_field(org, (size_t)(orgw + 1) < sizeof(org) ? (size_t)(orgw + 1) : sizeof(org),
					    sources[i].asn_org[0] ? sources[i].asn_org : "unknown");
					snprintf(asn, sizeof(asn), "%u", sources[i].asn);
					snprintf(rbuf, sizeof(rbuf), "%4d %-16.16s %-*.*s %5s %10llu %6.1f%% %-2.2s", i + 1,
					    source, orgw, orgw, org, asn,
					    (unsigned long long)sources[i].packets, total ? 100.0 * sources[i].packets / total : 0.0,
					    source_country);
				}
				live_frame_printf("%-*.*s | %-*.*s\n", left, left, lbuf, right, right, rbuf);
				used++;
			}
		} else {
			int count;
			live_text("Country ranking");
			live_country_header(line, sizeof(line), 12);
			live_text(line);
			used += 2;
			count = rows_left >= 4 ? (rows_left - 2) / 2 : 0;
			if (count > height - used - 3) count = height - used - 3;
			if (count < 0) count = 0;
			if (count > country_limit) count = country_limit;
			for (int i = 0; i < count; i++, used++) {
				char country[CODELEN];
				live_clean_field(country, sizeof(country), rows[i].country);
				snprintf(line, sizeof(line), "%4d %-8.8s %12llu %5.1f%%", i + 1, country,
				    (unsigned long long)rows[i].count, rows[i].pct);
				live_frame_printf("%.*s\n", width, line);
			}
			live_text("Top source addresses");
			live_source_header(line, sizeof(line), width);
			live_frame_printf("%.*s\n", width, line);
			used += 2;
			count = height - used - 1 - (cache_limited ? 1 : 0);
			if (count < 0) count = 0;
			if (count > source_limit) count = source_limit;
			for (int i = 0; i < count; i++, used++) {
				char source[INET6_ADDRSTRLEN], org[ASN_ORG_LEN], country[CODELEN];
				live_ellipsis_field(source, 17, sources[i].text);
				/* Match the exact source format budget and leave one safety column. */
				int orgw = live_source_org_width(width);
				live_ellipsis_field(org, (size_t)(orgw + 1) < sizeof(org) ? (size_t)(orgw + 1) : sizeof(org),
				    sources[i].asn_org[0] ? sources[i].asn_org : "unknown");
				live_clean_field(country, sizeof(country), sources[i].country);
				snprintf(line, sizeof(line), "%4d %-16.16s %-*.*s %5u %10llu %6.1f%% %-2.2s", i + 1,
				    source, orgw, orgw, org, sources[i].asn, (unsigned long long)sources[i].packets,
				    total ? 100.0 * sources[i].packets / total : 0.0, country);
				live_frame_printf("%.*s\n", width, line);
			}
		}
		if (cache_limited && used < height - 1) {
			snprintf(line, sizeof(line), "... (source cache limited to %d rows)", LIVE_SOURCE_CACHE_MAX);
			live_frame_printf("%.*s\n", width, line);
		}
	}
frame_done:
	active_live_frame = NULL;
	pthread_mutex_unlock(&analysis_lock);
	(void)live_frame_write(&frame);
	free(frame.data);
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

static int
report_population(int hours, int limit)
{
	sqlite3_stmt *st;
	uint64_t newest = 0, start, end, packets = 0, sources = 0;
	char sql[1024];
	if (!valid_hours(hours)) return 1;
	if (db_open() == -1) return 1;
	if (sqlite3_prepare_v2(db, "SELECT COALESCE(MAX(minute),0) FROM source_minute", -1, &st, NULL) != SQLITE_OK) { db_close(); return 1; }
	if (sqlite3_step(st) == SQLITE_ROW) newest = (uint64_t)sqlite3_column_int64(st, 0);
	sqlite3_finalize(st);
	if (!newest) { printf("CLIENT POPULATION - LAST %dh\n\nNo source-minute data available.\n", hours); db_close(); return 0; }
	end = newest + 1; start = end > (uint64_t)hours * 60 ? end - (uint64_t)hours * 60 : 0;
	if (snprintf(sql, sizeof(sql), "CREATE TEMP TABLE pop_source AS SELECT family,source,MAX(country) country,MAX(asn) asn,SUM(packets) packets,MIN(first_seen) first_seen,MAX(last_seen) last_seen,SUM(interval_count) interval_count,SUM(interval_sum) interval_sum,MIN(interval_min) interval_min,MAX(interval_max) interval_max FROM source_minute WHERE minute>=? AND minute<?%s%s%s GROUP BY family,source", population_country[0] ? " AND country=?" : "", population_asn >= 0 ? " AND asn=?" : "", population_family ? " AND family=?" : "") >= (int)sizeof(sql)) { db_close(); return 1; }
	if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) { db_close(); return 1; }
	int b = 1;
	sqlite3_bind_int64(st, b++, (sqlite3_int64)start); sqlite3_bind_int64(st, b++, (sqlite3_int64)end);
	if (population_country[0]) sqlite3_bind_text(st, b++, population_country, -1, SQLITE_STATIC);
	if (population_asn >= 0) sqlite3_bind_int(st, b++, population_asn);
	if (population_family) sqlite3_bind_int(st, b++, population_family);
	if (sqlite3_step(st) != SQLITE_DONE) { sqlite3_finalize(st); db_close(); return 1; }
	sqlite3_finalize(st);
	if (sqlite3_prepare_v2(db, "SELECT COUNT(*),COALESCE(SUM(packets),0) FROM pop_source", -1, &st, NULL) == SQLITE_OK) {
		if (sqlite3_step(st) == SQLITE_ROW) { sources = (uint64_t)sqlite3_column_int64(st, 0); packets = (uint64_t)sqlite3_column_int64(st, 1); }
		sqlite3_finalize(st);
	}
	printf("CLIENT POPULATION - LAST %dh\n", hours);
	printf("Observation: minutes %llu-%llu, requests %llu, sources %llu, average QPS %.3f\n", (unsigned long long)start, (unsigned long long)(end - 1), (unsigned long long)packets, (unsigned long long)sources, (double)packets / (double)(hours * 3600));
	printf("Requests/source buckets (sources,%%; packets,%%):\n");
	if (sqlite3_prepare_v2(db, "SELECT SUM(CASE WHEN packets=1 THEN 1 ELSE 0 END),SUM(CASE WHEN packets=1 THEN packets ELSE 0 END),SUM(CASE WHEN packets BETWEEN 2 AND 5 THEN 1 ELSE 0 END),SUM(CASE WHEN packets BETWEEN 2 AND 5 THEN packets ELSE 0 END),SUM(CASE WHEN packets BETWEEN 6 AND 10 THEN 1 ELSE 0 END),SUM(CASE WHEN packets BETWEEN 6 AND 10 THEN packets ELSE 0 END),SUM(CASE WHEN packets BETWEEN 11 AND 30 THEN 1 ELSE 0 END),SUM(CASE WHEN packets BETWEEN 11 AND 30 THEN packets ELSE 0 END),SUM(CASE WHEN packets BETWEEN 31 AND 100 THEN 1 ELSE 0 END),SUM(CASE WHEN packets BETWEEN 31 AND 100 THEN packets ELSE 0 END),SUM(CASE WHEN packets BETWEEN 101 AND 1000 THEN 1 ELSE 0 END),SUM(CASE WHEN packets BETWEEN 101 AND 1000 THEN packets ELSE 0 END),SUM(CASE WHEN packets BETWEEN 1001 AND 10000 THEN 1 ELSE 0 END),SUM(CASE WHEN packets BETWEEN 1001 AND 10000 THEN packets ELSE 0 END),SUM(CASE WHEN packets BETWEEN 10001 AND 100000 THEN 1 ELSE 0 END),SUM(CASE WHEN packets BETWEEN 10001 AND 100000 THEN packets ELSE 0 END),SUM(CASE WHEN packets>100000 THEN 1 ELSE 0 END),SUM(CASE WHEN packets>100000 THEN packets ELSE 0 END) FROM pop_source", -1, &st, NULL) == SQLITE_OK) {
		if (sqlite3_step(st) == SQLITE_ROW) { static const char *names[] = {"1","2-5","6-10","11-30","31-100","101-1000","1001-10000","10001-100000",">100000"}; for (int i=0;i<9;i++) { uint64_t ns=(uint64_t)sqlite3_column_int64(st,i*2), np=(uint64_t)sqlite3_column_int64(st,i*2+1); printf("  %s: %llu (%.2f%%), %llu (%.2f%%)\n",names[i],(unsigned long long)ns,sources ? 100.0*ns/sources : 0.0,(unsigned long long)np,packets ? 100.0*np/packets : 0.0); } } sqlite3_finalize(st); }
	printf("Lifetime buckets:\n");
	if (sqlite3_prepare_v2(db, "SELECT SUM(CASE WHEN last_seen-first_seen<60 THEN 1 ELSE 0 END),SUM(CASE WHEN last_seen-first_seen>=60 AND last_seen-first_seen<300 THEN 1 ELSE 0 END),SUM(CASE WHEN last_seen-first_seen>=300 AND last_seen-first_seen<1800 THEN 1 ELSE 0 END),SUM(CASE WHEN last_seen-first_seen>=1800 AND last_seen-first_seen<3600 THEN 1 ELSE 0 END),SUM(CASE WHEN last_seen-first_seen>=3600 AND last_seen-first_seen<21600 THEN 1 ELSE 0 END),SUM(CASE WHEN last_seen-first_seen>=21600 AND last_seen-first_seen<43200 THEN 1 ELSE 0 END),SUM(CASE WHEN last_seen-first_seen>=43200 AND last_seen-first_seen<86400 THEN 1 ELSE 0 END),SUM(CASE WHEN first_seen<=? AND last_seen>=? THEN 1 ELSE 0 END) FROM pop_source", -1, &st, NULL) == SQLITE_OK) { sqlite3_bind_double(st,1,(double)start*60.0); sqlite3_bind_double(st,2,(double)(end*60-60)); if (sqlite3_step(st)==SQLITE_ROW) { static const char *names[]={"<1m","1-5m","5-30m","30-60m","1-6h","6-12h","12-24h","entire observation period"}; for(int i=0;i<8;i++) printf("  %s: %llu\n",names[i],(unsigned long long)sqlite3_column_int64(st,i)); } sqlite3_finalize(st); }
	printf("Polling interval histogram (seconds, sources with at least 2 intervals):\n");
	{ uint64_t bins[HIST_BINS] = {0}, total_intervals = 0; double sum_intervals = 0.0; char *copy, *p, *endp; if (sqlite3_prepare_v2(db, "SELECT SUM(s.interval_count),SUM(s.interval_sum) FROM source_minute s JOIN pop_source p ON p.family=s.family AND p.source=s.source WHERE s.minute>=? AND s.minute<? AND p.interval_count>=2", -1, &st, NULL) == SQLITE_OK) { sqlite3_bind_int64(st,1,(sqlite3_int64)start); sqlite3_bind_int64(st,2,(sqlite3_int64)end); if(sqlite3_step(st)==SQLITE_ROW){ total_intervals=(uint64_t)sqlite3_column_int64(st,0); sum_intervals=sqlite3_column_double(st,1); } sqlite3_finalize(st); }
		/* Re-read the persisted histograms; each bin is an interval, never a source mean. */
		if (sqlite3_prepare_v2(db, "SELECT s.interval_hist FROM source_minute s JOIN pop_source p ON p.family=s.family AND p.source=s.source WHERE s.minute>=? AND s.minute<? AND p.interval_count>=2", -1, &st, NULL) == SQLITE_OK) { sqlite3_bind_int64(st,1,(sqlite3_int64)start); sqlite3_bind_int64(st,2,(sqlite3_int64)end); while (sqlite3_step(st)==SQLITE_ROW) { const unsigned char *txt=sqlite3_column_text(st,0); if (!txt) continue; copy=strdup((const char *)txt); if (!copy) continue; p=copy; for (int bi=0; bi<HIST_BINS && p; bi++) { unsigned long long v=strtoull(p,&endp,10); bins[bi]+=v; p=(*endp==',') ? endp+1 : NULL; } free(copy); } sqlite3_finalize(st); }
		for (int bi=0; bi<HIST_BINS; bi++) printf("  bin%02d (%g-%gs): %llu\n",bi,bi ? 0.001*(double)(1ULL<<(bi-1)) : 0.0,0.001*(double)(1ULL<<bi),(unsigned long long)bins[bi]);
		if (total_intervals) { static const int pct[]={50,75,90,95,99}; printf("Interval quantiles: mean=%.3fs ",sum_intervals/(double)total_intervals); for(int qi=0;qi<5;qi++){ uint64_t rank=((total_intervals-1)*(uint64_t)pct[qi])/100, seen=0; int bi; for(bi=0;bi<HIST_BINS;bi++){ if(seen+bins[bi]>rank) break; seen+=bins[bi]; } if(bi>=HIST_BINS) bi=HIST_BINS-1; double q=0.001*(double)(1ULL<<bi)*1.414213562; if(pct[qi]==50) population_interval_p50=q; if(pct[qi]==90) population_interval_p90=q; printf("P%d=%.3fs ",pct[qi],q); } printf("(median=P50)\n"); } else { population_interval_p50=population_interval_p90=0.0; printf("Interval quantiles: unavailable (fewer than 2 intervals/source)\n"); } }
	if (sqlite3_prepare_v2(db, "SELECT interval_count,interval_sum,interval_min,interval_max FROM pop_source WHERE interval_count>0 ORDER BY interval_sum/interval_count LIMIT ?", -1, &st, NULL) == SQLITE_OK) { sqlite3_bind_int(st,1,limit); while (sqlite3_step(st)==SQLITE_ROW) printf("  source count=%lld mean=%.3f min=%.3f max=%.3f\n", sqlite3_column_int64(st,0),sqlite3_column_double(st,1)/sqlite3_column_int64(st,0),sqlite3_column_double(st,2),sqlite3_column_double(st,3)); sqlite3_finalize(st); }
	printf("Top-source concentration (packets,%%; QPS excluding top): ");
	if (sqlite3_prepare_v2(db, "SELECT COALESCE((SELECT SUM(packets) FROM (SELECT packets FROM pop_source ORDER BY packets DESC LIMIT 10)),0),COALESCE((SELECT SUM(packets) FROM (SELECT packets FROM pop_source ORDER BY packets DESC LIMIT 100)),0),COALESCE((SELECT SUM(packets) FROM (SELECT packets FROM pop_source ORDER BY packets DESC LIMIT 1000)),0),COALESCE((SELECT SUM(packets) FROM (SELECT packets FROM pop_source ORDER BY packets DESC LIMIT 10000)),0)", -1, &st, NULL) == SQLITE_OK) { if (sqlite3_step(st)==SQLITE_ROW) for(int i=0;i<4;i++){ uint64_t top=(uint64_t)sqlite3_column_int64(st,i); printf("top%d=%llu (%.2f%%), qps=%.3f%s",i==0?10:i==1?100:i==2?1000:10000,(unsigned long long)top,packets?100.0*top/packets:0.0,(double)(packets-top)/(hours*3600.0),i==3?"\n":"; "); } sqlite3_finalize(st); }
	printf("Equivalent-client scenarios (traffic-equivalent; interval assumptions from observed histogram): derive clients=QPS*interval, median/P90 where available.\n");
	/* Values are printed from the same observed histogram above; do not assume 1/10/60 seconds. */
	if (sqlite3_prepare_v2(db, "SELECT COALESCE(SUM(interval_count),0),COALESCE(SUM(interval_sum),0) FROM pop_source WHERE interval_count>=2", -1, &st, NULL) == SQLITE_OK) { if(sqlite3_step(st)==SQLITE_ROW){ uint64_t n=(uint64_t)sqlite3_column_int64(st,0); double mean=sqlite3_column_double(st,1)/(n?n:1), qps=(double)packets/(hours*3600.0); printf("  observed mean=%.3fs -> %.2f clients; observed median=%.3fs -> %.2f; observed P90=%.3fs -> %.2f (clients=QPS*interval; not unique identities).\n",mean,qps*mean,population_interval_p50,qps*population_interval_p50,population_interval_p90,qps*population_interval_p90); } sqlite3_finalize(st); }
	printf("Hourly churn (UTC hour: active/new/returning/disappeared/cumulative):\n");
	if (sqlite3_prepare_v2(db, "WITH cur AS (SELECT DISTINCT family,source FROM source_minute WHERE minute/60=?), prev AS (SELECT DISTINCT family,source FROM source_minute WHERE minute/60=?), allseen AS (SELECT family,source,MIN(first_seen) first_seen FROM source_minute WHERE minute>=? AND minute<? GROUP BY family,source) SELECT (SELECT COUNT(*) FROM cur),(SELECT COUNT(*) FROM allseen WHERE first_seen>=? AND first_seen<?),(SELECT COUNT(*) FROM cur c JOIN allseen a ON a.family=c.family AND a.source=c.source WHERE a.first_seen<?),(SELECT COUNT(*) FROM prev p LEFT JOIN cur c ON c.family=p.family AND c.source=p.source WHERE c.source IS NULL),(SELECT COUNT(*) FROM allseen WHERE first_seen<?)", -1, &st, NULL) == SQLITE_OK) { uint64_t h0=start/60,h1=(end-1)/60; for(uint64_t h=h0;h<=h1;h++){ int k=1; sqlite3_reset(st); sqlite3_clear_bindings(st); sqlite3_bind_int64(st,k++,(sqlite3_int64)h); sqlite3_bind_int64(st,k++,(sqlite3_int64)(h?h-1:0)); sqlite3_bind_int64(st,k++,(sqlite3_int64)start); sqlite3_bind_int64(st,k++,(sqlite3_int64)end); sqlite3_bind_double(st,k++,(double)h*3600.0); sqlite3_bind_double(st,k++,(double)(h+1)*3600.0); sqlite3_bind_double(st,k++,(double)h*3600.0); sqlite3_bind_double(st,k++,(double)(h+1)*3600.0); if(sqlite3_step(st)==SQLITE_ROW) printf("  %llu: %lld/%lld/%lld/%lld/%lld\n",(unsigned long long)h,sqlite3_column_int64(st,0),sqlite3_column_int64(st,1),sqlite3_column_int64(st,2),sqlite3_column_int64(st,3),sqlite3_column_int64(st,4)); } sqlite3_finalize(st); }
	printf(". Short-lived/NAT behavior can inflate or merge clients.\n");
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
	while ((ch = getopt(argc, argv, "i:r:d:g:a:u:b:o:Us:n:c:A:f:vV")) != -1) {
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
		case 'c':
			if (validate_path(optarg, "country") == -1 || strlen(optarg) >= CODELEN) return 1;
			strlcpy(population_country, optarg, sizeof(population_country));
			break;
		case 'A':
			if (parse_positive(optarg, &population_asn, "ASN") == -1) return 1;
			break;
		case 'f':
			if (strcmp(optarg, "4") == 0) population_family = AF_INET;
			else if (strcmp(optarg, "6") == 0) population_family = AF_INET6;
			else { fprintf(stderr, "ntpgeo: family must be 4 or 6\n"); return 1; }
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
	population_command = strcmp(cmd, "population") == 0;
	if (!population_command && (population_country[0] || population_asn >= 0 || population_family)) {
		fprintf(stderr, "ntpgeo: -c, -A and -f apply only to population\n");
		return 1;
	}
	if (population_command) {
		if (optind != argc) { usage(stderr); return 1; }
		return report_population(hours, limit);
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
