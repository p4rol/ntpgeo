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
#include <inttypes.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/udp.h>
#include <pcap.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdatomic.h>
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
#include "observability_stats.h"
#include "polling_stats.h"
#include "association_model.h"
#include "historical_stats.h"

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
#define HIST_BINS POLL_BINS
#define DB_QUEUE_CAPACITY 32
#define DB_PAYLOAD_BYTE_LIMIT (256U * 1024U * 1024U)
#define ANALYSIS_INTERVAL 1
#define CAPTURE_READ_TIMEOUT_MS 100

enum output_mode { OUTPUT_AUTO, OUTPUT_COMPACT, OUTPUT_FULL, OUTPUT_PLAIN };

struct mem_country {
	char code[CODELEN];
	uint64_t v4;
	uint64_t v6;
	uint64_t total;
};

#define VALIDATION_OUTCOMES 5
enum attribution_kind { ATTR_COUNTRY, ATTR_ASN, ATTR_KINDS };
struct version_stats {
	uint64_t packets[NTP_VERSION_MAX], sources[NTP_VERSION_MAX];
};
struct validation_stats { uint64_t outcomes[VALIDATION_OUTCOMES]; };
struct ntp_cross_stats {
	uint64_t version_mode[NTP_VERSION_MAX][NTP_MODE_MAX];
	uint64_t stratum_mode[17][NTP_MODE_MAX];
	uint64_t stratum_version[17][NTP_VERSION_MAX];
};
struct version_population {
	uint64_t only[NTP_VERSION_MAX], distinct[NTP_VERSION_MAX];
	uint64_t tracked_packets[NTP_VERSION_MAX], mixed;
};
struct phase4_stats {
	struct ntp_cross_stats cross;
	struct version_population population;
	struct validation_stats attributed[ATTR_KINDS], unattributable[ATTR_KINDS];
	uint64_t header_versions[NTP_VERSION_MAX], header_modes[NTP_MODE_MAX], data_strata[17];
	uint64_t seen, recognized, accounted, data, control, private, invalid, truncated, mode3, ipv4, ipv6;
};

struct live_source {
	int used;
	int family;
	struct in_addr addr4;
	struct in6_addr addr6;
	char text[INET6_ADDRSTRLEN];
	char country[CODELEN];
	unsigned char version_mask;
	unsigned char minute_version_mask;
	uint32_t asn;
	char asn_org[ASN_ORG_LEN];
	char asn_country[8];
	uint64_t packets;
	uint64_t requests_mode3, first_tick, last_tick;
	time_t first_seen;
	time_t last_seen;
	uint64_t minute;
	uint64_t minute_packets;
	double minute_first_seen;
	double minute_last_seen;
	uint64_t minute_client_requests;
	double minute_client_first, minute_client_last;
	double minute_first_interval_prev, minute_first_interval;
	struct poll_source poll;
	uint64_t interval_count;
	double interval_sum, interval_min, interval_max;
	uint64_t interval_hist[HIST_BINS];
	size_t top_heap_index;
};

#define SOURCE_STORE_VALUE struct live_source
#include "source_store.h"
#undef SOURCE_STORE_VALUE
#include "source_persist.h"
#include "shutdown_report.h"
#include "source_capacity.h"

struct live_asn {
	uint32_t asn;
	char country[8];
	int multi_country;
	char org[ASN_ORG_LEN];
	uint64_t sources;
	uint64_t packets;
	struct obs_bin *activity;
	uint64_t active5;
	struct version_stats versions;
	struct validation_stats validation;
};

struct obs_country {
	uint64_t sources, requests_mode3;
	struct version_stats versions;
	struct validation_stats validation;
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
	struct source_persist_row *persist_rows;
	size_t source_count;
	int persist_sources;
	struct history_period history;
	struct history_group *groups;
	size_t group_count;
	size_t payload_bytes;
};

#include "analysis_snapshot.h"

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
static sqlite3_stmt *stmt_source_history;
static struct mem_country mem[NCOUNTRY];
static struct mem_country live_mem[NCOUNTRY];
static struct source_store live_source_store;
static struct source_capacity_state source_capacity;
static struct live_source **active_minute_sources;
static size_t active_minute_count, active_minute_capacity;
static int active_minute_tracking_failed;
static void active_minute_reset(void);
#define live_source_capacity live_source_store.capacity
#define live_source_count live_source_store.count
static uint64_t source_growth_last_ns, source_growth_max_ns;
static uint64_t source_release_last_ns, source_release_max_ns;
static size_t source_growth_callback_max_units;
static struct obs_observation live_observation;
static struct obs_country live_country_stats[NCOUNTRY];
static struct phase4_stats live_phase4;
static uint64_t packet_mono_tick;
static int capture_dlt = -1, capture_filter_installed;
static struct live_asn *live_asns;
static size_t live_asn_count;
static size_t live_asn_capacity;
static struct asn_index_entry *live_asn_index;
static size_t live_asn_index_capacity;
static struct live_source *live_top_heap[LIVE_SOURCE_CACHE_MAX];
static size_t live_top_heap_count;
static uint16_t mem_country_index[UINT16_MAX + 1];
static uint16_t live_country_index[UINT16_MAX + 1];
static uint64_t live_request_buckets[OBS_REQUEST_BUCKETS];
static uint64_t live_bucket_requests[OBS_REQUEST_BUCKETS], live_bucket_packets[OBS_REQUEST_BUCKETS];
static uint64_t live_lifetime[OBS_LIFETIME_BUCKETS];
static uint64_t live_interval_count;
static uint64_t live_tracked_packets;
static double live_interval_sum;
static uint64_t live_interval_hist[HIST_BINS];
static struct poll_summary live_polling;
struct poll_key { int family; unsigned char address[16]; };
struct poll_work {
	struct poll_key key;
	struct poll_input input;
	struct poll_vote vote;
	uint64_t asof_ns;
};
static struct poll_key poll_dirty_queue[POLL_DIRTY_CAPACITY];
static size_t poll_queue_head, poll_queue_tail, poll_queue_count;
static size_t poll_scan_cursor, poll_scan_capacity;
static struct source_cursor poll_source_cursor;
static int packet_poll_late;
static uint32_t poll_last_drop, poll_last_ifdrop;
static uint64_t poll_last_capture_check;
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
static uint64_t packets_parse_rejected;
static uint64_t packets_ignored, parse_capture_truncated, capture_short;
static uint64_t ntp_data, ntp_control, ntp_private, ntp_requests;
static uint64_t ntp_short_header, ntp_invalid_format;
static uint64_t capture_start_ns;

enum packet_outcome {
	PACKET_REJECT = -1, PACKET_IGNORED, PACKET_DATA,
	PACKET_CONTROL, PACKET_PRIVATE, PACKET_INVALID, PACKET_TRUNCATED,
	PACKET_CAPTURE_TRUNCATED
};

static const char *const ntp_mode_labels[NTP_MODE_MAX] = {
	"reserved", "symmetric-active", "symmetric-passive", "client",
	"server", "broadcast", "control", "private"
};

static const char *
ntp_stratum_label(int stratum)
{
	return stratum == 0 ? "unspecified/KoD" : stratum == 1 ? "primary" :
	    stratum == 16 ? "unsynchronized" : "secondary";
}
static uint64_t malformed_dlt;
static uint64_t malformed_link;
static uint64_t malformed_ipv4_header;
static uint64_t malformed_ipv4_length;
static uint64_t ignored_ipv4_protocol;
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
static _Atomic uint64_t flush_successes;
static _Atomic uint64_t flush_failures;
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
static char population_session[33];
static int population_bucket_view;
static int population_poll_view;
static int population_model_view;
static int ntp_view, asn_view, country_view;
static int traffic_rates_view;
static int traffic_detail_view;
static size_t traffic_detail_offset;
static size_t traffic_detail_scroll;
static size_t traffic_row_offset, traffic_row_count;
static int asn_aliases = 1, asn_detail_visible;
static size_t asn_row_offset, asn_detail_scroll;
static int ntp_detail_visible;
static size_t ntp_row_offset, ntp_col_offset;
static int health_detail_visible;
static size_t health_row_offset;
static int population_detail_visible;
static size_t population_row_offset;
static double packet_timestamp;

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
static int live_tty_flags_original;
static int live_stdout_flags_original;
static int live_help_visible, live_monochrome, live_escape_help;
static int live_redraw_requested;
static uint64_t live_output_drops;
static uint64_t live_key_fragment_ns;

#include "ui_presentation.h"
static struct ui_key_decoder live_key_decoder;

struct live_frame {
	char *data;
	size_t length;
	size_t capacity;
	int failed;
	int chrome;
	size_t sort_row, sort_start, sort_length;
	size_t focus_row;
	int focus_row_set;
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
	size_t start, suffix = 0, format_length = strlen(fmt);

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
	start = active_live_frame->length;
	(void)vsnprintf(active_live_frame->data + active_live_frame->length,
	    active_live_frame->capacity - active_live_frame->length, fmt, copy);
	va_end(copy);
	active_live_frame->length += (size_t)needed;
	/* Only literal trailing newlines delimit rows. Newlines/ESC from a field
	 * are data, including raw ASN organization bytes, never terminal syntax. */
	while (suffix < format_length && fmt[format_length - suffix - 1] == '\n')
		suffix++;
	for (size_t i = start; i < active_live_frame->length - suffix; i++) {
		unsigned char c = (unsigned char)active_live_frame->data[i];
		if (c < 0x20 || c > 0x7e)
			active_live_frame->data[i] = '?';
	}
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
		if (written == -1 && (errno == EAGAIN || errno == EWOULDBLOCK))
			live_output_drops++;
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
static atomic_int workers_stop;
static atomic_int db_cancel_requested;
static atomic_int db_stop_requested;
static int db_worker_exited;
static struct analysis_result *published_analysis;

static struct analysis_result *
analysis_result_acquire(void)
{
	struct analysis_result *r;
	pthread_mutex_lock(&analysis_lock);
	r = published_analysis;
	if (r != NULL && r->heap_owned)
		atomic_fetch_add(&r->references, 1);
	pthread_mutex_unlock(&analysis_lock);
	return r;
}
static uint64_t db_backlog_highwater, db_jobs_dropped, db_last_flush_ms;
static int db_worker_busy;
static uint64_t db_flush_highwater_ms, db_queue_rejections, db_packets_lost;
static size_t db_queue_bytes, db_active_bytes, db_payload_highwater;
static uint64_t db_payload_rejections;
static uint64_t db_write_failures, db_retention_runs;
static atomic_int db_history_tainted;
static time_t analysis_last_completed;
static double analysis_last_ms;
static double analysis_highwater_ms, analysis_age_highwater;
static int analysis_updating;
static uint64_t capture_batch_ms;
static struct history_group history_groups[HISTORY_GROUP_SLOTS];
static size_t history_group_count;
static struct history_protocol history_delta;
static struct history_totals history_baseline;
static struct history_period history_current;
static uint64_t history_start_mono, history_start_real, history_errors;
static int history_active, history_closing, history_shutdown, db_readonly;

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

static double
capture_uptime(void)
{
	return capture_start_ns ? (double)(monotonic_ns() - capture_start_ns) /
	    1000000000.0 : 0.0;
}

static void
analysis_result_release(struct analysis_result *r)
{
	unsigned refs;
	if (r == NULL)
		return;
	if (!r->heap_owned)
		return;
	refs = atomic_load(&r->references);
	if (refs == 0)
		return;
	if (atomic_fetch_sub(&r->references, 1) != 1)
		return;
	free(r->sources);
	free(r->asns);
	free(r);
}

static void __attribute__((unused))
analysis_result_free(struct analysis_result *r)
{
	if (r == NULL) return;
	free(r->sources); free(r->asns); free(r);
}

static void
workers_request_stop(void)
{
	pthread_mutex_lock(&db_queue_lock);
	workers_stop = 1;
	db_stop_requested = 1;
	pthread_cond_broadcast(&db_queue_cond);
	pthread_mutex_unlock(&db_queue_lock);
}

enum asn_sort_mode { ASN_SORT_PACKETS, ASN_SORT_SOURCES, ASN_SORT_SHARE,
    ASN_SORT_ACTIVE5, ASN_SORT_PACKET_SOURCE };
static enum asn_sort_mode asn_sort_mode = ASN_SORT_SHARE;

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
	    unveil(dbdir, capture ? "rwc" : "r") == -1 || unveil(NULL, NULL) == -1) {
		warn("unveil");
		return -1;
	}
	if (capture && terminal_needed)
		promises = "stdio rpath wpath cpath fattr bpf unix flock tty";
	else if (capture)
		promises = "stdio rpath wpath cpath fattr bpf unix flock";
	else
		promises = "stdio rpath unix flock";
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
	    "  ntpgeo population [-s hours] [-c country] [-A asn] [-f 4|6] [-R session-id] [-n count] [-d database]\n"
	    "  ntpgeo countries [-s hours] [-d database]\n"
	    "  ntpgeo country CODE [-s hours] [-d database]\n"
	    "  ntpgeo status [-d database]\n"
	    "  ntpgeo stats WINDOW [-c country] [-A asn] [-f 4|6] [-d database]\n"
	    "    WINDOW: 5m, 1h, 6h, 24h, 72h, 7d (new-format summaries only)\n"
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
	    "  -c CODE    population/stats country filter\n"
	    "  -A ASN     population/stats ASN filter\n"
	    "  -f 4|6     population/stats address family filter\n"
	    "  -R ID      population capture run (32 lowercase hexadecimal digits)\n"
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
db_schema_version(int *version)
{
	sqlite3_stmt *st = NULL;
	*version = 0;
	if (sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_version'", -1, &st, NULL) != SQLITE_OK) return -1;
	int rc = sqlite3_step(st);
	sqlite3_finalize(st);
	if (rc == SQLITE_DONE) return 0;
	if (rc != SQLITE_ROW || sqlite3_prepare_v2(db, "SELECT id,version FROM schema_version", -1, &st, NULL) != SQLITE_OK) return -1;
	rc = sqlite3_step(st);
	if (rc != SQLITE_ROW || sqlite3_column_type(st, 0) != SQLITE_INTEGER || sqlite3_column_int64(st,0)!=1 ||
	    sqlite3_column_type(st,1)!=SQLITE_INTEGER) { sqlite3_finalize(st); return -1; }
	sqlite3_int64 raw_version=sqlite3_column_int64(st,1);
	if(raw_version<1 || raw_version>HISTORY_SCHEMA_VERSION) {
		fprintf(stderr,"ntpgeo: unsupported schema_version %lld; refusing database\n",raw_version);
		sqlite3_finalize(st); return -1;
	}
	*version = (int)raw_version;
	rc = sqlite3_step(st); sqlite3_finalize(st);
	if (rc != SQLITE_DONE || *version < 1 || *version > HISTORY_SCHEMA_VERSION) {
		fprintf(stderr, "ntpgeo: unsupported/corrupt schema_version %d; refusing database\n", *version);
		return -1;
	}
	return 0;
}

static void
db_rollback_if_active(void)
{
	if (db != NULL && !sqlite3_get_autocommit(db))
		(void)db_exec("ROLLBACK;");
}

static int
db_source_interval_schema(void)
{
	sqlite3_stmt *st = NULL;
	int found = 0, rc;
	int own_transaction = sqlite3_get_autocommit(db);
	if (own_transaction && db_exec("BEGIN IMMEDIATE;") == -1) return -1;
	if (sqlite3_prepare_v2(db, "PRAGMA table_info(source_minute)", -1, &st, NULL) != SQLITE_OK)
		goto rollback;
	while ((rc = sqlite3_step(st)) == SQLITE_ROW)
		if (strcmp((const char *)sqlite3_column_text(st, 1), "interval_format") == 0) found = 1;
	sqlite3_finalize(st); st = NULL;
	if (rc != SQLITE_DONE) goto rollback;
	/* Old rows remain format 0. The shape check also rejects an old writer
	 * replacing a tagged row with its 16-bin histogram during a downgrade. */
	if (!found && db_exec("ALTER TABLE source_minute ADD COLUMN interval_format INTEGER NOT NULL DEFAULT 0 "
	    "CHECK(interval_format=0 OR (interval_format=1 AND "
	    "length(interval_hist)-length(replace(interval_hist,',',''))=10));") == -1) goto rollback;
	if (own_transaction && db_exec("COMMIT;") == -1) goto rollback;
	return 0;
rollback:
	if (st != NULL) sqlite3_finalize(st);
	if (own_transaction) db_rollback_if_active();
	return -1;
}

static int
db_source_history_schema(void)
{
	sqlite3_stmt *st=NULL;
	int format=0, coverage=0, rc;
	if(sqlite3_prepare_v2(db,"PRAGMA table_info(capture_minute)",-1,&st,NULL)!=SQLITE_OK) return -1;
	while((rc=sqlite3_step(st))==SQLITE_ROW) {
		const char *name=(const char *)sqlite3_column_text(st,1);
		if(strcmp(name,"source_format")==0) format=1;
		if(strcmp(name,"source_coverage")==0) coverage=1;
	}
	sqlite3_finalize(st); if(rc!=SQLITE_DONE) return -1;
	if(!format && db_exec("ALTER TABLE capture_minute ADD COLUMN source_format INTEGER NOT NULL DEFAULT 0;")==-1) return -1;
	if(!coverage && db_exec("ALTER TABLE capture_minute ADD COLUMN source_coverage INTEGER NOT NULL DEFAULT 0;")==-1) return -1;
	return db_exec(history_source_schema_sql);
}

static int
db_open(void)
{
	db_readonly = 0;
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

	if (sqlite3_busy_timeout(db, 5000) != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: sqlite busy timeout: %s\n", sqlite3_errmsg(db));
		db_close();
		return -1;
	}
	int schema;
	if (db_schema_version(&schema) == -1 || db_exec("BEGIN IMMEDIATE;") == -1 || db_schema_version(&schema)==-1) { db_close(); return -1; }
	if (db_exec(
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
	if (db_source_interval_schema() == -1) { db_close(); return -1; }
	if (db_exec(history_schema_sql) == -1 ||
	    db_source_history_schema()==-1 ||
	    db_exec("INSERT INTO schema_version(id,version) VALUES(1,2) ON CONFLICT(id) DO UPDATE SET version=2;") == -1 ||
	    db_exec("COMMIT;") == -1) { db_close(); return -1; }
	/* Bound pager memory while avoiding repeated source-index cache spills. */
	if (db_exec("PRAGMA journal_mode=WAL;") == -1 ||
	    db_exec("PRAGMA synchronous=NORMAL;") == -1 ||
	    db_exec("PRAGMA cache_size=-32768;") == -1) { db_close(); return -1; }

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
	    "interval_count,interval_sum,interval_min,interval_max,interval_hist,interval_format) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
	    "ON CONFLICT(minute,family,source) DO UPDATE SET country=excluded.country,asn=excluded.asn,"
	    "packets=excluded.packets,first_seen=excluded.first_seen,last_seen=excluded.last_seen,"
	    "interval_count=excluded.interval_count,interval_sum=excluded.interval_sum,"
	    "interval_min=excluded.interval_min,interval_max=excluded.interval_max,interval_hist=excluded.interval_hist,"
	    "interval_format=excluded.interval_format";
	if (sqlite3_prepare_v2(db, sql, -1, &stmt_source_minute, NULL) != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: sqlite prepare source_minute: %s\n", sqlite3_errmsg(db));
		db_close();
		return -1;
	}
	return 0;
}

static int
db_open_readonly(void)
{
	int schema;
	db_readonly = 1;
	if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
		fprintf(stderr, "ntpgeo: read-only SQLite open: %s\n", db ? sqlite3_errmsg(db) : "allocation failed");
		db_close(); return -1;
	}
	/* TEMP tables are in memory; never migrate, change WAL, or create a DB. */
	if (sqlite3_busy_timeout(db, 5000) != SQLITE_OK || db_exec("PRAGMA temp_store=MEMORY;") == -1 ||
	    db_exec("BEGIN;") == -1 || db_schema_version(&schema) == -1) { db_close(); return -1; }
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
	if(stmt_source_history) sqlite3_finalize(stmt_source_history);
	stmt_source_history=NULL;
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
db_source_minute_row(const struct source_persist_row *src)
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
	    sqlite3_bind_text(stmt_source_minute, 13, hist, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
	    sqlite3_bind_int(stmt_source_minute, 14, POLL_FORMAT_VERSION) != SQLITE_OK)
		return -1;
	if (sqlite3_step(stmt_source_minute) != SQLITE_DONE)
		return -1;
	return 0;
}

static int
db_source_history_row(const char *session, const struct source_persist_row *src)
{
	if(src->minute_packets==0) return 0;
	char hist[256]; int n=0;
	for(int i=0;i<HIST_BINS;i++) n+=snprintf(hist+n,sizeof(hist)-(size_t)n,"%s%llu",i?",":"",(unsigned long long)src->interval_hist[i]);
	sqlite3_stmt *st=stmt_source_history;
	const char *sql="INSERT INTO capture_source VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
	    "ON CONFLICT(session_id,minute,family,source) DO UPDATE SET country=excluded.country,asn=excluded.asn,"
	    "packets=excluded.packets,client_requests=excluded.client_requests,first_seen=excluded.first_seen,last_seen=excluded.last_seen,"
	    "client_first=excluded.client_first,client_last=excluded.client_last,interval_format=excluded.interval_format,"
	    "interval_count=excluded.interval_count,interval_sum=excluded.interval_sum,interval_hist=excluded.interval_hist,"
	    "version_mask=excluded.version_mask,poll_flags=excluded.poll_flags,first_interval_prev=excluded.first_interval_prev,first_interval=excluded.first_interval";
	if(!st) {
		if(sqlite3_prepare_v2(db,sql,-1,&stmt_source_history,NULL)!=SQLITE_OK) return -1;
		st=stmt_source_history;
	}
	if(sqlite3_reset(st)!=SQLITE_OK || sqlite3_clear_bindings(st)!=SQLITE_OK) return -1;
	int b=1, bad=0;
#define SOURCE_BIND(call) do { if((call)!=SQLITE_OK) bad=1; } while(0)
	SOURCE_BIND(sqlite3_bind_text(st,b++,session,-1,SQLITE_STATIC));
	SOURCE_BIND(sqlite3_bind_int64(st,b++,(sqlite3_int64)src->minute)); SOURCE_BIND(sqlite3_bind_int(st,b++,src->family));
	SOURCE_BIND(sqlite3_bind_blob(st,b++,src->family==AF_INET?(const void *)&src->addr4:(const void *)&src->addr6,src->family==AF_INET?4:16,SQLITE_STATIC));
	SOURCE_BIND(sqlite3_bind_text(st,b++,src->country,-1,SQLITE_STATIC)); SOURCE_BIND(sqlite3_bind_int64(st,b++,src->asn));
	SOURCE_BIND(sqlite3_bind_int64(st,b++,(sqlite3_int64)src->minute_packets)); SOURCE_BIND(sqlite3_bind_int64(st,b++,(sqlite3_int64)src->minute_client_requests));
	SOURCE_BIND(sqlite3_bind_double(st,b++,src->minute_first_seen)); SOURCE_BIND(sqlite3_bind_double(st,b++,src->minute_last_seen));
	SOURCE_BIND(sqlite3_bind_double(st,b++,src->minute_client_first)); SOURCE_BIND(sqlite3_bind_double(st,b++,src->minute_client_last));
	SOURCE_BIND(sqlite3_bind_int(st,b++,POLL_FORMAT_VERSION)); SOURCE_BIND(sqlite3_bind_int64(st,b++,(sqlite3_int64)src->interval_count));
	SOURCE_BIND(sqlite3_bind_double(st,b++,src->interval_sum)); SOURCE_BIND(sqlite3_bind_text(st,b++,hist,-1,SQLITE_STATIC));
	SOURCE_BIND(sqlite3_bind_int(st,b++,(int)src->minute_version_mask)); SOURCE_BIND(sqlite3_bind_int(st,b++,(int)src->poll_flags));
	SOURCE_BIND(sqlite3_bind_double(st,b++,src->minute_first_interval_prev)); SOURCE_BIND(sqlite3_bind_double(st,b++,src->minute_first_interval));
#undef SOURCE_BIND
	int rc=bad?SQLITE_ERROR:sqlite3_step(st);
	return rc==SQLITE_DONE?0:-1;
}

/* Compatibility adapters keep direct history tests and callers source-based. */
static int __attribute__((unused))
db_source_minute(const struct live_source *src)
{
	struct source_persist_row row;
	source_persist_project(&row, src);
	return db_source_minute_row(&row);
}

static int __attribute__((unused))
db_source_history(const char *session, const struct live_source *src)
{
	struct source_persist_row row;
	source_persist_project(&row, src);
	return db_source_history_row(session, &row);
}

static int
history_record(const char *country, uint32_t asn, int family, enum packet_outcome outcome,
    unsigned int version, unsigned int mode)
{
	if (!history_active) return 0;
	int index = (int)outcome - (int)PACKET_DATA;
	if (index < 0 || index >= 5) return 0;
	history_delta.outcomes[index]++;
	if (outcome == PACKET_DATA && mode == 3) history_delta.requests++;
	if (outcome <= PACKET_PRIVATE && version >= 1 && version <= 4 && mode >= 1 && mode <= 7) {
		history_delta.versions[version]++; history_delta.modes[mode]++;
	}
	uint32_t hash = asn * 2654435761U ^ (uint32_t)family ^
	    ((uint32_t)(unsigned char)country[0] << 8) ^ (unsigned char)country[1];
	size_t slot = hash & (HISTORY_GROUP_SLOTS - 1);
	while (history_groups[slot].used) {
		struct history_group *group = &history_groups[slot];
		if (group->asn == asn && group->family == family && strcmp(group->country, country) == 0) break;
		slot = (slot + 1) % HISTORY_GROUP_SLOTS;
	}
	struct history_group *group = &history_groups[slot];
	if (!group->used) {
		if (history_group_count == HISTORY_GROUP_LIMIT) { history_errors |= 1; return -1; }
		group->used = 1; group->asn = asn; group->family = family;
		strlcpy(group->country, country, sizeof(group->country)); history_group_count++;
	}
	group->counts.outcomes[index]++;
	if (outcome == PACKET_DATA && mode == 3) group->counts.requests++;
	if (outcome <= PACKET_PRIVATE && version >= 1 && version <= 4 && mode >= 1 && mode <= 7) {
		group->counts.versions[version]++; group->counts.modes[mode]++;
	}
	return 0;
}

static void
history_totals_current(struct history_totals *totals)
{
	memset(totals, 0, sizeof(*totals));
	totals->seen = packets_seen; totals->rejected = packets_parse_rejected;
	totals->ignored = packets_ignored; totals->pre_truncated = parse_capture_truncated;
	totals->accounted = packets_accounted; totals->account_errors = packets_accounting_failed;
	totals->source_errors = source_tracking_alloc_failures + asn_tracking_alloc_failures; totals->gap_epoch = live_polling.gap_epoch;
	totals->intervals = live_interval_count; totals->interval_sum = live_interval_sum;
	memcpy(totals->hist, live_interval_hist, sizeof(totals->hist));
}

static void
history_begin(uint64_t real_us, uint64_t mono_ns)
{
	unsigned char random[16];
	sqlite3_randomness(sizeof(random), random);
	memset(&history_current, 0, sizeof(history_current));
	for (int i = 0; i < 16; i++) snprintf(history_current.session + i * 2, 3, "%02x", random[i]);
	history_current.minute = real_us / 60000000ULL;
	history_current.session_start_us = history_current.start_us = real_us;
	history_start_mono = mono_ns; history_start_real = real_us;
	history_errors = 0; history_active = 1;
	active_minute_reset();
	memset(history_groups, 0, sizeof(history_groups)); history_group_count = 0;
	memset(&history_delta, 0, sizeof(history_delta));
	history_totals_current(&history_baseline);
	mem_minute = history_current.minute;
}

static uint64_t
realtime_us(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_REALTIME, &ts) == -1) return (uint64_t)time(NULL) * 1000000ULL;
	return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

static int
db_write_history(const struct flush_job *job)
{
	if (!job->history.session[0]) return 0;
	const struct history_period *h = &job->history;
	sqlite3_stmt *st = NULL;
	const char *sql = "INSERT INTO capture_session(session_id,session_format,metric_format,interval_format,start_us,end_us,closed,lost_jobs,lost_packets,write_failures) "
	    "VALUES(?,1,1,1,?,?,?,?,?,?) ON CONFLICT(session_id) DO UPDATE SET end_us=MAX(end_us,excluded.end_us),"
	    "closed=MAX(closed,excluded.closed),lost_jobs=excluded.lost_jobs,lost_packets=excluded.lost_packets,write_failures=excluded.write_failures";
	if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
	sqlite3_bind_text(st, 1, h->session, -1, SQLITE_STATIC);
	sqlite3_bind_int64(st, 2, (sqlite3_int64)h->session_start_us);
	sqlite3_bind_int64(st, 3, (sqlite3_int64)h->end_us); sqlite3_bind_int(st, 4, h->session_closed);
	pthread_mutex_lock(&db_queue_lock);
	sqlite3_bind_int64(st, 5, (sqlite3_int64)db_jobs_dropped); sqlite3_bind_int64(st, 6, (sqlite3_int64)db_packets_lost);
	sqlite3_bind_int64(st, 7, (sqlite3_int64)db_write_failures);
	pthread_mutex_unlock(&db_queue_lock);
	int rc = sqlite3_step(st); sqlite3_finalize(st); if (rc != SQLITE_DONE) return -1;
	int complete = h->closed && job->persist_sources && h->errors == 0 && !db_history_tainted &&
	    h->start_us == h->minute * 60000000ULL && h->end_us == (h->minute + 1) * 60000000ULL && h->duration_us == 60000000ULL;
	sql = "INSERT INTO capture_minute(session_id,minute,start_us,end_us,duration_us,closed,complete,metric_format,interval_format,errors,"
	    "seen,rejected,ignored,pre_truncated,accounted,requests,data,control,private,invalid,truncated,interval_count,interval_sum,interval_hist) "
	    "VALUES(?,?,?,?,?,?,?,1,1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'') "
	    "ON CONFLICT(session_id,minute) DO UPDATE SET end_us=MAX(end_us,excluded.end_us),duration_us=MAX(duration_us,excluded.duration_us),"
	    "closed=MAX(closed,excluded.closed),complete=CASE WHEN (errors|excluded.errors)=0 THEN excluded.complete ELSE 0 END,errors=errors|excluded.errors,"
	    "seen=seen+excluded.seen,rejected=rejected+excluded.rejected,ignored=ignored+excluded.ignored,pre_truncated=pre_truncated+excluded.pre_truncated,"
	    "accounted=accounted+excluded.accounted,requests=requests+excluded.requests,data=data+excluded.data,control=control+excluded.control,"
	    "private=private+excluded.private,invalid=invalid+excluded.invalid,truncated=truncated+excluded.truncated,"
	    "interval_count=interval_count+excluded.interval_count,interval_sum=interval_sum+excluded.interval_sum";
	if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
	int b = 1;
	sqlite3_bind_text(st, b++, h->session, -1, SQLITE_STATIC); sqlite3_bind_int64(st, b++, (sqlite3_int64)h->minute);
	sqlite3_bind_int64(st, b++, (sqlite3_int64)h->start_us); sqlite3_bind_int64(st, b++, (sqlite3_int64)h->end_us);
	sqlite3_bind_int64(st, b++, (sqlite3_int64)h->duration_us); sqlite3_bind_int(st, b++, h->closed); sqlite3_bind_int(st, b++, complete);
	sqlite3_bind_int64(st, b++, (sqlite3_int64)(h->errors | (db_history_tainted ? 2U : 0U)));
	uint64_t values[] = {h->totals.seen,h->totals.rejected,h->totals.ignored,h->totals.pre_truncated,h->totals.accounted,h->protocol.requests};
	for (size_t i = 0; i < sizeof(values)/sizeof(values[0]); i++) sqlite3_bind_int64(st, b++, (sqlite3_int64)values[i]);
	for (int i = 0; i < 5; i++) sqlite3_bind_int64(st, b++, (sqlite3_int64)h->protocol.outcomes[i]);
	sqlite3_bind_int64(st, b++, (sqlite3_int64)h->totals.intervals); sqlite3_bind_double(st, b++, h->totals.interval_sum);
	rc = sqlite3_step(st); sqlite3_finalize(st); if (rc != SQLITE_DONE) return -1;
	sql = "INSERT INTO capture_dimension VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(session_id,minute,country,asn,family) "
	    "DO UPDATE SET requests=requests+excluded.requests,data=data+excluded.data,control=control+excluded.control,private=private+excluded.private,"
	    "invalid=invalid+excluded.invalid,truncated=truncated+excluded.truncated,v1=v1+excluded.v1,v2=v2+excluded.v2,v3=v3+excluded.v3,v4=v4+excluded.v4,"
	    "m1=m1+excluded.m1,m2=m2+excluded.m2,m3=m3+excluded.m3,m4=m4+excluded.m4,m5=m5+excluded.m5,m6=m6+excluded.m6,m7=m7+excluded.m7";
	if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
	for (size_t i = 0; i < job->group_count; i++) {
		const struct history_group *g = &job->groups[i];
		sqlite3_reset(st); sqlite3_clear_bindings(st); b = 1;
		sqlite3_bind_text(st,b++,h->session,-1,SQLITE_STATIC); sqlite3_bind_int64(st,b++,(sqlite3_int64)h->minute);
		sqlite3_bind_text(st,b++,g->country,-1,SQLITE_STATIC); sqlite3_bind_int64(st,b++,g->asn); sqlite3_bind_int(st,b++,g->family);
		sqlite3_bind_int64(st,b++,(sqlite3_int64)g->counts.requests);
		for (int k=0;k<5;k++) sqlite3_bind_int64(st,b++,(sqlite3_int64)g->counts.outcomes[k]);
		for (int v=1;v<=4;v++) sqlite3_bind_int64(st,b++,(sqlite3_int64)g->counts.versions[v]);
		for (int m=1;m<=7;m++) sqlite3_bind_int64(st,b++,(sqlite3_int64)g->counts.modes[m]);
		if (sqlite3_step(st)!=SQLITE_DONE) { sqlite3_finalize(st); return -1; }
	}
	sqlite3_finalize(st);
	if (sqlite3_prepare_v2(db,"INSERT INTO capture_interval VALUES(?,?,?,1,?) ON CONFLICT(session_id,minute,bin) DO UPDATE SET count=count+excluded.count",-1,&st,NULL)!=SQLITE_OK) return -1;
	for(int i=0;i<11;i++) if(h->totals.hist[i]) {
		sqlite3_reset(st); sqlite3_clear_bindings(st); sqlite3_bind_text(st,1,h->session,-1,SQLITE_STATIC);
		sqlite3_bind_int64(st,2,(sqlite3_int64)h->minute); sqlite3_bind_int(st,3,i); sqlite3_bind_int64(st,4,(sqlite3_int64)h->totals.hist[i]);
		if(sqlite3_step(st)!=SQLITE_DONE) { sqlite3_finalize(st); return -1; }
	}
	sqlite3_finalize(st); return 0;
}

static int
db_write_job(struct flush_job *job)
{
	size_t i;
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
	if (job->persist_sources) {
		for (i = 0; i < job->source_count; i++) {
			struct source_persist_row projected;
			const struct source_persist_row *src = job->persist_rows ? &job->persist_rows[i] :
			    (source_persist_project(&projected, &job->sources[i]), &projected);
			if (db_source_minute_row(src) == -1 ||
			    (job->history.session[0] && db_source_history_row(job->history.session, src) == -1))
				goto rollback;
		}
	}
	if (db_mark_minute(job->minute, job->packets) == -1)
		goto rollback;
	if (db_write_history(job) == -1) goto rollback;
	if(job->persist_sources && job->history.session[0]) {
		sqlite3_stmt *coverage=NULL;
		const char *sql="UPDATE capture_minute SET source_format=1,source_coverage=CASE WHEN "
		    "accounted=(SELECT COALESCE(SUM(packets),0) FROM capture_source WHERE session_id=? AND minute=?) AND "
		    "requests=(SELECT COALESCE(SUM(client_requests),0) FROM capture_source WHERE session_id=? AND minute=?) THEN 1 ELSE 0 END "
		    "WHERE session_id=? AND minute=?";
		if(sqlite3_prepare_v2(db,sql,-1,&coverage,NULL)!=SQLITE_OK) goto rollback;
		for(int k=1;k<=5;k+=2) { sqlite3_bind_text(coverage,k,job->history.session,-1,SQLITE_STATIC); sqlite3_bind_int64(coverage,k+1,(sqlite3_int64)job->minute); }
		int rc=sqlite3_step(coverage); sqlite3_finalize(coverage); if(rc!=SQLITE_DONE) goto rollback;
	}
	if (db_cancel_requested || db_exec("COMMIT;") == -1)
		goto rollback;
	return 0;
rollback:
	db_rollback_if_active();
	return -1;
}

static int purge_old(void);

static int
db_cancel_progress(void *arg)
{
	(void)arg; return db_cancel_requested != 0;
}

static void *
db_worker(void *arg)
{
	struct flush_job job;
	(void)arg;
	uint64_t next_purge = monotonic_ns() + 3600000000000ULL;
	sqlite3_busy_timeout(db, 100);
	sqlite3_progress_handler(db, 1000, db_cancel_progress, NULL);
	for (;;) {
		struct timespec start, end;
		pthread_mutex_lock(&db_queue_lock);
		while (db_queue_count == 0 && !db_stop_requested && !db_cancel_requested) {
			/* Relative sleep avoids a wall-clock rollback delaying idle retention. */
			pthread_mutex_unlock(&db_queue_lock); sqlite3_sleep(100); pthread_mutex_lock(&db_queue_lock);
			if(monotonic_ns()>=next_purge) break;
		}
		if (db_cancel_requested) {
			while(db_queue_count) {
				struct flush_job *lost=&db_queue[db_queue_head];
				db_jobs_dropped++; db_packets_lost+=lost->packets;
				if (db_queue_bytes >= lost->payload_bytes) db_queue_bytes -= lost->payload_bytes;
				free(lost->sources); free(lost->persist_rows); free(lost->groups); memset(lost,0,sizeof(*lost));
				db_queue_head=(db_queue_head+1)%DB_QUEUE_CAPACITY; db_queue_count--;
			}
			pthread_mutex_unlock(&db_queue_lock);
			break;
		}
		if(db_queue_count==0 && db_stop_requested) { pthread_mutex_unlock(&db_queue_lock); break; }
		if(db_queue_count==0) {
			pthread_mutex_unlock(&db_queue_lock);
			if(purge_old()==-1) fprintf(stderr,"ntpgeo: scheduled retention failed\n");
			else { pthread_mutex_lock(&db_queue_lock); db_retention_runs++; pthread_mutex_unlock(&db_queue_lock); }
			next_purge=monotonic_ns()+3600000000000ULL; continue;
		}
		job = db_queue[db_queue_head];
		db_queue_head = (db_queue_head + 1) % DB_QUEUE_CAPACITY;
		db_queue_count--;
		if (db_queue_bytes >= job.payload_bytes) db_queue_bytes -= job.payload_bytes;
		db_active_bytes += job.payload_bytes;
		db_worker_busy = 1;
		pthread_cond_broadcast(&db_queue_cond);
		pthread_mutex_unlock(&db_queue_lock);
		clock_gettime(CLOCK_MONOTONIC, &start);
		if (db_write_job(&job) == -1) {
			pthread_mutex_lock(&db_queue_lock);
			flush_failures++;
			db_write_failures++; db_jobs_dropped++; db_packets_lost+=job.packets; db_history_tainted=1;
			pthread_mutex_unlock(&db_queue_lock);
			fprintf(stderr, "ntpgeo: asynchronous flush failed minute=%llu\n",
			    (unsigned long long)job.minute);
		} else {
			pthread_mutex_lock(&db_queue_lock);
			flush_successes++;
			pthread_mutex_unlock(&db_queue_lock);
		}
		clock_gettime(CLOCK_MONOTONIC, &end);
		free(job.sources); free(job.persist_rows); free(job.groups);
		pthread_mutex_lock(&db_queue_lock);
		db_last_flush_ms = (uint64_t)((end.tv_sec - start.tv_sec) * 1000 +
		    (end.tv_nsec - start.tv_nsec) / 1000000);
		db_worker_busy = 0;
		if (db_active_bytes >= job.payload_bytes) db_active_bytes -= job.payload_bytes;
		if(db_last_flush_ms>db_flush_highwater_ms) db_flush_highwater_ms=db_last_flush_ms;
		pthread_cond_broadcast(&db_queue_cond);
		pthread_mutex_unlock(&db_queue_lock);
		if(monotonic_ns()>=next_purge && !db_stop_requested && !db_cancel_requested) {
			if(purge_old()==-1) fprintf(stderr,"ntpgeo: scheduled retention failed\n");
			else { pthread_mutex_lock(&db_queue_lock); db_retention_runs++; pthread_mutex_unlock(&db_queue_lock); }
			next_purge=monotonic_ns()+3600000000000ULL;
		}
	}
	sqlite3_progress_handler(db,0,NULL,NULL);
	pthread_mutex_lock(&db_queue_lock); db_worker_exited=1; db_worker_busy=0;
	pthread_cond_broadcast(&db_queue_cond); pthread_mutex_unlock(&db_queue_lock);
	return NULL;
}

static int
db_shutdown(unsigned int timeout_ms)
{
	workers_request_stop();
	if (!db_thread_started) return 0;
	uint64_t deadline=monotonic_ns()+(uint64_t)timeout_ms*1000000ULL;
	pthread_mutex_lock(&db_queue_lock);
	while (!db_worker_exited && monotonic_ns()<deadline) {
		pthread_mutex_unlock(&db_queue_lock); sqlite3_sleep(5); pthread_mutex_lock(&db_queue_lock);
	}
	int cancelled = !db_worker_exited;
	if (cancelled) {
		db_cancel_requested = 1; db_history_tainted = 1;
		fprintf(stderr, "ntpgeo: database shutdown timed out; interrupting SQLite\n");
		fprintf(stderr, "  Database drain | queued jobs=%zu | active job=%s\n", db_queue_count, db_worker_busy ? "yes" : "no");
		sqlite3_interrupt(db);
		pthread_cond_broadcast(&db_queue_cond);
		deadline=monotonic_ns()+(uint64_t)DB_CANCEL_TIMEOUT_MS*1000000ULL;
		while (!db_worker_exited && monotonic_ns()<deadline) {
			pthread_mutex_unlock(&db_queue_lock); sqlite3_sleep(5); pthread_mutex_lock(&db_queue_lock);
		}
		if (!db_worker_exited) {
			fprintf(stderr, "ntpgeo: SQLite did not exit after cancellation (possible kernel I/O stall); terminating without unsafe cleanup\n");
			_exit(1);
		}
	}
	pthread_mutex_unlock(&db_queue_lock);
	pthread_join(db_thread, NULL); db_thread_started = 0;
	return cancelled ? -1 : 0;
}

static int
enqueue_flush(int persist_sources)
{
	struct flush_job job;
	uint64_t packets = 0;
	size_t i;
	memset(&job, 0, sizeof(job));
	job.minute = mem_minute;
	job.persist_sources = persist_sources;
	for (i = 0; i < NCOUNTRY; i++) {
		job.countries[i] = mem[i];
		packets += mem[i].total;
	}
	job.packets = packets;
	struct history_totals totals;
	if (history_active) {
		uint64_t real = realtime_us(), mono = monotonic_ns();
		uint64_t boundary = (history_current.minute + 1) * 60000000ULL;
		job.history = history_current;
		job.history.end_us = real > boundary ? boundary : real;
		if (job.history.end_us < job.history.start_us) { job.history.end_us = job.history.start_us; history_errors |= 4; }
		job.history.duration_us = job.history.end_us - job.history.start_us;
		uint64_t elapsed = mono >= history_start_mono ? (mono - history_start_mono) / 1000 : 0;
		uint64_t wall = real >= history_start_real ? real - history_start_real : 0;
		if (elapsed > wall + 1000000ULL || wall > elapsed + 1000000ULL) history_errors |= 4;
		history_totals_current(&totals);
		job.history.totals = totals;
#define HISTORY_DELTA(field) job.history.totals.field = totals.field >= history_baseline.field ? totals.field - history_baseline.field : 0
		HISTORY_DELTA(seen); HISTORY_DELTA(rejected); HISTORY_DELTA(ignored); HISTORY_DELTA(pre_truncated);
		HISTORY_DELTA(accounted); HISTORY_DELTA(account_errors); HISTORY_DELTA(source_errors); HISTORY_DELTA(intervals);
		for(int h=0;h<11;h++) job.history.totals.hist[h] = totals.hist[h] >= history_baseline.hist[h] ? totals.hist[h]-history_baseline.hist[h] : 0;
		job.history.totals.interval_sum = totals.interval_sum-history_baseline.interval_sum;
#undef HISTORY_DELTA
		if (totals.account_errors || totals.source_errors || totals.gap_epoch) history_errors |= 8;
		job.history.errors = history_errors; job.history.closed = history_closing || history_shutdown;
		job.history.session_closed = history_shutdown;
		job.history.protocol = history_delta;
		if(history_group_count) {
			job.groups = calloc(history_group_count, sizeof(*job.groups));
			if(!job.groups) { history_errors |= 32; return -1; }
			for(size_t g=0;g<HISTORY_GROUP_SLOTS;g++) if(history_groups[g].used) job.groups[job.group_count++]=history_groups[g];
		}
	}
	if (persist_sources) {
		if (!active_minute_tracking_failed)
			job.source_count = active_minute_count;
		else {
			struct source_cursor cursor = source_store_cursor(&live_source_store);
			struct live_source *src;
			while ((src = source_census_next(&cursor)) != NULL)
				if (src->minute == mem_minute)
					job.source_count++;
		}
		if (job.source_count != 0) {
			job.persist_rows = calloc(job.source_count, sizeof(*job.persist_rows));
			if (job.persist_rows == NULL)
				{ free(job.groups); history_errors |= 32; return -1; }
		}
		job.source_count = 0;
		if (!active_minute_tracking_failed) {
			for (size_t j = 0; j < active_minute_count; j++) {
				source_persist_project(&job.persist_rows[j], active_minute_sources[j]);
				job.source_count++;
			}
		} else {
			struct source_cursor cursor = source_store_cursor(&live_source_store);
			struct live_source *src;
			job.source_count = 0;
			while ((src = source_census_next(&cursor)) != NULL)
				if (src->minute == mem_minute)
					source_persist_project(&job.persist_rows[job.source_count++], src);
		}
	}
	job.payload_bytes = sizeof(job) + job.source_count * sizeof(*job.persist_rows) +
	    job.group_count * sizeof(*job.groups);
	pthread_mutex_lock(&db_queue_lock);
	if (db_queue_count == DB_QUEUE_CAPACITY || db_stop_requested || db_cancel_requested ||
	    job.payload_bytes > DB_PAYLOAD_BYTE_LIMIT -
	    (db_queue_bytes > DB_PAYLOAD_BYTE_LIMIT - db_active_bytes ? DB_PAYLOAD_BYTE_LIMIT : db_queue_bytes + db_active_bytes)) {
		db_queue_rejections++;
		if (job.payload_bytes > DB_PAYLOAD_BYTE_LIMIT -
		    (db_queue_bytes > DB_PAYLOAD_BYTE_LIMIT - db_active_bytes ? DB_PAYLOAD_BYTE_LIMIT : db_queue_bytes + db_active_bytes))
			db_payload_rejections++;
		history_errors |= 16;
		pthread_mutex_unlock(&db_queue_lock);
		free(job.sources); free(job.persist_rows); free(job.groups);
		fprintf(stderr,"ntpgeo: enqueue rejected minute=%llu packets=%llu; counters retained\n",(unsigned long long)mem_minute,(unsigned long long)packets);
		return -1;
	}
	db_queue[db_queue_tail] = job;
	db_queue_tail = (db_queue_tail + 1) % DB_QUEUE_CAPACITY;
	db_queue_count++;
	db_queue_bytes += job.payload_bytes;
	if (db_queue_bytes + db_active_bytes > db_payload_highwater)
		db_payload_highwater = db_queue_bytes + db_active_bytes;
	if (db_queue_count > db_backlog_highwater)
		db_backlog_highwater = db_queue_count;
	pthread_cond_signal(&db_queue_cond);
	pthread_mutex_unlock(&db_queue_lock);
	memset(mem, 0, sizeof(mem)); memset(mem_country_index, 0, sizeof(mem_country_index));
	if(history_active) {
		history_baseline = totals;
		memset(&history_delta,0,sizeof(history_delta)); memset(history_groups,0,sizeof(history_groups)); history_group_count=0;
	}
	return 0;
}

static void
history_discard_current(void)
{
	uint64_t packets = 0;
	for(int i=0;i<NCOUNTRY;i++) packets += mem[i].total;
	pthread_mutex_lock(&db_queue_lock);
	db_jobs_dropped++; db_packets_lost += packets;
	pthread_mutex_unlock(&db_queue_lock);
	history_errors |= 16;
	fprintf(stderr,"ntpgeo: LOST minute=%llu unsaved accounted packets=%llu; no complete marker\n",(unsigned long long)mem_minute,(unsigned long long)packets);
	memset(mem,0,sizeof(mem)); memset(mem_country_index,0,sizeof(mem_country_index));
	memset(history_groups,0,sizeof(history_groups)); history_group_count=0; memset(&history_delta,0,sizeof(history_delta));
	history_totals_current(&history_baseline);
}

static void
history_advance(uint64_t real, uint64_t mono)
{
	if(!history_active || real/60000000ULL==history_current.minute) return;
	uint64_t next = real/60000000ULL;
	history_closing = 1;
	if(enqueue_flush(1)==-1) history_discard_current();
	active_minute_reset();
	history_closing = 0;
	if(next != history_current.minute+1) history_errors |= 4;
	history_current.minute = mem_minute = next;
	history_current.start_us = next*60000000ULL;
	history_start_real = real;
	history_start_mono = mono;
	/* Continuous capture spans the boundary; startup/shutdown remain partial. */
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
	static const char *const history_tables[] = {"capture_dimension","capture_interval","capture_source","capture_minute"};
	for(size_t i=0;i<sizeof(history_tables)/sizeof(history_tables[0]);i++) {
		snprintf(sql,sizeof(sql),"DELETE FROM %s WHERE minute < %llu",history_tables[i],(unsigned long long)cutoff);
		if(db_exec(sql)==-1) { (void)db_exec("ROLLBACK;"); return -1; }
	}
	if(db_exec("DELETE FROM capture_session WHERE session_id NOT IN (SELECT DISTINCT session_id FROM capture_minute) AND end_us IS NOT NULL;")==-1) {
		(void)db_exec("ROLLBACK;"); return -1;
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
		if (live_mem[i].total == 0 && live_mem[i].code[0] == '\0') {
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

/* Structural admission only: no checksum, authentication, extension, or
 * opcode semantics are verified. Invalid visible fields take precedence over
 * capture truncation; reason counters may overlap, outcomes never do. */
static enum packet_outcome
parse_ntp_header(const u_char *payload, size_t caplen, size_t wirelen)
{
	uint8_t version, mode;
	size_t minimum;
	int invalid = 0;

	if (wirelen == 0 || (wirelen < 8 && caplen == 0)) {
		ntp_short_header++;
		return PACKET_INVALID;
	}
	if (caplen == 0)
		return PACKET_TRUNCATED;
	version = (payload[0] >> 3) & 7;
	mode = payload[0] & 7;
	minimum = mode == 6 ? 12 : mode == 7 ? 8 : 48;
	if (version == 0 || version >= NTP_VERSION_MAX) {
		ntp_invalid_version++;
		invalid = 1;
	}
	if (mode == 0 || mode >= NTP_MODE_MAX) {
		ntp_invalid_mode++;
		invalid = 1;
	}
	if (mode >= 1 && mode <= 5 && caplen >= 2 && payload[1] > 16) {
		ntp_invalid_stratum++;
		invalid = 1;
	}
	if (wirelen < minimum) {
		ntp_short_header++;
		invalid = 1;
	}
	if (mode == 6 && caplen >= 12) {
		size_t count = ((size_t)payload[10] << 8) | payload[11];
		if (count > wirelen - 12) {
			ntp_invalid_format++;
			invalid = 1;
		}
	} else if (mode == 7 && caplen >= 8) {
		/* ntpd private format: 12-bit item count and size, not stratum.
		 * Implementation/opcode and response/auth flags are not requests. */
		size_t items = ((size_t)(payload[4] & 15) << 8) | payload[5];
		size_t size = ((size_t)(payload[6] & 15) << 8) | payload[7];
		if ((payload[6] & 0xf0) != 0 || (items != 0 && size == 0) ||
		    items * size > wirelen - 8) {
			ntp_invalid_format++;
			invalid = 1;
		}
	}
	if (invalid)
		return PACKET_INVALID;
	if (caplen < wirelen)
		return PACKET_TRUNCATED;
	ntp_versions[version]++;
	ntp_modes[mode]++;
	if (mode == 6)
		return PACKET_CONTROL;
	if (mode == 7)
		return PACKET_PRIVATE;
	ntp_strata[payload[1]]++;
	live_phase4.cross.version_mode[version][mode]++;
	live_phase4.cross.stratum_mode[payload[1]][mode]++;
	live_phase4.cross.stratum_version[payload[1]][version]++;
	if (mode == 3) {
		ntp_requests++;
		obs_rate_add(&live_observation.rates[0], packet_mono_tick, 1);
	}
	return PACKET_DATA;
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

struct source_address_key {
	int family;
	const void *address;
	size_t length;
};

static int
live_source_equal(const struct live_source *src, const void *argument)
{
	const struct source_address_key *key = argument;
	return src->family == key->family &&
	    ((key->family == AF_INET && memcmp(&src->addr4, key->address, key->length) == 0) ||
	    (key->family == AF_INET6 && memcmp(&src->addr6, key->address, key->length) == 0));
}

static struct live_source *
live_source_lookup(int family, const void *address, size_t address_len,
    uint64_t hash)
{
	struct source_address_key key = {family, address, address_len};
	return source_store_find(&live_source_store, hash, &key, live_source_equal);
}

/* Callers hold state_lock. Record addresses, heap handles and dirty keys do
 * not change when the small pointer index migrates. */
static size_t
source_growth_migrate(size_t limit)
{
	if (live_source_store.old == NULL) return 0;
	uint64_t began = monotonic_ns();
	size_t units = source_store_step(&live_source_store, limit);
	source_growth_last_ns = monotonic_ns() - began;
	if (source_growth_last_ns > source_growth_max_ns)
		source_growth_max_ns = source_growth_last_ns;
	return units;
}

static void
source_growth_service(void)
{
	pthread_mutex_lock(&state_lock);
	(void)source_growth_migrate(SOURCE_STORE_MIGRATE);
	pthread_mutex_unlock(&state_lock);
	pthread_mutex_lock(&state_lock);
	if (live_source_store.retired != NULL) {
		uint64_t began = monotonic_ns();
		if (source_store_release(&live_source_store) == -1 &&
		    live_source_store.release_failures == 1)
			fprintf(stderr, "ntpgeo: source index retirement deferred: %s\n", strerror(errno));
		source_release_last_ns = monotonic_ns() - began;
		if (source_release_last_ns > source_release_max_ns)
			source_release_max_ns = source_release_last_ns;
	}
	pthread_mutex_unlock(&state_lock);
}

static void
live_source_dispose(void)
{
	source_store_destroy(&live_source_store);
	free(active_minute_sources);
	active_minute_sources = NULL; active_minute_count = active_minute_capacity = 0;
	active_minute_tracking_failed = 0;
	memset(live_top_heap, 0, sizeof(live_top_heap));
	live_top_heap_count = 0;
	memset(&poll_source_cursor, 0, sizeof(poll_source_cursor));
	poll_scan_cursor = poll_scan_capacity = 0;
	source_growth_last_ns = source_growth_max_ns = 0;
	source_release_last_ns = source_release_max_ns = 0;
	source_growth_callback_max_units = 0;
}

static int
live_source_ensure_capacity(void)
{
	if (source_store_reserve(&live_source_store) == 0) return 0;
	if (live_source_store.allocation_failures == 1)
		fprintf(stderr, "ntpgeo: source index growth deferred: %s; existing records retained\n",
		    strerror(errno));
	/* Chains can keep all new records even when index growth is unavailable. */
	return live_source_store.current == NULL ? -1 : 0;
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
					r.country[0] = (char)toupper((unsigned char)cc[0]);
					r.country[1] = (char)toupper((unsigned char)cc[1]);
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
		if (memcmp(r->start, address, (size_t)width) <= 0) { best = mid; lo = mid + 1; }
		else hi = mid - 1;
	}
	if (best >= 0 && memcmp(address, asn_ranges[best].end, (size_t)width) <= 0)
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
	entry->activity = calloc(OBS_ASN_SLOTS, sizeof(*entry->activity));
	if (entry->activity == NULL)
		return NULL;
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
lookup_country(const struct sockaddr *sa, char country[CODELEN])
{
	int error = MMDB_SUCCESS;
	MMDB_lookup_result_s result = MMDB_lookup_sockaddr(&mmdb, sa, &error);
	MMDB_entry_data_s data;
	strlcpy(country, "??", CODELEN);
	if (error != MMDB_SUCCESS || !result.found_entry ||
	    MMDB_get_value(&result.entry, &data, "country", "iso_code", NULL) != MMDB_SUCCESS ||
	    !data.has_data || data.type != MMDB_DATA_TYPE_UTF8_STRING || data.data_size != 2) return 0;
	country[0] = (char)toupper((unsigned char)data.utf8_string[0]);
	country[1] = (char)toupper((unsigned char)data.utf8_string[1]);
	country[2] = '\0';
	return strcmp(country, "??") != 0;
}

static struct live_source *
cached_source(const struct sockaddr *sa)
{
	const void *address;
	size_t len;
	if (sa->sa_family == AF_INET) { address = &((const struct sockaddr_in *)sa)->sin_addr; len = 4; }
	else if (sa->sa_family == AF_INET6) { address = &((const struct sockaddr_in6 *)sa)->sin6_addr; len = 16; }
	else return NULL;
	return live_source_lookup(sa->sa_family, address, len, live_source_hash(sa->sa_family, address, len));
}

/* Called only after safe IP/UDP destination recognition. Aggregate attribution
 * is separate from successful source accounting; it never inserts a source. */
static void
attribute_udp123(const struct sockaddr *sa, enum packet_outcome outcome,
    int known_country, const char *country, unsigned int version, unsigned int mode)
{
	int index = (int)outcome - (int)PACKET_DATA;
	if (index < 0 || index >= VALIDATION_OUTCOMES) return;
	int slot = known_country ? country_slot_live(country) : -1;
	if (slot >= 0) {
		live_country_stats[slot].validation.outcomes[index]++;
		live_phase4.attributed[ATTR_COUNTRY].outcomes[index]++;
	} else live_phase4.unattributable[ATTR_COUNTRY].outcomes[index]++;
	struct live_asn *asn = NULL;
	if (strcmp(asn_mode, "off") != 0) {
		struct live_source *src = cached_source(sa);
		if (src != NULL && src->asn != 0) asn = live_asn_lookup(src->asn);
		if (asn == NULL) {
			const struct asn_range *range = asn_lookup(sa);
			if (range != NULL && range->asn != 0) {
				asn = live_asn_get_or_add(range->asn, range->country, range->org);
				if (asn == NULL) asn_tracking_alloc_failures++;
			}
		}
	}
	if (asn != NULL) {
		asn->validation.outcomes[index]++;
		live_phase4.attributed[ATTR_ASN].outcomes[index]++;
	} else live_phase4.unattributable[ATTR_ASN].outcomes[index]++;
	(void)history_record(known_country ? country : "??", asn ? asn->asn : 0, sa->sa_family, outcome, version, mode);
}

static void
attribute_nondata(const struct sockaddr *sa, enum packet_outcome outcome, unsigned int version, unsigned int mode)
{
	char country[CODELEN];
	struct live_source *src = cached_source(sa);
	int known;
	if (src != NULL && strcmp(src->country, "??") != 0) {
		strlcpy(country, src->country, sizeof(country));
		known = 1;
	} else known = lookup_country(sa, country);
	attribute_udp123(sa, outcome, known, country, version, mode);
}

static void
track_source_version(struct live_source *src, unsigned int version)
{
	unsigned int bit = 1U << (version - 1), old = src->version_mask;
	live_phase4.population.tracked_packets[version]++;
	if (old & bit) return;
	live_phase4.population.distinct[version]++;
	if (old == 0) live_phase4.population.only[version]++;
	else if ((old & (old - 1)) == 0) {
		for (int v = 1; v < NTP_VERSION_MAX; v++)
			if (old == (1U << (v - 1))) live_phase4.population.only[v]--;
		live_phase4.population.mixed++;
	}
	src->version_mask = (unsigned char)(old | bit);
	uint16_t owner = live_country_index[country_key(src->country)];
	if (owner != 0) live_country_stats[owner - 1].versions.sources[version]++;
	struct live_asn *asn = src->asn ? live_asn_lookup(src->asn) : NULL;
	if (asn != NULL) asn->versions.sources[version]++;
}

/* Caller holds state_lock: every Phase 4 view receives one immutable epoch. */
static void
phase4_copy_locked(struct phase4_stats *copy)
{
	*copy = live_phase4;
	memcpy(copy->header_versions, ntp_versions, sizeof(copy->header_versions));
	memcpy(copy->header_modes, ntp_modes, sizeof(copy->header_modes));
	memcpy(copy->data_strata, ntp_strata, sizeof(copy->data_strata));
	copy->seen = packets_seen; copy->recognized = packets_ntp;
	copy->accounted = packets_accounted; copy->data = ntp_data;
	copy->control = ntp_control; copy->private = ntp_private;
	copy->invalid = ntp_invalid; copy->truncated = ntp_truncated; copy->mode3 = ntp_requests;
	copy->ipv4 = packets_ipv4; copy->ipv6 = packets_ipv6;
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
	struct live_source *src = live_top_heap[a];

	live_top_heap[a] = live_top_heap[b];
	live_top_heap[b] = src;
	live_top_heap[a]->top_heap_index = a;
	live_top_heap[b]->top_heap_index = b;
}

static void
live_top_sift_up(size_t index)
{
	while (index != 0) {
		size_t parent = (index - 1) / 2;
		if (!top_source_worse(live_top_heap[index], live_top_heap[parent]))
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
		    top_source_worse(live_top_heap[child + 1], live_top_heap[child]))
			child++;
		if (!top_source_worse(live_top_heap[child], live_top_heap[index]))
			return;
		live_top_swap(index, child);
		index = child;
	}
}

static void
live_top_update(struct live_source *src)
{
	if (src->top_heap_index != SIZE_MAX) {
		live_top_sift_down(src->top_heap_index);
		return;
	}
	if (live_top_heap_count < LIVE_SOURCE_CACHE_MAX) {
		src->top_heap_index = live_top_heap_count;
		live_top_heap[live_top_heap_count++] = src;
		live_top_sift_up(src->top_heap_index);
		return;
	}
	if (top_source_worse(live_top_heap[0], src)) {
		live_top_heap[0]->top_heap_index = SIZE_MAX;
		live_top_heap[0] = src;
		src->top_heap_index = 0;
		live_top_sift_down(0);
	}
}

static void
poll_enqueue_source(struct live_source *src)
{
	if (src->poll.queued || src->poll.processing) return;
	if (poll_queue_count == POLL_DIRTY_CAPACITY) {
		live_polling.overflows++;
		live_polling.rescan = 1;
		return;
	}
	struct poll_key *key = &poll_dirty_queue[poll_queue_tail];
	memset(key, 0, sizeof(*key));
	key->family = src->family;
	memcpy(key->address, src->family == AF_INET ? (const void *)&src->addr4 :
	    (const void *)&src->addr6, src->family == AF_INET ? 4 : 16);
	poll_queue_tail = (poll_queue_tail + 1) % POLL_DIRTY_CAPACITY;
	poll_queue_count++;
	src->poll.queued = 1;
}

static void
poll_record_source(struct live_source *src)
{
	struct poll_source *profile = &src->poll;
	live_polling.observations++;
	if (!profile->seen_client) {
		profile->seen_client = 1;
		profile->first_tick = packet_mono_tick;
		live_polling.client_sources++;
	}
	profile->last_tick = packet_mono_tick;
	if (packet_poll_late) {
		live_polling.late++;
		profile->flags |= POLL_LATE;
		profile->have_previous = 0;
	} else if (!profile->have_previous) {
		live_polling.first++;
		profile->previous_client = packet_timestamp;
		profile->gap_epoch = live_polling.gap_epoch;
		profile->have_previous = 1;
	} else if (packet_timestamp < profile->previous_client) {
		live_polling.reversed++;
		profile->flags |= POLL_REVERSED;
	} else {
		double interval = packet_timestamp - profile->previous_client;
		if (profile->gap_epoch != live_polling.gap_epoch) {
			live_polling.gap++;
			profile->flags |= POLL_CAPTURE_GAP;
		} else if (interval > POLL_MAX_SECONDS) {
			live_polling.overlong++;
			profile->flags |= POLL_OVERLONG;
		} else {
			int bin = poll_bin(interval);
			if(src->interval_count==0) {
				src->minute_first_interval_prev=profile->previous_client;
				src->minute_first_interval=interval;
			}
			if (interval < 1.0) {
				live_polling.same_second++;
				profile->flags |= POLL_SAME_SECOND;
			}
			profile->count++;
			profile->sum += interval;
			profile->hist[bin]++;
			profile->sums[bin] += interval;
			src->interval_count++;
			src->interval_sum += interval;
			if (src->interval_count == 1 || interval < src->interval_min) src->interval_min = interval;
			if (src->interval_count == 1 || interval > src->interval_max) src->interval_max = interval;
			src->interval_hist[bin]++;
			live_interval_count++;
			live_interval_sum += interval;
			live_interval_hist[bin]++;
		}
		profile->previous_client = packet_timestamp;
		profile->gap_epoch = live_polling.gap_epoch;
	}
	profile->revision++;
	if (!profile->dirty) {
		profile->dirty = 1;
		live_polling.pending++;
		poll_enqueue_source(src);
	}
}

static struct live_source *
poll_find(const struct poll_key *key)
{
	size_t len = key->family == AF_INET ? 4 : 16;
	return live_source_lookup(key->family, key->address, len,
	    live_source_hash(key->family, key->address, len));
}

static void
poll_copy_work(struct poll_work *work, struct live_source *src, uint64_t asof_ns)
{
	memset(work, 0, sizeof(*work));
	work->key.family = src->family;
	memcpy(work->key.address, src->family == AF_INET ? (const void *)&src->addr4 :
	    (const void *)&src->addr6, src->family == AF_INET ? 4 : 16);
	memcpy(work->input.hist, src->poll.hist, sizeof(work->input.hist));
	memcpy(work->input.sums, src->poll.sums, sizeof(work->input.sums));
	work->input.count = src->poll.count;
	work->input.requests = src->requests_mode3;
	work->input.first_tick = src->poll.first_tick;
	work->input.last_tick = src->poll.last_tick;
	work->input.revision = src->poll.revision;
	work->input.flags = src->poll.flags;
	work->asof_ns = asof_ns;
	src->poll.processing = 1;
}

/* Short, bounded copies under state_lock. Stable address keys survive source
 * rehashing. Overflow recovery scans bounded chunks; it never drops votes. */
static size_t
poll_take_work(struct poll_work work[POLL_WORK_BATCH])
{
	size_t count = 0;
	source_growth_service();
	pthread_mutex_lock(&state_lock);
	uint64_t asof_ns = monotonic_ns();
	while (poll_queue_count != 0 && count < POLL_WORK_BATCH) {
		struct poll_key key = poll_dirty_queue[poll_queue_head];
		poll_queue_head = (poll_queue_head + 1) % POLL_DIRTY_CAPACITY;
		poll_queue_count--;
		struct live_source *src = poll_find(&key);
		if (src == NULL) continue;
		src->poll.queued = 0;
		if (src->poll.dirty && !src->poll.processing) poll_copy_work(&work[count++], src, asof_ns);
	}
	if (live_polling.rescan && live_source_count != 0) {
		poll_scan_capacity = live_source_count;
		if (poll_source_cursor.block == NULL)
			poll_source_cursor = source_store_cursor(&live_source_store);
		for (size_t n = 0; n < POLL_SCAN_SLOTS && count < POLL_WORK_BATCH; n++) {
			struct live_source *src = source_census_next(&poll_source_cursor);
			if (src == NULL) {
				poll_source_cursor = source_store_cursor(&live_source_store);
				poll_scan_cursor = 0;
				live_polling.reanalysis_passes++;
				continue;
			}
			poll_scan_cursor++;
			if (src->poll.dirty && !src->poll.queued && !src->poll.processing)
				poll_copy_work(&work[count++], src, asof_ns);
		}
	}
	live_polling.scan_cursor = poll_scan_cursor;
	pthread_mutex_unlock(&state_lock);
	return count;
}

static void
poll_apply_work(struct poll_work *work, size_t count)
{
	pthread_mutex_lock(&state_lock);
	for (size_t i = 0; i < count; i++) {
		struct live_source *src = poll_find(&work[i].key);
		if (src == NULL) continue;
		struct poll_source *profile = &src->poll;
		struct poll_vote vote = work[i].vote;
		for (int c = 0; c < POLL_COHORTS; c++) {
			if (profile->vote_mask & (1U << c)) {
				live_polling.requests[c] -= profile->vote_requests;
				live_polling.intervals[c] -= profile->vote_intervals;
				live_polling.votes[c][(int)profile->vote_bin]--;
				live_polling.common[c][profile->vote_common < 0 ? POLL_COMMON : (int)profile->vote_common]--;
				if (profile->vote_flags) live_polling.low_confidence[c]--;
			}
			if (vote.mask & (1U << c)) {
				live_polling.requests[c] += work[i].input.requests;
				live_polling.intervals[c] += work[i].input.count;
				live_polling.votes[c][(int)vote.bin]++;
				live_polling.common[c][vote.common < 0 ? POLL_COMMON : (int)vote.common]++;
				if (vote.flags) live_polling.low_confidence[c]++;
			}
		}
		if (!profile->analyzed) { profile->analyzed = 1; live_polling.analyzed_sources++; }
		profile->vote_mask = vote.mask;
		profile->vote_bin = vote.bin;
		profile->vote_common = vote.common;
		profile->vote_flags = vote.flags;
		profile->vote_requests = work[i].input.requests;
		profile->vote_intervals = work[i].input.count;
		profile->analyzed_ns = work[i].asof_ns;
		live_polling.inferred_asof_ns = work[i].asof_ns;
		profile->processing = 0;
		if (profile->revision == work[i].input.revision) {
			profile->dirty = 0;
			live_polling.pending--;
		} else poll_enqueue_source(src);
	}
	if (live_polling.pending == 0) {
		live_polling.rescan = 0;
		poll_scan_cursor = 0;
		memset(&poll_source_cursor, 0, sizeof(poll_source_cursor));
	}
	pthread_mutex_unlock(&state_lock);
}

static void
poll_analyze_bounded(struct poll_work work[POLL_WORK_BATCH])
{
	for (int round = 0; round < POLL_WORK_ROUNDS; round++) {
		size_t count = poll_take_work(work);
		/* No source median, cohort selection, or nominal matching under lock. */
		for (size_t i = 0; i < count; i++) work[i].vote = poll_infer(&work[i].input);
		poll_apply_work(work, count);
		if (count == 0) break;
	}
}

static int
active_minute_touch(struct live_source *src)
{
	if (active_minute_count == active_minute_capacity) {
		size_t capacity = active_minute_capacity ? active_minute_capacity * 2 : 256;
		struct live_source **next = realloc(active_minute_sources, capacity * sizeof(*next));
		if (next == NULL) {
			active_minute_tracking_failed = 1;
			return -1;
		}
		active_minute_sources = next;
		active_minute_capacity = capacity;
	}
	active_minute_sources[active_minute_count++] = src;
	return 0;
}

static void
active_minute_reset(void)
{
	active_minute_count = 0;
	active_minute_tracking_failed = 0;
}

static void
track_source(const struct sockaddr *sa, const char *country, time_t seen, int request, unsigned int version)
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

	size_t migration_units = source_growth_migrate(SOURCE_STORE_CALLBACK);
	if (migration_units > source_growth_callback_max_units)
		source_growth_callback_max_units = migration_units;
	hash = live_source_hash(sa->sa_family, address, address_len);
	src = live_source_lookup(sa->sa_family, address, address_len, hash);
	if (src == NULL) {
		if (source_capacity_reject(&source_capacity, live_source_count)) {
			source_capacity.limit_rejections++;
			source_capacity.tracking_incomplete = 1;
			return;
		}
		if (live_source_ensure_capacity() == -1 ||
		    (src = source_store_insert(&live_source_store, hash)) == NULL) {
			source_tracking_alloc_failures++;
			if (source_tracking_alloc_failures == 1)
				fprintf(stderr, "ntpgeo: unable to retain live source record: %s\n",
				    strerror(errno));
			return;
		}
		{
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
			src->first_tick = packet_mono_tick;
			new_source = 1;
			int country_index = country_slot_live(country);
			if (country_index >= 0) live_country_stats[country_index].sources++;
			obs_bin_add(live_observation.first, OBS_SOURCE_SLOTS, packet_mono_tick, 1);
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
	track_source_version(src, version);
	if (!new_source)
		obs_bin_remove(live_observation.last, OBS_LAST_SLOTS, src->last_tick);
	obs_bin_add(live_observation.last, OBS_LAST_SLOTS, packet_mono_tick, 1);
	if (src->requests_mode3 != 0) {
		int old_bucket = obs_request_bucket(src->requests_mode3);
		live_request_buckets[old_bucket]--;
		live_bucket_requests[old_bucket] -= src->requests_mode3;
		live_bucket_packets[old_bucket] -= src->packets;
	}
	src->packets++;
	if (request) src->requests_mode3++;
	live_tracked_packets++;
	if (src->requests_mode3 != 0) {
		int new_bucket = obs_request_bucket(src->requests_mode3);
		live_request_buckets[new_bucket]++;
		live_bucket_requests[new_bucket] += src->requests_mode3;
		live_bucket_packets[new_bucket] += src->packets;
	}
	{
		int old_bucket = obs_lifetime_bucket(new_source ? 0 : src->last_tick - src->first_tick);
		int new_bucket;
		if (!new_source)
			live_lifetime[old_bucket]--;
		src->last_seen = seen;
		new_bucket = obs_lifetime_bucket(packet_mono_tick - src->first_tick);
		live_lifetime[new_bucket]++;
	}
	if (src->minute != mem_minute) {
		(void)active_minute_touch(src);
		src->minute = mem_minute;
		src->minute_packets = 0;
		src->minute_first_seen = packet_timestamp;
		src->interval_count = 0;
		src->interval_sum = src->interval_min = src->interval_max = 0.0;
		memset(src->interval_hist, 0, sizeof(src->interval_hist));
		src->minute_client_requests=0; src->minute_client_first=src->minute_client_last=0;
		src->minute_first_interval_prev=src->minute_first_interval=0;
		src->minute_version_mask=0;
	}
	src->minute_packets++;
	if (src->minute_packets == 1)
		src->minute_first_seen = packet_timestamp;
	src->minute_last_seen = packet_timestamp;
	src->minute_version_mask |= (unsigned char)(1U << (version-1));
	if(request) {
		if(src->minute_client_requests==0) src->minute_client_first=packet_timestamp;
		src->minute_client_last=packet_timestamp; src->minute_client_requests++;
	}
	if (request) poll_record_source(src);
	if (src->asn != 0) {
		struct live_asn *asn = live_asn_lookup(src->asn);
		if (asn != NULL) {
			if (!new_source) obs_bin_remove(asn->activity, OBS_ASN_SLOTS, src->last_tick);
			obs_bin_add(asn->activity, OBS_ASN_SLOTS, packet_mono_tick, 1);
			asn->packets++;
			asn->versions.packets[version]++;
		}
	}
	src->last_tick = packet_mono_tick;
	live_top_update(src);
}

static int
account_packet(const struct sockaddr *sa, int request, unsigned int version, unsigned int mode)
{
char country[CODELEN] = "??";
int family = sa->sa_family;

if (mem_minute == 0)
        mem_minute = now_minute();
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

int known_country = lookup_country((const struct sockaddr *)&ss, country);
if (!known_country) { packets_unknown++; live_unknown++; }
attribute_udp123(sa, PACKET_DATA, known_country, country, version, mode);

if (!history_active && mem_minute != 0 && mem_minute != now_minute()) {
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
        packets_accounting_failed++;
        fprintf(stderr,
            "ntpgeo: accounting rejected country=%s minute=%llu\n",
            country, (unsigned long long)mem_minute);
        return -1;
}

int live_slot = country_slot_live(country);
if (live_slot < 0) {
        packets_accounting_failed++;
        fprintf(stderr, "ntpgeo: live accounting rejected country=%s\n",
            country);
        return -1;
}

mem[slot].total++;
if (family == AF_INET)
        mem[slot].v4++;
else
        mem[slot].v6++;
live_mem[live_slot].total++;
live_country_stats[live_slot].versions.packets[version]++;
if (request) live_country_stats[live_slot].requests_mode3++;
if (family == AF_INET)
        live_mem[live_slot].v4++;
else
        live_mem[live_slot].v6++;
	  /* Source tracking is part of capture persistence, not just live display. */
	  if (pcap_handle != NULL)
		track_source(sa, country, time(NULL), request, version);
 packets_accounted++;
obs_rate_add(&live_observation.rates[1], packet_mono_tick, 1);
last_accounted_packet = time(NULL);
last_accounted_minute = mem_minute;
return 0;
}

static enum packet_outcome
parse_ipv4(const u_char *p, size_t len, size_t wirelen)
{
	struct ip iphdr;
	size_t ihl;
	size_t iplen, udplen;
	uint16_t sport, dport, udp_len, frag;
	struct sockaddr_in sin;
	enum packet_outcome outcome;

	if (wirelen < sizeof(struct ip)) {
		malformed_ipv4_header++;
		return -1;
	}
	if (len < sizeof(struct ip))
		return PACKET_CAPTURE_TRUNCATED;
	memcpy(&iphdr, p, sizeof(iphdr));
	if (iphdr.ip_v != 4) {
		malformed_ipv4_header++;
		return -1;
	}
	ihl = (size_t)iphdr.ip_hl * 4;
	iplen = (size_t)ntohs(iphdr.ip_len);
	frag = ntohs(iphdr.ip_off);
	if (ihl < sizeof(struct ip) || iplen < ihl || iplen > wirelen) {
		malformed_ipv4_length++;
		return -1;
	}
	if (iphdr.ip_p != IPPROTO_UDP) {
		ignored_ipv4_protocol++;
		return PACKET_IGNORED;
	}
	if ((frag & (IP_OFFMASK | IP_MF)) != 0)
		return 0;
	if (iplen - ihl < sizeof(struct udphdr)) {
		malformed_ipv4_udp++;
		return -1;
	}
	if (len < ihl + sizeof(struct udphdr))
		return PACKET_CAPTURE_TRUNCATED;

	memcpy(&sport, p + ihl, sizeof(sport));
	memcpy(&dport, p + ihl + 2, sizeof(dport));
	memcpy(&udp_len, p + ihl + 4, sizeof(udp_len));
	udplen = (size_t)ntohs(udp_len);
	(void)sport;
	if (ntohs(dport) != 123)
		return PACKET_IGNORED;
	packets_ntp++;
	last_parsed_packet = time(NULL);
	last_parsed_minute = now_minute();
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	memcpy(&sin.sin_addr, &iphdr.ip_src, sizeof(sin.sin_addr));
	if (udplen < sizeof(struct udphdr) || udplen > iplen - ihl) {
		malformed_ipv4_udp++;
		attribute_nondata((struct sockaddr *)&sin, PACKET_INVALID, 0, 0);
		return PACKET_INVALID;
	}
	len -= ihl + sizeof(struct udphdr);
	udplen -= sizeof(struct udphdr);
	outcome = parse_ntp_header(p + ihl + sizeof(struct udphdr),
	    len < udplen ? len : udplen, udplen);
	if (outcome != PACKET_DATA) {
		attribute_nondata((struct sockaddr *)&sin, outcome,
		    outcome <= PACKET_PRIVATE ? (p[ihl + sizeof(struct udphdr)] >> 3) & 7 : 0,
		    outcome <= PACKET_PRIVATE ? p[ihl + sizeof(struct udphdr)] & 7 : 0);
		return outcome;
	}
	if (account_packet((struct sockaddr *)&sin, (p[ihl + sizeof(struct udphdr)] & 7) == 3,
	    (p[ihl + sizeof(struct udphdr)] >> 3) & 7, p[ihl + sizeof(struct udphdr)] & 7) == 0)
		packets_ipv4++;
	return PACKET_DATA;
}

static enum packet_outcome
parse_ipv6(const u_char *p, size_t len, size_t wirelen)
{
	struct ip6_hdr ip6;
	uint8_t next;
	size_t off = sizeof(struct ip6_hdr);
	size_t payload_len, udplen;
	uint16_t dport, udp_len;
	struct sockaddr_in6 sin6;
	enum packet_outcome outcome;

	if (wirelen < sizeof(ip6)) {
		malformed_ipv6_header++;
		return -1;
	}
	if (len < sizeof(ip6))
		return PACKET_CAPTURE_TRUNCATED;
	memcpy(&ip6, p, sizeof(ip6));
	if ((ip6.ip6_vfc >> 4) != 6) {
		malformed_ipv6_header++;
		return -1;
	}
	payload_len = (size_t)ntohs(ip6.ip6_plen);
	if (payload_len > wirelen - sizeof(ip6) || payload_len == 0) {
		malformed_ipv6_header++;
		return -1;
	}
	wirelen = sizeof(ip6) + payload_len;
	next = ip6.ip6_nxt;

	/*
	 * Walk common IPv6 extension headers. Fragmented/non-first packets
	 * cannot contain a UDP header and are ignored.
	 */
	while (next == IPPROTO_HOPOPTS || next == IPPROTO_ROUTING ||
	    next == IPPROTO_DSTOPTS || next == IPPROTO_AH) {
		size_t hlen;
		if (off > wirelen || wirelen - off < 2)
		{
			malformed_ipv6_extension++;
			return -1;
		}
		if (off > len || len - off < 2)
			return PACKET_CAPTURE_TRUNCATED;
		if (next == IPPROTO_AH)
			hlen = ((size_t)p[off + 1] + 2) * 4;
		else
			hlen = ((size_t)p[off + 1] + 1) * 8;
		if (hlen < 8 || hlen > wirelen - off)
		{
			malformed_ipv6_extension++;
			return -1;
		}
		if (hlen > len - off)
			return PACKET_CAPTURE_TRUNCATED;
		next = p[off];
		off += hlen;
	}

	if (next == IPPROTO_FRAGMENT) {
		if (off > wirelen || wirelen - off < 8)
		{
			malformed_ipv6_fragment++;
			return -1;
		}
		if (off > len || len - off < 8)
			return PACKET_CAPTURE_TRUNCATED;
		return 0;
	}
	if (next != IPPROTO_UDP)
		return PACKET_IGNORED;
	if (off > wirelen || wirelen - off < sizeof(struct udphdr)) {
		malformed_ipv6_udp++;
		return -1;
	}
	if (off > len || len - off < sizeof(struct udphdr))
		return PACKET_CAPTURE_TRUNCATED;

	memcpy(&dport, p + off + 2, sizeof(dport));
	memcpy(&udp_len, p + off + 4, sizeof(udp_len));
	udplen = (size_t)ntohs(udp_len);
	if (ntohs(dport) != 123)
		return PACKET_IGNORED;
	packets_ntp++;
	last_parsed_packet = time(NULL);
	last_parsed_minute = now_minute();
	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_family = AF_INET6;
	memcpy(&sin6.sin6_addr, &ip6.ip6_src, sizeof(sin6.sin6_addr));
	if (udplen < sizeof(struct udphdr) ||
	    udplen > payload_len - (off - sizeof(ip6))) {
		malformed_ipv6_udp++;
		attribute_nondata((struct sockaddr *)&sin6, PACKET_INVALID, 0, 0);
		return PACKET_INVALID;
	}
	len -= off + sizeof(struct udphdr);
	udplen -= sizeof(struct udphdr);
	outcome = parse_ntp_header(p + off + sizeof(struct udphdr),
	    len < udplen ? len : udplen, udplen);
	if (outcome != PACKET_DATA) {
		attribute_nondata((struct sockaddr *)&sin6, outcome,
		    outcome <= PACKET_PRIVATE ? (p[off + sizeof(struct udphdr)] >> 3) & 7 : 0,
		    outcome <= PACKET_PRIVATE ? p[off + sizeof(struct udphdr)] & 7 : 0);
		return outcome;
	}
	if (account_packet((struct sockaddr *)&sin6, (p[off + sizeof(struct udphdr)] & 7) == 3,
	    (p[off + sizeof(struct udphdr)] >> 3) & 7, p[off + sizeof(struct udphdr)] & 7) == 0)
		packets_ipv6++;
	return PACKET_DATA;
}

static enum packet_outcome
parse_packet(const struct pcap_pkthdr *h, const u_char *p)
{
	int dlt;
	size_t off = 0;
	uint16_t proto;

	if (h == NULL || p == NULL || pcap_handle == NULL || h->caplen > h->len) {
		malformed_link++;
		return -1;
	}
	dlt = pcap_datalink(pcap_handle);
	packet_timestamp = (double)h->ts.tv_sec + (double)h->ts.tv_usec / 1000000.0;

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
		if (h->len < 8) {
			malformed_link++;
			return -1;
		}
		if (h->caplen < 8)
			return PACKET_CAPTURE_TRUNCATED;
		payload_len = (uint16_t)(((uint16_t)p[4] << 8) | p[5]);
		if (payload_len < 2 || (size_t)payload_len > h->len - 6) {
			malformed_link++;
			return -1;
		}
		proto = (uint16_t)(((uint16_t)p[6] << 8) | p[7]);
		off = 8;
		if (proto == 0x0021)
			return parse_ipv4(p + off, h->caplen - off < (size_t)payload_len - 2 ?
			    h->caplen - off : (size_t)payload_len - 2, (size_t)payload_len - 2);
		if (proto == 0x0057)
			return parse_ipv6(p + off, h->caplen - off < (size_t)payload_len - 2 ?
			    h->caplen - off : (size_t)payload_len - 2, (size_t)payload_len - 2);
		return 0;
	}

	if (dlt == DLT_PPP) {
		if (h->len < 2) {
			malformed_link++;
			return -1;
		}
		if (h->caplen < 2)
			return PACKET_CAPTURE_TRUNCATED;
		proto = (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
		off = 2;
		if (proto == 0x0021)
			return parse_ipv4(p + off, h->caplen - off, h->len - off);
		if (proto == 0x0057)
			return parse_ipv6(p + off, h->caplen - off, h->len - off);
		return 0;
	}

	if (dlt == DLT_LOOP) {
		uint32_t af;
		if (h->len < 4) {
			malformed_link++;
			return -1;
		}
		if (h->caplen < 4)
			return PACKET_CAPTURE_TRUNCATED;
		memcpy(&af, p, sizeof(af));
		off = 4;
		af = ntohl(af);
		if (af == AF_INET)
			return parse_ipv4(p + off, h->caplen - off, h->len - off);
		if (af == AF_INET6)
			return parse_ipv6(p + off, h->caplen - off, h->len - off);
		return 0;
	}

	if (dlt == DLT_EN10MB) {
		if (h->len < 14) {
			malformed_link++;
			return -1;
		}
		if (h->caplen < 14)
			return PACKET_CAPTURE_TRUNCATED;
		proto = (uint16_t)(((uint16_t)p[12] << 8) | p[13]);
		off = 14;
		/* Handle one or more VLAN/QinQ headers. */
		while (proto == 0x8100 || proto == 0x88a8 || proto == 0x9100) {
			if (h->len < off + 4) {
				malformed_link++;
				return -1;
			}
			if (h->caplen < off + 4)
				return PACKET_CAPTURE_TRUNCATED;
			proto = (uint16_t)(((uint16_t)p[off + 2] << 8) | p[off + 3]);
			off += 4;
		}
		if (proto == ETHERTYPE_IP)
			return parse_ipv4(p + off, h->caplen - off, h->len - off);
		if (proto == ETHERTYPE_IPV6)
			return parse_ipv6(p + off, h->caplen - off, h->len - off);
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
	packet_poll_late = 0;
	if (h != NULL && clock_gettime(CLOCK_REALTIME, &delivered) == 0) {
		capture_lag_ms = capture_delivery_lag_ms((double)delivered.tv_sec +
		    (double)delivered.tv_nsec / 1000000000.0,
		    (double)h->ts.tv_sec + (double)h->ts.tv_usec / 1000000.0);
		if (capture_lag_ms > capture_max_lag_ms)
			capture_max_lag_ms = capture_lag_ms;
		packet_poll_late = capture_lag_ms > POLL_LATE_SECONDS * 1000.0;
	}
	pthread_mutex_lock(&state_lock);
	if(history_active) history_advance(realtime_us(), monotonic_ns());
	packets_seen++;
	packet_mono_tick = monotonic_ns() / 1000000000ULL;
	if (h != NULL && h->caplen < h->len)
		capture_short++;
	switch (parse_packet(h, p)) {
	case PACKET_REJECT: packets_parse_rejected++; break;
	case PACKET_IGNORED: packets_ignored++; break;
	case PACKET_CAPTURE_TRUNCATED: parse_capture_truncated++; break;
	case PACKET_INVALID: ntp_invalid++; break;
	case PACKET_TRUNCATED: ntp_truncated++; break;
	case PACKET_DATA: ntp_data++; break;
	case PACKET_CONTROL: ntp_control++; break;
	case PACKET_PRIVATE: ntp_private++; break;
	}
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

	if (pcap_set_snaplen(pcap_handle, 512) != 0 ||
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
	capture_dlt = dlt;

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
	capture_filter_installed = 1;
	return 0;
}

static void
capture_stats(const char *reason)
{
	struct pcap_stat ps;
	uint32_t interval_drop = 0;

	if (pcap_handle == NULL)
		return;
	fprintf(stderr, "\nntpgeo: shutdown report (reason: %s)\n", reason);
	fprintf(stderr, "  Capture admission\n");
	shutdown_report_header();
	shutdown_report_u64("Seen", (unsigned long long)packets_seen, "Packets received by the parser");
	shutdown_report_u64("UDP123", (unsigned long long)packets_ntp, "Packets addressed to NTP port 123");
	shutdown_report_u64("Ignored", (unsigned long long)packets_ignored, "Valid packets not used for NTP accounting");
	shutdown_report_u64("Rejected", (unsigned long long)packets_parse_rejected, "Packets rejected during parsing");
	shutdown_report_u64("Truncated", (unsigned long long)ntp_truncated, "Packets cut short by capture or protocol limits");
	fprintf(stderr, "  Accounting\n");
	shutdown_report_header();
	shutdown_report_u64("Data", (unsigned long long)ntp_data, "NTP data packets");
	shutdown_report_u64("Control", (unsigned long long)ntp_control, "NTP control packets");
	shutdown_report_u64("Private", (unsigned long long)ntp_private, "NTP private packets");
	shutdown_report_u64("Invalid", (unsigned long long)ntp_invalid, "Structurally invalid packets");
	shutdown_report_u64("Accounted", (unsigned long long)packets_accounted, "Packets included in totals");
	shutdown_report_u64("Failures", (unsigned long long)packets_accounting_failed, "Packets that could not be accounted");
	fprintf(stderr, "  Capture timing\n");
	shutdown_report_header();
	shutdown_report_u64("Dispatches", (unsigned long long)capture_dispatches, "Capture-loop dispatch count");
	shutdown_report_u64("Full batches", (unsigned long long)capture_full_batches, "Dispatches that filled a batch");
	shutdown_report_double("Max gap", (double)capture_max_gap_ns / 1000000.0, "Longest capture polling gap");
	shutdown_report_double("Max dispatch", (double)capture_max_duration_ns / 1000000.0, "Longest packet-processing dispatch");
	shutdown_report_double("Max lag", capture_max_lag_ms, "Worst capture processing lag");
	fprintf(stderr, "  Capture buffer\n");
	shutdown_report_header();
	shutdown_report_u32("Requested", bpf_buffer_size, "Requested kernel capture buffer");
	shutdown_report_u32("Effective", capture_effective_buffer, "Buffer actually provided by kernel");
	fprintf(stderr, "    %-20s %-20d ms  Poll wait timeout\n", "Wait timeout", capture_wait_timeout_ms);
	if (pcap_stats(pcap_handle, &ps) != 0)
		return;
	if (stats_last_bpf_time != 0 && ps.ps_drop >= stats_last_bpf_drop)
		interval_drop = ps.ps_drop - stats_last_bpf_drop;
	stats_last_bpf_drop = ps.ps_drop;
	stats_last_bpf_time = time(NULL);
	fprintf(stderr, "  Kernel packet capture\n");
	shutdown_report_header();
	shutdown_report_u32("Received", ps.ps_recv, "Packets reported by the capture driver");
	shutdown_report_u32("Dropped", ps.ps_drop, "Packets dropped by the capture driver");
	shutdown_report_u32("New drops", interval_drop, "Drops since the previous report");
	fprintf(stderr, "  Packet totals\n");
	shutdown_report_header();
	shutdown_report_u64("UDP123", (unsigned long long)packets_ntp, "Parsed NTP packets");
	shutdown_report_u64("Accounted", (unsigned long long)packets_accounted, "Packets included in data totals");
	shutdown_report_u64("Current minute", (unsigned long long)mem_minute, "Current capture-minute counter");
}

static void
poll_capture_check(uint64_t now)
{
	struct pcap_stat ps;
	if (now - poll_last_capture_check < 1000000000ULL) return;
	poll_last_capture_check = now;
	if (pcap_handle == NULL || pcap_stats(pcap_handle, &ps) != 0) return;
	if (ps.ps_drop != poll_last_drop || ps.ps_ifdrop != poll_last_ifdrop) {
		pthread_mutex_lock(&state_lock);
		live_polling.gap_epoch++;
		pthread_mutex_unlock(&state_lock);
	}
	poll_last_drop = ps.ps_drop;
	poll_last_ifdrop = ps.ps_ifdrop;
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
	live_source_dispose();
	memset(&live_observation, 0, sizeof(live_observation));
	memset(live_country_stats, 0, sizeof(live_country_stats));
	memset(&live_phase4, 0, sizeof(live_phase4));
	for (size_t i = 0; i < live_asn_count; i++) free(live_asns[i].activity);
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
	memset(live_bucket_requests, 0, sizeof(live_bucket_requests));
	memset(live_bucket_packets, 0, sizeof(live_bucket_packets));
	memset(live_lifetime, 0, sizeof(live_lifetime));
	live_interval_count = 0;
	live_interval_sum = 0.0;
	memset(live_interval_hist, 0, sizeof(live_interval_hist));
	memset(&live_polling, 0, sizeof(live_polling));
	poll_queue_head = poll_queue_tail = poll_queue_count = 0;
	poll_scan_cursor = poll_scan_capacity = 0;
	poll_last_drop = poll_last_ifdrop = 0;
	poll_last_capture_check = 0;
	free(cached_asns);
	cached_asns = NULL;
	cached_asn_capacity = 0;
	cached_asn_count = 0;
	pthread_mutex_lock(&analysis_lock);
	cached_sources = NULL;
	cached_source_capacity = 0;
	cached_source_count = 0;
	struct analysis_result *old_analysis = published_analysis;
	published_analysis = NULL;
	analysis_updating = 0;
	pthread_mutex_unlock(&analysis_lock);
	analysis_result_release(old_analysis);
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
			(void)db_shutdown(DB_DRAIN_TIMEOUT_MS);
			live_terminal_restore(); capture_close(); geoip_close(); db_close();
			return 1;
		}
		analysis_thread_started = 1;
		fprintf(stderr, "ntpgeo: startup complete; starting capture in 1 second\n");
		sleep(1);
		capture_schedule_init(&capture_schedule, monotonic_ns(), packets_accounted);
		pthread_mutex_lock(&state_lock);
		capture_start_ns = monotonic_ns();
		history_begin(realtime_us(), capture_start_ns);
		pthread_mutex_unlock(&state_lock);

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
				if(capture_max_gap_ns>1000000000ULL) history_errors |= 64;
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
						pthread_mutex_lock(&state_lock);
						live_polling.gap_epoch++;
						pthread_mutex_unlock(&state_lock);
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
		poll_capture_check(mono_now);
		source_growth_service();
		pthread_mutex_lock(&state_lock); history_advance(realtime_us(), mono_now); pthread_mutex_unlock(&state_lock);
		now = time(NULL);
		if (live && capture_schedule_redraw(&capture_schedule, mono_now,
		    live_redraw_requested || resize_requested,
		    (uint64_t)update_interval * 1000000000ULL)) {
			print_live_countries();
			live_redraw_requested = 0;
		}

			if (!history_active && mem_minute != 0 && mem_minute != now_minute()) {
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
				pthread_mutex_lock(&state_lock);
				if (flush_counters(0) == -1) fprintf(stderr,"ntpgeo: periodic counters retained for retry\n");
				pthread_mutex_unlock(&state_lock);
				last_flush = (uint64_t)now;
			}

			if (now - last_stats >= FLUSH_INTERVAL) {
				if (verbose)
					capture_stats("periodic");
				last_stats = now;
			}
		}

		history_shutdown = 1;
		if(fatal) history_errors |= 64;
		pthread_mutex_lock(&state_lock); int final_flush=flush_counters(1); pthread_mutex_unlock(&state_lock);
		if (final_flush == -1) {
			uint64_t deadline=monotonic_ns()+(uint64_t)DB_DRAIN_TIMEOUT_MS*1000000ULL;
			pthread_mutex_lock(&db_queue_lock);
			while(db_queue_count==DB_QUEUE_CAPACITY && !db_worker_exited && monotonic_ns()<deadline) {
				pthread_mutex_unlock(&db_queue_lock); sqlite3_sleep(5); pthread_mutex_lock(&db_queue_lock);
			}
			pthread_mutex_unlock(&db_queue_lock);
			pthread_mutex_lock(&state_lock);
			if(flush_counters(1)==-1) { fatal=1; history_discard_current(); fprintf(stderr,"ntpgeo: unsaved final minute\n"); }
			pthread_mutex_unlock(&state_lock);
		}
		if (live)
				printf("\n");
		live_terminal_restore();
		int db_shutdown_result = db_shutdown(DB_DRAIN_TIMEOUT_MS);
		if (db_shutdown_result == -1) fatal=1;
		if (analysis_thread_started) {
			pthread_join(analysis_thread, NULL);
			analysis_thread_started = 0;
		}
		struct shutdown_result final_shutdown = {
			.database_drain_complete = db_shutdown_result == 0,
			.flush_successes = flush_successes, .flush_attempts = flush_attempts,
			.flush_failures = flush_failures, .lost_jobs = db_jobs_dropped,
			.lost_packets = db_packets_lost, .queue_rejections = db_queue_rejections,
			.payload_rejections = db_payload_rejections,
			.queue_highwater = (size_t)db_backlog_highwater,
			.payload_highwater = db_payload_highwater,
			.output_drops = live_output_drops,
			.source_record_limit = source_capacity.record_limit,
			.source_limit_rejections = source_capacity.limit_rejections,
			.source_tracking_incomplete = source_capacity.tracking_incomplete
		};
		fprintf(stderr, "\nntpgeo: database drain complete=%s; final flush failures=%llu; lost jobs=%llu; lost packets=%llu\n",
		    final_shutdown.database_drain_complete ? "yes" : "no",
		    (unsigned long long)final_shutdown.flush_failures,
		    (unsigned long long)final_shutdown.lost_jobs,
		    (unsigned long long)final_shutdown.lost_packets);
		fprintf(stderr, "ntpgeo: database shutdown report\n");
		shutdown_report_header();
		char flushes[64];
		snprintf(flushes, sizeof(flushes), "%llu/%llu", (unsigned long long)final_shutdown.flush_successes,
		    (unsigned long long)final_shutdown.flush_attempts);
		shutdown_report_text("Successful flushes", flushes, "Minutes written / attempted");
		shutdown_report_u64("Flush failures", (unsigned long long)final_shutdown.flush_failures, "Write attempts that failed");
		shutdown_report_u64("Lost jobs", (unsigned long long)final_shutdown.lost_jobs, "Queued database jobs discarded");
		shutdown_report_u64("Lost packets", (unsigned long long)final_shutdown.lost_packets, "Packets represented by lost jobs");
		shutdown_report_u64("Queue rejections", (unsigned long long)final_shutdown.queue_rejections, "Jobs rejected before queueing");
		shutdown_report_u64("Payload rejections", (unsigned long long)final_shutdown.payload_rejections, "Jobs rejected by byte limit");
		shutdown_report_u64("Output drops", (unsigned long long)final_shutdown.output_drops, "Live frames skipped because output was busy");
		fprintf(stderr, "    %-20s %-20zu  Configured source-record limit (0 means unlimited)\n", "Source limit", final_shutdown.source_record_limit);
		shutdown_report_u64("Source rejections", (unsigned long long)final_shutdown.source_limit_rejections, "New source records rejected by limit");
		shutdown_report_text("Source status", final_shutdown.source_tracking_incomplete ? "INCOMPLETE" : "complete", "Whether source-dependent statistics are complete");
		fprintf(stderr, "    %-20s %-20zu  Largest queued-job count\n", "Queue high-water", final_shutdown.queue_highwater);
		fprintf(stderr, "    %-20s %-20zu  Largest queued and active payload\n", "Payload high-water", (size_t)db_payload_highwater);
		char flush_highwater[64];
		snprintf(flush_highwater, sizeof(flush_highwater), "%llums", (unsigned long long)db_flush_highwater_ms);
		shutdown_report_text("Flush high-water", flush_highwater, "Longest observed flush duration");
		capture_close();
        geoip_close();
        db_close();
		return fatal ? 1 : 0;
}

struct row {
	char country[CODELEN];
	uint64_t count;
	uint64_t sources, requests_mode3;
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

	if (asn_sort_mode == ASN_SORT_PACKET_SOURCE) {
		__uint128_t left = (__uint128_t)aa->packets * (bb->sources ? bb->sources : 1);
		__uint128_t right = (__uint128_t)bb->packets * (aa->sources ? aa->sources : 1);
		if (left != right) return left > right ? -1 : 1;
		return aa->asn > bb->asn ? 1 : aa->asn < bb->asn ? -1 : 0;
	}
	if (asn_sort_mode == ASN_SORT_ACTIVE5) {
		av = aa->active5;
		bv = bb->active5;
	} else if (asn_sort_mode == ASN_SORT_SOURCES) {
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
	if (asn_sort_mode == ASN_SORT_SOURCES || asn_sort_mode == ASN_SORT_ACTIVE5) {
		if (aa->packets < bb->packets)
			return 1;
		if (aa->packets > bb->packets)
			return -1;
	}
	return aa->asn > bb->asn ? 1 : aa->asn < bb->asn ? -1 : 0;
}

static int
cmp_asn_packets(const void *a, const void *b)
{
	const struct live_asn *aa = a, *bb = b;
	if (aa->packets != bb->packets) return aa->packets > bb->packets ? -1 : 1;
	return aa->asn > bb->asn ? 1 : aa->asn < bb->asn ? -1 : 0;
}

/* The exact heap supports known prefixes; unavailable ranks are not estimated.
 * This runs on an immutable same-as-of copy, never the capture table. */
static void
analysis_observability_finish(struct analysis_result *r,
    const struct obs_observation *observation)
{
	uint64_t tick = r->asof_ns / 1000000000ULL;
	struct row countries[NCOUNTRY];
	int ncountry = 0;
	for (int i = 0; i < 2; i++) r->rates[i] = obs_rate_read(&observation->rates[i], tick);
	for (int i = 0; i < OBS_WINDOWS; i++) {
		r->active_windows[i] = obs_bin_sum(observation->last, OBS_LAST_SLOTS, tick, obs_windows[i]);
		r->departed_windows[i] = obs_bin_sum(observation->last, OBS_LAST_SLOTS, tick,
		    (uint64_t)obs_windows[i] * 2) - r->active_windows[i];
		r->new_windows[i] = obs_bin_sum(observation->first, OBS_SOURCE_SLOTS, tick, obs_windows[i]);
	}
	r->active = r->active_windows[1];
	r->country_top2 = r->country_top5 = 0;
	for (int i = 0; i < NCOUNTRY; i++)
		if (r->countries[i].total != 0 && strcmp(r->countries[i].code, "??") != 0) {
			strlcpy(countries[ncountry].country, r->countries[i].code, CODELEN);
			countries[ncountry++].count = r->countries[i].total;
		}
	qsort(countries, (size_t)ncountry, sizeof(countries[0]), cmp_row_desc);
	r->country_count = (uint64_t)ncountry;
	for (int i = 0; i < ncountry && i < 5; i++) {
		r->country_top5 += countries[i].count;
		if (i < 2) r->country_top2 += countries[i].count;
	}
	if (r->source_count > 1) qsort(r->sources, r->source_count, sizeof(*r->sources), cmp_source_desc);
	memset(r->source_concentration, 0, sizeof(r->source_concentration));
	r->source_concentration_mask = 0;
	if (r->source_tracking_alloc_failures == 0 && r->requests != 0 &&
	    r->source_count <= LIVE_SOURCE_CACHE_MAX && r->source_count <= r->source_total) {
		uint64_t prefix[LIVE_SOURCE_CACHE_MAX + 1] = {0};
		for (size_t i = 0; i < r->source_count; i++) prefix[i + 1] = prefix[i] + r->sources[i].packets;
		static const size_t limits[] = {10, 100, 1000, 10000};
		for (size_t k = 0; k < 4; k++) {
			if (limits[k] >= r->source_total) r->source_concentration[k] = r->requests;
			else if (limits[k] <= r->source_count) r->source_concentration[k] = prefix[limits[k]];
			else continue;
			r->source_concentration_mask |= 1U << k;
		}
		size_t top_percent = r->source_total / 100 + (r->source_total % 100 != 0);
		if (top_percent <= r->source_count) {
			r->source_concentration[4] = prefix[top_percent];
			r->source_concentration_mask |= 1U << 4;
		}
		size_t excluded = r->source_total / 10 + (r->source_total % 10 != 0);
		if (excluded <= r->source_count && prefix[excluded] <= r->requests) {
			r->source_concentration[5] = r->requests - prefix[excluded];
			r->source_concentration_mask |= 1U << 5;
		}
		if (r->source_count == r->source_total && prefix[r->source_count] != r->requests)
			r->source_concentration_mask = 0;
	}
	r->source_concentration_ready = r->source_concentration_mask == 63U;
	memset(r->asn_concentration, 0, sizeof(r->asn_concentration));
	if (r->asn_count > 1) qsort(r->asns, r->asn_count, sizeof(*r->asns), cmp_asn_packets);
	for (size_t i = 0; i < r->asn_count && i < 10; i++) {
		if (i < 3) r->asn_concentration[0] += r->asns[i].packets;
		if (i < 5) r->asn_concentration[1] += r->asns[i].packets;
		r->asn_concentration[2] += r->asns[i].packets;
	}
}

static void *
analysis_worker(void *arg)
{
	struct obs_observation *observation = malloc(sizeof(*observation));
	struct poll_work *poll_work = calloc(POLL_WORK_BATCH, sizeof(*poll_work));
	(void)arg;
	if (observation == NULL || poll_work == NULL) {
		fprintf(stderr, "ntpgeo: analysis scratch allocation failed; polling inference unavailable\n");
		free(observation); free(poll_work); return NULL;
	}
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
		if (r != NULL) { atomic_init(&r->references, 1); r->heap_owned = 1; }
		clock_gettime(CLOCK_MONOTONIC, &start);
		poll_analyze_bounded(poll_work);
		size_t source_buffer_capacity, asn_capacity;
		pthread_mutex_lock(&state_lock);
		source_buffer_capacity = live_top_heap_count;
		asn_capacity = live_asn_count;
		pthread_mutex_unlock(&state_lock);
		if (source_buffer_capacity != 0)
			r->sources = calloc(source_buffer_capacity, sizeof(*r->sources));
		if (asn_capacity != 0)
			r->asns = calloc(asn_capacity, sizeof(*r->asns));
		pthread_mutex_lock(&state_lock);
		if (live_top_heap_count > source_buffer_capacity || live_asn_count > asn_capacity) {
			pthread_mutex_unlock(&state_lock);
			analysis_result_release(r);
			continue;
		}
		r->asof_ns = monotonic_ns();
		r->start_ns = capture_start_ns;
		r->mode3_requests = ntp_requests;
		memcpy(observation, &live_observation, sizeof(*observation));
		memcpy(r->countries, live_mem, sizeof(r->countries));
		memcpy(r->country_stats, live_country_stats, sizeof(r->country_stats));
		phase4_copy_locked(&r->phase4);
		r->requests = packets_accounted;
		r->source_total = live_source_count;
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
		memcpy(r->bucket_requests, live_bucket_requests, sizeof(r->bucket_requests));
		memcpy(r->bucket_packets, live_bucket_packets, sizeof(r->bucket_packets));
		memcpy(r->lifetime, live_lifetime, sizeof(r->lifetime));
		r->intervals = live_interval_count;
		r->interval_sum = live_interval_sum;
		memcpy(r->hist, live_interval_hist, sizeof(r->hist));
		r->polling = live_polling;
		r->polling.observed_asof_ns = r->asof_ns;
		r->source_count = r->sources == NULL ? 0 : live_top_heap_count;
		if (r->sources != NULL)
			for (size_t i = 0; i < r->source_count; i++)
				r->sources[i] = *live_top_heap[i];
		if (r->asns != NULL) {
			r->asn_total = live_asn_count;
			for (size_t i = 0; i < live_asn_count; i++) {
					r->asns[i] = live_asns[i];
					r->asns[i].active5 = obs_bin_sum(live_asns[i].activity, OBS_ASN_SLOTS,
					    r->asof_ns / 1000000000ULL, 300);
					r->asns[i].activity = NULL;
			}
			r->asn_count = live_asn_count;
		}
		pthread_mutex_unlock(&state_lock);
		if (workers_stop) {
			analysis_result_release(r);
			break;
		}
		analysis_observability_finish(r, observation);
		clock_gettime(CLOCK_MONOTONIC, &end);
		r->completed_at = time(NULL);
		r->duration_ms = (double)(end.tv_sec - start.tv_sec) * 1000.0 +
		    (double)(end.tv_nsec - start.tv_nsec) / 1000000.0;
		pthread_mutex_lock(&analysis_lock);
		if (workers_stop) {
			pthread_mutex_unlock(&analysis_lock);
			analysis_result_release(r);
			break;
		}
		analysis_last_completed = r->completed_at;
		analysis_last_ms = r->duration_ms;
		if(r->duration_ms>analysis_highwater_ms) analysis_highwater_ms=r->duration_ms;
		analysis_updating = 0;
		struct analysis_result *old_analysis = published_analysis;
		published_analysis = r;
		top_cache_time = r->completed_at;
		pthread_mutex_unlock(&analysis_lock);
		analysis_result_release(old_analysis);
		sleep(ANALYSIS_INTERVAL);
	}
	free(observation);
	free(poll_work);
	return NULL;
}

static void
live_terminal_restore(void)
{
	if (live_tty_saved) {
		(void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &live_tty_original);
		(void)fcntl(STDIN_FILENO, F_SETFL, live_tty_flags_original);
		(void)fcntl(STDOUT_FILENO, F_SETFL, live_stdout_flags_original);
		live_tty_saved = 0;
	}
	live_tty_enabled = 0;
	memset(&live_key_decoder, 0, sizeof(live_key_decoder));
	live_key_fragment_ns = 0;
	live_escape_help = 0;
}

static int
live_terminal_setup(void)
{
	struct termios raw;
	int flags;

	if (!live_stdin_tty || !live_stdout_tty ||
	    !ui_presentation_terminal(live_stdout_tty, output_mode == OUTPUT_PLAIN, getenv("TERM")))
		return 0;
	if (live_tty_saved)
		return 0;
	if (tcgetattr(STDIN_FILENO, &live_tty_original) == -1)
		return -1;
	flags = fcntl(STDIN_FILENO, F_GETFL);
	if (flags == -1)
		return -1;
	live_stdout_flags_original = fcntl(STDOUT_FILENO, F_GETFL);
	if (live_stdout_flags_original == -1)
		return -1;
	raw = live_tty_original;
	cfmakeraw(&raw);
	raw.c_oflag = live_tty_original.c_oflag;
	if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) == -1)
		return -1;
	if (fcntl(STDIN_FILENO, F_SETFL, flags | O_NONBLOCK) == -1) {
		(void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &live_tty_original);
		(void)fcntl(STDIN_FILENO, F_SETFL, flags);
		return -1;
	}
	if (fcntl(STDOUT_FILENO, F_SETFL, live_stdout_flags_original | O_NONBLOCK) == -1) {
		(void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &live_tty_original);
		(void)fcntl(STDIN_FILENO, F_SETFL, flags);
		return -1;
	}
	live_tty_flags_original = flags;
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
	if (c == '?') {
		live_help_visible = !live_help_visible;
		live_redraw_requested = 1;
	} else if (c == 0x1b) {
		if (live_help_visible) {
			live_help_visible = 0;
			live_redraw_requested = 1;
		}
	} else if (c == 'C') {
		live_monochrome = !live_monochrome;
		live_redraw_requested = 1;
	} else if (c == '\t') {
		live_page = live_page % 5 + 1;
		live_redraw_requested = 1;
	} else if (c >= '1' && c <= '5') {
		live_page = c - '0';
		live_redraw_requested = 1;
	}
	else if (c == 'v' && live_page >= 1 && live_page <= 3) {
		if (live_page == 1) {
			traffic_detail_view = 0;
			traffic_detail_offset = 0;
			traffic_detail_scroll = 0;
			traffic_rates_view = 0;
			country_view = (country_view + 1) % 3;
		}
		else if (live_page == 2) {
			asn_view = (asn_view + 1) % 3;
			asn_detail_visible = 0;
			asn_row_offset = asn_detail_scroll = 0;
		}
		else {
			ntp_view = (ntp_view + 1) % 4;
			ntp_detail_visible = 0;
			ntp_row_offset = ntp_col_offset = 0;
		}
		live_redraw_requested = 1;
	}
	else if (live_page == 1 && c == 'r') {
		traffic_detail_view = 0;
		traffic_detail_offset = 0;
		traffic_detail_scroll = 0;
		country_view = 0;
		traffic_rates_view = !traffic_rates_view;
		live_redraw_requested = 1;
	}
	else if (live_page == 1 && c == 'd') {
		traffic_detail_view = (traffic_detail_view + 1) % 4;
		traffic_detail_offset = 0;
		traffic_detail_scroll = 0;
		live_redraw_requested = 1;
	}
	else if (live_page == 1 && (c == '[' || c == ']') &&
	    (traffic_detail_view >= 2 || traffic_rates_view || country_view != 0)) {
		if (c == ']' && traffic_detail_offset < SIZE_MAX) traffic_detail_offset++;
		else if (c == '[' && traffic_detail_offset != 0) traffic_detail_offset--;
		traffic_detail_scroll = 0;
		live_redraw_requested = 1;
	}
	else if (live_page == 1 && traffic_detail_view != 0 && (c == '{' || c == '}')) {
		if (c == '}' && traffic_detail_scroll < SIZE_MAX) traffic_detail_scroll++;
		else if (c == '{' && traffic_detail_scroll != 0) traffic_detail_scroll--;
		live_redraw_requested = 1;
	}
	else if (live_page == 2 && c == 'n') {
		asn_aliases = !asn_aliases;
		live_redraw_requested = 1;
	}
	else if (live_page == 2 && c == 'd') {
		asn_detail_visible = !asn_detail_visible;
		asn_detail_scroll = 0;
		live_redraw_requested = 1;
	}
	else if (live_page == 2 && (c == '[' || c == ']')) {
		if (c == ']' && asn_row_offset < SIZE_MAX) asn_row_offset++;
		else if (c == '[' && asn_row_offset != 0) asn_row_offset--;
		asn_detail_scroll = 0;
		live_redraw_requested = 1;
	}
	else if (live_page == 2 && (asn_detail_visible || asn_view != 0) && (c == '{' || c == '}')) {
		if (c == '}' && asn_detail_scroll < SIZE_MAX) asn_detail_scroll++;
		else if (c == '{' && asn_detail_scroll != 0) asn_detail_scroll--;
		live_redraw_requested = 1;
	}
	else if (live_page == 3 && c == 'd') {
		ntp_detail_visible = !ntp_detail_visible;
		ntp_row_offset = 0;
		live_redraw_requested = 1;
	}
	else if (live_page == 3 && (c == '[' || c == ']')) {
		size_t *offset = ntp_view != 0 && !ntp_detail_visible ? &ntp_col_offset : &ntp_row_offset;
		if (c == ']' && *offset < SIZE_MAX) (*offset)++;
		else if (c == '[' && *offset != 0) (*offset)--;
		live_redraw_requested = 1;
	}
	else if (live_page == 3 && ntp_view != 0 && !ntp_detail_visible && (c == '{' || c == '}')) {
		if (c == '}' && ntp_row_offset < SIZE_MAX) ntp_row_offset++;
		else if (c == '{' && ntp_row_offset != 0) ntp_row_offset--;
		live_redraw_requested = 1;
	}
	else if (live_page == 4 && c == 'd') {
		health_detail_visible = !health_detail_visible;
		health_row_offset = 0;
		live_redraw_requested = 1;
	}
	else if (live_page == 4 && (c == '[' || c == ']')) {
		if (c == ']' && health_row_offset < SIZE_MAX) health_row_offset++;
		else if (c == '[' && health_row_offset != 0) health_row_offset--;
		live_redraw_requested = 1;
	}
	else if (live_page == 5 && c == 'b') {
		population_detail_visible = 0; population_row_offset = 0;
		population_model_view = 0;
		population_poll_view = 0;
		population_bucket_view = !population_bucket_view;
		live_redraw_requested = 1;
	}
	else if (live_page == 5 && c == 'p') {
		population_detail_visible = 0; population_row_offset = 0;
		population_model_view = 0;
		population_bucket_view = 0;
		population_poll_view = (population_poll_view + 1) % 3;
		live_redraw_requested = 1;
	}
	else if (live_page == 5 && c == 'm') {
		population_detail_visible = 0; population_row_offset = 0;
		population_poll_view = population_bucket_view = 0;
		population_model_view = !population_model_view;
		live_redraw_requested = 1;
	}
	else if (live_page == 5 && c == 'd') {
		population_detail_visible = !population_detail_visible;
		population_row_offset = 0;
		live_redraw_requested = 1;
	}
	else if (live_page == 5 && (c == '[' || c == ']')) {
		if (c == ']' && population_row_offset < SIZE_MAX) population_row_offset++;
		else if (c == '[' && population_row_offset != 0) population_row_offset--;
		live_redraw_requested = 1;
	}
	else if (live_page == 2 && (c == 's' || c == 'P' || c == 'S' || c == 'a' || c == 'r')) {
		asn_sort_mode = c == 's' ? ASN_SORT_SOURCES :
		    c == 'P' ? ASN_SORT_PACKETS : c == 'S' ? ASN_SORT_SHARE :
		    c == 'a' ? ASN_SORT_ACTIVE5 : ASN_SORT_PACKET_SOURCE;
		pthread_mutex_lock(&analysis_lock);
		cached_asn_count = 0;
		top_cache_time = 0;
		pthread_mutex_unlock(&analysis_lock);
		asn_row_offset = asn_detail_scroll = 0;
		live_redraw_requested = 1;
	}
}

static void
live_page2_scroll(int direction)
{
	size_t step, max;
	if (live_page != 2 || asn_view != 0 || asn_detail_visible || cached_asn_count == 0)
		return;
	step = direction == 2 || direction == -2 ?
	    (size_t)(terminal_height > 6 ? terminal_height - 6 : 1) : 1;
	max = (size_t)cached_asn_count - 1;
	if (direction < 0) asn_row_offset = asn_row_offset > step ? asn_row_offset - step : 0;
	else if (asn_row_offset < max) asn_row_offset = asn_row_offset + step < max ? asn_row_offset + step : max;
	live_redraw_requested = 1;
}

static void
live_page1_scroll(int direction)
{
	size_t step, max;
	if (live_page != 1 || traffic_rates_view || country_view != 0 || traffic_detail_view != 0 || traffic_row_count == 0)
		return;
	step = direction == 2 || direction == -2 ?
	    (size_t)(terminal_height > 6 ? terminal_height - 6 : 1) : 1;
	max = traffic_row_count - 1;
	if (direction < 0) traffic_row_offset = traffic_row_offset > step ? traffic_row_offset - step : 0;
	else if (traffic_row_offset < max)
		traffic_row_offset = traffic_row_offset + step < max ? traffic_row_offset + step : max;
	live_redraw_requested = 1;
}

static void
live_keyboard_poll(void)
{
	unsigned char buf[256];
	ssize_t n;
	size_t remaining = 4096;
	uint64_t now;

	if (!live_tty_enabled)
		return;
	now = monotonic_ns();
	if (live_key_decoder.state != 0 && now >= live_key_fragment_ns &&
	    now - live_key_fragment_ns >= 100000000ULL) {
		memset(&live_key_decoder, 0, sizeof(live_key_decoder));
		live_escape_help = 0;
	}
	/* Process every byte read. A bounded poll leaves excess input in the fd,
	 * rather than starving capture or silently discarding a long key burst. */
	while (remaining != 0) {
		n = read(STDIN_FILENO, buf, remaining < sizeof(buf) ? remaining : sizeof(buf));
		if (n <= 0)
			break;
		remaining -= (size_t)n;
		for (ssize_t i = 0; i < n; i++) {
			if (buf[i] == 0x1b)
				live_escape_help = live_help_visible;
			if (live_key_decoder.state != 0 || buf[i] == 0x1b)
				live_key_fragment_ns = now;
			int key = ui_presentation_key(&live_key_decoder, buf[i]);
			if (key == UI_KEY_UP) { live_page1_scroll(-1); live_page2_scroll(-1); }
			else if (key == UI_KEY_DOWN) { live_page1_scroll(1); live_page2_scroll(1); }
			else if (key == UI_KEY_PAGE_UP) { live_page1_scroll(-2); live_page2_scroll(-2); }
			else if (key == UI_KEY_PAGE_DOWN) { live_page1_scroll(2); live_page2_scroll(2); }
			else if (key == UI_KEY_NEXT || key == UI_KEY_PREVIOUS) {
				if (live_escape_help)
					live_help_visible = 1;
				live_escape_help = 0;
				live_page = key == UI_KEY_NEXT ? live_page % 5 + 1 :
				    live_page > 1 ? live_page - 1 : 5;
				live_redraw_requested = 1;
			} else if (key == UI_KEY_ESCAPE)
				live_key(0x1b);
			else if (key >= 0 && key < 256) {
				live_escape_help = 0;
				live_key((unsigned char)key);
			} else if (live_key_decoder.state == 0)
				live_escape_help = 0;
		}
	}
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
live_page_header(const char *name, time_t now, uint64_t uptime, int available)
{
	static const char *const tabs[] = {"Traffic", "Networks", "Protocol", "Health", "Population"};
	char clock[16] = "N/A", elapsed[40] = "N/A", line[256], tab[32];
	struct tm local;
	if (localtime_r(&now, &local) != NULL)
		snprintf(clock, sizeof(clock), "%02d:%02d:%02d", local.tm_hour, local.tm_min, local.tm_sec);
	if (available)
		ui_format_uptime(elapsed, sizeof(elapsed), uptime);
	active_live_frame->chrome = 1;
	live_frame_printf("ntpgeo | local %s | runtime %s\n", clock, elapsed);
	line[0] = '\0';
	for (int i = 0; i < 5; i++) {
		snprintf(tab, sizeof(tab), i + 1 == live_page ? "[%d %s]" : "%d %s", i + 1, tabs[i]);
		strlcat(line, i == 0 ? "" : "  ", sizeof(line));
		strlcat(line, tab, sizeof(line));
	}
	live_frame_printf("%s\n", line);
	live_frame_printf("Page %d/5 | %s\n", live_page, name);
}

static void
live_page_begin(const char *name)
{
	live_page_header(name, time(NULL), (uint64_t)capture_uptime(), capture_start_ns != 0);
}

static void
live_help_page(void)
{
	live_page_begin("Help");
	live_frame_printf("Use 1-5 to open a page.  Tab or Right Arrow moves forward; Shift-Tab or Left Arrow moves back.\n");
	live_frame_printf("Press ? to show or hide help.  Press Esc to close help, C to change colour mode, or q/Ctrl-C to quit.\n\n");
	if (live_page == 1) {
		live_frame_printf("Traffic shows the NTP requests seen by the capture interface and how they are accounted.\n");
		live_frame_printf("A request is counted after it is recognized as UDP port 123 traffic.  A source is a retained source record.\n");
		live_frame_printf("The country table groups accounted packets by country.  The source table lists the busiest source addresses.\n");
		live_frame_printf("Data rates are packets per second.  Mode 3 per source is the average number of retained mode 3 packets per source.\n");
		live_frame_printf("Press r for rate windows, v for alternate country views, and d for diagnostic and detail views.\n");
		live_frame_printf("Use Up/Down for one-row scrolling, Page Up/Page Down for page scrolling, and [/] to select a row.\n");
		live_frame_printf("Use {/} to scroll long detail text.\n");
	} else if (live_page == 2) {
		live_frame_printf("Networks groups traffic by autonomous system number (ASN).  Each row describes one network operator or range.\n");
		live_frame_printf("Sources counts retained source records.  Five-minute packets counts packets seen during the latest five minutes.\n");
		live_frame_printf("Data is accounted packet data.  Packets per source is a ratio; Share is the fraction of all accounted data.\n");
		live_frame_printf("The country column is ASN registry metadata.  It is not a claim about a device's physical location.\n");
		live_frame_printf("Press s for sources, P for packets, S for share, a for five-minute packets, or r for packets per source.\n");
		live_frame_printf("Use v for alternate views, n for display names, d for the original network detail, and {/} for detail scrolling.\n");
		live_frame_printf("Use Up/Down for one-row scrolling, Page Up/Page Down for page scrolling, and [/] to select a row.\n");
	} else if (live_page == 3) {
		live_frame_printf("Protocol describes the NTP versions, modes, and strata found in captured packets.\n");
		live_frame_printf("The version table shows headers, data packets, tracked packets, source count, packets per source, and data share.\n");
		live_frame_printf("The mode table counts headers by NTP mode.  The stratum table counts data packets by advertised stratum.\n");
		live_frame_printf("Mode 3 is client traffic and mode 4 is server traffic.  Modes 6 and 7 are control and private traffic.\n");
		live_frame_printf("Stratum 0 means an unspecified client or possible server KoD; stratum 16 means unsynchronized.\n");
		live_frame_printf("Press v for another table view, d for diagnostics, [/] to scroll columns, and {/} to scroll matrix rows.\n");
		live_frame_printf("Zero-valued categories remain available.  Overlapping source masks do not identify hardware or devices.\n");
	} else if (live_page == 4) {
		live_frame_printf("Health reports whether capture, accounting, storage, and analysis are operating normally.\n");
		live_frame_printf("Health outcomes are exclusive, but individual reason counters can overlap.\n");
		live_frame_printf("The performance table shows current and peak dispatch, processing, database, and analysis times.\n");
		live_frame_printf("BPF drops are kernel capture drops; they are not an NTP loss percentage.  Allocated blocks are not resident memory.\n");
		live_frame_printf("Reconciliation gaps compare internal totals; zero gaps do not prove database durability or absence of packet loss.\n");
		live_frame_printf("Press d for technical detail and [/] to scroll the health rows.\n");
	} else {
		live_frame_printf("Population describes retained source addresses and their observed activity over time.\n");
		live_frame_printf("Active, new, returning, and departed are source-record counts.  Churn is (new + departed) / (active + departed).\n");
		live_frame_printf("A young window is shown as N/A until enough capture time has elapsed.  An address is not necessarily a device.\n");
		live_frame_printf("Data concentration is the share contributed by the largest source groups, using all accounted data.\n");
		live_frame_printf("NAT, changing addresses, and spoofing affect interpretation.  Observed intervals are packet-weighted.\n");
		live_frame_printf("Inferred cohorts are source-weighted model scenarios, not confidence intervals or device counts.\n");
		live_frame_printf("Press b for buckets, p for polling views, m for model scenarios, d for methods/detail, and [/] to scroll.\n");
	}
	live_frame_printf("\n");
	live_frame_printf("Display aliases are ASCII; unsafe/non-ASCII bytes become '?'\n");
}

static void
live_frame_append(struct live_frame *frame, const char *text, size_t length)
{
	if (frame->failed || live_frame_reserve(frame, length) == -1) {
		frame->failed = 1;
		return;
	}
	memcpy(frame->data + frame->length, text, length);
	frame->length += length;
	frame->data[frame->length] = '\0';
}

static void
live_styled_row(struct live_frame *frame, const char *row, enum ui_style style, int colors)
{
	const char *sgr = colors ? ui_presentation_style(style) : "";
	live_frame_append(frame, sgr, strlen(sgr));
	live_frame_append(frame, row, strlen(row));
	if (*sgr != '\0')
		live_frame_append(frame, "\033[0m", 4);
	live_frame_append(frame, "\n", 1);
}

/* The only styling step: sanitize/clip plain rows first, then append closed
 * trusted SGR. Keep the existing clear-frame prefix and frame-write transport.
 * Header=3 rows, footer=1; one terminal row remains free to avoid scrolling.
 */
static void
live_frame_finish(struct live_frame *frame)
{
	static const char *const context[] = {
	    "  r Rates v Views d Details", "  s/P/S/a/r Sort  v Views", "  v Views", "", "  b Buckets  p Polling  m Model"
	};
	struct live_frame laid_out = {0};
	int width = terminal_width > 0 ? terminal_width : 80;
	int height = terminal_height > 0 ? terminal_height : 24;
	int limit = height > 1 ? height - 2 : 0, rows = 0;
	int colors = ui_presentation_color(live_stdout_tty, output_mode == OUTPUT_PLAIN,
	    getenv("TERM"), getenv("NO_COLOR"), live_monochrome);
	char *row, *start, *end, footer[128] = "1-5 Pages  Tab Next  ? Help  q Quit";
	if (frame->failed || !frame->chrome)
		return;
	row = malloc((size_t)width + 1);
	if (row == NULL) { frame->failed = 1; return; }
	if (ui_presentation_terminal(live_stdout_tty, output_mode == OUTPUT_PLAIN, getenv("TERM")))
		live_frame_append(&laid_out, "\033[H\033[J", 6);
	for (start = frame->data; rows < limit && start != NULL && *start != '\0'; start = end + 1) {
		end = strchr(start, '\n');
		if (end == NULL) end = start + strlen(start);
		int last = *end == '\0';
		*end = '\0';
		ui_format_layout(row, (size_t)width + 1, start, (size_t)width, 0, 0);
		char *selected = strchr(row, '['), *close = selected != NULL ? strchr(selected, ']') : NULL;
		if (rows == 1 && colors && close != NULL) {
			live_frame_append(&laid_out, row, (size_t)(selected - row));
			live_frame_append(&laid_out, ui_presentation_style(UI_STYLE_SELECTED), 7);
			live_frame_append(&laid_out, selected, (size_t)(close - selected + 1));
			live_frame_append(&laid_out, "\033[0m", 4);
			live_frame_append(&laid_out, close + 1, strlen(close + 1));
			live_frame_append(&laid_out, "\n", 1);
		} else if ((live_page == 1 || live_page == 2) && colors && frame->focus_row_set &&
		    (size_t)rows == frame->focus_row) {
			live_styled_row(&laid_out, row, UI_STYLE_FOCUS, colors);
		} else if (live_page == 2 && colors && frame->sort_length != 0 &&
		    (size_t)rows == frame->sort_row && frame->sort_start <= strlen(row) &&
		    frame->sort_length <= strlen(row) - frame->sort_start) {
			/* Header span is UI-owned metadata, applied only after plain clipping. */
			const char *bold = ui_presentation_style(UI_STYLE_HEADING);
			const char *sgr = ui_presentation_style(UI_STYLE_SELECTED);
			live_frame_append(&laid_out, bold, strlen(bold));
			live_frame_append(&laid_out, row, frame->sort_start);
			live_frame_append(&laid_out, sgr, strlen(sgr));
			live_frame_append(&laid_out, row + frame->sort_start, frame->sort_length);
			live_frame_append(&laid_out, "\033[0m", 4);
			live_frame_append(&laid_out, bold, strlen(bold));
			live_frame_append(&laid_out, row + frame->sort_start + frame->sort_length,
			    strlen(row) - frame->sort_start - frame->sort_length);
			live_frame_append(&laid_out, "\033[0m", 4);
			live_frame_append(&laid_out, "\n", 1);
		} else
			live_styled_row(&laid_out, row, rows == 0 ? UI_STYLE_SELECTED :
			    rows == 2 ? UI_STYLE_HEADING : ui_presentation_row_style(live_page, row), colors);
		rows++;
		if (last) break;
	}
	while (rows++ < limit)
		live_frame_append(&laid_out, "\n", 1);
	const char *keys = live_page == 1 && traffic_detail_view != 0 ? "  d Next [/] Record {/} Scroll" :
	    live_page == 1 && (traffic_rates_view || country_view != 0) ? "  r Rates v Views d Details [/] Rows" :
	    live_page == 2 && asn_detail_visible ? "  d Back [/] Row {/} Scroll n Names" :
	    live_page == 2 && asn_view != 0 ? "  v Views [/] ASN {/} Rows d Detail" :
	    live_page == 2 ? "  s/P/S/a/r Sort v Views n Names d Detail" :
	    live_page == 3 && ntp_detail_visible ? "  d Back [/] Scroll v Views" :
	    live_page == 3 && ntp_view != 0 ? "  v Views [/] Cols {/} Rows d Detail" :
	    live_page == 3 ? "  v Views [/] Scroll d Detail" :
	    live_page == 4 ? "  d Technical [/] Scroll" :
	    live_page == 5 ? "  b Buckets p Poll m Model d Detail [/]" :
	    live_page >= 1 && live_page <= 5 ? context[live_page - 1] : "";
	if (strlen(footer) + strlen(keys) <= (size_t)width)
		strlcat(footer, keys, sizeof(footer));
	if (live_help_visible && strlen(footer) + 11 <= (size_t)width)
		strlcat(footer, "  Esc Close", sizeof(footer));
	if (strlen(footer) + 8 <= (size_t)width)
		strlcat(footer, "  C Mono", sizeof(footer));
	ui_format_layout(row, (size_t)width + 1, footer, (size_t)width, 0, 0);
	if (height > 1)
		live_styled_row(&laid_out, row, UI_STYLE_NONE, 0);
	free(row);
	free(frame->data);
	*frame = laid_out;
}

static void
live_text(const char *text)
{
	live_frame_printf("%.*s\n", terminal_width > 0 ? terminal_width : 80, text);
}

static uint64_t
validation_total(const struct validation_stats *stats)
{
	uint64_t total = 0;
	for (int i = 0; i < VALIDATION_OUTCOMES; i++) total += stats->outcomes[i];
	return total;
}

#include "ui_page1.h"

static void
render_country_alternate(const struct analysis_result *snapshot)
{
	struct live_frame *parent = active_live_frame, body = {0};
	live_page_begin(country_view == 1 ? "Country data versions" : "Country validation outcomes");
	if (snapshot == NULL) { live_text("N/A: waiting for immutable snapshot; v=next"); return; }
	active_live_frame = &body;
	struct row groups[NCOUNTRY];
	int count = 0;
	for (int i = 0; i < NCOUNTRY; i++) {
		const struct obs_country *country = &snapshot->country_stats[i];
		uint64_t packets = 0;
		for (int v = 1; v < NTP_VERSION_MAX; v++) packets += country->versions.packets[v];
		if (country_view == 1 ? packets == 0 : validation_total(&country->validation) == 0) continue;
		strlcpy(groups[count].country, snapshot->countries[i].code, CODELEN);
		groups[count].count = snapshot->countries[i].total;
		groups[count++].sources = (uint64_t)i; /* snapshot slot, not source count */
	}
	qsort(groups, (size_t)count, sizeof(groups[0]), cmp_row_desc);
	if (count == 0) live_text("No attributed country rows.");
	if (country_view == 2) {
		live_text("Invalid% = invalid / recognized UDP123; unsafe pre-IP rejects excluded");
		page1_validation("UNATTR", &snapshot->phase4.unattributable[ATTR_COUNTRY]);
	} else live_text("DataPkts=accounted; distinct sources=first-country owner, overlap");
	int shown = 0;
	for (; shown < count; shown++) {
		const struct obs_country *country = &snapshot->country_stats[groups[shown].sources];
		char label[128];
		snprintf(label, sizeof(label), "%s [%s]", ui_country_name(groups[shown].country), groups[shown].country);
		if (country_view == 1) page1_versions(label, &country->versions);
		else page1_validation(label, &country->validation);
	}
	page1_window(parent, &body);
}

#include "ui_page2.h"

static void
render_live_asn_page(const struct analysis_result *snapshot)
{
	uint64_t total = 0, unknown, allocation_failures;
	refresh_live_asn_cache(snapshot, &total);
	unknown = snapshot != NULL ? snapshot->asn_unknown : 0;
	allocation_failures = snapshot != NULL ?
	    snapshot->asn_tracking_alloc_failures : 0;
	render_page2(snapshot, total, unknown, allocation_failures);
}

#include "ui_page3.h"

static void
render_live_ntp_page(const struct phase4_stats *stats, uint64_t asof_ns, uint64_t start_ns)
{
	uint64_t data[NTP_VERSION_MAX] = {0};
	uint64_t mode_total = 0, strata_total = 0;
	if (stats != NULL) {
		for (int v = 1; v < NTP_VERSION_MAX; v++)
			for (int m = 1; m <= 5; m++) data[v] += stats->cross.version_mode[v][m];
		for (int m = 1; m < NTP_MODE_MAX; m++) mode_total += stats->header_modes[m];
		for (int s = 0; s < 17; s++) strata_total += stats->data_strata[s];
	}
	render_page3(stats, asof_ns, start_ns, data, mode_total, strata_total);
}

static uint64_t
counter_gap(uint64_t a, uint64_t b)
{
	return a > b ? a - b : b - a;
}

static void
accounting_discrepancies(uint64_t gaps[8])
{
	uint64_t countries = 0, modes = 0, strata = 0, versions = 0;
	for (int i = 0; i < NCOUNTRY; i++) countries += live_mem[i].total;
	for (int i = 1; i < NTP_MODE_MAX; i++) modes += ntp_modes[i];
	for (int i = 0; i <= 16; i++) strata += ntp_strata[i];
	for (int i = 1; i < NTP_VERSION_MAX; i++) versions += ntp_versions[i];
	gaps[0] = counter_gap(packets_seen, packets_parse_rejected + parse_capture_truncated + packets_ignored + packets_ntp);
	gaps[1] = counter_gap(packets_ntp, ntp_data + ntp_control + ntp_private + ntp_invalid + ntp_truncated);
	gaps[2] = counter_gap(ntp_data, packets_accounted + packets_accounting_failed);
	gaps[3] = counter_gap(packets_accounted, countries);
	gaps[4] = counter_gap(packets_accounted, packets_ipv4 + packets_ipv6);
	gaps[5] = counter_gap(packets_accounted, live_tracked_packets);
	gaps[6] = counter_gap(ntp_data + ntp_control + ntp_private, modes) +
	    counter_gap(ntp_data + ntp_control + ntp_private, versions);
	gaps[7] = counter_gap(ntp_data, strata);
}

static void
phase4_discrepancies(uint64_t gaps[5])
{
	uint64_t vm = 0, sm = 0, sv = 0, sources = live_phase4.population.mixed, tracked = 0;
	for (int v = 0; v < NTP_VERSION_MAX; v++) {
		for (int m = 0; m < NTP_MODE_MAX; m++) vm += live_phase4.cross.version_mode[v][m];
		sources += live_phase4.population.only[v];
		tracked += live_phase4.population.tracked_packets[v];
	}
	for (int s = 0; s < 17; s++) {
		for (int m = 0; m < NTP_MODE_MAX; m++) sm += live_phase4.cross.stratum_mode[s][m];
		for (int v = 0; v < NTP_VERSION_MAX; v++) sv += live_phase4.cross.stratum_version[s][v];
	}
	gaps[0] = counter_gap(vm, ntp_data) + counter_gap(sm, ntp_data) + counter_gap(sv, ntp_data);
	gaps[1] = counter_gap(sources, live_source_count);
	gaps[2] = counter_gap(tracked, live_tracked_packets);
	uint64_t outcomes[VALIDATION_OUTCOMES] = {ntp_data, ntp_control, ntp_private, ntp_invalid, ntp_truncated};
	for (int kind = 0; kind < ATTR_KINDS; kind++) {
		gaps[3 + kind] = 0;
		for (int i = 0; i < VALIDATION_OUTCOMES; i++)
			gaps[3 + kind] += counter_gap(outcomes[i], live_phase4.attributed[kind].outcomes[i] +
			    live_phase4.unattributable[kind].outcomes[i]);
	}
}

#include "ui_page4.h"

static void
render_live_health_page(void)
{
	struct live_frame *parent = active_live_frame, body = {0};
	struct pcap_stat ps;
	size_t backlog;
	size_t growth_backlog, growth_units, callback_units, retired_bytes, source_blocks, index_bytes;
	uint64_t growth_last, growth_max, release_last, release_max, index_failures, release_failures;
	uint64_t flush_ms, dropped, gaps[8], queue_peak, duration_peak, lost_packets, rejected;
	uint64_t commits_ok, commits_failed, uptime = (uint64_t)capture_uptime();
	uint64_t retained_sources;
	uint64_t valid = ntp_data + ntp_control + ntp_private;
	time_t now = time(NULL);
	time_t analysis_age = analysis_last_completed && now >= analysis_last_completed ?
	    now - analysis_last_completed : 0;
	pthread_mutex_lock(&db_queue_lock);
	backlog = db_queue_count;
	flush_ms = db_last_flush_ms;
	dropped = db_jobs_dropped;
	queue_peak=db_backlog_highwater; duration_peak=db_flush_highwater_ms;
	lost_packets=db_packets_lost; rejected=db_queue_rejections;
	commits_ok = flush_successes; commits_failed = flush_failures;
	pthread_mutex_unlock(&db_queue_lock);
	pthread_mutex_lock(&state_lock);
	growth_backlog = source_store_backlog(&live_source_store);
	growth_units = live_source_store.last_units;
	callback_units = source_growth_callback_max_units;
	retired_bytes = live_source_store.retired_bytes;
	source_blocks = live_source_store.blocks; index_bytes = live_source_store.index_bytes;
	index_failures = live_source_store.allocation_failures;
	release_failures = live_source_store.release_failures;
	growth_last = source_growth_last_ns; growth_max = source_growth_max_ns;
	release_last = source_release_last_ns; release_max = source_release_max_ns;
	retained_sources = live_source_count;
	pthread_mutex_unlock(&state_lock);
	accounting_discrepancies(gaps);
	int bpf_available = pcap_handle != NULL && pcap_stats(pcap_handle, &ps) == 0;
	int degraded = packets_accounting_failed != 0 || dropped != 0 ||
	    commits_failed != 0 || source_tracking_alloc_failures != 0;
	for (size_t i = 0; i < sizeof(gaps) / sizeof(gaps[0]); i++)
		if (gaps[i] != 0) degraded = 1;
	if (bpf_available && ps.ps_drop != 0) degraded = 1;
	struct ui_health_view view = {
		.health = degraded ? "LOSS/FAILURE" :
		    bpf_available && analysis_last_completed ? "OK" : "WAITING/UNKNOWN",
		.ipv6 = capture_dlt == DLT_PPP_ETHER || capture_dlt == DLT_PPP || capture_dlt == DLT_LOOP ||
		    capture_dlt == DLT_EN10MB ? "enabled" : "unavailable",
		.filter = capture_filter_installed ? "udp dst 123" : "not installed",
		.wait_mode = capture_selectable_fd == -1 ? "timer" : "poll+timer",
		.bpf_available = bpf_available, .analysis_available = analysis_last_completed != 0,
		.dlt = capture_dlt, .wait_ms = capture_wait_timeout_ms, .uptime = uptime,
		.retained_sources = retained_sources, .seen = packets_seen, .recognized = packets_ntp,
		.valid = valid, .data = ntp_data, .control = ntp_control, .private_packets = ntp_private,
		.invalid = ntp_invalid, .truncated = ntp_truncated, .requests = ntp_requests,
		.accounted = packets_accounted, .accounting_failed = packets_accounting_failed,
		.rejected_parse = packets_parse_rejected, .capture_truncated = parse_capture_truncated,
		.ignored = packets_ignored, .ipv6_data = packets_ipv6,
		.backlog = backlog, .flush_ms = flush_ms, .dropped = dropped, .queue_peak = queue_peak,
		.duration_peak = duration_peak, .lost_packets = lost_packets, .rejected = rejected,
		.commits_ok = commits_ok, .commits_failed = commits_failed,
		.source_failures = source_tracking_alloc_failures, .asn_unknown = asn_unknown,
		.asn_failures = asn_tracking_alloc_failures, .asn_malformed = asn_malformed_rows, .asn_unrouted = asn_unrouted_rows,
		.bpf_recv = bpf_available ? ps.ps_recv : 0, .bpf_drop = bpf_available ? ps.ps_drop : 0,
		.bpf_delta = bpf_available && ps.ps_drop >= stats_last_bpf_drop ? ps.ps_drop - stats_last_bpf_drop : 0,
		.blocks = source_blocks, .index_bytes = index_bytes, .retired_bytes = retired_bytes,
		.growth_backlog = growth_backlog, .growth_units = growth_units, .callback_units = callback_units,
		.growth_last_ns = growth_last, .growth_max_ns = growth_max, .release_last_ns = release_last, .release_max_ns = release_max,
		.index_failures = index_failures, .release_failures = release_failures,
		.dispatches = capture_dispatches, .full_batches = capture_full_batches, .gap_max_ns = capture_max_gap_ns,
		.batch_ms = capture_batch_ms, .duration_max_ns = capture_max_duration_ns,
		.buffer_req = bpf_buffer_size, .buffer_eff = capture_effective_buffer,
		.lag_ms = capture_lag_ms, .lag_peak_ms = capture_max_lag_ms,
		.analysis_ms = analysis_last_ms, .analysis_peak_ms = analysis_highwater_ms, .analysis_age = analysis_age,
		.protocol_reasons = {ntp_invalid_version, ntp_invalid_mode, ntp_invalid_stratum, ntp_short_header, ntp_invalid_format, capture_short},
		.parser_reasons = {malformed_dlt + malformed_link, malformed_ipv4_header, malformed_ipv4_length, ignored_ipv4_protocol,
		    malformed_ipv4_udp, malformed_ipv6_header, malformed_ipv6_extension, malformed_ipv6_fragment, malformed_ipv6_udp}
	};
	memcpy(view.gaps, gaps, sizeof(gaps));
	live_page_begin(health_detail_visible ? "Capture health technical" : "Capture health");
	active_live_frame = &body;
	page4_start(&view);
	if((double)analysis_age>analysis_age_highwater) analysis_age_highwater=(double)analysis_age;
	view.analysis_age_peak_s = analysis_age_highwater;
	page4_finish(&view);
	uint64_t phase4_gaps[5];
	phase4_discrepancies(phase4_gaps);
	memcpy(view.phase4_gaps, phase4_gaps, sizeof(phase4_gaps));
	if (health_detail_visible) {
		static const char *const labels[] = {"tabs", "population", "tracked", "country", "ASN"};
		page4_gap_rows(view.phase4_gaps, 5, "Phase4 gaps", labels);
	}
	page4_window(parent, &body);
}

#include "ui_page5.h"

static void
render_live_polling_page(const struct analysis_result *snapshot)
{
	struct live_frame *parent = active_live_frame, body = {0};
	live_page_begin(population_poll_view == 1 ? "OBSERVED MODE3 INTERVALS" : "INFERRED SOURCE-WEIGHTED COHORTS");
	if (snapshot == NULL || snapshot->start_ns == 0) {
		live_text("N/A: waiting for snapshot; p cycles observed/cohorts/overview");
		return;
	}
	const struct poll_summary *summary = &snapshot->polling;
	uint64_t now = monotonic_ns();
	page5_warnings(snapshot);
	active_live_frame = &body;
	live_text("Retained source IP observations: no device counts.");
	page5_count_pair("Tracked mode3 sources", summary->client_sources, "Observations", summary->observations);
	page5_count_pair("Accepted intervals", snapshot->intervals, NULL, 0);
	if (population_poll_view == 1) {
		char ranges[5][40];
		static const unsigned int percent[] = {50, 75, 90, 95, 99};
		for (int i = 0; i < 5; i++) {
			int bin = poll_quantile(snapshot->hist, snapshot->intervals, percent[i]);
			strlcpy(ranges[i], bin < 0 ? "N/A" : poll_ranges[bin], sizeof(ranges[i]));
		}
		char mean[64], cells[11][8][64];
		ui_format_duration(mean, sizeof(mean), snapshot->intervals ?
		    snapshot->interval_sum / (double)snapshot->intervals : 0.0, UI_TIME_S, snapshot->intervals != 0);
		page1_pair("Packet-weighted P50", ranges[0], "P90", ranges[2]);
		page1_pair("Observed packet mean", mean, NULL, NULL);
		live_text("Accepted interval ranges, not invented medians; overflow <=24h.");
		static const char *const headers[] = {"Accepted interval range", "Count", "Accepted%"};
		for (int i = 0; i < HIST_BINS; i++) {
			strlcpy(cells[i][0], poll_ranges[i], sizeof(cells[i][0]));
			ui_format_count(cells[i][1], 64, snapshot->hist[i]);
			ui_format_percent(cells[i][2], 64, snapshot->intervals ?
			    100.0 * (double)snapshot->hist[i] / (double)snapshot->intervals : 0.0, snapshot->intervals != 0);
		}
		page5_table(headers, cells, HIST_BINS, 3, 6);
		page1_pair("P75", ranges[1], "P95", ranges[3]); page1_pair("P99", ranges[4], NULL, NULL);
	} else {
		double inference_age = summary->inferred_asof_ns && now >= summary->inferred_asof_ns ?
		    (double)(now - summary->inferred_asof_ns) / 1000000000.0 : 0.0;
		char inference[64], cells[POLL_COHORTS][8][64];
		ui_format_duration(inference, sizeof(inference), inference_age, UI_TIME_S, summary->inferred_asof_ns != 0);
		char analyzed[32]; ui_format_count(analyzed, sizeof(analyzed), summary->analyzed_sources);
		page1_pair("Analyzed sources", analyzed, "Latest copy age", inference);
		live_text("Source-weighted: one median-bucket vote/eligible source; >=4 intervals.");
		live_text("Cohort Mean N/A: source-weighted mean is not retained.");
		for (int c = 0; c < POLL_COHORTS; c++) {
			uint64_t sources = 0;
			for (int i = 0; i < POLL_BINS; i++) sources += summary->votes[c][i];
			int median = poll_quantile(summary->votes[c], sources, 50);
			int p90 = poll_quantile(summary->votes[c], sources, 90);
			strlcpy(cells[c][0], poll_cohort_labels[c], 64); ui_format_count(cells[c][1], 64, sources);
			ui_format_count(cells[c][2], 64, summary->low_confidence[c]);
			strlcpy(cells[c][3], "N/A", 64);
			strlcpy(cells[c][4], median < 0 ? "N/A" : poll_ranges[median], 64);
			strlcpy(cells[c][5], p90 < 0 ? "N/A" : poll_ranges[p90], 64);
			int leader = -1;
			for (int i = 0; i < POLL_COMMON; i++)
				if (summary->common[c][i] && (leader < 0 || summary->common[c][i] > summary->common[c][leader])) leader = i;
			if (population_detail_visible) {
				page1_pair("Cohort", poll_cohort_labels[c], NULL, NULL);
				if (leader < 0) page5_count_pair("Common: none; unmatched", summary->common[c][POLL_COMMON], NULL, 0);
				else {
					char label[64]; snprintf(label, sizeof(label), "Nominal %us (+/-10%%)", poll_nominal[leader]);
					page5_count_pair(label, summary->common[c][leader], "Unmatched", summary->common[c][POLL_COMMON]);
				}
			}
		}
		static const char *const headers[] = {"Cohort", "Eligible", "Low", "Mean", "P50 range", "P90 range"};
		page5_table(headers, cells, POLL_COHORTS, 6, 6);
		int bin = poll_quantile(snapshot->hist, snapshot->intervals, 50);
		page1_pair("Packet-weighted comparison P50", bin < 0 ? "N/A" : poll_ranges[bin], NULL, NULL);
		live_text("Common 16..2048s matching approximate, not a protocol fingerprint.");
	}
	if (population_detail_visible) { page5_poll_metadata(snapshot); page5_methods(); }
	page5_window(parent, &body);
}

static void
render_live_model_page(const struct analysis_result *snapshot)
{
	struct live_frame *parent = active_live_frame, body = {0};
	live_page_begin("EXPERIMENTAL ASSOCIATIONS");
	if (snapshot == NULL) {
		live_text("N/A: waiting for immutable qualified-cohort snapshot");
		live_text("Confidence: not quantified; physical devices not identifiable.");
		return;
	}
	uint64_t now = monotonic_ns();
	struct association_result model = association_evaluate(&snapshot->polling,
	    snapshot->start_ns, snapshot->asof_ns, now, snapshot->source_tracking_alloc_failures);
	if (model.status != ASSOCIATION_READY) {
		live_frame_printf("N/A: %s\n", association_reasons[model.status]);
	}
	active_live_frame = &body;
	page5_model(snapshot, &model);
	page5_window(parent, &body);
}

static void
render_live_population_page(const struct analysis_result *snapshot)
{
	if (population_model_view) { render_live_model_page(snapshot); return; }
	if (population_poll_view) { render_live_polling_page(snapshot); return; }
	struct live_frame *parent = active_live_frame, body = {0};
	live_page_begin(population_bucket_view ? "MEASURED REQUEST/LIFETIME BUCKETS" : "SOURCE POPULATION");
	if (snapshot == NULL || snapshot->start_ns == 0) {
		live_text("N/A: awaiting a post-start immutable snapshot; b toggles buckets");
		return;
	}
	uint64_t tick = snapshot->asof_ns / 1000000000ULL;
	uint64_t start_tick = snapshot->start_ns / 1000000000ULL;
	uint64_t age = tick >= start_tick ? tick - start_tick : 0;
	double elapsed = (double)(snapshot->asof_ns - snapshot->start_ns) / 1000000000.0;
	page5_warnings(snapshot);
	active_live_frame = &body;
	if (population_bucket_view) {
		uint64_t eligible = 0, requests = 0;
		for (int i = 0; i < OBS_REQUEST_BUCKETS; i++) {
			eligible += snapshot->request_buckets[i];
			requests += snapshot->bucket_requests[i];
		}
		page5_buckets(snapshot, eligible, requests, age);
	} else {
		uint64_t full_start = snapshot->start_ns / 1000000000ULL +
		    (snapshot->start_ns % 1000000000ULL != 0);
		uint64_t coverage = tick >= full_start ? tick - full_start : 0;
		char activity[OBS_WINDOWS][8][64], shares[6][64];
		for (int i = 0; i < OBS_WINDOWS; i++) {
			uint64_t union_count = snapshot->active_windows[i] + snapshot->departed_windows[i];
			uint64_t returning = snapshot->active_windows[i] >= snapshot->new_windows[i] ?
			    snapshot->active_windows[i] - snapshot->new_windows[i] : 0;
			snprintf(activity[i][0], 64, "%um", obs_windows[i] / 60);
			if (age < (uint64_t)obs_windows[i] * 2) strlcpy(activity[i][5], "N/A(young)", 64);
			else if (union_count == 0) strlcpy(activity[i][5], "N/A(empty)", 64);
			else ui_format_percent(activity[i][5], 64,
			    100.0 * (double)(snapshot->new_windows[i] + snapshot->departed_windows[i]) / (double)union_count, 1);
			if (age < obs_windows[i] && !population_detail_visible) {
				for (int c = 1; c < 5; c++) strlcpy(activity[i][c], "N/A(young)", 64);
			} else {
				ui_format_count(activity[i][1], 64, snapshot->active_windows[i]);
				ui_format_count(activity[i][2], 64, snapshot->new_windows[i]);
				ui_format_count(activity[i][3], 64, returning);
				ui_format_count(activity[i][4], 64, snapshot->departed_windows[i]);
			}
		}
		for (size_t k = 0; k < 6; k++) {
			if ((snapshot->source_concentration_mask & (1U << k)) != 0 && snapshot->requests != 0)
				ui_format_percent(shares[k], sizeof(shares[k]),
				    100.0 * (double)snapshot->source_concentration[k] / (double)snapshot->requests, 1);
			else strlcpy(shares[k], "N/A", sizeof(shares[k]));
		}
		page5_primary(snapshot, activity, shares);
		if (population_detail_visible) {
			live_text(""); live_text("RAW RATE WINDOWS (completed seconds; unchanged eligibility)");
			for (int lane = 0; lane < 2; lane++) {
				const struct obs_rate_view *rate = &snapshot->rates[lane];
				char rates[3][64], count[64], seconds[64], label[64];
				for (int i = 0; i < 3; i++) {
					if (coverage < obs_windows[i]) strlcpy(rates[i], "N/A(young)", sizeof(rates[i]));
					else ui_format_rate(rates[i], sizeof(rates[i]), (double)rate->counts[i] / obs_windows[i], 1);
					snprintf(label, sizeof(label), "%s counts %um", lane ? "Data" : "Mode3", obs_windows[i] / 60);
					ui_format_count(count, sizeof(count), rate->counts[i]); page1_pair(label, count, "Rate", rates[i]);
				}
				ui_format_rate(count, sizeof(count), elapsed > 0.0 ? (double)rate->total / elapsed : 0.0, elapsed > 0.0);
				page1_pair(lane ? "Data session rate" : "Mode3 session rate", count, NULL, NULL);
				if (rate->peak_minute) {
					page5_count_pair(lane ? "Data peak1m" : "Mode3 peak1m", rate->peak_minute, NULL, 0);
					ui_format_rate(count, sizeof(count), (double)rate->peak_minute / 60.0, 1);
					ui_format_duration(seconds, sizeof(seconds),
					    (double)rate->peak_tick - (double)snapshot->start_ns / 1000000000.0, UI_TIME_S, 1);
					page1_pair("Peak rate", count, "end+", seconds);
					if (rate->peak_tick < full_start + 60) live_text("[partial-start] peak includes the partial starting minute.");
				} else live_text(lane ? "Data peak1m=0; time=N/A" : "Mode3 peak1m=0; time=N/A");
			}
			page5_methods();
		}
	}
	page5_window(parent, &body);
}

static void
render_live_rates_page(const struct analysis_result *snapshot)
{
	struct live_frame *parent = active_live_frame, body = {0};
	char number[64], value[64], when[64], label[64];
	live_page_begin("Traffic rates and source activity");
	if (snapshot == NULL || snapshot->start_ns == 0) {
		live_text("N/A: awaiting capture snapshot");
		return;
	}
	active_live_frame = &body;
	live_text("Mode3 request rates; completed 1s ticks; sources are not devices.");
	double elapsed = snapshot->asof_ns >= snapshot->start_ns ?
	    (double)(snapshot->asof_ns - snapshot->start_ns) / 1000000000.0 : 0.0;
	uint64_t coverage = snapshot->asof_ns / 1000000000ULL >=
	    (snapshot->start_ns + 999999999ULL) / 1000000000ULL ?
	    snapshot->asof_ns / 1000000000ULL -
	    (snapshot->start_ns + 999999999ULL) / 1000000000ULL : 0;
	const struct obs_rate_view *rate = &snapshot->rates[0];
	if (coverage >= 1) {
		ui_format_count(number, sizeof(number), rate->current_count);
		snprintf(value, sizeof(value), "%s/s", number);
		page1_pair("Current (completed 1s)", value, NULL, NULL);
	} else live_text("Current N/A (young session)");
	for (int i = 0; i < 3; i++) {
		ui_format_count(number, sizeof(number), obs_windows[i] / 60);
		snprintf(label, sizeof(label), "%sm average", number);
		if (coverage >= obs_windows[i]) {
			ui_format_rate(value, sizeof(value), (double)rate->counts[i] / obs_windows[i], 1);
			page1_pair(label, value, NULL, NULL);
		} else page1_pair(label, "N/A (young session)", NULL, NULL);
	}
	if (elapsed > 0.0) {
		ui_format_rate(value, sizeof(value), (double)rate->total / elapsed, 1);
		page1_pair("Session average", value, NULL, NULL);
	} else live_text("Session average N/A (young session)");
	if (coverage >= 60 && rate->peak_tick * 1000000000ULL >= snapshot->start_ns + 60000000000ULL) {
		ui_format_rate(value, sizeof(value), (double)rate->peak_minute / 60.0, 1);
		ui_format_duration(when, sizeof(when),
		    (double)rate->peak_tick - (double)snapshot->start_ns / 1000000000.0, UI_TIME_S, 1);
		page1_pair("Peak 1m", value, "at +", when);
	} else live_text("Peak 1m N/A (no full minute)");
	live_text("");
	ui_format_count(number, sizeof(number), snapshot->source_total);
	page1_pair("Session retained sources", number, NULL, NULL);
	{
		static const char *const headers[] = {"Window", "Active", "New", "Returning"};
		static const int widths[] = {8, 12, 12, 12};
		const char *header_values[] = {headers[0], headers[1], headers[2], headers[3]};
		char line[256];
		page1_table_row(line, sizeof(line), header_values, widths, 4, 0); live_text(line);
	}
	for (int i = 0; i < OBS_WINDOWS; i++) {
		ui_format_count(number, sizeof(number), obs_windows[i] / 60);
		snprintf(label, sizeof(label), "%sm", number);
		if (elapsed < obs_windows[i]) {
			const char *values[] = {label, "N/A", "N/A", "N/A"};
			char line[256];
			static const int widths[] = {8, 12, 12, 12};
			page1_table_row(line, sizeof(line), values, widths, 4, 0); live_text(line);
			continue;
		}
		uint64_t active = snapshot->active_windows[i], fresh = snapshot->new_windows[i];
		char active_text[32], fresh_text[32], returning[32], line[256];
		ui_format_count(active_text, sizeof(active_text), active);
		ui_format_count(fresh_text, sizeof(fresh_text), fresh);
		ui_format_count(returning, sizeof(returning), active >= fresh ? active - fresh : 0);
		const char *values[] = {label, active_text, fresh_text, returning};
		static const int widths[] = {8, 12, 12, 12};
		page1_table_row(line, sizeof(line), values, widths, 4, 14); live_text(line);
	}
	if (elapsed >= 60) {
		ui_format_count(number, sizeof(number), snapshot->new_windows[0]);
		page1_pair("New sources/minute (trailing 1m)", number, NULL, NULL);
	} else live_text("New sources/minute: N/A (young session)");
	page1_window(parent, &body);
}

static void
print_live_countries(void)
{
	struct live_frame frame = {0};
	struct phase4_stats current_phase4;
	uint64_t current_asof_ns;
	struct mem_country live_countries[NCOUNTRY];
	struct obs_country country_stats[NCOUNTRY];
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
	int width, height;
	/* Capture one short-lived live snapshot; never format while state_lock is held. */
	pthread_mutex_lock(&state_lock);
	current_asof_ns = monotonic_ns();
	phase4_copy_locked(&current_phase4);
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
	memcpy(country_stats, live_country_stats, sizeof(country_stats));
	pthread_mutex_unlock(&state_lock);

	/* Hold an immutable snapshot reference; rendering does not hold analysis_lock. */
	snapshot = analysis_result_acquire();
	if (snapshot != NULL) {
		total = snapshot->requests;
		live_v4 = snapshot->live_v4;
		live_v6 = snapshot->live_v6;
		live_unknown_count = snapshot->live_unknown;
		live_source_total = snapshot->source_total;
		live_source_failures = snapshot->source_tracking_alloc_failures;
		live_asn_unknown = snapshot->asn_unknown;
		live_asn_failures = snapshot->asn_tracking_alloc_failures;
		live_asn_malformed = snapshot->asn_malformed_rows;
		live_asn_unrouted = snapshot->asn_unrouted_rows;
		memcpy(live_countries, snapshot->countries, sizeof(live_countries));
		memcpy(country_stats, snapshot->country_stats, sizeof(country_stats));
	}
	active_live_frame = &frame;
	if (resize_requested || !terminal_size_initialized)
		update_terminal_size();

	if (live_help_visible) { live_help_page(); goto frame_done; }
	if (live_page == 2) { render_live_asn_page(snapshot); goto frame_done; }
	if (live_page == 3) {
		render_live_ntp_page(snapshot != NULL ? &snapshot->phase4 : &current_phase4,
		    snapshot != NULL ? snapshot->asof_ns : current_asof_ns,
		    snapshot != NULL ? snapshot->start_ns : capture_start_ns);
		goto frame_done;
	}
	if (live_page == 4) { render_live_health_page(); goto frame_done; }
	if (live_page == 5) { render_live_population_page(snapshot); goto frame_done; }
	if (live_page == 1 && traffic_rates_view && traffic_detail_view == 0) { render_live_rates_page(snapshot); goto frame_done; }
	if (live_page == 1 && country_view != 0 && traffic_detail_view == 0) { render_country_alternate(snapshot); goto frame_done; }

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
		rows[nrows].sources = country_stats[i].sources;
		rows[nrows].requests_mode3 = country_stats[i].requests_mode3;
		nrows++;
	}

        for (int i = 0; i < nrows; i++)
                rows[i].pct = ((double)rows[i].count * 100.0) /
                    (double)total;

        qsort(rows, (size_t)nrows, sizeof(rows[0]), cmp_row_desc);

	double elapsed = snapshot != NULL && snapshot->start_ns != 0 ?
	    (double)(snapshot->asof_ns - snapshot->start_ns) / 1000000000.0 : capture_uptime();
	refresh_live_top_cache(snapshot, now, height - 5);
	sources = snapshot != NULL ? snapshot->sources : NULL;
	nsources = snapshot != NULL ? (int)snapshot->source_count : 0;
	const uint64_t diagnostics[] = {live_v4, live_v6, live_unknown_count,
	    live_source_total, live_source_failures, live_asn_unknown, live_asn_failures,
	    live_asn_malformed, live_asn_unrouted};
	render_page1_primary(snapshot, rows, nrows, sources, nsources, total,
	    snapshot != NULL ? snapshot->mode3_requests : ntp_requests, elapsed,
	    capture_schedule.instant_qps, wide, diagnostics);
frame_done:
	live_frame_finish(&frame);
	active_live_frame = NULL;
	analysis_result_release((struct analysis_result *)snapshot);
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
		rows[i].pct = *total ? (100.0 * (double)rows[i].count / (double)*total) : 0.0;

	qsort(rows, (size_t)*nrows, sizeof(rows[0]), cmp_row_desc);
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
	if (db_open_readonly() == -1)
		return 1;
	if (apply_sandbox(0, 0) == -1) {
		db_close();
		return 1;
	}
	if (query_rows(hours, rows, &n, &total) == -1) {
		db_close();
		return 1;
	}

	printf("NTP PACKET ORIGINS - LAST %dh\n\n", hours);
	printf("%-4s %-8s %16s %10s\n", "Rank", "Country", "Packets", "Share");
	printf("%-4s %-8s %16s %10s\n", "----", "--------", "----------------", "----------");

	if (limit > n) limit = n;
	for (int i = 0; i < limit; i++)
		printf("%-4d %-8s %16llu %9.2f%%\n", i + 1,
		    rows[i].country, (unsigned long long)rows[i].count,
		    rows[i].pct);

	printf("\nTotal packets: %llu (legacy rows untyped)\n", (unsigned long long)total);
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

        if (db_open_readonly() == -1)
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
	                    (sqlite3_int64)(now - (uint64_t)periods[j] * 60)) != SQLITE_OK ||
                    sqlite3_bind_int64(q, 2,
                    (sqlite3_int64)now) != SQLITE_OK) {
				fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
				sqlite3_finalize(q);
				db_close();
				return 1;
			}

                int step_rc = sqlite3_step(q);
                if (step_rc == SQLITE_ROW)
                        coverage[j] =
                            (uint64_t)sqlite3_column_int64(q, 0);

                sqlite3_finalize(q);
				if (step_rc != SQLITE_ROW && step_rc != SQLITE_DONE) {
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
	                            (sqlite3_int64)(now - (uint64_t)periods[j] * 60)) != SQLITE_OK ||
                            sqlite3_bind_int64(q, 3,
                            (sqlite3_int64)now) != SQLITE_OK) {
						fprintf(stderr, "ntpgeo: sqlite: %s\n", sqlite3_errmsg(db));
						sqlite3_finalize(q);
						db_close();
						return 1;
					}

                        int report_rc = db_report_step(q);
                        if (report_rc == SQLITE_ROW)
                                countries[i].values[j] =
                                    (uint64_t)
                                    sqlite3_column_int64(q, 0);

                        sqlite3_finalize(q);
						if (report_rc < 0) {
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
	                    (sqlite3_int64)(now - (uint64_t)periods[j] * 60));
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
	                                    (now - (uint64_t)periods[j] * 60));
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
	cc[0] = (char)toupper((unsigned char)code[0]);
	cc[1] = (char)toupper((unsigned char)code[1]);
	cc[2] = '\0';

	if (db_open_readonly() == -1)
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

if (db_open_readonly() == -1)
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

printf("Total packets (legacy rows untyped): %llu\n",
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

int stats_rc = sqlite3_step(st);
if (stats_rc == SQLITE_ROW) {
bucket_count =
    (uint64_t)sqlite3_column_int64(st, 0);
count =
    (uint64_t)sqlite3_column_int64(st, 1);
}

sqlite3_finalize(st);
if (stats_rc != SQLITE_ROW && stats_rc != SQLITE_DONE) {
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

	if (db_open_readonly() == -1)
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

static int historical_query(unsigned int, const char *, int, int, struct historical_result *);

static int
source_hist_decode(const char *text, uint64_t hist[HIST_BINS])
{
	if(!text) return -1;
	const char *p=text;
	for(int i=0;i<HIST_BINS;i++) {
		if(*p<'0'||*p>'9') return -1;
		errno=0; char *end; unsigned long long value=strtoull(p,&end,10);
		if(errno==ERANGE || value>INT64_MAX || end==p || (i<HIST_BINS-1?*end!=',':*end!='\0')) return -1;
		hist[i]=(uint64_t)value; p=end+(i<HIST_BINS-1);
	}
	return 0;
}

static int
source_history_prepare(uint64_t start, uint64_t end, const char *country, int asn, int family,
    const char *session, struct source_history_result *result)
{
	memset(result,0,sizeof(*result));
	char sql[4096]; sqlite3_stmt *st=NULL;
	/* Every section reads exactly this selected data; the TEMP store is memory. */
	snprintf(sql,sizeof(sql),"CREATE TEMP TABLE source_window AS SELECT * FROM capture_source WHERE minute>=? AND minute<?%s%s%s%s",
	    country[0]?" AND country=?":"",asn>=0?" AND asn=?":"",family?" AND family=?":"",session[0]?" AND session_id=?":"");
	if(sqlite3_prepare_v2(db,sql,-1,&st,NULL)!=SQLITE_OK) return -1;
	int b=1; sqlite3_bind_int64(st,b++,(sqlite3_int64)start); sqlite3_bind_int64(st,b++,(sqlite3_int64)end);
	if(country[0]) sqlite3_bind_text(st,b++,country,-1,SQLITE_STATIC);
	if(asn>=0) sqlite3_bind_int(st,b++,asn);
	if(family) sqlite3_bind_int(st,b++,family);
	if(session[0]) sqlite3_bind_text(st,b++,session,-1,SQLITE_STATIC);
	int rc=sqlite3_step(st); sqlite3_finalize(st); if(rc!=SQLITE_DONE) return -1;
	if(db_exec("CREATE TEMP TABLE source_population AS SELECT session_id,family,source,MAX(country) country,MAX(asn) asn,"
	    "SUM(packets) packets,SUM(client_requests) requests,MIN(first_seen) first_seen,MAX(last_seen) last_seen,"
	    "MIN(CASE WHEN client_requests>0 THEN client_first END) client_first,MAX(CASE WHEN client_requests>0 THEN client_last END) client_last,"
	    "0 intervals,0.0 interval_sum,0 mask,0 flags,0 h0,0 h1,0 h2,0 h3,0 h4,0 h5,0 h6,0 h7,0 h8,0 h9,0 h10 "
	    "FROM source_window GROUP BY session_id,family,source;") ==-1) return -1;
	if(db_exec("CREATE UNIQUE INDEX temp.source_population_key ON source_population(session_id,family,source);")==-1) return -1;
	sqlite3_stmt *update=NULL;
	if(sqlite3_prepare_v2(db,"UPDATE source_population SET intervals=intervals+?,interval_sum=interval_sum+?,mask=mask|?,flags=flags|?,"
	    "h0=h0+?,h1=h1+?,h2=h2+?,h3=h3+?,h4=h4+?,h5=h5+?,h6=h6+?,h7=h7+?,h8=h8+?,h9=h9+?,h10=h10+? "
	    "WHERE session_id=? AND family=? AND source=?",-1,&update,NULL)!=SQLITE_OK) return -1;
	if(sqlite3_prepare_v2(db,"SELECT session_id,family,source,interval_format,interval_count,interval_sum,interval_hist,"
	    "version_mask,poll_flags,client_requests,client_first,client_last,first_interval_prev,first_interval FROM source_window",
	    -1,&st,NULL)!=SQLITE_OK) { sqlite3_finalize(update); return -1; }
	while((rc=sqlite3_step(st))==SQLITE_ROW) {
		uint64_t hist[HIST_BINS]={0}, count=(uint64_t)sqlite3_column_int64(st,4);
		double sum=sqlite3_column_double(st,5);
		int incompatible=sqlite3_column_int(st,3)!=POLL_FORMAT_VERSION || source_hist_decode((const char *)sqlite3_column_text(st,6),hist)==-1;
		uint64_t tally=0; for(int i=0;i<HIST_BINS;i++) { if(hist[i]>UINT64_MAX-tally) incompatible=1; tally+=hist[i]; }
		uint64_t requests=(uint64_t)sqlite3_column_int64(st,9);
		if(tally!=count || sqlite3_column_int64(st,4)<0 || sqlite3_column_int64(st,9)<0 || count>requests ||
		    !(sum>=0 && sum<=(double)count*POLL_MAX_SECONDS)) incompatible=1;
		if(incompatible) { result->incompatible_rows++; memset(hist,0,sizeof(hist)); count=0; sum=0; }
		else if(requests && !(sqlite3_column_double(st,10)>=(double)(start*60) &&
		    sqlite3_column_double(st,11)>=sqlite3_column_double(st,10) && sqlite3_column_double(st,11)<(double)(end*60))) {
			/* Arrival-bucket time and packet timestamp may disagree. No raw timeline:
			 * conservatively omit this row rather than invent boundary attribution. */
			result->ambiguous_rows++; memset(hist,0,sizeof(hist)); count=0; sum=0;
		} else if(count && sqlite3_column_double(st,12)<(double)(start*60)) {
			double interval=sqlite3_column_double(st,13); int bin=poll_bin(interval);
			if(!(interval>0 && interval<=POLL_MAX_SECONDS) || hist[bin]==0 || interval>sum) {
				result->ambiguous_rows++; memset(hist,0,sizeof(hist)); count=0; sum=0;
			}
			else { hist[bin]--; count--; sum-=interval; result->boundary_excluded++; }
		}
		sqlite3_reset(update); sqlite3_clear_bindings(update); b=1;
		sqlite3_bind_int64(update,b++,(sqlite3_int64)count); sqlite3_bind_double(update,b++,sum);
		sqlite3_bind_int(update,b++,sqlite3_column_int(st,7)); sqlite3_bind_int(update,b++,sqlite3_column_int(st,8));
		for(int i=0;i<HIST_BINS;i++) sqlite3_bind_int64(update,b++,(sqlite3_int64)hist[i]);
		sqlite3_bind_text(update,b++,(const char *)sqlite3_column_text(st,0),-1,SQLITE_TRANSIENT);
		sqlite3_bind_int(update,b++,sqlite3_column_int(st,1));
		sqlite3_bind_blob(update,b++,sqlite3_column_blob(st,2),sqlite3_column_bytes(st,2),SQLITE_TRANSIENT);
		if(sqlite3_step(update)!=SQLITE_DONE) { sqlite3_finalize(st); sqlite3_finalize(update); return -1; }
		result->intervals+=count; result->interval_sum+=sum;
		for(int i=0;i<HIST_BINS;i++) result->hist[i]+=hist[i];
	}
	sqlite3_finalize(st); sqlite3_finalize(update); if(rc!=SQLITE_DONE) return -1;
	if(sqlite3_prepare_v2(db,"SELECT (SELECT COUNT(*) FROM (SELECT family,source FROM source_population GROUP BY family,source)),"
	    "COUNT(*),COUNT(DISTINCT session_id),COALESCE(SUM(packets),0),COALESCE(SUM(requests),0) FROM source_population",-1,&st,NULL)!=SQLITE_OK) return -1;
	rc=sqlite3_step(st); if(rc!=SQLITE_ROW) { sqlite3_finalize(st); return -1; }
	result->sources=(uint64_t)sqlite3_column_int64(st,0); result->associations=(uint64_t)sqlite3_column_int64(st,1);
	result->runs=(uint64_t)sqlite3_column_int64(st,2); result->packets=(uint64_t)sqlite3_column_int64(st,3); result->requests=(uint64_t)sqlite3_column_int64(st,4);
	sqlite3_finalize(st);
	snprintf(sql,sizeof(sql),"SELECT COUNT(*) FROM source_population p WHERE EXISTS(SELECT 1 FROM capture_source old "
	    "WHERE old.session_id=p.session_id AND old.family=p.family AND old.source=p.source AND old.minute<?%s%s%s)",
	    country[0]?" AND old.country=?":"",asn>=0?" AND old.asn=?":"",family?" AND old.family=?":"");
	if(sqlite3_prepare_v2(db,sql,-1,&st,NULL)!=SQLITE_OK) return -1;
	b=1; sqlite3_bind_int64(st,b++,(sqlite3_int64)start);
	if(country[0]) sqlite3_bind_text(st,b++,country,-1,SQLITE_STATIC);
	if(asn>=0) sqlite3_bind_int(st,b++,asn);
	if(family) sqlite3_bind_int(st,b++,family);
	rc=sqlite3_step(st); if(rc==SQLITE_ROW) result->preexisting=(uint64_t)sqlite3_column_int64(st,0);
	sqlite3_finalize(st); if(rc!=SQLITE_ROW) return -1;
	result->new_sources=result->associations-result->preexisting;
	if(sqlite3_prepare_v2(db,"SELECT requests,client_first,client_last,intervals,flags,h0,h1,h2,h3,h4,h5,h6,h7,h8,h9,h10 FROM source_population",-1,&st,NULL)!=SQLITE_OK) return -1;
	while((rc=sqlite3_step(st))==SQLITE_ROW) {
		struct poll_input input={0}; input.requests=(uint64_t)sqlite3_column_int64(st,0); input.count=(uint64_t)sqlite3_column_int64(st,3);
		double first=sqlite3_column_double(st,1),last=sqlite3_column_double(st,2);
		if(first<0 || last<first) { result->ambiguous_rows++; continue; }
		input.first_tick=(uint64_t)first; input.last_tick=(uint64_t)last; input.flags=(unsigned char)sqlite3_column_int(st,4);
		for(int i=0;i<HIST_BINS;i++) input.hist[i]=(uint64_t)sqlite3_column_int64(st,5+i);
		/* Historical per-bin sums are not stored: only vote on the quantile bin,
		 * never invent common-poll means/fingerprints from an arbitrary midpoint. */
		struct poll_vote vote=poll_infer(&input);
		for(int c=0;c<POLL_COHORTS;c++) if(vote.mask&(1U<<c)) {
			result->cohorts.votes[c][(int)vote.bin]++; result->cohorts.requests[c]+=input.requests; result->cohorts.intervals[c]+=input.count;
			if(input.flags) result->cohorts.low_confidence[c]++;
		}
	}
	sqlite3_finalize(st); return rc==SQLITE_DONE?0:-1;
}

static int
source_window_covered(uint64_t start, uint64_t end, const char *session)
{
	sqlite3_stmt *st=NULL;
	const char *sql=session[0]?
	    "SELECT COUNT(*) FROM capture_minute m JOIN capture_session s USING(session_id) WHERE minute>=? AND minute<? AND session_id=? "
	    "AND complete=1 AND errors=0 AND source_format=1 AND source_coverage=1 AND m.metric_format=1 AND m.interval_format=1 AND s.session_format=1 AND s.metric_format=1 AND s.interval_format=1":
	    "SELECT COUNT(*) FROM (SELECT minute FROM capture_minute m JOIN capture_session s USING(session_id) WHERE minute>=? AND minute<? GROUP BY minute "
	    "HAVING COUNT(*)=1 AND MIN(complete)=1 AND MAX(errors)=0 AND MIN(source_format)=1 AND MIN(source_coverage)=1 AND MIN(m.metric_format)=1 AND MAX(m.metric_format)=1 "
	    "AND MIN(m.interval_format)=1 AND MAX(m.interval_format)=1 AND MIN(s.session_format)=1 AND MAX(s.session_format)=1 AND MIN(s.metric_format)=1 AND MAX(s.metric_format)=1 "
	    "AND MIN(s.interval_format)=1 AND MAX(s.interval_format)=1)";
	if(sqlite3_prepare_v2(db,sql,-1,&st,NULL)!=SQLITE_OK) return -1;
	sqlite3_bind_int64(st,1,(sqlite3_int64)start); sqlite3_bind_int64(st,2,(sqlite3_int64)end);
	if(session[0]) sqlite3_bind_text(st,3,session,-1,SQLITE_STATIC);
	int rc=sqlite3_step(st); uint64_t count=rc==SQLITE_ROW?(uint64_t)sqlite3_column_int64(st,0):0;
	sqlite3_finalize(st); return rc==SQLITE_ROW?(count==end-start):-1;
}

static int
report_source_population(int hours)
{
	sqlite3_stmt *st=NULL; uint64_t newest=0;
	if(sqlite3_prepare_v2(db,"SELECT MAX(minute) FROM capture_minute",-1,&st,NULL)!=SQLITE_OK) return 1;
	int rc=sqlite3_step(st); if(rc==SQLITE_ROW && sqlite3_column_type(st,0)!=SQLITE_NULL) newest=(uint64_t)sqlite3_column_int64(st,0);
	sqlite3_finalize(st); if(rc!=SQLITE_ROW) return 1;
	if(!newest) { printf("SOURCE POPULATION: N/A (no new session summary)\n"); return 0; }
	uint64_t end=newest+1,start=end>(uint64_t)hours*60?end-(uint64_t)hours*60:0;
	struct source_history_result result;
	if(source_history_prepare(start,end,population_country,population_asn,population_family,population_session,&result)==-1) return 1;
	int coverage=source_window_covered(start,end,population_session); if(coverage<0) return 1;
	printf("SOURCE POPULATION: selected UTC half-open [%llu,%llu), run=%s\n",(unsigned long long)start,(unsigned long long)end,population_session[0]?population_session:"all");
	printf("Observed address uniques=%llu run-specific associations=%llu runs=%llu data packets=%llu mode3 requests=%llu\n",
	    (unsigned long long)result.sources,(unsigned long long)result.associations,(unsigned long long)result.runs,
	    (unsigned long long)result.packets,(unsigned long long)result.requests);
	printf("Observation: packets %llu, sources %llu (address identities; associations remain run-specific)\n",
	    (unsigned long long)result.packets,(unsigned long long)result.sources);
	uint64_t top10=0,top100=0,top1000=0;
	if(sqlite3_prepare_v2(db,"SELECT SUM(packets) packets FROM source_population GROUP BY family,source ORDER BY packets DESC LIMIT 1000",-1,&st,NULL)!=SQLITE_OK) return 1;
	size_t rank=0;
	while((rc=sqlite3_step(st))==SQLITE_ROW) { uint64_t packets=(uint64_t)sqlite3_column_int64(st,0); if(rank<10) top10+=packets; if(rank<100) top100+=packets; top1000+=packets; rank++; }
	sqlite3_finalize(st); if(rc!=SQLITE_DONE) return 1;
	printf("Exact selected-data address concentration: top10=%llu (%.2f%%) top100=%llu (%.2f%%) top1000=%llu (%.2f%%)\n",
	    (unsigned long long)top10,result.packets?100.0*(double)top10/(double)result.packets:0.0,
	    (unsigned long long)top100,result.packets?100.0*(double)top100/(double)result.packets:0.0,
	    (unsigned long long)top1000,result.packets?100.0*(double)top1000/(double)result.packets:0.0);
	printf("Source coverage: %s; addresses across runs are deduplicated, polling NEVER bridged across runs\n",coverage?"complete":"N/A incomplete/summary-only/overlap");
	printf("First appearance in selected retained data: new=%llu preexisting=%llu (not returning cohorts)\n",
	    (unsigned long long)result.new_sources,(unsigned long long)result.preexisting);
	printf("Request/source buckets (run-specific):\n");
	if(sqlite3_prepare_v2(db,"SELECT requests,COUNT(*),SUM(packets) FROM source_population GROUP BY requests",-1,&st,NULL)!=SQLITE_OK) return 1;
	uint64_t counts[OBS_REQUEST_BUCKETS]={0},packets[OBS_REQUEST_BUCKETS]={0},zero=0,zero_packets=0;
	while((rc=sqlite3_step(st))==SQLITE_ROW) {
		uint64_t requests=(uint64_t)sqlite3_column_int64(st,0),sources=(uint64_t)sqlite3_column_int64(st,1);
		if(!requests) { zero+=sources; zero_packets+=(uint64_t)sqlite3_column_int64(st,2); continue; }
		int bucket=obs_request_bucket(requests); counts[bucket]+=sources; packets[bucket]+=(uint64_t)sqlite3_column_int64(st,2);
	}
	sqlite3_finalize(st); if(rc!=SQLITE_DONE) return 1;
	for(int i=0;i<OBS_REQUEST_BUCKETS;i++) {
		char source_share[24]="N/A",data_share[24]="N/A";
		if(result.associations) snprintf(source_share,sizeof(source_share),"%.2f%%",100.0*(double)counts[i]/(double)result.associations);
		if(result.packets) snprintf(data_share,sizeof(data_share),"%.2f%%",100.0*(double)packets[i]/(double)result.packets);
		printf("  %s sources=%llu (%s) data packets=%llu (%s)\n",obs_request_labels[i],(unsigned long long)counts[i],source_share,(unsigned long long)packets[i],data_share);
	}
	printf("  zero-mode3 associations=%llu data packets=%llu (included in denominators)\n",(unsigned long long)zero,(unsigned long long)zero_packets);
	printf("Observed lifetime buckets (run-specific data; not survival):\n");
	uint64_t life[OBS_LIFETIME_BUCKETS]={0};
	if(sqlite3_prepare_v2(db,"SELECT MAX(0,last_seen-first_seen) FROM source_population",-1,&st,NULL)!=SQLITE_OK) return 1;
	while((rc=sqlite3_step(st))==SQLITE_ROW) life[obs_lifetime_bucket((uint64_t)sqlite3_column_double(st,0))]++;
	sqlite3_finalize(st); if(rc!=SQLITE_DONE) return 1;
	for(int i=0;i<OBS_LIFETIME_BUCKETS;i++) {
		uint64_t lower=obs_lifetime_min[i];
		if(life[i]==0 && (!coverage || (end-start)*60<lower))
			printf("  %s=N/A (incomplete or short observation)\n",obs_lifetime_labels[i]);
		else printf("  %s=%llu\n",obs_lifetime_labels[i],(unsigned long long)life[i]);
	}
	printf("Validated mode3 interval evidence: count=%llu boundary-excluded=%llu ambiguous-rows=%llu incompatible-rows=%llu\n",
	    (unsigned long long)result.intervals,(unsigned long long)result.boundary_excluded,(unsigned long long)result.ambiguous_rows,(unsigned long long)result.incompatible_rows);
	for(int i=0;i<HIST_BINS;i++) printf("  %s: %llu\n",poll_ranges[i],(unsigned long long)result.hist[i]);
	int median=poll_quantile(result.hist,result.intervals,50);
	printf("Packet-weighted P50=%s (accepted intervals, not source votes)\n",median<0?"N/A":poll_ranges[median]);
	for(int c=0;c<POLL_COHORTS;c++) {
		uint64_t sources=0; for(int i=0;i<HIST_BINS;i++) sources+=result.cohorts.votes[c][i];
		median=poll_quantile(result.cohorts.votes[c],sources,50);
		printf("Source-weighted %s: sources=%llu P50=%s (one vote/qualified run-source)\n",poll_cohort_labels[c],(unsigned long long)sources,median<0?"N/A":poll_ranges[median]);
	}
	if(!coverage || result.runs!=1 || result.incompatible_rows || result.ambiguous_rows)
		printf("Historical model: N/A (incomplete coverage/cross-session identity/format/boundary ambiguity)\n");
	else {
		uint64_t start_ns=start*60000000000ULL,end_ns=end*60000000000ULL;
		result.cohorts.observed_asof_ns=end_ns;
		struct association_result model=association_evaluate(&result.cohorts,start_ns,end_ns,end_ns,0);
		if(model.status!=ASSOCIATION_READY) printf("Historical model: N/A (%s)\n",association_reasons[model.status]);
		else {
			printf("EXPERIMENTAL same-window qualified QPS=%.3g; scenarios not confidence intervals\n",model.qps);
			for(int i=0;i<3;i++) if(model.scenarios[i].open_upper) printf("  scenario%d [%.2g,open)\n",i,model.scenarios[i].lower);
			else printf("  scenario%d [%.2g,%.2g)\n",i,model.scenarios[i].lower,model.scenarios[i].upper);
			printf("Assumes stationarity/churn/NAT; high-volume outliers distort QPS; no top1%% exclusion\n");
		}
	}
	printf("Physical devices not identifiable. Survival/ASN polling/churn: N/A (not retained cohorts).\n");
	return 0;
}

static int
report_population(int hours, int limit)
{
	(void)limit;
	sqlite3_stmt *st;
	uint64_t newest = 0, start, end, packets = 0, sources = 0;
	char sql[1024];
	if (!valid_hours(hours)) return 1;
	if (db_open_readonly() == -1) return 1;
	int schema;
	if(db_schema_version(&schema)==-1) { db_close(); return 1; }
	if(schema>=2) {
		if(sqlite3_prepare_v2(db,"SELECT EXISTS(SELECT 1 FROM capture_source) OR EXISTS(SELECT 1 FROM capture_minute WHERE source_format=1)",-1,&st,NULL)!=SQLITE_OK) { db_close(); return 1; }
		int rc=sqlite3_step(st);
		int found=rc==SQLITE_ROW && sqlite3_column_int(st,0); sqlite3_finalize(st);
		if(rc!=SQLITE_ROW) { db_close(); return 1; }
		if(population_session[0]) found=1;
		if(found) { int status=report_source_population(hours); db_close(); return status; }
	}
	if(population_session[0]) { printf("SOURCE POPULATION: N/A (selected run has no compatible source history)\n"); db_close(); return 0; }
	printf("Legacy fallback: new source history N/A; legacy rows are not new client evidence.\n");
	if (sqlite3_prepare_v2(db, "SELECT COALESCE(MAX(minute),0) FROM source_minute", -1, &st, NULL) != SQLITE_OK) { db_close(); return 1; }
	if (sqlite3_step(st) == SQLITE_ROW) newest = (uint64_t)sqlite3_column_int64(st, 0);
	sqlite3_finalize(st);
	if (!newest) { printf("SOURCE POPULATION - LAST %dh\n\nNo source-minute data available.\n", hours); db_close(); return 0; }
	end = newest + 1; start = end > (uint64_t)hours * 60 ? end - (uint64_t)hours * 60 : 0;
	/* Shadow only this connection's legacy table with a filtered memory snapshot:
	 * concentration, lifetime and hourly sections all use identical membership. */
	snprintf(sql,sizeof(sql),"CREATE TEMP TABLE pop_minute AS SELECT * FROM main.source_minute WHERE minute>=? AND minute<?%s%s%s",
	    population_country[0]?" AND country=?":"",population_asn>=0?" AND asn=?":"",population_family?" AND family=?":"");
	if(sqlite3_prepare_v2(db,sql,-1,&st,NULL)!=SQLITE_OK) { db_close(); return 1; }
	int filter_binding=1;
	sqlite3_bind_int64(st,filter_binding++,(sqlite3_int64)start); sqlite3_bind_int64(st,filter_binding++,(sqlite3_int64)end);
	if(population_country[0]) sqlite3_bind_text(st,filter_binding++,population_country,-1,SQLITE_STATIC);
	if(population_asn>=0) sqlite3_bind_int(st,filter_binding++,population_asn);
	if(population_family) sqlite3_bind_int(st,filter_binding++,population_family);
	int filter_rc=sqlite3_step(st); sqlite3_finalize(st);
	if(filter_rc!=SQLITE_DONE || db_exec("CREATE TEMP VIEW source_minute AS SELECT * FROM pop_minute")==-1) { db_close(); return 1; }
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
	printf("SOURCE POPULATION - LAST %dh\n", hours);
	printf("Observation: minutes %llu-%llu, packets %llu, sources %llu, average packet rate %.3f\n", (unsigned long long)start, (unsigned long long)(end - 1), (unsigned long long)packets, (unsigned long long)sources, (double)packets / (double)(hours * 3600));
	printf("Legacy database rows are untyped; not a mode-3 request count or proof of polling.\n");
	printf("Packets/source buckets (sources,%%; packets,%%):\n");
	if (sqlite3_prepare_v2(db, "SELECT SUM(CASE WHEN packets=1 THEN 1 ELSE 0 END),SUM(CASE WHEN packets=1 THEN packets ELSE 0 END),SUM(CASE WHEN packets BETWEEN 2 AND 5 THEN 1 ELSE 0 END),SUM(CASE WHEN packets BETWEEN 2 AND 5 THEN packets ELSE 0 END),SUM(CASE WHEN packets BETWEEN 6 AND 10 THEN 1 ELSE 0 END),SUM(CASE WHEN packets BETWEEN 6 AND 10 THEN packets ELSE 0 END),SUM(CASE WHEN packets BETWEEN 11 AND 30 THEN 1 ELSE 0 END),SUM(CASE WHEN packets BETWEEN 11 AND 30 THEN packets ELSE 0 END),SUM(CASE WHEN packets BETWEEN 31 AND 100 THEN 1 ELSE 0 END),SUM(CASE WHEN packets BETWEEN 31 AND 100 THEN packets ELSE 0 END),SUM(CASE WHEN packets BETWEEN 101 AND 1000 THEN 1 ELSE 0 END),SUM(CASE WHEN packets BETWEEN 101 AND 1000 THEN packets ELSE 0 END),SUM(CASE WHEN packets BETWEEN 1001 AND 10000 THEN 1 ELSE 0 END),SUM(CASE WHEN packets BETWEEN 1001 AND 10000 THEN packets ELSE 0 END),SUM(CASE WHEN packets BETWEEN 10001 AND 100000 THEN 1 ELSE 0 END),SUM(CASE WHEN packets BETWEEN 10001 AND 100000 THEN packets ELSE 0 END),SUM(CASE WHEN packets>100000 THEN 1 ELSE 0 END),SUM(CASE WHEN packets>100000 THEN packets ELSE 0 END) FROM pop_source", -1, &st, NULL) == SQLITE_OK) {
		if (sqlite3_step(st) == SQLITE_ROW) { static const char *names[] = {"1","2-5","6-10","11-30","31-100","101-1000","1001-10000","10001-100000",">100000"}; for (int i=0;i<9;i++) { uint64_t ns=(uint64_t)sqlite3_column_int64(st,i*2), np=(uint64_t)sqlite3_column_int64(st,i*2+1); printf("  %s: %" PRIu64 " (%.2f%%), %" PRIu64 " (%.2f%%)\n",names[i],ns,sources ? 100.0*(double)ns/(double)sources : 0.0,np,packets ? 100.0*(double)np/(double)packets : 0.0); } } sqlite3_finalize(st); }
	printf("Lifetime buckets:\n");
	if (sqlite3_prepare_v2(db, "SELECT SUM(CASE WHEN last_seen-first_seen<60 THEN 1 ELSE 0 END),SUM(CASE WHEN last_seen-first_seen>=60 AND last_seen-first_seen<300 THEN 1 ELSE 0 END),SUM(CASE WHEN last_seen-first_seen>=300 AND last_seen-first_seen<1800 THEN 1 ELSE 0 END),SUM(CASE WHEN last_seen-first_seen>=1800 AND last_seen-first_seen<3600 THEN 1 ELSE 0 END),SUM(CASE WHEN last_seen-first_seen>=3600 AND last_seen-first_seen<21600 THEN 1 ELSE 0 END),SUM(CASE WHEN last_seen-first_seen>=21600 AND last_seen-first_seen<43200 THEN 1 ELSE 0 END),SUM(CASE WHEN last_seen-first_seen>=43200 AND last_seen-first_seen<86400 THEN 1 ELSE 0 END),SUM(CASE WHEN first_seen<=? AND last_seen>=? THEN 1 ELSE 0 END) FROM pop_source", -1, &st, NULL) == SQLITE_OK) { sqlite3_bind_double(st,1,(double)start*60.0); sqlite3_bind_double(st,2,(double)(end*60-60)); if (sqlite3_step(st)==SQLITE_ROW) { static const char *names[]={"<1m","1-5m","5-30m","30-60m","1-6h","6-12h","12-24h","entire observation period"}; for(int i=0;i<8;i++) printf("  %s: %llu\n",names[i],(unsigned long long)sqlite3_column_int64(st,i)); } sqlite3_finalize(st); }
	printf("Historical polling: N/A (legacy/mixed formats; compatible session-keyed client rows not stored).\n");
	printf("Top-source concentration (packets,%%; QPS excluding top): ");
	if (sqlite3_prepare_v2(db, "SELECT COALESCE((SELECT SUM(packets) FROM (SELECT packets FROM pop_source ORDER BY packets DESC LIMIT 10)),0),COALESCE((SELECT SUM(packets) FROM (SELECT packets FROM pop_source ORDER BY packets DESC LIMIT 100)),0),COALESCE((SELECT SUM(packets) FROM (SELECT packets FROM pop_source ORDER BY packets DESC LIMIT 1000)),0),COALESCE((SELECT SUM(packets) FROM (SELECT packets FROM pop_source ORDER BY packets DESC LIMIT 10000)),0)", -1, &st, NULL) == SQLITE_OK) { if (sqlite3_step(st)==SQLITE_ROW) for(int i=0;i<4;i++){ uint64_t top=(uint64_t)sqlite3_column_int64(st,i); printf("top%d=%" PRIu64 " (%.2f%%), qps=%.3f%s",i==0?10:i==1?100:i==2?1000:10000,top,packets?100.0*(double)top/(double)packets:0.0,(double)(packets-top)/(hours*3600.0),i==3?"\n":"; "); } sqlite3_finalize(st); }
	printf("Device counts: N/A (polling observations are not physical device identities).\n");
	printf("Historical hourly source buckets (UTC hour: active/new/preexisting/absent-now/cumulative):\n");
	if (sqlite3_prepare_v2(db, "WITH cur AS (SELECT DISTINCT family,source FROM source_minute WHERE minute/60=?), prev AS (SELECT DISTINCT family,source FROM source_minute WHERE minute/60=?), allseen AS (SELECT family,source,MIN(first_seen) first_seen FROM source_minute WHERE minute>=? AND minute<? GROUP BY family,source) SELECT (SELECT COUNT(*) FROM cur),(SELECT COUNT(*) FROM allseen WHERE first_seen>=? AND first_seen<?),(SELECT COUNT(*) FROM cur c JOIN allseen a ON a.family=c.family AND a.source=c.source WHERE a.first_seen<?),(SELECT COUNT(*) FROM prev p LEFT JOIN cur c ON c.family=p.family AND c.source=p.source WHERE c.source IS NULL),(SELECT COUNT(*) FROM allseen WHERE first_seen<?)", -1, &st, NULL) == SQLITE_OK) { uint64_t h0=start/60,h1=(end-1)/60; for(uint64_t h=h0;h<=h1;h++){ int k=1; sqlite3_reset(st); sqlite3_clear_bindings(st); sqlite3_bind_int64(st,k++,(sqlite3_int64)h); sqlite3_bind_int64(st,k++,(sqlite3_int64)(h?h-1:0)); sqlite3_bind_int64(st,k++,(sqlite3_int64)start); sqlite3_bind_int64(st,k++,(sqlite3_int64)end); sqlite3_bind_double(st,k++,(double)h*3600.0); sqlite3_bind_double(st,k++,(double)(h+1)*3600.0); sqlite3_bind_double(st,k++,(double)h*3600.0); sqlite3_bind_double(st,k++,(double)(h+1)*3600.0); if(sqlite3_step(st)==SQLITE_ROW) printf("  %llu: %lld/%lld/%lld/%lld/%lld\n",(unsigned long long)h,sqlite3_column_int64(st,0),sqlite3_column_int64(st,1),sqlite3_column_int64(st,2),sqlite3_column_int64(st,3),sqlite3_column_int64(st,4)); } sqlite3_finalize(st); }
	printf(". Short-lived/NAT behavior can inflate or merge clients.\n");
	db_close();
	return 0;
}

static int
historical_query(unsigned int window, const char *country, int asn, int family, struct historical_result *result)
{
	memset(result,0,sizeof(*result)); result->requested_minutes=result->missing_minutes=window;
	sqlite3_stmt *st=NULL;
	int schema;
	if(db_schema_version(&schema)==-1) return -1;
	if(schema==0) return 0;
	if(sqlite3_prepare_v2(db,"SELECT MAX(minute),MAX(end_us) FROM capture_minute",-1,&st,NULL)!=SQLITE_OK) return -1;
	int rc=sqlite3_step(st);
	if(rc!=SQLITE_ROW) { sqlite3_finalize(st); return -1; }
	if(sqlite3_column_type(st,0)==SQLITE_NULL) { sqlite3_finalize(st); return 0; }
	result->end_minute=(uint64_t)sqlite3_column_int64(st,0)+1;
	result->actual_end_us=(uint64_t)sqlite3_column_int64(st,1);
	result->start_minute=result->end_minute>window?result->end_minute-window:0;
	sqlite3_finalize(st);
	const char *sql="SELECT m.minute,COUNT(*),MIN(CASE WHEN m.complete=1 AND m.errors=0 AND m.duration_us=60000000 AND "
	    "m.start_us=m.minute*60000000 AND m.end_us=(m.minute+1)*60000000 THEN 1 ELSE 0 END),MIN(m.closed),"
	    "SUM(CASE WHEN m.metric_format=1 AND m.interval_format=1 AND s.session_format=1 AND s.metric_format=1 AND s.interval_format=1 THEN 0 ELSE 1 END),"
	    "SUM(m.duration_us) FROM capture_minute m JOIN capture_session s USING(session_id) "
	    "WHERE m.minute>=? AND m.minute<? GROUP BY m.minute";
	if(sqlite3_prepare_v2(db,sql,-1,&st,NULL)!=SQLITE_OK) return -1;
	if(db_bind_window(st,result->start_minute,result->end_minute)==-1) { sqlite3_finalize(st); return -1; }
	while((rc=sqlite3_step(st))==SQLITE_ROW) {
		result->covered_minutes++;
		uint64_t incompatible=(uint64_t)sqlite3_column_int64(st,4);
		result->observed_us+=(uint64_t)sqlite3_column_int64(st,5);
		if(incompatible) result->incompatible_minutes++;
		if(sqlite3_column_int64(st,1)==1 && sqlite3_column_int(st,2)==1 && sqlite3_column_int(st,3)==1 && !incompatible)
			result->complete_minutes++;
		else result->partial_minutes++;
	}
	sqlite3_finalize(st); if(rc!=SQLITE_DONE) return -1;
	result->missing_minutes=window>result->covered_minutes?window-result->covered_minutes:0;
	char query[2048];
	snprintf(query,sizeof(query),"SELECT COALESCE(SUM(d.requests),0),COALESCE(SUM(d.data),0),COALESCE(SUM(d.control),0),"
	    "COALESCE(SUM(d.private),0),COALESCE(SUM(d.invalid),0),COALESCE(SUM(d.truncated),0),"
	    "COALESCE(SUM(d.v1),0),COALESCE(SUM(d.v2),0),COALESCE(SUM(d.v3),0),COALESCE(SUM(d.v4),0),"
	    "COALESCE(SUM(d.m1),0),COALESCE(SUM(d.m2),0),COALESCE(SUM(d.m3),0),COALESCE(SUM(d.m4),0),"
	    "COALESCE(SUM(d.m5),0),COALESCE(SUM(d.m6),0),COALESCE(SUM(d.m7),0),"
	    "COUNT(DISTINCT CASE WHEN d.country!=char(63,63) THEN d.country END),COUNT(DISTINCT CASE WHEN d.asn>0 THEN d.asn END) "
	    "FROM capture_dimension d JOIN capture_minute m USING(session_id,minute) JOIN capture_session s USING(session_id) "
	    "WHERE d.minute>=? AND d.minute<? AND m.metric_format=1 AND m.interval_format=1 AND s.session_format=1 AND s.metric_format=1 AND s.interval_format=1%s%s%s",
	    country[0]?" AND d.country=?":"",asn>=0?" AND d.asn=?":"",family?" AND d.family=?":"");
	if(sqlite3_prepare_v2(db,query,-1,&st,NULL)!=SQLITE_OK) return -1;
	int b=1; sqlite3_bind_int64(st,b++,(sqlite3_int64)result->start_minute); sqlite3_bind_int64(st,b++,(sqlite3_int64)result->end_minute);
	if(country[0]) sqlite3_bind_text(st,b++,country,-1,SQLITE_STATIC);
	if(asn>=0) sqlite3_bind_int(st,b++,asn);
	if(family) sqlite3_bind_int(st,b++,family);
	rc=sqlite3_step(st);
	if(rc==SQLITE_ROW) {
		result->protocol.requests=(uint64_t)sqlite3_column_int64(st,0);
		for(int i=0;i<5;i++) result->protocol.outcomes[i]=(uint64_t)sqlite3_column_int64(st,1+i);
		for(int v=1;v<=4;v++) result->protocol.versions[v]=(uint64_t)sqlite3_column_int64(st,5+v);
		for(int m=1;m<=7;m++) result->protocol.modes[m]=(uint64_t)sqlite3_column_int64(st,9+m);
		result->countries=(uint64_t)sqlite3_column_int64(st,17); result->asns=(uint64_t)sqlite3_column_int64(st,18);
	}
	sqlite3_finalize(st); if(rc!=SQLITE_ROW) return -1;
	result->qps_available=result->complete_minutes==window && result->partial_minutes==0 && result->missing_minutes==0;
	if(result->qps_available) result->request_qps=(double)result->protocol.requests/(double)(window*60U);
	if(schema>=2 && result->qps_available && source_window_covered(result->start_minute,result->end_minute,"")==1) {
		snprintf(query,sizeof(query),"SELECT COUNT(*) FROM (SELECT c.family,c.source FROM capture_source c "
		    "WHERE c.minute>=? AND c.minute<?%s%s%s GROUP BY c.family,c.source)",
		    country[0]?" AND c.country=?":"",asn>=0?" AND c.asn=?":"",family?" AND c.family=?":"");
		if(sqlite3_prepare_v2(db,query,-1,&st,NULL)!=SQLITE_OK) return -1;
		b=1; sqlite3_bind_int64(st,b++,(sqlite3_int64)result->start_minute); sqlite3_bind_int64(st,b++,(sqlite3_int64)result->end_minute);
		if(country[0]) sqlite3_bind_text(st,b++,country,-1,SQLITE_STATIC);
		if(asn>=0) sqlite3_bind_int(st,b++,asn); if(family) sqlite3_bind_int(st,b++,family);
		rc=sqlite3_step(st); if(rc==SQLITE_ROW) { result->sources=(uint64_t)sqlite3_column_int64(st,0); result->sources_available=1; }
		sqlite3_finalize(st); if(rc!=SQLITE_ROW) return -1;
		/* With complete single-run-per-minute coverage association cardinality can
		 * still differ across runs. Preserve its session-scoped identity separately. */
		snprintf(query,sizeof(query),"SELECT COUNT(*) FROM (SELECT c.session_id,c.family,c.source FROM capture_source c WHERE c.minute>=? AND c.minute<?%s%s%s GROUP BY c.session_id,c.family,c.source)",
		    country[0]?" AND c.country=?":"",asn>=0?" AND c.asn=?":"",family?" AND c.family=?":"");
		if(sqlite3_prepare_v2(db,query,-1,&st,NULL)!=SQLITE_OK) return -1;
		b=1; sqlite3_bind_int64(st,b++,(sqlite3_int64)result->start_minute); sqlite3_bind_int64(st,b++,(sqlite3_int64)result->end_minute);
		if(country[0]) sqlite3_bind_text(st,b++,country,-1,SQLITE_STATIC);
		if(asn>=0) sqlite3_bind_int(st,b++,asn); if(family) sqlite3_bind_int(st,b++,family);
		rc=sqlite3_step(st); if(rc==SQLITE_ROW) result->associations=(uint64_t)sqlite3_column_int64(st,0);
		sqlite3_finalize(st); if(rc!=SQLITE_ROW) return -1;
	}
	return 0;
}

static int
report_stats(const char *window)
{
	unsigned int minutes=history_window_minutes(window);
	if(!minutes) { fprintf(stderr,"ntpgeo: stats WINDOW must be 5m,1h,6h,24h,72h,7d\n"); return 1; }
	if(db_open_readonly()==-1) return 1;
	if(apply_sandbox(0,0)==-1) { db_close(); return 1; }
	struct historical_result result;
	if(historical_query(minutes,population_country,population_asn,population_family,&result)==-1) {
		fprintf(stderr,"ntpgeo: stats query: %s\n",sqlite3_errmsg(db)); db_close(); return 1;
	}
	printf("STATS %s: half-open UTC minute buckets [%llu,%llu), anchored newest new summary\n",window,
	    (unsigned long long)result.start_minute,(unsigned long long)result.end_minute);
	printf("Filters country=%s ASN=%d family=%s (same membership for all protocol sections)\n",population_country[0]?population_country:"all",
	    population_asn,population_family==AF_INET?"4":population_family==AF_INET6?"6":"all");
	printf("Newest actual observation end: %llu Unix microseconds; no extrapolation to bucket end\n",(unsigned long long)result.actual_end_us);
	printf("Coverage: requested=%llu complete=%llu partial/overlap=%llu missing=%llu incompatible=%llu; summed session observed=%.3fs\n",
	    (unsigned long long)result.requested_minutes,(unsigned long long)result.complete_minutes,(unsigned long long)result.partial_minutes,
	    (unsigned long long)result.missing_minutes,(unsigned long long)result.incompatible_minutes,(double)result.observed_us/1000000.0);
	printf("Observed mode3 requests: %llu\n",(unsigned long long)result.protocol.requests);
	if(result.qps_available) printf("Request QPS: %.3g (complete covered window)\n",result.request_qps);
	else printf("Request QPS: N/A (no complete compatible window coverage; startup/current/shutdown/loss/overlap/missing)\n");
	printf("Recognized UDP123: data=%llu control=%llu private=%llu invalid=%llu truncated=%llu\n",
	    (unsigned long long)result.protocol.outcomes[0],(unsigned long long)result.protocol.outcomes[1],(unsigned long long)result.protocol.outcomes[2],
	    (unsigned long long)result.protocol.outcomes[3],(unsigned long long)result.protocol.outcomes[4]);
	printf("Valid structural versions v1..4: %llu/%llu/%llu/%llu\n",(unsigned long long)result.protocol.versions[1],
	    (unsigned long long)result.protocol.versions[2],(unsigned long long)result.protocol.versions[3],(unsigned long long)result.protocol.versions[4]);
	printf("Valid modes m1..7: %llu/%llu/%llu/%llu/%llu/%llu/%llu\n",(unsigned long long)result.protocol.modes[1],
	    (unsigned long long)result.protocol.modes[2],(unsigned long long)result.protocol.modes[3],(unsigned long long)result.protocol.modes[4],
	    (unsigned long long)result.protocol.modes[5],(unsigned long long)result.protocol.modes[6],(unsigned long long)result.protocol.modes[7]);
	printf("Observed known country/ASN counts: %llu/%llu; unknown geography/ASN retained as ?" "?/0\n",
	    (unsigned long long)result.countries,(unsigned long long)result.asns);
	if(result.sources_available) printf("Address uniques=%llu run-specific associations=%llu (same IP across runs not polling-bridged)\n",(unsigned long long)result.sources,(unsigned long long)result.associations);
	else printf("Address uniques: N/A (incomplete or summary-only source coverage)\n");
	printf("Source-weighted cohorts: use population; survival/ASN polling/churn: N/A\n");
	printf("Physical devices not identifiable; legacy format0 rows not reinterpreted.\n");
	db_close(); return 0;
}

int
main(int argc, char **argv)
{
	const char *cmd;
	const char *stats_window = NULL;
	const char *source_limit_env;
	char *source_limit_end;
	int ch, hours = 24, limit = 15;

	if (argc < 2) {
		usage(stderr);
		return 1;
	}
	if (argc == 2 && strcmp(argv[1], "-V") == 0) {
		printf("ntpgeo %s\n", VERSION);
		return 0;
	}
	source_limit_env = getenv("NTPGEO_SOURCE_LIMIT");
	if (source_limit_env != NULL && *source_limit_env != '\0') {
		unsigned long long configured = strtoull(source_limit_env, &source_limit_end, 10);
		if (*source_limit_end != '\0' || configured > SIZE_MAX)
			fprintf(stderr, "ntpgeo: ignoring invalid NTPGEO_SOURCE_LIMIT=%s\n", source_limit_env);
		else
			source_capacity.record_limit = (size_t)configured;
	}

	cmd = argv[1];

	optind = 2;
	if(strcmp(cmd,"stats")==0 && argc>2 && argv[2][0]!='-') { stats_window=argv[2]; optind=3; }
	while ((ch = getopt(argc, argv, "i:r:d:g:a:u:b:o:Us:n:c:A:f:R:vV")) != -1) {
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
		case 'R':
			if(strlen(optarg)!=32 || strspn(optarg,"0123456789abcdef")!=32) { fprintf(stderr,"ntpgeo: -R requires 32 lowercase hex session ID\n"); return 1; }
			strlcpy(population_session,optarg,sizeof(population_session)); break;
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

	if(population_session[0] && strcmp(cmd,"population")!=0) { fprintf(stderr,"ntpgeo: -R applies only to population\n"); return 1; }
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
	if (!population_command && strcmp(cmd,"stats")!=0 && (population_country[0] || population_asn >= 0 || population_family)) {
		fprintf(stderr, "ntpgeo: -c, -A and -f apply only to population\n");
		return 1;
	}
	if (population_command) {
		if (optind != argc) { usage(stderr); return 1; }
		return report_population(hours, limit);
	}
	if(strcmp(cmd,"stats")==0) {
		if(!stats_window && optind<argc) stats_window=argv[optind++];
		if(!stats_window || optind!=argc || iface_option_seen || refresh_option_seen || geoip_option_seen || bpf_option_seen || output_option_seen) { usage(stderr); return 1; }
		return report_stats(stats_window);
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
