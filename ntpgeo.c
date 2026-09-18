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
#include <time.h>
#include <unistd.h>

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
#define DEFAULT_IFACE "pppoe0"
#define FLUSH_INTERVAL 10
#define DEFAULT_UPDATE_INTERVAL 2
#define RETENTION_MINUTES (7 * 24 * 60)
#define MAX_SQL 512

struct mem_country {
	char code[CODELEN];
	uint64_t v4;
	uint64_t v6;
	uint64_t total;
};

static volatile sig_atomic_t stop_requested;
static pcap_t *pcap_handle;
static sqlite3 *db;
static sqlite3_stmt *stmt_upsert;
static sqlite3_stmt *stmt_minute;
static struct mem_country mem[NCOUNTRY];
static struct mem_country live_mem[NCOUNTRY];
static uint64_t packets_seen;
static uint64_t packets_ntp;
static uint64_t packets_accounted;
static uint64_t packets_accounting_failed;
static uint64_t packets_ipv4;
static uint64_t packets_ipv6;
static uint64_t packets_unknown;
static uint64_t live_unknown;
static uint64_t packets_malformed;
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
static time_t live_start;
static char db_path[PATH_MAX] = DEFAULT_DB;
static char geoip_path[PATH_MAX] = DEFAULT_GEOIP;
static char iface_name[IFNAMSIZ] = DEFAULT_IFACE;
static MMDB_s mmdb;
static int mmdb_opened;
static int verbose;
static int update_interval = DEFAULT_UPDATE_INTERVAL;
static int geoip_option_seen;
static int iface_option_seen;
static int refresh_option_seen;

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
apply_sandbox(int capture)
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
	if ((capture && unveil(geoip_path, "r") == -1) ||
	    unveil(dbdir, "rwc") == -1 || unveil(NULL, NULL) == -1) {
		warn("unveil");
		return -1;
	}
	promises = capture ? "stdio rpath wpath cpath bpf unix flock" :
	    "stdio rpath wpath cpath unix flock";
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
apply_sandbox(int capture)
{
	(void)capture;
	return 0;
}
#endif

static void
usage(FILE *f)
{
	fprintf(f,
	    "Usage:\n"
	    "  ntpgeo capture [-i interface] [-d database] [-g geoip]\n"
	    "  ntpgeo top [-s hours] [-n count] [-d database]\n\tntpgeo rate [-s hours] [-d database]\n"
	    "  ntpgeo countries [-s hours] [-d database]\n"
	    "  ntpgeo country CODE [-s hours] [-d database]\n"
	    "  ntpgeo status [-d database]\n"
	    "  ntpgeo live [-i interface] [-r seconds] [-d database] [-g geoip]\n"
	    "\n"
	    "Options:\n"
	    "  -i IFACE   capture interface (default: %s)\n"
	    "  -r SECONDS live display refresh interval (default: 2)\n"
	    "  -d FILE    SQLite database (default: %s)\n"
	    "  -g FILE    MaxMind country database (default: %s)\n"
	    "  -s HOURS   reporting interval: 1, 6, 12, 24, 48, 72\n"
	    "  -n COUNT   number of countries (default: 15)\n"
	    "  -v         verbose\n"
	    "  -V         version\n",
	    DEFAULT_IFACE, DEFAULT_DB, DEFAULT_GEOIP);
}

static void
on_signal(int sig)
{
	(void)sig;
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

	if (pcap_handle == NULL || pcap_stats(pcap_handle, &ps) != 0)
		return;
	fprintf(stderr,
	    "ntpgeo: pcap stats reason=%s recv=%u drop=%u "
	    "parsed=%llu accounted=%llu current_minute=%llu\n",
	    reason, ps.ps_recv, ps.ps_drop,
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
}


static void print_live_countries(uint64_t *, time_t *, uint32_t *, time_t *);

static int
run_capture(int live)
{
        time_t last_report = 0;
        time_t rate_time = 0;
        uint64_t rate_total = 0;
		uint32_t last_bpf_drop = 0;
		time_t bpf_drop_time = 0;
		time_t last_stats = 0;
		int fatal = 0;

        if (db_open() == -1)
                return 1;
        if (geoip_open() == -1) {
                db_close();
                return 1;
        }
	if (capture_open() == -1) {
                geoip_close();
                db_close();
                return 1;
        }
	if (apply_sandbox(1) == -1) {
		capture_close();
		geoip_close();
		db_close();
		return 1;
	}

        last_flush = (uint64_t)time(NULL);
		mem_minute = now_minute();
        live_start = time(NULL);
		fprintf(stderr,
		    "ntpgeo: started pid=%ld iface=%s database=%s wall_minute=%llu\n",
		    (long)getpid(), iface_name, db_path,
		    (unsigned long long)now_minute());
        fprintf(stderr, "ntpgeo: running; press Ctrl-C to stop\n");

        while (!stop_requested) {
                int rc = pcap_dispatch(pcap_handle, -1, packet_cb, NULL);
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

static void
print_live_countries(uint64_t *last_total, time_t *last_time, uint32_t *last_bpf_drop, time_t *bpf_drop_time)
{
        struct row rows[NCOUNTRY];
        int nrows = 0;
        uint64_t total = 0;
        uint64_t live_v4 = 0;
        uint64_t live_v6 = 0;
        uint32_t bpf_recv = 0;
        uint32_t bpf_drop = 0;
		double bpf_drop_rate = 0.0;
		double bpf_drop_pct = 0.0;
        double instant_rate = 0.0;
        time_t now = time(NULL);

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

        if (total == 0) {
                printf("\033[H\033[J");
                printf("NTP REQUEST ORIGINS - LIVE\n\n");
                printf("Waiting for NTP requests...\n");
                fflush(stdout);
                return;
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
if (*bpf_drop_time != 0 &&
    now > *bpf_drop_time &&
    bpf_drop >= *last_bpf_drop) {
bpf_drop_rate =
    (double)(bpf_drop - *last_bpf_drop) /
    (double)(now - *bpf_drop_time);
}

*last_bpf_drop = bpf_drop;
*bpf_drop_time = now;
                }
        }

        printf("\033[H\033[J");
        printf("NTP REQUEST ORIGINS - LIVE\n\n");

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

        int limit = nrows < 15 ? nrows : 15;

        for (int i = 0; i < limit; i++) {
                printf("%-4d %-10s %16llu %9.2f%%\n",
                    i + 1,
                    rows[i].country,
                    (unsigned long long)rows[i].count,
                    rows[i].pct);
        }

        printf("\n");
        printf("IPv4 requests:    %llu\n",
            (unsigned long long)live_v4);
        printf("IPv6 requests:    %llu\n",
            (unsigned long long)live_v6);
        printf("GeoIP unknown:    %llu\n",
            (unsigned long long)live_unknown);

        printf("\n");
        printf("Packets seen:      %llu\n",
            (unsigned long long)packets_seen);
        printf("NTP packets:       %llu\n",
            (unsigned long long)packets_ntp);
        printf("Malformed:         %llu\n",
            (unsigned long long)packets_malformed);

        printf("\n");
        printf("BPF ps_recv:       %u\n", bpf_recv);
        printf("BPF ps_drop:       %u\n", bpf_drop);
		printf("BPF drop rate:     %8.2f/sec\n", bpf_drop_rate);
		printf("BPF drop pct:      %8.4f%%\n", bpf_drop_pct);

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
	if (apply_sandbox(0) == -1) {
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
	if (apply_sandbox(0) == -1) {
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
	if (apply_sandbox(0) == -1) {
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
	if (apply_sandbox(0) == -1) {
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
	if (apply_sandbox(0) == -1) {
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
	while ((ch = getopt(argc, argv, "i:r:d:g:s:n:vV")) != -1) {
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
		return run_capture(strcmp(cmd, "live") == 0);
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
		if (optind != argc || iface_option_seen || refresh_option_seen) {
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
