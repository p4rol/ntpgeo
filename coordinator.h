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
#ifndef NTPGEO_COORDINATOR_H
#define NTPGEO_COORDINATOR_H

/*
 * The coordinator (ntpgeo.c): it owns one instance of each subsystem, wires
 * them together and runs the capture loop and the report commands. This
 * header is its interface for main() and for the coordinator's own tests,
 * which link ntpgeo.c built as tests/coordinator.o (main renamed) instead of
 * including it. Everything else goes through the subsystems' own modules.
 */

#include <sys/types.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>

#include <net/bpf.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/udp.h>
#include <arpa/inet.h>

#include <ctype.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <grp.h>
#include <inttypes.h>
#include <limits.h>
#include <pcap.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <sqlite3.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "accounting.h"
#include "analysis_bridge.h"
#include "reference.h"
#include "asn_source.h"
#include "association_model.h"
#include "capture_schedule.h"
#include "capture_session.h"
#include "control.h"
#include "control_view.h"
#include "vacuum.h"
#include "geoip.h"
#include "historical_stats.h"
#include "live_terminal.h"
#include "live_view.h"
#include "observability_stats.h"
#include "options.h"
#include "packet_parse.h"
#include "peeringdb.h"
#include "poll_scheduler.h"
#include "polling_stats.h"
#include "reports.h"
#include "sandbox.h"
#include "session_flush.h"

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

#define CODELEN 3
#define NCOUNTRY 256
#define FLUSH_INTERVAL 10
#define RETENTION_MINUTES HISTORY_RETENTION_MINUTES
/* Address memory: the least default budget, and room kept for the rest. */
#define MEMORY_BUDGET_MIN (256ULL << 20)
#define MEMORY_BUDGET_ROOM (1ULL << 30)
#define MAX_SQL 512
#define INITIAL_LIVE_SOURCE_CAPACITY 1024
#define LIVE_SOURCE_CACHE_MIN 64
#define NTP_VERSION_MAX 5
#define NTP_MODE_MAX 8
#define ASN_ORG_LEN 128
#define TOP_CACHE_REFRESH 10
#define HIST_BINS POLL_BINS
#define ANALYSIS_INTERVAL 1
#define CAPTURE_READ_TIMEOUT_MS 100

#include "analysis_types.h"

#define SOURCE_STORE_VALUE struct live_source
#include "source_store.h"
#undef SOURCE_STORE_VALUE
#include "analysis.h"
#include "analysis_snapshot.h"
#include "asn_table.h"
#include "capture_channel.h"
#include "capture_child.h"
#include "capture_io.h"
#include "database.h"
#include "disk_trend.h"
#include "db_proc.h"
#include "db_sql_context.h"
#include "db_writer.h"
#include "db_writer_sql.h"
#include "diagnostics.h"
#include "history_query.h"
#include "packet_counters.h"
#include "shutdown_report.h"
#include "snapshot_store.h"
#include "source_capacity.h"
#include "source_persist.h"
#include "ui_context.h"
#include "ui_frame.h"
#include "ui_help.h"
#include "ui_output.h"
#include "ui_presentation.h"
#include "ui_render.h"

/* The coordinator's clocks; tests may replace them before starting. */
struct coordinator_clock {
	int (*gettime)(clockid_t, struct timespec *);
	time_t (*time)(time_t *);
};
extern struct coordinator_clock coordinator_clock;
extern const char coordinator_version[];

/* Subsystem instances */
extern struct options options;
extern struct accounting accounting;
extern struct poll_scheduler polls;
extern struct session_flush history_session;
extern struct capture_session capture_state;
extern struct analysis_bridge analysis_state;
extern struct live_terminal terminal;
extern struct ui_context ui_context;
extern struct geoip geoip;
extern struct asn_table asn_table;
extern struct peeringdb_table peeringdb_table;
extern struct cloud_table cloud_table;
extern struct capture_schedule capture_schedule;
extern struct diagnostic_sink diagnostic_events;
extern volatile sig_atomic_t stop_requested;
extern int workers_stop;
extern uint64_t capture_start_ns;
extern double analysis_age_highwater;

/* Clocks */
uint64_t monotonic_ns(void);
uint64_t realtime_us(void);
uint64_t now_minute(void);
double capture_uptime(void);

/* Database lifecycle */
int db_open(void);
void db_close(void);
int db_shutdown(unsigned int timeout_ms);
int db_shutdown_with_result(unsigned int timeout_ms, struct db_writer_result *);

/* Capture */
void capture_signals_setup(void);
void on_signal(int);
int run_capture(int live);
int capture_poll_ready(int live);
void poll_capture_check(uint64_t now_ns);
void packet_begin(int short_capture);
struct shutdown_result finish_capture_state(int capture_failed,
    unsigned int timeout_ms);
void capture_close(void);
void live_source_dispose(void);

/* Live view */
void live_redraw(void);
void live_sample_collect(struct live_view_sample *);
void collect_ui_health(struct ui_health_view *);

/* Reports */
struct report_context report_context_from_options(void);

/* Settings while capture runs, and ntpgeoctl: settings.c */
extern struct control control;
/* capture retention or -K, else HISTORY_RETENTION_MINUTES. */
unsigned int retention_minutes(void);
/* The address memory budget and the most it may become; as root first. */
void memory_budget_setup(void);
/* Applies the live keys i and M and tells the display the state. */
void live_requests(void);
/* The control socket, while still root. 0, or -1 when capture must stop. */
int control_setup(void);
/* A report asking for more hours than are kept says so. */
void report_retention_note(void);

#endif
