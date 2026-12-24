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
/*
 * ntpgeo - GeoIP accounting for public NTP traffic on OpenBSD
 *
 * OpenBSD 7.9+
 * Capture: libpcap/BPF
 * GeoIP:  MaxMind MMDB / libmaxminddb
 * Store:   SQLite, one row per UTC minute/country/address-family
 */

#include "coordinator.h"
#include "log.h"
#include "log_events.h"

#define VERSION "3.95.1"

struct coordinator_clock coordinator_clock = {clock_gettime, time};
const char coordinator_version[] = VERSION;

volatile sig_atomic_t stop_requested;
/* Capture: the parent never holds BPF once the capture process runs. */
struct capture_session capture_state = CAPTURE_SESSION_INITIALIZER;
struct capture_schedule capture_schedule;
/*
 * Live accounting. The hooks connect it to GeoIP, the ASN table, the clocks,
 * session history, minute rollover and poll evidence.
 */
static int accounting_country_hook(void *, const struct sockaddr *,
    char[CODELEN]);
static int accounting_asn_enabled_hook(void *);
static const struct asn_range *accounting_asn_hook(void *,
    const struct sockaddr *);
static int accounting_tracking_hook(void *);
static time_t accounting_wall_hook(void *);
static uint64_t accounting_monotonic_hook(void *);
static int accounting_history_hook(void *, const char *, uint32_t, int,
    enum packet_outcome, unsigned int, unsigned int);
static int accounting_rollover_hook(void *);
static void accounting_poll_hook(void *, struct live_source *);
/*
 * accounting, history_session and polls are large (about 1.6 MB together)
 * and mostly zero: they get their few set fields in coordinator_globals(), so
 * they live in .bss instead of the binary.
 */
struct accounting accounting;
struct poll_scheduler polls;
uint64_t capture_start_ns;

/* Parsed command line; main() fills it before anything else runs. */
struct options options = OPTIONS_INITIALIZER;
_Static_assert(OPTIONS_COUNTRY_LEN == CODELEN, "country code length");
_Static_assert(OPTIONS_LIMIT_MAX == NCOUNTRY, "report limit");
/* A full batch is a full message from the capture process. */
_Static_assert(CAPTURE_BATCH == CAPTURE_CHANNEL_MAX_RECORDS, "batch size");
struct geoip geoip;
struct asn_table asn_table;
/* PeeringDB names for the live display; read-only after startup. */
struct peeringdb_table peeringdb_table;
static const char *peeringdb_status = "off";
/* Address kinds and registration ranges; read-only after startup. */
struct cloud_table cloud_table;
static struct registry_table registry_table;
/* How much the DB-IP database changed, from ntpgeo-dbip's .info file. */
static char geoip_changed[16];
static struct reference_file cloud_file = {"off", 0},
			     registry_file = {"off", 0};
/* Modification times of the lookup files as loaded, for Health. */
static time_t asn_file_time, peeringdb_file_time;

static time_t
file_time(const char *path)
{
	struct stat st;
	return stat(path, &st) == 0 ? st.st_mtime : 0;
}
static int live_mode;

struct ui_context ui_context = {.page = UI_PAGE_COUNTRY,
    .aliases_enabled = 1}; /* ui_context_init sets the rest */
static enum shutdown_report_style capture_report_style;
struct diagnostic_sink diagnostic_events;

/* Session history and the database writer. */
static time_t wall_clock(void);
struct session_flush history_session;

/*
 * Before main, and before the tests that link this file: the fields the two
 * large globals start with.
 */
__attribute__((constructor)) static void
coordinator_globals(void)
{
	/*
	 * Without this the compiler evaluates the constructor and stores the
	 * structures, zeros and all, in the binary again.
	 */
	__asm__ volatile("" ::: "memory");
	accounting.hooks.country = accounting_country_hook;
	accounting.hooks.asn_enabled = accounting_asn_enabled_hook;
	accounting.hooks.asn = accounting_asn_hook;
	accounting.hooks.tracking = accounting_tracking_hook;
	accounting.hooks.wall = accounting_wall_hook;
	accounting.hooks.monotonic_ns = accounting_monotonic_hook;
	accounting.hooks.history = accounting_history_hook;
	accounting.hooks.rollover = accounting_rollover_hook;
	accounting.hooks.poll_client = accounting_poll_hook;
	polls.monotonic_ns = monotonic_ns;
	history_session.accounting = &accounting;
	history_session.polls = &polls;
	history_session.diagnostics = &diagnostic_events;
	history_session.db_path = options.db_path;
	history_session.monotonic_ns = monotonic_ns;
	history_session.realtime_us = realtime_us;
	history_session.wall = wall_clock;
	history_session.db_writer_context.initialized = 1;
}

/* The signal that stopped capture, for the line it leaves in syslog. */
static volatile sig_atomic_t stop_signal;
static struct log_events capture_events;

/* A stop key in the live display ends capture like a signal does. */
static void
live_stop_key(void)
{
	stop_requested = 1;
	capture_io_break_active();
}

/*
 * The live display's terminal. plain follows -o and is set when capture starts.
 */
struct live_terminal terminal = {.ui = &ui_context,
    .diagnostics = &diagnostic_events,
    .on_stop = live_stop_key,
    .width = 80,
    .height = 24};

/* Set at shutdown: analysis stops. */
int workers_stop;

/* Analysis and the snapshot it publishes for the live view. */
static int analysis_monotonic(struct timespec *);
static time_t wall_clock(void);
extern struct cloud_table cloud_table;
struct analysis_bridge analysis_state = {.accounting = &accounting,
    .polls = &polls,
    .asn = &asn_table,
    .clouds = &cloud_table,
    .capture_start_ns = &capture_start_ns,
    .workers_stop = &workers_stop,
    .diagnostics = &diagnostic_events,
    .monotonic = analysis_monotonic,
    .wall = wall_clock,
    .analysis_publication = ANALYSIS_BRIDGE_PUBLICATION(analysis_state)};

double analysis_age_highwater;

uint64_t
monotonic_ns(void)
{
	struct timespec ts;
	if (coordinator_clock.gettime(CLOCK_MONOTONIC, &ts) == -1) {
		log_warnx("CLOCK_MONOTONIC: %s", strerror(errno));
		exit(1);
	}
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

double
capture_uptime(void)
{
	return capture_start_ns ?
	    (double)(monotonic_ns() - capture_start_ns) / 1000000000.0 :
	    0.0;
}

int
db_open(void)
{
	return session_flush_open(&history_session);
}

/*
 * Capture: the database writer process opens the database; this process
 * never does.
 */
static struct db_proc db_writer_process;

static int
db_open_writer(void)
{
	char error[256];

	if (db_proc_start(&db_writer_process, options.db_path,
		retention_minutes(), error, sizeof(error)) == -1) {
		log_warnx("%s", error);
		return -1;
	}
	history_session.proc = &db_writer_process;
	return 0;
}

void
db_close(void)
{
	session_flush_close(&history_session);
	if (history_session.proc != NULL) {
		(void)db_proc_stop(history_session.proc);
		history_session.proc = NULL;
	}
}

int
db_shutdown_with_result(unsigned int timeout_ms,
    struct db_writer_result *result)
{
	workers_stop = 1;
	return session_flush_shutdown(&history_session, timeout_ms, result);
}

/* ntpgeoctl's socket; fd -1 when there is none. */
struct control control = {.fd = -1};

static int
apply_sandbox(enum sandbox_mode capture, int terminal_needed)
{
	const struct sandbox_paths paths = {options.db_path, options.geoip_path,
	    options.asn_mode, control.fd != -1};
	return sandbox_apply(&paths, capture, terminal_needed);
}

void
on_signal(int sig)
{
	if (sig == SIGWINCH) {
		terminal.resize_requested = 1;
		return;
	}
	stop_signal = sig;
	stop_requested = 1;
	capture_io_break_active();
}

void
capture_signals_setup(void)
{
	struct sigaction action;
	memset(&action, 0, sizeof(action));
	action.sa_handler = on_signal;
	sigemptyset(&action.sa_mask);
	sigaction(SIGINT, &action, NULL);
	sigaction(SIGTERM, &action, NULL);
	sigaction(SIGWINCH, &action, NULL);
	action.sa_handler = SIG_IGN;
	sigaction(SIGPIPE, &action, NULL);
}

/* The analysis clock stays here so white-box tests can fake it. */
static int
analysis_monotonic(struct timespec *value)
{
	return coordinator_clock.gettime(CLOCK_MONOTONIC, value);
}

static time_t
wall_clock(void)
{
	return coordinator_clock.time(NULL);
}

uint64_t
now_minute(void)
{
	return (uint64_t)(coordinator_clock.time(NULL) / 60);
}

uint64_t
realtime_us(void)
{
	struct timespec ts;
	if (coordinator_clock.gettime(CLOCK_REALTIME, &ts) == -1)
		return (uint64_t)coordinator_clock.time(NULL) * 1000000ULL;
	return (uint64_t)ts.tv_sec * 1000000ULL +
	    (uint64_t)ts.tv_nsec / 1000ULL;
}

int
db_shutdown(unsigned int timeout_ms)
{
	return db_shutdown_with_result(timeout_ms, NULL);
}

/*
 * ntpgeo no longer downloads the IPtoASN file: ntpgeo-networks keeps it.
 * The options that drove the download still parse, with a warning.
 */
static void
asn_deprecated(void)
{
	if (options.asn_force_update ||
	    strcmp(options.asn_url, DEFAULT_ASN_URL) != 0)
		log_warnx("warning: -U, -u and \"network database from\" "
			  "are deprecated and ignored: ntpgeo-networks keeps "
			  "the IPtoASN file (doas sh %s/setup-networks.sh)",
		    REFERENCE_SETUP_DIR);
}

/*
 * The default file missing is no network lookups, with the warning that
 * names its setup script; a file named with -a must load.
 */
static int
asn_load(void)
{
	if (strcmp(options.asn_mode, "off") == 0)
		return 0;
	/* Until ntpgeo-networks writes it, the file 3.51.0 downloaded. */
	if (strcmp(options.asn_mode, DEFAULT_ASN_MODE) == 0 &&
	    access(DEFAULT_ASN_MODE, F_OK) == -1 &&
	    access(OLD_ASN_MODE, R_OK) == 0)
		strlcpy(options.asn_mode, OLD_ASN_MODE,
		    sizeof(options.asn_mode));
	if (strcmp(options.asn_mode, DEFAULT_ASN_MODE) == 0 &&
	    access(options.asn_mode, F_OK) == -1 && errno == ENOENT) {
		(void)reference_freshness("IPtoASN networks",
		    "setup-networks.sh", 0, 0, 3, time(NULL));
		strlcpy(options.asn_mode, "off", sizeof(options.asn_mode));
		return 0;
	}
	if (asn_source_load(&asn_table, options.asn_mode, 1) == -1)
		return -1;
	if (strcmp(options.asn_mode, DEFAULT_ASN_MODE) == 0)
		(void)reference_freshness("IPtoASN networks",
		    "setup-networks.sh", 1, file_time(options.asn_mode), 3,
		    time(NULL));
	else if (strcmp(options.asn_mode, OLD_ASN_MODE) == 0)
		(void)reference_freshness("IPtoASN networks from "
					  "ntpgeo-networks",
		    "setup-networks.sh", 0, 0, 3, time(NULL));
	return 0;
}

/*
 * PeeringDB names are a convenience and never stop capture by themselves:
 * the default file may be missing (silently) or broken (a warning). A file
 * given with -p must load. Read once, before the sandbox and the UI.
 */
static int
peeringdb_provision(void)
{
	char error[256];
	int explicit_path =
	    strcmp(options.peeringdb_path, DEFAULT_PEERINGDB) != 0;
	if (strcmp(options.peeringdb_path, "off") == 0) {
		peeringdb_status = "off";
		return 0;
	}
	if (!explicit_path && access(options.peeringdb_path, F_OK) == -1 &&
	    errno == ENOENT) {
		peeringdb_status = "not found";
		(void)reference_freshness("PeeringDB names",
		    "setup-peeringdb.sh", 0, 0, 3, time(NULL));
		return 0;
	}
	if (peeringdb_load(&peeringdb_table, options.peeringdb_path, error,
		sizeof(error)) == -1) {
		log_warnx("%sPeeringDB names %s: %s",
		    explicit_path ? "" : "warning: ", options.peeringdb_path,
		    error);
		peeringdb_status = "unreadable";
		return explicit_path ? -1 : 0;
	}
	peeringdb_status = "loaded";
	peeringdb_file_time = file_time(options.peeringdb_path);
	log_info("PeeringDB names: %zu networks%s%s", peeringdb_table.count,
	    peeringdb_table.fetched[0] ? ", fetched " : "",
	    peeringdb_table.fetched);
	if (!explicit_path)
		(void)reference_freshness("PeeringDB names",
		    "setup-peeringdb.sh", 1, peeringdb_file_time, 3,
		    time(NULL));
	return 0;
}

static const struct asn_range *
asn_lookup(const struct sockaddr *sa)
{
	return asn_table_lookup(&asn_table, sa);
}

static int
accounting_country_hook(void *context, const struct sockaddr *sa,
    char country[CODELEN])
{
	(void)context;
	return geoip_country(&geoip, sa, country);
}

static int
accounting_asn_enabled_hook(void *context)
{
	(void)context;
	return strcmp(options.asn_mode, "off") != 0;
}

static const struct asn_range *
accounting_asn_hook(void *context, const struct sockaddr *sa)
{
	(void)context;
	return asn_lookup(sa);
}

/* Sources are tracked only while capture is open (persistence needs them). */
static int
accounting_tracking_hook(void *context)
{
	(void)context;
	return capture_io_is_open(&capture_state.io);
}

static time_t
accounting_wall_hook(void *context)
{
	(void)context;
	return coordinator_clock.time(NULL);
}

static uint64_t
accounting_monotonic_hook(void *context)
{
	(void)context;
	return monotonic_ns();
}

static int
accounting_history_hook(void *context, const char *country, uint32_t asn,
    int family, enum packet_outcome outcome, unsigned int version,
    unsigned int mode)
{
	(void)context;
	return session_flush_record(&history_session, country, asn, family,
	    outcome, version, mode);
}

/* Without session history the minute counters roll over here. */
static int
accounting_rollover_hook(void *context)
{
	(void)context;
	if (history_session.session_history.active)
		return 1;
	return session_flush_counters(&history_session, 1) == -1 ? -1 : 0;
}

static void
accounting_poll_hook(void *context, struct live_source *src)
{
	(void)context;
	poll_scheduler_record(&polls, src, accounting.packet_mono_tick,
	    accounting.packet_timestamp);
}

/* Sources and the poll cursors that walk them go together. */
void
live_source_dispose(void)
{
	accounting_dispose_sources(&accounting);
	poll_scheduler_forget_sources(&polls);
}

void
packet_begin(int short_capture)
{
	if (history_session.session_history.active)
		session_flush_advance(&history_session, realtime_us(),
		    monotonic_ns());
	packet_counters_begin(&accounting.packet_counts, short_capture);
	accounting.packet_mono_tick = monotonic_ns() / 1000000000ULL;
}

/*
 * Production path: one record from the capture process, already validated
 * by capture_state.channel.
 */
static void
packet_record(void *context, const struct capture_record *record)
{
	int late;
	struct packet_parse r;
	(void)context;
	capture_record_to_parse(record, &r);
	late = capture_session_lag(&capture_state,
	    record->delivered_usec > 0 ?
		(double)record->delivered_usec / 1000000.0 :
		0.0,
	    (double)record->ts_sec + (double)record->ts_usec / 1000000.0);
	polls.packet_poll_late = late;
	packet_begin(record->caplen < record->wirelen);
	accounting.packet_timestamp =
	    (double)record->ts_sec + (double)record->ts_usec / 1000000.0;
	accounting_finish_packet(&accounting,
	    accounting_apply(&accounting, &r));
}

static int
capture_open(void)
{
	struct capture_io_config config = {.interface_name = options.iface_name,
	    .savefile = options.capture_file[0] ? options.capture_file : NULL,
	    .buffer_size = options.bpf_buffer_size,
	    .buffer_option_seen = options.bpf_buffer_set};
	return capture_io_open(&capture_state.io, &config);
}

static void
capture_stats(const char *reason)
{
	struct capture_report_counts report = {
	    .requested_buffer = options.bpf_buffer_size};
	report.counts = accounting.packet_counts;
	report.accounted = accounting.packets_accounted;
	report.failed = accounting.packets_accounting_failed;
	report.minute = accounting.mem_minute;
	capture_session_report(&capture_state, reason, &report,
	    options.output_mode == OUTPUT_PLAIN || ui_context.monochrome ?
		SHUTDOWN_STYLE_PLAIN :
		capture_report_style);
}

/* Kernel drops open a gap: intervals across it are not polling evidence. */
void
poll_capture_check(uint64_t now)
{
	if (capture_session_drops_changed(&capture_state, now)) {
		polls.live_polling.gap_epoch++;
	}
}

void
capture_close(void)
{
	/*
	 * Workers have joined; manual fixture iterations also own reusable
	 * scratch.
	 */
	analysis_runtime_destroy(&analysis_state.analysis_runtime_state);
	if (capture_io_is_open(&capture_state.io)) {
		capture_session_final_stats(&capture_state);
		capture_stats("shutdown");
		capture_io_close(&capture_state.io);
	}
	capture_session_end_child(&capture_state);
	live_source_dispose();
	accounting_reset(&accounting);
	poll_scheduler_reset(&polls);
	capture_state.poll_last_drop = capture_state.poll_last_ifdrop = 0;
	capture_state.poll_last_capture_check = 0;
	free(ui_context.sort_cache);
	ui_context.sort_cache = NULL;
	ui_context.sort_cache_capacity = 0;
	ui_context.sort_cache_count = 0;
	analysis_state.analysis_updating = 0;
	(void)analysis_snapshot_publish(&analysis_state.analysis_publication,
	    NULL);
	asn_table_clear(&asn_table);
}

/* The descriptors one capture poll waits on, and where each one sits. */
struct capture_polls {
	struct pollfd fds[4 + 1 + CONTROL_CLIENTS];
	nfds_t count, control_index, control_count;
	int stdin_index, pcap_index, stdout_index, writer_index;
};

static void
capture_poll_build(struct capture_polls *p, int live)
{
	p->count = 0;
	p->stdin_index = p->pcap_index = p->stdout_index = -1;
	p->writer_index = -1;
	if (live && terminal.tty_enabled) {
		p->stdin_index = (int)p->count;
		p->fds[p->count++] = (struct pollfd){STDIN_FILENO, POLLIN, 0};
	}
	if (capture_io_fd(&capture_state.io) != -1) {
		p->pcap_index = (int)p->count;
		p->fds[p->count++] =
		    (struct pollfd){capture_io_fd(&capture_state.io), POLLIN,
			0};
	}
	/* A partial frame must resume on writability, not the next redraw. */
	if (live && live_terminal_output_pollfd(&terminal, &p->fds[p->count])) {
		p->stdout_index = (int)p->count;
		p->count++;
	}
	if (session_flush_pollfd(&history_session, &p->fds[p->count]))
		p->writer_index = (int)p->count++;
	p->control_index = p->count;
	p->control_count = (nfds_t)control_pollfds(&control,
	    &p->fds[p->count], sizeof(p->fds) / sizeof(p->fds[0]) - p->count);
	p->count += p->control_count;
}

/*
 * What the poll found: keyboard, control clients, the writer and the
 * screen serviced; 1 when capture records are ready, -1 on a broken
 * descriptor.
 */
static int
capture_poll_service(struct capture_polls *p)
{
	struct pollfd *fds = p->fds;

	if (p->stdin_index != -1 && (fds[p->stdin_index].revents & POLLNVAL)) {
		log_warnx("poll: invalid stdin descriptor");
		return -1;
	}
	if (p->stdin_index != -1 &&
	    (fds[p->stdin_index].revents & (POLLIN | POLLHUP | POLLERR)))
		live_terminal_keyboard_poll(&terminal, monotonic_ns());
	if (p->stdin_index != -1 &&
	    (fds[p->stdin_index].revents & (POLLHUP | POLLERR))) {
		log_warnx("live input disconnected; disabling keyboard");
		terminal.tty_enabled = 0;
	}
	control_dispatch(&control, &fds[p->control_index], p->control_count,
	    monotonic_ns());
	if (p->writer_index != -1 && fds[p->writer_index].revents != 0)
		session_flush_events(&history_session,
		    fds[p->writer_index].revents);
	/* Without a writer process (tests), queued minutes are written here. */
	session_flush_pump(&history_session);
	if (stop_requested)
		return 0;
	if (p->stdout_index != -1)
		(void)live_terminal_output_dispatch(&terminal,
		    fds[p->stdout_index].revents);
	if (p->pcap_index == -1)
		return 0;
	if (capture_channel_pending(&capture_state.channel))
		return 1;
	/*
	 * Only a descriptor that is not open is our own error. On a hang-up
	 * or error the channel is read: the capture process's last message
	 * (its ERROR) comes first, then "exited unexpectedly" at end of file.
	 */
	if (fds[p->pcap_index].revents & POLLNVAL) {
		log_warnx("capture poll descriptor not open: revents=0x%x",
		    (unsigned int)fds[p->pcap_index].revents);
		return -1;
	}
	return (fds[p->pcap_index].revents & (POLLIN | POLLHUP | POLLERR)) != 0;
}

/* Service output readiness independently of the redraw deadline. */
int
capture_poll_ready(int live)
{
	struct capture_polls p;
	int timeout;

	capture_poll_build(&p, live);
	timeout = capture_schedule_timeout(&capture_schedule, monotonic_ns(),
	    live && !terminal.output_disabled,
	    !terminal.output_disabled &&
		(terminal.redraw_requested || terminal.resize_requested));
	/* A message already read from the capture process is ready now. */
	if (capture_channel_pending(&capture_state.channel))
		timeout = 0;
	if (poll(p.fds, p.count, timeout) == -1) {
		nfds_t i;
		if (errno != EINTR) {
			log_warnx("poll: %s", strerror(errno));
			return -1;
		}
		/*
		 * Interrupted polls provide no valid readiness, including
		 * stdout.
		 */
		for (i = 0; i < p.count; i++)
			p.fds[i].revents = 0;
	}
	return capture_poll_service(&p);
}

struct shutdown_result
finish_capture_state(int capture_failed, unsigned int timeout_ms)
{
	int final_flush;
	struct shutdown_result result = {.capture_failed = capture_failed};
	history_session.session_history.shutdown = 1;
	if (capture_failed)
		history_session.session_history.errors |= 64;
	final_flush = session_flush_counters(&history_session, 1);
	if (final_flush == -1) {
		session_flush_wait_room(&history_session,
		    monotonic_ns() + (uint64_t)timeout_ms * 1000000ULL);
		final_flush = session_flush_counters(&history_session, 1);
		if (final_flush == -1) {
			session_flush_discard(&history_session);
			log_warnx("unsaved final minute");
		}
	}
	int drain_result = db_shutdown(timeout_ms);
	analysis_runtime_destroy(&analysis_state.analysis_runtime_state);
	result.final_flush_submitted = final_flush == 0;
	struct db_writer_result writer_result =
	    history_session.db_writer_context.queue.result;
	result.database_worker_stopped = writer_result.worker_stopped;
	result.database_drain_complete = drain_result == 0 &&
	    writer_result.drain_complete &&
	    history_session.db_writer_context.queue.count == 0 &&
	    !history_session.db_writer_context.queue.busy;
	result.database_cancelled = writer_result.cancelled ||
	    history_session.db_writer_context.queue.cancel_requested;
	result.flush_successes = writer_result.committed;
	result.flush_attempts = history_session.flush_attempts;
	result.flush_failures = history_session.flush_failures;
	result.write_failures = writer_result.failed;
	result.lost_jobs = writer_result.discarded;
	result.lost_packets = writer_result.lost_packets;
	result.queue_rejections = writer_result.queue_rejections;
	result.payload_rejections = writer_result.payload_rejections;
	result.queue_highwater = writer_result.queue_highwater;
	result.payload_highwater = writer_result.payload_highwater;
	result.flush_highwater_ms = history_session.db_flush_highwater_ms;
	result.output_drops = terminal.output_drops;
	result.source_record_limit = accounting.source_capacity.record_limit;
	result.source_limit_rejections =
	    accounting.source_capacity.limit_rejections;
	result.source_tracking_incomplete =
	    accounting.source_capacity.tracking_incomplete ||
	    accounting.source_tracking_alloc_failures != 0;
	result.rollover_events = accounting.rollover_events;
	result.accounting_rejection_events =
	    accounting.accounting_rejection_events;
	return result;
}

/*
 * A step of the capture loop that held it up for a second or more: the
 * dispatch gap and processing lag on Health show such pauses; this says
 * which step it was.
 */
static void
loop_slow(const char *step, uint64_t start)
{
	static struct log_limit limit;
	uint64_t elapsed = monotonic_ns() - start;

	if (elapsed < 1000000000ULL)
		return;
	/* The live screen is stderr: keep it for the report at the end. */
	if (live_mode)
		diagnostic_emit(&diagnostic_events,
		    "capture loop: %s took %.1f s", step,
		    (double)elapsed / 1e9);
	else
		log_limited(&limit, monotonic_ns(),
		    "capture loop: %s took %.1f s", step,
		    (double)elapsed / 1e9);
}

/*
 * Analysis runs in this loop once a second, without a thread of its own:
 * a pass takes a few milliseconds (measured at 2,500 requests a second in
 * 3.38.0). It stops for good after a failure.
 */
static void
analysis_step(uint64_t now)
{
	static uint64_t due;
	static int stopped;
	int result;

	if (stopped || now < due)
		return;
	due = now + (uint64_t)ANALYSIS_INTERVAL * 1000000000ULL;
	result = analysis_runtime_iteration(
	    &analysis_state.analysis_runtime_state);
	if (result == 0)
		return;
	stopped = 1;
	if (result > 0)
		return;
	if (live_mode)
		diagnostic_emit(&diagnostic_events, "analysis stopped after "
						    "a failure");
	else
		log_warnx("analysis stopped after a failure");
}

/*
 * The reference files after GeoIP: its freshness, then the ASN ranges,
 * PeeringDB, the kinds and the registration ranges. -1 on a failure.
 */
static int
capture_references(void)
{
	if (strcmp(options.geoip_path, DEFAULT_GEOIP) == 0)
		reference_info_changed(DEFAULT_GEOIP ".info", geoip_changed,
		    sizeof(geoip_changed));
	/* Not the DB-IP file: the GeoLite fallback, or none. */
	if (!options.geoip_set)
		(void)reference_freshness("DB-IP country database",
		    "setup-dbip.sh",
		    strcmp(options.geoip_path, DEFAULT_GEOIP) == 0,
		    (time_t)geoip.mmdb.metadata.build_epoch, 45, time(NULL));
	asn_deprecated();
	log_detail("loading ASN ranges");
	if (asn_load() == -1)
		return -1;
	if (strcmp(options.asn_mode, "off") != 0)
		asn_file_time = file_time(options.asn_mode);
	if (peeringdb_provision() == -1 ||
	    reference_clouds_load(&cloud_table, options.cloud_path,
		DEFAULT_CLOUDS, &cloud_file) == -1 ||
	    reference_registry_load(&registry_table, options.registry_path,
		DEFAULT_REGISTRY, &registry_file) == -1)
		return -1;
	return 0;
}

/*
 * The screen output, diagnostics, the writer's queue, the live terminal
 * and analysis. On a failure what this set up is undone here, and -1.
 */
static int
capture_ui_setup(int live)
{
	ui_output_init(&terminal.output);
	terminal.output_disabled = 0;
	ui_context_init(&ui_context);
	ui_context.peeringdb =
	    peeringdb_table.count != 0 ? &peeringdb_table : NULL;
	ui_context.clouds = cloud_table.count != 0 ? &cloud_table : NULL;
	diagnostic_init(&diagnostic_events);
	if (history_session.proc == NULL &&
	    session_flush_prepare(&history_session) == -1) {
		ui_output_destroy(&terminal.output);
		diagnostic_destroy(&diagnostic_events);
		return -1;
	}
	if (live && live_terminal_setup(&terminal) == -1) {
		ui_output_destroy(&terminal.output);
		diagnostic_destroy(&diagnostic_events);
		db_writer_context_destroy(&history_session.db_writer_context);
		log_warnx("cannot configure live terminal: %s",
		    strerror(errno));
		return -1;
	}
	if (analysis_bridge_prepare(&analysis_state) != 0) {
		log_warnx("unable to prepare analysis");
		analysis_runtime_destroy(
		    &analysis_state.analysis_runtime_state);
		(void)db_shutdown(DB_DRAIN_TIMEOUT_MS);
		live_terminal_restore(&terminal);
		return -1;
	}
	return 0;
}

/*
 * Startup, from the terminal probes to analysis: -1 when a step fails,
 * with the capture, the writer and GeoIP closed as far as they were open.
 */
static int
capture_startup(int live)
{
	int opened = 0;	/* 1: the database writer, 2: and GeoIP */

	/* isatty may issue terminal ioctls; cache both probes before pledge. */
	terminal.stdin_tty = isatty(STDIN_FILENO);
	terminal.stdout_tty = isatty(STDOUT_FILENO);
	terminal.plain = options.output_mode == OUTPUT_PLAIN;
	memory_budget_setup();
	if (options.no_tracking) {
		accounting_set_tracking(&accounting, 0,
		    coordinator_clock.time(NULL));
		log_info("address tracking off");
	}
	log_detail("opening packet capture");
	if (capture_open() == -1)
		return -1;
	if (capture_session_separate(&capture_state,
		options.capture_file[0] != '\0', packet_record, NULL) == -1 ||
	    control_setup() == -1 ||
	    capture_session_drop_privileges(options.db_path) == -1)
		goto fail;
	log_detail("starting database writer");
	/* A large final minute may take longer than the drain timeout. */
	history_session.drain_busy_ms = DB_DRAIN_BUSY_MS;
	if (db_open_writer() == -1)
		goto fail;
	opened = 1;
	log_detail("opening GeoIP database");
	if (geoip_open(&geoip, options.geoip_path) == -1)
		goto fail;
	opened = 2;
	if (capture_references() == -1)
		goto fail;
	reference_accounting_setup(&accounting, &cloud_table, &registry_table);
	history_session.last_flush = (uint64_t)coordinator_clock.time(NULL);
	accounting.mem_minute = now_minute();
	log_detail("applying sandbox");
	if (apply_sandbox(SANDBOX_CAPTURE,
		live && (terminal.stdin_tty || terminal.stdout_tty)) == -1 ||
	    capture_ui_setup(live) == -1)
		goto fail;
	return 0;

fail:
	capture_close();
	if (opened >= 2)
		geoip_close(&geoip);
	if (opened >= 1)
		db_close();
	return -1;
}

/* Health's dispatch gap: the longest time between two batches. */
static void
capture_note_gap(uint64_t batch_start)
{
	uint64_t gap = capture_state.last_dispatch_ns != 0 ?
	    batch_start - capture_state.last_dispatch_ns :
	    0;

	if (gap > capture_state.max_gap_ns)
		capture_state.max_gap_ns = gap;
	capture_state.last_dispatch_ns = batch_start;
	/* Marks the minutes this pause touched, not the rest of the run. */
	session_flush_note_gap(&history_session, gap, realtime_us());
}

/* Health's batch figures, after one batch. */
static void
capture_note_batch(uint64_t batch_start, uint64_t batch_end, int rc)
{
	capture_state.batch_ms = (batch_end - batch_start) / 1000000ULL;
	if (batch_end - batch_start > capture_state.max_duration_ns)
		capture_state.max_duration_ns = batch_end - batch_start;
	capture_state.dispatches++;
	if (rc == CAPTURE_BATCH)
		capture_state.full_batches++;
}

/*
 * Records from the capture process, batch after batch while the schedule
 * allows: -1 when the channel fails. The end of a capture file stops the
 * capture.
 */
static int
capture_dispatch(int ready)
{
	uint64_t mono_now = monotonic_ns(), work_start, batch_start;
	unsigned int batches = 0;
	int rc, failed = 0;

	if (!capture_schedule_due(&capture_schedule, mono_now, ready))
		return 0;
	work_start = mono_now;
	capture_schedule_begin(&capture_schedule, mono_now);
	do {
		batch_start = monotonic_ns();
		capture_note_gap(batch_start);
		rc = capture_channel_dispatch(&capture_state.channel,
		    packet_record, NULL);
		capture_session_sync_stats(&capture_state);
		if (rc == CAPTURE_CHANNEL_END) {
			log_info("capture file complete");
			stop_requested = 1;
			break;
		}
		capture_note_batch(batch_start, monotonic_ns(), rc);
		batches++;
		capture_schedule_result(&capture_schedule, rc);
		if (rc < 0) {
			log_warnx("%s", capture_state.channel.error);
			polls.live_polling.gap_epoch++;
			failed = 1;
			break;
		}
		if (options.verbose)
			log_info("capture batch of %d records", rc);
	} while (!stop_requested &&
	    capture_schedule_continue(&capture_schedule, batches, work_start,
		monotonic_ns()));
	loop_slow("capture dispatch", work_start);
	return failed ? -1 : 0;
}

/*
 * The rest of a pass: the schedule's sample, the polling check, the
 * address store, the minute, analysis, then the live screen and its
 * requests. Returns the time, read once a pass.
 */
static time_t
capture_housekeeping(int live)
{
	uint64_t mono_now = monotonic_ns(), step;
	time_t now;

	(void)capture_schedule_sample(&capture_schedule, mono_now,
	    accounting.packets_accounted);
	step = monotonic_ns();
	poll_capture_check(mono_now);
	loop_slow("polling check", step);
	step = monotonic_ns();
	accounting_service_sources(&accounting);
	loop_slow("address service", step);
	step = monotonic_ns();
	session_flush_advance(&history_session, realtime_us(), mono_now);
	loop_slow("minute close", step);
	step = monotonic_ns();
	analysis_step(step);
	loop_slow("analysis", step);
	now = coordinator_clock.time(NULL);
	if (live && !terminal.output_disabled &&
	    capture_schedule_redraw(&capture_schedule, mono_now,
		terminal.redraw_requested || terminal.resize_requested,
		(uint64_t)options.update_interval * 1000000000ULL)) {
		step = monotonic_ns();
		live_redraw();
		loop_slow("live redraw", step);
		terminal.redraw_requested = 0;
	}
	if (live)
		live_requests();
	return now;
}

/*
 * The minute changed with no packet to close it: without a history
 * session the counters close it here. -1 when they cannot be queued.
 */
static int
capture_rollover(void)
{
	uint64_t old_minute = accounting.mem_minute;
	int flushed = 1;

	if (old_minute == 0 || old_minute == now_minute())
		return 0;
	/* An active history session closes the minute itself. */
	if (!history_session.session_history.active) {
		flushed = session_flush_counters(&history_session, 1);
		if (flushed == 0)
			accounting.mem_minute = now_minute();
	}
	if (flushed == -1)
		return -1;
	log_detail("idle minute advance old_minute=%llu new_minute=%llu",
	    (unsigned long long)old_minute, (unsigned long long)now_minute());
	return 0;
}

/* A state change: syslog, or kept for the end when the screen is stderr. */
static void
capture_event(void *context, int priority, const char *line)
{
	(void)context;
	if (live_mode)
		diagnostic_emit(&diagnostic_events, "%s", line);
	else if (priority == LOG_WARNING)
		log_warnx("%s", line);
	else
		log_info("%s", line);
}

/* The periodic counter flush, statistics and the once-a-minute sample. */
static void
capture_periodic(time_t now, time_t *last_stats, time_t *last_disk)
{
	if ((uint64_t)now - history_session.last_flush >= FLUSH_INTERVAL) {
		if (session_flush_counters(&history_session, 0) == -1)
			log_detail("periodic counters retained for retry");
		history_session.last_flush = (uint64_t)now;
	}
	if (now - *last_stats >= FLUSH_INTERVAL) {
		if (options.verbose)
			capture_stats("periodic");
		*last_stats = now;
	}
	/*
	 * Free space for ntpgeoctl, as the live display samples it to draw
	 * Health, and what goes to syslog.
	 */
	if (now - *last_disk >= 60) {
		struct ui_health_view sample;

		collect_ui_health(&sample);
		log_events_check(&capture_events, &sample, monotonic_ns(), now);
		*last_disk = now;
	}
}

/* After the loop: the terminal restored, the writer drained, the report. */
static int
capture_finish(int live, int fatal)
{
	struct shutdown_result final_shutdown;
	int report_failed;

	if (live && !terminal.output_disabled)
		printf("\n");
	live_terminal_restore(&terminal);
	final_shutdown = finish_capture_state(fatal, DB_DRAIN_TIMEOUT_MS);
	capture_session_stop_line(&capture_state, fatal, stop_signal,
	    options.capture_file[0] != '\0', accounting.packets_accounted,
	    (uint64_t)capture_uptime(), &final_shutdown);
	report_failed = shutdown_report_database(log_detail_stream(),
	    &final_shutdown,
	    options.output_mode == OUTPUT_PLAIN || ui_context.monochrome ?
		SHUTDOWN_STYLE_PLAIN :
		capture_report_style) == -1;
	ui_output_destroy(&terminal.output);
	diagnostic_flush(&diagnostic_events, log_stream());
	diagnostic_destroy(&diagnostic_events);
	db_writer_context_destroy(&history_session.db_writer_context);
	control_close(&control);
	capture_close();
	geoip_close(&geoip);
	db_close();
	return shutdown_exit_status(&final_shutdown) || report_failed;
}

int
run_capture(int live)
{
	time_t last_stats = 0, last_disk = 0, now;
	int fatal = 0, ready;

	live_mode = live;
	capture_report_style = shutdown_report_detect_style(stderr, 0);
	log_events_init(&capture_events, capture_event, NULL);
	if (capture_startup(live) == -1)
		return 1;
	log_detail("startup complete; starting capture in 1 second");
	sleep(1);
	capture_schedule_init(&capture_schedule, monotonic_ns(),
	    accounting.packets_accounted);
	capture_start_ns = monotonic_ns();
	session_flush_begin(&history_session, realtime_us(), capture_start_ns);
	if (capture_channel_start(&capture_state.channel) == -1) {
		log_warnx("cannot start capture process");
		fatal = 1;
		stop_requested = 1;
	}
	while (!stop_requested) {
		ready = capture_poll_ready(live);
		if (ready == -1 || (!stop_requested &&
		    capture_dispatch(ready) == -1)) {
			fatal = 1;
			break;
		}
		if (stop_requested)
			break;
		now = capture_housekeeping(live);
		if (capture_rollover() == -1) {
			fatal = 1;
			break;
		}
		capture_periodic(now, &last_stats, &last_disk);
	}
	return capture_finish(live, fatal);
}

/* ASN rows are refreshed on every ASN-page render so counters never age out. */

/*
 * The only styling step: sanitize/clip plain rows first, then append closed
 * trusted SGR. Keep the existing clear-frame prefix and frame-write transport.
 * Header=3 rows, footer=1; one terminal row remains free to avoid scrolling.
 */

/* Health: the database writer's queue and commits. */
static void
health_writer(struct ui_health_view *v)
{
	v->backlog = history_session.db_writer_context.queue.count;
	v->flush_ms = history_session.db_last_flush_ms;
	v->dropped = history_session.db_jobs_dropped;
	v->queue_peak = history_session.db_backlog_highwater;
	v->duration_peak = history_session.db_flush_highwater_ms;
	v->lost_packets = history_session.db_packets_lost;
	v->rejected = history_session.db_queue_rejections;
	v->commits_ok = history_session.flush_successes;
	v->commits_failed = history_session.flush_failures;
	v->minutes_complete = history_session.minutes_complete;
	v->minutes_closed = history_session.minutes_closed;
}

/* Health: the address store, its memory budget and the seen store. */
static void
health_sources(struct ui_health_view *v, time_t now)
{
	const struct source_store *store = &accounting.live_source_store;
	const struct live_source *oldest = source_store_oldest(store);

	v->growth_backlog = source_store_backlog(store);
	v->growth_units = store->last_units;
	v->callback_units = accounting.source_growth_callback_max_units;
	v->retired_bytes = store->retired_bytes;
	v->blocks = store->blocks;
	v->index_bytes = store->index_bytes;
	v->index_failures = store->allocation_failures;
	v->release_failures = store->release_failures;
	v->growth_last_ns = accounting.source_growth_last_ns;
	v->growth_max_ns = accounting.source_growth_max_ns;
	v->release_last_ns = accounting.source_release_last_ns;
	v->release_max_ns = accounting.source_release_max_ns;
	v->retained_sources = store->count;
	v->source_budget = accounting.source_budget_bytes;
	v->source_evictions = accounting.source_evictions;
	v->source_refused = accounting.source_budget_refused;
	v->source_budget_short = accounting.source_budget_short;
	v->source_covers_s = oldest != NULL && now >= oldest->last_seen ?
	    (uint64_t)(now - oldest->last_seen) :
	    0;
	v->source_limit = accounting.source_capacity.record_limit;
	v->source_rejections = accounting.source_capacity.limit_rejections;
	v->source_failures = accounting.source_tracking_alloc_failures;
	v->seen_count =
	    accounting.seen != NULL ? seen_store_count(accounting.seen) : 0;
	v->seen_bytes =
	    accounting.seen != NULL ? seen_store_bytes(accounting.seen) : 0;
	v->seen_expired = accounting.seen_expired;
	v->seen_estimate =
	    accounting.tracking_disabled ? accounting.estimate_total : 0;
	v->block_bytes = sizeof(struct source_block);
	v->node_bytes = sizeof(struct source_node);
	v->record_bytes = sizeof(struct live_source);
}

/* Health: the packet counters, accounting and the rejection reasons. */
static void
health_counters(struct ui_health_view *v)
{
	const struct packet_counters *c = &accounting.packet_counts;

	v->seen = c->seen;
	v->recognized = c->recognized;
	v->valid = c->data + c->control + c->private_msgs;
	v->data = c->data;
	v->control = c->control;
	v->private_packets = c->private_msgs;
	v->invalid = c->invalid;
	v->truncated = c->truncated;
	v->requests = c->requests;
	v->accounted = accounting.packets_accounted;
	v->accounting_failed = accounting.packets_accounting_failed;
	v->rejected_parse = c->rejected;
	v->capture_truncated = c->capture_truncated;
	v->ignored = c->ignored;
	v->ipv6_data = accounting.packets_ipv6;
	v->asn_unknown = accounting.asn_unknown;
	v->asn_failures = accounting.asn_tracking_alloc_failures;
	v->protocol_reasons[0] = c->ntp_version;
	v->protocol_reasons[1] = c->ntp_mode;
	v->protocol_reasons[2] = c->ntp_stratum;
	v->protocol_reasons[3] = c->ntp_short;
	v->protocol_reasons[4] = c->ntp_format;
	v->protocol_reasons[5] = c->capture_short;
	v->parser_reasons[0] = c->dlt + c->link;
	v->parser_reasons[1] = c->ipv4_header;
	v->parser_reasons[2] = c->ipv4_length;
	v->parser_reasons[3] = c->ipv4_protocol;
	v->parser_reasons[4] = c->ipv4_udp;
	v->parser_reasons[5] = c->ipv6_header;
	v->parser_reasons[6] = c->ipv6_extension;
	v->parser_reasons[7] = c->ipv6_fragment;
	v->parser_reasons[8] = c->ipv6_udp;
}

/* Health: BPF, the link and filter, and the capture loop's timings. */
static void
health_capture(struct ui_health_view *v)
{
	struct capture_io *io = &capture_state.io;
	struct pcap_stat ps;
	int dlt = capture_io_datalink(io);

	v->bpf_available = capture_io_is_open(io) &&
	    capture_io_stats(io, &ps) == 0;
	v->bpf_recv = v->bpf_available ? ps.ps_recv : 0;
	v->bpf_drop = v->bpf_available ? ps.ps_drop : 0;
	v->bpf_locked = capture_io_locked(io);
	v->ipv6 = dlt == DLT_PPP_ETHER || dlt == DLT_PPP || dlt == DLT_LOOP ||
		dlt == DLT_EN10MB ?
	    "enabled" :
	    "unavailable";
	v->filter =
	    capture_io_filter_installed(io) ? "udp dst 123" : "not installed";
	v->wait_mode = capture_io_fd(io) == -1 ? "timer" : "poll+timer";
	v->dlt = dlt;
	v->wait_ms = capture_io_wait_timeout_ms(io);
	v->uptime = (uint64_t)capture_uptime();
	v->dispatches = capture_state.dispatches;
	v->full_batches = capture_state.full_batches;
	v->gap_max_ns = capture_state.max_gap_ns;
	v->batch_ms = capture_state.batch_ms;
	v->duration_max_ns = capture_state.max_duration_ns;
	v->buffer_req = options.bpf_buffer_size;
	v->buffer_eff = capture_io_effective_buffer(io);
	v->lag_ms = capture_state.lag_ms;
	v->lag_peak_ms = capture_state.max_lag_ms;
}

/*
 * Health: the database's size, free space and how fast it falls, the
 * oldest stored minute and retention.
 */
static void
health_disk(struct ui_health_view *v, time_t now)
{
	static struct disk_trend disk_trend;
	struct database_usage usage;
	uint64_t oldest_minute = history_session.db_oldest_minute;
	double disk_rate = 0;
	time_t disk_window = 0;
	int disk_low;

	database_usage(options.db_path, &usage);
	disk_low = database_disk_low(&usage);
	if (usage.disk_known) {
		disk_trend_add(&disk_trend, now, usage.free_bytes);
		/* Full within a day counts as low: the header warns too. */
		if (disk_trend_best(&disk_trend, &disk_rate, &disk_window) ==
			0 &&
		    disk_rate > 0 &&
		    (double)usage.free_bytes / disk_rate < DISK_TREND_DAY)
			disk_low = 1;
	}
	v->db_file_bytes = usage.file_bytes;
	v->db_wal_bytes = usage.wal_bytes;
	v->db_known = usage.file_known;
	v->disk_free_bytes = usage.free_bytes;
	v->disk_total_bytes = usage.total_bytes;
	v->disk_known = usage.disk_known;
	v->disk_low = disk_low;
	v->disk_rate = disk_rate;
	v->disk_window = disk_window;
	v->db_directory_shared = usage.directory_shared;
	v->oldest_known = oldest_minute != 0;
	v->oldest_age_minutes =
	    oldest_minute != 0 && (uint64_t)now / 60 > oldest_minute ?
	    (uint64_t)now / 60 - oldest_minute :
	    0;
	v->purge_behind = history_session.db_purge_behind;
	v->retention_minutes = retention_minutes();
}

/* Health: the reference files, their dates and sizes. */
static void
health_references(struct ui_health_view *v)
{
	v->peeringdb = peeringdb_status;
	v->peeringdb_file_time = peeringdb_file_time;
	v->geoip_type = geoip.opened ? geoip.mmdb.metadata.database_type : NULL;
	v->geoip_built = geoip.opened ? geoip.mmdb.metadata.build_epoch : 0;
	v->geoip_changed = geoip_changed;
	v->asn_ranges = asn_table.count;
	v->asn_file_time = asn_file_time;
	v->asn_off = strcmp(options.asn_mode, "off") == 0;
	v->asn_changed = asn_table.changed;
	v->asn_malformed = asn_table.malformed;
	v->asn_unrouted = asn_table.unrouted;
	v->clouds = cloud_file.status;
	v->cloud_file_time = cloud_file.time;
	v->registry = registry_file.status;
	v->registry_file_time = registry_file.time;
	v->registry_ranges = registry_table.v4_count + registry_table.v6_count;
	v->registry_fetched = registry_table.fetched;
	v->registry_changed = registry_table.changed;
}

/* Health: how long analysis takes and how old its last result is. */
static void
health_analysis(struct ui_health_view *v, time_t now)
{
	time_t age = analysis_state.analysis_last_completed &&
		now >= analysis_state.analysis_last_completed ?
	    now - analysis_state.analysis_last_completed :
	    0;

	v->analysis_available = analysis_state.analysis_last_completed != 0;
	v->analysis_ms = analysis_state.analysis_last_ms;
	v->analysis_peak_ms = analysis_state.analysis_highwater_ms;
	v->analysis_peak_polling_ms = analysis_state.analysis_peak_polling_ms;
	v->analysis_peak_copy_ms = analysis_state.analysis_peak_copy_ms;
	v->analysis_age = age;
	if ((double)age > analysis_age_highwater)
		analysis_age_highwater = (double)age;
	v->analysis_age_peak_s = analysis_age_highwater;
}

void
collect_ui_health(struct ui_health_view *result)
{
	struct ui_health_view view;
	time_t now = coordinator_clock.time(NULL);
	size_t i;
	int degraded;

	memset(&view, 0, sizeof(view));
	health_writer(&view);
	health_sources(&view, now);
	health_counters(&view);
	accounting_discrepancies(&accounting, view.gaps);
	accounting_phase4_discrepancies(&accounting, view.phase4_gaps);
	health_capture(&view);
	health_disk(&view, now);
	health_references(&view);
	health_analysis(&view, now);
	degraded = view.accounting_failed != 0 || view.dropped != 0 ||
	    view.commits_failed != 0 ||
	    !source_tracking_complete(view.source_failures,
		view.source_rejections) ||
	    view.asn_failures != 0 || view.bpf_drop != 0;
	for (i = 0; i < sizeof(view.gaps) / sizeof(view.gaps[0]); i++)
		if (view.gaps[i] != 0)
			degraded = 1;
	view.health = degraded ? "LOSS/FAILURE" :
	    view.disk_low      ? "DISK LOW" :
	    view.bpf_available && view.analysis_available ? "OK" :
							    "WAITING/UNKNOWN";
	*result = view;
}

void
live_redraw(void)
{
	struct live_view_sample sample_storage, *sample = &sample_storage;
	struct ui_health_view health;
	const struct analysis_result *snapshot;

	live_sample_collect(sample);
	/*
	 * Every page shows a loss warning in its header, so health is always
	 * collected.
	 */
	collect_ui_health(&health);
	sample->monotonic_now = monotonic_ns();

	/* Hold a snapshot reference while rendering. */
	snapshot = analysis_bridge_acquire(&analysis_state);
	live_view_render(&terminal, sample, snapshot, &health);
	analysis_bridge_release((struct analysis_result *)snapshot);
}

/* The live display's sample of the live state, for live and ntpgeoctl. */
void
live_sample_collect(struct live_view_sample *sample)
{
	memset(sample, 0, sizeof(*sample));
	sample->wall_now = coordinator_clock.time(NULL);
	/* Capture one short-lived live snapshot. */
	sample->asof_ns = monotonic_ns();
	accounting_phase4_copy(&accounting, &sample->phase4);
	sample->total = accounting.packets_accounted;
	sample->v4 = accounting.packets_ipv4;
	sample->v6 = accounting.packets_ipv6;
	sample->mode3_requests = accounting.packet_counts.requests;
	sample->unknown = accounting.live_unknown;
	sample->source_total = accounting.live_source_store.count;
	sample->source_failures = accounting.source_tracking_alloc_failures;
	sample->source_rejections = accounting.source_capacity.limit_rejections;
	sample->asn_unknown = accounting.asn_unknown;
	sample->asn_failures = accounting.asn_tracking_alloc_failures;
	sample->asn_malformed = asn_table.malformed;
	sample->asn_unrouted = asn_table.unrouted;
	memcpy(sample->countries, accounting.live_mem,
	    sizeof(sample->countries));
	accounting_country_copy(&accounting, sample->country_stats);
	sample->capture_start_ns = capture_start_ns;
	sample->uptime = capture_uptime();
	sample->data_sample = capture_schedule.instant_qps;
	sample->plain = options.output_mode == OUTPUT_PLAIN;
	sample->auto_layout = options.output_mode == OUTPUT_AUTO;
	sample->compact_layout = options.output_mode == OUTPUT_COMPACT ||
	    options.output_mode == OUTPUT_PLAIN;
	sample->version = VERSION;
	sample->monotonic_now = monotonic_ns();
}

/* What the report commands need from the command line. */
struct report_context
report_context_from_options(void)
{
	return (struct report_context){.db_path = options.db_path,
	    .geoip_path = options.geoip_path,
	    .registry_path = options.registry_path,
	    .asn_mode = options.asn_mode,
	    .version = VERSION,
	    .filters = {options.filter_country, options.filter_asn,
		options.filter_family}};
}

/* NTPGEO_SOURCE_LIMIT, from before -M: still read, with a warning. */
static void
source_limit_env(void)
{
	const char *value = getenv("NTPGEO_SOURCE_LIMIT");

	if (value == NULL)
		return;
	log_warnx("NTPGEO_SOURCE_LIMIT is deprecated and will go; "
		  "use -M to bound address memory");
	if (source_capacity_parse(value,
		&accounting.source_capacity.record_limit) == -1)
		log_warnx("ignoring invalid NTPGEO_SOURCE_LIMIT=%s", value);
}

__dead static void
usage(void)
{
	options_usage(stderr);
	exit(1);
}

/*
 * Before capture detaches: the checks that need no packet filter, so their
 * errors still reach the terminal and rcctl(8).
 */
static int
capture_preflight(void)
{
	struct capture_child_identity id;
	char error[PATH_MAX * 3 + 160], warning[PATH_MAX + 80];
	uid_t uid;
	gid_t gid;

	if (if_nametoindex(options.iface_name) == 0) {
		log_warnx("interface %s not found", options.iface_name);
		return -1;
	}
	if (access(options.geoip_path, R_OK) == -1) {
		log_warn("cannot open GeoIP database %s", options.geoip_path);
		return -1;
	}
	if (geteuid() != 0)
		return 0;
	if (capture_child_identity(&id) == -1) {
		log_warnx("user %s does not exist; install the ntpgeo package",
		    CAPTURE_CHILD_USER);
		return -1;
	}
	if (capture_session_database_owner(options.db_path, &uid, &gid, error,
		sizeof(error), warning, sizeof(warning)) == -1) {
		log_warnx("%s", error);
		return -1;
	}
	return 0;
}

int
main(int argc, char **argv)
{
	struct report_context reports;
	int status;

	/* ntpgeoctl is a hard link to this program, as ntpctl is to ntpd. */
	if (strcmp(getprogname(), "ntpgeoctl") == 0)
		return ctl_main(argc, argv);
	/*
	 * The database holds client addresses: owner-only files from the start.
	 */
	(void)umask(077);
	options_init(&options);
	if (argc < 2)
		usage();
	if (argc == 2 && strcmp(argv[1], "-V") == 0) {
		printf("ntpgeo %s\n", VERSION);
		return 0;
	}
	source_limit_env();
	if (options_parse(&options, argc, argv, VERSION, &status) == -1)
		return status;
	/*
	 * The DB-IP file appears with ntpgeo-dbip; until then the old one,
	 * for every command (reports name it in their sandbox too).
	 */
	if (!options.geoip_set && access(options.geoip_path, R_OK) == -1 &&
	    access(FALLBACK_GEOIP, R_OK) == 0)
		strlcpy(options.geoip_path, FALLBACK_GEOIP,
		    sizeof(options.geoip_path));
	reports = report_context_from_options();
	report_retention_note();
	/* No report parses a file as root (vacuum drops by itself). */
	if (options.command != COMMAND_CAPTURE &&
	    options.command != COMMAND_LIVE &&
	    options.command != COMMAND_VACUUM &&
	    capture_session_drop_for_report(options.db_path) == -1)
		return 1;

	switch (options.command) {
	case COMMAND_CAPTURE:
	case COMMAND_LIVE:
		capture_signals_setup();
		/*
		 * capture on an interface is a daemon: it detaches and logs to
		 * syslog, unless -d keeps it in the foreground. live and
		 * replays of a capture file always stay.
		 */
		if (options.command == COMMAND_CAPTURE && !options.debug &&
		    options.capture_file[0] == '\0') {
			if (capture_preflight() == -1)
				return 1;
			log_init(0, LOG_DAEMON);
			if (daemon(1, 0) == -1)
				fatal("daemon");
		}
		log_setverbose(options.verbose);
		return run_capture(options.command == COMMAND_LIVE);
	case COMMAND_STATS:
		return report_stats(&reports, options.stats_window);
	case COMMAND_TOP:
		return report_top(&reports, options.hours, options.limit);
	case COMMAND_COUNTRIES:
		return report_countries(&reports);
	case COMMAND_COUNTRY:
		return report_country(&reports, options.country_code);
	case COMMAND_RATE:
		return report_rate(&reports, options.hours);
	case COMMAND_STATUS:
		return report_status(&reports);
	case COMMAND_VACUUM:
		return vacuum_run(options.db_path);
	case COMMAND_CLOUDS:
		return report_clouds(&reports, options.hours, options.limit,
		    options.cloud_path, options.peeringdb_path);
	}
	return 1;
}
