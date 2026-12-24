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
#include <sys/stat.h>

#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "capture_child.h"
#include "capture_schedule.h"
#include "capture_session.h"
#include "polling_stats.h"
#include "log.h"
#include "ui_format.h"

/*
 * Shared per-packet bookkeeping around the outcome; delivered and captured
 * are wall-clock seconds (delivered <= 0 when unknown).
 */
int
capture_session_lag(struct capture_session *cs, double delivered,
    double captured)
{
	if (delivered <= 0.0)
		return 0;
	cs->lag_ms = capture_delivery_lag_ms(delivered, captured);
	if (cs->lag_ms > cs->max_lag_ms)
		cs->max_lag_ms = cs->lag_ms;
	return cs->lag_ms > POLL_LATE_SECONDS * 1000.0;
}

static void
report_section(const char *label, const struct shutdown_report_row *rows,
    size_t count, enum shutdown_report_style style)
{
	fprintf(log_detail_stream(), "  %s\n", label);
	(void)shutdown_report_table(log_detail_stream(), rows, count, style);
}

/* What the parser admitted, and what accounting made of it. */
static void
report_packets(const struct capture_report_counts *report,
    enum shutdown_report_style style)
{
	const struct packet_counters *c = &report->counts;
	struct shutdown_report_row admission[] = {
	    shutdown_count("Seen", c->seen, "Packets received by the parser"),
	    shutdown_count("UDP123", c->recognized,
		"Packets addressed to NTP port 123"),
	    shutdown_count("Ignored", c->ignored,
		"Valid packets not used for NTP accounting"),
	    shutdown_count("Rejected", c->rejected,
		"Packets rejected during parsing"),
	    shutdown_count("Truncated", c->truncated,
		"Packets cut short by capture or protocol limits")};
	struct shutdown_report_row accounting_rows[] = {
	    shutdown_count("Data", c->data, "NTP data packets"),
	    shutdown_count("Control", c->control, "NTP control packets"),
	    shutdown_count("Private", c->private_msgs, "NTP private packets"),
	    shutdown_count("Invalid", c->invalid,
		"Structurally invalid packets"),
	    shutdown_count("Accounted", report->accounted,
		"Packets included in totals"),
	    shutdown_count("Failures", report->failed,
		"Packets that could not be accounted")};

	report_section("Capture admission", admission,
	    sizeof(admission) / sizeof(admission[0]), style);
	report_section("Accounting", accounting_rows,
	    sizeof(accounting_rows) / sizeof(accounting_rows[0]), style);
}

/* The capture loop's timings, and the buffer the kernel gave. */
static void
report_capture(struct capture_session *cs,
    const struct capture_report_counts *report,
    enum shutdown_report_style style)
{
	char timeout[32];
	struct shutdown_report_row timing[] = {
	    shutdown_count("Dispatches", cs->dispatches,
		"Capture-loop dispatch count"),
	    shutdown_count("Full batches", cs->full_batches,
		"Dispatches that filled a batch"),
	    shutdown_milliseconds("Max gap", (double)cs->max_gap_ns / 1000000.0,
		"Longest capture polling gap"),
	    shutdown_milliseconds("Max dispatch",
		(double)cs->max_duration_ns / 1000000.0,
		"Longest packet-processing dispatch"),
	    shutdown_milliseconds("Max lag", cs->max_lag_ms,
		"Worst capture processing lag")};

	report_section("Capture timing", timing,
	    sizeof(timing) / sizeof(timing[0]), style);
	snprintf(timeout, sizeof(timeout), "%d ms",
	    capture_io_wait_timeout_ms(&cs->io));
	struct shutdown_report_row buffer[] = {
	    shutdown_count("Requested", report->requested_buffer,
		"Requested kernel capture buffer bytes"),
	    shutdown_count("Effective", capture_io_effective_buffer(&cs->io),
		"Buffer bytes actually provided by kernel"),
	    shutdown_text("Wait timeout", timeout, "Poll wait timeout")};
	report_section("Capture buffer", buffer,
	    sizeof(buffer) / sizeof(buffer[0]), style);
}

void
capture_session_report(struct capture_session *cs, const char *reason,
    const struct capture_report_counts *report,
    enum shutdown_report_style style)
{
	struct pcap_stat ps;
	uint32_t interval_drop = 0;

	if (!capture_io_is_open(&cs->io))
		return;
	fprintf(log_detail_stream(), "\nntpgeo: %s report\n", reason);
	report_packets(report, style);
	report_capture(cs, report, style);
	if (capture_io_stats(&cs->io, &ps) != 0)
		return;
	if (cs->stats_last_bpf_time != 0 &&
	    ps.ps_drop >= cs->stats_last_bpf_drop)
		interval_drop = ps.ps_drop - cs->stats_last_bpf_drop;
	cs->stats_last_bpf_drop = ps.ps_drop;
	cs->stats_last_bpf_time = time(NULL);
	struct shutdown_report_row kernel[] = {
	    shutdown_count("Received", ps.ps_recv,
		"Packets reported by the capture driver"),
	    shutdown_count("Dropped", ps.ps_drop,
		"Packets dropped by the capture driver"),
	    shutdown_count("New drops", interval_drop,
		"Drops since the previous report")};
	report_section("Kernel packet capture", kernel,
	    sizeof(kernel) / sizeof(kernel[0]), style);
	struct shutdown_report_row totals[] = {
	    shutdown_count("UDP123", report->counts.recognized,
		"Parsed NTP packets"),
	    shutdown_count("Accounted", report->accounted,
		"Packets included in data totals"),
	    shutdown_count("Current minute", report->minute,
		"Current UTC minute index")};
	report_section("Packet totals", totals,
	    sizeof(totals) / sizeof(totals[0]), style);
}

/*
 * Detached, the full reports are detail: this line is what stays in the
 * log, a warning when anything was lost.
 */
void
capture_session_stop_line(struct capture_session *cs, int fatal,
    int stop_signal, int from_file, uint64_t packets, uint64_t uptime,
    const struct shutdown_result *result)
{
	char line[256], count[32], elapsed[40], drops[32];
	struct pcap_stat ps;

	if (log_foreground())
		return;
	ui_format_count(count, sizeof(count), packets);
	ui_format_uptime(elapsed, sizeof(elapsed), uptime);
	ui_format_count(drops, sizeof(drops),
	    capture_io_is_open(&cs->io) && capture_io_stats(&cs->io, &ps) == 0 ?
		ps.ps_drop :
		0);
	shutdown_report_line(line, sizeof(line),
	    shutdown_report_reason(fatal, stop_signal, from_file), count,
	    elapsed, drops, result);
	if (fatal || shutdown_exit_status(result))
		log_warnx("%s", line);
	else
		log_info("%s", line);
}

int
capture_session_drops_changed(struct capture_session *cs, uint64_t now)
{
	struct pcap_stat ps;
	int changed = 0;
	if (now - cs->poll_last_capture_check < 1000000000ULL)
		return 0;
	cs->poll_last_capture_check = now;
	if (!capture_io_is_open(&cs->io) || capture_io_stats(&cs->io, &ps) != 0)
		return 0;
	if (ps.ps_drop != cs->poll_last_drop ||
	    ps.ps_ifdrop != cs->poll_last_ifdrop) {
		changed = 1;
	}
	cs->poll_last_drop = ps.ps_drop;
	cs->poll_last_ifdrop = ps.ps_ifdrop;
	return changed;
}

/*
 * Fork the capture process for the open capture and wait for its HELLO.
 * Afterwards this process holds no capture descriptor.
 */
int
capture_session_separate(struct capture_session *cs, int offline,
    void (*record)(void *, const struct capture_record *), void *context)
{
	struct pollfd pfd;
	pid_t pid;
	int fd, locked = capture_io_locked(&cs->io);
	if (capture_child_spawn(&cs->io, offline, &pid, &fd) == -1)
		return -1;
	cs->child_pid = pid;
	capture_channel_init(&cs->channel, fd);
	capture_io_release_handle(&cs->io);
	pfd = (struct pollfd){fd, POLLIN, 0};
	while (!cs->channel.hello_received) {
		int r = capture_channel_pending(&cs->channel) ?
		    1 :
		    poll(&pfd, 1, 5000);
		if (r == -1 && errno == EINTR)
			continue;
		if (r <= 0) {
			log_warnx("capture process did not start");
			return -1;
		}
		if (capture_channel_dispatch(&cs->channel, record, context) <
		    0) {
			log_warnx("%s", cs->channel.error);
			return -1;
		}
	}
	capture_io_attach_remote(&cs->io, fd, cs->channel.hello.dlt,
	    cs->channel.hello.wait_timeout_ms,
	    cs->channel.hello.effective_buffer,
	    (int)cs->channel.hello.filter_installed);
	cs->io.locked = locked;
	return 0;
}

void
capture_session_sync_stats(struct capture_session *cs)
{
	struct pcap_stat ps = {0};
	ps.ps_recv = cs->channel.stats.received;
	ps.ps_drop = cs->channel.stats.dropped;
	ps.ps_ifdrop = cs->channel.stats.interface_dropped;
	capture_io_set_remote_stats(&cs->io, &ps, cs->channel.stats.valid != 0);
}

static void
ignore_record(void *context, const struct capture_record *record)
{
	(void)context;
	(void)record;
}

/* Ask the capture process for current BPF counters before reporting them. */
void
capture_session_final_stats(struct capture_session *cs)
{
	int i;
	struct pollfd pfd = {cs->channel.fd, POLLIN, 0};
	unsigned int seen = cs->channel.stats_messages;
	if (cs->channel.fd < 0 || !cs->channel.hello_received ||
	    capture_channel_request_stats(&cs->channel) == -1)
		return;
	for (i = 0; i < 30 && cs->channel.stats_messages == seen; i++) {
		if (!capture_channel_pending(&cs->channel) &&
		    poll(&pfd, 1, 10) <= 0)
			continue;
		if (capture_channel_dispatch(&cs->channel, ignore_record,
			NULL) < 0)
			break;
	}
	capture_session_sync_stats(cs);
}

void
capture_session_end_child(struct capture_session *cs)
{
	int status;
	capture_channel_close(&cs->channel);
	if (cs->child_pid <= 0)
		return;
	/* Closing the channel is the shutdown signal; no kill(2) is needed. */
	status = capture_child_reap(cs->child_pid, 2000);
	if (status == -2)
		log_warnx("warning: capture process %ld did not exit",
		    (long)cs->child_pid);
	else if (status != 0)
		log_warnx("capture process exited with status %d", status);
	cs->child_pid = -1;
}

/*
 * The user the main process becomes when started as root: the owner of the
 * database directory, who must own the database files too. Root, or files
 * owned by someone else, are refused with the command that fixes it.
 */
int
capture_session_database_owner(const char *db_path, uid_t *uid, gid_t *gid,
    char *error, size_t size, char *warning, size_t warning_size)
{
	size_t i;
	char dir[PATH_MAX], path[PATH_MAX + 8];
	static const char *const suffixes[] = {"", "-wal", "-shm"};
	struct stat directory, file;
	char *slash;
	struct passwd *owner;
	if (warning_size != 0)
		warning[0] = '\0';
	if (strlcpy(dir, db_path, sizeof(dir)) >= sizeof(dir)) {
		snprintf(error, size, "database path too long");
		return -1;
	}
	slash = strrchr(dir, '/');
	if (slash != NULL && slash != dir)
		*slash = '\0';
	else if (slash == dir)
		dir[1] = '\0';
	else
		strlcpy(dir, ".", sizeof(dir));
	if (stat(dir, &directory) == -1) {
		snprintf(error, size, "database directory %s: %s", dir,
		    strerror(errno));
		return -1;
	}
	if (directory.st_uid == 0) {
		snprintf(error, size,
		    "database directory %s is owned by root; capture does not "
		    "keep root. "
		    "Fix: chown -R _ntpgeodb:_ntpgeodb %s && chmod 700 %s",
		    dir, dir, dir);
		return -1;
	}
	for (i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
		(void)snprintf(path, sizeof(path), "%s%s", db_path,
		    suffixes[i]);
		if (stat(path, &file) == 0 && file.st_uid != directory.st_uid) {
			snprintf(error, size,
			    "%s is not owned by the owner of %s. Fix: chown "
			    "uid %u %s",
			    path, dir, (unsigned int)directory.st_uid, path);
			return -1;
		}
	}
	if ((directory.st_mode & 077) != 0 && warning_size != 0)
		snprintf(warning, warning_size,
		    "database directory %s can be read by other users; chmod "
		    "700 %s",
		    dir, dir);
	/*
	 * The owner's primary group, not the directory's (often wheel in /tmp).
	 */
	owner = getpwuid(directory.st_uid);
	*uid = directory.st_uid;
	*gid = owner != NULL ? owner->pw_gid : directory.st_gid;
	return 0;
}

/*
 * Once the capture process holds BPF, nothing here needs root: become the
 * owner of the database directory. Not root: nothing to change.
 */
/* As root: become the database directory's owner, for good. */
static int
drop_to_database_owner(const char *db_path, int announce)
{
	char error[PATH_MAX * 3 + 160], warning[PATH_MAX + 80];
	uid_t uid;
	gid_t gid;
	if (geteuid() != 0)
		return 0;
	if (capture_session_database_owner(db_path, &uid, &gid, error,
		sizeof(error), warning, sizeof(warning)) == -1) {
		log_warnx("%s", error);
		return -1;
	}
	if (warning[0] != '\0')
		log_warnx("warning: %s", warning);
	if (setgroups(1, &gid) == -1 || setresgid(gid, gid, gid) == -1 ||
	    setresuid(uid, uid, uid) == -1) {
		log_warnx("cannot drop privileges: %s", strerror(errno));
		return -1;
	}
	/* Root must be gone for good, not only set aside. */
	if (uid != 0 && (setuid(0) != -1 || geteuid() == 0)) {
		log_warnx("cannot drop privileges: root still reachable");
		return -1;
	}
	if (announce)
		log_info("main process dropped privileges to uid=%u gid=%u "
			 "(database directory owner)",
		    (unsigned int)uid, (unsigned int)gid);
	return 0;
}

int
capture_session_drop_privileges(const char *db_path)
{
	return drop_to_database_owner(db_path, 1);
}

int
capture_session_drop_for_report(const char *db_path)
{
	return drop_to_database_owner(db_path, 0);
}
