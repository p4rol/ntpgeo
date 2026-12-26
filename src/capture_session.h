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
#ifndef NTPGEO_CAPTURE_SESSION_H
#define NTPGEO_CAPTURE_SESSION_H

#include <sys/types.h>

#include <stdint.h>
#include <time.h>

#include "capture_channel.h"
#include "capture_io.h"
#include "packet_counters.h"
#include "shutdown_report.h"

/*
 * The main process's side of capture: opening the capture, handing it to the
 * unprivileged capture process, receiving its records over the channel, the
 * dispatch timing and kernel drop counters, the capture report, and dropping
 * root once the capture process holds BPF.
 */
struct capture_session {
	struct capture_io io;
	struct capture_channel channel;
	pid_t child_pid;
	/* Dispatch timing */
	uint64_t dispatches, full_batches, last_dispatch_ns, max_gap_ns,
	    max_duration_ns, batch_ms;
	double lag_ms, max_lag_ms;
	/*
	 * Kernel drop baselines: capture gaps for polling, deltas for the
	 * report
	 */
	uint32_t poll_last_drop, poll_last_ifdrop;
	uint64_t poll_last_capture_check;
	uint32_t stats_last_bpf_drop;
	time_t stats_last_bpf_time;
};

#define CAPTURE_SESSION_INITIALIZER {.channel = {.fd = -1}, .child_pid = -1}

/* What the capture report shows besides the session's own counters. */
struct capture_report_counts {
	struct packet_counters counts;
	uint64_t accounted, failed, minute;
	uint32_t requested_buffer;
};

/*
 * Forks the capture process for the open capture and waits for its HELLO;
 * records that arrive meanwhile go to record.
 */
int capture_session_separate(struct capture_session *, int offline,
    void (*record)(void *, const struct capture_record *), void *context);
void capture_session_sync_stats(struct capture_session *);
/* Asks the capture process for current kernel counters before reporting. */
void capture_session_final_stats(struct capture_session *);
void capture_session_end_child(struct capture_session *);
/*
 * Records the delivery lag of one packet; returns 1 when it arrived too late
 * for its interval to count as polling evidence.
 */
int capture_session_lag(struct capture_session *, double delivered,
    double captured);
/* At most once a second: 1 when the kernel drop counters moved (a gap). */
int capture_session_drops_changed(struct capture_session *, uint64_t now_ns);
void capture_session_report(struct capture_session *, const char *reason,
    const struct capture_report_counts *, enum shutdown_report_style);
/* Detached: the one line a stopping capture leaves in syslog. */
void capture_session_stop_line(struct capture_session *, int fatal,
    int stop_signal, int from_file, uint64_t packets, uint64_t uptime,
    const struct shutdown_result *);
/*
 * The database directory's owner, who the main process becomes when run as
 * root; -1 with a message (and the fix) when that would be root or the files
 * have another owner. warning is set when others can read the directory.
 */
int capture_session_database_owner(const char *db_path, uid_t *uid, gid_t *gid,
    char *error, size_t size, char *warning, size_t warning_size);
/* As root: become that owner, or fail. Not root: nothing to do. */
int capture_session_drop_privileges(const char *db_path);
/*
 * The same for a report run as root, quietly: it reads the database and
 * the reference files as the database owner, as capture does.
 */
int capture_session_drop_for_report(const char *db_path);

#endif
