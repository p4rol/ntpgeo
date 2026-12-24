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
#ifndef NTPGEO_UI_VIEW_INPUT_H
#define NTPGEO_UI_VIEW_INPUT_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "analysis_snapshot.h"
#include "ui_context.h"
#include "ui_frame.h"
#include "ui_row.h"

enum {
	UI_SOURCE_CACHE_MAX = 1024
};

struct ui_environment {
	int width, height, terminal_controls, colors;
	time_t wall_now;
	uint64_t monotonic_now, uptime;
	int capture_started;
	const char *version;
};

struct ui_traffic_view {
	const struct row *rows;
	int nrows;
	const struct live_source *sources;
	int nsources;
	uint64_t total, requests;
	double elapsed, data_sample;
	int wide;
	uint64_t diagnostics[10];
};

struct ui_networks_view {
	const struct live_asn *rows;
	int count;
	uint64_t total, unknown, allocation_failures;
};

/* Acquired values only; renderer has no source-store or service dependency. */
struct ui_health_view {
	const char *health, *ipv6, *filter, *wait_mode;
	int bpf_available, analysis_available, dlt, wait_ms;
	uint64_t uptime, retained_sources, seen, recognized, valid, data,
	    control, private_packets;
	uint64_t invalid, truncated, requests, accounted, accounting_failed,
	    rejected_parse, capture_truncated, ignored, ipv6_data;
	uint64_t backlog, flush_ms, dropped, queue_peak, duration_peak,
	    lost_packets, rejected, commits_ok, commits_failed;
	/* Minutes written whole this run, of the minutes closed. */
	uint64_t minutes_complete, minutes_closed;
	uint64_t source_failures, asn_unknown, asn_failures, asn_malformed,
	    asn_unrouted;
	size_t source_limit;
	uint64_t source_rejections;
	/* Address memory budget, addresses dropped, age of the oldest kept. */
	uint64_t source_budget, source_evictions, source_covers_s,
	    source_refused;
	int source_budget_short;
	/* The 24-hour record: addresses, its memory, records expired. */
	uint64_t seen_count, seen_bytes, seen_expired;
	/* With tracking off: the estimate of the last 24 hours' addresses. */
	uint64_t seen_estimate;
	/* BPF's counters start with the capture: drops are this run's. */
	uint64_t gaps[8], phase4_gaps[5], bpf_recv, bpf_drop;
	uint64_t blocks, index_bytes, retired_bytes, growth_backlog,
	    growth_units, callback_units;
	uint64_t block_bytes, node_bytes, record_bytes;
	uint64_t growth_last_ns, growth_max_ns, release_last_ns, release_max_ns,
	    index_failures, release_failures;
	uint64_t dispatches, full_batches, gap_max_ns, batch_ms,
	    duration_max_ns, buffer_req, buffer_eff;
	double lag_ms, lag_peak_ms, analysis_ms, analysis_peak_ms,
	    analysis_age_peak_s;
	/* The peak analysis pass: polling and copy parts of it. */
	double analysis_peak_polling_ms, analysis_peak_copy_ms;
	time_t analysis_age;
	uint64_t protocol_reasons[6], parser_reasons[9];
	/*
	 * The database file and its WAL, and its file system's space; known
	 * says whether stat/statvfs succeeded. disk_low sets the header
	 * warning.
	 */
	uint64_t db_file_bytes, db_wal_bytes, disk_free_bytes, disk_total_bytes;
	int db_known, disk_known, disk_low, db_directory_shared;
	/*
	 * How fast free space falls, bytes a second, over disk_window seconds
	 * (a day, or an hour until a day is measured; 0 while measuring).
	 */
	double disk_rate;
	int64_t disk_window;
	/* Minutes since the oldest kept; deletion of old data behind. */
	uint64_t oldest_age_minutes;
	int oldest_known, purge_behind;
	/* History kept: capture retention. */
	unsigned int retention_minutes;
	/*
	 * The capture descriptor takes inbound packets only, rejects writes and
	 * is locked against changes.
	 */
	int bpf_locked;
	/* PeeringDB names: "loaded", "off", "not found" or "unreadable". */
	const char *peeringdb;
	/* Cloud ranges, the same words, and their file's time. */
	const char *clouds;
	time_t cloud_file_time;
	/*
	 * Registration ranges, the same words; how many, their date and the
	 * file's time.
	 */
	const char *registry, *registry_fetched, *registry_changed;
	uint64_t registry_ranges;
	time_t registry_file_time;
	/*
	 * Lookup data: the MaxMind database's type and build time (0 unknown),
	 * the IPtoASN ranges loaded and its file's time, and the PeeringDB
	 * file's time; all read at startup.
	 */
	const char *geoip_type;
	/* "2.1%" since the previous network file and country database. */
	const char *asn_changed, *geoip_changed;
	uint64_t geoip_built, asn_ranges;
	time_t asn_file_time, peeringdb_file_time;
	int asn_off;
};

struct ui_view_input {
	struct ui_environment environment;
	const struct analysis_result *analysis;
	const struct phase4_stats *phase4;
	uint64_t asof_ns, start_ns;
	int sources_complete;
	struct ui_traffic_view traffic;
	struct ui_networks_view networks;
	struct ui_health_view health;
};

struct ui_render_context {
	struct live_frame *frame;
	struct ui_context *ui;
	const struct ui_view_input *view;
};

static inline void
ui_view_input_init(struct ui_view_input *view)
{
	if (view != NULL)
		*view = (struct ui_view_input){0};
}

int ui_page_country_render(struct ui_render_context *);
int ui_page_sources_render(struct ui_render_context *);
int ui_page_networks_render(struct ui_render_context *);
int ui_page_protocol_render(struct ui_render_context *);
int ui_page_health_render(struct ui_render_context *);
int ui_page_kinds_render(struct ui_render_context *);
int ui_page_dispatch(struct ui_render_context *);

#endif
