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
#ifndef NTPGEO_UI_RENDER_H
#define NTPGEO_UI_RENDER_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "association_model.h"
#include "ui_catalog.h"
#include "ui_format.h"
#include "ui_help.h"
#include "ui_presentation.h"
#include "ui_view_input.h"

const char *ui_protocol_mode_label(int);
const char *ui_protocol_stratum_label(int);

struct protocol_table {
	const char *title, *legend;
	const char *headers[7];
	char cells[17][7][64];
	int widths[7], rows, columns;
};

int live_frame_printf(struct ui_render_context *ctx, const char *fmt, ...)
    __attribute__((__format__(printf, 2, 3)));
/* "6 Health": a page's key and name, as its tab shows them. */
const char *ui_page_label(int page, char *out, size_t size);
void live_page_header(struct ui_render_context *ctx, const char *name,
    uint64_t uptime, int available);
void live_page_begin(struct ui_render_context *ctx, const char *name);
void live_help_page(struct ui_render_context *ctx);
void live_frame_append(struct ui_render_context *ctx, struct live_frame *frame,
    const char *text, size_t length);
void live_styled_row(struct ui_render_context *ctx, struct live_frame *frame,
    const char *row, enum ui_style style, int colors);
void live_frame_finish(struct ui_render_context *ctx, struct live_frame *frame);
void live_text(struct ui_render_context *ctx, const char *text);
void ui_search_status(struct ui_render_context *ctx, const char *summary);
uint64_t validation_total(struct ui_render_context *ctx,
    const struct validation_stats *stats);
int ui_rows(struct ui_render_context *ctx, const struct live_frame *frame);
void ui_pair(struct ui_render_context *ctx, const char *a, const char *value_a,
    const char *b, const char *value_b);
void ui_table_row(struct ui_render_context *ctx, char *line, size_t size,
    const char *const cells[], const int widths[], int columns,
    unsigned int numeric);
int ui_columns_width(struct ui_render_context *ctx, const int widths[],
    int count);
void ui_window_at(struct ui_render_context *ctx, struct live_frame *parent,
    struct live_frame *body, size_t *position, const char *keys);
void ui_validation_cells(struct ui_render_context *ctx,
    const struct validation_stats *stats, char cells[UI_VALIDATION_KEYS][128]);
void ui_outcome_rows(struct ui_render_context *ctx, const char *label,
    const struct validation_stats *stats);
void ui_validation_summary(struct ui_render_context *ctx,
    const char *const labels[], const struct validation_stats *const stats[],
    int rows);
/*
 * DAY: the last 24 hours' requests and packets by version (day_ring.h), the
 * numerators of packets per address, whose addresses are the last 24
 * hours'.
 */
void ui_version_rows(struct ui_render_context *ctx, const char *label,
    const struct version_stats *stats, const uint64_t day[DAY_RING_LANES],
    int ratio_available);
/*
 * Network detail: what PeeringDB says about asn, or that it is off or not
 * listed.
 */
void ui_peeringdb_rows(struct ui_render_context *ctx, uint32_t asn);
int ui_country_rows(const struct mem_country countries[NCOUNTRY],
    const struct obs_country stats[NCOUNTRY], uint64_t total,
    struct row rows[NCOUNTRY]);

/*
 * Version tables: one row per country or network. Cells 0-3 are addresses
 * using NTPv1-NTPv4, 4 is Old ver%, 5-8 are packets per address by version.
 */
#define UI_VERSION_IDS 5
#define UI_VERSION_CELLS (2 * (NTP_VERSION_MAX - 1) + 1)
void ui_version_cells(struct ui_render_context *ctx,
    const struct version_stats *stats, const uint64_t day[DAY_RING_LANES],
    uint64_t total, int sources_complete, char cells[UI_VERSION_CELLS][32]);
typedef void ui_version_identity(struct ui_render_context *ctx,
    const void *data, size_t row, char cells[UI_VERSION_IDS][128],
    const uint64_t **day,
    const struct version_stats **stats, uint64_t *total);
/*
 * Ranked tables (version and validation views): rows already in the
 * table's sort order; s, S and r change it (ui_context.c).
 */
#define UI_RANKED_MAX 16
typedef void ui_ranked_row(struct ui_render_context *ctx, const void *data,
    size_t index, char cells[UI_RANKED_MAX][128]);
struct ui_ranked_layout {
	int table;
	const char *const *headers; /* Rank first */
	int columns;
	unsigned int numeric; /* right-aligned columns */
	/*
	 * name shrinks to fit; fallback replaces a name that does not fit, or
	 * -1
	 */
	int name, fallback;
	int group_first, group_last; /* dropped together, first, or -1 */
	/* then dropped one at a time; the sorted column never */
	const int *drop;
	int drops;
	const char *empty, *not_shown, *omitted;
	const void *data;
	ui_ranked_row *row;
};
void ui_ranked_table(struct ui_render_context *ctx,
    const struct ui_ranked_layout *layout, size_t count, size_t *offset);
void ui_sort_header(struct ui_render_context *ctx, int table, int column,
    const char *name, char *out, size_t size);
void ui_sort_mark(struct ui_render_context *ctx, int table,
    const char *const headers[], const int widths[], int columns,
    unsigned int numeric);

struct ui_version_layout {
	int table;
	const char *const *headers; /* identity headers, rank first */
	int ids; /* identity columns, at most UI_VERSION_IDS */
	unsigned int numeric_ids; /* right-aligned identity columns */
	int name; /* column that shrinks to fit */
	int fallback; /* shown instead of a name that does not fit, or -1 */
	int optional; /* identity column dropped first, or -1 */
	int sources_complete;
	const char *empty, *not_shown;
	const void *data;
	ui_version_identity *identity;
};
void ui_version_table(struct ui_render_context *ctx,
    const struct ui_version_layout *layout, size_t count, size_t *offset);
typedef void ui_validation_identity(struct ui_render_context *ctx,
    const void *data, size_t row, char cells[UI_VERSION_IDS][128],
    const struct validation_stats **stats);
struct ui_validation_layout {
	int table;
	const char *const *headers; /* identity headers, rank first */
	int ids;
	unsigned int numeric_ids;
	int name, fallback, optional;
	const char *empty, *not_shown;
	const void *data;
	ui_validation_identity *identity;
};
void ui_validation_table(struct ui_render_context *ctx,
    const struct ui_validation_layout *layout, size_t count, size_t *offset);
void ui_table(struct ui_render_context *ctx, const char *const headers[],
    char cells[][8][64], int rows, int columns, unsigned int numeric);

void traffic_country_cells(struct ui_render_context *ctx, const struct row *row,
    uint64_t total, int sources_complete, char cells[5][128]);
void traffic_source_cells(struct ui_render_context *ctx,
    const struct live_source *source, uint64_t total, char cells[6][128]);
void render_country_page(struct ui_render_context *ctx, const struct row *rows,
    int nrows, uint64_t total, const uint64_t diagnostics[10]);
void render_sources_page(struct ui_render_context *ctx,
    const struct analysis_result *snapshot,
    const struct live_source *const *sources, int nsources, uint64_t total,
    const uint64_t diagnostics[10]);
void render_country_alternate(struct ui_render_context *ctx,
    const struct analysis_result *snapshot);
void render_country_versions(struct ui_render_context *ctx,
    const struct row *rows, int nrows, int sources_complete);
void render_live_rates_page(struct ui_render_context *ctx,
    const struct analysis_result *snapshot);
/* Cells 0-8 are the original columns; 9 to 12 are NTPv1 to NTPv4 packets. */
#define NETWORKS_CELLS 13
void networks_cells(struct ui_render_context *ctx, const struct live_asn *asn,
    size_t rank, uint64_t total, char cells[NETWORKS_CELLS][128]);
void networks_original(struct ui_render_context *ctx, const char *original);
void networks_alternate(struct ui_render_context *ctx,
    const struct analysis_result *snapshot);
void render_page2(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, uint64_t total, uint64_t unknown,
    uint64_t failures);
void protocol_tables(struct ui_render_context *ctx,
    const struct phase4_stats *stats, const uint64_t data[NTP_VERSION_MAX],
    uint64_t mode_total, uint64_t strata_total,
    struct protocol_table tables[3]);
uint64_t protocol_matrix_value(struct ui_render_context *ctx,
    const struct phase4_stats *stats, int row, int col);
void render_live_ntp_page(struct ui_render_context *ctx,
    const struct phase4_stats *stats, uint64_t asof_ns, uint64_t start_ns,
    int sources_complete);
/* The Health summary, or the technical sections when d is on. */
void health_body(struct ui_render_context *ctx,
    const struct ui_health_view *view);
void health_window(struct ui_render_context *ctx, struct live_frame *parent,
    struct live_frame *body);
void health_coarse_ms(struct ui_render_context *ctx, char *dst, size_t size,
    uint64_t value, int available);

#endif
