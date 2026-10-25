#ifndef NTPGEO_UI_RENDER_H
#define NTPGEO_UI_RENDER_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ui_view_input.h"
#include "ui_format.h"
#include "ui_presentation.h"
#include "ui_catalog.h"
#include "ui_help.h"
#include "association_model.h"

const char *ui_protocol_mode_label(int);
const char *ui_protocol_stratum_label(int);

struct protocol_table {
	const char *title, *legend;
	const char *headers[7];
	char cells[17][7][64];
	int widths[7], rows, columns;
};

int live_frame_printf(struct ui_render_context *ctx, const char *fmt, ...);
void live_page_header(struct ui_render_context *ctx, const char *name, time_t now, uint64_t uptime, int available);
void live_page_begin(struct ui_render_context *ctx, const char *name);
void live_help_page(struct ui_render_context *ctx);
void live_frame_append(struct ui_render_context *ctx, struct live_frame *frame, const char *text, size_t length);
void live_styled_row(struct ui_render_context *ctx, struct live_frame *frame, const char *row, enum ui_style style, int colors);
void live_frame_finish(struct ui_render_context *ctx, struct live_frame *frame);
void live_text(struct ui_render_context *ctx, const char *text);
void ui_search_status(struct ui_render_context *ctx, const char *summary);
void ui_count_pair(struct ui_render_context *ctx, const char *label, uint64_t value, const char *other, uint64_t second);
uint64_t validation_total(struct ui_render_context *ctx, const struct validation_stats *stats);
int ui_rows(struct ui_render_context *ctx, const struct live_frame *frame);
void ui_pair(struct ui_render_context *ctx, const char *a, const char *value_a, const char *b, const char *value_b);
void ui_table_row(struct ui_render_context *ctx, char *line, size_t size, const char *const cells[],     const int widths[], int columns, unsigned int numeric);
int ui_columns_width(struct ui_render_context *ctx, const int widths[], int count);
void ui_window_at(struct ui_render_context *ctx, struct live_frame *parent, struct live_frame *body, size_t *position,     const char *keys);
void ui_window(struct ui_render_context *ctx, struct live_frame *parent, struct live_frame *body);
void ui_validation_rows(struct ui_render_context *ctx, const char *label, const struct validation_stats *stats);
void ui_version_rows(struct ui_render_context *ctx, const char *label, const struct version_stats *stats, int ratio_available);
void ui_table(struct ui_render_context *ctx, const char *const headers[], char cells[][8][64], int rows, int columns, unsigned int numeric);

void traffic_country_cells(struct ui_render_context *ctx, const struct row *row, uint64_t total, int sources_complete, char cells[5][128]);
void traffic_source_cells(struct ui_render_context *ctx, const struct live_source *source, uint64_t total, char cells[6][128]);
void render_country_page(struct ui_render_context *ctx, const struct row *rows, int nrows, uint64_t total,
    const uint64_t diagnostics[10]);
void render_sources_page(struct ui_render_context *ctx, const struct analysis_result *snapshot,
    const struct live_source *sources, int nsources, uint64_t total, const uint64_t diagnostics[10]);
void render_country_alternate(struct ui_render_context *ctx, const struct analysis_result *snapshot);
void render_live_rates_page(struct ui_render_context *ctx, const struct analysis_result *snapshot);
/* Cells 0-8 are the original columns; 9 and 10 are NTPv4 and NTPv3 packets. */
#define NETWORKS_CELLS 11
void networks_cells(struct ui_render_context *ctx, const struct live_asn *asn, size_t rank, uint64_t total, char cells[NETWORKS_CELLS][128]);
void networks_original(struct ui_render_context *ctx, const char *original);
void networks_alternate(struct ui_render_context *ctx, const struct analysis_result *snapshot);
void render_page2(struct ui_render_context *ctx, const struct analysis_result *snapshot, uint64_t total, uint64_t unknown, uint64_t failures);
void protocol_tables(struct ui_render_context *ctx, const struct phase4_stats *stats, const uint64_t data[NTP_VERSION_MAX],     uint64_t mode_total, uint64_t strata_total, struct protocol_table tables[3]);
uint64_t protocol_matrix_value(struct ui_render_context *ctx, const struct phase4_stats *stats, int row, int col);
void render_live_ntp_page(struct ui_render_context *ctx, const struct phase4_stats *stats, uint64_t asof_ns, uint64_t start_ns, int sources_complete);
void health_start(struct ui_render_context *ctx, const struct ui_health_view *view);
void health_finish(struct ui_render_context *ctx, const struct ui_health_view *view);
void health_window(struct ui_render_context *ctx, struct live_frame *parent, struct live_frame *body);
void health_gap_rows(struct ui_render_context *ctx, const uint64_t values[], int count, const char *title, const char *const labels[]);
void health_coarse_ms(struct ui_render_context *ctx, char *dst, size_t size, uint64_t value, int available);
void render_live_population_page(struct ui_render_context *ctx, const struct analysis_result *snapshot);
void render_live_model_page(struct ui_render_context *ctx, const struct analysis_result *snapshot);
void render_live_polling_page(struct ui_render_context *ctx, const struct analysis_result *snapshot);
void population_association_format_range(struct ui_render_context *ctx, char *dst, size_t size, const struct association_range *range);

#endif
