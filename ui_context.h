#ifndef NTPGEO_UI_CONTEXT_H
#define NTPGEO_UI_CONTEXT_H

#include <stddef.h>

struct ui_context {
	int page, help_visible, monochrome, escape_help;
	int sort_mode, aliases_enabled;
	int ntp_view, asn_view, country_view;
	int traffic_rates_view, traffic_detail_view;
	int asn_detail_visible, ntp_detail_visible, health_detail_visible;
	int population_detail_visible, population_bucket_view, population_poll_view, population_model_view;
	size_t selected_row, scroll_row, selected_column, detail_scroll;
	size_t traffic_detail_offset, traffic_detail_scroll, traffic_row_offset, traffic_row_count;
	size_t asn_row_offset, asn_detail_scroll;
	size_t ntp_row_offset, ntp_col_offset;
	size_t health_row_offset, population_row_offset;
	void *sort_cache;
	size_t sort_cache_count, sort_cache_capacity;
};

void ui_context_init(struct ui_context *);
int ui_context_next_page(struct ui_context *);
int ui_context_previous_page(struct ui_context *);

#endif
