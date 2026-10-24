#ifndef NTPGEO_UI_CONTEXT_H
#define NTPGEO_UI_CONTEXT_H

#include <stddef.h>
#include <stdint.h>

struct live_asn;
struct analysis_result;
enum asn_sort_mode { ASN_SORT_PACKETS, ASN_SORT_SOURCES, ASN_SORT_SHARE,
    ASN_SORT_ACTIVE5, ASN_SORT_PACKET_SOURCE };

struct ui_context {
	int page, help_visible, monochrome, escape_help;
	enum asn_sort_mode sort_mode;
	int aliases_enabled;
	int ntp_view, asn_view, country_view;
	int traffic_rates_view, traffic_detail_view;
	int asn_detail_visible, ntp_detail_visible, health_detail_visible;
	int population_detail_visible, population_bucket_view, population_poll_view, population_model_view;
	size_t selected_row, scroll_row, selected_column, detail_scroll;
	size_t traffic_detail_offset, traffic_detail_scroll, traffic_row_offset, traffic_row_count;
	size_t asn_row_offset, asn_detail_scroll;
	size_t ntp_row_offset, ntp_col_offset;
	size_t health_row_offset, population_row_offset;
	struct live_asn *sort_cache;
	size_t sort_cache_count, sort_cache_capacity;
	uint64_t cache_generation;
};

void ui_context_init(struct ui_context *);
int ui_context_next_page(struct ui_context *);
int ui_context_previous_page(struct ui_context *);
int ui_asn_compare(enum asn_sort_mode, const struct live_asn *, const struct live_asn *);
void ui_asn_sort(struct ui_context *, struct live_asn *, size_t);
void ui_context_destroy(struct ui_context *);
void ui_context_prepare_networks(struct ui_context *, const struct analysis_result *, uint64_t *);

enum ui_action { UI_ACTION_REDRAW = 1, UI_ACTION_STOP = 2, UI_ACTION_INVALIDATE = 4 };
int ui_context_key(struct ui_context *, unsigned char);

#endif
