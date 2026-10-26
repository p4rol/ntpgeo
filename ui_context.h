#ifndef NTPGEO_UI_CONTEXT_H
#define NTPGEO_UI_CONTEXT_H

#include <stddef.h>
#include <stdint.h>

struct live_asn;
struct live_source;
struct analysis_result;
struct row;

/* The live display's pages, in key and tab order. Code names pages, never
 * numbers, so reordering them is a change here only. */
enum ui_page {
	UI_PAGE_COUNTRY = 1,
	UI_PAGE_NETWORKS,
	UI_PAGE_SOURCES,
	UI_PAGE_PROTOCOL,
	UI_PAGE_POPULATION,
	UI_PAGE_HEALTH,
	UI_PAGE_COUNT = UI_PAGE_HEALTH
};

static inline int ui_page_next(int page) { return page % UI_PAGE_COUNT + 1; }
static inline int ui_page_previous(int page) { return page > 1 ? page - 1 : UI_PAGE_COUNT; }
/* Pages with a / search over their main table. */
static inline int ui_page_searchable(int page) { return page == UI_PAGE_COUNTRY || page == UI_PAGE_NETWORKS || page == UI_PAGE_SOURCES; }

enum { UI_SEARCH_MAX = 48 };
enum asn_sort_mode { ASN_SORT_PACKETS, ASN_SORT_SOURCES, ASN_SORT_SHARE,
    ASN_SORT_ACTIVE5, ASN_SORT_PACKET_SOURCE };

struct ui_context {
	int page, help_visible, monochrome, escape_help;
	enum asn_sort_mode sort_mode;
	int aliases_enabled;
	int ntp_view, asn_view, country_view;
	/* Country page: traffic_* scroll the ranking; traffic_detail_view shows one country. */
	int traffic_detail_view;
	/* Sources page */
	int source_detail_visible;
	size_t source_row_offset, source_row_count, source_detail_offset, source_detail_scroll;
	/* Health page: traffic rates and source activity */
	int rates_view;
	size_t rates_offset;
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
	/* / search, indexed by page; editing names the page being typed. */
	char search[UI_PAGE_COUNT + 1][UI_SEARCH_MAX];
	int search_editing, escape_search, escape_was_editing;
	char escape_text[UI_SEARCH_MAX];
	size_t escape_offset;
	struct live_source *source_filter;
	size_t source_filter_capacity;
	size_t help_scroll;
};

void ui_context_init(struct ui_context *);
int ui_context_next_page(struct ui_context *);
int ui_context_previous_page(struct ui_context *);
int ui_asn_compare(enum asn_sort_mode, const struct live_asn *, const struct live_asn *);
void ui_asn_sort(struct ui_context *, struct live_asn *, size_t);
void ui_context_destroy(struct ui_context *);
void ui_context_prepare_networks(struct ui_context *, const struct analysis_result *, uint64_t *);

int ui_search_match(const char *needle, const char *text);
const char *ui_context_search(const struct ui_context *, int page);
int ui_context_filter_rows(const struct ui_context *, const struct row *, int, struct row *);
int ui_context_filter_sources(struct ui_context *, const struct live_source *, int,
    const struct live_source **);
void ui_context_escape_begin(struct ui_context *);
int ui_context_escape_sequence(struct ui_context *);
void ui_context_scroll_help(struct ui_context *, int direction, size_t page_rows);
/* Up/Down (direction -1/1) and Page Up/Down (-2/2) in whatever view is
 * shown: returns UI_ACTION_REDRAW when the view moved. */
int ui_context_scroll(struct ui_context *, int direction, size_t page_rows);

enum ui_action { UI_ACTION_REDRAW = 1, UI_ACTION_STOP = 2, UI_ACTION_INVALIDATE = 4 };
int ui_context_key(struct ui_context *, unsigned char);

#endif
