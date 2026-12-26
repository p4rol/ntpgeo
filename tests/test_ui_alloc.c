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
#include <assert.h>

#include "../src/ui_render.h"
#include "check.h"

void *__real_malloc(size_t);
void *__real_realloc(void *, size_t);
void __real_free(void *);
void *__wrap_malloc(size_t);
void *__wrap_realloc(void *, size_t);
void *__wrap_reallocarray(void *, size_t, size_t);
void __wrap_free(void *);

static size_t calls, fail_at, outstanding;
static void *owned[4096];

static size_t
slot(void *pointer)
{
	size_t i;
	for (i = 0; i < sizeof(owned) / sizeof(owned[0]); i++)
		if (owned[i] == pointer)
			return i;
	abort();
}

static int
fail(void)
{
	calls++;
	return fail_at != 0 && calls == fail_at;
}

void *
__wrap_malloc(size_t size)
{
	if (fail())
		return NULL;
	void *result = __real_malloc(size);
	if (result != NULL) {
		owned[slot(NULL)] = result;
		outstanding++;
	}
	return result;
}

void *
__wrap_realloc(void *pointer, size_t size)
{
	size_t index;
	if (fail())
		return NULL;
	index = slot(pointer);
	void *result = __real_realloc(pointer, size);
	if (result != NULL) {
		if (pointer == NULL)
			outstanding++;
		owned[index] = result;
	}
	return result;
}

/* reallocarray(3) is realloc after an overflow check: tracked the same way. */
void *
__wrap_reallocarray(void *pointer, size_t count, size_t size)
{
	if (size != 0 && count > SIZE_MAX / size)
		return NULL;
	return __wrap_realloc(pointer, count * size);
}

void
__wrap_free(void *pointer)
{
	if (pointer != NULL) {
		owned[slot(pointer)] = NULL;
		CHECK(outstanding != 0);
		outstanding--;
	}
	__real_free(pointer);
}

static size_t
attempt(const struct ui_context *initial, const struct ui_view_input *view,
    size_t failure)
{
	int rc;
	struct ui_context ui = *initial;
	struct live_frame frame = {0};
	struct ui_render_context ctx = {&frame, &ui, view};
	struct ui_view_input before = *view;
	calls = 0;
	fail_at = failure;
	rc = ui_page_dispatch(&ctx);
	live_frame_finish(&ctx, &frame);
	size_t count = calls;
	fail_at = 0;
	CHECK(ctx.frame == &frame);
	CHECK(memcmp(view, &before, sizeof(before)) == 0);
	if (failure == 0)
		CHECK(rc == 0 && !frame.failed && frame.data != NULL);
	else
		CHECK(frame.failed && count >= failure);
	free(frame.data);
	/* Orders and sort keys the frame allocated belong to the context. */
	if (ui.source_order != initial->source_order)
		free(ui.source_order);
	if (ui.source_ranks != initial->source_ranks)
		free(ui.source_ranks);
	if (ui.network_ranks != initial->network_ranks)
		free(ui.network_ranks);
	if (ui.rank_keys != initial->rank_keys)
		free(ui.rank_keys);
	if (ui.sort_entries != initial->sort_entries)
		free(ui.sort_entries);
	if (ui.sort_scratch != initial->sort_scratch)
		free(ui.sort_scratch);
	if (ui.sort_cache != initial->sort_cache)
		free(ui.sort_cache);
	CHECK(outstanding == 0);
	return count;
}

int
main(void)
{
	size_t injected;
	int page;
	int variant;
	struct analysis_result snapshot = {0}, before;
	struct live_asn asn = {.asn = 1, .packets = 10, .sources = 1};
	struct live_source source = {.packets = 10, .asn = 1};
	struct row country = {.country = "US",
	    .count = 10,
	    .sources = 1,
	    .pct = 100};
	struct ui_view_input view = {0};
	source.family = AF_INET;
	CHECK(inet_pton(AF_INET, "192.0.2.1", &source.addr4) == 1);
	snapshot.start_ns = 1000000000;
	snapshot.asof_ns = 3601000000000;
	snapshot.sources = &source;
	snapshot.source_count = snapshot.source_total = 1;
	snapshot.asns = &asn;
	snapshot.asn_count = snapshot.asn_total = 1;
	snapshot.requests = snapshot.countries[0].total = 10;
	strlcpy(snapshot.countries[0].code, "US", CODELEN);
	snapshot.country_stats[0].versions.packets[4] = 10;
	snapshot.country_stats[0].validation.outcomes[0] = 10;
	view.environment = (struct ui_environment){.width = 237,
	    .height = 62,
	    .version = "test",
	    .colors = 1,
	    .terminal_controls = 1,
	    .monotonic_now = snapshot.asof_ns};
	view.analysis = &snapshot;
	view.phase4 = &snapshot.phase4;
	view.sources_complete = 1;
	view.traffic = (struct ui_traffic_view){.rows = &country,
	    .nrows = 1,
	    .sources = &source,
	    .nsources = 1,
	    .total = 10,
	    .requests = 1,
	    .wide = 1};
	view.networks = (struct ui_networks_view){&asn, 1, 10, 0, 0};
	view.health = (struct ui_health_view){.health = "OK",
	    .ipv6 = "enabled",
	    .filter = "udp dst 123",
	    .wait_mode = "poll+timer",
	    .block_bytes = 24592};
	before = snapshot;
	injected = 0;
	for (page = 1; page <= UI_PAGE_COUNT; page++)
		for (variant = 0; variant < 7; variant++) {
			size_t allocations;
			size_t i;
			struct ui_context ui;
			ui_context_init(&ui);
			ui.page = page;
			if (page == UI_PAGE_COUNTRY) {
				ui.traffic_detail_view = variant == 1;
				ui.country_view = variant >= 2 && variant <= 3 ?
				    variant - 1 :
				    0;
				if (variant == 4)
					strlcpy(ui.search[UI_PAGE_COUNTRY],
					    "us",
					    sizeof(ui.search[UI_PAGE_COUNTRY]));
			} else if (page == UI_PAGE_NETWORKS) {
				ui.asn_view = variant % 3;
				ui.asn_detail_visible = variant == 3;
			} else if (page == UI_PAGE_SOURCES) {
				ui.source_detail_visible = variant == 1;
				if (variant == 2)
					strlcpy(ui.search[UI_PAGE_SOURCES],
					    "192",
					    sizeof(ui.search[UI_PAGE_SOURCES]));
			} else if (page == UI_PAGE_PROTOCOL) {
				ui.ntp_view = variant % 4;
				ui.ntp_detail_visible = variant >= 4;
			} else if (page == UI_PAGE_HEALTH) {
				ui.health_detail_visible = variant % 2;
				ui.rates_view = variant == 2;
			}
			if (variant == 6)
				ui.help_visible = 1;
			allocations = attempt(&ui, &view, 0);
			for (i = 1; i <= allocations; i++) {
				attempt(&ui, &view, i);
				injected++;
			}
		}
	CHECK(memcmp(&snapshot, &before, sizeof(snapshot)) == 0);
	struct ui_context cache;
	ui_context_init(&cache);
	uint64_t total;
	calls = 0;
	fail_at = 1;
	ui_context_prepare_networks(&cache, &snapshot, &total);
	fail_at = 0;
	CHECK(cache.sort_cache_count == 0 && cache.sort_cache == NULL &&
	    total == 10);
	ui_context_prepare_networks(&cache, &snapshot, &total);
	CHECK(cache.sort_cache_count == 1 && cache.sort_cache[0].asn == 1);
	ui_context_destroy(&cache);
	CHECK(outstanding == 0);
	printf("UI allocation failure propagation passed: %zu injected "
	       "positions, no leaks\n",
	    injected);
	return 0;
}
