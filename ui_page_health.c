#include "ui_render.h"


void
health_coarse_ms(struct ui_render_context *ctx, char *dst, size_t size, uint64_t value, int available)
{
	(void)ctx;
	char number[32], text[64];
	if (!available) { ui_format_copy(dst, size, "N/A"); return; }
	if (value == 0) { ui_format_copy(dst, size, "0ms (coarse)"); return; }
	if (value < 1000) {
		ui_format_count(number, sizeof(number), value);
		snprintf(text, sizeof(text), "%sms", number); ui_format_copy(dst, size, text);
	} else ui_format_duration(dst, size, (double)value, UI_TIME_MS, 1);
}

static void
health_ipv6(struct ui_render_context *ctx, const struct ui_health_view *view)
{
	(void)ctx;
	char count[32], prefix[128], line[192];
	ui_format_count(count, sizeof(count), view->ipv6_data);
	snprintf(prefix, sizeof(prefix), "IPv6 decoder=%s DLT=%d BPF=%s", view->ipv6, view->dlt, view->filter);
	snprintf(line, sizeof(line), "%s observed data=%s", prefix, count);
	if (strlen(line) <= (size_t)ctx->view->environment.width) live_text(ctx, line);
	else { live_text(ctx, prefix); ui_pair(ctx, "Observed IPv6 data", count, NULL, NULL); }
}

void
health_gap_rows(struct ui_render_context *ctx, const uint64_t values[], int count, const char *title, const char *const labels[])
{
	(void)ctx;
	char number[32], line[512];
	strlcpy(line, title, sizeof(line));
	for (int i = 0; i < count; i++) {
		ui_format_count(number, sizeof(number), values[i]);
		strlcat(line, i ? " " : ": ", sizeof(line)); strlcat(line, labels[i], sizeof(line));
		strlcat(line, "=", sizeof(line)); strlcat(line, number, sizeof(line));
	}
	if (strlen(line) <= (size_t)ctx->view->environment.width) live_text(ctx, line);
	else {
		live_text(ctx, title);
		for (int i = 0; i < count; i++) ui_count_pair(ctx, labels[i], values[i], NULL, 0);
	}
}

static void
health_reason(struct ui_render_context *ctx, const char *label, uint64_t count, uint64_t denominator, const char *reason)
{
	(void)ctx;
	char number[32], percent[32];
	ui_format_count(number, sizeof(number), count);
	ui_format_percent(percent, sizeof(percent), denominator != 0 ?
	    100.0 * (double)count / (double)denominator : 0.0, denominator != 0);
	ui_pair(ctx, label, number, "Share", percent);
	live_frame_printf(ctx, "  %s\n", reason);
}

void
health_start(struct ui_render_context *ctx, const struct ui_health_view *view)
{
	(void)ctx;
	char age[64], duration[64];
	live_frame_printf(ctx, "Health: %s\n", view->health);
	health_ipv6(ctx, view);
	int sources_complete = source_tracking_complete(view->source_failures, view->source_rejections);
	if (view->source_limit != 0)
		ui_count_pair(ctx, "Address limit", view->source_limit, "Rejected tracking attempts", view->source_rejections);
	if (!sources_complete)
		live_text(ctx, "N/A: address tracking incomplete; packet totals are still complete.");
	if (ctx->ui->health_detail_visible) {
		live_text(ctx, ""); live_text(ctx, "PACKET OUTCOMES / ACCOUNTING");
		ui_count_pair(ctx, "Packets seen", view->seen, NULL, 0);
		live_text(ctx, "Callbacks, not raw BPF receive; no generic discarded-packet claim.");
		ui_count_pair(ctx, "Pre-NTP reject", view->rejected_parse, "Capture truncated", view->capture_truncated);
		ui_count_pair(ctx, "Ignored traffic", view->ignored, "UDP dst 123", view->recognized);
		health_reason(ctx, "Valid headers:", view->valid, view->recognized, "of UDP123; valid data/control/private are exclusive");
		health_reason(ctx, "Total invalid:", view->invalid, view->recognized, "of UDP123; diagnostic reasons overlap");
		health_reason(ctx, "Truncated:", view->truncated, view->recognized, "of UDP123; incomplete captured UDP payload");
		ui_count_pair(ctx, "Valid data", view->data, "Control", view->control);
		ui_count_pair(ctx, "Private", view->private_packets, "Requests (mode 3)", view->requests);
		live_text(ctx, "Mode3 requests are valid client headers before accounting.");
		ui_count_pair(ctx, "Data accounted", view->accounted, "Accounting failures", view->accounting_failed);
		live_text(ctx, "Successful memory accounting is not DB durability.");
	} else {
		ui_count_pair(ctx, "Accounting failures", view->accounting_failed, "DB write failures", view->commits_failed);
		ui_count_pair(ctx, "Address tracking failures", view->source_failures, "DB jobs dropped", view->dropped);
	}
	static const char *const first[] = {"seen", "UDP123", "data"}, *const second[] = {"country", "family", "source"}, *const third[] = {"mode/version", "data-strata"};
	health_gap_rows(ctx, view->gaps, 3, "Reconciliation gaps", first);
	health_gap_rows(ctx, view->gaps + 3, sources_complete ? 3 : 2, "Accounting gaps", second);
	if (!sources_complete) ui_count_pair(ctx, "Kept-address gap", view->gaps[5], NULL, 0);
	health_gap_rows(ctx, view->gaps + 6, 2, "Table gaps", third);
	if (ctx->ui->health_detail_visible) live_text(ctx, "All reconciliation gaps are absolute counts.");
	/* Current analysis formatting remains before the existing highwater write. */
	if (ctx->ui->health_detail_visible) {
		ui_format_duration(age, sizeof(age), (double)view->analysis_age, UI_TIME_S, view->analysis_available);
		ui_format_duration(duration, sizeof(duration), view->analysis_ms, UI_TIME_MS, view->analysis_available);
		ui_pair(ctx, "Analysis completion age (wall)", age, "Duration", duration);
	}
}

static void
health_performance(struct ui_render_context *ctx, const struct ui_health_view *view)
{
	(void)ctx;
	static const char *const headers[] = {"Metric", "Current", "Peak"};
	const char *labels[] = {"Dispatch time", "Processing lag", "DB commit", "Analysis duration", "Completion age (wall)"};
	char current[5][64], peak[5][64], line[256];
	int widths[] = {21, 7, 7};
	int dispatched = view->dispatches != 0, committed = view->commits_ok != 0 || view->commits_failed != 0;
	health_coarse_ms(ctx, current[0], sizeof(current[0]), view->batch_ms, dispatched);
	ui_format_duration(peak[0], sizeof(peak[0]), (double)view->duration_max_ns, UI_TIME_NS, dispatched || view->duration_max_ns != 0);
	ui_format_duration(current[1], sizeof(current[1]), view->lag_ms, UI_TIME_MS, dispatched);
	ui_format_duration(peak[1], sizeof(peak[1]), view->lag_peak_ms, UI_TIME_MS, dispatched || view->lag_peak_ms != 0);
	health_coarse_ms(ctx, current[2], sizeof(current[2]), view->flush_ms, committed);
	health_coarse_ms(ctx, peak[2], sizeof(peak[2]), view->duration_peak, committed || view->duration_peak != 0);
	ui_format_duration(current[3], sizeof(current[3]), view->analysis_ms, UI_TIME_MS, view->analysis_available);
	ui_format_duration(peak[3], sizeof(peak[3]), view->analysis_peak_ms, UI_TIME_MS, view->analysis_available || view->analysis_peak_ms != 0);
	ui_format_duration(current[4], sizeof(current[4]), (double)view->analysis_age, UI_TIME_S, view->analysis_available);
	ui_format_duration(peak[4], sizeof(peak[4]), view->analysis_age_peak_s, UI_TIME_S, view->analysis_available || view->analysis_age_peak_s != 0);
	for (int i = 0; i < 5; i++) {
		if ((int)strlen(current[i]) > widths[1]) widths[1] = (int)strlen(current[i]);
		if ((int)strlen(peak[i]) > widths[2]) widths[2] = (int)strlen(peak[i]);
	}
	live_text(ctx, "PERFORMANCE");
	ui_table_row(ctx, line, sizeof(line), headers, widths, 3, 6); live_text(ctx, line);
	for (int i = 0; i < 5; i++) {
		const char *cells[] = {labels[i], current[i], peak[i]};
		if (ui_columns_width(ctx, widths, 3) <= ctx->view->environment.width) {
			ui_table_row(ctx, line, sizeof(line), cells, widths, 3, 6); live_text(ctx, line);
		} else { live_text(ctx, labels[i]); ui_pair(ctx, "Current", current[i], "Peak", peak[i]); }
	}
}

void
health_finish(struct ui_render_context *ctx, const struct ui_health_view *view)
{
	(void)ctx;
	char count[32], second[32], third[32], line[256], bytes[64], duration[64], peak[64];
	if (ctx->ui->health_detail_visible) live_text(ctx, "");
	if (view->bpf_available) {
		ui_format_count(count, sizeof(count), view->bpf_drop); ui_format_count(second, sizeof(second), view->bpf_recv);
		ui_format_count(third, sizeof(third), view->bpf_delta);
		snprintf(line, sizeof(line), "RAW_BPF_DROPS %s | raw recv %s | baseline delta %s", count, second, third);
		if (strlen(line) <= (size_t)ctx->view->environment.width) live_text(ctx, line);
		else {
			ui_count_pair(ctx, "RAW_BPF_DROPS", view->bpf_drop, "raw recv", view->bpf_recv);
			ui_count_pair(ctx, "Baseline delta", view->bpf_delta, NULL, 0);
		}
	} else live_text(ctx, "RAW_BPF_DROPS N/A (BPF statistics unavailable)");
	live_text(ctx, "NTP loss fraction N/A: raw BPF platform/before-filter stats, not NTP.");
	if (ctx->ui->health_detail_visible) live_text(ctx, "BPF delta is since capture-stat baseline, not the previous UI frame.");
	health_performance(ctx, view);
	ui_format_count(count, sizeof(count), view->retained_sources);
	if (view->blocks <= UINT64_MAX / view->block_bytes)
		ui_format_bytes(bytes, sizeof(bytes), view->blocks * view->block_bytes);
	else strlcpy(bytes, ">=2^64 B", sizeof(bytes));
	ui_pair(ctx, "Addresses kept", count, "Allocated blocks", bytes);
	ui_format_bytes(bytes, sizeof(bytes), view->index_bytes); ui_format_bytes(second, sizeof(second), view->retired_bytes);
	ui_pair(ctx, "Index", bytes, "Retired", second);
	if (!ctx->ui->health_detail_visible) return;
	live_text(ctx, "Allocated address blocks/index/retired are not measured RSS.");
	live_text(ctx, "Times use supplied units. DB/dispatch integer ms are coarse; zero quantized.");
	live_text(ctx, "Completion age uses wall clock, not monotonic snapshot age.");
	live_text(ctx, ""); live_text(ctx, "DB DIAGNOSTICS (no additional SQL queries)");
	ui_count_pair(ctx, "DB backlog", view->backlog, "Peak", view->queue_peak);
	ui_count_pair(ctx, "Commits OK", view->commits_ok, "Failed", view->commits_failed);
	ui_count_pair(ctx, "Dropped jobs", view->dropped, "Lost accounted packets", view->lost_packets);
	ui_count_pair(ctx, "Enqueue rejections", view->rejected, NULL, 0);
	live_text(ctx, ""); live_text(ctx, "CAPTURE / ADDRESS GROWTH (technical)");
	live_frame_printf(ctx, "Mode: nonblocking/%s; wait=%dms; snaplen=512\n", view->wait_mode, view->wait_ms);
	ui_format_bytes(bytes, sizeof(bytes), view->buffer_req); ui_format_bytes(second, sizeof(second), view->buffer_eff);
	ui_pair(ctx, "BPF buffer requested", bytes, "Effective", second);
	ui_count_pair(ctx, "Dispatches", view->dispatches, "Full batches", view->full_batches);
	ui_format_duration(duration, sizeof(duration), (double)view->gap_max_ns, UI_TIME_NS, 1);
	ui_pair(ctx, "Dispatch gap peak", duration, NULL, NULL);
	ui_count_pair(ctx, "State lock acquisitions", view->lock_acquisitions, "Contended", view->lock_contended);
	ui_format_duration(duration, sizeof(duration), (double)view->lock_wait_max_ns, UI_TIME_NS, 1);
	ui_format_duration(peak, sizeof(peak), (double)view->lock_hold_max_ns, UI_TIME_NS, 1);
	ui_pair(ctx, "State lock wait peak", duration, "Hold peak (sampled)", peak);
	ui_count_pair(ctx, "Address growth backlog", view->growth_backlog, "Units (bound 64)", view->growth_units);
	ui_format_duration(duration, sizeof(duration), (double)view->growth_last_ns, UI_TIME_NS, 1);
	ui_format_duration(peak, sizeof(peak), (double)view->growth_max_ns, UI_TIME_NS, 1);
	ui_pair(ctx, "Growth chunk current", duration, "Peak", peak);
	ui_count_pair(ctx, "Index allocation failures", view->index_failures, "Release failures", view->release_failures);
	ui_format_duration(duration, sizeof(duration), (double)view->release_last_ns, UI_TIME_NS, 1);
	ui_format_duration(peak, sizeof(peak), (double)view->release_max_ns, UI_TIME_NS, 1);
	ui_pair(ctx, "Release current", duration, "Peak", peak);
	ui_count_pair(ctx, "Allocated blocks count", view->blocks, "Callback units (bound 4)", view->callback_units);
	ui_format_count(count, sizeof(count), view->record_bytes); ui_format_count(second, sizeof(second), view->node_bytes);
	ui_pair(ctx, "Record bytes", count, "Node bytes", second);
	live_text(ctx, ""); live_text(ctx, "NTP validation reasons (% of UDP123; categories overlap)");
	static const char *const protocol[] = {"Version invalid", "Mode invalid", "Stratum invalid", "Short wire header", "Format invalid", "Capture short"};
	static const char *const notes[] = {"versions outside 1-4", "reserved mode 0", "data modes only; >16",
	    "data <48/control <12/private <8", "control count/private item bounds", "of callbacks; may include harmless tail"};
	for (int i = 0; i < 6; i++) health_reason(ctx, protocol[i], view->protocol_reasons[i], i == 5 ? view->seen : view->recognized, notes[i]);
	live_text(ctx, ""); live_text(ctx, "Parser stage reasons (% of callbacks; includes ignored traffic)");
	static const char *const parser[] = {"DLT/link", "IPv4 header", "IPv4 length", "IPv4 non-UDP", "IPv4 UDP", "IPv6 header", "IPv6 extension", "IPv6 fragment", "IPv6 UDP"};
	static const char *const parser_notes[] = {"unsupported/bad wire framing", "bad wire header/version", "declared length exceeds wire frame", "ignored, not malformed", "bad wire UDP header/length", "bad wire header/payload length", "bad declared extension bounds", "bad fragment; complete fragments ignored", "bad wire UDP header/length"};
	for (int i = 0; i < 9; i++) health_reason(ctx, parser[i], view->parser_reasons[i], view->seen, parser_notes[i]);
	live_text(ctx, ""); live_text(ctx, "Accounted traffic by family and country lookup");
	ui_count_pair(ctx, "IPv4 data packets", ctx->view->traffic.diagnostics[0], "IPv6 data packets", ctx->view->traffic.diagnostics[1]);
	ui_count_pair(ctx, "Unknown country (GeoIP lookups)", ctx->view->traffic.diagnostics[2], NULL, 0);
	live_text(ctx, "A lookup diagnostic, not a count of addresses.");
	live_text(ctx, ""); live_text(ctx, "Network and address diagnostics (secondary, not packet outcomes)");
	ui_count_pair(ctx, "Address tracking failures", view->source_failures, NULL, 0); live_text(ctx, "Address could not be kept.");
	ui_count_pair(ctx, "ASN unknown", view->asn_unknown, NULL, 0); live_text(ctx, "Address has no matching network range.");
	ui_count_pair(ctx, "ASN allocation", view->asn_failures, NULL, 0); live_text(ctx, "ASN aggregate could not grow.");
	ui_count_pair(ctx, "ASN malformed", view->asn_malformed, NULL, 0); live_text(ctx, "Database row skipped.");
	ui_count_pair(ctx, "ASN unrouted", view->asn_unrouted, NULL, 0); live_text(ctx, "Valid ASN 0 ranges.");
}

void
health_window(struct ui_render_context *ctx, struct live_frame *parent, struct live_frame *body)
{
	(void)ctx;
	int height = ctx->view->environment.height > 0 ? ctx->view->environment.height : 24;
	int limit = height > 6 ? height - 6 : 0, count = ui_rows(ctx, body), shown = 0;
	size_t offset = ctx->ui->health_row_offset;
	char *line = body->data, *end, first[32], last[32], all[32];
	ctx->frame = parent;
	if (body->failed) { parent->failed = 1; free(body->data); return; }
	if (offset > (size_t)(count > limit ? count - limit : 0)) offset = (size_t)(count > limit ? count - limit : 0);
	ctx->ui->health_row_offset = offset;
	for (size_t i = 0; i < offset && line != NULL; i++) { end = strchr(line, '\n'); line = end != NULL ? end + 1 : NULL; }
	while (shown < limit && line != NULL && *line != '\0') {
		end = strchr(line, '\n'); if (end == NULL) break;
		*end = '\0'; live_frame_printf(ctx, "%s\n", line); line = end + 1; shown++;
	}
	ui_format_count(first, sizeof(first), shown ? offset + 1 : 0); ui_format_count(last, sizeof(last), offset + (size_t)shown);
	ui_format_count(all, sizeof(all), (uint64_t)count);
	live_frame_printf(ctx, "Health rows %s-%s of %s%s\n", first, last, all, count > limit ? "; arrows scroll; d technical" : "; d technical");
	free(body->data);
}

/* r: request rates and source activity, moved here from the old Traffic page. */
void
render_live_rates_page(struct ui_render_context *ctx, const struct analysis_result *snapshot)
{
	(void)ctx;
	struct live_frame *parent = ctx->frame, body = {0};
	char number[64], value[64], when[64], label[64];
	live_page_begin(ctx, "Traffic rates and address activity");
	if (snapshot == NULL || snapshot->start_ns == 0) {
		live_text(ctx, "N/A: awaiting capture snapshot");
		return;
	}
	ctx->frame = &body;
	live_text(ctx, "Request rates over completed seconds; addresses are not devices.");
	double elapsed = snapshot->asof_ns >= snapshot->start_ns ?
	    (double)(snapshot->asof_ns - snapshot->start_ns) / 1000000000.0 : 0.0;
	uint64_t coverage = snapshot->asof_ns / 1000000000ULL >=
	    (snapshot->start_ns + 999999999ULL) / 1000000000ULL ?
	    snapshot->asof_ns / 1000000000ULL -
	    (snapshot->start_ns + 999999999ULL) / 1000000000ULL : 0;
	const struct obs_rate_view *rate = &snapshot->rates[0];
	if (coverage >= 1) {
		ui_format_count(number, sizeof(number), rate->current_count);
		snprintf(value, sizeof(value), "%s/s", number);
		ui_pair(ctx, "Current (completed 1s)", value, NULL, NULL);
	} else live_text(ctx, "Current N/A (young session)");
	for (int i = 0; i < 3; i++) {
		ui_format_count(number, sizeof(number), obs_windows[i] / 60);
		snprintf(label, sizeof(label), "%sm average", number);
		if (coverage >= obs_windows[i]) {
			ui_format_rate(value, sizeof(value), (double)rate->counts[i] / obs_windows[i], 1);
			ui_pair(ctx, label, value, NULL, NULL);
		} else ui_pair(ctx, label, "N/A (young session)", NULL, NULL);
	}
	if (elapsed > 0.0) {
		ui_format_rate(value, sizeof(value), (double)rate->total / elapsed, 1);
		ui_pair(ctx, "Session average", value, NULL, NULL);
	} else live_text(ctx, "Session average N/A (young session)");
	if (coverage >= 60 && rate->peak_tick * 1000000000ULL >= snapshot->start_ns + 60000000000ULL) {
		ui_format_rate(value, sizeof(value), (double)rate->peak_minute / 60.0, 1);
		ui_format_duration(when, sizeof(when),
		    (double)rate->peak_tick - (double)snapshot->start_ns / 1000000000.0, UI_TIME_S, 1);
		ui_pair(ctx, "Peak 1m", value, "at +", when);
	} else live_text(ctx, "Peak 1m N/A (no full minute)");
	live_text(ctx, "");
	ui_format_count(number, sizeof(number), snapshot->source_total);
	ui_pair(ctx, "Addresses kept this session", number, NULL, NULL);
	if (!analysis_sources_complete(snapshot))
		live_text(ctx, "N/A: address tracking incomplete; activity covers only the addresses kept.");
	static const char *const headers[] = {"Window", "Active", "New", "Returning"};
	char activity[OBS_WINDOWS][8][64] = {{{0}}};
	for (int i = 0; i < OBS_WINDOWS; i++) {
		ui_format_count(number, sizeof(number), obs_windows[i] / 60);
		snprintf(label, sizeof(label), "%sm", number);
		strlcpy(activity[i][0], label, sizeof(activity[i][0]));
		if (elapsed < obs_windows[i]) {
			for (int c = 1; c < 4; c++) strlcpy(activity[i][c], "N/A", sizeof(activity[i][c]));
			continue;
		}
		uint64_t active = snapshot->active_windows[i], fresh = snapshot->new_windows[i];
		ui_format_count(activity[i][1], sizeof(activity[i][1]), active);
		ui_format_count(activity[i][2], sizeof(activity[i][2]), fresh);
		ui_format_count(activity[i][3], sizeof(activity[i][3]), active >= fresh ? active - fresh : 0);
	}
	ui_table(ctx, headers, activity, OBS_WINDOWS, 4, 14);
	if (elapsed >= 60) {
		ui_format_count(number, sizeof(number), snapshot->new_windows[0]);
		ui_pair(ctx, "New addresses per minute (last 1m)", number, NULL, NULL);
	} else live_text(ctx, "New addresses per minute: N/A (session too young)");
	ui_window_at(ctx, parent, &body, &ctx->ui->rates_offset, "; arrows scroll; r health");
}

int
ui_page_health_render(struct ui_render_context *ctx)
{
	if (ctx->ui->rates_view) {
		render_live_rates_page(ctx, ctx->view->analysis);
		return ctx->frame->failed ? -1 : 0;
	}
	struct live_frame *parent = ctx->frame, body = {0};
	const struct ui_health_view *view = &ctx->view->health;
	live_page_begin(ctx, ctx->ui->health_detail_visible ? "Capture health technical" : "Capture health");
	ctx->frame = &body;
	health_start(ctx, view);
	health_finish(ctx, view);
	if (ctx->ui->health_detail_visible) {
		static const char *const labels[] = {"tabs", "population", "tracked", "country", "ASN"};
		health_gap_rows(ctx, view->phase4_gaps, 5, "Phase4 gaps", labels);
	}
	health_window(ctx, parent, &body);
	return ctx->frame->failed ? -1 : 0;
}
