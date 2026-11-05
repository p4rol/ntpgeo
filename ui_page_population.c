#include "ui_render.h"

static void
population_warnings(struct ui_render_context *ctx,
    const struct analysis_result *snapshot)
{
	const struct poll_summary *summary;
	summary = &snapshot->polling;
	if (summary->pending || summary->rescan) {
		char pending[32], overflow[32], line[160];
		ui_format_count(pending, sizeof(pending), summary->pending);
		ui_format_count(overflow, sizeof(overflow), summary->overflows);
		snprintf(line, sizeof(line),
		    "Inference PARTIAL/stale: pending=%s overflow=%s rescan=%d",
		    pending, overflow, summary->rescan);
		if (strlen(line) <= (size_t)ctx->view->environment.width)
			live_text(ctx, line);
		else {
			live_text(ctx,
			    "Inference PARTIAL/stale (mixed snapshot ages)");
			ui_pair(ctx, "Pending", pending, "overflow", overflow);
		}
	}
	if (snapshot->source_tracking_alloc_failures != 0)
		ui_count_pair(ctx, "Tracking loss",
		    snapshot->source_tracking_alloc_failures, NULL, 0);
	if (snapshot->source_limit_rejections != 0)
		ui_count_pair(ctx, "Address limit rejections (attempts)",
		    snapshot->source_limit_rejections, NULL, 0);
	if (!analysis_sources_complete(snapshot))
		live_text(ctx,
		    "N/A: address tracking incomplete; activity covers only "
		    "the addresses kept.");
	if (summary->gap_epoch != 0)
		ui_count_pair(ctx, "Known capture-loss epochs",
		    summary->gap_epoch, NULL, 0);
}

static void
population_window(struct ui_render_context *ctx, struct live_frame *parent,
    struct live_frame *body)
{
	int height;
	size_t i;
	height = ctx->view->environment.height > 0 ?
	    ctx->view->environment.height :
	    24;
	int limit = height - 3 - ui_rows(ctx, parent),
	    count = ui_rows(ctx, body), shown = 0;
	size_t offset = ctx->ui->population_row_offset;
	char *line = body->data, *end, first[32], last[32], all[32];
	ctx->frame = parent;
	if (body->failed) {
		parent->failed = 1;
		free(body->data);
		return;
	}
	if (limit < 0)
		limit = 0;
	if (offset > (size_t)(count > limit ? count - limit : 0))
		offset = (size_t)(count > limit ? count - limit : 0);
	ctx->ui->population_row_offset = offset;
	for (i = 0; i < offset && line != NULL; i++) {
		end = strchr(line, '\n');
		line = end != NULL ? end + 1 : NULL;
	}
	while (shown < limit && line != NULL && *line != '\0') {
		end = strchr(line, '\n');
		if (end == NULL)
			break;
		*end = '\0';
		live_frame_printf(ctx, "%s\n", line);
		line = end + 1;
		shown++;
	}
	ui_format_count(first, sizeof(first), shown ? offset + 1 : 0);
	ui_format_count(last, sizeof(last), offset + (size_t)shown);
	ui_format_count(all, sizeof(all), (uint64_t)count);
	live_frame_printf(ctx, "Population rows %s-%s of %s%s\n", first, last,
	    all,
	    count > limit ? "; arrows scroll; d methods/raw" :
			    "; d methods/raw");
	free(body->data);
}

static void
population_methods(struct ui_render_context *ctx)
{
	live_text(ctx, "");
	live_text(ctx, "METHODOLOGY / LIMITS");
	live_text(ctx,
	    "Addresses are IP identities, not physical devices or clients.");
	live_text(ctx,
	    "Changing IPs, NAT, spoofing and mixed clients distort "
	    "interpretation.");
	live_text(ctx,
	    "Returning=active-new; churn=(new+departed)/(active+departed).");
	live_text(ctx,
	    "Churn is not survival; departed means prior window, absent now.");
	live_text(ctx, "Shares use all counted packets, not only requests.");
	live_text(ctx,
	    "Accepted interval histograms are packet weighted; cohort votes "
	    "are weighted by address.");
	live_text(ctx,
	    "Common nominal periods use approximate +/-10% matching, not "
	    "fingerprints.");
	live_text(ctx,
	    "Confidence: not quantified. No invented cohort mean or "
	    "physical-device count.");
	live_text(ctx,
	    "Historical/source SQL values: not queried by the live UI; see "
	    "report commands.");
}

static void
population_poll_metadata(struct ui_render_context *ctx,
    const struct analysis_result *snapshot)
{
	const struct poll_summary *summary;
	summary = &snapshot->polling;
	ui_count_pair(ctx, "Addresses sending requests",
	    summary->client_sources, "Observations", summary->observations);
	ui_count_pair(ctx, "Accepted intervals", snapshot->intervals,
	    "Track-fail", snapshot->source_tracking_alloc_failures);
	ui_count_pair(ctx, "Late exclusions", summary->late, "Reversed",
	    summary->reversed);
	ui_count_pair(ctx, "Over 24h", summary->overlong, "First requests",
	    summary->first);
	ui_count_pair(ctx, "Known gap epochs", summary->gap_epoch,
	    "Excluded gaps", summary->gap);
	ui_count_pair(ctx, "Subsecond low-confidence", summary->same_second,
	    "Pending", summary->pending);
	ui_count_pair(ctx, "Queue overflow", summary->overflows,
	    "Reanalysis passes", summary->reanalysis_passes);
	live_frame_printf(ctx,
	    "Inference rescan=%d; mixed snapshot ages while PARTIAL/stale\n",
	    summary->rescan);
}

void
population_association_format_range(struct ui_render_context *ctx, char *dst,
    size_t size, const struct association_range *range)
{
	(void)ctx;
	if (range->open_upper)
		snprintf(dst, size, "[%.2g, open)", range->lower);
	else
		snprintf(dst, size, "[%.2g, %.2g)", range->lower, range->upper);
}

static void
population_model(struct ui_render_context *ctx,
    const struct analysis_result *snapshot,
    const struct association_result *model)
{
	static const char *const labels[] = {"Lower P25", "Central P50",
	    "Upper P90"};
	live_text(ctx,
	    "Confidence: not quantified; scenarios, not confidence intervals.");
	live_text(ctx,
	    "physical devices not identifiable; no central point device "
	    "estimate");
	live_text(ctx,
	    "Cohort: seen 15m or longer, at least 5 requests and 4 accepted "
	    "intervals");
	ui_count_pair(ctx, "Qualifying addresses", model->sources, "Requests",
	    model->requests);
	ui_count_pair(ctx, "Qualified intervals", model->intervals, NULL, 0);
	if (model->status == ASSOCIATION_READY) {
		int i;
		char qps[64], seconds[64], cells[3][8][64];
		ui_format_rate(qps, sizeof(qps), model->qps, 1);
		ui_format_duration(seconds, sizeof(seconds), model->seconds,
		    UI_TIME_S, 1);
		ui_pair(ctx, "Qualified QPS", qps, "Session exposure", seconds);
		static const char *const headers[] = {"Scenario", "Poll range",
		    "Traffic associations"};
		for (i = 0; i < 3; i++) {
			strlcpy(cells[i][0], labels[i], sizeof(cells[i][0]));
			strlcpy(cells[i][1],
			    poll_ranges[model->scenarios[i].bin],
			    sizeof(cells[i][1]));
			population_association_format_range(ctx, cells[i][2],
			    sizeof(cells[i][2]), &model->scenarios[i]);
		}
		ui_table(ctx, headers, cells, 3, 3, 4);
	}
	live_text(ctx,
	    "Same-snapshot membership/requests, not all-traffic QPS x subset "
	    "times.");
	live_text(ctx,
	    "Assumes cadence/cohort stationarity; churn and late joining "
	    "distort QPS.");
	live_text(ctx,
	    "NAT/spoofing/mixed clients: associations are not device "
	    "identities.");
	live_text(ctx,
	    "High-volume outliers distort QPS despite one median vote per "
	    "source.");
	live_text(ctx,
	    (snapshot->source_concentration_mask & (1U << 4)) != 0 ?
		"Top 1% exclusion not applied: packet concentration is not "
		"measured per cohort" :
		"Cannot exclude top1%: concentration unavailable; no trimming "
		"applied");
	if (ctx->ui->population_detail_visible) {
		ui_count_pair(ctx, "Minimum addresses for the model",
		    ASSOCIATION_MIN_SOURCES, NULL, 0);
		live_text(ctx,
		    "Minimum is operational, not statistical proof; "
		    "source-weighted votes.");
		live_text(ctx,
		    "Historical same-window scenarios: population, complete "
		    "single-run only.");
		population_poll_metadata(ctx, snapshot);
		population_methods(ctx);
	}
}

static void
population_buckets(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, uint64_t eligible,
    uint64_t requests, uint64_t age)
{
	int i;
	char cells[11][8][64];
	static const char *const headers[] = {"Request bucket", "Addresses",
	    "Addr share", "Requests", "Req share", "Packets", "Share"};
	ui_count_pair(ctx, "Addresses kept with no requests",
	    snapshot->source_total - eligible, NULL, 0);
	live_text(ctx,
	    "Addr share = part of addresses with requests; Req share = part of "
	    "requests; Share = part of all packets.");
	for (i = 0; i < OBS_REQUEST_BUCKETS; i++) {
		strlcpy(cells[i][0], obs_request_labels[i],
		    sizeof(cells[i][0]));
		ui_format_count(cells[i][1], 64, snapshot->request_buckets[i]);
		ui_format_percent(cells[i][2], 64,
		    eligible ? 100.0 * (double)snapshot->request_buckets[i] /
			    (double)eligible :
			       0.0,
		    eligible != 0);
		ui_format_count(cells[i][3], 64, snapshot->bucket_requests[i]);
		ui_format_percent(cells[i][4], 64,
		    requests ? 100.0 * (double)snapshot->bucket_requests[i] /
			    (double)requests :
			       0.0,
		    requests != 0);
		ui_format_count(cells[i][5], 64, snapshot->bucket_packets[i]);
		ui_format_percent(cells[i][6], 64,
		    snapshot->requests ?
			100.0 * (double)snapshot->bucket_packets[i] /
			    (double)snapshot->requests :
			0.0,
		    snapshot->requests != 0);
	}
	ui_table(ctx, headers, cells, OBS_REQUEST_BUCKETS, 7, 126);
	live_text(ctx, "");
	live_text(ctx,
	    "OBSERVED LIFETIME (last-first monotonic seconds, not survival)");
	static const char *const lifetime[] = {"Lifetime", "Addresses",
	    "Addr share"};
	for (i = 0; i < OBS_LIFETIME_BUCKETS; i++) {
		strlcpy(cells[i][0], obs_lifetime_labels[i],
		    sizeof(cells[i][0]));
		if (age < obs_lifetime_min[i]) {
			strlcpy(cells[i][1], "N/A (young)", 64);
			strlcpy(cells[i][2], "N/A", 64);
		} else {
			ui_format_count(cells[i][1], 64, snapshot->lifetime[i]);
			ui_format_percent(cells[i][2], 64,
			    snapshot->source_total ?
				100.0 * (double)snapshot->lifetime[i] /
				    (double)snapshot->source_total :
				0.0,
			    snapshot->source_total != 0);
		}
	}
	ui_table(ctx, lifetime, cells, OBS_LIFETIME_BUCKETS, 3, 6);
	if (ctx->ui->population_detail_visible) {
		live_text(ctx, "");
		live_text(ctx,
		    "RAW LIFETIME OBSERVATIONS (young cells remain N/A above)");
		for (i = 0; i < OBS_LIFETIME_BUCKETS; i++)
			ui_count_pair(ctx, obs_lifetime_labels[i],
			    snapshot->lifetime[i], NULL, 0);
		population_methods(ctx);
	}
}

static void
population_primary(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, char activity[OBS_WINDOWS][8][64],
    char shares[6][64])
{
	static const char *const headers[] = {"Window", "Active", "New",
	    "Returning", "Departed", "Churn"};
	ui_count_pair(ctx,
	    analysis_sources_complete(snapshot) ? "SESSION addresses" :
						  "SESSION addresses kept",
	    snapshot->source_total, NULL, 0);
	ui_count_pair(ctx, "Requests", snapshot->mode3_requests, "Packets",
	    snapshot->requests);
	live_text(ctx,
	    "MEASURED ADDRESS ACTIVITY (N/A for young windows; addresses are "
	    "not clients)");
	ui_table(ctx, headers, activity, OBS_WINDOWS, 6, 62);
	live_text(ctx, "");
	live_text(ctx, "PACKET CONCENTRATION (all counted packets)");
	ui_pair(ctx, "Share: top 10 addresses", shares[0], "top 100",
	    shares[1]);
	ui_pair(ctx, "top1%", shares[4], "bottom90%", shares[5]);
	live_text(ctx,
	    "p observed/cohort polling; m experimental associations; d "
	    "raw/methods");
	if (ctx->ui->population_detail_visible) {
		ui_pair(ctx, "top 1,000", shares[2], "top 10,000", shares[3]);
		ui_count_pair(ctx, "Countries", snapshot->country_count, NULL,
		    0);
		char first[64], second[64];
		ui_format_percent(first, sizeof(first),
		    snapshot->requests ?
			100.0 * (double)snapshot->country_top2 /
			    (double)snapshot->requests :
			0.0,
		    snapshot->requests != 0);
		ui_format_percent(second, sizeof(second),
		    snapshot->requests ?
			100.0 * (double)snapshot->country_top5 /
			    (double)snapshot->requests :
			0.0,
		    snapshot->requests != 0);
		ui_pair(ctx, "Country top2 data", first, "top5", second);
	}
}

/* The accepted intervals: quantiles, mean and the table of ranges. */
static void
polling_observed(struct ui_render_context *ctx,
    const struct analysis_result *snapshot)
{
	static const unsigned int percent[] = {50, 75, 90, 95, 99};
	static const char *const headers[] = {"Accepted interval range",
	    "Count", "Accepted%"};
	char ranges[5][40], mean[64], cells[11][8][64];
	int i;

	for (i = 0; i < 5; i++) {
		int bin = poll_quantile(snapshot->hist, snapshot->intervals,
		    percent[i]);
		strlcpy(ranges[i], bin < 0 ? "N/A" : poll_ranges[bin],
		    sizeof(ranges[i]));
	}
	ui_format_duration(mean, sizeof(mean),
	    snapshot->intervals ?
		snapshot->interval_sum / (double)snapshot->intervals :
		0.0,
	    UI_TIME_S, snapshot->intervals != 0);
	ui_pair(ctx, "Packet-weighted P50", ranges[0], "P90", ranges[2]);
	ui_pair(ctx, "Observed packet mean", mean, NULL, NULL);
	live_text(ctx,
	    "Accepted interval ranges, not invented medians; overflow "
	    "<=24h.");
	for (i = 0; i < HIST_BINS; i++) {
		strlcpy(cells[i][0], poll_ranges[i], sizeof(cells[i][0]));
		ui_format_count(cells[i][1], 64, snapshot->hist[i]);
		ui_format_percent(cells[i][2], 64,
		    snapshot->intervals ?
			100.0 * (double)snapshot->hist[i] /
			    (double)snapshot->intervals :
			0.0,
		    snapshot->intervals != 0);
	}
	ui_table(ctx, headers, cells, HIST_BINS, 3, 6);
	ui_pair(ctx, "P75", ranges[1], "P95", ranges[3]);
	ui_pair(ctx, "P99", ranges[4], NULL, NULL);
}

/* One cohort's table row; with d, its most common nominal interval. */
static void
polling_cohort_row(struct ui_render_context *ctx,
    const struct poll_summary *summary, int c, char row[8][64])
{
	uint64_t sources = 0;
	int i, median, p90, leader = -1;

	for (i = 0; i < POLL_BINS; i++)
		sources += summary->votes[c][i];
	median = poll_quantile(summary->votes[c], sources, 50);
	p90 = poll_quantile(summary->votes[c], sources, 90);
	strlcpy(row[0], poll_cohort_labels[c], 64);
	ui_format_count(row[1], 64, sources);
	ui_format_count(row[2], 64, summary->low_confidence[c]);
	strlcpy(row[3], "N/A", 64);
	strlcpy(row[4], median < 0 ? "N/A" : poll_ranges[median], 64);
	strlcpy(row[5], p90 < 0 ? "N/A" : poll_ranges[p90], 64);
	for (i = 0; i < POLL_COMMON; i++)
		if (summary->common[c][i] &&
		    (leader < 0 ||
			summary->common[c][i] > summary->common[c][leader]))
			leader = i;
	if (!ctx->ui->population_detail_visible)
		return;
	ui_pair(ctx, "Cohort", poll_cohort_labels[c], NULL, NULL);
	if (leader < 0)
		ui_count_pair(ctx, "Common: none; unmatched",
		    summary->common[c][POLL_COMMON], NULL, 0);
	else {
		char label[64];
		snprintf(label, sizeof(label), "Nominal %us (+/-10%%)",
		    poll_nominal[leader]);
		ui_count_pair(ctx, label, summary->common[c][leader],
		    "Unmatched", summary->common[c][POLL_COMMON]);
	}
}

/* The inferred polling groups, one vote per eligible address. */
static void
polling_cohorts(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, const struct poll_summary *summary,
    uint64_t now)
{
	static const char *const headers[] = {"Cohort", "Eligible", "Low",
	    "Mean", "P50 range", "P90 range"};
	double inference_age = summary->inferred_asof_ns &&
		now >= summary->inferred_asof_ns ?
	    (double)(now - summary->inferred_asof_ns) / 1000000000.0 :
	    0.0;
	char inference[64], analyzed[32], cells[POLL_COHORTS][8][64];
	int c, bin;

	ui_format_duration(inference, sizeof(inference), inference_age,
	    UI_TIME_S, summary->inferred_asof_ns != 0);
	ui_format_count(analyzed, sizeof(analyzed), summary->analyzed_sources);
	ui_pair(ctx, "Addresses analysed", analyzed, "Latest copy age",
	    inference);
	live_text(ctx,
	    "Source-weighted: one median-bucket vote/eligible source; "
	    ">=4 intervals.");
	live_text(ctx,
	    "Cohort Mean N/A: source-weighted mean is not retained.");
	for (c = 0; c < POLL_COHORTS; c++)
		polling_cohort_row(ctx, summary, c, cells[c]);
	ui_table(ctx, headers, cells, POLL_COHORTS, 6, 6);
	bin = poll_quantile(snapshot->hist, snapshot->intervals, 50);
	ui_pair(ctx, "Packet-weighted comparison P50",
	    bin < 0 ? "N/A" : poll_ranges[bin], NULL, NULL);
	live_text(ctx,
	    "Common 16..2048s matching approximate, not a protocol "
	    "fingerprint.");
}

void
render_live_polling_page(struct ui_render_context *ctx,
    const struct analysis_result *snapshot)
{
	struct live_frame *parent = ctx->frame, body = {0};
	live_page_begin(ctx,
	    ctx->ui->population_poll_view == 1 ? "Observed request intervals" :
						 "Inferred polling groups");
	if (snapshot == NULL || snapshot->start_ns == 0) {
		live_text(ctx,
		    "N/A: waiting for snapshot; p cycles "
		    "observed/cohorts/overview");
		return;
	}
	const struct poll_summary *summary = &snapshot->polling;
	uint64_t now = ctx->view->environment.monotonic_now;
	population_warnings(ctx, snapshot);
	ctx->frame = &body;
	live_text(ctx, "Observations from kept addresses: no device counts.");
	ui_count_pair(ctx, "Addresses sending requests",
	    summary->client_sources, "Observations", summary->observations);
	ui_count_pair(ctx, "Accepted intervals", snapshot->intervals, NULL, 0);
	if (ctx->ui->population_poll_view == 1)
		polling_observed(ctx, snapshot);
	else
		polling_cohorts(ctx, snapshot, summary, now);
	if (ctx->ui->population_detail_visible) {
		population_poll_metadata(ctx, snapshot);
		population_methods(ctx);
	}
	population_window(ctx, parent, &body);
}

void
render_live_model_page(struct ui_render_context *ctx,
    const struct analysis_result *snapshot)
{
	struct live_frame *parent = ctx->frame, body = {0};
	live_page_begin(ctx, "Experimental associations");
	if (snapshot == NULL) {
		live_text(ctx,
		    "N/A: waiting for immutable qualified-cohort snapshot");
		live_text(ctx,
		    "Confidence: not quantified; physical devices not "
		    "identifiable.");
		return;
	}
	uint64_t now = ctx->view->environment.monotonic_now;
	struct association_result model =
	    association_evaluate(&snapshot->polling, snapshot->start_ns,
		snapshot->asof_ns, now, !analysis_sources_complete(snapshot));
	if (model.status != ASSOCIATION_READY) {
		live_frame_printf(ctx, "N/A: %s\n",
		    association_reasons[model.status]);
	}
	ctx->frame = &body;
	population_warnings(ctx, snapshot);
	population_model(ctx, snapshot, &model);
	population_window(ctx, parent, &body);
}

/* Each window's active, new, returning and departed addresses. */
static void
population_activity(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, uint64_t age,
    char activity[OBS_WINDOWS][8][64])
{
	int i;

	for (i = 0; i < OBS_WINDOWS; i++) {
		uint64_t union_count = snapshot->active_windows[i] +
		    snapshot->departed_windows[i];
		uint64_t returning = snapshot->active_windows[i] >=
			snapshot->new_windows[i] ?
		    snapshot->active_windows[i] - snapshot->new_windows[i] :
		    0;
		snprintf(activity[i][0], 64, "%um", obs_windows[i] / 60);
		if (age < (uint64_t)obs_windows[i] * 2)
			strlcpy(activity[i][5], "N/A(young)", 64);
		else if (union_count == 0)
			strlcpy(activity[i][5], "N/A(empty)", 64);
		else
			ui_format_percent(activity[i][5], 64,
			    100.0 *
				(double)(snapshot->new_windows[i] +
				    snapshot->departed_windows[i]) /
				(double)union_count,
			    1);
		if (age < obs_windows[i] &&
		    !ctx->ui->population_detail_visible) {
			int c;
			for (c = 1; c < 5; c++)
				strlcpy(activity[i][c], "N/A(young)", 64);
		} else {
			ui_format_count(activity[i][1], 64,
			    snapshot->active_windows[i]);
			ui_format_count(activity[i][2], 64,
			    snapshot->new_windows[i]);
			ui_format_count(activity[i][3], 64, returning);
			ui_format_count(activity[i][4], 64,
			    snapshot->departed_windows[i]);
		}
	}
}

/* The busiest addresses' shares, N/A where they are not known. */
static void
population_shares(const struct analysis_result *snapshot, char shares[6][64])
{
	size_t k;

	for (k = 0; k < 6; k++) {
		if ((snapshot->source_concentration_mask & (1U << k)) != 0 &&
		    snapshot->requests != 0)
			ui_format_percent(shares[k], 64,
			    100.0 * (double)snapshot->source_concentration[k] /
				(double)snapshot->requests,
			    1);
		else
			strlcpy(shares[k], "N/A", 64);
	}
}

/* One lane's (mode 3 or data) rate windows, session rate and peak. */
static void
population_rate_lane(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, int lane, uint64_t coverage,
    uint64_t full_start, double elapsed)
{
	const struct obs_rate_view *rate = &snapshot->rates[lane];
	char rates[3][64], count[64], seconds[64], label[64];
	int i;

	for (i = 0; i < 3; i++) {
		if (coverage < obs_windows[i])
			strlcpy(rates[i], "N/A(young)", sizeof(rates[i]));
		else
			ui_format_rate(rates[i], sizeof(rates[i]),
			    (double)rate->counts[i] / obs_windows[i], 1);
		snprintf(label, sizeof(label), "%s counts %um",
		    lane ? "Data" : "Mode3", obs_windows[i] / 60);
		ui_format_count(count, sizeof(count), rate->counts[i]);
		ui_pair(ctx, label, count, "Rate", rates[i]);
	}
	ui_format_rate(count, sizeof(count),
	    elapsed > 0.0 ? (double)rate->total / elapsed : 0.0, elapsed > 0.0);
	ui_pair(ctx, lane ? "Data session rate" : "Mode3 session rate", count,
	    NULL, NULL);
	if (!rate->peak_minute) {
		live_text(ctx,
		    lane ? "Data peak1m=0; time=N/A" :
			   "Mode3 peak1m=0; time=N/A");
		return;
	}
	ui_count_pair(ctx, lane ? "Data peak1m" : "Mode3 peak1m",
	    rate->peak_minute, NULL, 0);
	ui_format_rate(count, sizeof(count), (double)rate->peak_minute / 60.0,
	    1);
	ui_format_duration(seconds, sizeof(seconds),
	    (double)rate->peak_tick -
		(double)snapshot->start_ns / 1000000000.0,
	    UI_TIME_S, 1);
	ui_pair(ctx, "Peak rate", count, "end+", seconds);
	if (rate->peak_tick < full_start + 60)
		live_text(ctx,
		    "[partial-start] peak includes the partial starting "
		    "minute.");
}

void
render_live_population_page(struct ui_render_context *ctx,
    const struct analysis_result *snapshot)
{
	int i;

	if (ctx->ui->population_model_view) {
		render_live_model_page(ctx, snapshot);
		return;
	}
	if (ctx->ui->population_poll_view) {
		render_live_polling_page(ctx, snapshot);
		return;
	}
	struct live_frame *parent = ctx->frame, body = {0};
	live_page_begin(ctx,
	    ctx->ui->population_bucket_view ? "Request and lifetime buckets" :
					      "Address population");
	if (snapshot == NULL || snapshot->start_ns == 0) {
		live_text(ctx,
		    "N/A: awaiting a post-start immutable snapshot; b toggles "
		    "buckets");
		return;
	}
	uint64_t tick = snapshot->asof_ns / 1000000000ULL;
	uint64_t start_tick = snapshot->start_ns / 1000000000ULL;
	uint64_t age = tick >= start_tick ? tick - start_tick : 0;
	double elapsed =
	    (double)(snapshot->asof_ns - snapshot->start_ns) / 1000000000.0;
	population_warnings(ctx, snapshot);
	ctx->frame = &body;
	if (ctx->ui->population_bucket_view) {
		uint64_t eligible = 0, requests = 0;
		for (i = 0; i < OBS_REQUEST_BUCKETS; i++) {
			eligible += snapshot->request_buckets[i];
			requests += snapshot->bucket_requests[i];
		}
		population_buckets(ctx, snapshot, eligible, requests, age);
	} else {
		uint64_t full_start = snapshot->start_ns / 1000000000ULL +
		    (snapshot->start_ns % 1000000000ULL != 0);
		uint64_t coverage = tick >= full_start ? tick - full_start : 0;
		char activity[OBS_WINDOWS][8][64], shares[6][64];

		population_activity(ctx, snapshot, age, activity);
		population_shares(snapshot, shares);
		population_primary(ctx, snapshot, activity, shares);
		if (ctx->ui->population_detail_visible) {
			live_text(ctx, "");
			live_text(ctx,
			    "RAW RATE WINDOWS (completed seconds; unchanged "
			    "eligibility)");
			for (i = 0; i < 2; i++)
				population_rate_lane(ctx, snapshot, i, coverage,
				    full_start, elapsed);
			population_methods(ctx);
		}
	}
	population_window(ctx, parent, &body);
}

int
ui_page_population_render(struct ui_render_context *ctx)
{
	render_live_population_page(ctx, ctx->view->analysis);
	return ctx->frame->failed ? -1 : 0;
}
