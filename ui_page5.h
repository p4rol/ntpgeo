#ifndef UI_PAGE5_H
#define UI_PAGE5_H

/* Display only: the caller keeps the original arithmetic, quantile calls,
 * eligibility and evaluator inputs. No source scans or retained-record writes.
 */
static void
page5_count_pair(const char *label, uint64_t value, const char *other, uint64_t second)
{
	char first[32], last[32];
	ui_format_count(first, sizeof(first), value); ui_format_count(last, sizeof(last), second);
	page1_pair(label, first, other, last);
}

static void
page5_age(const struct analysis_result *snapshot, double elapsed, uint64_t now)
{
	char session[64], age[64];
	ui_format_duration(session, sizeof(session), elapsed, UI_TIME_S, 1);
	ui_format_duration(age, sizeof(age), now > snapshot->asof_ns ?
	    (double)(now - snapshot->asof_ns) / 1000000000.0 : 0.0, UI_TIME_S, 1);
	strlcat(age, " ago", sizeof(age));
	page1_pair("As-of session +", session, "Updated", age);
}

static void
page5_warnings(const struct analysis_result *snapshot)
{
	const struct poll_summary *summary = &snapshot->polling;
	if (summary->pending || summary->rescan) {
		char pending[32], overflow[32], line[160];
		ui_format_count(pending, sizeof(pending), summary->pending);
		ui_format_count(overflow, sizeof(overflow), summary->overflows);
		snprintf(line, sizeof(line), "Inference PARTIAL/stale: pending=%s overflow=%s rescan=%d", pending, overflow, summary->rescan);
		if (strlen(line) <= (size_t)terminal_width) live_text(line);
		else { live_text("Inference PARTIAL/stale (mixed as-of)"); page1_pair("Pending", pending, "overflow", overflow); }
	}
	if (snapshot->source_tracking_alloc_failures != 0)
		page5_count_pair("Tracking loss", snapshot->source_tracking_alloc_failures, NULL, 0);
	if (summary->gap_epoch != 0) page5_count_pair("Known capture-loss epochs", summary->gap_epoch, NULL, 0);
}

/* At most eleven rows/eight fields; fold instead of clipping numeric tails. */
static void
page5_table(const char *const headers[], char cells[][8][64], int rows, int columns, unsigned int numeric)
{
	int widths[8] = {0};
	char line[1024];
	for (int c = 0; c < columns; c++) {
		widths[c] = (int)strlen(headers[c]);
		for (int r = 0; r < rows; r++) if ((int)strlen(cells[r][c]) > widths[c]) widths[c] = (int)strlen(cells[r][c]);
	}
	if (page1_columns_width(widths, columns) <= terminal_width) {
		page1_table_row(line, sizeof(line), headers, widths, columns, numeric); live_text(line);
		for (int r = 0; r < rows; r++) {
			const char *values[8]; for (int c = 0; c < columns; c++) values[c] = cells[r][c];
			page1_table_row(line, sizeof(line), values, widths, columns, numeric); live_text(line);
		}
	} else {
		for (int r = 0; r < rows; r++) {
			live_text(cells[r][0]);
			for (int c = 1; c < columns; c += 2)
				page1_pair(headers[c], cells[r][c], c + 1 < columns ? headers[c + 1] : NULL,
				    c + 1 < columns ? cells[r][c + 1] : NULL);
		}
	}
}

static void
page5_window(struct live_frame *parent, struct live_frame *body)
{
	int height = terminal_height > 0 ? terminal_height : 24;
	int limit = height - 3 - page1_rows(parent), count = page1_rows(body), shown = 0;
	size_t offset = population_row_offset;
	char *line = body->data, *end, first[32], last[32], all[32];
	active_live_frame = parent;
	if (body->failed) { parent->failed = 1; free(body->data); return; }
	if (limit < 0) limit = 0;
	if (offset > (size_t)(count > limit ? count - limit : 0)) offset = (size_t)(count > limit ? count - limit : 0);
	population_row_offset = offset;
	for (size_t i = 0; i < offset && line != NULL; i++) { end = strchr(line, '\n'); line = end != NULL ? end + 1 : NULL; }
	while (shown < limit && line != NULL && *line != '\0') {
		end = strchr(line, '\n'); if (end == NULL) break;
		*end = '\0'; live_frame_printf("%s\n", line); line = end + 1; shown++;
	}
	ui_format_count(first, sizeof(first), shown ? offset + 1 : 0); ui_format_count(last, sizeof(last), offset + (size_t)shown);
	ui_format_count(all, sizeof(all), (uint64_t)count);
	live_frame_printf("Population rows %s-%s of %s%s\n", first, last, all, count > limit ? "; [/] scroll; d methods/raw" : "; d methods/raw");
	free(body->data);
}

static void
page5_methods(void)
{
	live_text(""); live_text("METHODOLOGY / LIMITS");
	live_text("Source IP identities, not physical devices or clients.");
	live_text("Changing IPs, NAT, spoofing and mixed clients distort interpretation.");
	live_text("Returning=active-new; churn=(new+departed)/(active+departed).");
	live_text("Churn is not survival; departed means prior window, absent now.");
	live_text("Data shares use ALL accounted data, never mode3-only traffic.");
	live_text("Accepted interval histograms are packet weighted; cohort votes source weighted.");
	live_text("Common nominal periods use approximate +/-10% matching, not fingerprints.");
	live_text("Confidence: not quantified. No invented cohort mean or physical-device count.");
	live_text("Historical/source SQL values: not queried by the live UI; see report commands.");
}

static void
page5_poll_metadata(const struct analysis_result *snapshot)
{
	const struct poll_summary *summary = &snapshot->polling;
	page5_count_pair("Tracked mode3 sources", summary->client_sources, "Observations", summary->observations);
	page5_count_pair("Accepted intervals", snapshot->intervals, "Track-fail", snapshot->source_tracking_alloc_failures);
	page5_count_pair("Late exclusions", summary->late, "Reversed", summary->reversed);
	page5_count_pair("Over 24h", summary->overlong, "First requests", summary->first);
	page5_count_pair("Known gap epochs", summary->gap_epoch, "Excluded gaps", summary->gap);
	page5_count_pair("Subsecond low-confidence", summary->same_second, "Pending", summary->pending);
	page5_count_pair("Queue overflow", summary->overflows, "Reanalysis passes", summary->reanalysis_passes);
	live_frame_printf("Inference rescan=%d; mixed as-of while PARTIAL/stale\n", summary->rescan);
}

/* This UI helper deliberately retains the original printf two-significant-
 * figure policy. It does not change/evaluate the range or its selected bin.
 */
static void
page5_association_format_range(char *dst, size_t size, const struct association_range *range)
{
	if (range->open_upper) snprintf(dst, size, "[%.2g, open)", range->lower);
	else snprintf(dst, size, "[%.2g, %.2g)", range->lower, range->upper);
}

static void
page5_model(const struct analysis_result *snapshot, const struct association_result *model)
{
	static const char *const labels[] = {"Lower P25", "Central P50", "Upper P90"};
	live_text("Confidence: not quantified; scenarios, not confidence intervals.");
	live_text("physical devices not identifiable; no central point device estimate");
	live_text("Cohort: >=15m client span, >=5 mode3 requests, >=4 accepted intervals");
	page5_count_pair("Qualified sources", model->sources, "Mode3 requests", model->requests);
	page5_count_pair("Qualified intervals", model->intervals, NULL, 0);
	if (model->status == ASSOCIATION_READY) {
		char qps[64], seconds[64], cells[3][8][64];
		ui_format_rate(qps, sizeof(qps), model->qps, 1);
		ui_format_duration(seconds, sizeof(seconds), model->seconds, UI_TIME_S, 1);
		page1_pair("Qualified QPS", qps, "Session exposure", seconds);
		static const char *const headers[] = {"Scenario", "Poll range", "Traffic associations"};
		for (int i = 0; i < 3; i++) {
			strlcpy(cells[i][0], labels[i], sizeof(cells[i][0]));
			strlcpy(cells[i][1], poll_ranges[model->scenarios[i].bin], sizeof(cells[i][1]));
			page5_association_format_range(cells[i][2], sizeof(cells[i][2]), &model->scenarios[i]);
		}
		page5_table(headers, cells, 3, 3, 4);
	}
	live_text("Same-as-of membership/requests, not all-traffic QPS x subset times.");
	live_text("Assumes cadence/cohort stationarity; churn and late joining distort QPS.");
	live_text("NAT/spoofing/mixed clients: associations are not device identities.");
	live_text("High-volume outliers distort QPS despite one median vote per source.");
	live_text((snapshot->source_concentration_mask & (1U << 4)) != 0 ?
	    "Top1% exclusion not applied: all-data concentration is not cohort mode3" :
	    "Cannot exclude top1%: concentration unavailable; no trimming applied");
	if (population_detail_visible) {
		page5_count_pair("Operational minimum sources", ASSOCIATION_MIN_SOURCES, NULL, 0);
		live_text("Minimum is operational, not statistical proof; source-weighted votes.");
		live_text("Historical same-window scenarios: population, complete single-run only.");
		page5_poll_metadata(snapshot); page5_methods();
	}
}

static void
page5_buckets(const struct analysis_result *snapshot, uint64_t eligible, uint64_t requests, uint64_t age)
{
	char cells[11][8][64];
	static const char *const headers[] = {"Mode3 bucket", "Sources", "Src%", "Mode3", "M3%", "Data", "Data%"};
	page5_count_pair("Zero-mode3 retained sources", snapshot->source_total - eligible, NULL, 0);
	live_text("Src% / eligible mode3 sources; M3% / bucket requests; Data% / ALL data.");
	for (int i = 0; i < OBS_REQUEST_BUCKETS; i++) {
		strlcpy(cells[i][0], obs_request_labels[i], sizeof(cells[i][0]));
		ui_format_count(cells[i][1], 64, snapshot->request_buckets[i]);
		ui_format_percent(cells[i][2], 64, eligible ? 100.0 * (double)snapshot->request_buckets[i] / (double)eligible : 0.0, eligible != 0);
		ui_format_count(cells[i][3], 64, snapshot->bucket_requests[i]);
		ui_format_percent(cells[i][4], 64, requests ? 100.0 * (double)snapshot->bucket_requests[i] / (double)requests : 0.0, requests != 0);
		ui_format_count(cells[i][5], 64, snapshot->bucket_packets[i]);
		ui_format_percent(cells[i][6], 64, snapshot->requests ? 100.0 * (double)snapshot->bucket_packets[i] / (double)snapshot->requests : 0.0, snapshot->requests != 0);
	}
	page5_table(headers, cells, OBS_REQUEST_BUCKETS, 7, 126);
	live_text(""); live_text("OBSERVED LIFETIME (last-first monotonic seconds, not survival)");
	static const char *const lifetime[] = {"Lifetime", "Sources", "Retained%"};
	for (int i = 0; i < OBS_LIFETIME_BUCKETS; i++) {
		strlcpy(cells[i][0], obs_lifetime_labels[i], sizeof(cells[i][0]));
		if (age < obs_lifetime_min[i]) {
			strlcpy(cells[i][1], "N/A (young)", 64); strlcpy(cells[i][2], "N/A", 64);
		} else {
			ui_format_count(cells[i][1], 64, snapshot->lifetime[i]);
			ui_format_percent(cells[i][2], 64, snapshot->source_total ?
			    100.0 * (double)snapshot->lifetime[i] / (double)snapshot->source_total : 0.0, snapshot->source_total != 0);
		}
	}
	page5_table(lifetime, cells, OBS_LIFETIME_BUCKETS, 3, 6);
	if (population_detail_visible) {
		live_text(""); live_text("RAW LIFETIME OBSERVATIONS (young cells remain N/A above)");
		for (int i = 0; i < OBS_LIFETIME_BUCKETS; i++) page5_count_pair(obs_lifetime_labels[i], snapshot->lifetime[i], NULL, 0);
		page5_methods();
	}
}

static void
page5_primary(const struct analysis_result *snapshot, char activity[OBS_WINDOWS][8][64], char shares[6][64])
{
	static const char *const headers[] = {"Window", "Active", "New", "Returning", "Departed", "Churn"};
	page5_count_pair("SESSION unique IPs", snapshot->source_total, NULL, 0);
	page5_count_pair("MODE3 requests", snapshot->mode3_requests, "DATA accounted", snapshot->requests);
	live_text("MEASURED SOURCE ACTIVITY (N/A young windows; not clients)");
	page5_table(headers, activity, OBS_WINDOWS, 6, 62);
	live_text(""); live_text("DATA CONCENTRATION / ALL accounted data");
	page1_pair("Data share: top10", shares[0], "top100", shares[1]);
	page1_pair("top1%", shares[4], "bottom90%", shares[5]);
	live_text("p observed/cohort polling; m experimental associations; d raw/methods");
	if (population_detail_visible) {
		page1_pair("top1000", shares[2], "top10000", shares[3]);
		page5_count_pair("Countries", snapshot->country_count, NULL, 0);
		char first[64], second[64];
		ui_format_percent(first, sizeof(first), snapshot->requests ? 100.0 * (double)snapshot->country_top2 / (double)snapshot->requests : 0.0, snapshot->requests != 0);
		ui_format_percent(second, sizeof(second), snapshot->requests ? 100.0 * (double)snapshot->country_top5 / (double)snapshot->requests : 0.0, snapshot->requests != 0);
		page1_pair("Country top2 data", first, "top5", second);
	}
}

#endif
