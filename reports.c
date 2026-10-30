#include <sys/socket.h>
#include <sys/stat.h>

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "association_model.h"
#include "database.h"
#include "history_query.h"
#include "observability_stats.h"
#include "polling_stats.h"
#include "reports.h"
#include "sandbox.h"
#include "log.h"

/*
 * Report commands: each opens the database read-only, enters the report
 * sandbox before reading anything from it, and formats one report.
 */

static int report_population_run(const struct report_context *, int);

static int
report_sandbox(const struct report_context *ctx)
{
	const struct sandbox_paths paths = {ctx->db_path, ctx->geoip_path,
	    ctx->asn_mode, ctx->temp_dir, 0};
	return sandbox_apply(&paths, SANDBOX_REPORT, 0);
}

static int
valid_hours(int h)
{
	return h == 1 || h == 6 || h == 12 || h == 24 || h == 48 || h == 72;
}

static int
query_rows(sqlite3 *db, int hours, struct row *rows, int *nrows,
    uint64_t *total)
{
	struct history_query query;
	size_t count = 0;
	int status;
	history_query_attach(&query, db);
	status =
	    history_query_rows(&query, hours, rows, NCOUNTRY, &count, total);
	history_query_close(&query);
	if (status == -1)
		return -1;
	*nrows = (int)count;
	qsort(rows, count, sizeof(rows[0]), ui_row_compare_desc);
	return 0;
}

int
report_top(const struct report_context *ctx, int hours, int limit)
{
	int i;
	struct database database;
	struct row rows[NCOUNTRY];
	int n;
	uint64_t total;

	if (!valid_hours(hours)) {
		log_warnx("hours must be one of 1,6,12,24,48,72");
		return 1;
	}
	if ((database_init(&database, ctx->db_path),
		database_open_readonly(&database)) == -1)
		return 1;
	if (report_sandbox(ctx) == -1) {
		(void)database_close(&database);
		return 1;
	}
	if (query_rows(database.handle, hours, rows, &n, &total) == -1) {
		(void)database_close(&database);
		return 1;
	}

	printf("NTP PACKET ORIGINS - LAST %dh\n\n", hours);
	printf("%-4s %-8s %16s %10s\n", "Rank", "Country", "Packets", "Share");
	printf("%-4s %-8s %16s %10s\n", "----", "--------", "----------------",
	    "----------");

	if (limit > n)
		limit = n;
	for (i = 0; i < limit; i++)
		printf("%-4d %-8s %16llu %9.2f%%\n", i + 1, rows[i].country,
		    (unsigned long long)rows[i].count, rows[i].pct);

	printf("\nTotal packets: %llu (legacy rows untyped)\n",
	    (unsigned long long)total);
	(void)database_close(&database);
	return 0;
}

int
report_countries(const struct report_context *ctx)
{
	int have_other;
	size_t i;
	size_t k;
	struct database database;
	struct history_query query;
	struct history_countries_result result;
	static const int periods[] = {1, 6, 12, 24, 48, 72};
	static const char *const names[] = {"1h", "6h", "12h", "24h", "48h",
	    "72h"};
	int sort_period = -1, printed = 0;
	uint64_t totals[6] = {0};
	if ((database_init(&database, ctx->db_path),
		database_open_readonly(&database)) == -1)
		return 1;
	history_query_attach(&query, database.handle);
	if (report_sandbox(ctx) == -1 ||
	    history_query_countries(&query, &result) == -1) {
		log_warnx("countries query: %s", history_query_error(&query));
		history_query_close(&query);
		(void)database_close(&database);
		return 1;
	}
	for (int j = 0; j < 6; j++)
		if (result.coverage[j] >= (uint64_t)periods[j] * 60 &&
		    sort_period < 0)
			sort_period = j;
	printf("NTP REQUESTS BY COUNTRY\n\n");
	if (result.newest >= result.oldest && result.newest != 0) {
		uint64_t span = result.newest - result.oldest + 1;
		printf("History span:       %llu h %llu m\n",
		    (unsigned long long)(span / 60),
		    (unsigned long long)(span % 60));
	} else
		printf("History span:       0 m\n");
	printf("Recorded minutes:    %8llu\n",
	    (unsigned long long)result.present_minutes);
	printf("72h coverage:        %8.1f%%\n\n",
	    100.0 * (double)result.present_minutes / 4320.0);
	if (sort_period < 0) {
		printf(
		    "No complete reporting windows available yet.\n\nThe 1h "
		    "window requires 60 consecutive minute buckets.\nContinue "
		    "collecting data until a complete window is available.\n");
		history_query_close(&query);
		(void)database_close(&database);
		return 0;
	}
	for (i = 0; i < result.row_count; i++)
		for (k = i + 1; k < result.row_count; k++)
			if (result.rows[k].values[sort_period] >
			    result.rows[i].values[sort_period]) {
				struct history_country_row swap =
				    result.rows[i];
				result.rows[i] = result.rows[k];
				result.rows[k] = swap;
			}
	printf("Complete windows:");
	for (int j = 0; j < 6; j++)
		if (result.coverage[j] >= (uint64_t)periods[j] * 60)
			printf(" %s", names[j]);
	printf("\n\n%-8s", "Country");
	for (int j = 0; j < 6; j++)
		if (result.coverage[j] >= (uint64_t)periods[j] * 60)
			printf(" %14s", names[j]);
	printf("\n%-8s", "--------");
	for (int j = 0; j < 6; j++)
		if (result.coverage[j] >= (uint64_t)periods[j] * 60)
			printf(" %14s", "--------------");
	printf("\n");
	for (i = 0; i < result.row_count && printed < 15; i++) {
		int j;
		if (result.rows[i].values[sort_period] == 0)
			continue;
		printf("%-8s", result.rows[i].code);
		for (j = 0; j < 6; j++)
			if (result.coverage[j] >= (uint64_t)periods[j] * 60) {
				printf(" %14llu",
				    (unsigned long long)result.rows[i]
					.values[j]);
				totals[j] += result.rows[i].values[j];
			}
		printf("\n");
		printed++;
	}
	have_other = 0;
	for (int j = 0; j < 6; j++)
		if (result.coverage[j] >= (uint64_t)periods[j] * 60 &&
		    result.grand_totals[j] > totals[j])
			have_other = 1;
	if (have_other) {
		int j;
		printf("%-8s", "Other");
		for (j = 0; j < 6; j++)
			if (result.coverage[j] >= (uint64_t)periods[j] * 60)
				printf(" %14llu",
				    (unsigned long long)(result
							     .grand_totals[j] >
						totals[j] ?
					    result.grand_totals[j] - totals[j] :
					    0));
		printf("\n");
	}
	history_query_close(&query);
	(void)database_close(&database);
	return 0;
}

int
report_country(const struct report_context *ctx, const char *code)
{
	size_t i;
	struct database database;
	struct history_query query;
	struct history_country_result result;
	char cc[CODELEN];
	static const int hours[] = {1, 6, 12, 24, 48, 72};
	if (strlen(code) != 2 || !isalpha((unsigned char)code[0]) ||
	    !isalpha((unsigned char)code[1])) {
		log_warnx("country code must be ISO-3166 alpha-2");
		return 1;
	}
	cc[0] = (char)toupper((unsigned char)code[0]);
	cc[1] = (char)toupper((unsigned char)code[1]);
	cc[2] = '\0';
	if ((database_init(&database, ctx->db_path),
		database_open_readonly(&database)) == -1)
		return 1;
	history_query_attach(&query, database.handle);
	if (report_sandbox(ctx) == -1) {
		history_query_close(&query);
		(void)database_close(&database);
		return 1;
	}
	if (history_query_country(&query, cc, &result) == -1) {
		log_warnx("country query: %s", history_query_error(&query));
		history_query_close(&query);
		(void)database_close(&database);
		return 1;
	}
	if (!result.has_data) {
		printf("%s\n\nNo traffic data available.\n", cc);
		history_query_close(&query);
		(void)database_close(&database);
		return 0;
	}
	printf("%s\n\n", cc);
	for (i = 0; i < 6; i++)
		printf("%2dh  %llu\n", hours[i],
		    (unsigned long long)result.packets[i]);
	history_query_close(&query);
	(void)database_close(&database);
	return 0;
}

int
report_rate(const struct report_context *ctx, int hours)
{
	uint64_t expected;
	size_t i;
	struct database database;
	struct history_query query;
	struct history_rate_result result;
	static const uint64_t windows[] = {1, 5, 15, 60};
	static const char *const names[] = {"1 minute", "5 minutes",
	    "15 minutes", "1 hour"};
	if (!valid_hours(hours)) {
		log_warnx("hours must be one of 1,6,12,24,48,72");
		return 1;
	}
	if ((database_init(&database, ctx->db_path),
		database_open_readonly(&database)) == -1)
		return 1;
	history_query_attach(&query, database.handle);
	if (report_sandbox(ctx) == -1) {
		history_query_close(&query);
		(void)database_close(&database);
		return 1;
	}
	if (history_query_rate(&query, hours, &result) == -1) {
		log_warnx("rate query: %s", history_query_error(&query));
		history_query_close(&query);
		(void)database_close(&database);
		return 1;
	}
	if (!result.has_data) {
		printf("NTP TRAFFIC RATE - LAST %dh\n\nNo traffic data "
		       "available.\n",
		    hours);
		history_query_close(&query);
		(void)database_close(&database);
		return 0;
	}
	expected = (uint64_t)hours * 60;
	uint64_t missing =
	    expected > result.minutes ? expected - result.minutes : 0;
	printf("NTP TRAFFIC RATE - LAST %dh\n\n", hours);
	{
		time_t start_time = (time_t)(result.start * 60);
		time_t end_time = (time_t)(result.end * 60);
		printf("Start:              %s", ctime(&start_time));
		printf("End:                %s", ctime(&end_time));
	}
	printf("Recorded minutes: %llu / %d\n",
	    (unsigned long long)result.minutes, hours * 60);
	printf("Coverage:           %.1f%%\n",
	    expected ? 100.0 * (double)result.minutes / (double)expected : 0.0);
	printf("Missing minutes:     %llu\n", (unsigned long long)missing);
	printf("Total packets (legacy rows untyped): %llu\n",
	    (unsigned long long)result.total);
	if (result.minutes == expected)
		printf("Average req/sec:  %.2f\n",
		    (double)result.total / ((double)hours * 3600.0));
	else
		printf("Average req/sec:  unavailable\n                  "
		       "incomplete window\n");
	if (result.peak_minute != 0) {
		time_t peak_time = (time_t)(result.peak_minute * 60);
		printf("Peak req/min:     %llu\n",
		    (unsigned long long)result.peak_packets);
		if (result.minutes == expected)
			printf("Peak req/sec:     %.2f\n",
			    (double)result.peak_packets / 60.0);
		else
			printf("Peak req/sec:     unavailable\n");
		printf("Peak minute:      %s", ctime(&peak_time));
	} else {
		printf("Peak req/min:     0\nPeak req/sec:     unavailable\n");
	}
	printf("\nRolling rates:\n");
	for (i = 0; i < 4; i++) {
		if (windows[i] > expected)
			continue;
		if (result.rolling_minutes[i] == windows[i])
			printf("  %-10s %10.2f req/sec\n", names[i],
			    (double)result.rolling_packets[i] /
				((double)windows[i] * 60.0));
		else
			printf("  %-10s unavailable (%llu/%llu minutes, %.1f%% "
			       "coverage)\n",
			    names[i],
			    (unsigned long long)result.rolling_minutes[i],
			    (unsigned long long)windows[i],
			    100.0 * (double)result.rolling_minutes[i] /
				(double)windows[i]);
	}
	history_query_close(&query);
	(void)database_close(&database);
	return 0;
}

int
report_status(const struct report_context *ctx)
{
	struct database database;
	struct stat db_stat;
	static const char *const size_units[] = {"bytes", "KiB", "MiB", "GiB",
	    "TiB"};
	double size_value;
	size_t size_unit;
	unsigned long long size_bytes;
	uint64_t rows = 0, oldest = 0, newest = 0;
	struct history_query query;
	struct history_status_result status;

	if ((database_init(&database, ctx->db_path),
		database_open_readonly(&database)) == -1)
		return 1;
	history_query_attach(&query, database.handle);
	if (report_sandbox(ctx) == -1) {
		history_query_close(&query);
		return 1;
	}
	if (stat(ctx->db_path, &db_stat) == -1) {
		log_warnx("cannot stat database %s: %s", ctx->db_path,
		    strerror(errno));
		history_query_close(&query);
		(void)database_close(&database);
		return 1;
	}
	if (history_query_status(&query, &status) == -1) {
		log_warnx("history status: %s", history_query_error(&query));
		history_query_close(&query);
		(void)database_close(&database);
		return 1;
	}
	rows = status.traffic_rows;
	oldest = status.oldest_minute;
	newest = status.newest_minute;

	printf("ntpgeo %s\n", ctx->version);
	printf("database: %s\n", ctx->db_path);
	size_bytes = (unsigned long long)db_stat.st_size;
	size_value = (double)size_bytes;
	size_unit = 0;
	while (size_value >= 1024.0 &&
	    size_unit + 1 < sizeof(size_units) / sizeof(size_units[0])) {
		size_value /= 1024.0;
		size_unit++;
	}
	if (size_unit == 0)
		printf("size:     %llu %s\n", size_bytes,
		    size_units[size_unit]);
	else
		printf("size:     %.1f %s (%llu bytes)\n", size_value,
		    size_units[size_unit], size_bytes);
	printf("rows:     %llu\n", (unsigned long long)rows);
	if (oldest) {
		time_t t = (time_t)(oldest * 60);
		char *stamp = ctime(&t);
		if (stamp != NULL)
			stamp[strcspn(stamp, "\n")] = '\0';
		printf("oldest:   %llu (%s)\n", (unsigned long long)oldest,
		    stamp ? stamp : "unknown");
	}
	if (newest) {
		time_t t = (time_t)(newest * 60);
		char *stamp = ctime(&t);
		if (stamp != NULL)
			stamp[strcspn(stamp, "\n")] = '\0';
		printf("newest:   %llu (%s)\n", (unsigned long long)newest,
		    stamp ? stamp : "unknown");
	}
	(void)database_close(&database);
	return 0;
}

int
report_source_population(const struct report_context *ctx, sqlite3 *db,
    int hours)
{
	int c;
	uint64_t newest = 0;
	int history_attached = 0, status = 1;
	struct source_history_result result;
	struct history_query history;
	history_query_attach(&history, db);
	history_attached = 1;
	if (ctx->temp_dir != NULL)
		(void)sqlite3_exec(db, "PRAGMA temp_store=FILE", NULL, NULL,
		    NULL);
	if (history_query_latest_minute(&history, &newest) == -1)
		goto cleanup;
	if (!newest) {
		printf("SOURCE POPULATION: N/A (no new session summary)\n");
		status = 0;
		goto cleanup;
	}
	uint64_t end = newest + 1,
		 start = end > (uint64_t)hours * 60 ?
	    end - (uint64_t)hours * 60 :
	    0;
	if (history_query_source_population(&history, start, end,
		ctx->filters.country, ctx->filters.asn, ctx->filters.family,
		ctx->filters.session, &result) == -1)
		goto cleanup;
	int coverage = history_query_source_coverage(&history, start, end,
	    ctx->filters.session);
	if (coverage < 0)
		goto cleanup;
	printf("SOURCE POPULATION: selected UTC half-open [%llu,%llu), "
	       "run=%s\n",
	    (unsigned long long)start, (unsigned long long)end,
	    ctx->filters.session[0] ? ctx->filters.session : "all");
	printf("Observed address uniques=%llu run-specific associations=%llu "
	       "runs=%llu data packets=%llu mode3 requests=%llu\n",
	    (unsigned long long)result.sources,
	    (unsigned long long)result.associations,
	    (unsigned long long)result.runs, (unsigned long long)result.packets,
	    (unsigned long long)result.requests);
	printf("Observation: packets %llu, sources %llu (address identities; "
	       "associations remain run-specific)\n",
	    (unsigned long long)result.packets,
	    (unsigned long long)result.sources);
	uint64_t top10 = result.top_packets[0], top100 = result.top_packets[1],
		 top1000 = result.top_packets[2];
	printf("Exact selected-data address concentration: top10=%llu (%.2f%%) "
	       "top100=%llu (%.2f%%) top1000=%llu (%.2f%%)\n",
	    (unsigned long long)top10,
	    result.packets ? 100.0 * (double)top10 / (double)result.packets :
			     0.0,
	    (unsigned long long)top100,
	    result.packets ? 100.0 * (double)top100 / (double)result.packets :
			     0.0,
	    (unsigned long long)top1000,
	    result.packets ? 100.0 * (double)top1000 / (double)result.packets :
			     0.0);
	printf("Source coverage: %s; addresses across runs are deduplicated, "
	       "polling NEVER bridged across runs\n",
	    coverage ? "complete" : "N/A incomplete/summary-only/overlap");
	printf("First appearance in selected retained data: new=%llu "
	       "preexisting=%llu (not returning cohorts)\n",
	    (unsigned long long)result.new_sources,
	    (unsigned long long)result.preexisting);
	printf("Request/source buckets (run-specific):\n");
	for (int i = 0; i < OBS_REQUEST_BUCKETS; i++) {
		char source_share[24] = "N/A", data_share[24] = "N/A";
		if (result.associations)
			snprintf(source_share, sizeof(source_share), "%.2f%%",
			    100.0 * (double)result.request_sources[i] /
				(double)result.associations);
		if (result.packets)
			snprintf(data_share, sizeof(data_share), "%.2f%%",
			    100.0 * (double)result.request_packets[i] /
				(double)result.packets);
		printf("  %s sources=%llu (%s) data packets=%llu (%s)\n",
		    obs_request_labels[i],
		    (unsigned long long)result.request_sources[i], source_share,
		    (unsigned long long)result.request_packets[i], data_share);
	}
	printf("  zero-mode3 associations=%llu data packets=%llu (included in "
	       "denominators)\n",
	    (unsigned long long)result.zero_requests,
	    (unsigned long long)result.zero_request_packets);
	printf(
	    "Observed lifetime buckets (run-specific data; not survival):\n");
	uint64_t life[OBS_LIFETIME_BUCKETS] = {0};
	memcpy(life, result.lifetime, sizeof(life));
	for (int i = 0; i < OBS_LIFETIME_BUCKETS; i++) {
		uint64_t lower = obs_lifetime_min[i];
		if (life[i] == 0 && (!coverage || (end - start) * 60 < lower))
			printf("  %s=N/A (incomplete or short observation)\n",
			    obs_lifetime_labels[i]);
		else
			printf("  %s=%llu\n", obs_lifetime_labels[i],
			    (unsigned long long)life[i]);
	}
	printf("Validated mode3 interval evidence: count=%llu "
	       "boundary-excluded=%llu ambiguous-rows=%llu "
	       "incompatible-rows=%llu\n",
	    (unsigned long long)result.intervals,
	    (unsigned long long)result.boundary_excluded,
	    (unsigned long long)result.ambiguous_rows,
	    (unsigned long long)result.incompatible_rows);
	for (int i = 0; i < HIST_BINS; i++)
		printf("  %s: %llu\n", poll_ranges[i],
		    (unsigned long long)result.hist[i]);
	int median = poll_quantile(result.hist, result.intervals, 50);
	printf("Packet-weighted P50=%s (accepted intervals, not source "
	       "votes)\n",
	    median < 0 ? "N/A" : poll_ranges[median]);
	for (c = 0; c < POLL_COHORTS; c++) {
		int i;
		uint64_t sources = 0;
		for (i = 0; i < HIST_BINS; i++)
			sources += result.cohorts.votes[c][i];
		median = poll_quantile(result.cohorts.votes[c], sources, 50);
		printf("Source-weighted %s: sources=%llu P50=%s (one "
		       "vote/qualified run-source)\n",
		    poll_cohort_labels[c], (unsigned long long)sources,
		    median < 0 ? "N/A" : poll_ranges[median]);
	}
	if (!coverage || result.runs != 1 || result.incompatible_rows ||
	    result.ambiguous_rows)
		printf(
		    "Historical model: N/A (incomplete coverage/cross-session "
		    "identity/format/boundary ambiguity)\n");
	else {
		struct association_result model;
		uint64_t start_ns = start * 60000000000ULL,
			 end_ns = end * 60000000000ULL;
		result.cohorts.observed_asof_ns = end_ns;
		model = association_evaluate(&result.cohorts, start_ns, end_ns,
		    end_ns, 0);
		if (model.status != ASSOCIATION_READY)
			printf("Historical model: N/A (%s)\n",
			    association_reasons[model.status]);
		else {
			int i;
			printf("EXPERIMENTAL same-window qualified QPS=%.3g; "
			       "scenarios not confidence intervals\n",
			    model.qps);
			for (i = 0; i < 3; i++)
				if (model.scenarios[i].open_upper)
					printf("  scenario%d [%.2g,open)\n", i,
					    model.scenarios[i].lower);
				else
					printf("  scenario%d [%.2g,%.2g)\n", i,
					    model.scenarios[i].lower,
					    model.scenarios[i].upper);
			printf("Assumes stationarity/churn/NAT; high-volume "
			       "outliers distort QPS; no top1%% exclusion\n");
		}
	}
	printf("Physical devices not identifiable. Survival/ASN polling/churn: "
	       "N/A (not retained cohorts).\n");
	status = 0;
cleanup:
	/* A report never fails silently (see the legacy path below). */
	if (status && history_attached)
		log_warnx("population query: %s",
		    history_query_error(&history));
	if (history_attached)
		history_query_close(&history);
	return status;
}

/*
 * Formatter only: legacy rows are untyped packet evidence owned by
 * history_query.
 */
static void
print_legacy_population(int hours,
    const struct history_legacy_population_result *r)
{
	static const char *const packet_names[HISTORY_LEGACY_PACKET_BUCKETS] =
	    {"1", "2-5", "6-10", "11-30", "31-100", "101-1000", "1001-10000",
		"10001-100000", ">100000"};
	static const char *const
	    lifetime_names[HISTORY_LEGACY_LIFETIME_BUCKETS] = {"<1m", "1-5m",
		"5-30m", "30-60m", "1-6h", "6-12h", "12-24h",
		"entire observation period"};
	static const int top_ranks[4] = {10, 100, 1000, 10000};
	if (!r->has_data) {
		printf("SOURCE POPULATION - LAST %dh\n\nNo source-minute data "
		       "available.\n",
		    hours);
		return;
	}
	printf("SOURCE POPULATION - LAST %dh\n", hours);
	printf("Observation: minutes %llu-%llu, packets %llu, sources %llu, "
	       "average packet rate %.3f\n",
	    (unsigned long long)r->start, (unsigned long long)(r->end - 1),
	    (unsigned long long)r->packets, (unsigned long long)r->sources,
	    (double)r->packets / (double)(hours * 3600));
	printf("Legacy database rows are untyped; not a mode-3 request count "
	       "or proof of polling.\n");
	printf("Packets/source buckets (sources,%%; packets,%%):\n");
	for (int i = 0; i < HISTORY_LEGACY_PACKET_BUCKETS; i++) {
		uint64_t ns = r->packet_sources[i], np = r->bucket_packets[i];
		printf("  %s: %" PRIu64 " (%.2f%%), %" PRIu64 " (%.2f%%)\n",
		    packet_names[i], ns,
		    r->sources ? 100.0 * (double)ns / (double)r->sources : 0.0,
		    np,
		    r->packets ? 100.0 * (double)np / (double)r->packets : 0.0);
	}
	printf("Lifetime buckets:\n");
	for (int i = 0; i < HISTORY_LEGACY_LIFETIME_BUCKETS; i++)
		printf("  %s: %llu\n", lifetime_names[i],
		    (unsigned long long)r->lifetime[i]);
	printf("Historical polling: N/A (legacy/mixed formats; compatible "
	       "session-keyed client rows not stored).\n");
	printf("Top-source concentration (packets,%%; QPS excluding top): ");
	for (int i = 0; i < 4; i++) {
		uint64_t top = r->top_packets[i];
		printf("top%d=%" PRIu64 " (%.2f%%), qps=%.3f%s", top_ranks[i],
		    top,
		    r->packets ? 100.0 * (double)top / (double)r->packets : 0.0,
		    (double)(r->packets - top) / (hours * 3600.0),
		    i == 3 ? "\n" : "; ");
	}
	printf("Device counts: N/A (polling observations are not physical "
	       "device identities).\n");
	printf("Historical hourly source buckets (UTC hour: "
	       "active/new/preexisting/absent-now/cumulative):\n");
	for (size_t i = 0; i < r->hour_count; i++) {
		const struct history_legacy_hour *h = &r->hours[i];
		printf("  %llu: %llu/%llu/%llu/%llu/%llu\n",
		    (unsigned long long)h->hour, (unsigned long long)h->active,
		    (unsigned long long)h->new_sources,
		    (unsigned long long)h->preexisting,
		    (unsigned long long)h->absent_now,
		    (unsigned long long)h->cumulative);
	}
	printf(". Short-lived/NAT behavior can inflate or merge clients.\n");
}

/*
 * A day of address rows does not fit in memory: SQLite's temporary data goes
 * to a private directory (mode 0700), the only place the report may write.
 * SQLite unlinks each temporary file as it opens it, so no address outlives
 * the report; the empty directory is removed at the end. Without /tmp the
 * report runs in memory as before.
 */
int
report_population(const struct report_context *ctx, int hours)
{
	struct report_context with_temp = *ctx;
	char temp[] = "/tmp/ntpgeo-report.XXXXXXXX";
	int status;

	if (mkdtemp(temp) != NULL) {
		if (setenv("SQLITE_TMPDIR", temp, 1) == 0)
			with_temp.temp_dir = temp;
		else
			(void)rmdir(temp);
	}
	status = report_population_run(&with_temp, hours);
	if (with_temp.temp_dir != NULL)
		(void)rmdir(temp);
	return status;
}

static int
report_population_run(const struct report_context *ctx, int hours)
{
	int schema;
	struct database database;
	struct history_query history;
	struct history_legacy_population_result legacy;
	if (!valid_hours(hours))
		return 1;
	if ((database_init(&database, ctx->db_path),
		database_open_readonly(&database)) == -1)
		return 1;
	/*
	 * Database contents are untrusted input: parse them only inside the
	 * sandbox.
	 */
	if (report_sandbox(ctx) == -1) {
		(void)database_close(&database);
		return 1;
	}
	if (database_schema_version(&database, &schema) == -1) {
		(void)database_close(&database);
		return 1;
	}
	if (schema >= 2) {
		int found, rc;
		history_query_attach(&history, database.handle);
		rc = history_query_has_source_history(&history, &found);
		history_query_close(&history);
		if (rc == -1) {
			(void)database_close(&database);
			return 1;
		}
		if (ctx->filters.session[0])
			found = 1;
		if (found) {
			int status = report_source_population(ctx,
			    database.handle, hours);
			(void)database_close(&database);
			return status;
		}
	}
	if (ctx->filters.session[0]) {
		printf("SOURCE POPULATION: N/A (selected run has no compatible "
		       "source history)\n");
		(void)database_close(&database);
		return 0;
	}
	printf("Legacy fallback: new source history N/A; legacy rows are not "
	       "new client evidence.\n");
	history_query_attach(&history, database.handle);
	if (history_query_legacy_population(&history, hours,
		ctx->filters.country, ctx->filters.asn, ctx->filters.family,
		ctx->filters.session, &legacy) == -1) {
		/*
		 * Never let a malformed legacy table read as an empty or zero
		 * report.
		 */
		log_warnx("population query: %s",
		    history_query_error(&history));
		history_query_close(&history);
		(void)database_close(&database);
		return 1;
	}
	history_query_close(&history);
	(void)database_close(&database);
	print_legacy_population(hours, &legacy);
	return 0;
}

int
report_historical(sqlite3 *db, unsigned int window, const char *country,
    int asn, int family, struct historical_result *result)
{
	struct history_query query;
	int status;
	if (db == NULL)
		return -1;
	history_query_attach(&query, db);
	status = history_query_historical(&query, window, country, asn, family,
	    result);
	history_query_close(&query);
	return status;
}

int
report_stats(const struct report_context *ctx, const char *window)
{
	struct historical_result result;
	struct database database;
	unsigned int minutes = history_window_minutes(window);
	if (!minutes) {
		log_warnx("stats WINDOW must be 5m,1h,6h,24h,72h,7d");
		return 1;
	}
	if ((database_init(&database, ctx->db_path),
		database_open_readonly(&database)) == -1)
		return 1;
	if (report_sandbox(ctx) == -1) {
		(void)database_close(&database);
		return 1;
	}
	if (report_historical(database.handle, minutes, ctx->filters.country,
		ctx->filters.asn, ctx->filters.family, &result) == -1) {
		log_warnx("stats query: %s", sqlite3_errmsg(database.handle));
		(void)database_close(&database);
		return 1;
	}
	printf("STATS %s: half-open UTC minute buckets [%llu,%llu), anchored "
	       "newest new summary\n",
	    window, (unsigned long long)result.start_minute,
	    (unsigned long long)result.end_minute);
	printf("Filters country=%s ASN=%d family=%s (same membership for all "
	       "protocol sections)\n",
	    ctx->filters.country[0] ? ctx->filters.country : "all",
	    ctx->filters.asn,
	    ctx->filters.family == AF_INET      ? "4" :
		ctx->filters.family == AF_INET6 ? "6" :
						  "all");
	printf("Newest actual observation end: %llu Unix microseconds; no "
	       "extrapolation to bucket end\n",
	    (unsigned long long)result.actual_end_us);
	printf("Coverage: requested=%llu complete=%llu partial/overlap=%llu "
	       "missing=%llu incompatible=%llu; summed session "
	       "observed=%.3fs\n",
	    (unsigned long long)result.requested_minutes,
	    (unsigned long long)result.complete_minutes,
	    (unsigned long long)result.partial_minutes,
	    (unsigned long long)result.missing_minutes,
	    (unsigned long long)result.incompatible_minutes,
	    (double)result.observed_us / 1000000.0);
	printf("Observed mode3 requests: %llu\n",
	    (unsigned long long)result.protocol.requests);
	if (result.qps_available)
		printf("Request QPS: %.3g (complete covered window)\n",
		    result.request_qps);
	else
		printf(
		    "Request QPS: N/A (no complete compatible window coverage; "
		    "startup/current/shutdown/loss/overlap/missing)\n");
	printf("Recognized UDP123: data=%llu control=%llu private=%llu "
	       "invalid=%llu truncated=%llu\n",
	    (unsigned long long)result.protocol.outcomes[0],
	    (unsigned long long)result.protocol.outcomes[1],
	    (unsigned long long)result.protocol.outcomes[2],
	    (unsigned long long)result.protocol.outcomes[3],
	    (unsigned long long)result.protocol.outcomes[4]);
	printf("Valid structural versions v1..4: %llu/%llu/%llu/%llu\n",
	    (unsigned long long)result.protocol.versions[1],
	    (unsigned long long)result.protocol.versions[2],
	    (unsigned long long)result.protocol.versions[3],
	    (unsigned long long)result.protocol.versions[4]);
	printf("Valid modes m1..7: %llu/%llu/%llu/%llu/%llu/%llu/%llu\n",
	    (unsigned long long)result.protocol.modes[1],
	    (unsigned long long)result.protocol.modes[2],
	    (unsigned long long)result.protocol.modes[3],
	    (unsigned long long)result.protocol.modes[4],
	    (unsigned long long)result.protocol.modes[5],
	    (unsigned long long)result.protocol.modes[6],
	    (unsigned long long)result.protocol.modes[7]);
	printf("Observed known country/ASN counts: %llu/%llu; unknown "
	       "geography/ASN retained as ?"
	       "?/0\n",
	    (unsigned long long)result.countries,
	    (unsigned long long)result.asns);
	if (result.sources_available)
		printf("Address uniques=%llu run-specific associations=%llu "
		       "(same IP across runs not polling-bridged)\n",
		    (unsigned long long)result.sources,
		    (unsigned long long)result.associations);
	else
		printf("Address uniques: N/A (incomplete or summary-only "
		       "source coverage)\n");
	printf("Source-weighted cohorts: use population; survival/ASN "
	       "polling/churn: N/A\n");
	printf("Physical devices not identifiable; legacy format0 rows not "
	       "reinterpreted.\n");
	(void)database_close(&database);
	return 0;
}
