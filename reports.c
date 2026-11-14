#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "association_model.h"
#include "cloud_table.h"
#include "country_code.h"
#include "database.h"
#include "geoip.h"
#include "history_query.h"
#include "observability_stats.h"
#include "peeringdb.h"
#include "polling_stats.h"
#include "registry_table.h"
#include "reports.h"
#include "sandbox.h"
#include "ui_format.h"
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
	for (i = 0; i < limit; i++) {
		char code[sizeof(rows[i].country)];
		ui_format_sanitize(code, sizeof(code), rows[i].country);
		printf("%-4d %-8s %16llu %9.2f%%\n", i + 1, code,
		    (unsigned long long)rows[i].count, rows[i].pct);
	}

	printf("\nTotal packets: %llu (legacy rows untyped)\n",
	    (unsigned long long)total);
	(void)database_close(&database);
	return 0;
}

/*
 * The countries report's registration section: each stored address row of
 * the last 24 hours located with the country database and looked up in the
 * registration ranges, both as they are now.
 */
struct registry_report {
	struct registry_table table;
	struct geoip geoip;
	char codes[NCOUNTRY][3];
	uint64_t known[NCOUNTRY], elsewhere[NCOUNTRY];
	size_t count;
};

/* 1 with both files open, 0 when there is no registration to show. */
static int
registry_report_open(const struct report_context *ctx,
    struct registry_report *r)
{
	char error[256];

	memset(r, 0, sizeof(*r));
	if (ctx->registry_path == NULL ||
	    strcmp(ctx->registry_path, "off") == 0 ||
	    access(ctx->registry_path, R_OK) == -1)
		return 0;
	if (registry_table_load(&r->table, ctx->registry_path, error,
		sizeof(error)) == -1) {
		log_warnx("registration ranges %s", error);
		return 0;
	}
	if (geoip_open(&r->geoip, ctx->geoip_path) == -1) {
		registry_table_clear(&r->table);
		return 0;
	}
	return 1;
}

static void
registry_report_close(struct registry_report *r)
{
	geoip_close(&r->geoip);
	registry_table_clear(&r->table);
}

static int
registry_report_each(void *context, const unsigned char *address,
    size_t length, uint64_t packets, uint64_t requests)
{
	struct registry_report *r = context;
	struct sockaddr_storage ss;
	char located[3];
	const char *registered;
	size_t i;

	(void)requests;
	memset(&ss, 0, sizeof(ss));
	if (length == 4) {
		ss.ss_family = AF_INET;
		memcpy(&((struct sockaddr_in *)&ss)->sin_addr, address, 4);
	} else {
		ss.ss_family = AF_INET6;
		memcpy(&((struct sockaddr_in6 *)&ss)->sin6_addr, address, 16);
	}
	registered = registry_table_country(&r->table,
	    registry_table_lookup(&r->table, (struct sockaddr *)&ss));
	if (registered[0] == '\0' || strcmp(registered, "EU") == 0 ||
	    strcmp(registered, "AP") == 0 || strcmp(registered, "ZZ") == 0 ||
	    !geoip_country(&r->geoip, (struct sockaddr *)&ss, located))
		return 0;
	for (i = 0; i < r->count && strcmp(r->codes[i], located) != 0; i++)
		;
	if (i == r->count) {
		if (r->count == NCOUNTRY)
			return 0;
		memcpy(r->codes[r->count++], located, 3);
	}
	r->known[i] += packets;
	if (strcmp(registered, located) != 0)
		r->elsewhere[i] += packets;
	return 0;
}

/*
 * The 15 countries with the most located packets in the last day's address
 * rows, and the part of those registered in another country; nothing when
 * no row could be compared.
 */
static void
registry_report_print(struct history_query *query, struct registry_report *r)
{
	uint64_t newest = 0, start;
	size_t k, best;
	int printed;

	if (history_query_latest_minute(query, &newest) == -1 || newest == 0)
		return;
	start = newest + 1 > 24 * 60 ? newest + 1 - 24 * 60 : 0;
	if (history_query_source_rows(query, start, newest + 1,
		registry_report_each, r) == -1 ||
	    r->count == 0)
		return;
	printf("\nRegistered elsewhere (address rows of the last 24h, located "
	       "and registered as now)\n%-8s %14s %11s\n",
	    "Country", "Packets", "Elsewhere%");
	for (printed = 0; printed < 15; printed++) {
		for (best = r->count, k = 0; k < r->count; k++)
			if (r->known[k] != 0 &&
			    (best == r->count || r->known[k] > r->known[best]))
				best = k;
		if (best == r->count)
			break;
		printf("%-8s %14llu %10.2f%%\n", r->codes[best],
		    (unsigned long long)r->known[best],
		    100.0 * (double)r->elsewhere[best] /
			(double)r->known[best]);
		r->known[best] = 0;
	}
}

/* The countries report's periods, in hours, and their column names. */
static const int country_periods[] = {1, 6, 12, 24, 48, 72};
static const char *const country_names[] = {"1h", "6h", "12h", "24h", "48h",
    "72h"};

/* A period the data covers in full gets a column. */
static int
country_period_complete(const struct history_countries_result *result, int j)
{
	return result->coverage[j] >= (uint64_t)country_periods[j] * 60;
}

static void
countries_header(const struct history_countries_result *result)
{
	printf("NTP PACKETS BY COUNTRY\n\n");
	if (result->newest >= result->oldest && result->newest != 0) {
		uint64_t span = result->newest - result->oldest + 1;
		printf("History span:       %llu h %llu m\n",
		    (unsigned long long)(span / 60),
		    (unsigned long long)(span % 60));
	} else
		printf("History span:       0 m\n");
	printf("Recorded minutes:    %8llu\n",
	    (unsigned long long)result->present_minutes);
	printf("72h coverage:        %8.1f%%\n\n",
	    100.0 * (double)result->present_minutes / 4320.0);
}

/* The busiest countries first, by the shortest complete period. */
static void
countries_sort(struct history_countries_result *result, int sort_period)
{
	size_t i, k;

	for (i = 0; i < result->row_count; i++)
		for (k = i + 1; k < result->row_count; k++)
			if (result->rows[k].values[sort_period] >
			    result->rows[i].values[sort_period]) {
				struct history_country_row swap =
				    result->rows[i];
				result->rows[i] = result->rows[k];
				result->rows[k] = swap;
			}
}

/* The 15 busiest countries, then the rest as Other. */
static void
countries_table(const struct history_countries_result *result,
    int sort_period)
{
	uint64_t totals[6] = {0};
	int j, have_other = 0, printed = 0;
	size_t i;
	char code[sizeof(result->rows[0].code)];

	printf("Complete windows:");
	for (j = 0; j < 6; j++)
		if (country_period_complete(result, j))
			printf(" %s", country_names[j]);
	printf("\n\n%-8s", "Country");
	for (j = 0; j < 6; j++)
		if (country_period_complete(result, j))
			printf(" %14s", country_names[j]);
	printf("\n%-8s", "--------");
	for (j = 0; j < 6; j++)
		if (country_period_complete(result, j))
			printf(" %14s", "--------------");
	printf("\n");
	for (i = 0; i < result->row_count && printed < 15; i++) {
		if (result->rows[i].values[sort_period] == 0)
			continue;
		ui_format_sanitize(code, sizeof(code), result->rows[i].code);
		printf("%-8s", code);
		for (j = 0; j < 6; j++)
			if (country_period_complete(result, j)) {
				printf(" %14llu",
				    (unsigned long long)result->rows[i]
					.values[j]);
				totals[j] += result->rows[i].values[j];
			}
		printf("\n");
		printed++;
	}
	for (j = 0; j < 6; j++)
		if (country_period_complete(result, j) &&
		    result->grand_totals[j] > totals[j])
			have_other = 1;
	if (!have_other)
		return;
	printf("%-8s", "Other");
	for (j = 0; j < 6; j++)
		if (country_period_complete(result, j))
			printf(" %14llu",
			    (unsigned long long)(result->grand_totals[j] >
					totals[j] ?
				    result->grand_totals[j] - totals[j] :
				    0));
	printf("\n");
}

int
report_countries(const struct report_context *ctx)
{
	int j;
	struct database database;
	struct history_query query;
	struct history_countries_result result;
	int sort_period = -1, registry;
	static struct registry_report reg;
	/* Before the sandbox: the ranges file is outside its view. */
	registry = registry_report_open(ctx, &reg);
	if ((database_init(&database, ctx->db_path),
		database_open_readonly(&database)) == -1) {
		if (registry)
			registry_report_close(&reg);
		return 1;
	}
	history_query_attach(&query, database.handle);
	if (report_sandbox(ctx) == -1 ||
	    history_query_countries(&query, &result) == -1) {
		log_warnx("countries query: %s", history_query_error(&query));
		history_query_close(&query);
		(void)database_close(&database);
		if (registry)
			registry_report_close(&reg);
		return 1;
	}
	for (j = 0; j < 6; j++)
		if (country_period_complete(&result, j) && sort_period < 0)
			sort_period = j;
	countries_header(&result);
	if (sort_period < 0)
		printf(
		    "No complete reporting windows available yet.\n\nThe 1h "
		    "window requires 60 consecutive minute buckets.\nContinue "
		    "collecting data until a complete window is available.\n");
	else {
		countries_sort(&result, sort_period);
		countries_table(&result, sort_period);
	}
	if (registry) {
		registry_report_print(&query, &reg);
		registry_report_close(&reg);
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
	if (!country_code_valid(code, strlen(code))) {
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

/* The rate report's window, coverage, average and peak. */
static void
rate_summary(const struct history_rate_result *result, int hours,
    uint64_t expected)
{
	uint64_t missing =
	    expected > result->minutes ? expected - result->minutes : 0;
	/* Every minute recorded, and each watched whole. */
	int whole = result->minutes == expected && result->partial_minutes == 0;
	time_t start_time = (time_t)(result->start * 60);
	time_t end_time = (time_t)(result->end * 60);

	printf("NTP TRAFFIC RATE - LAST %dh\n\n", hours);
	printf("Start:              %s", ctime(&start_time));
	printf("End:                %s", ctime(&end_time));
	printf("Recorded minutes: %llu / %d\n",
	    (unsigned long long)result->minutes, hours * 60);
	printf("Coverage:           %.1f%%\n",
	    expected ? 100.0 * (double)result->minutes / (double)expected :
		       0.0);
	printf("Missing minutes:     %llu\n", (unsigned long long)missing);
	if (result->partial_minutes != 0)
		printf("Partial minutes:     %llu (not watched whole)\n",
		    (unsigned long long)result->partial_minutes);
	if (result->newest_left_out)
		printf("Newest minute:       left out (not finished)\n");
	printf("Total packets (legacy rows untyped): %llu\n",
	    (unsigned long long)result->total);
	if (whole)
		printf("Average packets/sec: %.2f\n",
		    (double)result->total / ((double)hours * 3600.0));
	else
		printf("Average packets/sec: unavailable\n                     "
		       "incomplete window\n");
	if (result->peak_minute != 0) {
		time_t peak_time = (time_t)(result->peak_minute * 60);
		printf("Peak packets/min:    %llu\n",
		    (unsigned long long)result->peak_packets);
		if (whole)
			printf("Peak packets/sec:    %.2f\n",
			    (double)result->peak_packets / 60.0);
		else
			printf("Peak packets/sec:    unavailable\n");
		printf("Peak minute:         %s", ctime(&peak_time));
	} else {
		printf("Peak packets/min:    0\nPeak packets/sec:    "
		       "unavailable\n");
	}
}

/* The last 1, 5, 15 and 60 minutes, where the window is that long. */
static void
rate_rolling_print(const struct history_rate_result *result,
    uint64_t expected)
{
	static const uint64_t windows[] = {1, 5, 15, 60};
	static const char *const names[] = {"1 minute", "5 minutes",
	    "15 minutes", "1 hour"};
	size_t i;

	printf("\nRolling rates:\n");
	for (i = 0; i < 4; i++) {
		if (windows[i] > expected)
			continue;
		if (result->rolling_minutes[i] == windows[i] &&
		    result->rolling_partial[i] == 0)
			printf("  %-10s %10.2f packets/sec\n", names[i],
			    (double)result->rolling_packets[i] /
				((double)windows[i] * 60.0));
		else if (result->rolling_minutes[i] == windows[i])
			printf("  %-10s unavailable (%llu partial minutes)\n",
			    names[i],
			    (unsigned long long)result->rolling_partial[i]);
		else
			printf("  %-10s unavailable (%llu/%llu minutes, %.1f%% "
			       "coverage)\n",
			    names[i],
			    (unsigned long long)result->rolling_minutes[i],
			    (unsigned long long)windows[i],
			    100.0 * (double)result->rolling_minutes[i] /
				(double)windows[i]);
	}
}

int
report_rate(const struct report_context *ctx, int hours)
{
	struct database database;
	struct history_query query;
	struct history_rate_result result;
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
	if (!result.has_data)
		printf("NTP TRAFFIC RATE - LAST %dh\n\nNo traffic data "
		       "available.\n",
		    hours);
	else {
		rate_summary(&result, hours, (uint64_t)hours * 60);
		rate_rolling_print(&result, (uint64_t)hours * 60);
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

/* The population's window, totals, concentration and first appearance. */
static void
population_print_summary(const struct report_context *ctx, uint64_t start,
    uint64_t end, int coverage, const struct source_history_result *result)
{
	uint64_t top10 = result->top_packets[0],
		 top100 = result->top_packets[1],
		 top1000 = result->top_packets[2];

	printf("ADDRESS POPULATION: selected UTC half-open [%llu,%llu), "
	       "run=%s\n",
	    (unsigned long long)start, (unsigned long long)end,
	    ctx->filters.session[0] ? ctx->filters.session : "all");
	printf("Observed addresses=%llu run-specific associations=%llu "
	       "runs=%llu data packets=%llu requests=%llu\n",
	    (unsigned long long)result->sources,
	    (unsigned long long)result->associations,
	    (unsigned long long)result->runs,
	    (unsigned long long)result->packets,
	    (unsigned long long)result->requests);
	printf("Observation: packets %llu, addresses %llu (associations "
	       "remain run-specific)\n",
	    (unsigned long long)result->packets,
	    (unsigned long long)result->sources);
	printf("Exact selected-data address concentration: top10=%llu (%.2f%%) "
	       "top100=%llu (%.2f%%) top1000=%llu (%.2f%%)\n",
	    (unsigned long long)top10,
	    result->packets ?
		100.0 * (double)top10 / (double)result->packets :
		0.0,
	    (unsigned long long)top100,
	    result->packets ?
		100.0 * (double)top100 / (double)result->packets :
		0.0,
	    (unsigned long long)top1000,
	    result->packets ?
		100.0 * (double)top1000 / (double)result->packets :
		0.0);
	printf("Address coverage: %s; addresses across runs are deduplicated, "
	       "polling NEVER bridged across runs\n",
	    coverage ? "complete" : "N/A incomplete/summary-only/overlap");
	printf("First appearance in selected retained data: new=%llu "
	       "preexisting=%llu (not returning cohorts)\n",
	    (unsigned long long)result->new_sources,
	    (unsigned long long)result->preexisting);
}

/* Addresses by their requests, then by how long they were seen. */
static void
population_print_buckets(uint64_t start, uint64_t end, int coverage,
    const struct source_history_result *result)
{
	uint64_t life[OBS_LIFETIME_BUCKETS] = {0};
	int i;

	printf("Requests per association buckets (run-specific):\n");
	for (i = 0; i < OBS_REQUEST_BUCKETS; i++) {
		char source_share[24] = "N/A", data_share[24] = "N/A";
		if (result->associations)
			snprintf(source_share, sizeof(source_share), "%.2f%%",
			    100.0 * (double)result->request_sources[i] /
				(double)result->associations);
		if (result->packets)
			snprintf(data_share, sizeof(data_share), "%.2f%%",
			    100.0 * (double)result->request_packets[i] /
				(double)result->packets);
		printf("  %s associations=%llu (%s) data packets=%llu (%s)\n",
		    obs_request_labels[i],
		    (unsigned long long)result->request_sources[i],
		    source_share,
		    (unsigned long long)result->request_packets[i], data_share);
	}
	printf("  no-request associations=%llu data packets=%llu (included in "
	       "denominators)\n",
	    (unsigned long long)result->zero_requests,
	    (unsigned long long)result->zero_request_packets);
	printf(
	    "Observed lifetime buckets (run-specific data; not survival):\n");
	memcpy(life, result->lifetime, sizeof(life));
	for (i = 0; i < OBS_LIFETIME_BUCKETS; i++) {
		uint64_t lower = obs_lifetime_min[i];
		if (life[i] == 0 && (!coverage || (end - start) * 60 < lower))
			printf("  %s=N/A (incomplete or short observation)\n",
			    obs_lifetime_labels[i]);
		else
			printf("  %s=%llu\n", obs_lifetime_labels[i],
			    (unsigned long long)life[i]);
	}
}

/* The poll intervals, and each cohort's median. */
static void
population_print_polling(const struct source_history_result *result)
{
	int i, c, median;

	printf("Validated request interval evidence: count=%llu "
	       "boundary-excluded=%llu ambiguous-rows=%llu "
	       "incompatible-rows=%llu\n",
	    (unsigned long long)result->intervals,
	    (unsigned long long)result->boundary_excluded,
	    (unsigned long long)result->ambiguous_rows,
	    (unsigned long long)result->incompatible_rows);
	for (i = 0; i < HIST_BINS; i++)
		printf("  %s: %llu\n", poll_ranges[i],
		    (unsigned long long)result->hist[i]);
	median = poll_quantile(result->hist, result->intervals, 50);
	printf("Packet-weighted P50=%s (accepted intervals, not association "
	       "votes)\n",
	    median < 0 ? "N/A" : poll_ranges[median]);
	for (c = 0; c < POLL_COHORTS; c++) {
		uint64_t sources = 0;
		for (i = 0; i < HIST_BINS; i++)
			sources += result->cohorts.votes[c][i];
		median = poll_quantile(result->cohorts.votes[c], sources, 50);
		printf("Association-weighted %s: associations=%llu P50=%s "
		       "(one vote per qualified association)\n",
		    poll_cohort_labels[c], (unsigned long long)sources,
		    median < 0 ? "N/A" : poll_ranges[median]);
	}
}

/* The experimental model, when one run covers the window cleanly. */
static void
population_print_model(uint64_t start, uint64_t end, int coverage,
    struct source_history_result *result)
{
	struct association_result model;
	uint64_t start_ns = start * 60000000000ULL,
		 end_ns = end * 60000000000ULL;
	int i;

	if (!coverage || result->runs != 1 || result->incompatible_rows ||
	    result->ambiguous_rows) {
		printf(
		    "Historical model: N/A (incomplete coverage/cross-session "
		    "identity/format/boundary ambiguity)\n");
		return;
	}
	result->cohorts.observed_asof_ns = end_ns;
	model = association_evaluate(&result->cohorts, start_ns, end_ns, end_ns,
	    0);
	if (model.status != ASSOCIATION_READY) {
		printf("Historical model: N/A (%s)\n",
		    association_reasons[model.status]);
		return;
	}
	printf("EXPERIMENTAL same-window qualified requests/sec=%.3g; "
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
	       "outliers distort the rate; no top1%% exclusion\n");
}

int
report_source_population(const struct report_context *ctx, sqlite3 *db,
    int hours)
{
	uint64_t newest = 0, start, end;
	int coverage, unfinished, left_out = 0, status = 1;
	struct source_history_result result;
	struct history_query history;
	history_query_attach(&history, db);
	if (ctx->temp_dir != NULL)
		(void)sqlite3_exec(db, "PRAGMA temp_store=FILE", NULL, NULL,
		    NULL);
	if (history_query_latest_minute(&history, &newest) == -1)
		goto cleanup;
	if (!newest) {
		printf("ADDRESS POPULATION: N/A (no new session summary)\n");
		status = 0;
		goto cleanup;
	}
	end = newest + 1;
	start = end > (uint64_t)hours * 60 ? end - (uint64_t)hours * 60 : 0;
	if ((coverage = history_query_source_coverage(&history, start, end,
		 ctx->filters.session)) < 0 ||
	    (unfinished = history_query_minute_unfinished(&history,
		 newest)) < 0)
		goto cleanup;
	/*
	 * Only the minute still being written kept coverage back: the window
	 * that ends before it, if covered. Never further back.
	 */
	if (!coverage && unfinished && end > 1) {
		uint64_t before_start = start > 0 ? start - 1 : 0;
		int before = history_query_source_coverage(&history,
		    before_start, end - 1, ctx->filters.session);

		if (before < 0)
			goto cleanup;
		if (before == 1) {
			start = before_start;
			end--;
			coverage = left_out = 1;
		}
	}
	if (history_query_source_population(&history, start, end,
		ctx->filters.country, ctx->filters.asn, ctx->filters.family,
		ctx->filters.session, &result) == -1)
		goto cleanup;
	population_print_summary(ctx, start, end, coverage, &result);
	if (left_out)
		printf("Newest minute %llu left out: it is not finished\n",
		    (unsigned long long)end);
	population_print_buckets(start, end, coverage, &result);
	population_print_polling(&result);
	population_print_model(start, end, coverage, &result);
	printf("Physical devices not identifiable. Survival/ASN polling/churn: "
	       "N/A (not retained cohorts).\n");
	status = 0;
cleanup:
	/* A report never fails silently (see the legacy path below). */
	if (status)
		log_warnx("population query: %s",
		    history_query_error(&history));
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
	size_t n;
	int i;

	if (!r->has_data) {
		printf("ADDRESS POPULATION - LAST %dh\n\nNo address-minute "
		       "data available.\n",
		    hours);
		return;
	}
	printf("ADDRESS POPULATION - LAST %dh\n", hours);
	printf("Observation: minutes %llu-%llu, packets %llu, addresses %llu, "
	       "average packet rate %.3f\n",
	    (unsigned long long)r->start, (unsigned long long)(r->end - 1),
	    (unsigned long long)r->packets, (unsigned long long)r->sources,
	    (double)r->packets / (double)(hours * 3600));
	printf("Legacy database rows are untyped; not a request count "
	       "or proof of polling.\n");
	printf("Packets per address buckets (addresses,%%; packets,%%):\n");
	for (i = 0; i < HISTORY_LEGACY_PACKET_BUCKETS; i++) {
		uint64_t ns = r->packet_sources[i], np = r->bucket_packets[i];
		printf("  %s: %" PRIu64 " (%.2f%%), %" PRIu64 " (%.2f%%)\n",
		    packet_names[i], ns,
		    r->sources ? 100.0 * (double)ns / (double)r->sources : 0.0,
		    np,
		    r->packets ? 100.0 * (double)np / (double)r->packets : 0.0);
	}
	printf("Lifetime buckets:\n");
	for (i = 0; i < HISTORY_LEGACY_LIFETIME_BUCKETS; i++)
		printf("  %s: %llu\n", lifetime_names[i],
		    (unsigned long long)r->lifetime[i]);
	printf("Historical polling: N/A (legacy/mixed formats; compatible "
	       "session-keyed client rows not stored).\n");
	printf("Top-address concentration (packets,%%; packets/sec excluding "
	       "top): ");
	for (i = 0; i < 4; i++) {
		uint64_t top = r->top_packets[i];
		printf("top%d=%" PRIu64 " (%.2f%%), packets/sec=%.3f%s",
		    top_ranks[i],
		    top,
		    r->packets ? 100.0 * (double)top / (double)r->packets : 0.0,
		    (double)(r->packets - top) / (hours * 3600.0),
		    i == 3 ? "\n" : "; ");
	}
	printf("Device counts: N/A (polling observations are not physical "
	       "device identities).\n");
	printf("Historical hourly address buckets (UTC hour: "
	       "active/new/preexisting/absent-now/cumulative):\n");
	for (n = 0; n < r->hour_count; n++) {
		const struct history_legacy_hour *h = &r->hours[n];
		printf("  %llu: %llu/%llu/%llu/%llu/%llu\n",
		    (unsigned long long)h->hour, (unsigned long long)h->active,
		    (unsigned long long)h->new_sources,
		    (unsigned long long)h->preexisting,
		    (unsigned long long)h->absent_now,
		    (unsigned long long)h->cumulative);
	}
	printf(". Short-lived/NAT behaviour can inflate or merge clients.\n");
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
		printf("ADDRESS POPULATION: N/A (selected run has no "
		       "compatible address history)\n");
		(void)database_close(&database);
		return 0;
	}
	printf("Legacy fallback: new address history N/A; legacy rows are not "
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

/* The stats window, its filters and how much of it the data covers. */
static void
stats_coverage(const struct report_context *ctx, const char *window,
    const struct historical_result *result)
{
	printf("STATS %s: half-open UTC minute buckets [%llu,%llu), anchored "
	       "newest new summary\n",
	    window, (unsigned long long)result->start_minute,
	    (unsigned long long)result->end_minute);
	printf("Filters country=%s ASN=%d family=%s (same membership for all "
	       "protocol sections)\n",
	    ctx->filters.country[0] ? ctx->filters.country : "all",
	    ctx->filters.asn,
	    ctx->filters.family == AF_INET      ? "4" :
		ctx->filters.family == AF_INET6 ? "6" :
						  "all");
	printf("Newest actual observation end: %llu Unix microseconds; no "
	       "extrapolation to bucket end\n",
	    (unsigned long long)result->actual_end_us);
	if (result->newest_left_out)
		printf("Newest minute %llu left out: it is not finished\n",
		    (unsigned long long)result->end_minute);
	printf("Coverage: requested=%llu complete=%llu partial/overlap=%llu "
	       "missing=%llu incompatible=%llu; summed session "
	       "observed=%.3fs\n",
	    (unsigned long long)result->requested_minutes,
	    (unsigned long long)result->complete_minutes,
	    (unsigned long long)result->partial_minutes,
	    (unsigned long long)result->missing_minutes,
	    (unsigned long long)result->incompatible_minutes,
	    (double)result->observed_us / 1000000.0);
	printf("Observed requests: %llu\n",
	    (unsigned long long)result->protocol.requests);
	if (result->qps_available)
		printf("Requests/sec: %.3g (complete covered window)\n",
		    result->request_qps);
	else
		printf(
		    "Requests/sec: N/A (no complete compatible window "
		    "coverage; "
		    "startup/current/shutdown/loss/overlap/missing)\n");
}

/* The protocol counts, countries and networks, and addresses. */
static void
stats_protocol(const struct historical_result *result)
{
	const struct history_protocol *p = &result->protocol;

	printf("Recognised UDP123: data=%llu control=%llu private=%llu "
	       "invalid=%llu truncated=%llu\n",
	    (unsigned long long)p->outcomes[0],
	    (unsigned long long)p->outcomes[1],
	    (unsigned long long)p->outcomes[2],
	    (unsigned long long)p->outcomes[3],
	    (unsigned long long)p->outcomes[4]);
	printf("Valid structural versions v1..4: %llu/%llu/%llu/%llu\n",
	    (unsigned long long)p->versions[1],
	    (unsigned long long)p->versions[2],
	    (unsigned long long)p->versions[3],
	    (unsigned long long)p->versions[4]);
	printf("Valid modes m1..7: %llu/%llu/%llu/%llu/%llu/%llu/%llu\n",
	    (unsigned long long)p->modes[1], (unsigned long long)p->modes[2],
	    (unsigned long long)p->modes[3], (unsigned long long)p->modes[4],
	    (unsigned long long)p->modes[5], (unsigned long long)p->modes[6],
	    (unsigned long long)p->modes[7]);
	printf("Observed known country/ASN counts: %llu/%llu; unknown "
	       "geography/ASN retained as ?"
	       "?/0\n",
	    (unsigned long long)result->countries,
	    (unsigned long long)result->asns);
	if (result->sources_available)
		printf("Addresses=%llu run-specific associations=%llu "
		       "(same IP across runs not polling-bridged)\n",
		    (unsigned long long)result->sources,
		    (unsigned long long)result->associations);
	else
		printf("Addresses: N/A (incomplete or summary-only "
		       "address coverage)\n");
	printf("Association-weighted cohorts: use population; survival/ASN "
	       "polling/churn: N/A\n");
	printf("Physical devices not identifiable; legacy format0 rows not "
	       "reinterpreted.\n");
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
	stats_coverage(ctx, window, &result);
	stats_protocol(&result);
	(void)database_close(&database);
	return 0;
}

/*
 * ntpgeo clouds: the address rows of the window looked up in the cloud
 * providers' ranges as they are now, by provider and region. Rows are
 * streamed, not grouped; only cloud addresses are remembered, to count
 * each once.
 */
struct cloud_report_row {
	int provider;
	const char *region;
	uint64_t packets, requests, addresses;
};

struct cloud_report {
	const struct cloud_table *table;
	int32_t *row_of; /* per table entry: its row, or -1 */
	struct cloud_report_row *rows;
	size_t count, capacity;
	/* Cloud addresses seen: 17 bytes each (length, address), hashed. */
	unsigned char *seen;
	size_t seen_count, seen_capacity;
	uint64_t packets, requests, cloud_packets, cloud_requests;
	int failed;
};

static uint64_t
cloud_report_hash(const unsigned char *key)
{
	uint64_t hash = UINT64_C(1469598103934665603);
	int i;

	for (i = 0; i < 17; i++) {
		hash ^= key[i];
		hash *= UINT64_C(1099511628211);
	}
	return hash;
}

/* 1 when the address is new, 0 when seen, -1 out of memory. */
static int
cloud_report_first(struct cloud_report *r, const unsigned char *address,
    size_t length)
{
	unsigned char key[17] = {0}, *slot, *old;
	size_t i, mask, old_capacity;

	key[0] = (unsigned char)length;
	memcpy(key + 1, address, length);
	if ((r->seen_count + 1) * 4 >= r->seen_capacity * 3) {
		old = r->seen;
		old_capacity = r->seen_capacity;
		r->seen_capacity = old_capacity ? old_capacity * 2 : 4096;
		if ((r->seen = calloc(r->seen_capacity, 17)) == NULL) {
			r->seen = old;
			r->seen_capacity = old_capacity;
			return -1;
		}
		r->seen_count = 0;
		for (i = 0; i < old_capacity; i++)
			if (old[i * 17] != 0)
				(void)cloud_report_first(r, old + i * 17 + 1,
				    old[i * 17]);
		free(old);
	}
	mask = r->seen_capacity - 1;
	for (i = (size_t)cloud_report_hash(key) & mask;; i = (i + 1) & mask) {
		slot = r->seen + i * 17;
		if (slot[0] == 0) {
			memcpy(slot, key, 17);
			r->seen_count++;
			return 1;
		}
		if (memcmp(slot, key, 17) == 0)
			return 0;
	}
}

static struct cloud_report_row *
cloud_report_row(struct cloud_report *r, const struct cloud_entry *e)
{
	size_t entry = (size_t)(e - r->table->entries), i;
	const char *region = cloud_table_region(r->table, e);
	struct cloud_report_row *rows;

	if (r->row_of[entry] >= 0)
		return &r->rows[r->row_of[entry]];
	for (i = 0; i < r->count; i++)
		if (r->rows[i].provider == e->provider &&
		    strcmp(r->rows[i].region, region) == 0)
			break;
	if (i == r->count) {
		if (r->count == r->capacity) {
			r->capacity = r->capacity ? r->capacity * 2 : 64;
			rows = reallocarray(r->rows, r->capacity,
			    sizeof(*rows));
			if (rows == NULL)
				return NULL;
			r->rows = rows;
		}
		memset(&r->rows[i], 0, sizeof(r->rows[i]));
		r->rows[i].provider = e->provider;
		r->rows[i].region = region;
		r->count++;
	}
	r->row_of[entry] = (int32_t)i;
	return &r->rows[i];
}

static int
cloud_report_each(void *context, const unsigned char *address, size_t length,
    uint64_t packets, uint64_t requests)
{
	struct cloud_report *r = context;
	struct sockaddr_storage ss;
	const struct cloud_entry *e;
	struct cloud_report_row *row;
	int first;

	r->packets += packets;
	r->requests += requests;
	memset(&ss, 0, sizeof(ss));
	if (length == 4) {
		ss.ss_family = AF_INET;
		memcpy(&((struct sockaddr_in *)&ss)->sin_addr, address, 4);
	} else {
		ss.ss_family = AF_INET6;
		memcpy(&((struct sockaddr_in6 *)&ss)->sin6_addr, address, 16);
	}
	if ((e = cloud_table_lookup(r->table, (struct sockaddr *)&ss)) == NULL)
		return 0;
	if ((row = cloud_report_row(r, e)) == NULL ||
	    (first = cloud_report_first(r, address, length)) == -1) {
		r->failed = 1;
		return 1;
	}
	row->packets += packets;
	row->requests += requests;
	row->addresses += (uint64_t)first;
	r->cloud_packets += packets;
	r->cloud_requests += requests;
	return 0;
}

static int
cloud_report_order(const void *a, const void *b)
{
	const struct cloud_report_row *x = a, *y = b;

	if (x->packets != y->packets)
		return x->packets > y->packets ? -1 : 1;
	return x->provider - y->provider;
}

static void
cloud_report_print(const struct cloud_report *r, int hours, int limit,
    const char *fetched)
{
	struct cloud_report_row totals[CLOUD_KINDS_MAX];
	const struct cloud_table *t = r->table;
	char packets[32], requests[32], addresses[32], all[32];
	size_t i;
	int p, kind = (int)strlen("Kind");

	ui_format_count(packets, sizeof(packets), r->cloud_packets);
	ui_format_count(all, sizeof(all), r->packets);
	printf("ADDRESS KINDS - LAST %dh (ranges fetched %s)\n", hours,
	    fetched[0] ? fetched : "date unknown");
	printf("Packets from address kinds: %s of %s (%.3f%%)\n\n", packets,
	    all, r->packets ? 100.0 * (double)r->cloud_packets /
		    (double)r->packets : 0.0);
	memset(totals, 0, sizeof(totals));
	for (i = 0; i < r->count; i++) {
		totals[r->rows[i].provider].packets += r->rows[i].packets;
		totals[r->rows[i].provider].requests += r->rows[i].requests;
		totals[r->rows[i].provider].addresses += r->rows[i].addresses;
	}
	/* The kinds file names the categories: as wide as the longest. */
	for (p = CLOUD_NONE + 1; (size_t)p < cloud_kind_slots(t); p++)
		if ((int)strlen(cloud_kind_category(t, p)) > kind)
			kind = (int)strlen(cloud_kind_category(t, p));
	printf("%-*s %-20s %12s %12s %12s %8s\n", kind, "Kind", "Provider",
	    "Addresses", "Packets", "Requests", "Share");
	for (p = CLOUD_NONE + 1; (size_t)p < cloud_kind_slots(t); p++) {
		ui_format_count(addresses, sizeof(addresses),
		    totals[p].addresses);
		ui_format_count(packets, sizeof(packets), totals[p].packets);
		ui_format_count(requests, sizeof(requests), totals[p].requests);
		printf("%-*s %-20s %12s %12s %12s %7.3f%%\n", kind,
		    cloud_kind_category(t, p), cloud_kind_name(t, p),
		    addresses, packets, requests,
		    r->packets ? 100.0 * (double)totals[p].packets /
			    (double)r->packets : 0.0);
	}
	printf("\n%-20s %-24s %10s %12s %8s\n", "Provider", "Region",
	    "Addresses", "Packets", "Share");
	for (i = 0; i < r->count && (int)i < limit; i++) {
		ui_format_count(addresses, sizeof(addresses),
		    r->rows[i].addresses);
		ui_format_count(packets, sizeof(packets), r->rows[i].packets);
		printf("%-20s %-24.24s %10s %12s %7.3f%%\n",
		    cloud_kind_name(t, r->rows[i].provider),
		    r->rows[i].region[0] ? r->rows[i].region : "-", addresses,
		    packets, r->packets ? 100.0 * (double)r->rows[i].packets /
			    (double)r->packets : 0.0);
	}
	if (r->count > (size_t)limit)
		printf("(%zu more regions; -l shows more)\n",
		    r->count - (size_t)limit);
	printf("Addresses are looked up in today's ranges; a provider's "
	       "ranges change.\n");
	/* The credits the lists' terms ask for, where their figures show. */
	for (p = CLOUD_NONE + 1; (size_t)p < cloud_kind_slots(t); p++)
		if (t->providers[p] != 0 && cloud_kind_credit(t, p)[0] != '\0')
			printf("%s\n", cloud_kind_credit(t, p));
}

/*
 * Network types: each PeeringDB type's networks, packets and requests;
 * the last row is traffic outside every network (AS 0).
 */
struct type_report {
	const struct peeringdb_table *table;
	uint64_t networks[PEERINGDB_TYPE_ROWS + 1];
	uint64_t packets[PEERINGDB_TYPE_ROWS + 1];
	uint64_t requests[PEERINGDB_TYPE_ROWS + 1];
	uint64_t total;
};

static int
type_report_each(void *context, uint32_t asn, uint64_t packets,
    uint64_t requests)
{
	struct type_report *r = context;
	int type = asn == 0 ? PEERINGDB_TYPE_ROWS :
			      peeringdb_type_of(r->table, asn);

	r->networks[type] += asn != 0;
	r->packets[type] += packets;
	r->requests[type] += requests;
	r->total += packets;
	return 0;
}

static void
type_report_print(const struct type_report *r, int hours, const char *fetched)
{
	char networks[32], packets[32], requests[32];
	int type;

	printf("\nNETWORK TYPES - LAST %dh (PeeringDB fetched %s; each "
	       "network declares its own type)\n",
	    hours, fetched[0] ? fetched : "date unknown");
	printf("%-22s %10s %14s %14s %8s\n", "Type", "Networks", "Packets",
	    "Requests", "Share");
	for (type = 0; type <= PEERINGDB_TYPE_ROWS; type++) {
		if (r->packets[type] == 0)
			continue;
		ui_format_count(networks, sizeof(networks), r->networks[type]);
		ui_format_count(packets, sizeof(packets), r->packets[type]);
		ui_format_count(requests, sizeof(requests), r->requests[type]);
		printf("%-22s %10s %14s %14s %7.3f%%\n",
		    type == PEERINGDB_TYPE_ROWS ? "no network" :
						  peeringdb_type_label(type),
		    type == PEERINGDB_TYPE_ROWS ? "-" : networks, packets,
		    requests,
		    r->total ? 100.0 * (double)r->packets[type] /
			    (double)r->total : 0.0);
	}
}

/* The network types section of the window, after the kinds. 0 or -1. */
static int
type_report_run(struct history_query *history, uint64_t start, uint64_t end,
    int hours, const struct peeringdb_table *peeringdb)
{
	struct type_report types;

	memset(&types, 0, sizeof(types));
	types.table = peeringdb;
	if (history_query_asn_totals(history, start, end, type_report_each,
		&types) == -1) {
		log_warnx("network types: %s", history_query_error(history));
		return -1;
	}
	type_report_print(&types, hours, peeringdb->fetched);
	return 0;
}

/*
 * The PeeringDB names, before the sandbox; as for capture, a missing
 * default file is no error. 1 loaded, 0 none, -1 a failure to report.
 */
static int
type_report_load(struct peeringdb_table *table, const char *path)
{
	char error[256];

	if (path == NULL || strcmp(path, "off") == 0 ||
	    access(path, F_OK) == -1)
		return 0;
	if (peeringdb_load(table, path, error, sizeof(error)) == -1) {
		log_warnx("PeeringDB names %s: %s", path, error);
		return -1;
	}
	return 1;
}

int
report_clouds(const struct report_context *ctx, int hours, int limit,
    const char *cloud_path, const char *peeringdb_path)
{
	struct peeringdb_table peeringdb;
	int have_types;
	struct cloud_table table;
	struct cloud_report report;
	struct database database;
	struct history_query history;
	uint64_t newest = 0, start, end;
	char error[256];
	int status = 1;

	if (!valid_hours(hours))
		return 1;
	if (strcmp(cloud_path, "off") == 0) {
		log_warnx("kinds: the address kinds are off");
		return 1;
	}
	/* Before the sandbox: the ranges file is outside its view. */
	if (cloud_table_load(&table, cloud_path, error, sizeof(error)) == -1) {
		log_warnx("address kinds %s", error);
		return 1;
	}
	memset(&peeringdb, 0, sizeof(peeringdb));
	if ((have_types = type_report_load(&peeringdb, peeringdb_path)) == -1) {
		cloud_table_clear(&table);
		return 1;
	}
	memset(&report, 0, sizeof(report));
	report.table = &table;
	if ((report.row_of = malloc(table.count * sizeof(*report.row_of))) ==
	    NULL) {
		cloud_table_clear(&table);
		return 1;
	}
	memset(report.row_of, 0xff, table.count * sizeof(*report.row_of));
	if ((database_init(&database, ctx->db_path),
		database_open_readonly(&database)) == -1)
		goto out;
	history_query_attach(&history, database.handle);
	if (report_sandbox(ctx) == -1 ||
	    history_query_latest_minute(&history, &newest) == -1)
		goto close;
	if (newest == 0) {
		printf("ADDRESS KINDS: N/A (no address rows yet)\n");
		status = 0;
		goto close;
	}
	end = newest + 1;
	start = end > (uint64_t)hours * 60 ? end - (uint64_t)hours * 60 : 0;
	if (history_query_source_rows(&history, start, end, cloud_report_each,
		&report) == -1 ||
	    report.failed) {
		log_warnx("clouds: %s", report.failed ? "out of memory" :
		    history_query_error(&history));
		goto close;
	}
	qsort(report.rows, report.count, sizeof(*report.rows),
	    cloud_report_order);
	cloud_report_print(&report, hours, limit, table.fetched);
	if (have_types &&
	    type_report_run(&history, start, end, hours, &peeringdb) == -1)
		goto close;
	status = 0;
close:
	history_query_close(&history);
	(void)database_close(&database);
out:
	free(report.rows);
	free(report.seen);
	free(report.row_of);
	cloud_table_clear(&table);
	peeringdb_clear(&peeringdb);
	return status;
}
