#include "peeringdb.h"
#include "ui_render.h"

/*
 * Page 6, Health: a one-screen summary (status, capture, database, memory,
 * checks, performance) and a technical view of sections, one value a line.
 * Method notes live in ? help, not on the screen.
 */

void
health_coarse_ms(struct ui_render_context *ctx, char *dst, size_t size,
    uint64_t value, int available)
{
	(void)ctx;
	char number[32], text[64];
	if (!available) {
		ui_format_copy(dst, size, "N/A");
		return;
	}
	if (value == 0) {
		ui_format_copy(dst, size, "0ms (coarse)");
		return;
	}
	if (value < 1000) {
		ui_format_count(number, sizeof(number), value);
		snprintf(text, sizeof(text), "%sms", number);
		ui_format_copy(dst, size, text);
	} else
		ui_format_duration(dst, size, (double)value, UI_TIME_MS, 1);
}

/*
 * "Label     text". Text too wide for the terminal wraps at its " | "
 * separators onto indented lines rather than being cut off.
 */
static void
health_line(struct ui_render_context *ctx, const char *label, const char *text)
{
	int empty;
	char *part;
	char line[512], rest[512];
	size_t width = ctx->view->environment.width > 0 ?
	    (size_t)ctx->view->environment.width :
	    80;
	snprintf(line, sizeof(line), "%-9s %s", label, text);
	if (strlen(line) <= width) {
		live_text(ctx, line);
		return;
	}
	strlcpy(rest, text, sizeof(rest));
	snprintf(line, sizeof(line), "%-9s", label);
	empty = 1;
	for (part = rest; part != NULL;) {
		char *separator = strstr(part, " | ");
		if (separator != NULL)
			*separator = '\0';
		if (!empty && strlen(line) + 3 + strlen(part) > width) {
			live_text(ctx, line);
			snprintf(line, sizeof(line), "%-9s", "");
			empty = 1;
		}
		strlcat(line, empty ? " " : " | ", sizeof(line));
		strlcat(line, part, sizeof(line));
		empty = 0;
		part = separator != NULL ? separator + 3 : NULL;
	}
	live_text(ctx, line);
}

static uint64_t
health_address_memory(const struct ui_health_view *view)
{
	return view->block_bytes != 0 &&
		view->blocks > UINT64_MAX / view->block_bytes ?
	    UINT64_MAX :
	    view->blocks * view->block_bytes;
}

/*
 * Time until the file system is full, and how fast it fills: "full in 1d
 * 22h", with "(full within 3 days)" or "(full within a day)" for the row
 * colour; "not growing", or "measuring growth" for the first hour.
 */
static void
health_disk_eta(const struct ui_health_view *view, char *eta, size_t size,
    char *rate, size_t rate_size)
{
	char when[32], per_day[32];
	double seconds;

	if (rate != NULL)
		rate[0] = '\0';
	if (view->disk_window == 0) {
		strlcpy(eta, "measuring growth", size);
		return;
	}
	if (view->disk_rate <= 0) {
		strlcpy(eta, "not growing", size);
		return;
	}
	seconds = (double)view->disk_free_bytes / view->disk_rate;
	ui_format_duration(when, sizeof(when), seconds, UI_TIME_S, 1);
	snprintf(eta, size, "full in %s%s", when,
	    seconds < 86400.0      ? " (full within a day)" :
		seconds < 259200.0 ? " (full within 3 days)" :
				     "");
	if (rate != NULL) {
		ui_format_bytes(per_day, sizeof(per_day),
		    (uint64_t)(view->disk_rate * 86400.0));
		snprintf(rate, rate_size, "%s/day (last %s)", per_day,
		    view->disk_window >= 86400 ? "day" : "hour");
	}
}

static void
health_disk_text(const struct ui_health_view *view, char *text, size_t size)
{
	char file[32], wal[32], free_space[32], percent[32];
	ui_format_bytes(file, sizeof(file), view->db_file_bytes);
	ui_format_bytes(wal, sizeof(wal), view->db_wal_bytes);
	ui_format_bytes(free_space, sizeof(free_space), view->disk_free_bytes);
	ui_format_percent(percent, sizeof(percent),
	    view->disk_total_bytes ? 100.0 * (double)view->disk_free_bytes /
		    (double)view->disk_total_bytes :
				     0.0,
	    view->disk_total_bytes != 0);
	if (view->db_known)
		snprintf(text, size, "%s file + %s WAL", file, wal);
	else
		snprintf(text, size, "file size N/A");
	if (view->disk_known) {
		strlcat(text, " | disk free ", size);
		strlcat(text, free_space, size);
		strlcat(text, " (", size);
		strlcat(text, percent, size);
		strlcat(text, ")", size);
	} else
		strlcat(text, " | disk free N/A", size);
	if (view->db_directory_shared)
		strlcat(text, " | directory readable by others", size);
	if (view->disk_known) {
		char eta[64];
		health_disk_eta(view, eta, sizeof(eta), NULL, 0);
		strlcat(text, " | ", size);
		strlcat(text, eta, size);
	}
}

/*
 * Lookup files older than this are marked stale: the country database is
 * updated weekly (MaxMind) or monthly (DB-IP), the other two daily.
 */
enum {
	GEOIP_STALE_DAYS = 45,
	DAILY_STALE_DAYS = 3
};

/*
 * "2026-10-27 (3 days ago)", ", stale" appended when older than limit days;
 * "date unknown" without a time.
 */
static void
health_age(struct ui_render_context *ctx, time_t when, int limit, char *out,
    size_t size)
{
	long days;
	struct tm tm;
	char date[16];
	time_t now = ctx->view->environment.wall_now;
	if (when <= 0 || gmtime_r(&when, &tm) == NULL ||
	    strftime(date, sizeof(date), "%Y-%m-%d", &tm) == 0) {
		snprintf(out, size, "date unknown");
		return;
	}
	days = now > when ? (long)((now - when) / 86400) : 0;
	if (now <= 0)
		snprintf(out, size, "%s", date);
	else if (days == 0)
		snprintf(out, size, "%s (today)", date);
	else
		snprintf(out, size, "%s (%ld day%s ago%s)", date, days,
		    days == 1 ? "" : "s", days > limit ? ", stale" : "");
}

/* MaxMind, IPtoASN and PeeringDB: what is loaded and how old it is. */
static void
health_lookups(struct ui_render_context *ctx, const struct ui_health_view *view,
    char *text, size_t size)
{
	char age[64], count[32];
	if (view->geoip_type != NULL) {
		health_age(ctx, (time_t)view->geoip_built, GEOIP_STALE_DAYS,
		    age, sizeof(age));
		snprintf(text, size, "Countries %s built %s", view->geoip_type,
		    age);
	} else
		snprintf(text, size, "Countries not loaded");
	if (view->asn_off)
		strlcat(text, " | IPtoASN off", size);
	else {
		ui_format_count(count, sizeof(count), view->asn_ranges);
		health_age(ctx, view->asn_file_time, DAILY_STALE_DAYS, age,
		    sizeof(age));
		strlcat(text, " | IPtoASN ", size);
		strlcat(text, count, size);
		strlcat(text, " ranges, file ", size);
		strlcat(text, age, size);
	}
	if (ctx->ui->peeringdb != NULL) {
		ui_format_count(count, sizeof(count),
		    ctx->ui->peeringdb->count);
		health_age(ctx, view->peeringdb_file_time, DAILY_STALE_DAYS,
		    age, sizeof(age));
		strlcat(text, " | PeeringDB ", size);
		strlcat(text, count, size);
		strlcat(text, " networks, file ", size);
		strlcat(text, age, size);
	} else {
		strlcat(text, " | PeeringDB ", size);
		strlcat(text, view->peeringdb != NULL ? view->peeringdb : "off",
		    size);
	}
	if (ctx->ui->clouds != NULL) {
		ui_format_count(count, sizeof(count), ctx->ui->clouds->count);
		health_age(ctx, view->cloud_file_time, DAILY_STALE_DAYS, age,
		    sizeof(age));
		strlcat(text, " | Kinds ", size);
		strlcat(text, count, size);
		strlcat(text, " ranges, file ", size);
		strlcat(text, age, size);
	} else if (view->clouds != NULL) {
		strlcat(text, " | Kinds ", size);
		strlcat(text, view->clouds, size);
	}
	if (view->registry_ranges != 0) {
		ui_format_count(count, sizeof(count), view->registry_ranges);
		health_age(ctx, view->registry_file_time, DAILY_STALE_DAYS,
		    age, sizeof(age));
		strlcat(text, " | Registry ", size);
		strlcat(text, count, size);
		strlcat(text, " ranges, file ", size);
		strlcat(text, age, size);
	} else if (view->registry != NULL) {
		strlcat(text, " | Registry ", size);
		strlcat(text, view->registry, size);
	}
}

/*
 * The located packets whose registration is known, and the part of them
 * registered in another country; 0 without the registration ranges.
 */
static int
health_registration_share(const struct analysis_result *snapshot,
    double *share)
{
	uint64_t known = 0, elsewhere = 0;
	int slot;

	if (snapshot == NULL || !snapshot->registry_loaded)
		return 0;
	for (slot = 0; slot < NCOUNTRY; slot++) {
		known += snapshot->registry[slot].known;
		elsewhere += snapshot->registry[slot].elsewhere;
	}
	*share = known != 0 ? 100.0 * (double)elsewhere / (double)known : 0.0;
	return known != 0;
}

/* Where location and registration disagree: how far to trust countries. */
static void
health_registration(struct ui_render_context *ctx)
{
	char text[160], share[32];
	double value;

	if (!health_registration_share(ctx->view->analysis, &value))
		return;
	ui_format_percent(share, sizeof(share), value, 1);
	snprintf(text, sizeof(text),
	    "%s of located packets registered in another country (not an "
	    "error)",
	    share);
	health_line(ctx, "Registration", text);
}

/*
 * Reconciliation gaps, accounting and address tracking: one line when all
 * are zero, otherwise the ones that are not.
 */
static void
health_checks(struct ui_render_context *ctx, const struct ui_health_view *view)
{
	int i;
	static const char *const names[] = {"seen gap", "UDP 123 gap",
	    "data gap", "country gap", "family gap", "address gap",
	    "mode/version gap", "data-strata gap"};
	char text[512], number[32];
	int sources_complete = source_tracking_complete(view->source_failures,
		view->source_rejections),
	    problems = 0;
	text[0] = '\0';
	for (i = 0; i < 8; i++) {
		/*
		 * Kept addresses legitimately differ when tracking is
		 * incomplete.
		 */
		if (view->gaps[i] == 0 || (i == 5 && !sources_complete))
			continue;
		ui_format_count(number, sizeof(number), view->gaps[i]);
		strlcat(text, problems++ ? " | " : "", sizeof(text));
		strlcat(text, names[i], sizeof(text));
		strlcat(text, " ", sizeof(text));
		strlcat(text, number, sizeof(text));
	}
	const uint64_t failures[] = {view->accounting_failed,
	    view->source_failures};
	static const char *const failure_names[] = {"accounting failures",
	    "address tracking failures"};
	for (i = 0; i < 2; i++) {
		if (failures[i] == 0)
			continue;
		ui_format_count(number, sizeof(number), failures[i]);
		strlcat(text, problems++ ? " | " : "", sizeof(text));
		strlcat(text, failure_names[i], sizeof(text));
		strlcat(text, " ", sizeof(text));
		strlcat(text, number, sizeof(text));
	}
	if (problems == 0)
		health_line(ctx, "Checks",
		    "all clear | reconciliation, accounting, address tracking");
	else {
		char head[512];
		snprintf(head, sizeof(head), "%d not zero | %s", problems,
		    text);
		health_line(ctx, "Checks", head);
	}
}

/* Cuts text to at most width characters, at a word when one ends late. */
static void
health_cut(char *text, int width)
{
	char *space;

	if (width < 0 || (int)strlen(text) <= width)
		return;
	text[width] = '\0';
	space = strrchr(text, ' ');
	if (space != NULL && space - text >= width / 2)
		*space = '\0';
}

/* Where the slowest analysis pass spent its time. */
static void
health_analysis_split(struct ui_render_context *ctx,
    const struct ui_health_view *view)
{
	char polling[64], copy[64], rest[64], line[256];

	if (view->analysis_peak_ms > 0) {
		ui_format_duration(polling, sizeof(polling),
		    view->analysis_peak_polling_ms, UI_TIME_MS, 1);
		ui_format_duration(copy, sizeof(copy),
		    view->analysis_peak_copy_ms, UI_TIME_MS, 1);
		ui_format_duration(rest, sizeof(rest),
		    view->analysis_peak_ms - view->analysis_peak_polling_ms -
			view->analysis_peak_copy_ms,
		    UI_TIME_MS, 1);
		snprintf(line, sizeof(line),
		    "Analysis peak: polling %s, copy %s, rest %s", polling,
		    copy, rest);
		live_text(ctx, line);
	}
}

static void
health_performance(struct ui_render_context *ctx,
    const struct ui_health_view *view)
{
	int i;
	static const char *const headers[] = {"Metric", "Current", "Peak",
	    "Meaning"};
	const char *labels[] = {"Dispatch time", "Processing lag", "DB commit",
	    "Analysis duration", "Completion age (wall)"};
	static const char *const meanings[] = {"one batch",
	    "arrival to counted", "saving a minute", "one analysis pass",
	    "since last analysis"};
	char current[5][64], peak[5][64], meaning[5][64], line[256];
	int widths[] = {21, 7, 7, 7}, columns;
	int dispatched = view->dispatches != 0,
	    committed = view->commits_ok != 0 || view->commits_failed != 0;
	health_coarse_ms(ctx, current[0], sizeof(current[0]), view->batch_ms,
	    dispatched);
	ui_format_duration(peak[0], sizeof(peak[0]),
	    (double)view->duration_max_ns, UI_TIME_NS,
	    dispatched || view->duration_max_ns != 0);
	ui_format_duration(current[1], sizeof(current[1]), view->lag_ms,
	    UI_TIME_MS, dispatched);
	ui_format_duration(peak[1], sizeof(peak[1]), view->lag_peak_ms,
	    UI_TIME_MS, dispatched || view->lag_peak_ms != 0);
	health_coarse_ms(ctx, current[2], sizeof(current[2]), view->flush_ms,
	    committed);
	health_coarse_ms(ctx, peak[2], sizeof(peak[2]), view->duration_peak,
	    committed || view->duration_peak != 0);
	ui_format_duration(current[3], sizeof(current[3]), view->analysis_ms,
	    UI_TIME_MS, view->analysis_available);
	ui_format_duration(peak[3], sizeof(peak[3]), view->analysis_peak_ms,
	    UI_TIME_MS,
	    view->analysis_available || view->analysis_peak_ms != 0);
	ui_format_duration(current[4], sizeof(current[4]),
	    (double)view->analysis_age, UI_TIME_S, view->analysis_available);
	ui_format_duration(peak[4], sizeof(peak[4]), view->analysis_age_peak_s,
	    UI_TIME_S,
	    view->analysis_available || view->analysis_age_peak_s != 0);
	for (i = 0; i < 5; i++) {
		if ((int)strlen(current[i]) > widths[1])
			widths[1] = (int)strlen(current[i]);
		if ((int)strlen(peak[i]) > widths[2])
			widths[2] = (int)strlen(peak[i]);
		if ((int)strlen(meanings[i]) > widths[3])
			widths[3] = (int)strlen(meanings[i]);
	}
	/* Shorten the meanings to fit; drop them only if they cannot. */
	while (widths[3] > 12 &&
	    ui_columns_width(ctx, widths, 4) > ctx->view->environment.width)
		widths[3]--;
	columns =
	    ui_columns_width(ctx, widths, 4) <= ctx->view->environment.width ?
	    4 :
	    3;
	for (i = 0; i < 5; i++) {
		strlcpy(meaning[i], meanings[i], sizeof(meaning[i]));
		health_cut(meaning[i], widths[3]);
	}
	ui_table_row(ctx, line, sizeof(line), headers, widths, columns, 6);
	live_text(ctx, line);
	for (i = 0; i < 5; i++) {
		const char *cells[] = {labels[i], current[i], peak[i],
		    meaning[i]};
		if (ui_columns_width(ctx, widths, 3) <=
		    ctx->view->environment.width) {
			ui_table_row(ctx, line, sizeof(line), cells, widths,
			    columns, 6);
			live_text(ctx, line);
		} else {
			live_text(ctx, labels[i]);
			ui_pair(ctx, "Current", current[i], "Peak", peak[i]);
		}
	}
	health_analysis_split(ctx, view);
}

static void
health_main(struct ui_render_context *ctx, const struct ui_health_view *view)
{
	char text[512], first[64], second[64], third[64], fourth[64];
	health_line(ctx, "Status", view->health);
	if (view->bpf_available) {
		ui_format_count(first, sizeof(first), view->bpf_drop);
		ui_format_count(second, sizeof(second), view->bpf_recv);
		snprintf(text, sizeof(text),
		    "BPF drops %s of %s received | IPv6 decoder %s | DLT %d%s",
		    first, second,
		    strcmp(view->ipv6, "enabled") == 0 ? "on" : "off",
		    view->dlt, view->bpf_locked ? " | inbound, locked" : "");
	} else
		snprintf(text, sizeof(text),
		    "BPF drops N/A (no statistics) | IPv6 decoder %s | DLT %d",
		    strcmp(view->ipv6, "enabled") == 0 ? "on" : "off",
		    view->dlt);
	health_line(ctx, "Capture", text);
	health_disk_text(view, text, sizeof(text));
	health_line(ctx, "Database", text);
	ui_format_count(first, sizeof(first), view->commits_ok);
	ui_format_count(second, sizeof(second), view->commits_failed);
	ui_format_count(third, sizeof(third), view->backlog);
	ui_format_count(fourth, sizeof(fourth), view->queue_peak);
	snprintf(text, sizeof(text),
	    "Writes %s OK, %s failed | backlog %s (peak %s)", first, second,
	    third, fourth);
	ui_format_count(first, sizeof(first), view->dropped);
	strlcat(text, " | jobs dropped ", sizeof(text));
	strlcat(text, first, sizeof(text));
	health_line(ctx, "", text);
	ui_format_count(first, sizeof(first), view->retained_sources);
	ui_format_bytes(second, sizeof(second), health_address_memory(view));
	snprintf(text, sizeof(text), "%s addresses kept in %s", first, second);
	if (view->source_limit != 0) {
		ui_format_count(third, sizeof(third), view->source_limit);
		strlcat(text, " | limit ", sizeof(text));
		strlcat(text, third, sizeof(text));
	}
	health_line(ctx, "Memory", text);
	health_lookups(ctx, view, text, sizeof(text));
	health_line(ctx, "Lookups", text);
	if (!source_tracking_complete(view->source_failures,
		view->source_rejections))
		health_line(ctx, "",
		    "address tracking incomplete; packet totals are still "
		    "complete");
	health_checks(ctx, view);
	health_registration(ctx);
	live_text(ctx, "");
	live_text(ctx, "PERFORMANCE");
	health_performance(ctx, view);
}

/* Technical view sections; [ and ] jump to the previous or next heading. */
static const char *const health_section_names[UI_HEALTH_SECTIONS] = {"Packets",
    "Checks", "Performance", "Database", "Capture", "Memory",
    "Validation reasons", "Parser stages", "Lookups"};

static void
health_section(struct ui_render_context *ctx, int index)
{
	char heading[64];
	size_t i = 0;
	for (;
	    health_section_names[index][i] != '\0' && i + 1 < sizeof(heading);
	    i++) {
		char c = health_section_names[index][i];
		heading[i] = c >= 'a' && c <= 'z' ? (char)(c - 'a' + 'A') : c;
	}
	heading[i] = '\0';
	live_text(ctx, heading);
}

/* A sentence above a table, wrapped at spaces to fit a narrow column. */
static void
health_note(struct ui_render_context *ctx, const char *text)
{
	size_t width = ctx->view->environment.width > 0 ?
	    (size_t)ctx->view->environment.width :
	    80;
	while (strlen(text) > width) {
		size_t cut = width;
		while (cut > 0 && text[cut] != ' ')
			cut--;
		if (cut == 0)
			cut = width;
		live_frame_printf(ctx, "%.*s\n", (int)cut, text);
		text += cut;
		while (*text == ' ')
			text++;
	}
	live_text(ctx, text);
}

/* Rows of label, value and an optional last column dropped when narrow. */
static void
health_table(struct ui_render_context *ctx, const char *const headers[],
    char cells[][8][64], int rows, int columns)
{
	int c;
	/* Right-align the numbers: Packets and Share, or the Value column. */
	unsigned int numeric =
	    columns >= 3 && strcmp(headers[2], "Share") == 0 ? 0x6 : 0x2;
	int widths[8] = {0};
	for (c = 0; c < columns; c++) {
		int r;
		widths[c] = (int)strlen(headers[c]);
		for (r = 0; r < rows; r++)
			if ((int)strlen(cells[r][c]) > widths[c])
				widths[c] = (int)strlen(cells[r][c]);
	}
	if (columns > 2 &&
	    ui_columns_width(ctx, widths, columns) >
		ctx->view->environment.width) {
		int last = columns - 1, r;
		/* Shorten the meanings to fit; drop them only if they cannot.
		 */
		while (widths[last] > 12 &&
		    ui_columns_width(ctx, widths, columns) >
			ctx->view->environment.width)
			widths[last]--;
		if (ui_columns_width(ctx, widths, columns) >
		    ctx->view->environment.width)
			columns--;
		else
			for (r = 0; r < rows; r++)
				health_cut(cells[r][last], widths[last]);
	}
	ui_table(ctx, headers, cells, rows, columns, numeric);
}

static void
health_count_row(char row[8][64], const char *label, uint64_t value,
    uint64_t total, const char *meaning)
{
	strlcpy(row[0], label, 64);
	ui_format_count(row[1], 64, value);
	ui_format_percent(row[2], 64,
	    total ? 100.0 * (double)value / (double)total : 0.0, total != 0);
	strlcpy(row[3], meaning != NULL ? meaning : "", 64);
}

static void
health_value_row(char row[8][64], const char *label, const char *value,
    const char *meaning)
{
	strlcpy(row[0], label, 64);
	strlcpy(row[1], value, 64);
	strlcpy(row[2], meaning != NULL ? meaning : "", 64);
}

/* What each parser stage's rejections mean, in parser_reasons order. */
static const char *const parser_notes[] = {"unsupported or bad framing",
    "bad header or version", "length beyond the frame",
    "ignored, not malformed", "bad UDP header or length",
    "bad header or payload length", "bad extension bounds",
    "bad fragment; whole fragments ignored", "bad UDP header or length"};

static const char *const count_headers[] = {"Stage", "Packets", "Share",
    "Meaning"};
static const char *const value_headers[] = {"Measure", "Value", "Meaning"};

/* Packets seen by stage and UDP 123 packets by outcome. */
static void
health_section_packets(struct ui_render_context *ctx,
    const struct ui_health_view *view)
{
	char cells[16][8][64];
	int n;

	n = 0;
	health_count_row(cells[n++], "Seen", view->seen, view->seen,
	    "from the packet filter");
	health_count_row(cells[n++], "Rejected before NTP",
	    view->rejected_parse, view->seen, "could not be decoded");
	health_count_row(cells[n++], "Capture truncated",
	    view->capture_truncated, view->seen, "cut short by snap length");
	health_count_row(cells[n++], "Ignored", view->ignored, view->seen,
	    "not for port 123");
	health_count_row(cells[n++], "UDP 123", view->recognized, view->seen,
	    "packets to the NTP port");
	health_table(ctx, count_headers, cells, n, 4);
	n = 0;
	health_count_row(cells[n++], "Valid", view->valid, view->recognized,
	    "data, control or private");
	health_count_row(cells[n++], "Data", view->data, view->recognized,
	    "time packets");
	health_count_row(cells[n++], "Control", view->control, view->recognized,
	    "mode 6 management");
	health_count_row(cells[n++], "Private", view->private_packets,
	    view->recognized, "mode 7 management");
	health_count_row(cells[n++], "Invalid", view->invalid, view->recognized,
	    "broken NTP header");
	health_count_row(cells[n++], "Truncated", view->truncated,
	    view->recognized, "incomplete UDP payload");
	health_count_row(cells[n++], "Requests", view->requests,
	    view->recognized, "client time requests (mode 3)");
	health_count_row(cells[n++], "Accounted", view->accounted,
	    view->recognized, "counted on the other pages");
	health_count_row(cells[n++], "Accounting failures",
	    view->accounting_failed, view->recognized, "could not be counted");
	health_note(ctx,
	    "Shares: first table of packets seen, second of UDP 123.");
	health_table(ctx, count_headers, cells, n, 4);
}

/* Every reconciliation and snapshot gap. */
static void
health_section_checks(struct ui_render_context *ctx,
    const struct ui_health_view *view)
{
	char cells[16][8][64], value[64];
	int n;

	int i;
	static const char *const gap_names[] = {"Seen", "UDP 123", "Data",
	    "Country", "Family", "Kept address", "Mode/version table",
	    "Data-strata table"};
	static const char *const snapshot_names[] = {"Snapshot tables",
	    "Snapshot population", "Snapshot tracked", "Snapshot country",
	    "Snapshot network"};
	/* Each check: two counts of the same packets that must agree. */
	static const char *const gap_meanings[] = {"seen vs. its outcomes",
	    "UDP 123 vs. its outcomes", "data vs. counted and failed",
	    "counted vs. country totals", "counted vs. IPv4 and IPv6",
	    "counted vs. kept addresses", "packets vs. mode and version",
	    "data vs. stratum table"};
	static const char *const snapshot_meanings[] = {"data vs. cross tables",
	    "addresses by version vs. 24 h", "packets by version vs. kept",
	    "outcomes vs. by country", "outcomes vs. by network"};
	n = 0;
	for (i = 0; i < 8; i++) {
		ui_format_count(value, sizeof(value), view->gaps[i]);
		health_value_row(cells[n++], gap_names[i], value,
		    gap_meanings[i]);
	}
	for (i = 0; i < 5; i++) {
		ui_format_count(value, sizeof(value), view->phase4_gaps[i]);
		health_value_row(cells[n++], snapshot_names[i], value,
		    snapshot_meanings[i]);
	}
	double share;
	if (health_registration_share(ctx->view->analysis, &share)) {
		ui_format_percent(value, sizeof(value), share, 1);
		health_value_row(cells[n++], "Registered elsewhere", value,
		    "location vs. registration");
		ui_format_count(value, sizeof(value),
		    ctx->view->analysis->registry_unallocated);
		health_value_row(cells[n++], "Unallocated", value,
		    "packets from undelegated space");
	}
	static const char *const check_headers[] = {"Check", "Gap", "Meaning"};
	health_table(ctx, check_headers, cells, n, 3);
}

/* The database file, disk space and writes. */
static void
health_section_database(struct ui_render_context *ctx,
    const struct ui_health_view *view)
{
	char cells[16][8][64], value[64], other[64], kept[48];
	unsigned int retention = view->retention_minutes != 0 ?
	    view->retention_minutes :
	    7 * 24 * 60;
	int n;

	/* capture retention, as the configuration file says it. */
	if (retention % (24 * 60) == 0)
		snprintf(kept, sizeof(kept), "%u day%s kept",
		    retention / (24 * 60), retention == 24 * 60 ? "" : "s");
	else
		snprintf(kept, sizeof(kept), "%u hours kept", retention / 60);
	n = 0;
	ui_format_bytes(value, sizeof(value), view->db_file_bytes);
	health_value_row(cells[n++], "File", view->db_known ? value : "N/A",
	    "the database file");
	ui_format_bytes(value, sizeof(value), view->db_wal_bytes);
	health_value_row(cells[n++], "WAL", view->db_known ? value : "N/A",
	    "writes not yet in the file");
	ui_format_bytes(value, sizeof(value), view->disk_free_bytes);
	health_value_row(cells[n++], "Disk free",
	    view->disk_known ? value : "N/A", "on the database's disk");
	ui_format_bytes(value, sizeof(value), view->disk_total_bytes);
	health_value_row(cells[n++], "Disk size",
	    view->disk_known ? value : "N/A", "the whole file system");
	if (view->disk_known) {
		health_disk_eta(view, value, sizeof(value), other,
		    sizeof(other));
		health_value_row(cells[n++], "Disk", value,
		    other[0]                   ? other :
			view->disk_window == 0 ? "needs an hour of samples" :
						 "free space steady or rising");
	}
	if (view->oldest_known) {
		ui_format_duration(value, sizeof(value),
		    (double)view->oldest_age_minutes * 60.0, UI_TIME_S, 1);
		health_value_row(cells[n++], "Oldest data", value, kept);
	} else
		health_value_row(cells[n++], "Oldest data", "N/A",
		    "after the first minute");
	health_value_row(cells[n++], "Old data deletion",
	    view->purge_behind ? "behind" : "up to date",
	    "a second each minute");
	ui_format_count(value, sizeof(value), view->commits_ok);
	health_value_row(cells[n++], "Writes OK", value, "minutes saved");
	ui_format_count(value, sizeof(value), view->commits_failed);
	health_value_row(cells[n++], "Writes failed", value,
	    "minutes not saved");
	ui_format_count(value, sizeof(value), view->backlog);
	ui_format_count(other, sizeof(other), view->queue_peak);
	strlcat(value, " (peak ", sizeof(value));
	strlcat(value, other, sizeof(value));
	strlcat(value, ")", sizeof(value));
	health_value_row(cells[n++], "Backlog", value, "minutes waiting");
	ui_format_count(value, sizeof(value), view->dropped);
	health_value_row(cells[n++], "Jobs dropped", value, "minutes given up");
	ui_format_count(value, sizeof(value), view->lost_packets);
	health_value_row(cells[n++], "Packets lost", value,
	    "packets in those minutes");
	ui_format_count(value, sizeof(value), view->rejected);
	health_value_row(cells[n++], "Enqueue rejections", value, "queue full");
	health_table(ctx, value_headers, cells, n, 3);
}

/* The packet filter and the capture loop. */
static void
health_section_capture(struct ui_render_context *ctx,
    const struct ui_health_view *view)
{
	char cells[16][8][64], value[64], other[64];
	int n;

	n = 0;
	if (view->bpf_available) {
		ui_format_count(value, sizeof(value), view->bpf_drop);
		health_value_row(cells[n++], "BPF drops", value,
		    "lost before ntpgeo");
		ui_format_count(value, sizeof(value), view->bpf_recv);
		health_value_row(cells[n++], "BPF received", value,
		    "passed the filter");
		ui_format_count(value, sizeof(value), view->bpf_delta);
		health_value_row(cells[n++], "Drops since start", value,
		    "dropped this run");
	} else
		health_value_row(cells[n++], "BPF drops", "N/A",
		    "statistics unavailable");
	health_value_row(cells[n++], "Filter", view->filter, "kernel filter");
	health_value_row(cells[n++], "Direction",
	    view->bpf_locked ? "inbound" : "all",
	    view->bpf_locked ? "arriving only" : "not limited");
	health_value_row(cells[n++], "Descriptor",
	    view->bpf_locked ? "locked" : "not locked",
	    view->bpf_locked ? "no writes, fixed" : "filter could change");
	health_value_row(cells[n++], "IPv6 decoder", view->ipv6,
	    "IPv6 on this link");
	snprintf(value, sizeof(value), "%d", view->dlt);
	health_value_row(cells[n++], "Link type (DLT)", value,
	    "interface framing");
	snprintf(value, sizeof(value), "%s, %d ms", view->wait_mode,
	    view->wait_ms);
	health_value_row(cells[n++], "Wait", value, "how capture waits");
	ui_format_bytes(value, sizeof(value), view->buffer_req);
	ui_format_bytes(other, sizeof(other), view->buffer_eff);
	strlcat(value, " / ", sizeof(value));
	strlcat(value, other, sizeof(value));
	health_value_row(cells[n++], "BPF buffer", value, "asked / effective");
	ui_format_count(value, sizeof(value), view->dispatches);
	health_value_row(cells[n++], "Dispatches", value, "batches counted");
	ui_format_count(value, sizeof(value), view->full_batches);
	health_value_row(cells[n++], "Full batches", value,
	    "at the size limit");
	ui_format_duration(value, sizeof(value), (double)view->gap_max_ns,
	    UI_TIME_NS, 1);
	health_value_row(cells[n++], "Dispatch gap peak", value,
	    "longest pause");
	health_table(ctx, value_headers, cells, n, 3);
}

/*
 * The 24-hour record: addresses counted and its memory, or with tracking
 * off the estimate (hll.h).
 */
static void
health_seen_row(char cells[8][64], const struct ui_health_view *view)
{
	char value[64], other[64];

	if (view->seen_estimate != 0) {
		value[0] = '~';
		ui_format_count(value + 1, sizeof(value) - 1,
		    view->seen_estimate);
		health_value_row(cells, "Last 24 h", value,
		    "addresses, estimated: tracking off");
		return;
	}
	ui_format_count(value, sizeof(value), view->seen_count);
	ui_format_bytes(other, sizeof(other), view->seen_bytes);
	strlcat(value, " / ", sizeof(value));
	strlcat(value, other, sizeof(value));
	health_value_row(cells, "Last 24 h", value,
	    "addresses counted / memory");
}

/* Address storage. */
static void
health_section_memory(struct ui_render_context *ctx,
    const struct ui_health_view *view)
{
	char cells[16][8][64], value[64], other[64];
	int n;

	n = 0;
	ui_format_count(value, sizeof(value), view->retained_sources);
	health_value_row(cells[n++], "Addresses kept", value,
	    "with full detail, now");
	if (view->source_limit != 0) {
		ui_format_count(value, sizeof(value), view->source_limit);
		health_value_row(cells[n++], "Address limit", value,
		    "NTPGEO_SOURCE_LIMIT");
		ui_format_count(value, sizeof(value), view->source_rejections);
		health_value_row(cells[n++], "Rejected", value,
		    "addresses over the limit");
	}
	ui_format_bytes(value, sizeof(value), health_address_memory(view));
	health_value_row(cells[n++], "Address memory", value,
	    "address storage, not total memory");
	if (view->source_budget != 0) {
		ui_format_bytes(value, sizeof(value), view->source_budget);
		health_value_row(cells[n++], "Budget", value,
		    view->source_budget_short ?
			"short: every address is active this minute" :
			"oldest addresses dropped beyond it");
		ui_format_duration(value, sizeof(value),
		    (double)view->source_covers_s, UI_TIME_S, 1);
		health_value_row(cells[n++], "Covers", value,
		    "age of the oldest kept");
		ui_format_count(value, sizeof(value), view->source_evictions);
		health_value_row(cells[n++], "Dropped", value,
		    "addresses over the budget");
		if (view->source_refused != 0) {
			ui_format_count(value, sizeof(value),
			    view->source_refused);
			health_value_row(cells[n++], "Not kept", value,
			    "budget full of this minute's");
		}
	}
	health_seen_row(cells[n++], view);
	ui_format_count(value, sizeof(value), view->blocks);
	health_value_row(cells[n++], "Blocks", value, "32 addresses each");
	ui_format_bytes(value, sizeof(value), view->index_bytes);
	health_value_row(cells[n++], "Index", value, "address lookup table");
	ui_format_bytes(value, sizeof(value), view->retired_bytes);
	health_value_row(cells[n++], "Retired", value,
	    "old index being released");
	ui_format_count(value, sizeof(value), view->growth_backlog);
	health_value_row(cells[n++], "Growth backlog", value,
	    "entries left to move");
	ui_format_duration(value, sizeof(value), (double)view->growth_last_ns,
	    UI_TIME_NS, 1);
	ui_format_duration(other, sizeof(other), (double)view->growth_max_ns,
	    UI_TIME_NS, 1);
	strlcat(value, " / ", sizeof(value));
	strlcat(value, other, sizeof(value));
	health_value_row(cells[n++], "Growth step", value, "current / peak");
	ui_format_duration(value, sizeof(value), (double)view->release_last_ns,
	    UI_TIME_NS, 1);
	ui_format_duration(other, sizeof(other), (double)view->release_max_ns,
	    UI_TIME_NS, 1);
	strlcat(value, " / ", sizeof(value));
	strlcat(value, other, sizeof(value));
	health_value_row(cells[n++], "Release step", value, "current / peak");
	ui_format_count(value, sizeof(value), view->index_failures);
	ui_format_count(other, sizeof(other), view->release_failures);
	strlcat(value, " / ", sizeof(value));
	strlcat(value, other, sizeof(value));
	health_value_row(cells[n++], "Failures", value, "allocation / release");
	health_table(ctx, value_headers, cells, n, 3);
}

/* Why UDP 123 packets were invalid. */
static void
health_section_validation(struct ui_render_context *ctx,
    const struct ui_health_view *view)
{
	char cells[16][8][64];
	int n;

	static const char *const protocol[] = {"Version invalid",
	    "Mode invalid", "Stratum invalid", "Short wire header",
	    "Format invalid", "Capture short"};
	static const char *const notes[] = {"versions outside 1-4",
	    "reserved mode 0", "data modes only; above 16",
	    "data <48, control <12, private <8",
	    "control or private item bounds",
	    "share of seen; may be a harmless tail"};
	static const char *const reason_headers[] = {"Reason", "Packets",
	    "Share", "Meaning"};
	for (n = 0; n < 6; n++)
		health_count_row(cells[n], protocol[n],
		    view->protocol_reasons[n],
		    n == 5 ? view->seen : view->recognized, notes[n]);
	health_note(ctx,
	    "Share of UDP 123; one packet can have several reasons.");
	health_table(ctx, reason_headers, cells, 6, 4);
}

/* Packets each parser stage rejected. */
static void
health_section_parser(struct ui_render_context *ctx,
    const struct ui_health_view *view)
{
	char cells[16][8][64];
	int n;

	static const char *const parser[] = {"DLT/link", "IPv4 header",
	    "IPv4 length", "IPv4 non-UDP", "IPv4 UDP", "IPv6 header",
	    "IPv6 extension", "IPv6 fragment", "IPv6 UDP"};
	for (n = 0; n < 9; n++)
		health_count_row(cells[n], parser[n], view->parser_reasons[n],
		    view->seen, parser_notes[n]);
	health_note(ctx, "Share of packets seen, including ignored traffic.");
	health_table(ctx, count_headers, cells, 9, 4);
}

/* The address kinds: how many ranges, from when, and the file's age. */
static int
health_cloud_rows(struct ui_render_context *ctx,
    const struct ui_health_view *view, char cells[][8][64], int n)
{
	char value[64], other[64];
	int p, providers = 0;

	if (ctx->ui->clouds != NULL) {
		ui_format_count(other, sizeof(other), ctx->ui->clouds->count);
		snprintf(value, sizeof(value), "%s ranges", other);
		for (p = CLOUD_NONE + 1;
		    (size_t)p < cloud_kind_slots(ctx->ui->clouds); p++)
			providers += ctx->ui->clouds->providers[p] != 0;
		snprintf(other, sizeof(other), "%d providers, fetched %s%s%s",
		    providers,
		    ctx->ui->clouds->fetched[0] ? ctx->ui->clouds->fetched :
						  "date unknown",
		    ctx->ui->clouds->changed[0] ? ", changed " : "",
		    ctx->ui->clouds->changed);
		health_value_row(cells[n++], "Address kinds", value, other);
		health_age(ctx, view->cloud_file_time, DAILY_STALE_DAYS,
		    other, sizeof(other));
		health_value_row(cells[n++], "Kinds file", other,
		    "refreshed daily at 05:41");
	} else if (view->clouds != NULL)
		health_value_row(cells[n++], "Address kinds", view->clouds,
		    "see setup-kinds.sh");
	return n;
}

/* Each loaded kind's credit, as the kinds file gives it. */
static void
health_cloud_credits(struct ui_render_context *ctx)
{
	const struct cloud_table *t = ctx->ui->clouds;
	char credit[CLOUD_CREDIT_MAX + 1];
	size_t p;

	if (t == NULL)
		return;
	for (p = CLOUD_NONE + 1; p < cloud_kind_slots(t); p++)
		if (t->providers[p] != 0 && cloud_kind_credit(t, (int)p)[0]) {
			ui_format_sanitize(credit, sizeof(credit),
			    cloud_kind_credit(t, (int)p));
			health_note(ctx, credit);
		}
}

/* The registration ranges: how many, from when, and the file's age. */
static int
health_registry_rows(struct ui_render_context *ctx,
    const struct ui_health_view *view, char cells[][8][64], int n)
{
	char value[64], other[64];

	if (view->registry_ranges != 0) {
		ui_format_count(other, sizeof(other), view->registry_ranges);
		snprintf(value, sizeof(value), "%s ranges", other);
		snprintf(other, sizeof(other), "5 registries, fetched %s%s%s",
		    view->registry_fetched != NULL &&
			    view->registry_fetched[0] ?
			view->registry_fetched :
			"date unknown",
		    view->registry_changed != NULL &&
			    view->registry_changed[0] ?
			", changed " :
			"",
		    view->registry_changed != NULL ? view->registry_changed :
						     "");
		health_value_row(cells[n++], "Registration", value, other);
		health_age(ctx, view->registry_file_time, DAILY_STALE_DAYS,
		    other, sizeof(other));
		health_value_row(cells[n++], "Registry file", other,
		    "refreshed daily at 06:13");
	} else if (view->registry != NULL)
		health_value_row(cells[n++], "Registration", view->registry,
		    "see setup-registry.sh");
	return n;
}

/* Appends ", changed X" when the helper recorded a change and it fits. */
static void
health_changed(char *out, size_t size, const char *changed)
{
	if (changed != NULL && changed[0] &&
	    strlen(out) + 12 + strlen(changed) < size) {
		strlcat(out, ", changed ", size);
		strlcat(out, changed, size);
	}
}

/* The country database: its type, when it was built, and the change. */
static int
health_geoip_rows(struct ui_render_context *ctx,
    const struct ui_health_view *view, char cells[][8][64], int n)
{
	char value[64], other[64];
	/* DB-IP's licence (CC BY 4.0) asks for this credit where it shows. */
	int dbip = view->geoip_type != NULL &&
	    strncmp(view->geoip_type, "DBIP", 4) == 0;

	health_value_row(cells[n++], "Country database",
	    view->geoip_type != NULL ? view->geoip_type : "not loaded",
	    dbip ? "IP geolocation by DB-IP" : "country lookups");
	health_age(ctx, (time_t)view->geoip_built, GEOIP_STALE_DAYS, other,
	    sizeof(other));
	strlcpy(value, dbip ? "ntpgeo-dbip, monthly" : "see setup-dbip.sh",
	    sizeof(value));
	health_changed(value, sizeof(value), view->geoip_changed);
	health_value_row(cells[n++], "Country data built",
	    view->geoip_type != NULL ? other : "N/A", value);
	return n;
}

/* Lookups and the data they use. */
static void
health_section_lookups(struct ui_render_context *ctx,
    const struct ui_health_view *view)
{
	char cells[20][8][64], value[64], other[64];
	int n;

	static const char *const lookup_headers[] = {"Lookup", "Count",
	    "Meaning"};
	static const char *const data_headers[] = {"Reference data", "State",
	    "Detail"};
	n = 0;
	ui_format_count(value, sizeof(value),
	    ctx->view->traffic.diagnostics[0]);
	health_value_row(cells[n++], "IPv4 data", value,
	    "counted IPv4 packets");
	ui_format_count(value, sizeof(value),
	    ctx->view->traffic.diagnostics[1]);
	health_value_row(cells[n++], "IPv6 data", value,
	    "counted IPv6 packets");
	ui_format_count(value, sizeof(value),
	    ctx->view->traffic.diagnostics[2]);
	health_value_row(cells[n++], "Unknown country", value,
	    "lookups, not addresses");
	ui_format_count(value, sizeof(value), view->asn_unknown);
	health_value_row(cells[n++], "No network", value,
	    "no matching network range");
	ui_format_count(value, sizeof(value), view->asn_failures);
	health_value_row(cells[n++], "Network allocation", value,
	    "network totals could not grow");
	ui_format_count(value, sizeof(value), view->asn_malformed);
	health_value_row(cells[n++], "Malformed rows", value,
	    "network database rows skipped");
	ui_format_count(value, sizeof(value), view->asn_unrouted);
	health_value_row(cells[n++], "Unrouted rows", value,
	    "valid ASN 0 ranges");
	ui_format_count(value, sizeof(value), ctx->view->health.ipv6_data);
	health_value_row(cells[n++], "Observed IPv6", value,
	    "IPv6 packets seen");
	health_table(ctx, lookup_headers, cells, n, 3);
	/* Where the lookups' data comes from, and how old it is. */
	live_text(ctx, "");
	n = health_geoip_rows(ctx, view, cells, 0);
	if (view->asn_off)
		health_value_row(cells[n++], "IPtoASN ranges", "off",
		    "no network lookups");
	else {
		ui_format_count(value, sizeof(value), view->asn_ranges);
		health_age(ctx, view->asn_file_time, DAILY_STALE_DAYS, other,
		    sizeof(other));
		health_changed(other, sizeof(other), view->asn_changed);
		health_value_row(cells[n++], "IPtoASN ranges", value, other);
	}
	if (ctx->ui->peeringdb != NULL) {
		ui_format_count(other, sizeof(other),
		    ctx->ui->peeringdb->count);
		snprintf(value, sizeof(value), "%s networks", other);
		snprintf(other, sizeof(other), "fetched %s%s%s",
		    ctx->ui->peeringdb->fetched[0] ?
			ctx->ui->peeringdb->fetched :
			"date unknown",
		    ctx->ui->peeringdb->changed[0] ? ", changed " : "",
		    ctx->ui->peeringdb->changed);
		health_value_row(cells[n++], "PeeringDB names", value, other);
		health_age(ctx, view->peeringdb_file_time, DAILY_STALE_DAYS,
		    other, sizeof(other));
		health_value_row(cells[n++], "PeeringDB file", other,
		    "refreshed daily at 04:17");
	} else
		health_value_row(cells[n++], "PeeringDB names",
		    view->peeringdb != NULL ? view->peeringdb : "off",
		    "names from IPtoASN only");
	n = health_cloud_rows(ctx, view, cells, n);
	n = health_registry_rows(ctx, view, cells, n);
	health_table(ctx, data_headers, cells, n, 3);
	health_cloud_credits(ctx);
}

/* Technical view sections, in health_section_names order. */
static void (*const
	health_section_render[UI_HEALTH_SECTIONS])(struct ui_render_context *,
    const struct ui_health_view *) = {
    health_section_packets,
    health_section_checks,
    health_performance,
    health_section_database,
    health_section_capture,
    health_section_memory,
    health_section_validation,
    health_section_parser,
    health_section_lookups,
};

/* One technical section, its heading and tables, at the current width. */
static void
health_technical_section(struct ui_render_context *ctx,
    const struct ui_health_view *view, int section)
{
	health_section(ctx, section);
	health_section_render[section](ctx, view);
}

enum {
	HEALTH_GAP = 3,
	HEALTH_COLUMN_MIN = 40
};

/* Render every section at width; returns the rows the banded layout needs. */
static int
health_render_sections(struct ui_render_context *ctx,
    const struct ui_health_view *view, struct live_frame parts[], int columns,
    int width)
{
	int i;
	int band;
	struct ui_view_input narrow = *ctx->view;
	struct ui_render_context column = {.ui = ctx->ui, .view = &narrow};
	int rows = 1;
	narrow.environment.width = width;
	for (i = 0; i < UI_HEALTH_SECTIONS; i++) {
		free(parts[i].data);
		parts[i] = (struct live_frame){0};
		column.frame = &parts[i];
		health_technical_section(&column, view, i);
		if (parts[i].failed)
			return -1;
	}
	for (band = 0; band < UI_HEALTH_SECTIONS; band += columns) {
		int tallest = 0;
		for (i = band; i < band + columns && i < UI_HEALTH_SECTIONS;
		    i++)
			if (ui_rows(ctx, &parts[i]) > tallest)
				tallest = ui_rows(ctx, &parts[i]);
		rows += 1 + tallest;
	}
	return rows;
}

/*
 * One screen row of a band: the next line of each section, side by side,
 * each part keeping the style it would have alone. 0 at the band's end.
 */
static int
health_band_row(struct ui_render_context *ctx, const char **cursor, int band,
    int last, int columns, int column_width)
{
	int styles[UI_HEALTH_SECTIONS] = {0};
	size_t starts[UI_HEALTH_SECTIONS] = {0},
	       lengths[UI_HEALTH_SECTIONS] = {0};
	size_t row = (size_t)ui_rows(ctx, ctx->frame), used;
	char line[1024] = "";
	int i, more = 0;

	for (i = band; i < last; i++) {
		const char *text = cursor[i] != NULL ? cursor[i] : "";
		const char *end = strchr(text, '\n');
		int length = end != NULL ? (int)(end - text) : 0;
		char part[512];
		if (end != NULL) {
			cursor[i] = end + 1;
			more = 1;
		} else
			cursor[i] = NULL;
		if (length > column_width)
			length = column_width;
		used = strlen(line);
		snprintf(line + used, sizeof(line) - used, "%s%-*.*s",
		    i == band ? "" : "   ",
		    i + 1 < last ? column_width : length, length, text);
		snprintf(part, sizeof(part), "%.*s", length, text);
		styles[i] =
		    (int)ui_presentation_row_style(UI_PAGE_HEALTH, part);
		starts[i] = used + (i == band ? 0 : 3);
		lengths[i] = (size_t)length;
	}
	if (!more)
		return 0;
	for (used = strlen(line); used > 0 && line[used - 1] == ' '; used--)
		line[used - 1] = '\0';
	if (columns > 1) {
		ui_frame_span(ctx->frame, row, 0, 0,
		    /* styled by parts */
		    UI_STYLE_NONE);
		for (i = band; i < last; i++)
			if (styles[i] != UI_STYLE_NONE)
				ui_frame_span(ctx->frame, row, starts[i],
				    lengths[i], styles[i]);
	}
	live_text(ctx, line);
	return 1;
}

/* The sections in bands of COLUMNS, under the status line. */
static void
health_bands(struct ui_render_context *ctx, const struct ui_health_view *view,
    const struct live_frame *parts, int columns, int width)
{
	int column_width = (width - HEALTH_GAP * (columns - 1)) / columns;
	int band, i;

	health_line(ctx, "Status", view->health);
	for (band = 0; band < UI_HEALTH_SECTIONS; band += columns) {
		const char *cursor[UI_HEALTH_SECTIONS];
		int last = band + columns < UI_HEALTH_SECTIONS ?
		    band + columns :
		    UI_HEALTH_SECTIONS;
		live_text(ctx, "");
		for (i = band; i < last; i++) {
			ctx->ui->health_sections[i] =
			    (size_t)ui_rows(ctx, ctx->frame);
			cursor[i] = parts[i].data;
		}
		while (health_band_row(ctx, cursor, band, last, columns,
		    column_width))
			continue;
	}
}

/*
 * Sections side by side when the terminal is wide, in bands whose headings
 * and first table rows line up. The fewest columns that fit the screen
 * win; when none fit, the layout with the fewest rows.
 */
static void
health_technical(struct ui_render_context *ctx,
    const struct ui_health_view *view)
{
	int i;
	struct live_frame parts[UI_HEALTH_SECTIONS] = {{0}};
	int width = ctx->view->environment.width > 0 ?
	    ctx->view->environment.width :
	    80;
	int height = ctx->view->environment.height > 0 ?
	    ctx->view->environment.height :
	    24;
	int limit = height - 7; /* page header, section line, status, footer */
	int most = (width + HEALTH_GAP) / (HEALTH_COLUMN_MIN + HEALTH_GAP);
	int columns, rendered = 0, best = 1, best_rows = -1, rows = 0;
	if (most < 1)
		most = 1;
	if (most > UI_HEALTH_SECTIONS)
		most = UI_HEALTH_SECTIONS;
	for (columns = 1; columns <= most && rows >= 0; columns++) {
		rows = health_render_sections(ctx, view, parts, columns,
		    (width - HEALTH_GAP * (columns - 1)) / columns);
		rendered = columns;
		if (rows >= 0 && (best_rows < 0 || rows < best_rows)) {
			best = columns;
			best_rows = rows;
		}
		if (rows >= 0 && rows <= limit)
			break;
	}
	if (rows >= 0 && rendered != best)
		rows = health_render_sections(ctx, view, parts, best,
		    (width - HEALTH_GAP * (best - 1)) / best);
	if (rows < 0)
		ctx->frame->failed = 1;
	else
		health_bands(ctx, view, parts, best, width);
	for (i = 0; i < UI_HEALTH_SECTIONS; i++)
		free(parts[i].data);
}

void
health_body(struct ui_render_context *ctx, const struct ui_health_view *view)
{
	if (ctx->ui->health_detail_visible)
		health_technical(ctx, view);
	else
		health_main(ctx, view);
}

/* The line naming the sections at the scroll offset. */
static void
health_section_line(struct ui_render_context *ctx, size_t offset)
{
	/* Sections side by side share a starting row; name them all. */
	int first_section = 0, last_section = 0, i;
	char names[256] = "";

	for (i = 0; i < UI_HEALTH_SECTIONS; i++)
		if (ctx->ui->health_sections[i] <= offset)
			last_section = i;
	while (last_section + 1 < UI_HEALTH_SECTIONS &&
	    ctx->ui->health_sections[last_section + 1] ==
		ctx->ui->health_sections[last_section])
		last_section++;
	first_section = last_section;
	while (first_section > 0 &&
	    ctx->ui->health_sections[first_section - 1] ==
		ctx->ui->health_sections[last_section])
		first_section--;
	for (i = first_section; i <= last_section; i++) {
		strlcat(names, i == first_section ? "" : ", ", sizeof(names));
		strlcat(names, health_section_names[i], sizeof(names));
	}
	if (first_section == last_section)
		live_frame_printf(ctx,
		    "Section %d of %d: %s; [/] previous/next section\n",
		    first_section + 1, UI_HEALTH_SECTIONS, names);
	else
		live_frame_printf(ctx,
		    "Sections %d-%d of %d: %s; [/] previous/next row\n",
		    first_section + 1, last_section + 1, UI_HEALTH_SECTIONS,
		    names);
}

/*
 * The body scrolls under the page header (and, in the technical view, a
 * line naming the current section).
 */
void
health_window(struct ui_render_context *ctx, struct live_frame *parent,
    struct live_frame *body)
{
	int limit;
	int height = ctx->view->environment.height > 0 ?
	    ctx->view->environment.height :
	    24;
	int detail = ctx->ui->health_detail_visible;
	int count = ui_rows(ctx, body), shown = 0;
	size_t offset = ctx->ui->health_row_offset, n;
	char *line = body->data, *end, first[32], last[32], all[32];
	ctx->frame = parent;
	if (body->failed) {
		parent->failed = 1;
		free(body->data);
		return;
	}
	limit = height - 3 - ui_rows(ctx, parent) - (detail ? 1 : 0);
	if (limit < 0)
		limit = 0;
	if (offset > (size_t)(count > limit ? count - limit : 0))
		offset = (size_t)(count > limit ? count - limit : 0);
	ctx->ui->health_row_offset = offset;
	if (detail)
		health_section_line(ctx, offset);
	for (n = 0; n < offset && line != NULL; n++) {
		end = strchr(line, '\n');
		line = end != NULL ? end + 1 : NULL;
	}
	/* Spans move with their rows into the window. */
	size_t base = (size_t)ui_rows(ctx, parent);
	for (n = 0; n < body->span_count; n++) {
		const struct ui_frame_span *span = &body->spans[n];
		if (span->row >= offset && span->row < offset + (size_t)limit)
			ui_frame_span(parent, base + span->row - offset,
			    span->start, span->length, span->style);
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
	live_frame_printf(ctx, "Health rows %s-%s of %s%s%s\n", first, last,
	    all, count > limit ? "; arrows scroll" : "",
	    detail ? "; d summary" : "; d technical");
	free(body->data);
}

/* The request rates over completed seconds, and the busiest minute. */
static void
rates_summary(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, double elapsed)
{
	const struct obs_rate_view *rate = &snapshot->rates[0];
	char number[64], value[64], when[64], label[64];
	int i;
	uint64_t coverage = snapshot->asof_ns / 1000000000ULL >=
		(snapshot->start_ns + 999999999ULL) / 1000000000ULL ?
	    snapshot->asof_ns / 1000000000ULL -
		(snapshot->start_ns + 999999999ULL) / 1000000000ULL :
	    0;

	if (coverage >= 1) {
		ui_format_count(number, sizeof(number), rate->current_count);
		snprintf(value, sizeof(value), "%s/s", number);
		ui_pair(ctx, "Current (completed 1s)", value, NULL, NULL);
	} else
		live_text(ctx, "Current N/A (young session)");
	for (i = 0; i < 3; i++) {
		ui_format_count(number, sizeof(number), obs_windows[i] / 60);
		snprintf(label, sizeof(label), "%sm average", number);
		if (coverage >= obs_windows[i]) {
			ui_format_rate(value, sizeof(value),
			    (double)rate->counts[i] / obs_windows[i], 1);
			ui_pair(ctx, label, value, NULL, NULL);
		} else
			ui_pair(ctx, label, "N/A (young session)", NULL, NULL);
	}
	if (elapsed > 0.0) {
		ui_format_rate(value, sizeof(value),
		    (double)rate->total / elapsed, 1);
		ui_pair(ctx, "Session average", value, NULL, NULL);
	} else
		live_text(ctx, "Session average N/A (young session)");
	if (coverage >= 60 &&
	    rate->peak_tick * 1000000000ULL >=
		snapshot->start_ns + 60000000000ULL) {
		ui_format_rate(value, sizeof(value),
		    (double)rate->peak_minute / 60.0, 1);
		ui_format_duration(when, sizeof(when),
		    (double)rate->peak_tick -
			(double)snapshot->start_ns / 1000000000.0,
		    UI_TIME_S, 1);
		ui_pair(ctx, "Peak 1m", value, "at +", when);
	} else
		live_text(ctx, "Peak 1m N/A (no full minute)");
}

/* Addresses active, new and returning in each window. */
static void
rates_activity(struct ui_render_context *ctx,
    const struct analysis_result *snapshot, double elapsed)
{
	static const char *const headers[] = {"Window", "Active", "New",
	    "Returning"};
	char activity[OBS_WINDOWS][8][64] = {{{0}}};
	char number[64], label[64];
	int i;

	for (i = 0; i < OBS_WINDOWS; i++) {
		ui_format_count(number, sizeof(number), obs_windows[i] / 60);
		snprintf(label, sizeof(label), "%sm", number);
		strlcpy(activity[i][0], label, sizeof(activity[i][0]));
		if (elapsed < obs_windows[i]) {
			int c;
			for (c = 1; c < 4; c++)
				strlcpy(activity[i][c], "N/A",
				    sizeof(activity[i][c]));
			continue;
		}
		uint64_t active = snapshot->active_windows[i],
			 fresh = snapshot->new_windows[i];
		ui_format_count(activity[i][1], sizeof(activity[i][1]), active);
		ui_format_count(activity[i][2], sizeof(activity[i][2]), fresh);
		ui_format_count(activity[i][3], sizeof(activity[i][3]),
		    active >= fresh ? active - fresh : 0);
	}
	ui_table(ctx, headers, activity, OBS_WINDOWS, 4, 14);
	if (elapsed >= 60) {
		ui_format_count(number, sizeof(number),
		    snapshot->new_windows[0]);
		ui_pair(ctx, "New addresses per minute (last 1m)", number, NULL,
		    NULL);
	} else
		live_text(ctx,
		    "New addresses per minute: N/A (session too young)");
}

/*
 * r: request rates and source activity, moved here from the old Traffic page.
 */
void
render_live_rates_page(struct ui_render_context *ctx,
    const struct analysis_result *snapshot)
{
	struct live_frame *parent = ctx->frame, body = {0};
	char number[64];
	live_page_begin(ctx, "Traffic rates and address activity");
	if (snapshot == NULL || snapshot->start_ns == 0) {
		live_text(ctx, "N/A: awaiting capture snapshot");
		return;
	}
	ctx->frame = &body;
	live_text(ctx,
	    "Request rates over completed seconds; addresses are not devices.");
	double elapsed = snapshot->asof_ns >= snapshot->start_ns ?
	    (double)(snapshot->asof_ns - snapshot->start_ns) / 1000000000.0 :
	    0.0;
	rates_summary(ctx, snapshot, elapsed);
	live_text(ctx, "");
	ui_format_count(number, sizeof(number), snapshot->source_total);
	ui_pair(ctx, "Addresses kept this session", number, NULL, NULL);
	if (!analysis_sources_complete(snapshot))
		live_text(ctx,
		    "N/A: address tracking incomplete; activity covers only "
		    "the addresses kept.");
	rates_activity(ctx, snapshot, elapsed);
	ui_window_at(ctx, parent, &body, &ctx->ui->rates_offset,
	    "; arrows scroll; r health");
}

/*
 * Wide enough for three columns of technical sections: the technical
 * view is then the default, until d chooses. A resize across the line
 * switches views and starts at the top.
 */
static void
health_default_view(struct ui_render_context *ctx)
{
	int width = ctx->view->environment.width > 0 ?
	    ctx->view->environment.width :
	    80;
	int wide = width >= 3 * HEALTH_COLUMN_MIN + 2 * HEALTH_GAP;
	if (!ctx->ui->health_view_auto ||
	    ctx->ui->health_detail_visible == wide)
		return;
	ctx->ui->health_detail_visible = wide;
	ctx->ui->health_row_offset = 0;
}

int
ui_page_health_render(struct ui_render_context *ctx)
{
	if (ctx->ui->rates_view) {
		render_live_rates_page(ctx, ctx->view->analysis);
		return ctx->frame->failed ? -1 : 0;
	}
	health_default_view(ctx);
	struct live_frame *parent = ctx->frame, body = {0};
	const struct ui_health_view *view = &ctx->view->health;
	live_page_begin(ctx,
	    ctx->ui->health_detail_visible ? "Capture health technical" :
					     "Capture health");
	ctx->frame = &body;
	health_body(ctx, view);
	health_window(ctx, parent, &body);
	return ctx->frame->failed ? -1 : 0;
}
