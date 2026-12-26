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
/*
 * Settings that change while capture runs, and how long history is kept:
 * the address memory budget fixed at startup and changed by the live keys
 * i and M or by ntpgeoctl over the control socket, which this file
 * answers.
 */

#include "coordinator.h"
#include "log.h"

/* capture retention or -K, else seven days. */
unsigned int
retention_minutes(void)
{
	return options.retention_minutes != 0 ? options.retention_minutes :
						HISTORY_RETENTION_MINUTES;
}

/*
 * The address memory budget: -M, or half of physical memory. Still root, the
 * process raises its own data size limit to the budget plus room for the
 * rest (tables, writer jobs, analysis copies); the processes forked later
 * inherit it. Otherwise the budget shrinks to fit the limit.
 */
/* The most -M or the live prompt may ask for, fixed at startup. */
static uint64_t memory_budget_max;

void
memory_budget_setup(void)
{
	int mib[2] = {CTL_HW, HW_PHYSMEM64};
	int64_t physmem = 0;
	size_t length = sizeof(physmem);
	struct rlimit rl;
	uint64_t budget = options.memory_budget, room, need;

	if (sysctl(mib, 2, &physmem, &length, NULL, 0) == -1 || physmem <= 0)
		physmem = 4LL << 30;
	if (budget == 0) {
		budget = (uint64_t)physmem / 2;
		if (budget < MEMORY_BUDGET_MIN)
			budget = MEMORY_BUDGET_MIN;
	}
	room = MEMORY_BUDGET_ROOM + budget / 10;
	need = budget + room;
	/*
	 * Once sandboxed the process cannot raise its own limit, so root sets
	 * it for the largest budget the live prompt may ask for: three
	 * quarters of physical memory, or the budget if that is more.
	 */
	if (geteuid() == 0 && physmem > 0 && (uint64_t)physmem / 4 * 3 > need)
		need = (uint64_t)physmem / 4 * 3;
	if (getrlimit(RLIMIT_DATA, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY &&
	    rl.rlim_cur < need) {
		if (geteuid() == 0) {
			rl.rlim_cur = need;
			if (rl.rlim_max != RLIM_INFINITY && rl.rlim_max < need)
				rl.rlim_max = need;
			if (setrlimit(RLIMIT_DATA, &rl) == -1)
				log_warn("setrlimit datasize");
		}
		if (getrlimit(RLIMIT_DATA, &rl) == 0 &&
		    rl.rlim_cur != RLIM_INFINITY && rl.rlim_cur < need) {
			budget = rl.rlim_cur > 2 * MEMORY_BUDGET_ROOM ?
			    (rl.rlim_cur - MEMORY_BUDGET_ROOM) / 11 * 10 :
			    rl.rlim_cur / 4;
			log_warnx("address memory budget reduced to %llu MB to "
				  "fit the data size limit",
			    (unsigned long long)(budget >> 20));
		}
	}
	if (getrlimit(RLIMIT_DATA, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY)
		memory_budget_max = rl.rlim_cur > 2 * MEMORY_BUDGET_ROOM ?
		    (rl.rlim_cur - MEMORY_BUDGET_ROOM) / 11 * 10 :
		    budget;
	else
		memory_budget_max = budget * 2;
	if (memory_budget_max < budget)
		memory_budget_max = budget;
	accounting_set_source_budget(&accounting, budget);
	log_info("address memory budget %llu MB, %zu addresses",
	    (unsigned long long)(budget >> 20), accounting.source_budget_count);
}

/*
 * Address tracking on (1) or off (0), or -1 to leave it, and the address
 * memory budget, capped at memory_budget_max, or 0 to leave it: the live
 * keys i and M, and ntpgeoctl. Turning tracking off frees every kept
 * address, so the polling scan forgets its place in them. Returns the
 * budget in force.
 */
static uint64_t
settings_apply(int tracking, uint64_t budget)
{
	time_t now = coordinator_clock.time(NULL);
	uint64_t result;

	if (tracking != -1) {
		accounting_set_tracking(&accounting, tracking, now);
		if (!tracking)
			poll_scheduler_forget_sources(&polls);
	}
	if (budget != 0)
		accounting_set_source_budget(&accounting,
		    budget < memory_budget_max ? budget : memory_budget_max);
	result = accounting.source_budget_bytes;
	if (tracking != -1 || budget != 0)
		terminal.redraw_requested = 1;
	return result;
}

/* Applies what the live display asked for and tells it the state. */
void
live_requests(void)
{
	if (ui_context.request_tracking != 0 || ui_context.request_budget != 0)
		(void)settings_apply(ui_context.request_tracking == 0 ? -1 :
			ui_context.request_tracking == 2,
		    ui_context.request_budget);
	ui_context.request_tracking = 0;
	ui_context.request_budget = 0;
	ui_context.tracking_off = accounting.tracking_disabled;
	ui_context.budget_now = accounting.source_budget_bytes;
	ui_context.budget_max = memory_budget_max;
}

/*
 * The kinds' packets in all, and the busiest that fit, by name and in the
 * kinds' order.
 */
static void
control_status_kinds(struct control_status *s)
{
	const size_t room = sizeof(s->kinds) / sizeof(s->kinds[0]);
	size_t p, i, j, n = 0;

	for (p = CLOUD_NONE + 1; p < accounting.cloud_kinds; p++) {
		uint64_t packets = accounting.live_clouds[p].packets;

		s->kinds_packets += packets;
		if (packets == 0 ||
		    (n == room && packets <= s->kinds[n - 1].packets))
			continue;
		if (n < room)
			n++;
		for (i = n - 1; i > 0 && s->kinds[i - 1].packets < packets; i--)
			s->kinds[i] = s->kinds[i - 1];
		s->kinds[i].kind = (uint32_t)p;
		s->kinds[i].packets = packets;
	}
	/* Back into the kinds' order, then named. */
	for (i = 1; i < n; i++)
		for (j = i; j > 0 && s->kinds[j - 1].kind > s->kinds[j].kind;
		    j--) {
			struct control_kind swap = s->kinds[j];

			s->kinds[j] = s->kinds[j - 1];
			s->kinds[j - 1] = swap;
		}
	for (i = 0; i < n; i++)
		strlcpy(s->kinds[i].name,
		    cloud_kind_name(&cloud_table, (int)s->kinds[i].kind),
		    sizeof(s->kinds[i].name));
	s->kind_count = (int)n;
}

/* Each PeeringDB network type's packets, from the latest analysis. */
static void
control_status_types(struct control_status *s)
{
	const struct analysis_result *snapshot;
	size_t i;

	if (peeringdb_table.count == 0 ||
	    (snapshot = analysis_bridge_acquire(&analysis_state)) == NULL)
		return;
	s->network_types = 1;
	s->type_total = snapshot->requests;
	for (i = 0; i < snapshot->asn_count; i++)
		s->type_packets[peeringdb_type_of(&peeringdb_table,
		    snapshot->asns[i].asn)] += snapshot->asns[i].packets;
	analysis_bridge_release((struct analysis_result *)snapshot);
}

/* ntpgeoctl -s status: from the same figures as Health. */
static void
control_status(void *context, struct control_status *s)
{
	struct ui_health_view health;
	const char *slash;
	int p;

	(void)context;
	collect_ui_health(&health);
	strlcpy(s->version, coordinator_version, sizeof(s->version));
	strlcpy(s->health, health.health, sizeof(s->health));
	slash = strrchr(options.capture_file, '/');
	strlcpy(s->source,
	    options.capture_file[0] == '\0' ? options.iface_name :
		slash != NULL		    ? slash + 1 :
					      options.capture_file,
	    sizeof(s->source));
	s->uptime_s = health.uptime;
	s->packets_per_second = capture_schedule.instant_qps;
	s->packets = health.accounted;
	s->kernel_drops = health.bpf_drop;
	s->writes_ok = health.commits_ok;
	s->writes_failed = health.commits_failed;
	s->packets_lost = health.lost_packets;
	s->backlog = health.backlog;
	s->db_bytes = health.db_file_bytes;
	s->wal_bytes = health.db_wal_bytes;
	s->db_known = health.db_known;
	s->disk_free = health.disk_free_bytes;
	s->disk_total = health.disk_total_bytes;
	s->disk_known = health.disk_known;
	s->disk_rate = health.disk_rate;
	s->disk_window = health.disk_window;
	s->oldest_known = health.oldest_known;
	s->oldest_age_minutes = health.oldest_age_minutes;
	s->purge_behind = health.purge_behind;
	s->retention_minutes = retention_minutes();
	s->addresses_kept = health.retained_sources;
	s->addresses_24h = health.seen_estimate != 0 ? health.seen_estimate :
						       health.seen_count;
	s->analysis_ms = health.analysis_ms;
	s->analysis_peak_ms = health.analysis_peak_ms;
	s->analysis_peak_polling_ms = health.analysis_peak_polling_ms;
	s->analysis_peak_copy_ms = health.analysis_peak_copy_ms;
	s->gap_max_ns = health.gap_max_ns;
	s->clouds = cloud_table.count != 0;
	s->tracking_off = accounting.tracking_disabled;
	control_status_kinds(s);
	control_status_types(s);
	s->registry = accounting.registry_count != 0;
	s->registry_checked = accounting.registry_checked;
	s->registry_unallocated = accounting.registry_unallocated;
	for (p = 0; p < NCOUNTRY; p++) {
		s->registry_known += accounting.live_registry[p].known;
		s->registry_elsewhere += accounting.live_registry[p].elsewhere;
	}
}

static void
control_memory(void *context, struct control_memory *m)
{
	const struct live_source *oldest;
	time_t now = coordinator_clock.time(NULL);

	(void)context;
	m->budget_max = memory_budget_max;
	m->budget = accounting.source_budget_bytes;
	m->budget_count = accounting.source_budget_count;
	m->kept = accounting.live_source_store.count;
	oldest = source_store_oldest(&accounting.live_source_store);
	m->covers_s = oldest != NULL && now >= oldest->last_seen ?
	    (uint64_t)(now - oldest->last_seen) :
	    0;
	m->evictions = accounting.source_evictions;
	m->refused = accounting.source_budget_refused;
	m->budget_short = accounting.source_budget_short;
	m->tracking_off = accounting.tracking_disabled;
	m->seen_count =
	    accounting.seen != NULL ? seen_store_count(accounting.seen) : 0;
	m->seen_bytes =
	    accounting.seen != NULL ? seen_store_bytes(accounting.seen) : 0;
}

_Static_assert(sizeof(((struct control_kind *)0)->name) == CLOUD_NAME_MAX + 1,
    "struct control_kind name");
_Static_assert(PEERINGDB_TYPE_ROWS <= 16, "struct control_status type_packets");
_Static_assert(LIVE_SOURCE_CACHE_MAX <= CONTROL_VIEW_SOURCES_MAX,
    "every top source fits a view");

/* ntpgeoctl live: what the live display would draw, encoded. */
static int
control_view_handler(void *context, void **buffer, size_t *length)
{
	struct live_view_sample sample;
	struct ui_health_view health;
	struct control_view_settings settings;
	const struct analysis_result *snapshot;
	int rc;

	(void)context;
	live_sample_collect(&sample);
	collect_ui_health(&health);
	settings.tracking_off = accounting.tracking_disabled;
	settings.budget_now = accounting.source_budget_bytes;
	settings.budget_max = memory_budget_max;
	snapshot = analysis_bridge_acquire(&analysis_state);
	rc = control_view_encode(coordinator_version, &sample, &health,
	    snapshot, &settings, cloud_table.count != 0 ? &cloud_table : NULL,
	    buffer, length);
	analysis_bridge_release((struct analysis_result *)snapshot);
	return rc;
}

static void
control_tracking(void *context, int on, struct control_end *end)
{
	(void)context;
	(void)settings_apply(on, 0);
	log_info("ntpgeoctl: address tracking %s", on ? "on" : "off");
	snprintf(end->message, sizeof(end->message), "address tracking %s",
	    on ? "on" : "off");
}

static void
control_budget(void *context, uint64_t bytes, struct control_end *end)
{
	char budget[32], most[32], count[32], kept[32], going[48];
	uint64_t applied;
	size_t limit, now_kept;

	(void)context;
	if (bytes < (uint64_t)OPTIONS_MEMORY_MIN) {
		end->result = -1;
		strlcpy(end->message, "address max-memory: 16M or more",
		    sizeof(end->message));
		return;
	}
	applied = settings_apply(-1, bytes);
	limit = accounting.source_budget_count;
	now_kept = accounting.live_source_store.count;
	ui_format_bytes(budget, sizeof(budget), applied);
	ui_format_bytes(most, sizeof(most), memory_budget_max);
	ui_format_count(count, sizeof(count), limit);
	ui_format_count(kept, sizeof(kept), now_kept);
	/* Lowered under what is kept: the oldest go over the next passes. */
	going[0] = '\0';
	if (now_kept > limit) {
		char n[32];
		ui_format_count(n, sizeof(n), now_kept - limit);
		snprintf(going, sizeof(going), ", the oldest %s go", n);
	}
	log_info("ntpgeoctl: address max-memory %s", budget);
	snprintf(end->message, sizeof(end->message),
	    "address max-memory %s%s%s (%s addresses; %s kept%s)", budget,
	    bytes > memory_budget_max ? ", the most allowed: " : "",
	    bytes > memory_budget_max ? most : "", count, kept, going);
}

/*
 * ntpgeoctl's socket, made while still root: the default one when root,
 * or the one -S names. When another capture already answers on the
 * default one, this capture goes without; -S naming one in use is an
 * error.
 */
int
control_setup(void)
{
	static const struct control_handlers handlers = {control_status,
	    control_memory, control_tracking, control_budget,
	    control_view_handler, NULL};
	const char *path =
	    options.control_path[0] ? options.control_path : DEFAULT_CONTROL;
	int rc;

	control_init(&control, &handlers);
	if (options.control_path[0] == '\0' && geteuid() != 0)
		return 0;
	rc = control_open(&control, path);
	if (rc == 1 && options.control_path[0] == '\0') {
		log_warnx("warning: %s answers for another capture; "
			  "ntpgeoctl will not reach this one",
		    path);
		return 0;
	}
	if (rc == 1) {
		log_warnx("control socket %s is in use", path);
		return -1;
	}
	if (rc == 0)
		log_info("control socket %s", path);
	return rc;
}

/*
 * A report asking for more than capture retention keeps says so, instead
 * of quietly showing less.
 */
void
report_retention_note(void)
{
	const char *w = options.stats_window;
	unsigned int wanted = 0, kept = retention_minutes();

	switch (options.command) {
	case COMMAND_TOP:
	case COMMAND_COUNTRIES:
	case COMMAND_COUNTRY:
	case COMMAND_RATE:
		wanted = (unsigned int)options.hours * 60;
		break;
	case COMMAND_STATS:
		if (w != NULL && strcmp(w, "72h") == 0)
			wanted = 72 * 60;
		else if (w != NULL && strcmp(w, "7d") == 0)
			wanted = 7 * 24 * 60;
		break;
	default:
		break;
	}
	if (wanted > kept)
		log_warnx("note: capture retention keeps %u hours; older data "
			  "has been deleted",
		    kept / 60);
}
