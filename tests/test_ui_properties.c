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
#include <sys/socket.h>

#include <arpa/inet.h>

#include "ui_test_fixture.h"
#include "../src/peeringdb.h"
#include "check.h"

/*
 * Layout rules that hold for any data and any terminal: generated snapshots
 * (empty, tiny, and large with long names and many countries) drawn on every
 * page, view and sort column at a dozen sizes, each frame checked. The fixed
 * screens elsewhere check what one frame says; these check what every frame
 * must be.
 */

#define GEN_ASNS_MAX 2000
#define GEN_SOURCES_MAX 3000
#define GEN_WALL ((time_t)1760000000)
#define GEN_START UINT64_C(1000000000)
#define GEN_ASOF UINT64_C(3601000000000)

struct gen_spec {
	const char *name;
	uint64_t seed;
	int asns, sources, countries, name_max, peeringdb;
	/* Real networks, not invented ones; asns and countries unused. */
	const char *file;
};

static struct analysis_result gen;
static struct live_source gen_sources[GEN_SOURCES_MAX];
static struct live_asn gen_asns[GEN_ASNS_MAX];
static struct peeringdb_table gen_names;
static char gen_pdb[GEN_ASNS_MAX][PEERINGDB_TEXT_MAX + 1];
static int gen_nasn;
static char gen_codes[NCOUNTRY][CODELEN];
static int gen_ncodes;
static uint64_t gen_state;
static unsigned long frames_checked, tables_checked;

static uint64_t
gen_next(void)
{
	gen_state ^= gen_state << 13;
	gen_state ^= gen_state >> 7;
	gen_state ^= gen_state << 17;
	return gen_state;
}

/* Every two-letter code the catalogue names, "??" first. */
static void
gen_country_codes(void)
{
	char code[CODELEN];
	int a, b;

	strlcpy(gen_codes[gen_ncodes++], "??", CODELEN);
	for (a = 'A'; a <= 'Z'; a++)
		for (b = 'A'; b <= 'Z'; b++) {
			code[0] = (char)a;
			code[1] = (char)b;
			code[2] = '\0';
			if (strcmp(ui_country_name(code), code) != 0 &&
			    gen_ncodes < NCOUNTRY)
				strlcpy(gen_codes[gen_ncodes++], code, CODELEN);
		}
}

/* A name of exactly LENGTH characters, words where they fit. */
static void
gen_name(char *out, size_t size, const char *head, int length)
{
	static const char *const words[] = {"Telecommunications", "Company",
	    "Limited", "Mobile", "Broadband", "Network", "Services", "Group",
	    "Internet", "Backbone", "Province", "Communications"};
	size_t used = (size_t)snprintf(out, size, "%s", head);

	while ((int)used < length && used + 1 < size)
		used += (size_t)snprintf(out + used, size - used, " %s",
		    words[gen_next() % (sizeof(words) / sizeof(words[0]))]);
	if (length >= 0 && (size_t)length < size && (int)used > length)
		out[length] = '\0';
}

/* PeeringDB names for some networks, of other lengths than the registry's. */
static void
gen_peeringdb(const struct gen_spec *spec)
{
	static char text[GEN_ASNS_MAX * 160];
	char name[128], error[256];
	size_t used;
	FILE *f;
	int i, listed = 0;

	peeringdb_clear(&gen_names);
	ui_context.peeringdb = NULL;
	if (!spec->peeringdb || gen_nasn == 0)
		return;
	for (i = 0; i < gen_nasn; i++)
		listed += spec->file != NULL ? gen_pdb[i][0] != '\0' :
					       i % 3 == 0;
	used = (size_t)snprintf(text, sizeof(text),
	    PEERINGDB_HEADER "\n# fetched 2026-11-08T04:17:00Z networks %d\n",
	    listed);
	for (i = 0; spec->file != NULL && i < gen_nasn; i++)
		if (gen_pdb[i][0] != '\0')
			used += (size_t)snprintf(text + used,
			    sizeof(text) - used,
			    "%u\t%s\t\tCable/DSL/ISP\tRegional\t%d\n",
			    gen_asns[i].asn, gen_pdb[i], i + 1);
	for (i = 0; spec->file == NULL && i < gen_nasn; i += 3) {
		/* PeeringDB's names are at most PEERINGDB_TEXT_MAX long. */
		gen_name(name, sizeof(name), "Brand",
		    (int)(gen_next() % (uint64_t)(spec->name_max <
			PEERINGDB_TEXT_MAX ? spec->name_max + 1 :
			PEERINGDB_TEXT_MAX + 1)));
		used += (size_t)snprintf(text + used, sizeof(text) - used,
		    "%u\t%s\t\tCable/DSL/ISP\tRegional\t%d\n", gen_asns[i].asn,
		    name[0] ? name : "B", i + 1);
	}
	CHECK((f = fmemopen(text, used, "r")) != NULL);
	if (peeringdb_parse(&gen_names, f, error, sizeof(error)) != 0) {
		fprintf(stderr, "generated PeeringDB names refused: %s\n",
		    error);
		abort();
	}
	fclose(f);
	ui_context.peeringdb = &gen_names;
}

static void
gen_source(int i)
{
	struct live_source *src = &gen_sources[i];
	struct live_asn *asn = gen_nasn ? &gen_asns[i % gen_nasn] : NULL;
	int slot = 0, v = i % 4 + 1, s = i % 17;
	char text[INET6_ADDRSTRLEN];
	uint64_t packets = UINT64_C(5000000) / (uint64_t)(i + 1) + 1,
		 req = packets * 3 / 4;

	if (asn != NULL)
		while (slot < (int)gen.country_count &&
		    strcmp(gen.countries[slot].code, asn->country) != 0)
			slot++;
	if (slot == (int)gen.country_count)
		slot = 0;
	src->used = 1;
	src->family = i % 3 ? AF_INET : AF_INET6;
	if (src->family == AF_INET)
		snprintf(text, sizeof(text), "198.18.%d.%d", i / 256 % 256,
		    i % 256);
	else
		snprintf(text, sizeof(text), "2001:db8:abcd::%x", i + 1);
	CHECK(inet_pton(src->family, text,
		   src->family == AF_INET ? (void *)&src->addr4 :
					    (void *)&src->addr6) == 1);
	strlcpy(src->country, gen.countries[slot].code, sizeof(src->country));
	src->asn = asn != NULL ? asn->asn : 0;
	src->asn_org = asn != NULL ? asn->org : NULL;
	src->packets = packets;
	src->requests_mode3 = req;
	src->first_tick = 1;
	src->last_tick = GEN_ASOF / UINT64_C(1000000000);
	src->first_seen = GEN_WALL - 3600;
	src->last_seen = GEN_WALL - (time_t)(i % 60);
	src->version_mask = src->minute_version_mask =
	    (unsigned char)(1U << (v - 1));
	src->top_heap_index = SIZE_MAX;
	gen.requests += packets;
	gen.mode3_requests += req;
	gen.countries[slot].total += packets;
	if (src->family == AF_INET) {
		gen.countries[slot].v4 += packets;
		gen.live_v4 += packets;
	} else {
		gen.countries[slot].v6 += packets;
		gen.live_v6 += packets;
	}
	if (strcmp(src->country, "??") == 0)
		gen.live_unknown += packets;
	gen.country_stats[slot].sources++;
	gen.country_stats[slot].requests_mode3 += req;
	gen.country_stats[slot].versions.sources[v]++;
	gen.country_stats[slot].versions.packets[v] += packets;
	gen.country_stats[slot].validation.outcomes[0] += packets;
	if (asn != NULL) {
		asn->sources++;
		asn->active5++;
		asn->packets += packets;
		asn->versions.sources[v]++;
		asn->versions.packets[v] += packets;
		asn->validation.outcomes[0] += packets;
	}
	gen.phase4.population.only[v]++;
	gen.phase4.population.distinct[v]++;
	gen.phase4.population.tracked_packets[v] += packets;
	gen.phase4.header_versions[v] += packets;
	gen.phase4.header_modes[3] += req;
	gen.phase4.header_modes[4] += packets - req;
	gen.phase4.data_strata[s] += packets;
	gen.phase4.cross.version_mode[v][3] += req;
	gen.phase4.cross.version_mode[v][4] += packets - req;
	gen.phase4.cross.stratum_mode[s][3] += req;
	gen.phase4.cross.stratum_mode[s][4] += packets - req;
	gen.phase4.cross.stratum_version[s][v] += packets;
}

struct gen_network {
	uint32_t asn;
	char country[CODELEN], name[ASN_ORG_LEN];
	char brand[PEERINGDB_TEXT_MAX + 1];
};

static int
gen_network_order(const void *a, const void *b)
{
	const struct gen_network *x = a, *y = b;

	return x->asn < y->asn ? -1 : x->asn > y->asn;
}

static int
gen_code_order(const void *a, const void *b)
{
	const int *x = a, *y = b;

	return y[1] - x[1];
}

/*
 * The networks in FILE (tests/fixtures/networks.tsv): ASN, country,
 * registered name and PeeringDB name, in ASN order; their countries the
 * busiest first.
 */
static void
gen_load(const char *file)
{
	static struct gen_network n[GEN_ASNS_MAX];
	int counts[NCOUNTRY][2], ncodes = 0, i, c;
	char line[512], *p, *field[4];
	FILE *f = fopen(file, "r");

	CHECK(f != NULL);
	gen_nasn = 0;
	while (fgets(line, sizeof(line), f) != NULL &&
	    gen_nasn < GEN_ASNS_MAX) {
		if (line[0] == '#')
			continue;
		line[strcspn(line, "\n")] = '\0';
		p = line;
		for (i = 0; i < 4; i++)
			field[i] = strsep(&p, "\t");
		CHECK(field[3] != NULL);
		n[gen_nasn].asn = (uint32_t)strtonum(field[0], 1, UINT32_MAX,
		    NULL);
		CHECK(n[gen_nasn].asn != 0);
		strlcpy(n[gen_nasn].country, field[1], CODELEN);
		strlcpy(n[gen_nasn].name, field[2], ASN_ORG_LEN);
		strlcpy(n[gen_nasn].brand, field[3], PEERINGDB_TEXT_MAX + 1);
		gen_nasn++;
	}
	fclose(f);
	qsort(n, (size_t)gen_nasn, sizeof(n[0]), gen_network_order);
	for (i = 0; i < gen_nasn; i++) {
		gen_asns[i].asn = n[i].asn;
		strlcpy(gen_asns[i].country, n[i].country,
		    sizeof(gen_asns[i].country));
		strlcpy(gen_asns[i].org, n[i].name, sizeof(gen_asns[i].org));
		strlcpy(gen_pdb[i], n[i].brand, sizeof(gen_pdb[i]));
		for (c = 0; c < ncodes; c++)
			if (strcmp(gen_codes[counts[c][0]], n[i].country) == 0)
				break;
		if (c == ncodes) {
			for (counts[c][0] = 0; counts[c][0] < gen_ncodes &&
			    strcmp(gen_codes[counts[c][0]], n[i].country) != 0;
			    counts[c][0]++)
				continue;
			if (counts[c][0] == gen_ncodes)
				continue; /* not a code the catalogue names */
			counts[c][1] = 0;
			ncodes++;
		}
		counts[c][1]++;
	}
	qsort(counts, (size_t)ncodes, sizeof(counts[0]), gen_code_order);
	gen.country_count = (uint64_t)ncodes;
	for (c = 0; c < ncodes; c++)
		strlcpy(gen.countries[c].code, gen_codes[counts[c][0]],
		    CODELEN);
}

static int
gen_source_order(const void *a, const void *b)
{
	const struct live_source *x = a, *y = b;

	return x->packets < y->packets ? 1 : x->packets > y->packets ? -1 : 0;
}

/*
 * A snapshot as the analysis would make it: networks in countries (the
 * first country a third of them, the busiest first), addresses in
 * networks, packets falling off with rank.
 */
static void
gen_build(const struct gen_spec *spec)
{
	char head[32];
	int i, other;

	memset(&gen, 0, sizeof(gen));
	memset(gen_sources, 0, sizeof(gen_sources));
	memset(gen_asns, 0, sizeof(gen_asns));
	gen_state = spec->seed | 1;
	gen.start_ns = GEN_START;
	gen.asof_ns = GEN_ASOF;
	gen.completed_at = GEN_WALL - 1;
	gen.duration_ms = 2.75;
	gen_nasn = spec->asns;
	gen.country_count = (uint64_t)spec->countries;
	for (i = 0; i < spec->countries; i++)
		strlcpy(gen.countries[i].code,
		    gen_codes[i == 0 ? 1 + (int)(gen_next() % 120) :
				       (i * 7) % gen_ncodes],
		    CODELEN);
	if (spec->file != NULL)
		gen_load(spec->file);
	for (i = 0; spec->file == NULL && i < spec->asns; i++) {
		gen_asns[i].asn = (uint32_t)(10000 + i * 37 % 400000);
		other = spec->countries > 1 ? 1 + i % (spec->countries - 1) : 0;
		strlcpy(gen_asns[i].country,
		    gen.countries[i % 3 == 0 ? 0 : other].code,
		    sizeof(gen_asns[i].country));
		snprintf(head, sizeof(head), "AS%d-NET", i);
		gen_name(gen_asns[i].org, sizeof(gen_asns[i].org), head,
		    (int)(gen_next() % (uint64_t)(spec->name_max + 1)));
	}
	for (i = 0; i < spec->sources; i++)
		gen_source(i);
	qsort(gen_sources, (size_t)spec->sources, sizeof(gen_sources[0]),
	    gen_source_order);
	gen.sources = gen_sources;
	gen.source_count = gen.source_total = (size_t)spec->sources;
	gen.asns = gen_asns;
	gen.asn_count = gen.asn_total = (size_t)gen_nasn;
	gen.active = (uint64_t)spec->sources;
	gen.phase4.data = gen.phase4.accounted = gen.requests;
	gen.phase4.mode3 = gen.mode3_requests;
	gen.phase4.ipv4 = gen.live_v4;
	gen.phase4.ipv6 = gen.live_v6;
	gen.phase4.recognized = gen.phase4.seen = gen.requests;
	gen_peeringdb(spec);
}

/* One frame of the page at WIDTH x HEIGHT, as the live display draws it. */
static char *
gen_render(int width, int height, size_t *sort_row, size_t *sort_start,
    size_t *sort_length, size_t *clipped)
{
	struct live_frame frame = {0};
	struct ui_view_input view = {0};
	struct row rows[NCOUNTRY];
	int count = ui_country_rows(gen.countries, gen.country_stats,
	    gen.requests, rows);

	test_view.environment.width = width;
	test_view.environment.height = height;
	test_sync();
	view.environment = test_view.environment;
	view.environment.wall_now = GEN_WALL;
	view.environment.monotonic_now = GEN_ASOF;
	view.environment.capture_started = 1;
	view.environment.uptime = 3600;
	view.analysis = &gen;
	view.phase4 = &gen.phase4;
	view.asof_ns = GEN_ASOF;
	view.start_ns = GEN_START;
	view.sources_complete = 1;
	view.traffic = (struct ui_traffic_view){.rows = rows,
	    .nrows = count,
	    .sources = gen_sources,
	    .nsources = (int)gen.source_count,
	    .total = gen.requests,
	    .requests = gen.mode3_requests,
	    .elapsed = 3600.0,
	    .diagnostics = {gen.live_v4, gen.live_v6, gen.live_unknown,
		gen.source_count, 0, 0, 0, 0, 0, 0}};
	if (ui_context.page == UI_PAGE_NETWORKS && !ui_context.help_visible) {
		uint64_t total;
		ui_context_prepare_networks(&ui_context, &gen, &total);
		view.networks = (struct ui_networks_view){ui_context.sort_cache,
		    (int)ui_context.sort_cache_count, total, 0, 0};
	}
	view.health = (struct ui_health_view){.health = "OK",
	    .ipv6 = "enabled",
	    .filter = "udp dst 123",
	    .wait_mode = "poll+timer",
	    .dlt = 1,
	    .wait_ms = 100,
	    .bpf_available = 1,
	    .analysis_available = 1,
	    .retained_sources = gen.source_count,
	    .seen = gen.requests,
	    .recognized = gen.requests,
	    .valid = gen.requests,
	    .data = gen.requests,
	    .requests = gen.mode3_requests,
	    .accounted = gen.requests};
	ui_context.source_order_valid = 0;
	struct ui_render_context ctx = {&frame, &ui_context, &view};
	CHECK(ui_page_dispatch(&ctx) == 0);
	/* Finishing lays the frame out afresh: read these first. */
	*sort_row = frame.sort_length != 0 ? frame.sort_row : SIZE_MAX;
	*sort_start = frame.sort_start;
	*sort_length = frame.sort_length;
	*clipped = frame.clipped;
	live_frame_finish(&ctx, &frame);
	CHECK(!frame.failed && frame.data != NULL);
	return frame.data;
}

/* What is being drawn, for the message when a rule fails. */
struct case_info {
	const char *spec, *config;
	int sort, width, height;
};

struct frame_lines {
	const char *text[512];
	int length[512], count;
};

static void
split_lines(const char *data, struct frame_lines *l)
{
	const char *p = data, *end;

	l->count = 0;
	while (*p != '\0' && l->count < 512) {
		end = strchr(p, '\n');
		if (end == NULL)
			end = p + strlen(p);
		l->text[l->count] = p;
		l->length[l->count++] = (int)(end - p);
		p = *end == '\n' ? end + 1 : end;
	}
}

static void __attribute__((__noreturn__))
broken(const struct case_info *c, const char *rule, const char *data)
{
	fprintf(stderr,
	    "layout rule broken: %s\n  snapshot %s, %s, sort column %d, "
	    "%dx%d\n--- frame ---\n%s\n--- end ---\n",
	    rule, c->spec, c->config, c->sort, c->width, c->height, data);
	abort();
}

/* TEXT starts with Rank, alone or marked as a versions table's ranking. */
static int
rank_label(const char *text, int length)
{
	return length >= 5 && strncmp(text, "Rank", 4) == 0 &&
	    strchr(" *^", text[4]) != NULL;
}

/* The header row of a ranked table, or -1. */
static int
header_row(const struct frame_lines *l)
{
	int i, s;

	for (i = 0; i < l->count; i++) {
		for (s = 0; s < l->length[i] && l->text[i][s] == ' '; s++)
			continue;
		if (rank_label(l->text[i] + s, l->length[i] - s))
			return i;
	}
	return -1;
}

/* A data row: spaces, then a rank. */
static int
data_row(const char *line, int length)
{
	int s = 0;

	while (s < length && line[s] == ' ')
		s++;
	return s < length && line[s] >= '0' && line[s] <= '9';
}

static int
rank_of(const char *line)
{
	int value = 0;

	while (*line == ' ')
		line++;
	for (; (*line >= '0' && *line <= '9') || *line == ','; line++)
		if (*line != ',')
			value = value * 10 + (*line - '0');
	return value;
}

/* Where NAME starts in the header, as a whole label, or -1. */
static int
label_at(const char *header, int length, const char *name)
{
	int n = (int)strlen(name), at;
	const char *p = header;

	while ((p = strstr(p, name)) != NULL && p - header + n <= length) {
		at = (int)(p - header);
		if ((at == 0 || header[at - 1] == ' ') &&
		    (at + n == length ||
			strchr(" *^", header[at + n]) != NULL) &&
		    !(strcmp(name, "Packets") == 0 &&
			strncmp(header + at + n, " 5m", 3) == 0))
			return at;
		p += n;
	}
	return -1;
}

/* Rule 1: nothing wider or taller than the terminal; the footer is there. */
static void
check_size(const struct case_info *c, const struct frame_lines *l,
    const char *data, int help)
{
	int i;

	if (l->count > c->height)
		broken(c, "more rows than the terminal", data);
	for (i = 0; i < l->count; i++)
		if (l->length[i] > c->width)
			broken(c, "a line wider than the terminal", data);
	if (!help && (l->count == 0 ||
			 strstr(l->text[l->count - 1], "Pages") == NULL))
		broken(c, "no footer on the last row", data);
}

/*
 * Rule 3: Rank is exactly as wide as the ranks shown, so with fewer than
 * 1,000 rows on screen it starts at the left edge, as on every ranked page.
 * Marked (a versions table's ranking), it is as wide as Rank*, and the ranks
 * end under the mark, as numbers do under a marked header.
 */
static void
check_rank(const struct case_info *c, const struct frame_lines *l, int h,
    const char *data)
{
	char text[32];
	int i, widest = 0, w, rows = 0, at, marked;

	for (i = h + 1; i < l->count && data_row(l->text[i], l->length[i]);
	    i++) {
		if (rank_of(l->text[i]) > widest)
			widest = rank_of(l->text[i]);
		rows++;
	}
	if (rows == 0)
		return;
	ui_format_count(text, sizeof(text), (uint64_t)widest);
	at = label_at(l->text[h], l->length[h], "Rank");
	marked = at != -1 && at + 4 < l->length[h] &&
	    strchr("*^", l->text[h][at + 4]) != NULL;
	w = (int)strlen(text) > 4 + marked ? (int)strlen(text) : 4 + marked;
	if (at != w - 4 - marked)
		broken(c, "Rank does not start where its widest rank does",
		    data);
	for (i = h + 1; i <= h + rows; i++)
		if (l->length[i] <= w || l->text[i][w - 1] == ' ' ||
		    l->text[i][w] != ' ')
			broken(c, "a rank not right-aligned under Rank", data);
}

/* Rule 2: each number ends under the end of its column's header. */
static void
check_numbers(const struct case_info *c, const struct frame_lines *l, int h,
    const char *data)
{
	static const char *const right[] = {"Packets", "Active 5m", "Share",
	    "Addresses", "NTPv1", "NTPv2", "NTPv3", "NTPv4", "Reqs/addr",
	    "Pkts/addr", "Requests", "ASN"};
	size_t r;
	int at, end, i;

	/* ASN too, on Sources as on Networks (left-aligned before 3.91.0). */
	for (r = 0; r < sizeof(right) / sizeof(right[0]); r++) {
		if ((at = label_at(l->text[h], l->length[h], right[r])) == -1)
			continue;
		end = at + (int)strlen(right[r]) - 1;
		if (end + 1 < l->length[h] && strchr("*^", l->text[h][end + 1]))
			end++;
		for (i = h + 1;
		    i < l->count && data_row(l->text[i], l->length[i]); i++)
			if (l->length[i] <= end || l->text[i][end] == ' ' ||
			    (end + 1 < l->length[i] &&
				l->text[i][end + 1] != ' '))
				broken(c, right[r], data);
	}
}

/*
 * Rule 4 (Networks): names have up to 60 columns each, then Country its
 * room, then names the rest; so without Country the names are no wider
 * than 60 each and what Country could not use.
 */
static void
check_country_room(const struct case_info *c, const struct frame_lines *l,
    int h, const char *data)
{
	int name, registry, next, end, i, start;

	if (label_at(l->text[h], l->length[h], "Country") != -1)
		return;
	name = label_at(l->text[h], l->length[h], "Network");
	if (name == -1)
		name = label_at(l->text[h], l->length[h], "Registry name");
	registry = label_at(l->text[h], l->length[h], "Registry name");
	if (name == -1 || (next = label_at(l->text[h], l->length[h],
			       "Addresses")) == -1)
		return;
	/* Addresses is right-aligned: its column starts at its widest value. */
	end = next + (int)strlen("Addresses") - 1;
	if (end + 1 < l->length[h] && strchr("*^", l->text[h][end + 1]))
		end++;
	for (i = h + 1; i < l->count && data_row(l->text[i], l->length[i]);
	    i++) {
		for (start = end; start > 0 && l->text[i][start - 1] != ' ';
		    start--)
			continue;
		if (start < next)
			next = start;
	}
	/*
	 * Without Country, the names may also have what was too little for it:
	 * less than its widest, at most 20 (NETWORKS_COUNTRY_MAX).
	 */
	if (next - 1 - name > (registry > name ? 121 : 60) + 20)
		broken(c, "names past 60 took Country's room", data);
}

/* Rule 5: one sorted header, marked, on the header row and inside it. */
static void
check_sort(const struct case_info *c, const struct frame_lines *l, int h,
    size_t row, size_t start, size_t length, const char *data)
{
	int marks = 0, i;

	for (i = 0; i < l->length[h]; i++)
		marks += l->text[h][i] == '*' || l->text[h][i] == '^';
	if (marks > 1 || (c->sort > 0 && marks != 1))
		broken(c, "not exactly one sorted header", data);
	if (row == SIZE_MAX)
		return;
	if (row != (size_t)h || marks != 1 ||
	    start + length > (size_t)l->length[h])
		broken(c, "the sort marker is not on the header row", data);
	for (i = (int)start; i < (int)(start + length); i++)
		if (l->text[h][i] == '*' || l->text[h][i] == '^')
			return;
	broken(c, "the sorted span misses its marker", data);
}

static void
check_frame(const struct case_info *c, int table, int country_rule, int help)
{
	struct frame_lines l;
	size_t row, start, length, clipped;
	char *data = gen_render(c->width, c->height, &row, &start, &length,
	    &clipped);
	int h;

	split_lines(data, &l);
	check_size(c, &l, data, help);
	/*
	 * The frame is cut to the terminal as it is laid out, so a table too
	 * wide only shows as rows counted as cut short. From 80 columns, the
	 * usual terminal, nothing is; narrower, the other rules still hold.
	 */
	if (clipped != 0 && c->width >= 80)
		broken(c, "a table row or band of sections cut short", data);
	if (table && !help && (h = header_row(&l)) != -1) {
		check_rank(c, &l, h, data);
		check_numbers(c, &l, h, data);
		if (country_rule)
			check_country_room(c, &l, h, data);
		check_sort(c, &l, h, row, start, length, data);
		tables_checked++;
		if (c->width >= 300 && country_rule &&
		    label_at(l.text[h], l.length[h], "Country") == -1)
			broken(c, "no Country on a 300-column terminal", data);
	}
	frames_checked++;
	free(data);
}

static int sort_defaults[UI_TABLES];

/* The display as it starts, on PAGE. */
static void
reset(int page)
{
	ui_context.page = page;
	ui_context.help_visible = 0;
	ui_context.country_view = ui_context.asn_view = ui_context.ntp_view = 0;
	ui_context.rates_view = 0;
	ui_context.health_view_auto = 0;
	ui_context.health_detail_visible = 0;
	ui_context.traffic_detail_view = ui_context.source_detail_visible = 0;
	ui_context.asn_detail_visible = ui_context.ntp_detail_visible = 0;
	ui_context.kinds_detail_visible = 0;
	ui_context.aliases_enabled = 1;
	ui_context.asn_row_offset = ui_context.source_row_offset = 0;
	ui_context.traffic_row_offset = ui_context.kinds_row_offset = 0;
	ui_context.ntp_row_offset = ui_context.health_row_offset = 0;
	memcpy(ui_context.sort_column, sort_defaults, sizeof(sort_defaults));
	memset(ui_context.sort_reverse, 0, sizeof(ui_context.sort_reverse));
	ui_context.cache_generation++;
}

static void
all_sizes(struct case_info *c, int table, int country_rule, int help)
{
	static const int widths[] = {40, 80, 100, 126, 160, 237, 300};
	static const int heights[] = {24, 62};
	size_t w, h;

	for (w = 0; w < sizeof(widths) / sizeof(widths[0]); w++)
		for (h = 0; h < sizeof(heights) / sizeof(heights[0]); h++) {
			c->width = widths[w];
			c->height = heights[h];
			check_frame(c, table, country_rule, help);
		}
}

/* Country: three views, every sort column of the first. */
static void
country_page(struct case_info *c)
{
	int view, column;

	for (view = 0; view < 3; view++) {
		reset(UI_PAGE_COUNTRY);
		ui_context.country_view = view;
		c->config = view == 0 ? "Country" : view == 1 ?
		    "Country versions" : "Country validation";
		c->sort = -1;
		all_sizes(c, 1, 0, 0);
	}
	for (column = 1; column < 11; column++) {
		reset(UI_PAGE_COUNTRY);
		ui_context.sort_column[UI_TABLE_COUNTRY] = column;
		c->config = "Country";
		c->sort = column;
		all_sizes(c, 1, 0, 0);
	}
}

/* Networks: three views with n on and off, every sort column, scrolled. */
static void
networks_page(struct case_info *c)
{
	int view, names, column;

	for (names = 0; names < 2; names++) {
		for (view = 0; view < 3; view++) {
			reset(UI_PAGE_NETWORKS);
			ui_context.asn_view = view;
			ui_context.aliases_enabled = names;
			c->config = view == 0 ? (names ? "Networks" :
			    "Networks, n") : view == 1 ? "Network versions" :
			    "Network validation";
			c->sort = -1;
			all_sizes(c, 1, view == 0, 0);
		}
		for (column = 1; column < 14; column++) {
			reset(UI_PAGE_NETWORKS);
			ui_context.aliases_enabled = names;
			ui_context.sort_column[UI_TABLE_NETWORKS] = column;
			c->config = names ? "Networks" : "Networks, n";
			c->sort = column;
			all_sizes(c, 1, 1, 0);
		}
		/* Ranks past 1,000 on screen widen Rank by one. */
		reset(UI_PAGE_NETWORKS);
		ui_context.aliases_enabled = names;
		ui_context.asn_row_offset = gen.asn_count > 1000 ? 990 : 0;
		c->config = "Networks, scrolled";
		c->sort = -1;
		all_sizes(c, 1, 1, 0);
	}
}

/* Sources: n on and off, every sort column. */
static void
sources_page(struct case_info *c)
{
	int names, column;

	for (names = 0; names < 2; names++) {
		reset(UI_PAGE_SOURCES);
		ui_context.aliases_enabled = names;
		c->config = names ? "Sources" : "Sources, n";
		c->sort = -1;
		all_sizes(c, 1, 1, 0);
		for (column = 1; column < 10; column++) {
			reset(UI_PAGE_SOURCES);
			ui_context.aliases_enabled = names;
			ui_context.sort_column[UI_TABLE_SOURCES] = column;
			c->sort = column;
			all_sizes(c, 1, 1, 0);
		}
	}
}

/* Kinds, Protocol's four views, Health's three, and every page's help. */
static void
other_pages(struct case_info *c)
{
	int view, page;

	c->sort = -1;
	reset(UI_PAGE_KINDS);
	c->config = "Kinds";
	all_sizes(c, 0, 0, 0);
	for (view = 0; view < 4; view++) {
		reset(UI_PAGE_PROTOCOL);
		ui_context.ntp_view = view;
		c->config = "Protocol";
		all_sizes(c, 0, 0, 0);
	}
	for (view = 0; view < 3; view++) {
		reset(UI_PAGE_HEALTH);
		ui_context.health_detail_visible = view == 1;
		ui_context.rates_view = view == 2;
		c->config = view == 0 ? "Health" : view == 1 ?
		    "Health technical" : "Health rates";
		all_sizes(c, 0, 0, 0);
	}
	for (page = 1; page <= UI_PAGE_COUNT; page++) {
		reset(page);
		ui_context.help_visible = 1;
		c->config = "help";
		all_sizes(c, 0, 0, 1);
	}
}

/* The frame at 237 by 62 shows LABEL in a header row at the left edge. */
static void
header_has(struct case_info *c, const char *label)
{
	struct frame_lines l;
	size_t row, start, length, clipped;
	char *data;
	int h;

	c->width = 237;
	c->height = 62;
	data = gen_render(c->width, c->height, &row, &start, &length,
	    &clipped);
	split_lines(data, &l);
	h = header_row(&l);
	if (h == -1 || label_at(l.text[h], l.length[h], label) == -1 ||
	    !rank_label(l.text[h], l.length[h]))
		broken(c, "real networks: a column missing at 237x62", data);
	free(data);
}

/*
 * Real networks on the screen 3.82.0 got wrong (237 by 62): Country
 * beside the names on Networks, with n on and off, and on Sources, and
 * Rank at the left edge.
 */
static void
real_screens(struct case_info *c)
{
	int names;

	for (names = 0; names < 2; names++) {
		reset(UI_PAGE_NETWORKS);
		ui_context.aliases_enabled = names;
		c->config = names ? "Networks" : "Networks, n";
		header_has(c, "Country");
		reset(UI_PAGE_SOURCES);
		ui_context.aliases_enabled = names;
		c->config = names ? "Sources" : "Sources, n";
		header_has(c, "Country");
	}
}

int
main(void)
{
	static const struct gen_spec specs[] = {
	    {"empty", 1, 0, 0, 1, 0, 0, NULL},
	    {"tiny", 2, 3, 5, 2, 12, 1, NULL},
	    {"long names, many countries", 3, 1800, 3000, 140, 120, 1, NULL},
	    {"short names, few countries", 4, 1200, 1500, 4, 6, 0, NULL},
	    {"random a", 0x9e3779b97f4a7c15ULL, 400, 700, 60, 90, 1, NULL},
	    {"random b", 0x2545f4914f6cdd1dULL, 70, 90, 30, 40, 0, NULL},
	    {"real networks", 5, 0, 3000, 0, 0, 1,
		"tests/fixtures/networks.tsv"},
	};
	size_t s;

	test_fixture_init();
	output_mode = OUTPUT_PLAIN;
	live_stdout_tty = 1;
	gen_country_codes();
	memcpy(sort_defaults, ui_context.sort_column, sizeof(sort_defaults));
	for (s = 0; s < sizeof(specs) / sizeof(specs[0]); s++) {
		struct case_info c = {specs[s].name, NULL, -1, 0, 0};

		gen_build(&specs[s]);
		if (specs[s].file != NULL)
			real_screens(&c);
		country_page(&c);
		networks_page(&c);
		sources_page(&c);
		other_pages(&c);
	}
	peeringdb_clear(&gen_names);
	ui_context.peeringdb = NULL;
	ui_context_destroy(&ui_context);
	/* Not vacuous: most frames of the ranked pages had a table checked. */
	CHECK(tables_checked > frames_checked / 2);
	printf("UI layout properties passed: %lu frames (%lu ranked tables), "
	       "%zu snapshots, every page, view and sort column at 7 widths "
	       "and 2 heights\n",
	    frames_checked, tables_checked, sizeof(specs) / sizeof(specs[0]));
	return 0;
}
