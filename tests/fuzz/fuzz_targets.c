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
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "../../src/packet_parse.h"
#include "../../src/asn_table.h"
#include "../../src/capture_record.h"
#include "compat.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if defined(FUZZ_TARGET_KINDS)
#include "../../src/cloud_table.h"
#elif defined(FUZZ_TARGET_REGISTRY)
#include "../../src/registry_table.h"
#elif defined(FUZZ_TARGET_PEERINGDB)
#include "../../src/peeringdb.h"
#elif defined(FUZZ_TARGET_VIEW)
#include "../../src/control_view.h"
#elif defined(FUZZ_TARGET_CONF)
#include "../../src/log.h"
#include "../../src/options.h"
#if defined(FUZZ_LIBFUZZER)
#include <sanitizer/lsan_interface.h>
#define FUZZ_LEAKS_IGNORED(x) do { __lsan_disable(); x; __lsan_enable(); } while (0)
#else
#define FUZZ_LEAKS_IGNORED(x) do { x; } while (0)
#endif
#elif defined(FUZZ_TARGET_DBPROC)
#include <sys/queue.h>
#include <imsg.h>
#include "../../src/db_job.h"
#elif defined(FUZZ_TARGET_CONTROL)
#include <sys/queue.h>
#include <sys/un.h>
#include <imsg.h>
#include <limits.h>
#include <poll.h>
#include "../../src/control.h"
#elif defined(FUZZ_TARGET_HISTORY)
#include "../../src/history_query.h"
#include "../history_v2_schema.h"
#elif defined(FUZZ_TARGET_MMDB)
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include "../../src/geoip.h"
#elif defined(FUZZ_TARGET_ACCOUNTING)
#include "../../src/accounting.h"
#endif

/* libFuzzer entry points for the decoders of untrusted input. Built with
 * -fsanitize=fuzzer,address,undefined on Linux CI, and with driver.c (a
 * deterministic standalone driver) in the OpenBSD test suite. Select one
 * target per binary with -DFUZZ_TARGET_PACKET, _ASN, _CHANNEL, _KINDS,
 * _REGISTRY, _PEERINGDB, _VIEW, _CONF, _DBPROC, _CONTROL, _HISTORY,
 * _MMDB or _ACCOUNTING. On Linux, _CONF needs parse.c from byacc, _DBPROC and _CONTROL
 * the copy of OpenBSD's imsg in compat/, _HISTORY SQLite and _MMDB
 * libmaxminddb (built from source in CI, so libFuzzer sees inside it). */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* The input as a file, rewound; NULL when no temporary file is free. */
static FILE * __attribute__((__unused__))
input_file(const uint8_t *data, size_t size)
{
	FILE *f = tmpfile();

	if (f == NULL) return NULL;
	if (size != 0 && fwrite(data, 1, size, f) != size) { fclose(f); return NULL; }
	rewind(f);
	return f;
}

#if defined(FUZZ_TARGET_PACKET)
/* First byte picks the link type; the rest is the captured frame, with a
 * declared wire length that may exceed what was captured. */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const int dlts[] = {1 /* EN10MB */, 9 /* PPP */, 12 /* LOOP (OpenBSD) */, 108, 51 /* PPP_ETHER */};
	struct packet_parse r;
	size_t wire;
	if (size < 2) return 0;
	wire = size - 1 + (data[0] & 0x80 ? (size_t)(data[0] & 0x3f) : 0);
	(void)packet_parse(dlts[(data[0] & 0x7f) % 5], data + 1, size - 1, wire, &r);
	if (r.outcome == PACKET_DATA && (r.version < 1 || r.version > 4 || r.stratum > 16)) abort();
	return 0;
}
#elif defined(FUZZ_TARGET_ASN)
/* The input is an ip2asn TSV file. */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct asn_table table = {0};
	FILE *f = tmpfile();
	if (f == NULL) return 0;
	if (size != 0 && fwrite(data, 1, size, f) != size) { fclose(f); return 0; }
	rewind(f);
	(void)asn_table_parse(&table, f);
	fclose(f);
	for (size_t i = 1; i < table.count; i++)
		if (asn_range_cmp(&table.ranges[i - 1], &table.ranges[i]) > 0) abort();
	asn_table_clear(&table);
	return 0;
}
#elif defined(FUZZ_TARGET_CHANNEL)
/* The input is a message as the parent would receive it from the capture
 * process, a 32-bit imsg type followed by the body: validation must never
 * accept a record that breaks an invariant the parent relies on when
 * indexing its tables. */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char error[128];
	uint32_t type;
	const uint8_t *body = data + sizeof(type);
	size_t length;
	if (size < sizeof(type)) return 0;
	memcpy(&type, data, sizeof(type));
	length = size - sizeof(type);
	if (capture_message_validate(type, body, length, error, sizeof(error)) != 0) return 0;
	if (type != CAPTURE_MSG_RECORDS) return 0;
	for (size_t i = 0; i < length / sizeof(struct capture_record); i++) {
		struct capture_record rec;
		struct packet_parse r;
		memcpy(&rec, body + i * sizeof(rec), sizeof(rec));
		capture_record_to_parse(&rec, &r);
		/* What the parent indexes by: version and mode for every NTP
		 * header (packet_counters.c), stratum for data only (accounting.c);
		 * control and private packets have no stratum. */
		if ((r.outcome == PACKET_DATA || r.outcome == PACKET_CONTROL || r.outcome == PACKET_PRIVATE) &&
		    (r.version < 1 || r.version > 4 || r.mode > 7)) abort();
		if (r.outcome == PACKET_DATA && r.stratum > 16) abort();
	}
	return 0;
}
#elif defined(FUZZ_TARGET_KINDS)
/* The input is an address kinds file. An accepted table must find every
 * prefix's own first address, in that prefix or a longer one. */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cloud_table t;
	struct sockaddr_storage ss;
	const struct cloud_entry *got;
	char error[256];
	FILE *f = input_file(data, size);
	size_t i;

	if (f == NULL) return 0;
	if (cloud_table_parse(&t, f, error, sizeof(error)) == 0) {
		for (i = 0; i < t.count; i++) {
			const struct cloud_entry *e = &t.entries[i];
			if (e->region_id >= t.region_count) abort();
			memset(&ss, 0, sizeof(ss));
			ss.ss_family = e->family;
			if (e->family == AF_INET)
				memcpy(&((struct sockaddr_in *)&ss)->sin_addr, e->address, 4);
			else
				memcpy(&((struct sockaddr_in6 *)&ss)->sin6_addr, e->address, 16);
			got = cloud_table_lookup(&t, (struct sockaddr *)&ss);
			if (got == NULL || got->family != e->family || got->length < e->length) abort();
		}
		cloud_table_clear(&t);
	}
	fclose(f);
	return 0;
}
#elif defined(FUZZ_TARGET_REGISTRY)
/* The input is a registration ranges file. An accepted table is sorted and
 * disjoint, and finds each range's first and last address in that range. */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct registry_table t;
	struct sockaddr_in in4;
	char error[256];
	FILE *f = input_file(data, size);
	size_t i;

	if (f == NULL) return 0;
	if (registry_table_parse(&t, f, error, sizeof(error)) == 0) {
		memset(&in4, 0, sizeof(in4));
		in4.sin_family = AF_INET;
		for (i = 0; i < t.v4_count; i++) {
			if (t.v4[i].country >= t.country_count ||
			    (i && t.v4[i - 1].last >= t.v4[i].first)) abort();
			in4.sin_addr.s_addr = htonl(t.v4[i].first);
			if (registry_table_lookup(&t, (struct sockaddr *)&in4) != (size_t)t.v4[i].country + 1) abort();
			in4.sin_addr.s_addr = htonl(t.v4[i].last);
			if (registry_table_lookup(&t, (struct sockaddr *)&in4) != (size_t)t.v4[i].country + 1) abort();
		}
		for (i = 1; i < t.v6_count; i++)
			if (memcmp(t.v6[i - 1].last, t.v6[i].first, 16) >= 0) abort();
		registry_table_clear(&t);
	}
	fclose(f);
	return 0;
}
#elif defined(FUZZ_TARGET_PEERINGDB)
/* The input is a PeeringDB names file, version 1 or 2. */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct peeringdb_table t;
	char error[256];
	FILE *f = input_file(data, size);
	size_t i;

	if (f == NULL) return 0;
	if (peeringdb_parse(&t, f, error, sizeof(error)) == 0) {
		for (i = 0; i < t.count; i++) {
			if ((i && t.entries[i - 1].asn >= t.entries[i].asn) ||
			    peeringdb_find(&t, t.entries[i].asn) != &t.entries[i] ||
			    strlen(peeringdb_org_name(&t, &t.entries[i])) > PEERINGDB_TEXT_MAX) abort();
		}
		peeringdb_clear(&t);
	}
	fclose(f);
	return 0;
}
#elif defined(FUZZ_TARGET_VIEW)
/* The input is an encoded ntpgeoctl live view. A decoded one has every
 * pointer inside its own buffer. */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct control_view view;
	unsigned char *copy = malloc(size + 1);
	const unsigned char *b, *end;
	size_t i;

	if (copy == NULL) return 0;
	memcpy(copy, data, size);
	if (control_view_decode(NTPGEO_FUZZ_VERSION, copy, size, &view, NULL, 0) != CONTROL_VIEW_OK) {
		free(copy);
		return 0;
	}
	b = view.buffer;
	end = b + size;
#define INSIDE(p) ((p) == NULL || ((const unsigned char *)(p) >= b && (const unsigned char *)(p) < end))
	if (!INSIDE(view.health.health) || !INSIDE(view.health.peeringdb) || !INSIDE(view.health.registry))
		abort();
	if (view.snapshot != NULL) {
		if (!INSIDE(view.snapshot->sources) || !INSIDE(view.snapshot->asns)) abort();
		for (i = 0; i < view.snapshot->source_count; i++)
			if (!INSIDE(&view.snapshot->sources[i]) || view.snapshot->sources[i].seen != NULL) abort();
		for (i = 0; i < view.snapshot->asn_count; i++)
			if (!INSIDE(&view.snapshot->asns[i]) || view.snapshot->asns[i].activity != NULL) abort();
		/* The per-kind arrays: none, or one slot more than the kinds. */
		if (view.snapshot->cloud_kinds != 0 &&
		    (view.snapshot->cloud_kinds != view.kind_count + 1 ||
			!INSIDE(view.snapshot->clouds + view.snapshot->cloud_kinds - 1) ||
			!INSIDE(view.snapshot->cloud_countries + view.snapshot->cloud_kinds - 1)))
			abort();
		for (i = 0; i < view.snapshot->cloud_region_rows; i++)
			if (!INSIDE(&view.snapshot->cloud_regions[i])) abort();
	}
	for (i = 1; i <= view.kind_count; i++)
		if (!INSIDE(&view.kinds[i]) || strlen(view.kinds[i].name) >= sizeof(view.kinds[i].name)) abort();
#undef INSIDE
	control_view_free(&view);
	return 0;
}
#elif defined(FUZZ_TARGET_CONF)
/* The input is a configuration file (OpenBSD driver only: parse.c is yacc
 * output). Parsing it twice gives the same answer, and an accepted file
 * leaves every path terminated. */
#include <fcntl.h>

static char conf_path[] = "/tmp/ntpgeo-fuzz-conf.XXXXXXXX";

static void
conf_cleanup(void)
{
	unlink(conf_path);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int made;
	const char *path = conf_path;
	struct options o;
	FILE *f;
	int first, second, fd;

	if (!made) {
		if ((fd = mkstemp(conf_path)) == -1) return 0;
		close(fd);
		atexit(conf_cleanup);
		log_init(1, 0);
#if !defined(FUZZ_LIBFUZZER)
		/* The parser's complaints are not the point. libFuzzer silences
		 * them with -close_fd_mask=2 instead, keeping its own reports. */
		if ((fd = open("/dev/null", O_WRONLY)) != -1) {
			dup2(fd, STDERR_FILENO);
			close(fd);
		}
#endif
		made = 1;
	}
	if ((f = fopen(path, "w")) == NULL) return 0;
	if (size != 0) (void)fwrite(data, 1, size, f);
	fclose(f);
	options_init(&o);
	/*
	 * On a syntax error yacc drops the token in hand, and the string the
	 * lexer copied for it, as in OpenBSD's own parse.y files: ntpgeo parses
	 * its file once and exits on an error, so that is not a leak worth
	 * fixing. The first parse ignores leaks; an accepted file is parsed
	 * again with them counted, so it must not leak.
	 */
	FUZZ_LEAKS_IGNORED(first = parse_config(path, 1, &o));
	if (first == 0 && (strnlen(o.db_path, sizeof(o.db_path)) == sizeof(o.db_path) ||
	    strnlen(o.cloud_path, sizeof(o.cloud_path)) == sizeof(o.cloud_path))) abort();
	options_init(&o);
	if (first == 0)
		second = parse_config(path, 1, &o);
	else
		FUZZ_LEAKS_IGNORED(second = parse_config(path, 1, &o));
	if (first != second) abort();
	return 0;
}
#elif defined(FUZZ_TARGET_DBPROC)
/* The input is a stream of messages to the database writer (OpenBSD driver
 * only: imsg), each a type byte, a length byte and its body. Only a fully
 * received job may pass the row check, and the payload is never overfilled. */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static struct writer_job w;
	struct imsgbuf out, in;
	struct imsg imsg;
	char why[96];
	size_t at = 0, length;
	int sv[2], type;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == -1) return 0;
	if (imsgbuf_init(&out, sv[0]) == -1 || imsgbuf_init(&in, sv[1]) == -1) abort();
	while (at + 2 <= size) {
		type = data[at] % 3 == 0 ? DB_PROC_JOB : data[at] % 3 == 1 ? DB_PROC_DATA : 99;
		length = data[at + 1];
		if (type == DB_PROC_JOB) length = sizeof(struct db_proc_job);
		at += 2;
		if (length > size - at) length = size - at;
		if (type == DB_PROC_JOB && length < sizeof(struct db_proc_job)) break;
		if (imsg_compose(&out, (uint32_t)type, 0, 0, -1, data + at, length) == -1) break;
		at += length;
	}
	(void)imsgbuf_flush(&out);
	close(sv[0]);
	w.pending = 0;
	while (imsgbuf_read(&in) == 1)
		while (imsgbuf_get(&in, &imsg) == 1) {
			int bad = db_job_receive(&w, &imsg) == -1;
			imsg_free(&imsg);
			if (w.received > w.expected) abort();
			if (bad) goto done;
		}
	if (db_job_valid(&w, 1800000000, why, sizeof(why)) && w.received != w.expected) abort();
done:
	imsgbuf_clear(&out);
	imsgbuf_clear(&in);
	close(sv[1]);
	return 0;
}
#elif defined(FUZZ_TARGET_CONTROL)
/* The input is what a client writes to the control socket (OpenBSD driver
 * only: imsg). The real dispatch answers it through fake handlers: they
 * see only valid values, every reply is one a client decodes, and the
 * client is dropped once it hangs up. */
#include <signal.h>

static char control_dir[] = "/tmp/ntpgeo-fuzz-ctl.XXXXXXXX";
static char control_path[PATH_MAX];
static struct control control;

static void
control_cleanup(void)
{
	control_close(&control);
	unlink(control_path);
	rmdir(control_dir);
}

static void
fake_status(void *context, struct control_status *s)
{
	(void)context;
	strlcpy(s->version, "fuzz", sizeof(s->version));
}

static void
fake_memory(void *context, struct control_memory *m)
{
	(void)context;
	m->budget = 1 << 30;
}

static void
fake_tracking(void *context, int on, struct control_end *end)
{
	(void)context;
	if (on != 0 && on != 1) abort();
	strlcpy(end->message, "tracking", sizeof(end->message));
}

static void
fake_budget(void *context, uint64_t bytes, struct control_end *end)
{
	(void)context;
	(void)bytes;
	end->result = -1;
	memset(end->message, 'x', sizeof(end->message)); /* unterminated */
}

static int
fake_view(void *context, void **buffer, size_t *length)
{
	(void)context;
	if ((*buffer = calloc(1, 70000)) == NULL) return -1;
	*length = 70000; /* more than one imsg */
	return 0;
}

/* Reads the replies written so far; aborts on one a client refuses. */
static void
control_replies(struct imsgbuf *in, int fd)
{
	struct pollfd pfd = {fd, POLLIN, 0};
	struct imsg imsg;
	struct control_end end;
	size_t len;

	while (poll(&pfd, 1, 0) == 1 && imsgbuf_read(in) == 1)
		;
	while (imsgbuf_get(in, &imsg) == 1) {
		len = imsg_get_len(&imsg);
		switch (imsg_get_type(&imsg)) {
		case CONTROL_SHOW_STATUS:
			if (len != sizeof(struct control_status)) abort();
			break;
		case CONTROL_SHOW_MEMORY:
			if (len != sizeof(struct control_memory)) abort();
			break;
		case CONTROL_END:
		case CONTROL_CLOSING:
			if (imsg_get_data(&imsg, &end, sizeof(end)) == -1 ||
			    memchr(end.message, '\0', sizeof(end.message)) == NULL) abort();
			break;
		case CONTROL_VIEW_SIZE:
			if (len != sizeof(uint64_t)) abort();
			break;
		case CONTROL_VIEW_DATA:
			if (len == 0) abort();
			break;
		default:
			abort();
		}
		imsg_free(&imsg);
	}
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const struct control_handlers handlers = {fake_status,
	    fake_memory, fake_tracking, fake_budget, fake_view, NULL};
	static int made;
	struct sockaddr_un sun;
	struct pollfd pfd;
	struct imsgbuf in;
	int fd, i;

	if (!made) {
		if (mkdtemp(control_dir) == NULL) return 0;
		snprintf(control_path, sizeof(control_path), "%s/ctl.sock", control_dir);
		control_init(&control, &handlers);
		if (control_open(&control, control_path) != 0) abort();
		atexit(control_cleanup);
		signal(SIGPIPE, SIG_IGN);
		made = 1;
	}
	if (size > 4096) size = 4096; /* within one socket buffer */
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strlcpy(sun.sun_path, control_path, sizeof(sun.sun_path));
	if ((fd = socket(AF_UNIX, SOCK_STREAM, 0)) == -1) return 0;
	if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == -1) abort();
	pfd = (struct pollfd){control.fd, POLLIN, POLLIN};
	control_dispatch(&control, &pfd, 1, 0);
	if (control.clients[0].fd == -1 || imsgbuf_init(&in, fd) == -1) abort();
	if (size != 0 && write(fd, data, size) != (ssize_t)size) abort();
	shutdown(fd, SHUT_WR);
	/* Requests, then the hang-up: the server drops the client. */
	for (i = 0; i < 64 && control.clients[0].fd != -1; i++) {
		pfd = (struct pollfd){control.clients[0].fd, POLLIN | POLLOUT, 0};
		if (poll(&pfd, 1, 1000) <= 0) abort();
		control_dispatch(&control, &pfd, 1, 0);
		control_replies(&in, fd);
	}
	if (control.clients[0].fd != -1) abort();
	control_replies(&in, fd);
	imsgbuf_clear(&in);
	close(fd);
	return 0;
}
#elif defined(FUZZ_TARGET_HISTORY)
/* The input is a history database and the questions put to it: a schema
 * byte, a 16-byte block of query settings, then rows, each a table byte
 * and its columns' values (with the table byte's top bit, one byte makes
 * a whole row of plausible values). Every query of history_query.c runs on
 * it three times: twice on one connection, once on a copy. Each returns
 * only 0 or -1 (coverage also 1), fills no more than it has room for and
 * terminates its text; no statement or transaction is left behind, the
 * file is not changed, and the three answers are the same. */
#define HISTORY_TABLES 16
#define HISTORY_COLUMNS 32
#define HISTORY_ROWS 256

struct history_template {
	unsigned char *bytes;
	sqlite3_int64 size;
	/* The schema version its tables are: what plausible rows claim. */
	int made, tables, version;
	struct {
		char name[32], column[HISTORY_COLUMNS][32], type[HISTORY_COLUMNS];
		int columns;
	} table[HISTORY_TABLES];
};

struct history_calls {
	unsigned long calls, stop;
	uint64_t sum;
};

/* Everything one pass of the queries answers, compared between passes. */
struct history_answers {
	int rc[10];
	struct history_status_result status;
	struct row rows[64];
	size_t count;
	uint64_t total, minute;
	struct history_rate_result rate;
	struct history_country_result country;
	struct history_countries_result all;
	struct historical_result historical;
	struct history_calls source_calls, asn_calls;
};

struct history_settings {
	uint64_t base, coverage_end, rows_end;
	int hours, asn, family;
	unsigned int window;
	char country[3];
	unsigned long source_stop, asn_stop;
	size_t room;
};

struct history_bytes {
	const uint8_t *p;
	size_t n;
};

/* What the queries have answered with data, over every input so far: the
 * seed check (tests/test_history_seeds.c) wants all of it. */
unsigned int fuzz_history_reached;

static struct history_template history_templates[256];
static const char history_session[] = "0123456789abcdef0123456789abcdef";

static unsigned int
history_byte(struct history_bytes *b)
{
	if (b->n == 0) return 0;
	b->n--;
	return *b->p++;
}

static uint64_t
history_u64(struct history_bytes *b)
{
	uint64_t v = 0;
	int i;

	for (i = 0; i < 8; i++) v = v << 8 | history_byte(b);
	return v;
}

static void
history_exec(sqlite3 *db, const char *sql)
{
	if (sqlite3_exec(db, sql, NULL, NULL, NULL) != SQLITE_OK) abort();
}

/* The schema byte's database, empty, made once: bits 0-1 schema 4 or 2,
 * 2 the address tables, 3 schema 2's, 4 schema 3's run table, 5 the
 * reader views, 6-7 the legacy tables in full or cut down. */
static struct history_template *
history_template(unsigned int schema)
{
	struct history_template *t = &history_templates[schema];
	sqlite3 *db;
	sqlite3_stmt *names, *info;
	char sql[128];

	if (t->made) return t;
	t->made = 1;
	t->version = (schema & 3) == 2 ? (schema & 16 ? 3 : 2) : (schema & 3) ? (schema & 4 ? 5 : 4) : 1;
	if (sqlite3_open(":memory:", &db) != SQLITE_OK) abort();
	if ((schema & 3) == 1 || (schema & 3) == 3) history_exec(db, history_schema_sql);
	if ((schema & 3) == 2) history_exec(db, history_v2_schema_sql);
	if (schema & 4) history_exec(db, history_source_schema_sql);
	if (schema & 8) history_exec(db, history_v2_source_schema_sql);
	if (schema & 16) history_exec(db, history_v3_run_schema_sql);
	/* Fails without the per-run tables, as an old file's would. */
	if (schema & 32) (void)sqlite3_exec(db, history_view_sql, NULL, NULL, NULL);
	if ((schema >> 6) == 1)
		history_exec(db, "CREATE TABLE IF NOT EXISTS traffic(minute INTEGER,country TEXT,family INTEGER,packets INTEGER);"
		    "CREATE TABLE IF NOT EXISTS minute_stats(minute INTEGER PRIMARY KEY,packets INTEGER);"
		    "CREATE TABLE IF NOT EXISTS source_minute(minute INTEGER,family INTEGER,source BLOB,country TEXT,asn INTEGER,"
		    "packets INTEGER,first_seen REAL,last_seen REAL,interval_count INTEGER,interval_sum REAL,"
		    "interval_min REAL,interval_max REAL)");
	else if ((schema >> 6) == 2)
		history_exec(db, "CREATE TABLE IF NOT EXISTS source_minute(minute INTEGER,family INTEGER,source BLOB)");
	if (sqlite3_prepare_v2(db, "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name", -1, &names,
	    NULL) != SQLITE_OK) abort();
	while (sqlite3_step(names) == SQLITE_ROW && t->tables < HISTORY_TABLES) {
		int c = 0;

		snprintf(t->table[t->tables].name, sizeof(t->table[0].name), "%s", sqlite3_column_text(names, 0));
		snprintf(sql, sizeof(sql), "PRAGMA table_info(\"%s\")", t->table[t->tables].name);
		if (sqlite3_prepare_v2(db, sql, -1, &info, NULL) != SQLITE_OK) abort();
		while (sqlite3_step(info) == SQLITE_ROW && c < HISTORY_COLUMNS) {
			const char *type = (const char *)sqlite3_column_text(info, 2);

			snprintf(t->table[t->tables].column[c], sizeof(t->table[0].column[0]), "%s",
			    sqlite3_column_text(info, 1));
			t->table[t->tables].type[c++] = type == NULL || type[0] == '\0' ? 'B' : type[0];
		}
		sqlite3_finalize(info);
		t->table[t->tables++].columns = c;
	}
	sqlite3_finalize(names);
	/* NULL for a database with no pages: an empty one is made afresh. */
	t->bytes = sqlite3_serialize(db, "main", &t->size, 0);
	sqlite3_close(db);
	return t;
}

/* A connection to a private copy of the bytes. */
static sqlite3 *
history_copy(const unsigned char *bytes, sqlite3_int64 size)
{
	sqlite3 *db;
	unsigned char *copy;

	if (sqlite3_open(":memory:", &db) != SQLITE_OK) abort();
	if (bytes == NULL) return db;
	if ((copy = sqlite3_malloc64((sqlite3_uint64)size)) == NULL) abort();
	memcpy(copy, bytes, (size_t)size);
	if (sqlite3_deserialize(db, "main", copy, size, size,
	    SQLITE_DESERIALIZE_FREEONCLOSE | SQLITE_DESERIALIZE_RESIZEABLE) != SQLITE_OK) abort();
	return db;
}

/* A value capture could have written to this column, chosen by v. */
static void
history_plausible(sqlite3_stmt *st, int i, const char *table, const char *name, char type, unsigned int v,
    uint64_t base, int version)
{
	/* The last is a damaged file's: printers clean it, readers pass it on. */
	static const char *const codes[] = {"US", "GB", "DE", "??", "US", "GB", "FR", "XYZ\033]0;"};
	uint64_t minute = base + v % 180;
	unsigned char address[16] = {0x20, 0x01, 0x0d, 0xb8};
	unsigned char hist[2] = {3, (unsigned char)(1 + v % 100)};

	if (strcmp(table, "source_hour") == 0) minute = base - base % 60 + 60 * (v % 3);
	if (strcmp(name, "minute") == 0)
		sqlite3_bind_int64(st, i, (sqlite3_int64)minute);
	else if (strcmp(name, "run") == 0)
		sqlite3_bind_int64(st, i, 1 + v % 2);
	else if (strcmp(name, "session_id") == 0)
		sqlite3_bind_text(st, i, v % 2 ? history_session : "fedcba9876543210fedcba9876543210", -1, SQLITE_STATIC);
	else if (strcmp(name, "id") == 0)
		sqlite3_bind_int64(st, i, 1);
	else if (strcmp(name, "version") == 0)
		sqlite3_bind_int64(st, i, version);
	else if (strcmp(name, "duration_us") == 0)
		sqlite3_bind_int64(st, i, 60000000);
	else if (strlen(name) > 3 && strcmp(name + strlen(name) - 3, "_us") == 0)
		sqlite3_bind_int64(st, i, (sqlite3_int64)((minute + (strcmp(name, "end_us") == 0)) * 60000000));
	else if (strcmp(name, "first_seen") == 0 || strcmp(name, "last_seen") == 0 ||
	    strcmp(name, "client_first") == 0 || strcmp(name, "client_last") == 0)
		sqlite3_bind_double(st, i, (double)minute * 60.0 + (strstr(name, "last") ? 50.0 : 1.0));
	else if (strcmp(name, "family") == 0)
		sqlite3_bind_int64(st, i, v % 2 ? AF_INET : AF_INET6);
	else if (strcmp(name, "source") == 0) {
		if (v % 2) {
			address[0] = 192; address[1] = 0; address[2] = 2; address[3] = (unsigned char)v;
			sqlite3_bind_blob(st, i, address, 4, SQLITE_TRANSIENT);
		} else {
			address[15] = (unsigned char)v;
			sqlite3_bind_blob(st, i, address, 16, SQLITE_TRANSIENT);
		}
	} else if (strcmp(name, "country") == 0)
		sqlite3_bind_text(st, i, codes[v % 8], -1, SQLITE_STATIC);
	else if (strcmp(name, "asn") == 0)
		sqlite3_bind_int64(st, i, 64500 + v % 3);
	else if (strcmp(name, "interval_hist") == 0) {
		if (type == 'T') sqlite3_bind_text(st, i, "0,0,0,1,0,0,0,0,0,0,0", -1, SQLITE_STATIC);
		else sqlite3_bind_blob(st, i, hist, 2, SQLITE_TRANSIENT);
	} else if (strstr(name, "format") != NULL || strcmp(name, "complete") == 0 ||
	    strcmp(name, "closed") == 0 || strcmp(name, "source_coverage") == 0)
		sqlite3_bind_int64(st, i, 1);
	else if (strcmp(name, "errors") == 0 || strcmp(name, "poll_flags") == 0 || strncmp(name, "lost", 4) == 0 ||
	    strcmp(name, "write_failures") == 0)
		sqlite3_bind_int64(st, i, 0);
	else if (strcmp(name, "bin") == 0)
		sqlite3_bind_int64(st, i, v % 11);
	else if (strcmp(name, "version_mask") == 0)
		sqlite3_bind_int64(st, i, 8);
	else if (type == 'R')
		sqlite3_bind_double(st, i, (double)(1 + v % 64));
	else if (type == 'T')
		sqlite3_bind_text(st, i, "x", -1, SQLITE_STATIC);
	else
		sqlite3_bind_int64(st, i, 1 + v % 50);
}

/* A value of any storage class, from the input. */
static void
history_value(sqlite3_stmt *st, int i, struct history_bytes *b, uint64_t base)
{
	static const sqlite3_int64 edges[] = {0, 1, -1, 2, 10, 11, 60, 255, 256, INT32_MAX, INT32_MIN,
	    INT64_MAX, INT64_MIN, 28000000, 28000059, 1680000000000000LL};
	unsigned char text[64];
	uint64_t raw;
	double real;
	size_t length, k;

	switch (history_byte(b) % 7) {
	case 0: sqlite3_bind_null(st, i); break;
	case 1: sqlite3_bind_int64(st, i, edges[history_byte(b) % (sizeof(edges) / sizeof(edges[0]))]); break;
	case 2: sqlite3_bind_int64(st, i, (sqlite3_int64)(base + history_byte(b) % 180)); break;
	case 3: sqlite3_bind_int64(st, i, (sqlite3_int64)history_u64(b)); break;
	case 4:
		raw = history_u64(b);
		memcpy(&real, &raw, sizeof(real));
		sqlite3_bind_double(st, i, real);
		break;
	case 5:
		length = history_byte(b) % (sizeof(text) + 1);
		for (k = 0; k < length; k++) text[k] = (unsigned char)history_byte(b);
		sqlite3_bind_text(st, i, (const char *)text, (int)length, SQLITE_TRANSIENT);
		break;
	default:
		length = history_byte(b) % 33;
		for (k = 0; k < length; k++) text[k] = (unsigned char)history_byte(b);
		sqlite3_bind_blob(st, i, text, (int)length, SQLITE_TRANSIENT);
		break;
	}
}

static void
history_fill(sqlite3 *db, const struct history_template *t, struct history_bytes *b, uint64_t base)
{
	sqlite3_stmt *insert[HISTORY_TABLES] = {0};
	char sql[512];
	int rows, i, c;

	if (t->tables == 0) return;
	for (rows = 0; rows < HISTORY_ROWS && b->n != 0; rows++) {
		unsigned int which = history_byte(b), v = 0;

		i = (int)((which & 0x7f) % (unsigned int)t->tables);
		if (insert[i] == NULL) {
			size_t used = (size_t)snprintf(sql, sizeof(sql), "INSERT OR IGNORE INTO \"%s\" VALUES(?",
			    t->table[i].name);
			for (c = 1; c < t->table[i].columns; c++) used += (size_t)snprintf(sql + used, sizeof(sql) - used, ",?");
			snprintf(sql + used, sizeof(sql) - used, ")");
			if (sqlite3_prepare_v2(db, sql, -1, &insert[i], NULL) != SQLITE_OK) abort();
		}
		if (which & 0x80) v = history_byte(b);
		for (c = 0; c < t->table[i].columns; c++) {
			if (which & 0x80)
				history_plausible(insert[i], c + 1, t->table[i].name, t->table[i].column[c],
				    t->table[i].type[c], v, base, t->version);
			else
				history_value(insert[i], c + 1, b, base);
		}
		/* CHECK and NOT NULL refuse some: those rows are not there. */
		(void)sqlite3_step(insert[i]);
		sqlite3_reset(insert[i]);
		sqlite3_clear_bindings(insert[i]);
	}
	for (i = 0; i < HISTORY_TABLES; i++) sqlite3_finalize(insert[i]);
}

static int
history_source_row(void *context, const unsigned char *address, size_t length, uint64_t packets, uint64_t requests)
{
	struct history_calls *calls = context;

	if (length != 4 && length != 16) abort();
	calls->sum += packets * 31 + requests + address[length - 1];
	return ++calls->calls == calls->stop;
}

static int
history_asn_total(void *context, uint32_t asn, uint64_t packets, uint64_t requests)
{
	struct history_calls *calls = context;

	calls->sum += (uint64_t)asn * 31 + packets * 7 + requests;
	return ++calls->calls == calls->stop;
}

#define HISTORY_TERMINATED(text) (memchr((text), '\0', sizeof(text)) != NULL)

/* One pass of every query, on a fresh reader of db. */
static void
history_ask(sqlite3 *db, const struct history_settings *s, struct history_answers *a)
{
	struct history_query q;
	size_t i;
	int n = 0;

	memset(a, 0, sizeof(*a));
	a->source_calls.stop = s->source_stop;
	a->asn_calls.stop = s->asn_stop;
	history_query_attach(&q, db);
	a->rc[n++] = history_query_status(&q, &a->status);
	a->rc[n++] = history_query_rows(&q, s->hours, a->rows, s->room, &a->count, &a->total);
	a->rc[n++] = history_query_latest_minute(&q, &a->minute);
	a->rc[n++] = history_query_rate(&q, s->hours, &a->rate);
	a->rc[n++] = history_query_country(&q, s->country, &a->country);
	a->rc[n++] = history_query_countries(&q, &a->all);
	a->rc[n++] = history_query_historical(&q, s->window, s->country, s->asn, s->family, &a->historical);
	a->rc[n++] = history_query_source_coverage(&q, s->base, s->coverage_end);
	a->rc[n++] = history_query_source_rows(&q, s->base, s->rows_end, history_source_row, &a->source_calls);
	a->rc[n++] = history_query_asn_totals(&q, s->base, s->rows_end, history_asn_total, &a->asn_calls);
	for (i = 0; i < (size_t)n; i++)
		if (a->rc[i] != 0 && a->rc[i] != -1 && !(i == 7 && a->rc[i] == 1)) abort();
	if (!HISTORY_TERMINATED(q.error) || strlen(history_query_error(&q)) >= sizeof(q.error)) abort();
	if (a->count > s->room || a->all.row_count > 256) abort();
	/* The busiest addresses are a part of all of them; the bins add up. */
	if (a->historical.top_packets[0] > a->historical.top_packets[1] ||
	    a->historical.top_packets[1] > a->historical.top_packets[2] ||
	    a->historical.top_packets[2] > a->historical.address_packets ||
	    (!a->historical.intervals_available && a->historical.intervals != 0)) abort();
	{
		uint64_t bins = 0;

		for (i = 0; i < HIST_BINS; i++)
			bins = bins > UINT64_MAX - a->historical.interval_hist[i] ? UINT64_MAX :
			    bins + a->historical.interval_hist[i];
		if (bins != a->historical.intervals && a->historical.intervals != UINT64_MAX) abort();
	}
	for (i = 0; i < a->count; i++)
		if (!HISTORY_TERMINATED(a->rows[i].country)) abort();
	/* Nothing written past the room given. */
	for (i = s->room; i < sizeof(a->rows) / sizeof(a->rows[0]); i++)
		if (a->rows[i].country[0] != '\0' || a->rows[i].count != 0) abort();
	for (i = 0; i < a->all.row_count; i++)
		if (!HISTORY_TERMINATED(a->all.rows[i].code)) abort();
	if ((s->source_stop != 0 && a->source_calls.calls > s->source_stop) ||
	    (s->asn_stop != 0 && a->asn_calls.calls > s->asn_stop)) abort();
	history_query_close(&q);
	if (sqlite3_next_stmt(db, NULL) != NULL || !sqlite3_get_autocommit(db)) abort();
	fuzz_history_reached |= (unsigned int)((a->status.traffic_rows + a->status.session_count +
	    a->status.source_count != 0) | (a->count != 0) << 1 | (a->minute != 0) << 2 | (a->rate.has_data != 0) << 3 |
	    (a->country.has_data != 0) << 4 | (a->all.row_count != 0) << 5 | (a->historical.covered_minutes != 0) << 6 |
	    (a->historical.sources_available != 0) << 7 | (a->historical.intervals != 0) << 8 | (a->rc[7] == 1) << 9 |
	    (a->source_calls.calls != 0) << 10 | (a->asn_calls.calls != 0) << 11);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const int hours[] = {1, 6, 12, 24, 48, 72};
	static const unsigned int windows[] = {5, 60, 360, 1440, 4320, 10080};
	static const int asns[] = {-1, 0, 64500, 64501};
	static struct history_answers first, again, copied;
	struct history_bytes b = {data, size};
	struct history_settings s;
	struct history_template *t = history_template(history_byte(&b));
	unsigned char p[16], *before, *after;
	sqlite3_int64 before_size, after_size;
	sqlite3 *db, *copy;
	size_t i;

	for (i = 0; i < sizeof(p); i++) p[i] = (unsigned char)history_byte(&b);
	memset(&s, 0, sizeof(s));
	s.base = UINT64_C(28000000) + (unsigned int)(p[0] | p[1] << 8) % 600;
	s.hours = hours[p[2] % 6];
	s.window = windows[p[3] % 6];
	switch (p[4] % 5) {
	case 0: break;
	case 1: strlcpy(s.country, "US", sizeof(s.country)); break;
	case 2: strlcpy(s.country, "GB", sizeof(s.country)); break;
	case 3: strlcpy(s.country, "??", sizeof(s.country)); break;
	default: s.country[0] = (char)p[5]; s.country[1] = (char)p[6]; break;
	}
	s.asn = asns[p[7] % 4];
	s.family = p[8] % 3 == 0 ? 0 : p[8] % 3 == 1 ? AF_INET : AF_INET6;
	s.coverage_end = s.base + 1 + p[10] % 60;
	s.rows_end = s.base + 1 + p[11] % 180;
	s.source_stop = p[12] % 8;
	s.asn_stop = p[13] % 8;
	s.room = 1 + p[14] % 64;

	db = history_copy(t->bytes, t->size);
	history_fill(db, t, &b, s.base);
	before = sqlite3_serialize(db, "main", &before_size, 0);
	history_ask(db, &s, &first);
	history_ask(db, &s, &again);
	copy = history_copy(before, before_size);
	history_ask(copy, &s, &copied);
	sqlite3_close(copy);
	/* Readers change nothing in the file, and answer the same each time. */
	after = sqlite3_serialize(db, "main", &after_size, 0);
	if (before_size != after_size || (before_size != 0 && memcmp(before, after, (size_t)before_size) != 0)) abort();
	if (memcmp(&first, &again, sizeof(first)) != 0 || memcmp(&first, &copied, sizeof(first)) != 0) abort();
	sqlite3_free(before);
	sqlite3_free(after);
	sqlite3_close(db);
	return 0;
}
#elif defined(FUZZ_TARGET_MMDB)
/* The input is 32 bytes of addresses to look up (IPv4 at bytes 0 and 8,
 * IPv6 at 16, and that IPv6 address again with bytes 0 to 7 as its low
 * half) and a country database file. geoip_open checks the file by name, so it is
 * written to a private directory. A file opened gives, for each of those
 * and five fixed addresses, two capital letters and 1, or "??" and 0, and
 * the same again when asked twice. */
static char mmdb_dir[PATH_MAX], mmdb_path[PATH_MAX];

/* geoip.c's only log call: a broken file is the expected case here. */
void
log_warnx(const char *format, ...)
{
	(void)format;
}

static void
mmdb_cleanup(void)
{
	(void)unlink(mmdb_path);
	(void)rmdir(mmdb_dir);
}

static void
mmdb_lookup(struct geoip *g, const struct sockaddr *sa)
{
	char code[3], again[3];
	int known = geoip_country(g, sa, code);

	if (known != 0 && known != 1) abort();
	if (known && !(code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z' && code[2] == '\0')) abort();
	if (!known && strcmp(code, "??") != 0) abort();
	if (geoip_country(g, sa, again) != known || strcmp(code, again) != 0) abort();
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const char *const fixed[] = {"0.0.0.0", "1.1.1.1", "255.255.255.255", "::", "::ffff:192.0.2.1"};
	struct sockaddr_in in;
	struct sockaddr_in6 in6;
	struct geoip g = {0};
	const char *tmp;
	size_t i;
	int fd;

	if (mmdb_dir[0] == '\0') {
		tmp = access("/dev/shm", W_OK) == 0 ? "/dev/shm" : getenv("TMPDIR") != NULL ? getenv("TMPDIR") : "/tmp";
		snprintf(mmdb_dir, sizeof(mmdb_dir), "%s/ntpgeo-fuzz-mmdb.XXXXXXXX", tmp);
		if (mkdtemp(mmdb_dir) == NULL) abort();
		snprintf(mmdb_path, sizeof(mmdb_path), "%s/fuzz.mmdb", mmdb_dir);
		atexit(mmdb_cleanup);
	}
	if (size < 32) return 0;
	if ((fd = open(mmdb_path, O_WRONLY | O_CREAT | O_TRUNC, 0600)) == -1) abort();
	if (size > 32 && write(fd, data + 32, size - 32) != (ssize_t)(size - 32)) abort();
	close(fd);
	if (geoip_open(&g, mmdb_path) == -1) return 0;
	memset(&in, 0, sizeof(in));
	memset(&in6, 0, sizeof(in6));
	in.sin_family = AF_INET;
	in6.sin6_family = AF_INET6;
	for (i = 0; i < 2; i++) {
		memcpy(&in.sin_addr, data + 8 * i, 4);
		mmdb_lookup(&g, (struct sockaddr *)&in);
	}
	memcpy(&in6.sin6_addr, data + 16, 16);
	mmdb_lookup(&g, (struct sockaddr *)&in6);
	/* The second IPv6 address: the first with the IPv4 ones' bytes over its
	 * low half, so mutation of either steers it. */
	memcpy((unsigned char *)&in6.sin6_addr + 8, data, 8);
	mmdb_lookup(&g, (struct sockaddr *)&in6);
	for (i = 0; i < sizeof(fixed) / sizeof(fixed[0]); i++) {
		if (inet_pton(AF_INET, fixed[i], &in.sin_addr) == 1)
			mmdb_lookup(&g, (struct sockaddr *)&in);
		else if (inet_pton(AF_INET6, fixed[i], &in6.sin6_addr) == 1)
			mmdb_lookup(&g, (struct sockaddr *)&in6);
		else
			abort();
	}
	geoip_close(&g);
	return 0;
}
#elif defined(FUZZ_TARGET_ACCOUNTING)
/* The input is a run of live accounting over time, one operation after
 * another: packets from a few thousand addresses, bursts of new ones,
 * the clock moving on by seconds, hours or a day, service passes (memory
 * budget, 24-hour expiry, index migration), a memory budget, and tracking
 * off or on. After each operation but a packet, and at the end, every
 * count reconciles, the 24-hour record count is the distinct count, and
 * each kept address's record names it back. Built with SOURCE_STORE_POISON,
 * a write to a removed record fails too. */
static time_t acct_now;
static uint32_t acct_burst;
static const struct asn_range acct_networks[2] = {
	{.family = AF_INET, .asn = 64500, .country = "US", .org = "Example"},
	{.family = AF_INET, .asn = 64501, .country = "DE", .org = "Other"}};
static const char acct_codes[4][CODELEN] = {"US", "DE", "??", "JP"};

/* By the second byte of a 10/8 address; 192.0.2/24 is the US. */
static int
acct_country(void *c, const struct sockaddr *sa, char code[CODELEN])
{
	const unsigned char *b;
	(void)c;
	if (sa->sa_family != AF_INET) {
		strlcpy(code, "??", CODELEN);
		return 0;
	}
	b = (const unsigned char *)&((const struct sockaddr_in *)(const void *)sa)->sin_addr;
	strlcpy(code, b[0] == 192 ? "US" : acct_codes[b[1] % 4], CODELEN);
	return strcmp(code, "??") != 0;
}

static int acct_asn_on(void *c) { (void)c; return 1; }

static const struct asn_range *
acct_asn(void *c, const struct sockaddr *sa)
{
	const unsigned char *b;
	(void)c;
	if (sa->sa_family != AF_INET) return NULL;
	b = (const unsigned char *)&((const struct sockaddr_in *)(const void *)sa)->sin_addr;
	return b[0] == 192 ? &acct_networks[0] : b[2] % 3 == 0 ? &acct_networks[1] : NULL;
}

static int acct_tracking(void *c) { (void)c; return 1; }
static time_t acct_wall(void *c) { (void)c; return acct_now; }
static uint64_t acct_mono(void *c) { (void)c; return (uint64_t)acct_now * 1000000000ULL; }

static int
acct_history(void *c, const char *cc, uint32_t as, int family, enum packet_outcome o,
    unsigned int v, unsigned int m)
{
	(void)c; (void)cc; (void)as; (void)family; (void)o; (void)v; (void)m;
	return 0;
}

static int acct_rollover(void *c) { (void)c; return 0; }
static void acct_poll(void *c, struct live_source *src) { (void)c; (void)src; }

static const struct accounting_hooks acct_hooks = {.country = acct_country,
    .asn_enabled = acct_asn_on, .asn = acct_asn, .tracking = acct_tracking,
    .wall = acct_wall, .monotonic_ns = acct_mono, .history = acct_history,
    .rollover = acct_rollover, .poll_client = acct_poll};
/* Each input starts afresh: accounting_reset keeps the run's packet
 * counters, as capture does between sessions. */
static struct accounting fuzz_acct;

static void
acct_packet(const struct sockaddr *sa, enum packet_outcome outcome,
    unsigned int version, unsigned int mode, unsigned int stratum)
{
	struct packet_parse r;
	enum packet_outcome result;
	memset(&r, 0, sizeof(r));
	r.outcome = outcome;
	r.recognized = 1;
	if (sa->sa_family == AF_INET)
		memcpy(&r.source.sin, sa, sizeof(r.source.sin));
	else
		memcpy(&r.source.sin6, sa, sizeof(r.source.sin6));
	r.version = version;
	r.mode = mode;
	r.stratum = stratum;
	accounting_begin_packet(&fuzz_acct, 0, (uint64_t)acct_now, (double)acct_now);
	result = accounting_apply(&fuzz_acct, &r);
	accounting_finish_packet(&fuzz_acct, result);
}

static void
acct_check(void)
{
	static const int always[] = {0, 1, 2, 3, 4, 6, 7};
	uint64_t gaps[8], extra[5], distinct = 0;
	struct source_cursor cursor = source_store_cursor(&fuzz_acct.live_source_store);
	struct live_source *src;
	size_t i;

	accounting_discrepancies(&fuzz_acct, gaps);
	for (i = 0; i < sizeof(always) / sizeof(always[0]); i++)
		if (gaps[always[i]] != 0) abort();
	accounting_phase4_discrepancies(&fuzz_acct, extra);
	if (extra[0] != 0 || extra[1] != 0 || extra[3] != 0 || extra[4] != 0) abort();
	if (fuzz_acct.seen != NULL && fuzz_acct.estimate == NULL && fuzz_acct.seen_failures == 0) {
		for (i = 0; i < NCOUNTRY; i++)
			distinct += fuzz_acct.live_country_stats[i].sources;
		if (distinct != seen_store_count(fuzz_acct.seen)) abort();
	}
	while ((src = source_census_next(&cursor)) != NULL)
		if (src->seen != NULL && src->seen->live != src) abort();
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct sockaddr_in in;
	struct sockaddr_in6 in6;
	size_t at = 0;
	unsigned int n, x, y, z;
	uint8_t op, arg;

	acct_now = 1760000000;
	acct_burst = 0;
	memset(&fuzz_acct, 0, sizeof(fuzz_acct));
	fuzz_acct.hooks = acct_hooks;
	fuzz_acct.mem_minute = (uint64_t)acct_now / 60;
	memset(&in, 0, sizeof(in));
	memset(&in6, 0, sizeof(in6));
	in.sin_family = AF_INET;
	in6.sin6_family = AF_INET6;
	while (at + 2 <= size) {
		op = data[at++];
		arg = data[at++];
		switch (op % 8) {
		case 0: case 1: case 2:
			/* A packet; mode, outcome and the address from op and
			 * arg, version and stratum from the byte after. As the
			 * parser gives them: data is mode 1 to 5, control 6. */
			z = at < size ? data[at++] : 0;
			x = arg;
			if (x & 0x80) {
				in6.sin6_addr.s6_addr[0] = 0x20;
				in6.sin6_addr.s6_addr[1] = 0x01;
				in6.sin6_addr.s6_addr[14] = (uint8_t)(x & 0x7f);
				in6.sin6_addr.s6_addr[15] = (uint8_t)z;
			} else if (((x >> 4) & 7) == 7) {
				in.sin_addr.s_addr = htonl(0xc0000200U | z);
			} else {
				in.sin_addr.s_addr = htonl(0x0a000000U |
				    ((x >> 4) & 7) << 16 | (x & 15) << 8 | (op >> 3));
			}
			if (op >> 6 == 3)
				acct_packet(x & 0x80 ? (struct sockaddr *)&in6 :
				    (struct sockaddr *)&in, PACKET_CONTROL,
				    1 + (z & 3), 6, 0);
			else
				acct_packet(x & 0x80 ? (struct sockaddr *)&in6 :
				    (struct sockaddr *)&in, PACKET_DATA,
				    1 + (z & 3), 1 + ((op >> 3) & 7) % 5,
				    (z >> 2) % 17);
			continue;
		case 3:
			/* A burst of new addresses, as a spoofed flood. */
			for (n = 0; n <= arg; n++) {
				y = acct_burst++ & 0x7fffff;
				in.sin_addr.s_addr = htonl(0x0a800000U | y);
				acct_packet((struct sockaddr *)&in, PACKET_DATA, 4, 3, 2);
			}
			break;
		case 4:
			acct_now += arg == 255 ? SEEN_WINDOW :
			    arg >= 128 ? (time_t)(arg - 127) * 3600 :
			    (time_t)(arg + 1) * 15;
			break;
		case 5:
			for (n = 0; n <= (arg & 63U); n++)
				accounting_service_sources(&fuzz_acct);
			break;
		case 6:
			accounting_set_source_budget(&fuzz_acct,
			    (uint64_t)arg * 8 * accounting_source_record_bytes());
			break;
		default:
			accounting_set_tracking(&fuzz_acct, arg & 1, acct_now);
			break;
		}
		acct_check();
	}
	acct_check();
	accounting_dispose_sources(&fuzz_acct);
	accounting_reset(&fuzz_acct);
	return 0;
}
#else
#error "define FUZZ_TARGET_PACKET, _ASN, _CHANNEL, _KINDS, _REGISTRY, _PEERINGDB, _VIEW, _CONF, _DBPROC, _CONTROL, _HISTORY, _MMDB or _ACCOUNTING"
#endif
