#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "../../packet_parse.h"
#include "../../asn_table.h"
#include "../../capture_record.h"
#include "compat.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if defined(FUZZ_TARGET_KINDS)
#include "../../cloud_table.h"
#elif defined(FUZZ_TARGET_REGISTRY)
#include "../../registry_table.h"
#elif defined(FUZZ_TARGET_PEERINGDB)
#include "../../peeringdb.h"
#elif defined(FUZZ_TARGET_VIEW)
#include "../../control_view.h"
#elif defined(FUZZ_TARGET_CONF)
#include "../../log.h"
#include "../../options.h"
#if defined(FUZZ_LIBFUZZER)
#include <sanitizer/lsan_interface.h>
#define FUZZ_LEAKS_IGNORED(x) do { __lsan_disable(); x; __lsan_enable(); } while (0)
#else
#define FUZZ_LEAKS_IGNORED(x) do { x; } while (0)
#endif
#elif defined(FUZZ_TARGET_DBPROC)
#include <sys/queue.h>
#include <imsg.h>
#include "../../db_job.h"
#elif defined(FUZZ_TARGET_CONTROL)
#include <sys/queue.h>
#include <sys/un.h>
#include <imsg.h>
#include <limits.h>
#include <poll.h>
#include "../../control.h"
#endif

/* libFuzzer entry points for the decoders of untrusted input. Built with
 * -fsanitize=fuzzer,address,undefined on Linux CI, and with driver.c (a
 * deterministic standalone driver) in the OpenBSD test suite. Select one
 * target per binary with -DFUZZ_TARGET_PACKET, _ASN, _CHANNEL, _KINDS,
 * _REGISTRY, _PEERINGDB, _VIEW, _CONF, _DBPROC or _CONTROL. On Linux,
 * _CONF needs parse.c from byacc, and _DBPROC and _CONTROL the copy of
 * OpenBSD's imsg in compat/. */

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
#else
#error "define FUZZ_TARGET_PACKET, _ASN, _CHANNEL, _KINDS, _REGISTRY, _PEERINGDB, _VIEW, _CONF, _DBPROC or _CONTROL"
#endif
