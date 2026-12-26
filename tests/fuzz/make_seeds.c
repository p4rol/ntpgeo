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
#include "../../src/packet_parse.h"
#include "../../src/capture_record.h"
#include "mmdb_write.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__OpenBSD__) || defined(FUZZ_SEEDS_IMSG)
#include <sys/queue.h>
#include <sys/socket.h>
#include <imsg.h>
#include <time.h>
#include <unistd.h>
#include "../../src/control.h"
#include "../../src/control_view.h"
#include "../../src/db_proc.h"
#include "compat.h"
#endif

/* Writes seed corpora for the fuzz targets into DIR/<target>. Generated,
 * not committed: the same seeds on OpenBSD and Linux CI. The view, writer
 * and control seeds need imsg: OpenBSD's own, or on Linux the copy in
 * compat/ (-DFUZZ_SEEDS_IMSG -I tests/fuzz/compat). */

static void
write_file(const char *dir, const char *sub, const char *name, const void *data, size_t size)
{
	char path[1024];
	FILE *f;
	(void)snprintf(path, sizeof(path), "%s/%s", dir, sub);
	(void)mkdir(path, 0755);
	(void)snprintf(path, sizeof(path), "%s/%s/%s", dir, sub, name);
	f = fopen(path, "wb");
	if (f == NULL || fwrite(data, 1, size, f) != size || fclose(f) != 0) { perror(path); exit(1); }
}

static void
put16(unsigned char *p, unsigned int v)
{
	p[0] = (unsigned char)(v >> 8);
	p[1] = (unsigned char)v;
}

/* Link header of `link` bytes, then IPv4/IPv6 + UDP 123 + NTP. */
static size_t
frame(unsigned char *b, unsigned int dlt_byte, int v6, unsigned int first, unsigned int ntp_length)
{
	size_t ip, header = v6 ? 40 : 20, udp;
	memset(b, 0, 600);
	b[0] = (unsigned char)dlt_byte;
	unsigned char *p = b + 1;
	if (dlt_byte == 0) { ip = 14; put16(p + 12, v6 ? 0x86dd : 0x0800); }
	else if (dlt_byte == 1) { ip = 2; put16(p, v6 ? 0x0057 : 0x0021); }
	else if (dlt_byte == 2) { ip = 4; p[3] = v6 ? 24 : 2; }
	else { ip = 8; p[0] = 0x11; put16(p + 4, (unsigned int)(header + 8 + ntp_length + 2)); put16(p + 6, v6 ? 0x0057 : 0x0021); }
	if (v6) { p[ip] = 0x60; put16(p + ip + 4, 8 + ntp_length); p[ip + 6] = 17; p[ip + 8] = 0x20; p[ip + 9] = 1; }
	else { p[ip] = 0x45; put16(p + ip + 2, (unsigned int)(header + 8 + ntp_length)); p[ip + 9] = 17; p[ip + 12] = 192; p[ip + 15] = 1; }
	udp = ip + header;
	put16(p + udp, 40000); put16(p + udp + 2, 123); put16(p + udp + 4, 8 + ntp_length);
	p[udp + 8] = (unsigned char)first; p[udp + 9] = 2;
	return 1 + udp + 8 + ntp_length;
}

static void
write_text(const char *dir, const char *sub, const char *name, const char *text)
{
	write_file(dir, sub, name, text, strlen(text));
}

/* The text formats: each file's shapes, small enough to mutate well. */
static void
text_seeds(const char *dir)
{
	write_text(dir, "kinds", "kinds.tsv",
	    "# ntpgeo-kinds 1\n# fetched 2026-10-31T05:41:00Z providers 15 changed 0.4%\n"
	    "3.0.0.0/8\taws\tus-east-1\n3.5.140.0/22\taws\tap-northeast-2\n"
	    "3.5.140.128/25\toracle\teu-frankfurt-1\n104.16.0.0/13\tcloudflare\t-\n"
	    "2600:1f00::/24\taws\tus-east-1\n2600:1f18:4000::/36\tgoogle\tus-east4\n"
	    "185.220.101.1/32\ttor\t-\n9.161.65.0/24\tstarlink\tHope Bay, CA\n");
	write_text(dir, "kinds", "old-header.tsv",
	    "# ntpgeo-clouds 1\n0.0.0.0/0\tlinode\tAmsterdam, NL\n::/0\trelay\tLondon, GB\n");
	write_text(dir, "registry", "registry.tsv",
	    "# ntpgeo-registry 1\n# fetched 2026-10-31T06:13:00Z ranges 5 registries 5\n"
	    "1.0.0.0\t1.0.0.255\tAU\n5.0.0.0\t5.0.2.255\tNL\n6.0.0.0\t6.0.0.255\tEU\n"
	    "2001:db8::\t2001:db8:ffff:ffff:ffff:ffff:ffff:ffff\tDE\n"
	    "255.255.255.0\t255.255.255.255\tUS\n");
	write_text(dir, "peeringdb", "v1.tsv",
	    "# ntpgeo-peeringdb 1\n# fetched 2026-10-27T04:17:00Z networks 3\n"
	    "64496\tBluenet\tB.Simple\tCable/DSL/ISP\tGlobal\t11\n"
	    "64497\tSigma Fibre Link\t\t\tNot Disclosed\t12\n"
	    "64498\tZeta EX\t\tCable/DSL/ISP\tMiddle East\t2001\n");
	write_text(dir, "peeringdb", "v2.tsv",
	    "# ntpgeo-peeringdb 2\n# fetched 2026-10-31T04:17:00Z networks 3 changed 0.1%\n"
	    "15169\tGoogle LLC\t\tContent\tGlobal\t433\t574\tGoogle LLC\n"
	    "36040\tYouTube\t\tContent\tGlobal\t900\t574\tGoogle LLC\n"
	    "64500\tAlone\t\tNSP\tGlobal\t901\t\t\n");
	write_text(dir, "conf", "ntpgeo.conf",
	    "# ntpgeo.conf\ncapture on em0\ncapture buffer 16M\n"
	    "capture database \"/var/db/ntpgeo/ntpgeo.db\"\ncapture retention 30 days\n"
	    "country database \"/var/db/c.mmdb\"\nnetwork database off\n"
	    "network names off\naddress tracking yes\naddress max-memory 2G\n"
	    "kind database \"/var/db/k.tsv\"\nregistry database off\n");
}

#if defined(__OpenBSD__) || defined(FUZZ_SEEDS_IMSG)
/*
 * What ntpgeoctl writes to the control socket, framed by imsg itself: each
 * request alone, and all of them in one stream.
 */
static void
control_seeds(const char *dir)
{
	static const struct { uint32_t type; uint64_t value; int set; const char *name; } requests[] = {
		{CONTROL_SHOW_STATUS, 0, 0, "status"}, {CONTROL_SHOW_MEMORY, 0, 0, "memory"},
		{CONTROL_TRACKING, 1, 1, "tracking"}, {CONTROL_MEMORY, 64ULL << 20, 1, "budget"},
		{CONTROL_VIEW, 0, 0, "view"},
	};
	static unsigned char raw[8192];
	struct imsgbuf out;
	struct control_set set;
	size_t i, all = sizeof(requests) / sizeof(requests[0]);
	ssize_t n;
	int sv[2];

	for (i = 0; i <= all; i++) {
		size_t j, from = i < all ? i : 0, to = i < all ? i + 1 : all;

		if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == -1 || imsgbuf_init(&out, sv[0]) == -1) {
			perror("socketpair");
			exit(1);
		}
		for (j = from; j < to; j++) {
			set.value = requests[j].value;
			if (imsg_compose(&out, requests[j].type, 0, 0, -1, requests[j].set ? &set : NULL,
			    requests[j].set ? sizeof(set) : 0) == -1) {
				perror("imsg_compose");
				exit(1);
			}
		}
		if (imsgbuf_flush(&out) == -1 || (n = read(sv[1], raw, sizeof(raw))) <= 0) {
			perror("control seed");
			exit(1);
		}
		write_file(dir, "control", i < all ? requests[i].name : "all", raw, (size_t)n);
		imsgbuf_clear(&out);
		close(sv[0]);
		close(sv[1]);
	}
}

/* A view with two declared kinds and the snapshot's arrays for them. */
static void
view_kinds_seed(const char *dir, const struct live_view_sample *sample,
    const struct ui_health_view *health,
    const struct control_view_settings *settings)
{
	static struct analysis_result snapshot;
	static struct cloud_stats clouds[3];
	static uint64_t nondata[3];
	static struct cloud_country_stats countries[3][NCOUNTRY];
	static struct cloud_region_row regions[1];
	struct cloud_table kinds;
	void *buffer;
	size_t length;

	memset(&kinds, 0, sizeof(kinds));
	if (cloud_table_declare(&kinds, "aws", "AWS", "cloud", "", 1) == -1 ||
	    cloud_table_declare(&kinds, "drop", "Spamhaus DROP", "abuse",
		"DROP list (c) Spamhaus", 1) == -1)
		return;
	clouds[1].packets = 3;
	regions[0].provider = 1;
	strlcpy(regions[0].name, "eu-west-1", sizeof(regions[0].name));
	snapshot.cloud_kinds = 3;
	snapshot.clouds = clouds;
	snapshot.cloud_nondata = nondata;
	snapshot.cloud_countries = countries;
	snapshot.cloud_regions = regions;
	snapshot.cloud_region_rows = 1;
	if (control_view_encode(NTPGEO_FUZZ_VERSION, sample, health, &snapshot,
	    settings, &kinds, &buffer, &length) == 0) {
		write_file(dir, "view", "kinds", buffer, length);
		free(buffer);
	}
	cloud_table_clear(&kinds);
}

/* An encoded view, and a writer job framed as the DBPROC target reads it. */
static void
binary_seeds(const char *dir)
{
	static struct analysis_result snapshot;
	static struct live_asn asns[2];
	static struct live_source sources[2];
	static struct db_proc_job job;
	static unsigned char stream[2 + sizeof(struct db_proc_job)];
	struct live_view_sample sample;
	struct ui_health_view health;
	struct control_view_settings settings = {0, 1U << 30, 4ULL << 30};
	void *buffer;
	size_t length;

	memset(&sample, 0, sizeof(sample));
	memset(&health, 0, sizeof(health));
	health.health = "OK";
	health.registry = "loaded";
	asns[0].asn = 100;
	asns[1].asn = 200;
	sources[0].asn = 100;
	snapshot.asns = asns;
	snapshot.asn_count = 2;
	snapshot.sources = sources;
	snapshot.source_count = 2;
	if (control_view_encode(NTPGEO_FUZZ_VERSION, &sample, &health,
	    &snapshot, &settings, NULL, &buffer, &length) == 0) {
		write_file(dir, "view", "view", buffer, length);
		free(buffer);
	}
	view_kinds_seed(dir, &sample, &health, &settings);
	job.job.minute = 1800000000 / 60;
	strlcpy(job.job.countries[0].code, "US", sizeof(job.job.countries[0].code));
	stream[0] = 0; /* DB_PROC_JOB, no rows */
	stream[1] = 0;
	memcpy(stream + 2, &job, sizeof(job));
	write_file(dir, "dbproc", "job", stream, sizeof(stream));
	control_seeds(dir);
}
#endif

/* History databases (the history target's format): a schema byte, the 16
 * query settings, then plausible rows, eight in every table. Each schema
 * capture has written, an empty file and a cut-down legacy one. The rows
 * fill eight consecutive minutes: a 5-minute window of them is complete. */
static void
history_seeds(const char *dir)
{
	static const struct {
		unsigned char schema, country, asn, family, window, stop;
		const char *name;
	} seeds[] = {
		{0x25, 0, 0, 0, 2, 0, "schema5"}, {0x25, 1, 2, 1, 2, 0, "schema5-filtered"},
		{0x25, 0, 0, 2, 2, 3, "schema5-stopped"}, {0x25, 0, 0, 0, 0, 0, "schema5-5m"},
		{0x21, 0, 0, 0, 2, 0, "schema4"},
		{0x0a, 0, 0, 0, 2, 0, "schema2"}, {0x1a, 0, 0, 0, 2, 0, "schema3"},
		{0x2d, 0, 0, 0, 2, 0, "moving"}, {0x40, 0, 0, 0, 2, 3, "legacy"},
		{0x81, 0, 0, 0, 2, 0, "legacy-cut"}, {0x00, 0, 0, 0, 2, 0, "empty"},
	};
	unsigned char b[17 + 16 * 8 * 2];
	size_t i, used;
	unsigned int t, v;

	for (i = 0; i < sizeof(seeds) / sizeof(seeds[0]); i++) {
		memset(b, 0, sizeof(b));
		b[0] = seeds[i].schema;
		b[1 + 2] = 5;                     /* 72 hours */
		b[1 + 3] = seeds[i].window;       /* 2: 6 hours, 0: 5 minutes */
		b[1 + 4] = seeds[i].country;
		b[1 + 7] = seeds[i].asn;
		b[1 + 8] = seeds[i].family;
		b[1 + 11] = 179;                  /* the address rows' window */
		b[1 + 12] = seeds[i].stop;
		b[1 + 13] = seeds[i].stop;
		b[1 + 14] = seeds[i].stop ? 1 : 63; /* room for 2 rows, or 64 */
		used = 17;
		for (t = 0; t < 16; t++)
			for (v = 0; v < 8; v++) {
				b[used++] = (unsigned char)(0x80 | t);
				b[used++] = (unsigned char)v;
			}
		write_file(dir, "history", seeds[i].name, b, used);
	}
}

/* Country databases (the mmdb target's format): 32 bytes of addresses to
 * look up (192.0.2.1 at 0, 198.51.100.1 at 8, 2001:db8::1 at 16), then a
 * whole .mmdb file. tests/test_mmdb_seeds.c knows what each answers. */
static void
mmdb_seed(const char *dir, const char *name, const struct mmdb_write *w)
{
	static const unsigned char addresses[32] = {192, 0, 2, 1, 0, 0, 0, 0, 198, 51, 100, 1, 0, 0, 0, 0,
	    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
	static unsigned char b[32 + 16384];
	size_t n;

	memcpy(b, addresses, sizeof(addresses));
	n = mmdb_write_file(w, b + 32, sizeof(b) - 32);
	write_file(dir, "mmdb", name, b, 32 + n);
}

static void
mmdb_countries(struct mmdb_write *w)
{
	static const unsigned char doc[16] = {0x20, 0x01, 0x0d, 0xb8};
	size_t gb = mmdb_write_country(w, "GB"), de = mmdb_write_country(w, "de"),
	    gbr = mmdb_write_country(w, "GBR");

	mmdb_write_insert4(w, 0xc0000200, 24, gb);      /* 192.0.2.0/24: GB */
	mmdb_write_insert4(w, 0xc6336400, 24, de);      /* 198.51.100.0/24: de, read as DE */
	mmdb_write_insert4(w, 0xcb007100, 24, gbr);     /* 203.0.113.0/24: three letters, ?? */
	if (w->ip_version == 6) mmdb_write_insert(w, doc, 32, mmdb_write_country(w, "FR"));
}

static void
mmdb_seeds(const char *dir)
{
	static struct mmdb_write w;
	size_t at, key, inner;

	mmdb_write_init(&w, 4, 24);
	mmdb_countries(&w);
	mmdb_seed(dir, "v4-24", &w);
	mmdb_write_init(&w, 6, 28);
	mmdb_countries(&w);
	mmdb_seed(dir, "v6-28", &w);
	mmdb_write_init(&w, 6, 32);
	mmdb_countries(&w);
	mmdb_seed(dir, "v6-32", &w);

	/* Codes of the wrong type, or missing: all unknown. */
	mmdb_write_init(&w, 4, 24);
	at = w.data_size;
	mmdb_write_map(w.data, &w.data_size, 1);
	mmdb_write_string(w.data, &w.data_size, "country");
	mmdb_write_map(w.data, &w.data_size, 1);
	mmdb_write_string(w.data, &w.data_size, "iso_code");
	mmdb_write_uint(w.data, &w.data_size, 5, 0x4742);
	mmdb_write_insert4(&w, 0xc0000200, 24, at);
	at = w.data_size;
	mmdb_write_map(w.data, &w.data_size, 1);
	mmdb_write_string(w.data, &w.data_size, "country");
	mmdb_write_map(w.data, &w.data_size, 1);
	mmdb_write_string(w.data, &w.data_size, "iso_code");
	mmdb_write_map(w.data, &w.data_size, 1);
	mmdb_write_string(w.data, &w.data_size, "en");
	mmdb_write_string(w.data, &w.data_size, "GB");
	mmdb_write_insert4(&w, 0xc6336400, 24, at);
	at = w.data_size;
	mmdb_write_map(w.data, &w.data_size, 1);
	mmdb_write_string(w.data, &w.data_size, "country");
	mmdb_write_map(w.data, &w.data_size, 1);
	mmdb_write_string(w.data, &w.data_size, "names");
	mmdb_write_string(w.data, &w.data_size, "United Kingdom");
	mmdb_write_insert4(&w, 0xcb007100, 24, at);
	at = w.data_size;
	mmdb_write_map(w.data, &w.data_size, 1);
	mmdb_write_string(w.data, &w.data_size, "country");
	mmdb_write_string(w.data, &w.data_size, "GB");
	mmdb_write_insert4(&w, 0xe9fc0000, 24, at);     /* 233.252.0.0/24 */
	at = w.data_size;
	mmdb_write_map(w.data, &w.data_size, 1);
	mmdb_write_string(w.data, &w.data_size, "country");
	mmdb_write_map(w.data, &w.data_size, 1);
	mmdb_write_string(w.data, &w.data_size, "iso_code");
	mmdb_write_bytes(w.data, &w.data_size, "GB", 2);
	mmdb_write_insert4(&w, 0xc0586300, 24, at);     /* 192.88.99.0/24: bytes that spell GB */
	mmdb_seed(dir, "types", &w);

	/* A second network sharing the first's key and country by pointer. */
	mmdb_write_init(&w, 4, 24);
	at = mmdb_write_country(&w, "GB");
	key = at + 1;
	inner = key + 1 + strlen("country");
	mmdb_write_insert4(&w, 0xc0000200, 24, at);
	at = w.data_size;
	mmdb_write_map(w.data, &w.data_size, 1);
	mmdb_write_pointer(w.data, &w.data_size, key);
	mmdb_write_pointer(w.data, &w.data_size, inner);
	mmdb_write_insert4(&w, 0xc6336400, 24, at);
	mmdb_seed(dir, "pointers", &w);

	/* Data that is a pointer to itself. */
	mmdb_write_init(&w, 4, 24);
	mmdb_write_pointer(w.data, &w.data_size, 0);
	mmdb_write_insert4(&w, 0xc0000200, 24, 0);
	mmdb_seed(dir, "self-pointer", &w);
}

/*
 * Runs of live accounting, as the accounting target reads them: an
 * operation byte (its value modulo 8) and an argument, a packet with one
 * byte more. 3 is a burst of argument + 1 new addresses, 4 the clock (255
 * a day), 5 service passes, 6 a budget, 7 tracking.
 */
static void
accounting_seeds(const char *dir)
{
	/* 768 records, three quarters of the first index; a day later a new
	 * address grows it while every record is due. */
	static const unsigned char growth[] = {3, 255, 3, 255, 3, 255, 4, 255,
	    0, 0x10, 0x0e, 5, 63, 5, 63, 5, 63, 5, 63};
	/* A budget of 8 addresses, a flood, minutes passing, catch-up. */
	static const unsigned char budget[] = {6, 1, 3, 40, 4, 10, 0x18, 0x21,
	    0x0e, 3, 40, 5, 10, 4, 200, 5, 63};
	/* Tracking off with addresses kept, then on again. */
	static const unsigned char tracking[] = {0x18, 0x01, 0x0e, 0x18, 0x72,
	    0x0e, 0x18, 0x85, 0x0e, 7, 0, 0x18, 0x01, 0x0e, 5, 20, 7, 1, 0x18,
	    0x01, 0x0e, 4, 255, 5, 63};
	/* Every packet kind: client, server, control, IPv6, the US block. */
	static const unsigned char packets[] = {0x18, 0x00, 0x0e, 0x20, 0x01,
	    0x0d, 0xc0, 0x02, 0x00, 0x18, 0x81, 0x07, 0x18, 0x70, 0x22, 0x08,
	    0x33, 0x45, 4, 130, 0x18, 0x00, 0x0e, 5, 1};

	write_file(dir, "accounting", "growth", growth, sizeof(growth));
	write_file(dir, "accounting", "budget", budget, sizeof(budget));
	write_file(dir, "accounting", "tracking", tracking, sizeof(tracking));
	write_file(dir, "accounting", "packets", packets, sizeof(packets));
}

int
main(int argc, char **argv)
{
	static unsigned char b[4096];
	static const struct { unsigned int dlt, v6, first, length; const char *name; } frames[] = {
		{0, 0, 0xe3, 48, "ether-v4-client"}, {0, 1, 0xe4, 48, "ether-v6-server"},
		{1, 0, 0xe3, 48, "ppp-v4-client"}, {2, 1, 0xe3, 48, "loop-v6-client"},
		{4, 0, 0xe3, 48, "pppoe-v4-client"}, {0, 0, 0xe6, 12, "ether-control"},
		{0, 0, 0xe7, 8, "ether-private"}, {0, 0, 0xc3, 48, "ether-invalid-version"},
	};
	static const char asn[] =
	    "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n"
	    "1.0.4.0\t1.0.7.255\t38803\tAU\tGTELECOM-AUSTRALIA\n"
	    "2001:db8::\t2001:db8::ffff\t64500\tZZ\tDocumentation\n"
	    "198.51.100.0\t198.51.100.255\t0\tNone\tNot routed\n";
	const char *dir = argc > 1 ? argv[1] : "corpus";
	(void)mkdir(dir, 0755);
	for (size_t i = 0; i < sizeof(frames) / sizeof(frames[0]); i++)
		write_file(dir, "packet", frames[i].name, b, frame(b, frames[i].dlt, (int)frames[i].v6, frames[i].first, frames[i].length));
	write_file(dir, "asn", "ip2asn.tsv", asn, sizeof(asn) - 1);

	/* Channel messages, as a 32-bit imsg type and the body: HELLO, two
	 * records, STATS, END and ERROR. */
	uint32_t type = CAPTURE_MSG_HELLO;
	struct capture_hello hello = {1, 100, 1 << 20, 1};
	memcpy(b, &type, sizeof(type)); memcpy(b + sizeof(type), &hello, sizeof(hello));
	write_file(dir, "channel", "hello", b, sizeof(type) + sizeof(hello));
	struct capture_record records[2];
	for (int i = 0; i < 2; i++) {
		struct packet_parse r;
		unsigned char f[600];
		size_t n = frame(f, 0, i, i ? 0xe4 : 0xe3, 48);
		(void)packet_parse(1, f + 1, n - 1, n - 1, &r);
		capture_record_from_parse(&records[i], &r, 1700000000, 1, 1700000000000001LL, (uint32_t)(n - 1), (uint32_t)(n - 1));
	}
	type = CAPTURE_MSG_RECORDS;
	memcpy(b, &type, sizeof(type)); memcpy(b + sizeof(type), records, sizeof(records));
	write_file(dir, "channel", "records", b, sizeof(type) + sizeof(records));
	struct capture_stats_message stats = {100, 2, 0, 1};
	type = CAPTURE_MSG_STATS;
	memcpy(b, &type, sizeof(type)); memcpy(b + sizeof(type), &stats, sizeof(stats));
	write_file(dir, "channel", "stats", b, sizeof(type) + sizeof(stats));
	type = CAPTURE_MSG_END;
	write_file(dir, "channel", "end", &type, sizeof(type));
	type = CAPTURE_MSG_ERROR;
	memcpy(b, &type, sizeof(type)); memcpy(b + sizeof(type), "pcap failed", 12);
	write_file(dir, "channel", "error", b, sizeof(type) + 12);
	text_seeds(dir);
	history_seeds(dir);
	mmdb_seeds(dir);
	accounting_seeds(dir);
#if defined(__OpenBSD__) || defined(FUZZ_SEEDS_IMSG)
	binary_seeds(dir);
#endif
	printf("fuzz seeds written to %s\n", dir);
	return 0;
}
