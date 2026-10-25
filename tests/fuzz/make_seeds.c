#include "../../packet_parse.h"
#include "../../capture_channel.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Writes seed corpora for the fuzz targets into DIR/{packet,asn,channel}.
 * Generated, not committed: the same seeds on OpenBSD and Linux CI. */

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

	/* Channel messages: HELLO, two records, STATS, END and ERROR. */
	struct capture_message_header h = {CAPTURE_MSG_HELLO, CAPTURE_CHANNEL_VERSION, 0};
	struct capture_hello hello = {1, 100, 1 << 20, 1};
	memcpy(b, &h, sizeof(h)); memcpy(b + sizeof(h), &hello, sizeof(hello));
	write_file(dir, "channel", "hello", b, sizeof(h) + sizeof(hello));
	struct capture_record records[2];
	for (int i = 0; i < 2; i++) {
		struct packet_parse r;
		unsigned char f[600];
		size_t n = frame(f, 0, i, i ? 0xe4 : 0xe3, 48);
		(void)packet_parse(1, f + 1, n - 1, n - 1, &r);
		capture_record_from_parse(&records[i], &r, 1700000000, 1, 1700000000000001LL, (uint32_t)(n - 1), (uint32_t)(n - 1));
	}
	h = (struct capture_message_header){CAPTURE_MSG_RECORDS, CAPTURE_CHANNEL_VERSION, 2};
	memcpy(b, &h, sizeof(h)); memcpy(b + sizeof(h), records, sizeof(records));
	write_file(dir, "channel", "records", b, sizeof(h) + sizeof(records));
	struct capture_stats_message stats = {100, 2, 0, 1};
	h = (struct capture_message_header){CAPTURE_MSG_STATS, CAPTURE_CHANNEL_VERSION, 0};
	memcpy(b, &h, sizeof(h)); memcpy(b + sizeof(h), &stats, sizeof(stats));
	write_file(dir, "channel", "stats", b, sizeof(h) + sizeof(stats));
	h = (struct capture_message_header){CAPTURE_MSG_END, CAPTURE_CHANNEL_VERSION, 0};
	write_file(dir, "channel", "end", &h, sizeof(h));
	h = (struct capture_message_header){CAPTURE_MSG_ERROR, CAPTURE_CHANNEL_VERSION, 0};
	memcpy(b, &h, sizeof(h)); memcpy(b + sizeof(h), "pcap failed", 12);
	write_file(dir, "channel", "error", b, sizeof(h) + 12);
	printf("fuzz seeds written to %s\n", dir);
	return 0;
}
