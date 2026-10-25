#include <assert.h>

/* Deterministic mutation fuzzing of the production packet, NTP header, ASN
 * database, and source-limit decoders. No capture device, MMDB file, network,
 * or database is used. Built with -fsanitize=undefined -fsanitize-trap=undefined
 * and run with guard-page malloc options; any UB or bounds fault traps. */
#define main ntpgeo_cli_main
#define MMDB_lookup_sockaddr fuzz_country_lookup
#define MMDB_get_value fuzz_country_value
#include "../ntpgeo.c"
#include "coordinator_fixture.h"
#undef MMDB_get_value
#undef MMDB_lookup_sockaddr
#undef main

#ifdef NDEBUG
#error "fuzz_parsers requires assertions"
#endif

static uint64_t state = UINT64_C(0x243f6a8885a308d3);

static uint64_t
next(void)
{
	state ^= state << 13; state ^= state >> 7; state ^= state << 17;
	return state;
}

MMDB_lookup_result_s
fuzz_country_lookup(const MMDB_s *database, const struct sockaddr *sa, int *error)
{
	MMDB_lookup_result_s result = {0};
	(void)database;
	assert(sa->sa_family == AF_INET || sa->sa_family == AF_INET6);
	*error = MMDB_SUCCESS;
	result.found_entry = (int)(next() & 1);
	return result;
}

int
fuzz_country_value(MMDB_entry_s *entry, MMDB_entry_data_s *data, ...)
{
	static const char *const codes[] = {"US", "GB", "D", "XYZ", ""};
	const char *code = codes[next() % 5];
	(void)entry;
	memset(data, 0, sizeof(*data));
	data->has_data = (int)(next() % 4 != 0);
	data->type = next() % 5 ? MMDB_DATA_TYPE_UTF8_STRING : MMDB_DATA_TYPE_UINT32;
	data->utf8_string = code;
	data->data_size = (uint32_t)strlen(code);
	return MMDB_SUCCESS;
}

static void
put16(u_char *p, size_t value)
{
	p[0] = (u_char)(value >> 8);
	p[1] = (u_char)value;
}

/* A structurally valid seed for one link type and family. */
static size_t
seed_frame(int dlt, int family, u_char *bytes, size_t capacity)
{
	size_t ip, header = family == AF_INET ? 20 : 40, payload = 48;
	uint16_t proto = family == AF_INET ? 0x0021 : 0x0057;
	memset(bytes, 0, capacity);
	if (dlt == DLT_PPP_ETHER) { ip = 8; bytes[0] = 0x11; put16(bytes + 6, proto); }
	else if (dlt == DLT_PPP) { ip = 2; put16(bytes, proto); }
	else if (dlt == DLT_LOOP) { uint32_t af = htonl((uint32_t)family); ip = 4; memcpy(bytes, &af, 4); }
	else { ip = 14; put16(bytes + 12, family == AF_INET ? ETHERTYPE_IP : ETHERTYPE_IPV6); }
	if (family == AF_INET) {
		bytes[ip] = 0x45;
		put16(bytes + ip + 2, header + 8 + payload);
		bytes[ip + 9] = IPPROTO_UDP;
		bytes[ip + 12] = 192; bytes[ip + 15] = (u_char)next();
	} else {
		bytes[ip] = 0x60;
		put16(bytes + ip + 4, 8 + payload);
		bytes[ip + 6] = IPPROTO_UDP;
		bytes[ip + 8] = 0x20; bytes[ip + 9] = 0x01; bytes[ip + 23] = (u_char)next();
	}
	size_t udp = ip + header;
	put16(bytes + udp, 49152); put16(bytes + udp + 2, 123); put16(bytes + udp + 4, 8 + payload);
	bytes[udp + 8] = (u_char)(0xc0 | (4 << 3) | 3); bytes[udp + 9] = 2;
	if (dlt == DLT_PPP_ETHER) put16(bytes + 4, header + 8 + payload + 2);
	return udp + 8 + payload;
}

static void
mutate(u_char *bytes, size_t *length, size_t capacity)
{
	static const u_char interesting[] = {0x00, 0x01, 0x05, 0x06, 0x11, 0x2b, 0x2c, 0x33,
	    0x3c, 0x45, 0x46, 0x4f, 0x60, 0x7b, 0x7f, 0x80, 0x86, 0xdd, 0xfe, 0xff};
	unsigned int rounds = 1 + (unsigned int)(next() % 8);
	for (unsigned int r = 0; r < rounds; r++) {
		size_t at = *length ? (size_t)(next() % *length) : 0;
		switch (next() % 7) {
		case 0: if (*length) bytes[at] ^= (u_char)(1U << (next() % 8)); break;
		case 1: if (*length) bytes[at] = interesting[next() % sizeof(interesting)]; break;
		case 2: if (*length) bytes[at] = (u_char)next(); break;
		case 3: *length = *length ? (size_t)(next() % (*length + 1)) : 0; break;
		case 4: if (*length < capacity) { size_t grow = 1 + (size_t)(next() % 64);
			if (grow > capacity - *length) grow = capacity - *length;
			for (size_t i = 0; i < grow; i++) bytes[*length + i] = (u_char)next();
			*length += grow; } break;
		case 5: if (*length >= 2) put16(bytes + (at & ~(size_t)1) % (*length - 1), (size_t)(next() & 0xffff)); break;
		default: if (*length > 1) { size_t n = (size_t)(next() % (*length - at)); memmove(bytes + at, bytes + at + n, *length - at - n); } break;
		}
	}
}

static uint64_t
outcome_total(void)
{
	return packets_parse_rejected + packets_ignored + ntp_data + ntp_control +
	    ntp_private + ntp_invalid + ntp_truncated + parse_capture_truncated;
}

static void
assert_reconciled(void)
{
	uint64_t gaps[8], extra[5];
	accounting_discrepancies(gaps);
	phase4_discrepancies(extra);
	for (int i = 0; i < 13; i++) if (i < 8 ? gaps[i] != 0 : extra[i - 8] != 0) {
		fprintf(stderr, "reconciliation gap %s%d=%llu seen=%llu ntp=%llu data=%llu accounted=%llu failed=%llu\n",
		    i < 8 ? "accounting" : "phase4", i < 8 ? i : i - 8, (unsigned long long)(i < 8 ? gaps[i] : extra[i - 8]),
		    (unsigned long long)packets_seen, (unsigned long long)packets_ntp, (unsigned long long)ntp_data,
		    (unsigned long long)packets_accounted, (unsigned long long)packets_accounting_failed);
		abort();
	}
	assert(ntp_requests <= ntp_data && ntp_requests == ntp_modes[3]);
}

static void
fuzz_packets(unsigned long iterations)
{
	static const int dlts[] = {DLT_PPP_ETHER, DLT_PPP, DLT_LOOP, DLT_EN10MB};
	static u_char bytes[2048];
	for (unsigned long i = 0; i < iterations; i++) {
		int dlt = dlts[next() % 4], family = next() % 2 ? AF_INET : AF_INET6;
		size_t length = seed_frame(dlt, family, bytes, sizeof(bytes));
		struct pcap_pkthdr h = {0};
		mutate(bytes, &length, sizeof(bytes));
		capture_io.handle = pcap_open_dead(dlt, 2048);
		assert(capture_io.handle != NULL);
		capture_io.dlt = dlt;
		h.caplen = (bpf_u_int32)length;
		h.len = (bpf_u_int32)(next() % 8 ? length : length + next() % 4096);
		if (next() % 16 == 0 && h.len > 0) h.len--; /* invalid declared wire length */
		h.ts.tv_sec = (bpf_u_int32)(1760000000 + i / 1000);
		h.ts.tv_usec = (bpf_u_int32)(i % 1000000);
		uint64_t seen = packets_seen, outcomes = outcome_total();
		packet_cb(NULL, &h, bytes);
		/* Every packet is counted once and receives exactly one outcome. */
		assert(packets_seen == seen + 1 && outcome_total() == outcomes + 1);
		pcap_close(capture_io.handle);
		capture_io.handle = NULL;
		if (i % 4096 == 0) assert_reconciled();
	}
	assert_reconciled();
}

static void
random_field(char *out, size_t size)
{
	static const char *const pieces[] = {"1.2.3.4", "255.255.255.255", "0.0.0.0", "::", "::1",
	    "2001:db8::", "2001:db8::ffff", "fe80::1%em0", "1.2.3", "64512", "0", "4294967295",
	    "4294967296", "-1", "US", "us", "None", "X", "Example Org", "", "\t", " "};
	size_t used = 0;
	unsigned int parts = 1 + (unsigned int)(next() % 3);
	out[0] = '\0';
	for (unsigned int p = 0; p < parts && used < size - 1; p++) {
		if (next() % 6 == 0) {
			size_t n = 1 + (size_t)(next() % (next() % 8 == 0 ? 300 : 12));
			for (size_t i = 0; i < n && used < size - 1; i++) out[used++] = (char)(32 + next() % 95);
			out[used] = '\0';
		} else used = strlcat(out, pieces[next() % (sizeof(pieces) / sizeof(pieces[0]))], size);
		if (used >= size) used = size - 1;
	}
}

static void
fuzz_asn(unsigned long iterations, const char *directory)
{
	char path[PATH_MAX], field[512];
	int saved = dup(STDERR_FILENO), null = open("/dev/null", O_WRONLY);
	assert(saved >= 0 && null >= 0);
	assert(snprintf(path, sizeof(path), "%s/asn.tsv", directory) > 0);
	for (unsigned long i = 0; i < iterations; i++) {
		FILE *f = fopen(path, "w");
		assert(f != NULL);
		unsigned int lines = (unsigned int)(next() % 24);
		for (unsigned int l = 0; l < lines; l++) {
			unsigned int fields = 3 + (unsigned int)(next() % 5);
			for (unsigned int k = 0; k < fields; k++) {
				random_field(field, sizeof(field));
				fputs(field, f);
				if (k + 1 < fields) fputc(next() % 16 ? '\t' : ' ', f);
			}
			if (next() % 32 == 0) for (int n = 0; n < 5000; n++) fputc('a', f); /* overlong row */
			if (next() % 16) fputc(next() % 8 ? '\n' : '\r', f);
			if (next() % 8 == 0) fputs("\n", f);
		}
		assert(fclose(f) == 0);
		strlcpy(asn_mode, path, sizeof(asn_mode));
		assert(dup2(null, STDERR_FILENO) >= 0);
		int rc = asn_load();
		assert(dup2(saved, STDERR_FILENO) >= 0);
		assert(rc == 0 || rc == -1);
		for (size_t r = 0; r < asn_range_count; r++) {
			const struct asn_range *range = &asn_ranges[r];
			size_t width = range->family == AF_INET ? 4 : 16;
			assert(range->family == AF_INET || range->family == AF_INET6);
			assert(memcmp(range->start, range->end, width) <= 0);
			assert(memchr(range->org, '\0', sizeof(range->org)) != NULL);
			assert(memchr(range->country, '\0', sizeof(range->country)) != NULL);
			if (r) assert(asn_range_cmp(&asn_ranges[r - 1], range) <= 0);
		}
		for (int q = 0; q < 8; q++) {
			struct sockaddr_storage ss = {0};
			if (next() % 2) {
				struct sockaddr_in *in = (struct sockaddr_in *)&ss;
				in->sin_family = AF_INET; in->sin_addr.s_addr = (in_addr_t)next();
			} else {
				struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&ss;
				in6->sin6_family = AF_INET6;
				for (int b = 0; b < 16; b++) in6->sin6_addr.s6_addr[b] = (uint8_t)next();
			}
			const struct asn_range *hit = asn_lookup((struct sockaddr *)&ss);
			assert(hit == NULL || (hit >= asn_ranges && hit < asn_ranges + asn_range_count));
		}
	}
	asn_clear();
	strlcpy(asn_mode, "off", sizeof(asn_mode));
	assert(unlink(path) == 0);
	close(null); close(saved);
}

static void
fuzz_source_limit(unsigned long iterations)
{
	char text[64];
	for (unsigned long i = 0; i < iterations; i++) {
		size_t limit = 12345, n = (size_t)(next() % (sizeof(text) - 1));
		static const char alphabet[] = "0123456789 +-xX\t";
		for (size_t c = 0; c < n; c++) text[c] = alphabet[next() % (sizeof(alphabet) - 1)];
		text[n] = '\0';
		int rc = source_capacity_parse(text, &limit);
		assert(rc == 0 || rc == -1);
		if (rc == -1) assert(limit == 12345);
	}
}

int
main(int argc, char **argv)
{
	unsigned long iterations = argc > 1 ? strtoul(argv[1], NULL, 10) : 200000;
	if (argc > 2) state = strtoull(argv[2], NULL, 0) | 1;
	uint64_t seed = state;
	char directory[] = "/tmp/ntpgeo-fuzz.XXXXXXXX";
	if (iterations == 0 || iterations > 100000000) return 2;
	assert(mkdtemp(directory) != NULL);
	strlcpy(asn_mode, "off", sizeof(asn_mode));
	mem_minute = now_minute();
	capture_start_ns = monotonic_ns();
	fuzz_packets(iterations);
	fuzz_asn(iterations / 100 + 1, directory);
	fuzz_source_limit(iterations / 10 + 1);
	assert(rmdir(directory) == 0);
	printf("parser fuzz passed: packets=%lu asn_files=%lu source_limits=%lu seen=%llu data=%llu invalid=%llu truncated=%llu reject=%llu seed=0x%llx\n",
	    iterations, iterations / 100 + 1, iterations / 10 + 1,
	    (unsigned long long)packets_seen, (unsigned long long)ntp_data,
	    (unsigned long long)ntp_invalid, (unsigned long long)ntp_truncated,
	    (unsigned long long)packets_parse_rejected, (unsigned long long)seed);
	return 0;
}
