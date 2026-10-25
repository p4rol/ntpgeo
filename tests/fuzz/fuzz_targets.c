#include "../../packet_parse.h"
#include "../../asn_table.h"
#include "../../capture_channel.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* libFuzzer entry points for the three untrusted-input decoders. Built with
 * -fsanitize=fuzzer,address,undefined on Linux CI, and with driver.c (a
 * deterministic standalone driver) in the OpenBSD test suite. Select one
 * target per binary with -DFUZZ_TARGET_PACKET, _ASN or _CHANNEL. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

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
 * process: validation must never accept a record that breaks an invariant
 * the parent relies on when indexing its tables. */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char error[128];
	struct capture_message_header h;
	if (capture_channel_validate(data, size, error, sizeof(error)) != 0) return 0;
	memcpy(&h, data, sizeof(h));
	if (h.type != CAPTURE_MSG_RECORDS) return 0;
	for (uint32_t i = 0; i < h.count; i++) {
		struct capture_record rec;
		struct packet_parse r;
		memcpy(&rec, data + sizeof(h) + i * sizeof(rec), sizeof(rec));
		capture_record_to_parse(&rec, &r);
		if ((r.outcome == PACKET_DATA || r.outcome == PACKET_CONTROL || r.outcome == PACKET_PRIVATE) &&
		    (r.version < 1 || r.version > 4 || r.mode > 7 || r.stratum > 16)) abort();
	}
	return 0;
}
#else
#error "define FUZZ_TARGET_PACKET, FUZZ_TARGET_ASN or FUZZ_TARGET_CHANNEL"
#endif
