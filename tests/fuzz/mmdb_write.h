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
#ifndef NTPGEO_FUZZ_MMDB_WRITE_H
#define NTPGEO_FUZZ_MMDB_WRITE_H

/* A small writer of MaxMind DB files (format 2.0), for the mmdb fuzz
 * target's seeds: a search tree of 24-, 28- or 32-bit records, the 16-byte
 * separator, a data section and the metadata. Only what the seeds need:
 * prefixes that do not nest, and data written by the caller with the
 * encoders below. tests/test_mmdb_seeds.c checks libmaxminddb reads the
 * result as meant. */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define MMDB_WRITE_NODES 2048
#define MMDB_WRITE_DATA 4096

struct mmdb_write {
	/* Each record: 0 empty, 1 + node, or -(1 + data offset). */
	long record[MMDB_WRITE_NODES][2];
	size_t nodes, data_size;
	unsigned int record_size, ip_version;
	unsigned char data[MMDB_WRITE_DATA];
};

static void
mmdb_write_init(struct mmdb_write *w, unsigned int ip_version, unsigned int record_size)
{
	memset(w, 0, sizeof(*w));
	w->ip_version = ip_version;
	w->record_size = record_size;
	w->nodes = 1;
}

/* Control byte and size; types above 7 take the extended form. */
static void
mmdb_write_control(unsigned char *out, size_t *used, unsigned int type, size_t size)
{
	unsigned int low = size < 29 ? (unsigned int)size : size < 285 ? 29 : 30;

	out[(*used)++] = (unsigned char)((type <= 7 ? type : 0) << 5 | low);
	if (type > 7) out[(*used)++] = (unsigned char)(type - 7);
	if (low == 29) out[(*used)++] = (unsigned char)(size - 29);
	if (low == 30) { out[(*used)++] = (unsigned char)((size - 285) >> 8); out[(*used)++] = (unsigned char)(size - 285); }
}

static void
mmdb_write_string(unsigned char *out, size_t *used, const char *s)
{
	size_t n = strlen(s);

	mmdb_write_control(out, used, 2, n);
	memcpy(out + *used, s, n);
	*used += n;
}

static void
mmdb_write_map(unsigned char *out, size_t *used, size_t pairs)
{
	mmdb_write_control(out, used, 7, pairs);
}

static void
mmdb_write_array(unsigned char *out, size_t *used, size_t items)
{
	mmdb_write_control(out, used, 11, items);
}

/* Unsigned integers: type 5 (16 bits), 6 (32) or 9 (64), fewest bytes. */
static void
mmdb_write_uint(unsigned char *out, size_t *used, unsigned int type, uint64_t v)
{
	size_t n = 0, i;
	uint64_t x;

	for (x = v; x != 0; x >>= 8) n++;
	mmdb_write_control(out, used, type, n);
	for (i = n; i > 0; i--) out[(*used)++] = (unsigned char)(v >> (8 * (i - 1)));
}

/* Bytes (type 4): not text, though they may spell some. */
static void
mmdb_write_bytes(unsigned char *out, size_t *used, const void *bytes, size_t n)
{
	mmdb_write_control(out, used, 4, n);
	memcpy(out + *used, bytes, n);
	*used += n;
}

/* A pointer to an offset in the data section, under 2048. */
static void
mmdb_write_pointer(unsigned char *out, size_t *used, size_t offset)
{
	out[(*used)++] = (unsigned char)(1 << 5 | (offset >> 8 & 7));
	out[(*used)++] = (unsigned char)offset;
}

/* The prefix's bits, from bytes, mapped to the data at offset. */
static void
mmdb_write_insert(struct mmdb_write *w, const unsigned char *address, unsigned int bits, size_t offset)
{
	size_t node = 0;
	unsigned int i;

	for (i = 0; i < bits; i++) {
		int bit = address[i / 8] >> (7 - i % 8) & 1;

		if (i + 1 == bits) {
			w->record[node][bit] = -(long)(1 + offset);
			return;
		}
		if (w->record[node][bit] <= 0) {
			if (w->nodes == MMDB_WRITE_NODES) abort();
			w->record[node][bit] = (long)(1 + w->nodes++);
		}
		node = (size_t)(w->record[node][bit] - 1);
	}
}

/* An IPv4 prefix: at the root of a version 4 tree, under ::/96 in 6. */
static void
mmdb_write_insert4(struct mmdb_write *w, uint32_t address, unsigned int bits, size_t offset)
{
	unsigned char a[16] = {0};
	unsigned int at = w->ip_version == 6 ? 12 : 0;

	a[at] = (unsigned char)(address >> 24); a[at + 1] = (unsigned char)(address >> 16);
	a[at + 2] = (unsigned char)(address >> 8); a[at + 3] = (unsigned char)address;
	mmdb_write_insert(w, a, at * 8 + bits, offset);
}

/* The whole file into out; its size. */
static size_t
mmdb_write_file(const struct mmdb_write *w, unsigned char *out, size_t room)
{
	static const unsigned char marker[] = "\xab\xcd\xefMaxMind.com";
	size_t used = 0, n, side;
	uint32_t value;

	if (w->nodes * w->record_size / 4 + 16 + w->data_size + 512 > room) abort();
	for (n = 0; n < w->nodes; n++) {
		uint32_t v[2];

		for (side = 0; side < 2; side++) {
			long r = w->record[n][side];
			v[side] = r == 0 ? (uint32_t)w->nodes : r > 0 ? (uint32_t)(r - 1) :
			    (uint32_t)(w->nodes + 16 + (size_t)(-r - 1));
		}
		if (w->record_size == 24) {
			for (side = 0; side < 2; side++) {
				value = v[side];
				out[used++] = (unsigned char)(value >> 16); out[used++] = (unsigned char)(value >> 8);
				out[used++] = (unsigned char)value;
			}
		} else if (w->record_size == 28) {
			out[used++] = (unsigned char)(v[0] >> 16); out[used++] = (unsigned char)(v[0] >> 8);
			out[used++] = (unsigned char)v[0];
			out[used++] = (unsigned char)((v[0] >> 24 & 0x0f) << 4 | (v[1] >> 24 & 0x0f));
			out[used++] = (unsigned char)(v[1] >> 16); out[used++] = (unsigned char)(v[1] >> 8);
			out[used++] = (unsigned char)v[1];
		} else {
			for (side = 0; side < 2; side++) {
				value = v[side];
				out[used++] = (unsigned char)(value >> 24); out[used++] = (unsigned char)(value >> 16);
				out[used++] = (unsigned char)(value >> 8); out[used++] = (unsigned char)value;
			}
		}
	}
	memset(out + used, 0, 16);
	used += 16;
	memcpy(out + used, w->data, w->data_size);
	used += w->data_size;
	memcpy(out + used, marker, sizeof(marker) - 1);
	used += sizeof(marker) - 1;
	mmdb_write_map(out, &used, 9);
	mmdb_write_string(out, &used, "binary_format_major_version");
	mmdb_write_uint(out, &used, 5, 2);
	mmdb_write_string(out, &used, "binary_format_minor_version");
	mmdb_write_uint(out, &used, 5, 0);
	mmdb_write_string(out, &used, "build_epoch");
	mmdb_write_uint(out, &used, 9, 1700000000);
	mmdb_write_string(out, &used, "database_type");
	mmdb_write_string(out, &used, "ntpgeo-fuzz-seed");
	mmdb_write_string(out, &used, "description");
	mmdb_write_map(out, &used, 1);
	mmdb_write_string(out, &used, "en");
	mmdb_write_string(out, &used, "ntpgeo fuzz seed");
	mmdb_write_string(out, &used, "ip_version");
	mmdb_write_uint(out, &used, 5, w->ip_version);
	mmdb_write_string(out, &used, "languages");
	mmdb_write_array(out, &used, 1);
	mmdb_write_string(out, &used, "en");
	mmdb_write_string(out, &used, "node_count");
	mmdb_write_uint(out, &used, 6, w->nodes);
	mmdb_write_string(out, &used, "record_size");
	mmdb_write_uint(out, &used, 5, w->record_size);
	return used;
}

/* {"country": {"iso_code": code}}, appended to the data; its offset. */
static size_t
mmdb_write_country(struct mmdb_write *w, const char *code)
{
	size_t at = w->data_size;

	mmdb_write_map(w->data, &w->data_size, 1);
	mmdb_write_string(w->data, &w->data_size, "country");
	mmdb_write_map(w->data, &w->data_size, 1);
	mmdb_write_string(w->data, &w->data_size, "iso_code");
	mmdb_write_string(w->data, &w->data_size, code);
	return at;
}

#endif
