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
#ifndef NTPGEO_DIAGNOSTICS_H
#define NTPGEO_DIAGNOSTICS_H

#include <stdint.h>
#include <stdio.h>

#define DIAGNOSTIC_QUEUE_CAPACITY 64
#define DIAGNOSTIC_MESSAGE_SIZE 256

struct diagnostic_sink {
	char messages[DIAGNOSTIC_QUEUE_CAPACITY][DIAGNOSTIC_MESSAGE_SIZE];
	size_t head, count;
	uint64_t dropped; /* the ring was full */
};

void diagnostic_init(struct diagnostic_sink *);
void diagnostic_destroy(struct diagnostic_sink *);
void diagnostic_emit(struct diagnostic_sink *, const char *, ...)
    __attribute__((__format__(printf, 2, 3)));
void diagnostic_flush(struct diagnostic_sink *, FILE *);

#endif
