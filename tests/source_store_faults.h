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
#ifndef NTPGEO_SOURCE_STORE_FAULTS_H
#define NTPGEO_SOURCE_STORE_FAULTS_H

/*
 * Allocator hooks some tests give the source store. Those tests compile
 * accounting.c themselves with -DSOURCE_STORE_*=hook and -include this.
 */
#include <sys/types.h>

#include <stddef.h>

void *growth_calloc(size_t, size_t);
void *growth_mmap(void *, size_t, int, int, int, off_t);
int growth_munmap(void *, size_t);
int replay_unmap(void *, size_t);

#endif
