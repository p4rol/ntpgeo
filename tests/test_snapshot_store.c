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
#include <assert.h>
#include <stdlib.h>

#include "../src/analysis_snapshot.h"

int
main(void)
{
	struct analysis_result *held;
	struct analysis_result *published = NULL;
	struct analysis_publication publication = {&published, 0};
	struct analysis_result *first = calloc(1, sizeof(*first));
	struct analysis_result *second = calloc(1, sizeof(*second));
	assert(first != NULL && second != NULL);
	first->references = 1;
	first->heap_owned = 1;
	first->requests = 11;
	second->references = 1;
	second->heap_owned = 1;
	second->requests = 22;
	assert(analysis_snapshot_publish(&publication, first) == 0);
	assert(analysis_snapshot_generation(&publication) == 1);
	assert(analysis_snapshot_publish(&publication, first) == 0);
	assert(analysis_snapshot_generation(&publication) == 1);
	held = analysis_snapshot_acquire(&publication);
	assert(held == first && held->requests == 11);
	assert(analysis_snapshot_publish(&publication, second) == 0);
	assert(analysis_snapshot_generation(&publication) == 2);
	assert(held->requests == 11);
	analysis_snapshot_release(held);
	held = analysis_snapshot_acquire(&publication);
	assert(held == second && held->requests == 22);
	analysis_snapshot_release(held);
	assert(analysis_snapshot_publish(&publication, NULL) == 0);
	return 0;
}
