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
#include <stdlib.h>

#include "snapshot_store.h"

static void
snapshot_free(struct analysis_result *snapshot)
{
	if (snapshot == NULL || !snapshot->heap_owned)
		return;
	free(snapshot->sources);
	free(snapshot->asns);
	free(snapshot->clouds);
	free(snapshot->cloud_nondata);
	free(snapshot->cloud_countries);
	free(snapshot->cloud_regions);
	free(snapshot);
}

struct analysis_result *
analysis_snapshot_acquire(struct analysis_publication *publication)
{
	struct analysis_result *snapshot;
	if (publication == NULL || publication->published == NULL)
		return NULL;
	snapshot = *publication->published;
	if (snapshot != NULL && snapshot->heap_owned)
		snapshot->references++;
	return snapshot;
}

void
analysis_snapshot_release(struct analysis_result *snapshot)
{
	if (snapshot == NULL || !snapshot->heap_owned)
		return;
	if (snapshot->references == 0 || --snapshot->references != 0)
		return;
	snapshot_free(snapshot);
}

int
analysis_snapshot_publish(struct analysis_publication *publication,
    struct analysis_result *snapshot)
{
	struct analysis_result *old;
	if (publication == NULL || publication->published == NULL)
		return -1;
	old = *publication->published;
	if (old == snapshot) {
		return 0;
	}
	*publication->published = snapshot;
	publication->generation++;
	analysis_snapshot_release(old);
	return 0;
}

uint64_t
analysis_snapshot_generation(const struct analysis_publication *publication)
{
	return publication == NULL ? 0 : publication->generation;
}
