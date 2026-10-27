#ifndef NTPGEO_SNAPSHOT_STORE_H
#define NTPGEO_SNAPSHOT_STORE_H

#include "analysis_snapshot.h"

struct analysis_result *analysis_snapshot_acquire(
    struct analysis_publication *);
void analysis_snapshot_release(struct analysis_result *);
int analysis_snapshot_publish(struct analysis_publication *,
    struct analysis_result *);
uint64_t analysis_snapshot_generation(const struct analysis_publication *);

#endif
