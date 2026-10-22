#ifndef NTPGEO_SOURCE_CAPACITY_H
#define NTPGEO_SOURCE_CAPACITY_H

struct source_capacity_state {
	size_t record_limit;
	uint64_t limit_rejections;
	int tracking_incomplete;
};

static inline int
source_capacity_reject(const struct source_capacity_state *state, size_t retained)
{
	return state->record_limit != 0 && retained >= state->record_limit;
}

#endif
