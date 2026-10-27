#ifndef NTPGEO_SOURCE_CAPACITY_H
#define NTPGEO_SOURCE_CAPACITY_H

#include <stddef.h>
#include <stdint.h>

struct source_capacity_state {
	size_t record_limit;
	uint64_t limit_rejections;
	int tracking_incomplete;
};

static inline int
source_tracking_complete(uint64_t allocation_failures,
    uint64_t limit_rejections)
{
	return allocation_failures == 0 && limit_rejections == 0;
}

static inline int
source_capacity_parse(const char *text, size_t *limit)
{
	size_t value = 0;
	if (text == NULL || *text == '\0')
		return -1;
	for (const unsigned char *p = (const unsigned char *)text; *p != '\0';
	    p++) {
		if (*p < '0' || *p > '9')
			return -1;
		size_t digit = (size_t)(*p - '0');
		if (value > (SIZE_MAX - digit) / 10)
			return -1;
		value = value * 10 + digit;
	}
	*limit = value;
	return 0;
}

static inline int
source_capacity_reject(const struct source_capacity_state *state,
    size_t retained)
{
	return state->record_limit != 0 && retained >= state->record_limit;
}

#endif
