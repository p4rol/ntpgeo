#ifndef NTPGEO_DB_WRITER_H
#define NTPGEO_DB_WRITER_H

#include <stddef.h>
#include <stdint.h>

/* A database job owns every pointer below until completion/destruction. */
struct flush_job {
	uint64_t minute;
	struct mem_country countries[NCOUNTRY];
	uint64_t packets;
	struct live_source *sources; /* compatibility for direct white-box fixtures */
	struct source_persist_row *persist_rows;
	size_t source_count;
	int persist_sources;
	struct history_period history;
	struct history_group *groups;
	size_t group_count;
	size_t payload_bytes;
};

#endif
