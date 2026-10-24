#ifndef NTPGEO_HISTORY_QUERY_H
#define NTPGEO_HISTORY_QUERY_H

#include <sqlite3.h>
#include <stddef.h>
#include <stdint.h>

struct history_query {
	sqlite3 *database;
	int readonly, owned;
};

struct history_status_result {
	uint64_t session_count, source_count, packet_count;
	uint64_t traffic_rows, oldest_minute, newest_minute;
	size_t database_bytes;
	int schema_version;
};

struct history_stats_result {
	uint64_t packets, sources, requests, accounted;
	double packets_per_second, requests_per_second;
	int complete;
};

struct history_rank_row {
	char identity[64], country[3], organization[128];
	uint32_t asn;
	uint64_t packets, sources;
	double share, packets_per_source;
	int ratio_available;
};

struct history_rank_result {
	struct history_rank_row *rows;
	size_t count;
};

int history_query_open(struct history_query *, const char *path);
void history_query_close(struct history_query *);
void history_query_attach(struct history_query *, sqlite3 *);
const char *history_query_error(const struct history_query *);
sqlite3 *history_query_database(struct history_query *);
int history_query_status(struct history_query *, struct history_status_result *);
int history_query_stats(struct history_query *, uint64_t start_minute,
    uint64_t end_minute, struct history_stats_result *);
void history_query_rank_free(struct history_rank_result *);

#endif
