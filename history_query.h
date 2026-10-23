#ifndef NTPGEO_HISTORY_QUERY_H
#define NTPGEO_HISTORY_QUERY_H

#include <sqlite3.h>

struct history_query {
	sqlite3 *database;
	int readonly;
};

int history_query_open(struct history_query *, const char *path);
void history_query_close(struct history_query *);
const char *history_query_error(const struct history_query *);
sqlite3 *history_query_database(struct history_query *);

#endif
