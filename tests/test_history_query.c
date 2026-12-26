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
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>

#include "../src/history_query.h"

int
main(void)
{
	sqlite3 *database;
	struct history_query query;
	sqlite3_int64 used;

	/* A failed open frees the handle SQLite gave it. */
	assert(sqlite3_initialize() == SQLITE_OK);
	used = sqlite3_memory_used();
	assert(history_query_open(&query, "/no/such/ntpgeo-history.db") == -1);
	assert(!query.readonly && history_query_database(&query) == NULL);
	history_query_close(&query);
	assert(sqlite3_memory_used() == used);
	database = NULL;
	assert(sqlite3_open(":memory:", &database) == SQLITE_OK);
	assert(sqlite3_exec(database,
		   "CREATE TABLE minute_stats(minute INTEGER);"
		   "CREATE TABLE traffic(country TEXT,minute INTEGER,packets "
		   "INTEGER);"
		   "INSERT INTO minute_stats VALUES(100),(101),(102);"
		   "INSERT INTO traffic "
		   "VALUES('US',100,10),('US',101,20),('GB',100,5);",
		   NULL, NULL, NULL) == SQLITE_OK);
	history_query_attach(&query, database);
	struct row rows[4];
	size_t count = 0;
	uint64_t total = 0;
	assert(history_query_rows(&query, 1, rows, 4, &count, &total) == 0);
	assert(count == 2 && total == 35);
	struct history_rate_result rate;
	assert(history_query_rate(&query, 1, &rate) == 0);
	assert(rate.has_data && rate.total == 35);
	struct history_country_result country;
	assert(history_query_country(&query, "US", &country) == 0);
	assert(country.has_data && country.packets[0] == 30);
	history_query_close(&query);
	sqlite3_close(database);
	puts("history query tests passed: readonly open failure, error "
	     "lifetime, idempotent close");
	return 0;
}
