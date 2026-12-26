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
#ifndef NTPGEO_DB_SQL_CONTEXT_H
#define NTPGEO_DB_SQL_CONTEXT_H

#include <sqlite3.h>

struct db_sql_context {
	sqlite3 *database;
	const char *path;
	int transaction_active;
	int readonly;
	int last_error;
	int last_result;
};

void db_sql_context_init(struct db_sql_context *, sqlite3 *, const char *path,
    int readonly);
void db_sql_context_reset_error(struct db_sql_context *);
void db_sql_context_set_error(struct db_sql_context *, int, const char *);
const char *db_sql_context_error(const struct db_sql_context *);

#endif
