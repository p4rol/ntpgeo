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
#include <stdio.h>
#include <string.h>

#include "../src/db_sql_context.h"

int
main(void)
{
	struct db_sql_context context;
	db_sql_context_init(&context, NULL, ":memory:", 1);
	assert(context.database == NULL && context.readonly &&
	    context.transaction_active == 0 &&
	    context.last_result == SQLITE_OK);
	db_sql_context_reset_error(&context);
	assert(context.last_error == SQLITE_OK &&
	    context.last_result == SQLITE_OK);
	assert(
	    strcmp(db_sql_context_error(&context), "database is closed") == 0);
	db_sql_context_init(&context, NULL, NULL, 0);
	assert(
	    strcmp(db_sql_context_error(&context), "database is closed") == 0);
	puts("database SQL context tests passed: initialization, reset, error "
	     "lifetime");
	return 0;
}
