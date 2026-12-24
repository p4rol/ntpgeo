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
#ifndef NTPGEO_FILECHECK_H
#define NTPGEO_FILECHECK_H

#include <stddef.h>

/*
 * Opening a file only others cannot change. The file is opened first and
 * checked through its descriptor (no window between check and use): a
 * regular file, not a symbolic link, owned by a trusted user and not
 * writable by group or others; its directory likewise, unless sticky.
 *
 * FILECHECK_DATA trusts root, the running user and _ntpgeo (the reference
 * files' writer); FILECHECK_CONFIG trusts root and the running user only.
 * The _ntpgeo lookup is cached on first use, so the first call must come
 * before unveil hides the password database.
 */
enum filecheck_kind {
	FILECHECK_DATA,
	FILECHECK_CONFIG
};

/* A read-only descriptor, or -1 with errno and a message naming the fix. */
int filecheck_open(const char *path, enum filecheck_kind, char *error,
    size_t size);
/* The same checks on a path that something else opens (libmaxminddb). */
int filecheck_path(const char *path, enum filecheck_kind, char *error,
    size_t size);

#endif
