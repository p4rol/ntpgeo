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
#ifndef NTPGEO_REFERENCE_H
#define NTPGEO_REFERENCE_H

#include <sys/types.h>
#include <sys/socket.h>

#include <stddef.h>
#include <time.h>

#include "accounting.h"
#include "cloud_table.h"
#include "registry_table.h"

/*
 * The address kinds and the registration ranges: read once at startup,
 * before the sandbox, like the PeeringDB names. The default file missing
 * is quietly off and a broken one a warning; a file named in ntpgeo.conf or
 * on the command line must load. Afterwards the tables are read-only, and
 * the accounting hooks look addresses up in them.
 */

struct reference_file {
	const char *status; /* "loaded", "off", "not found" or "unreadable" */
	time_t time; /* the file's modification time when loaded */
};

/* Where the package installs the setup scripts the warnings name. */
#define REFERENCE_SETUP_DIR "/usr/local/share/ntpgeo"

/*
 * A default reference file's state at startup: missing, or older than
 * stale_days (time is when it was written or built), is logged with the
 * setup script that fixes it. 1 when it warned.
 */
int reference_freshness(const char *what, const char *script, int found,
    time_t time, int stale_days, time_t now);

/*
 * The "changed N%" of a helper's small side file (ntpgeo-dbip writes one
 * beside its binary database) into out; "" when absent, refused by the
 * file check, or without one.
 */
void reference_info_changed(const char *path, char *out, size_t size);

/* 0, or -1 when a file named explicitly did not load. */
int reference_clouds_load(struct cloud_table *, const char *path,
    const char *default_path, struct reference_file *);
int reference_registry_load(struct registry_table *, const char *path,
    const char *default_path, struct reference_file *);
/*
 * Accounting counts per kinds region and per registered country: it learns
 * the regions' providers and the countries' codes, and gets the hooks.
 */
void reference_accounting_setup(struct accounting *,
    const struct cloud_table *, const struct registry_table *);

#endif
