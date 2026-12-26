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
#ifndef NTPGEO_FETCHED_H
#define NTPGEO_FETCHED_H

#include <string.h>

/*
 * The helpers' "# fetched ..." line ends with "changed N.N%" when there was
 * a previous file to compare with. The figure, copied into out ("" when
 * absent or malformed), for Health.
 */
static inline void
fetched_changed(const char *line, char *out, size_t size)
{
	const char *p = strstr(line, " changed ");
	size_t n = 0;

	out[0] = '\0';
	if (p == NULL)
		return;
	for (p += 9; n + 1 < size &&
	    ((p[n] >= '0' && p[n] <= '9') || p[n] == '.');
	    n++)
		;
	if (n == 0 || n + 1 >= size || p[n] != '%' || p[n + 1] != '\0')
		return;
	memcpy(out, p, n + 1);
	out[n + 1] = '\0';
}

#endif
