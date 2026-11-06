#ifndef NTPGEO_COUNTRY_CODE_H
#define NTPGEO_COUNTRY_CODE_H

#include <stddef.h>

/* Two ASCII letters, in either case: all a downloaded country code may be. */
static inline int
country_code_valid(const char *code, size_t length)
{
	size_t i;

	if (length != 2)
		return 0;
	for (i = 0; i < length; i++) {
		char c = code[i];
		if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')))
			return 0;
	}
	return 1;
}

#endif
