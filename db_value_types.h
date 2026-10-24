#ifndef NTPGEO_DB_VALUE_TYPES_H
#define NTPGEO_DB_VALUE_TYPES_H

#include <stdint.h>

#ifndef CODELEN
#define CODELEN 3
#endif

#ifndef NCOUNTRY
#define NCOUNTRY 256
#endif

struct mem_country {
	char code[CODELEN];
	uint64_t v4, v6, total;
};

#endif
