#ifndef NTPGEO_UI_ROW_H
#define NTPGEO_UI_ROW_H

#include "db_value_types.h"

struct row {
	char country[CODELEN];
	uint64_t count;
	uint64_t sources, requests_mode3;
	double pct;
};

#endif
