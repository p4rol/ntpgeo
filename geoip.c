#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "geoip.h"
#include "log.h"

int
geoip_open(struct geoip *g, const char *path)
{
	int status = MMDB_open(path, MMDB_MODE_MMAP, &g->mmdb);
	if (status != MMDB_SUCCESS) {
		log_warnx("cannot open GeoIP database %s: %s", path,
		    MMDB_strerror(status));
		return -1;
	}
	g->opened = 1;
	return 0;
}

void
geoip_close(struct geoip *g)
{
	if (g->opened)
		MMDB_close(&g->mmdb);
	g->opened = 0;
}

int
geoip_country(struct geoip *g, const struct sockaddr *sa, char country[3])
{
	int error = MMDB_SUCCESS;
	MMDB_lookup_result_s result =
	    MMDB_lookup_sockaddr(&g->mmdb, sa, &error);
	MMDB_entry_data_s data;
	strlcpy(country, "??", 3);
	if (error != MMDB_SUCCESS || !result.found_entry ||
	    MMDB_get_value(&result.entry, &data, "country", "iso_code", NULL) !=
		MMDB_SUCCESS ||
	    !data.has_data || data.type != MMDB_DATA_TYPE_UTF8_STRING ||
	    data.data_size != 2)
		return 0;
	country[0] = (char)toupper((unsigned char)data.utf8_string[0]);
	country[1] = (char)toupper((unsigned char)data.utf8_string[1]);
	country[2] = '\0';
	return strcmp(country, "??") != 0;
}
