#ifndef NTPGEO_GEOIP_H
#define NTPGEO_GEOIP_H

#include <sys/socket.h>

#include <maxminddb.h>

/*
 * The MaxMind country database: open, close, and an ISO-3166 alpha-2 code
 * per address. Anything that is not exactly two letters reads as unknown.
 */
struct geoip {
	MMDB_s mmdb;
	int opened;
};

int geoip_open(struct geoip *, const char *path);
void geoip_close(struct geoip *);
/* Writes the upper-case code, or "??"; returns 1 when the country is known. */
int geoip_country(struct geoip *, const struct sockaddr *, char country[3]);

#endif
