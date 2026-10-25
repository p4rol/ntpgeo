#ifndef NTPGEO_SANDBOX_H
#define NTPGEO_SANDBOX_H

/* The main process's final pledge(2)/unveil(2) state. Capture mode may read
 * the GeoIP and ASN files and write the database directory; report mode may
 * only read the database directory. A no-op where pledge is unavailable. */
struct sandbox_paths {
	const char *database;   /* the database file; its directory is unveiled */
	const char *geoip;
	const char *asn;        /* TSV path or "off" */
};

int sandbox_apply(const struct sandbox_paths *, int capture, int terminal_needed);

#endif
