#ifndef NTPGEO_VACUUM_H
#define NTPGEO_VACUUM_H

/*
 * ntpgeo vacuum: gives the space retention freed back to the disk. The
 * database is never in use by a capture meanwhile (database_lock); as
 * root it runs as the database directory's owner. The exit status.
 */
int vacuum_run(const char *db_path);

#endif
