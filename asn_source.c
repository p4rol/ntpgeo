#include <sys/file.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "asn_fetch.h"
#include "asn_source.h"
#include "capture_child.h"

int
asn_source_load(struct asn_table *t, const char *path, int report)
{
	FILE *f = fopen(path, "r");
	int rc;
	if (f == NULL) {
		fprintf(stderr, "ntpgeo: unable to open ASN database %s: %s\n",
		    path, strerror(errno));
		return -1;
	}
	rc = asn_table_parse(t, f);
	fclose(f);
	if (rc == ASN_TABLE_NO_MEMORY) {
		fprintf(stderr, "ntpgeo: unable to allocate ASN database\n");
		return -1;
	}
	if (rc == ASN_TABLE_EMPTY) {
		fprintf(stderr,
		    "ntpgeo: ASN database %s contains no valid ranges "
		    "(empty or malformed-only)\n",
		    path);
		return -1;
	}
	if (report)
		fprintf(stderr,
		    "ntpgeo: loaded ASN database %s ranges=%llu unrouted=%llu "
		    "malformed=%llu\n",
		    path, (unsigned long long)t->count,
		    (unsigned long long)t->unrouted,
		    (unsigned long long)t->malformed);
	return 0;
}

/*
 * Refresh the default ASN database. The download and gzip decompression run
 * in an unprivileged child (asn_fetch.c); this side only writes the
 * decompressed text to a temporary file, validates it with the same parser
 * used at load time, and renames it into place.
 */
int
asn_source_refresh(struct asn_table *t, const char *path, const char *url,
    int force)
{
	struct stat st;
	struct asn_fetch_limits limits = {ASN_MAX_DOWNLOAD, ASN_MAX_OUTPUT, 15,
	    120, NULL};
	char dir[PATH_MAX], tmppath[PATH_MAX], lockpath[PATH_MAX];
	char *slash;
	int lockfd = -1, out = -1, pipefd = -1, rc = -1, child_status;
	pid_t pid = -1;
	unsigned char buf[32768];

	if (!force && stat(path, &st) == 0 &&
	    st.st_mtime > time(NULL) - ASN_REFRESH_SECONDS)
		return 0;
	if (strlcpy(dir, path, sizeof(dir)) >= sizeof(dir))
		return -1;
	slash = strrchr(dir, '/');
	if (slash == NULL)
		strlcpy(dir, ".", sizeof(dir));
	else if (slash == dir)
		slash[1] = '\0';
	else
		*slash = '\0';
	if (snprintf(lockpath, sizeof(lockpath), "%s/.ip2asn.lock", dir) >=
		(int)sizeof(lockpath) ||
	    snprintf(tmppath, sizeof(tmppath), "%s/.ip2asn.%ld.tsv", dir,
		(long)getpid()) >= (int)sizeof(tmppath))
		return -1;
	lockfd = open(lockpath, O_CREAT | O_RDWR, 0600);
	if (lockfd == -1 || flock(lockfd, LOCK_EX) == -1)
		goto done;
	if (!force && stat(path, &st) == 0 &&
	    st.st_mtime > time(NULL) - ASN_REFRESH_SECONDS) {
		rc = 0;
		goto done;
	}
	out = open(tmppath, O_CREAT | O_TRUNC | O_WRONLY, 0644);
	if (out == -1)
		goto done;
	if (asn_fetch_spawn(url, &limits, &pid, &pipefd) == -1)
		goto done;
	for (;;) {
		ssize_t n = read(pipefd, buf, sizeof(buf));
		if (n == -1 && errno == EINTR)
			continue;
		if (n < 0)
			goto done;
		if (n == 0)
			break;
		if (write(out, buf, (size_t)n) != n)
			goto done;
	}
	child_status = capture_child_reap(pid, 5000);
	pid = -1;
	if (child_status != 0)
		goto done;
	if (close(out) == -1) {
		out = -1;
		goto done;
	}
	out = -1;
	/*
	 * Reuse the production parser to reject malformed downloads before
	 * commit.
	 */
	if (asn_source_load(t, tmppath, 0) == -1) {
		asn_table_clear(t);
		goto done;
	}
	asn_table_clear(t);
	if (rename(tmppath, path) == -1)
		goto done;
	rc = 0;
done:
	if (pipefd != -1)
		close(pipefd);
	if (pid != -1)
		(void)capture_child_reap(pid, 5000);
	if (out != -1)
		close(out);
	if (rc != 0) {
		unlink(tmppath);
		fprintf(stderr,
		    "ntpgeo: ASN update failed; using existing database if "
		    "available\n");
	}
	if (lockfd != -1) {
		flock(lockfd, LOCK_UN);
		close(lockfd);
	}
	return rc;
}
