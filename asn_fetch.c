#include <sys/types.h>

#include <curl/curl.h>
#include <errno.h>
#include <grp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>

#include "asn_fetch.h"
#include "capture_child.h"

struct fetch_state {
	int out, failed, finished;
	uint64_t downloaded, written;
	const struct asn_fetch_limits *limits;
	z_stream z;
};

static int
write_all(int fd, const unsigned char *data, size_t length)
{
	while (length != 0) {
		ssize_t n = write(fd, data, length);
		if (n == -1 && errno == EINTR)
			continue;
		if (n <= 0)
			return -1;
		data += n;
		length -= (size_t)n;
	}
	return 0;
}

/* Inflate each received chunk straight to the pipe; nothing is stored. */
static size_t
fetch_write(char *ptr, size_t size, size_t nmemb, void *arg)
{
	struct fetch_state *s = arg;
	unsigned char out[32768];
	size_t n;
	if (size != 0 && nmemb > SIZE_MAX / size)
		return 0;
	n = size * nmemb;
	if (s->failed || s->finished) {
		s->failed = 1;
		return 0;
	} /* data after the gzip end */
	if (s->downloaded > s->limits->max_download ||
	    n > s->limits->max_download - s->downloaded) {
		fprintf(stderr, "ntpgeo: ASN download exceeds %llu bytes\n",
		    (unsigned long long)s->limits->max_download);
		s->failed = 1;
		return 0;
	}
	s->downloaded += n;
	s->z.next_in = (Bytef *)ptr;
	s->z.avail_in = (uInt)n;
	while (s->z.avail_in != 0) {
		int rc;
		size_t produced;
		s->z.next_out = out;
		s->z.avail_out = sizeof(out);
		rc = inflate(&s->z, Z_NO_FLUSH);
		if (rc != Z_OK && rc != Z_STREAM_END) {
			fprintf(stderr,
			    "ntpgeo: ASN download is not valid gzip data\n");
			s->failed = 1;
			return 0;
		}
		produced = sizeof(out) - s->z.avail_out;
		if (s->written > s->limits->max_output ||
		    produced > s->limits->max_output - s->written) {
			fprintf(stderr,
			    "ntpgeo: ASN database exceeds %llu bytes\n",
			    (unsigned long long)s->limits->max_output);
			s->failed = 1;
			return 0;
		}
		if (produced != 0 && write_all(s->out, out, produced) == -1) {
			s->failed = 1;
			return 0;
		}
		s->written += produced;
		if (rc == Z_STREAM_END) {
			s->finished = 1;
			if (s->z.avail_in != 0) {
				s->failed = 1;
				return 0;
			}
			break;
		}
	}
	return n;
}

static int
restrict_fetch(void)
{
	struct capture_child_identity id;
	if (geteuid() == 0) {
		if (capture_child_identity(&id) == -1) {
			errno = ENOENT;
			return -1;
		}
		if (setgroups(1, &id.gid) == -1 ||
		    setresgid(id.gid, id.gid, id.gid) == -1 ||
		    setresuid(id.uid, id.uid, id.uid) == -1)
			return -1;
	}
#ifdef __OpenBSD__
	/*
	 * TLS trust anchors and name resolution only; no other file is visible.
	 */
	if (unveil("/etc/ssl", "r") == -1 ||
	    unveil("/etc/resolv.conf", "r") == -1 ||
	    unveil("/etc/hosts", "r") == -1 || unveil(NULL, NULL) == -1)
		return -1;
	if (pledge("stdio rpath inet dns", NULL) == -1)
		return -1;
#endif
	return 0;
}

static int
fetch_main(const char *url, const struct asn_fetch_limits *limits, int out)
{
	struct fetch_state s;
	CURL *curl;
	CURLcode rc;
	long response = 0;
	int status = 1;
	(void)signal(SIGPIPE, SIG_IGN);
	if (restrict_fetch() == -1) {
		fprintf(stderr,
		    "ntpgeo: cannot restrict ASN download process: %s\n",
		    strerror(errno));
		return 1;
	}
	memset(&s, 0, sizeof(s));
	s.out = out;
	s.limits = limits;
	if (inflateInit2(&s.z, 16 + MAX_WBITS) != Z_OK)
		return 1;
	if ((curl = curl_easy_init()) == NULL) {
		inflateEnd(&s.z);
		return 1;
	}
	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, fetch_write);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, &s);
	curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
	curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 5L);
	curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR,
	    limits->protocols != NULL ? limits->protocols : "https");
	curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "https");
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, limits->connect_timeout);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT, limits->timeout);
	curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
	curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
	rc = curl_easy_perform(curl);
	if (rc == CURLE_OK &&
	    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response) ==
		CURLE_OK &&
	    response >= 200 && response < 300 && !s.failed && s.finished)
		status = 0;
	else if (rc != CURLE_OK && !s.failed)
		fprintf(stderr, "ntpgeo: ASN download failed: %s\n",
		    curl_easy_strerror(rc));
	else if (response != 0 && (response < 200 || response >= 300))
		fprintf(stderr, "ntpgeo: ASN download failed: HTTP %ld\n",
		    response);
	else if (!s.finished && !s.failed)
		fprintf(stderr,
		    "ntpgeo: ASN download ended before the end of the gzip "
		    "stream\n");
	curl_easy_cleanup(curl);
	inflateEnd(&s.z);
	return status;
}

int
asn_fetch_spawn(const char *url, const struct asn_fetch_limits *limits,
    pid_t *pid, int *fd)
{
	int p[2];
	pid_t child;
	if (pipe(p) == -1) {
		fprintf(stderr, "ntpgeo: pipe: %s\n", strerror(errno));
		return -1;
	}
	fflush(stdout);
	fflush(stderr);
	if ((child = fork()) == -1) {
		fprintf(stderr, "ntpgeo: fork: %s\n", strerror(errno));
		(void)close(p[0]);
		(void)close(p[1]);
		return -1;
	}
	if (child == 0) {
		int i;
		int max = getdtablesize();
		(void)close(p[0]);
		for (i = 3; i < max; i++)
			if (i != p[1])
				(void)close(i);
		_exit(fetch_main(url, limits, p[1]));
	}
	(void)close(p[1]);
	*pid = child;
	*fd = p[0];
	return 0;
}
