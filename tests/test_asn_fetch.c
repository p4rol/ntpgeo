#include <sys/types.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <netinet/in.h>
#include <arpa/inet.h>

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>

#include "../asn_fetch.h"
#include "../capture_child.h"

/*
 * The ASN download child against a local one-shot HTTP server: a complete
 * gzip body arrives byte-exact; HTTP errors, corrupt or truncated gzip and
 * both size limits fail the child. No internet access is needed.
 */
#ifdef NDEBUG
#error "test_asn_fetch requires assertions"
#endif

static const char tsv[] =
    "192.0.2.0\t192.0.2.255\t64500\tZZ\tTest ASN\n"
    "2001:db8::\t2001:db8::ffff\t64501\tZZ\tTest ASN v6\n";

static size_t
gzip(const char *in, size_t length, unsigned char *out, size_t size)
{
	z_stream z;
	memset(&z, 0, sizeof(z));
	assert(deflateInit2(&z, 6, Z_DEFLATED, 16 + MAX_WBITS, 8,
		   Z_DEFAULT_STRATEGY) == Z_OK);
	z.next_in = (Bytef *)(uintptr_t)in;
	z.avail_in = (uInt)length;
	z.next_out = out;
	z.avail_out = (uInt)size;
	assert(deflate(&z, Z_FINISH) == Z_STREAM_END);
	size_t produced = size - z.avail_out;
	deflateEnd(&z);
	return produced;
}

/*
 * Serve exactly one request with the given status and body; returns the
 * port and leaves the server process running until it has answered.
 */
static int
serve_once(int status, const unsigned char *body, size_t length, pid_t *server)
{
	struct sockaddr_in sin;
	socklen_t len = sizeof(sin);
	int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
	assert(s >= 0);
	(void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	assert(bind(s, (struct sockaddr *)&sin, sizeof(sin)) == 0 &&
	    listen(s, 1) == 0);
	assert(getsockname(s, (struct sockaddr *)&sin, &len) == 0);
	fflush(stdout);
	fflush(stderr);
	*server = fork();
	assert(*server >= 0);
	if (*server == 0) {
		int n;
		char request[2048], header[256];
		int c = accept(s, NULL, NULL);
		if (c < 0)
			_exit(1);
		(void)read(c, request, sizeof(request));
		n = snprintf(header, sizeof(header),
		    "HTTP/1.0 %d X\r\nContent-Length: %zu\r\nConnection: "
		    "close\r\n\r\n",
		    status, length);
		(void)write(c, header, (size_t)n);
		if (length)
			(void)write(c, body, length);
		close(c);
		_exit(0);
	}
	close(s);
	return ntohs(sin.sin_port);
}

static int
fetch(int status, const unsigned char *body, size_t length,
    const struct asn_fetch_limits *limits, char *out, size_t size,
    size_t *received)
{
	char url[64];
	pid_t server, child;
	int fd, port = serve_once(status, body, length, &server), exit_status;
	(void)snprintf(url, sizeof(url), "http://127.0.0.1:%d/ip2asn.tsv.gz",
	    port);
	assert(asn_fetch_spawn(url, limits, &child, &fd) == 0);
	*received = 0;
	for (;;) {
		ssize_t n = read(fd, out + *received, size - *received);
		if (n == -1 && errno == EINTR)
			continue;
		assert(n >= 0);
		if (n == 0)
			break;
		*received += (size_t)n;
		assert(*received < size);
	}
	close(fd);
	exit_status = capture_child_reap(child, 10000);
	(void)capture_child_reap(server, 10000);
	return exit_status;
}

int
main(void)
{
	static unsigned char body[4096], corrupt[4096];
	static char out[65536];
	struct asn_fetch_limits limits = {1 << 20, 1 << 20, 5, 20, "http"},
				small;
	size_t length = gzip(tsv, sizeof(tsv) - 1, body, sizeof(body)),
	       received;
	/* Success: the decompressed body arrives exactly. */
	assert(fetch(200, body, length, &limits, out, sizeof(out), &received) ==
	    0);
	assert(received == sizeof(tsv) - 1 && memcmp(out, tsv, received) == 0);
	/* HTTP failure. */
	assert(fetch(404, body, length, &limits, out, sizeof(out), &received) !=
	    0);
	/* Not gzip at all. */
	memcpy(corrupt, body, length);
	corrupt[0] ^= 0xff;
	assert(fetch(200, corrupt, length, &limits, out, sizeof(out),
		   &received) != 0);
	/*
	 * Truncated gzip stream: no end marker, so it must not count as
	 * complete.
	 */
	assert(fetch(200, body, length - 8, &limits, out, sizeof(out),
		   &received) != 0);
	/* Size limits on the download and on the decompressed output. */
	small = limits;
	small.max_download = 16;
	assert(
	    fetch(200, body, length, &small, out, sizeof(out), &received) != 0);
	small = limits;
	small.max_output = 16;
	assert(fetch(200, body, length, &small, out, sizeof(out), &received) !=
		0 &&
	    received <= 16);
	puts("ASN fetch tests passed: byte-exact success, HTTP error, corrupt "
	     "and truncated gzip, download and output limits");
	return 0;
}
