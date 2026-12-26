/*
 * Copyright (c) 2026 p4rol
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
#include <sys/types.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <imsg.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "capture_channel.h"
#include "capture_child.h"
#include "log.h"

struct child_batch {
	struct imsgbuf *ibuf;
	int dlt, failed;
	size_t count;
	struct capture_record records[CAPTURE_CHANNEL_MAX_RECORDS];
};

static int
send_message(struct imsgbuf *ibuf, uint32_t type, const void *payload,
    size_t length)
{
	if (imsg_compose(ibuf, type, 0, 0, -1, payload, length) == -1)
		return -1;
	return imsgbuf_flush(ibuf) == -1 ? -1 : 0;
}

static void
send_error(struct imsgbuf *ibuf, const char *text)
{
	char message[120];
	(void)snprintf(message, sizeof(message), "%s", text);
	(void)send_message(ibuf, CAPTURE_MSG_ERROR, message,
	    strlen(message) + 1);
}

static int
flush_batch(struct child_batch *b)
{
	if (b->count == 0 || b->failed)
		return b->failed ? -1 : 0;
	if (send_message(b->ibuf, CAPTURE_MSG_RECORDS, b->records,
		b->count * sizeof(b->records[0])) == -1)
		b->failed = 1;
	b->count = 0;
	return b->failed ? -1 : 0;
}

static void
child_packet(u_char *user, const struct pcap_pkthdr *h, const u_char *bytes)
{
	struct child_batch *b = (struct child_batch *)user;
	struct packet_parse r;
	struct timespec now;
	int64_t delivered = 0;
	if (clock_gettime(CLOCK_REALTIME, &now) == 0)
		delivered = (int64_t)now.tv_sec * 1000000 + now.tv_nsec / 1000;
	(void)packet_parse(b->dlt, bytes, h->caplen, h->len, &r);
	capture_record_from_parse(&b->records[b->count++], &r,
	    (int64_t)h->ts.tv_sec, (int64_t)h->ts.tv_usec, delivered, h->caplen,
	    h->len);
	if (b->count == CAPTURE_CHANNEL_MAX_RECORDS)
		(void)flush_batch(b);
}

static int
send_stats(struct capture_io *io, struct imsgbuf *ibuf)
{
	struct pcap_stat ps;
	struct capture_stats_message s = {0};
	if (pcap_stats(io->handle, &ps) == 0) {
		s.received = ps.ps_recv;
		s.dropped = ps.ps_drop;
		s.interface_dropped = ps.ps_ifdrop;
		s.valid = 1;
	}
	return send_message(ibuf, CAPTURE_MSG_STATS, &s, sizeof(s));
}

/*
 * Handles the parent's messages already read: only START (once) and
 * STATS_REQUEST exist, both without a body. 0, or -1 for anything
 * malformed or a reply that cannot be sent.
 */
static int
child_control(struct imsgbuf *ibuf, struct capture_io *io, int *started)
{
	struct imsg imsg;
	uint32_t type;
	size_t length;
	ssize_t n;

	while ((n = imsgbuf_get(ibuf, &imsg)) == 1) {
		type = imsg_get_type(&imsg);
		length = imsg_get_len(&imsg);
		imsg_free(&imsg);
		if (length != 0)
			return -1;
		if (type == CAPTURE_MSG_START && !*started)
			*started = 1;
		else if (type != CAPTURE_MSG_STATS_REQUEST ||
		    send_stats(io, ibuf) == -1)
			return -1;
	}
	return n == 0 ? 0 : -1;
}

/* The channel, the capture and the descriptor polled for it (the same). */
static void
close_other_descriptors(int keep_a, int keep_b, int keep_c)
{
	int fd;
	int max = getdtablesize();
	for (fd = 3; fd < max; fd++)
		if (fd != keep_a && fd != keep_b && fd != keep_c)
			(void)close(fd);
}

static int
restrict_child(const struct capture_child_identity *id, int offline)
{
	/*
	 * Errors go back over the socket (send_error); the terminal is not
	 * reachable from here, so stderr is closed too.
	 */
	int null = open("/dev/null", O_RDWR);
	if (null == -1 || dup2(null, STDIN_FILENO) == -1 ||
	    dup2(null, STDOUT_FILENO) == -1 || dup2(null, STDERR_FILENO) == -1)
		return -1;
	if (null > STDERR_FILENO)
		(void)close(null);
	if (geteuid() == 0) {
		if (!id->valid) {
			errno = ENOENT;
			return -1;
		}
		if (chroot(CAPTURE_CHILD_ROOT) == -1 || chdir("/") == -1)
			return -1;
		if (setgroups(1, &id->gid) == -1 ||
		    setresgid(id->gid, id->gid, id->gid) == -1 ||
		    setresuid(id->uid, id->uid, id->uid) == -1)
			return -1;
	}
	if (pledge(offline ? "stdio" : "stdio bpf", NULL) == -1)
		return -1;
	return 0;
}

/*
 * Nothing is read from the capture until the parent finishes setup: 1
 * once it starts the capture, 0 when it closed first, -1 on an error.
 */
static int
child_wait_start(struct imsgbuf *ibuf, struct capture_io *io, int *started)
{
	ssize_t n;

	for (;;) {
		if (child_control(ibuf, io, started) == -1)
			return -1;
		if (*started)
			return 1;
		if ((n = imsgbuf_read(ibuf)) == 0)
			return 0; /* parent closed before START */
		if (n == -1)
			return -1;
	}
}

/*
 * After the end of a capture file: STATS_REQUEST answered until the
 * parent closes. The child's exit status.
 */
static int
child_after_end(struct imsgbuf *ibuf, struct capture_io *io, int *started)
{
	ssize_t n;

	for (;;) {
		if (child_control(ibuf, io, started) == -1)
			return 1;
		if ((n = imsgbuf_read(ibuf)) == 0)
			return 0;
		if (n == -1)
			return 1;
	}
}

/*
 * One batch from libpcap to the parent: -1 to go on, else the child's exit
 * status (the parent gone, a capture error, the end of a capture file).
 * *more: the batch was full, so libpcap may hold more already read.
 */
static int
child_dispatch(struct capture_io *io, struct child_batch *batch, int offline,
    int *more, int *started)
{
	int rc = capture_io_dispatch(io, CAPTURE_CHANNEL_MAX_RECORDS,
	    child_packet, (u_char *)batch);

	*more = !offline && rc == CAPTURE_CHANNEL_MAX_RECORDS;
	if (flush_batch(batch) == -1)
		return 0; /* parent gone */
	if (rc < 0) {
		send_error(batch->ibuf, pcap_geterr(io->handle));
		return 1;
	}
	if (offline && rc == 0) {
		if (send_message(batch->ibuf, CAPTURE_MSG_END, NULL, 0) == -1)
			return 0;
		return child_after_end(batch->ibuf, io, started);
	}
	return -1;
}

static int
child_main(struct capture_io *io, int sock, int offline,
    const struct capture_child_identity *id)
{
	static struct child_batch batch;
	static struct imsgbuf ibuf;
	struct capture_hello hello;
	struct pollfd fds[2];
	int capture_fd = offline ? -1 : capture_io_fd(io), started = 0;
	int more = 0;
	struct timespec last_stats = {0, 0}, now;
	ssize_t n;
	(void)signal(SIGINT, SIG_IGN);
	(void)signal(SIGTERM, SIG_IGN);
	(void)signal(SIGHUP, SIG_IGN);
	(void)signal(SIGPIPE, SIG_IGN);
	close_other_descriptors(sock,
	    offline ? fileno(pcap_file(io->handle)) : pcap_fileno(io->handle),
	    capture_fd);
	if (imsgbuf_init(&ibuf, sock) == -1 ||
	    capture_channel_limit(&ibuf) == -1)
		return 1;
	if (restrict_child(id, offline) == -1) {
		char text[100];
		(void)snprintf(text, sizeof(text),
		    "cannot restrict capture process: %s", strerror(errno));
		send_error(&ibuf, text);
		return 1;
	}
	hello = (struct capture_hello){capture_io_datalink(io),
	    capture_io_wait_timeout_ms(io), capture_io_effective_buffer(io),
	    (uint32_t)capture_io_filter_installed(io)};
	if (send_message(&ibuf, CAPTURE_MSG_HELLO, &hello, sizeof(hello)) == -1)
		return 1;
	switch (child_wait_start(&ibuf, io, &started)) {
	case 0:
		return 0;
	case -1:
		return 1;
	}
	batch.ibuf = &ibuf;
	batch.dlt = capture_io_datalink(io);
	for (;;) {
		/*
		 * A full batch may leave packets libpcap has read but not
		 * delivered: the kernel says nothing more about them, so
		 * dispatch again at once. Until 3.90.0 they waited for the
		 * next wake-up, at least 100 ms, or forever if traffic stopped.
		 */
		int nfds = 0, timeout = offline || more ? 0 : 1000, rc;
		if (child_control(&ibuf, io, &started) == -1)
			return 1;
		fds[nfds++] = (struct pollfd){sock, POLLIN, 0};
		if (capture_fd != -1)
			fds[nfds++] = (struct pollfd){capture_fd, POLLIN, 0};
		if (poll(fds, (nfds_t)nfds, timeout) == -1 && errno != EINTR)
			return 1;
		if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
			if ((n = imsgbuf_read(&ibuf)) == 0)
				return 0; /* parent closed: normal shutdown */
			if (n == -1 || child_control(&ibuf, io, &started) == -1)
				return 1;
		}
		if ((offline || more || capture_fd == -1 ||
			(fds[1].revents & POLLIN)) &&
		    (rc = child_dispatch(io, &batch, offline, &more,
			&started)) != -1)
			return rc;
		if (!offline && clock_gettime(CLOCK_MONOTONIC, &now) == 0 &&
		    now.tv_sec != last_stats.tv_sec) {
			if (send_stats(io, &ibuf) == -1)
				return 0;
			last_stats = now;
		}
	}
}

int
capture_child_identity(struct capture_child_identity *id)
{
	/* No fallback to nobody: that user is shared with other programs. */
	struct passwd *pw = getpwnam(CAPTURE_CHILD_USER);
	memset(id, 0, sizeof(*id));
	if (pw == NULL)
		return -1;
	id->uid = pw->pw_uid;
	id->gid = pw->pw_gid;
	id->valid = 1;
	strlcpy(id->name, pw->pw_name, sizeof(id->name));
	return 0;
}

int
capture_child_spawn(struct capture_io *io, int offline, pid_t *pid, int *fd)
{
	struct capture_child_identity id;
	int sv[2], size = 1 << 20;
	pid_t child;
	memset(&id, 0, sizeof(id));
	if (geteuid() == 0 && capture_child_identity(&id) == -1) {
		log_warnx("user %s does not exist; install the ntpgeo "
			  "package or create it: "
			  "useradd -u 990 -g =uid -c \"ntpgeo capture\" -L "
			  "daemon -d "
			  "/var/empty -s /sbin/nologin %s",
		    CAPTURE_CHILD_USER, CAPTURE_CHILD_USER);
		return -1;
	}
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == -1) {
		log_warnx("socketpair: %s", strerror(errno));
		return -1;
	}
	(void)setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
	(void)setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
	fflush(stdout);
	fflush(stderr);
	if ((child = fork()) == -1) {
		log_warnx("fork: %s", strerror(errno));
		(void)close(sv[0]);
		(void)close(sv[1]);
		return -1;
	}
	if (child == 0) {
		(void)close(sv[0]);
		_exit(child_main(io, sv[1], offline, &id));
	}
	(void)close(sv[1]);
	if (geteuid() == 0)
		log_detail("capture process pid=%ld chroot=%s user=%s",
		    (long)child, CAPTURE_CHILD_ROOT, id.name);
	else
		log_warnx("capture process pid=%ld (not root: no chroot or "
			  "user change)",
		    (long)child);
	*pid = child;
	*fd = sv[0];
	return 0;
}

int
capture_child_reap(pid_t pid, unsigned int timeout_ms)
{
	unsigned int waited;
	int status;
	for (waited = 0;; waited += 10) {
		pid_t r = waitpid(pid, &status, WNOHANG);
		if (r == pid)
			return WIFEXITED(status) ? WEXITSTATUS(status) :
						   128 + WTERMSIG(status);
		if (r == -1 && errno != EINTR)
			return -1;
		if (waited >= timeout_ms)
			return -2;
		struct timespec pause = {0, 10000000};
		(void)nanosleep(&pause, NULL);
	}
}
