#include <sys/types.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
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

struct child_message {
	struct capture_message_header header;
	struct capture_record records[CAPTURE_CHANNEL_MAX_RECORDS];
};
_Static_assert(offsetof(struct child_message, records) ==
	sizeof(struct capture_message_header),
    "records must follow the header with no padding");

struct child_batch {
	int sock, dlt, failed;
	struct child_message m;
};

static int
send_message(int sock, uint16_t type, const void *payload, size_t length,
    uint32_t count)
{
	unsigned char buffer[sizeof(struct capture_message_header) +
	    sizeof(struct capture_hello) + 128];
	struct capture_message_header h = {type, CAPTURE_CHANNEL_VERSION,
	    count};
	if (length > sizeof(buffer) - sizeof(h))
		return -1;
	memcpy(buffer, &h, sizeof(h));
	if (length != 0)
		memcpy(buffer + sizeof(h), payload, length);
	return send(sock, buffer, sizeof(h) + length, MSG_NOSIGNAL) ==
		(ssize_t)(sizeof(h) + length) ?
	    0 :
	    -1;
}

static void
send_error(int sock, const char *text)
{
	char message[120];
	(void)snprintf(message, sizeof(message), "%s", text);
	(void)send_message(sock, CAPTURE_MSG_ERROR, message,
	    strlen(message) + 1, 0);
}

static int
flush_batch(struct child_batch *b)
{
	size_t length;
	if (b->m.header.count == 0 || b->failed)
		return b->failed ? -1 : 0;
	length =
	    sizeof(b->m.header) + b->m.header.count * sizeof(b->m.records[0]);
	/* header and records are contiguous in the struct, so send in place. */
	if (send(b->sock, &b->m, length, MSG_NOSIGNAL) != (ssize_t)length)
		b->failed = 1;
	b->m.header.count = 0;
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
	capture_record_from_parse(&b->m.records[b->m.header.count++], &r,
	    (int64_t)h->ts.tv_sec, (int64_t)h->ts.tv_usec, delivered, h->caplen,
	    h->len);
	if (b->m.header.count == CAPTURE_CHANNEL_MAX_RECORDS)
		(void)flush_batch(b);
}

static int
send_stats(struct capture_io *io, int sock)
{
	struct pcap_stat ps;
	struct capture_stats_message s = {0};
	if (pcap_stats(io->handle, &ps) == 0) {
		s.received = ps.ps_recv;
		s.dropped = ps.ps_drop;
		s.interface_dropped = ps.ps_ifdrop;
		s.valid = 1;
	}
	return send_message(sock, CAPTURE_MSG_STATS, &s, sizeof(s), 0);
}

/*
 * Parent -> child messages: only START and STATS_REQUEST exist. Returns the
 * type, 0 on EOF, or -1 for anything malformed.
 */
static int
read_control(int sock)
{
	struct capture_message_header h;
	unsigned char extra[sizeof(h) + 1];
	ssize_t n = recv(sock, extra, sizeof(extra), 0);
	if (n == 0)
		return 0;
	if (n != (ssize_t)sizeof(h))
		return -1;
	memcpy(&h, extra, sizeof(h));
	if (h.version != CAPTURE_CHANNEL_VERSION || h.count != 0)
		return -1;
	return h.type == CAPTURE_MSG_START ||
		h.type == CAPTURE_MSG_STATS_REQUEST ?
	    h.type :
	    -1;
}

static void
close_other_descriptors(int keep_a, int keep_b)
{
	int max = getdtablesize();
	for (int fd = 3; fd < max; fd++)
		if (fd != keep_a && fd != keep_b)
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
#ifdef __OpenBSD__
	if (pledge(offline ? "stdio" : "stdio bpf", NULL) == -1)
		return -1;
#else
	(void)offline;
#endif
	return 0;
}

static int
child_main(struct capture_io *io, int sock, int offline,
    const struct capture_child_identity *id)
{
	static struct child_batch batch;
	struct capture_hello hello;
	struct pollfd fds[2];
	int capture_fd = offline ? -1 : capture_io_fd(io), control;
	struct timespec last_stats = {0, 0}, now;
	(void)signal(SIGINT, SIG_IGN);
	(void)signal(SIGTERM, SIG_IGN);
	(void)signal(SIGHUP, SIG_IGN);
	(void)signal(SIGPIPE, SIG_IGN);
	close_other_descriptors(sock,
	    offline ? fileno(pcap_file(io->handle)) : pcap_fileno(io->handle));
	if (restrict_child(id, offline) == -1) {
		char text[100];
		(void)snprintf(text, sizeof(text),
		    "cannot restrict capture process: %s", strerror(errno));
		send_error(sock, text);
		return 1;
	}
	hello = (struct capture_hello){capture_io_datalink(io),
	    capture_io_wait_timeout_ms(io), capture_io_effective_buffer(io),
	    (uint32_t)capture_io_filter_installed(io)};
	if (send_message(sock, CAPTURE_MSG_HELLO, &hello, sizeof(hello), 0) ==
	    -1)
		return 1;
	/* Nothing is read from the capture until the parent finishes setup. */
	for (;;) {
		control = read_control(sock);
		if (control == CAPTURE_MSG_START)
			break;
		if (control == CAPTURE_MSG_STATS_REQUEST) {
			if (send_stats(io, sock) == -1)
				return 1;
			continue;
		}
		return control == 0 ? 0 : 1;
	}
	batch.sock = sock;
	batch.dlt = capture_io_datalink(io);
	batch.m.header = (struct capture_message_header){CAPTURE_MSG_RECORDS,
	    CAPTURE_CHANNEL_VERSION, 0};
	for (;;) {
		int nfds = 0, timeout = offline ? 0 : 1000, rc;
		fds[nfds++] = (struct pollfd){sock, POLLIN, 0};
		if (capture_fd != -1)
			fds[nfds++] = (struct pollfd){capture_fd, POLLIN, 0};
		if (poll(fds, (nfds_t)nfds, timeout) == -1 && errno != EINTR)
			return 1;
		if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
			control = read_control(sock);
			if (control == 0)
				return 0; /* parent closed: normal shutdown */
			if (control != CAPTURE_MSG_STATS_REQUEST ||
			    send_stats(io, sock) == -1)
				return 1;
		}
		if (offline || capture_fd == -1 || (fds[1].revents & POLLIN)) {
			rc = pcap_dispatch(io->handle,
			    CAPTURE_CHANNEL_MAX_RECORDS, child_packet,
			    (u_char *)&batch);
			if (flush_batch(&batch) == -1)
				return 0; /* parent gone */
			if (rc < 0) {
				send_error(sock, pcap_geterr(io->handle));
				return 1;
			}
			if (offline && rc == 0) {
				if (send_message(sock, CAPTURE_MSG_END, NULL, 0,
					0) == -1)
					return 0;
				while ((control = read_control(sock)) ==
				    CAPTURE_MSG_STATS_REQUEST)
					if (send_stats(io, sock) == -1)
						return 0;
				return control == 0 ? 0 : 1;
			}
		}
		if (!offline && clock_gettime(CLOCK_MONOTONIC, &now) == 0 &&
		    now.tv_sec != last_stats.tv_sec) {
			if (send_stats(io, sock) == -1)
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
	if (geteuid() == 0 && capture_child_identity(&id) == -1) {
		fprintf(stderr,
		    "ntpgeo: user %s does not exist; install the ntpgeo "
		    "package or create it: "
		    "useradd -u 990 -g =uid -c \"ntpgeo capture\" -L daemon -d "
		    "/var/empty -s /sbin/nologin %s\n",
		    CAPTURE_CHILD_USER, CAPTURE_CHILD_USER);
		return -1;
	} else if (geteuid() != 0)
		memset(&id, 0, sizeof(id));
	if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) == -1) {
		fprintf(stderr, "ntpgeo: socketpair: %s\n", strerror(errno));
		return -1;
	}
	(void)setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
	(void)setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
	fflush(stdout);
	fflush(stderr);
	if ((child = fork()) == -1) {
		fprintf(stderr, "ntpgeo: fork: %s\n", strerror(errno));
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
		fprintf(stderr,
		    "ntpgeo: capture process pid=%ld chroot=%s user=%s\n",
		    (long)child, CAPTURE_CHILD_ROOT, id.name);
	else
		fprintf(stderr,
		    "ntpgeo: capture process pid=%ld (not root: no chroot or "
		    "user change)\n",
		    (long)child);
	*pid = child;
	*fd = sv[0];
	return 0;
}

int
capture_child_start(int fd)
{
	struct capture_message_header h = {CAPTURE_MSG_START,
	    CAPTURE_CHANNEL_VERSION, 0};
	return send(fd, &h, sizeof(h), MSG_NOSIGNAL) == (ssize_t)sizeof(h) ? 0 :
									     -1;
}

int
capture_child_reap(pid_t pid, unsigned int timeout_ms)
{
	int status;
	for (unsigned int waited = 0;; waited += 10) {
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
