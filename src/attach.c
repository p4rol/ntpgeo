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
/*
 * ntpgeoctl live: the live display of a running capture, drawn from the
 * views it sends over the control socket (control_view.h). Keys work as in
 * live; i and M change the capture through the same requests as ntpgeoctl
 * tracking and ntpgeoctl memory; q detaches. Nothing here touches live
 * state: everything comes from the capture.
 */

#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <err.h>
#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "cloud_table.h"
#include "control.h"
#include "control_view.h"
#include "diagnostics.h"
#include "live_terminal.h"
#include "live_view.h"
#include "options.h"
#include "peeringdb.h"
#include "ui_context.h"

/* Requests in flight, in order: the replies come in the same order. */
#define ATTACH_ASKED 16
/* The most reads of the socket in one pass, before keys are served again. */
#define ATTACH_READS 1024

struct attach {
	struct imsgbuf ibuf;
	uint32_t asked[ATTACH_ASKED];
	size_t asked_head, asked_count;
	int view_pending;
	/* The view being received. */
	unsigned char *incoming;
	size_t incoming_size, incoming_used;
	struct control_view view;
	int have_view;
	char error[160];
	/*
	 * The kinds file this machine has, and the capture's kinds by name
	 * when that file numbers them otherwise.
	 */
	struct cloud_table *local;
	struct cloud_table named;
};

static volatile sig_atomic_t attach_signalled, attach_resized;
static int attach_detach;

static void
attach_signal(int sig)
{
	if (sig == SIGWINCH)
		attach_resized = 1;
	else
		attach_signalled = 1;
}

/* q or Ctrl-C. */
static void
attach_stop_key(void)
{
	attach_detach = 1;
}

static uint64_t
attach_now(void)
{
	struct timespec ts;

	(void)clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

__dead static void
attach_usage(void)
{
	fprintf(stderr, "usage: ntpgeoctl [-S socket] live [-o mode] "
			"[-r seconds]\n");
	exit(1);
}

static void
attach_send(struct attach *a, uint32_t type, const void *data, size_t length)
{
	if (a->asked_count == ATTACH_ASKED)
		return;
	if (imsg_compose(&a->ibuf, type, 0, 0, -1, data, length) == -1) {
		snprintf(a->error, sizeof(a->error), "imsg_compose: %s",
		    strerror(errno));
		return;
	}
	a->asked[(a->asked_head + a->asked_count) % ATTACH_ASKED] = type;
	a->asked_count++;
	if (type == CONTROL_VIEW)
		a->view_pending = 1;
}

/*
 * The kinds to show: the local file's when it declares the capture's kinds
 * in the capture's order (lookups then work too), else the capture's
 * names alone; none when the capture has none.
 */
static const struct cloud_table *
attach_kinds(struct attach *a, const struct control_view *view)
{
	size_t k;

	if (view->kind_count == 0)
		return NULL;
	if (a->local != NULL && a->local->kind_count == view->kind_count) {
		for (k = 1; k <= view->kind_count; k++)
			if (strcmp(cloud_kind_key(a->local, (int)k),
				view->kinds[k].key) != 0)
				break;
		if (k > view->kind_count)
			return a->local;
	}
	cloud_table_clear(&a->named);
	for (k = 1; k <= view->kind_count; k++)
		if (cloud_table_declare(&a->named, view->kinds[k].key,
			view->kinds[k].name, view->kinds[k].category,
			view->kinds[k].credit,
			(size_t)view->kinds[k].prefixes) == -1) {
			cloud_table_clear(&a->named);
			return NULL;
		}
	return &a->named;
}

/* A complete view replaces the one shown; another version stops. */
static void
attach_view_done(struct attach *a, struct ui_context *ui)
{
	struct control_view view;
	char other[16] = "";
	int rc;

	rc = control_view_decode(coordinator_version, a->incoming,
	    a->incoming_used, &view, other, sizeof(other));
	if (rc == CONTROL_VIEW_VERSION) {
		snprintf(a->error, sizeof(a->error),
		    "ntpgeo %s is running; this is %s", other,
		    coordinator_version);
	} else if (rc != CONTROL_VIEW_OK)
		snprintf(a->error, sizeof(a->error), "invalid view");
	if (rc != CONTROL_VIEW_OK) {
		free(a->incoming);
		a->incoming = NULL;
		return;
	}
	a->incoming = NULL;
	if (a->have_view)
		control_view_free(&a->view);
	a->view = view;
	a->have_view = 1;
	ui->clouds = attach_kinds(a, &a->view);
	ui->tracking_off = view.settings.tracking_off;
	ui->budget_now = view.settings.budget_now;
	ui->budget_max = view.settings.budget_max;
}

static void
attach_message(struct attach *a, struct imsg *imsg, struct ui_context *ui,
    struct live_terminal *t)
{
	struct control_end end;
	uint64_t size;
	uint32_t asked;
	size_t length = imsg_get_len(imsg);

	switch (imsg_get_type(imsg)) {
	case CONTROL_VIEW_SIZE:
		if (imsg_get_data(imsg, &size, sizeof(size)) == -1 ||
		    size == 0 || size > CONTROL_VIEW_BYTES_MAX) {
			snprintf(a->error, sizeof(a->error), "invalid view");
			return;
		}
		free(a->incoming);
		if ((a->incoming = malloc((size_t)size)) == NULL) {
			snprintf(a->error, sizeof(a->error), "out of memory");
			return;
		}
		a->incoming_size = (size_t)size;
		a->incoming_used = 0;
		return;
	case CONTROL_VIEW_DATA:
		if (a->incoming == NULL ||
		    length > a->incoming_size - a->incoming_used ||
		    imsg_get_data(imsg, a->incoming + a->incoming_used,
			length) == -1) {
			snprintf(a->error, sizeof(a->error), "invalid view");
			return;
		}
		a->incoming_used += length;
		return;
	case CONTROL_END:
		if (a->asked_count == 0 ||
		    imsg_get_data(imsg, &end, sizeof(end)) == -1) {
			snprintf(a->error, sizeof(a->error), "invalid reply");
			return;
		}
		asked = a->asked[a->asked_head];
		a->asked_head = (a->asked_head + 1) % ATTACH_ASKED;
		a->asked_count--;
		t->redraw_requested = 1;
		if (asked != CONTROL_VIEW)
			return;
		a->view_pending = 0;
		if (end.result == 0 && a->incoming != NULL &&
		    a->incoming_used == a->incoming_size)
			attach_view_done(a, ui);
		return;
	case CONTROL_CLOSING:
		/* Why capture is closing the connection: the last message. */
		if (imsg_get_data(imsg, &end, sizeof(end)) == -1) {
			snprintf(a->error, sizeof(a->error), "invalid reply");
			return;
		}
		end.message[sizeof(end.message) - 1] = '\0';
		if (end.result == CONTROL_CLOSING_STOP)
			strlcpy(a->error, "capture stopped", sizeof(a->error));
		else
			snprintf(a->error, sizeof(a->error),
			    "capture closed the connection: %s", end.message);
		return;
	default:
		snprintf(a->error, sizeof(a->error), "unexpected reply %u",
		    imsg_get_type(imsg));
	}
}

/*
 * Reads all the capture has sent so far, up to ATTACH_READS reads, so a
 * view of megabytes arrives in a few passes however often keys redraw
 * (until 3.92.0 one read a pass: a held key kept a view from arriving,
 * and capture closed the connection). 0, or -1 when the connection ended.
 */
static int
attach_read(struct attach *a, struct ui_context *ui, struct live_terminal *t,
    int fd)
{
	struct imsg imsg;
	ssize_t n;
	int reads, waiting;

	for (reads = 0; reads < ATTACH_READS && a->error[0] == '\0';
	    reads++) {
		if ((n = imsgbuf_read(&a->ibuf)) == 0) {
			/* Capture says why it closes; this is without that. */
			strlcpy(a->error, "connection to the capture lost",
			    sizeof(a->error));
			return -1;
		}
		if (n == -1) {
			if (errno == EAGAIN || errno == EINTR)
				return 0;
			snprintf(a->error, sizeof(a->error), "read: %s",
			    strerror(errno));
			return -1;
		}
		while (a->error[0] == '\0') {
			if ((n = imsgbuf_get(&a->ibuf, &imsg)) == -1) {
				strlcpy(a->error, "invalid reply",
				    sizeof(a->error));
				return -1;
			}
			if (n == 0)
				break;
			attach_message(a, &imsg, ui, t);
			imsg_free(&imsg);
		}
		/* imsgbuf_read says 1 for "nothing yet" too: ask the socket. */
		if (ioctl(fd, FIONREAD, &waiting) == -1 || waiting <= 0)
			break;
	}
	return a->error[0] != '\0' ? -1 : 0;
}

/* The changes i and M asked for go to the capture. */
static void
attach_requests(struct attach *a, struct ui_context *ui)
{
	struct control_set set;

	if (ui->request_tracking != 0) {
		set.value = ui->request_tracking == 2;
		attach_send(a, CONTROL_TRACKING, &set, sizeof(set));
		ui->request_tracking = 0;
	}
	if (ui->request_budget != 0) {
		set.value = ui->request_budget;
		attach_send(a, CONTROL_MEMORY, &set, sizeof(set));
		ui->request_budget = 0;
	}
}

static void
attach_draw(struct attach *a, struct live_terminal *t, int mode)
{
	struct live_view_sample sample;

	if (!a->have_view || t->output_disabled)
		return;
	sample = a->view.sample;
	/* Same machine, same clocks: ages keep moving between views. */
	sample.wall_now = time(NULL);
	sample.monotonic_now = attach_now();
	sample.version = coordinator_version;
	sample.plain = mode == OUTPUT_PLAIN;
	sample.auto_layout = mode == OUTPUT_AUTO;
	sample.compact_layout = mode == OUTPUT_COMPACT || mode == OUTPUT_PLAIN;
	live_view_render(t, &sample, a->view.snapshot, &a->view.health);
	t->redraw_requested = 0;
}

static int
attach_connect(const char *path)
{
	struct sockaddr_un sun;
	int fd;

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	if (strlcpy(sun.sun_path, path, sizeof(sun.sun_path)) >=
	    sizeof(sun.sun_path))
		errx(1, "socket name too long");
	if ((fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0)) == -1)
		err(1, "socket");
	/* Room for a view to come in a few reads; the default if refused. */
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF,
	    &(int){CONTROL_SOCKET_BUFFER}, sizeof(int));
	if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == -1)
		err(1, "connect: %s", path);
	return fd;
}

static void
attach_options(int argc, char **argv, int *mode, int *refresh)
{
	const char *errstr;
	int ch;

	optreset = 1;
	optind = 1;
	while ((ch = getopt(argc, argv, "o:r:")) != -1) {
		switch (ch) {
		case 'o':
			if (strcmp(optarg, "auto") == 0)
				*mode = OUTPUT_AUTO;
			else if (strcmp(optarg, "compact") == 0)
				*mode = OUTPUT_COMPACT;
			else if (strcmp(optarg, "full") == 0)
				*mode = OUTPUT_FULL;
			else if (strcmp(optarg, "plain") == 0)
				*mode = OUTPUT_PLAIN;
			else
				attach_usage();
			break;
		case 'r':
			/*
			 * Capture closes a connection that neither asks nor
			 * takes anything for 10 s: 5 leaves room.
			 */
			*refresh = (int)strtonum(optarg, 1, 5, &errstr);
			if (errstr != NULL)
				errx(1, "refresh must be 1 to 5 seconds");
			break;
		default:
			attach_usage();
		}
	}
	if (optind != argc)
		attach_usage();
}

/* One pass: ask, draw, wait for the keyboard, the socket or the terminal. */
static void
attach_pass(struct attach *a, struct live_terminal *t, struct ui_context *ui,
    int fd, int mode, uint64_t *next, uint64_t refresh_ns)
{
	struct pollfd pfd[3];
	nfds_t n = 0;
	int keyboard = -1, out = -1, timeout;
	uint64_t now = attach_now();

	if (!a->view_pending && now >= *next) {
		attach_send(a, CONTROL_VIEW, NULL, 0);
		*next = now + refresh_ns;
	}
	attach_requests(a, ui);
	if (attach_resized) {
		attach_resized = 0;
		t->resize_requested = 1;
	}
	if (t->redraw_requested || t->resize_requested)
		attach_draw(a, t, mode);
	pfd[n++] = (struct pollfd){fd,
	    (short)(POLLIN | (imsgbuf_queuelen(&a->ibuf) > 0 ? POLLOUT : 0)),
	    0};
	if (t->tty_enabled) {
		keyboard = (int)n;
		pfd[n++] = (struct pollfd){STDIN_FILENO, POLLIN, 0};
	}
	if (live_terminal_output_pollfd(t, &pfd[n]))
		out = (int)n++;
	timeout = *next > now ? (int)((*next - now) / 1000000ULL) + 1 : 0;
	if (poll(pfd, n, timeout > 1000 ? 1000 : timeout) == -1) {
		if (errno != EINTR)
			snprintf(a->error, sizeof(a->error), "poll: %s",
			    strerror(errno));
		return;
	}
	if (keyboard != -1 && (pfd[keyboard].revents & (POLLIN | POLLHUP)))
		live_terminal_keyboard_poll(t, attach_now());
	if ((pfd[0].revents & POLLOUT) && imsgbuf_write(&a->ibuf) == -1)
		snprintf(a->error, sizeof(a->error), "write: %s",
		    strerror(errno));
	if (pfd[0].revents & (POLLIN | POLLHUP | POLLERR))
		(void)attach_read(a, ui, t, fd);
	if (out != -1)
		(void)live_terminal_output_dispatch(t, pfd[out].revents);
}

/*
 * Run as root (doas), nothing is parsed with root: become _ntpgeo, the
 * user that writes the files read next, so a parser bug gains nothing
 * new; nobody where there is no _ntpgeo (a source install).
 */
static void
attach_drop_root(void)
{
	struct passwd *pw;

	if (geteuid() != 0)
		return;
	if ((pw = getpwnam("_ntpgeo")) == NULL &&
	    (pw = getpwnam("nobody")) == NULL)
		errx(1, "no _ntpgeo or nobody user to run as");
	if (setgroups(1, &pw->pw_gid) == -1 ||
	    setresgid(pw->pw_gid, pw->pw_gid, pw->pw_gid) == -1 ||
	    setresuid(pw->pw_uid, pw->pw_uid, pw->pw_uid) == -1)
		err(1, "cannot drop privileges");
	if (setuid(0) != -1 || geteuid() == 0)
		errx(1, "cannot drop privileges: root still reachable");
}

/* Only the directory of a file to read is visible, read-only. */
static void
attach_unveil(const char *path)
{
	char dir[PATH_MAX], *slash;

	if (strcmp(path, "off") == 0)
		return;
	if (strlcpy(dir, path, sizeof(dir)) >= sizeof(dir))
		errx(1, "%s: name too long", path);
	if ((slash = strrchr(dir, '/')) == NULL)
		strlcpy(dir, ".", sizeof(dir));
	else if (slash == dir)
		slash[1] = '\0';
	else
		*slash = '\0';
	if (unveil(dir, "r") == -1 && errno != ENOENT)
		err(1, "unveil %s", dir);
}

/*
 * The PeeringDB names and address kinds the capture uses, from its
 * configuration (root's file, read as root); the two data files are read
 * without root and with only their directories visible. A table that does
 * not load is left out of the display.
 */
static void
attach_tables(const char *conf_path, int explicit_conf,
    struct peeringdb_table *names, struct cloud_table *kinds)
{
	struct options o = OPTIONS_INITIALIZER;
	char error[256];

	if (parse_config(conf_path, explicit_conf, &o) == -1)
		exit(1);
	attach_drop_root();
	attach_unveil(o.peeringdb_path);
	attach_unveil(o.cloud_path);
	if (unveil(NULL, NULL) == -1)
		err(1, "unveil");
	if (pledge("stdio rpath tty", NULL) == -1)
		err(1, "pledge");
	memset(names, 0, sizeof(*names));
	memset(kinds, 0, sizeof(*kinds));
	if (strcmp(o.peeringdb_path, "off") != 0 &&
	    peeringdb_load(names, o.peeringdb_path, error, sizeof(error)) ==
		-1)
		peeringdb_clear(names);
	if (strcmp(o.cloud_path, "off") != 0 &&
	    cloud_table_load(kinds, o.cloud_path, error, sizeof(error)) == -1)
		cloud_table_clear(kinds);
}

int
ctl_live(const char *path, const char *conf_path, int explicit_conf,
    int argc, char **argv)
{
	static struct attach a;
	struct live_terminal t = LIVE_TERMINAL_INITIALIZER;
	struct ui_context ui;
	struct diagnostic_sink diagnostics;
	struct peeringdb_table names;
	struct cloud_table kinds;
	struct sigaction action;
	int fd, mode = OUTPUT_AUTO, refresh = 2;
	uint64_t next = 0;

	attach_options(argc, argv, &mode, &refresh);
	fd = attach_connect(path);
	if (imsgbuf_init(&a.ibuf, fd) == -1)
		err(1, NULL);
	/* Both files are readable by all; the capture reads the same ones. */
	attach_tables(conf_path, explicit_conf, &names, &kinds);
	ui_context_init(&ui);
	ui.attached = 1;
	ui.peeringdb = names.count != 0 ? &names : NULL;
	a.local = kinds.count != 0 ? &kinds : NULL;
	/* Until the first view says which kinds the capture has. */
	ui.clouds = NULL;
	diagnostic_init(&diagnostics);
	live_terminal_attach(&t, &ui, &diagnostics, attach_stop_key,
	    mode == OUTPUT_PLAIN);
	t.stdin_tty = isatty(STDIN_FILENO);
	t.stdout_tty = isatty(STDOUT_FILENO);
	ui_output_init(&t.output);
	memset(&action, 0, sizeof(action));
	action.sa_handler = attach_signal;
	sigemptyset(&action.sa_mask);
	sigaction(SIGINT, &action, NULL);
	sigaction(SIGTERM, &action, NULL);
	sigaction(SIGWINCH, &action, NULL);
	action.sa_handler = SIG_IGN;
	sigaction(SIGPIPE, &action, NULL);
	if (live_terminal_setup(&t) == -1)
		err(1, "terminal");
	if (pledge("stdio tty", NULL) == -1)
		err(1, "pledge");
	while (!attach_signalled && !attach_detach && a.error[0] == '\0')
		attach_pass(&a, &t, &ui, fd, mode, &next,
		    (uint64_t)refresh * 1000000000ULL);
	live_terminal_restore(&t);
	if (!t.output_disabled && t.stdout_tty)
		printf("\n");
	ui_output_destroy(&t.output);
	if (a.have_view)
		control_view_free(&a.view);
	cloud_table_clear(&a.named);
	free(a.incoming);
	imsgbuf_clear(&a.ibuf);
	close(fd);
	if (a.error[0] != '\0')
		warnx("%s", a.error);
	return a.error[0] != '\0' && strcmp(a.error, "capture stopped") != 0;
}
