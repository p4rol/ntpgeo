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
 * ntpgeo.conf: every keyword, quoting and comments, each error with its
 * line number, a missing file, and the command line overriding the file.
 */
#include <sys/socket.h>
#include <sys/stat.h>

#include <assert.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/options.h"

static char conf_path[] = "/tmp/ntpgeo-conf.XXXXXXXX";
static char log_path[] = "/tmp/ntpgeo-conf-log.XXXXXXXX";
static char messages[4096];

static void
write_conf(const char *text)
{
	FILE *f = fopen(conf_path, "w");

	assert(f != NULL);
	assert(fputs(text, f) >= 0);
	assert(fclose(f) == 0);
}

/* Parses text into fresh options; what was logged lands in messages. */
static int
parse(const char *text, struct options *o)
{
	FILE *f;
	size_t n;
	int result, saved, fd;

	write_conf(text);
	options_init(o);
	fflush(stderr);
	assert((saved = dup(STDERR_FILENO)) != -1);
	assert((fd = open(log_path, O_WRONLY | O_TRUNC)) != -1);
	assert(dup2(fd, STDERR_FILENO) != -1);
	close(fd);
	result = parse_config(conf_path, 1, o);
	fflush(stderr);
	assert(dup2(saved, STDERR_FILENO) != -1);
	close(saved);
	f = fopen(log_path, "r");
	assert(f != NULL);
	n = fread(messages, 1, sizeof(messages) - 1, f);
	messages[n] = '\0';
	fclose(f);
	return result;
}

/* text fails, and the message names line and says what. */
static void
fails(const char *text, int line, const char *what)
{
	struct options o;
	char where[64];

	assert(parse(text, &o) == -1);
	snprintf(where, sizeof(where), "%s:%d: ", conf_path, line);
	if (strstr(messages, where) == NULL || strstr(messages, what) == NULL) {
		fprintf(stdout, "expected \"%s\" and \"%s\" in: %s\n", where,
		    what, messages);
		abort();
	}
}

static void
test_settings(void)
{
	struct options o;

	assert(parse("# ntpgeo.conf\n"
		     "\n"
		     "capture on em0\n"
		     "capture buffer 32M\n"
		     "capture database \"/var/db/ntpgeo/test.db\"  # quoted\n"
		     "capture retention 30 days\n"
		     "country database /var/db/geo/country.mmdb\n"
		     "network database off\n"
		     "network database from \"https://example.org/a.tsv.gz\"\n"
		     "network names \"/var/db/names.tsv\"\n"
		     "address tracking no\n"
		     "address max-memory 2G\n"
		     "kind database off\n"
		     "registry database off\n",
	    &o) == 0);
	assert(strcmp(o.iface_name, "em0") == 0);
	assert(o.bpf_buffer_size == 32U * 1024 * 1024 && o.bpf_buffer_set);
	assert(strcmp(o.db_path, "/var/db/ntpgeo/test.db") == 0);
	assert(o.retention_minutes == 30 * 24 * 60);
	assert(strcmp(o.geoip_path, "/var/db/geo/country.mmdb") == 0 &&
	    o.geoip_set);
	assert(strcmp(o.asn_mode, "off") == 0);
	assert(strcmp(o.asn_url, "https://example.org/a.tsv.gz") == 0);
	assert(strcmp(o.peeringdb_path, "/var/db/names.tsv") == 0);
	assert(o.no_tracking == 1);
	assert(o.memory_budget == 2ULL << 30);
	assert(strcmp(o.cloud_path, "off") == 0);
	assert(strcmp(o.registry_path, "off") == 0);

	/* Defaults stay for what is not set; hours, a plain byte count. */
	assert(parse("capture retention 36 hours\n"
		     "address max-memory 16777216\n"
		     "address tracking yes\n",
	    &o) == 0);
	assert(o.retention_minutes == 36 * 60);
	assert(o.memory_budget == 16777216);
	assert(o.no_tracking == 0);
	assert(strcmp(o.db_path, DEFAULT_DB) == 0);
	/* No built-in interface since 3.84.0: it depends on the setup. */
	assert(o.iface_name[0] == '\0' && !o.geoip_set);

	/* A line continued with a backslash; an empty file. */
	assert(parse("capture \\\n  retention 1 day\n", &o) == 0 &&
	    o.retention_minutes == 24 * 60);
	assert(parse("", &o) == 0);
}

static void
test_errors(void)
{
	fails("capture on em0\nbogus line\n", 2, "syntax error");
	fails("\n\naddress tracking maybe\n", 3, "syntax error");
	fails("capture on em0\ncapture on em1\n", 2, "set twice");
	fails("capture buffer 16X\n", 1, "invalid size");
	fails("capture buffer 0\n", 1, "size must be positive");
	fails("capture buffer 4G\n", 1, "at most 2G");
	fails("address max-memory 1M\n", 1, "16M or more");
	fails("capture retention 12 hours\n", 1, "1 to 400 days");
	fails("capture retention 401 days\n", 1, "1 to 400 days");
	fails("capture retention 0 days\n", 1, "1 to 400 days");
	fails("capture retention 7\n", 1, "syntax error");
	fails("network database from \"http://example.org/a\"\n", 1,
	    "https://");
	fails("capture database \"\"\n", 1, "empty");
	/* An empty name would get past capture's missing-interface check. */
	fails("capture on \"\"\n", 1, "interface: empty");
	fails("country database\n", 1, "syntax error");
	fails("capture database \"/never/closed\n", 1, "quoted string");
	/* Errors on several lines are all reported. */
	fails("capture on em0\nnonsense\ncapture on em1\n", 3, "set twice");
	assert(strstr(messages, ":2: syntax error") != NULL);
}

static void
test_missing(void)
{
	struct options o;

	options_init(&o);
	assert(parse_config("/nonexistent/ntpgeo.conf", 0, &o) == 0);
	assert(parse_config("/nonexistent/ntpgeo.conf", 1, &o) == -1);
}

/* A configuration others can change is refused, whatever it says. */
static void
test_writable(void)
{
	struct options o;

	write_conf("capture on em0\n");
	assert(chmod(conf_path, 0664) == 0);
	options_init(&o);
	assert(parse_config(conf_path, 1, &o) == -1);
	assert(chmod(conf_path, 0646) == 0);
	assert(parse_config(conf_path, 1, &o) == -1);
	assert(chmod(conf_path, 0600) == 0);
	assert(parse("capture on em0\n", &o) == 0);
}

/* argv as options_parse sees it. */
static int
run(struct options *o, int *status, const char *a0, const char *a1,
    const char *a2, const char *a3, const char *a4, const char *a5)
{
	char *argv[8] = {"ntpgeo", (char *)a0, (char *)a1, (char *)a2,
	    (char *)a3, (char *)a4, (char *)a5, NULL};
	int argc = 1;

	while (argc < 7 && argv[argc] != NULL)
		argc++;
	options_init(o);
	return options_parse(o, argc, argv, "test", status);
}

static void
test_command_line(void)
{
	struct options o;
	int status;

	write_conf("capture on em0\n"
		   "capture database /tmp/from-file.db\n"
		   "address tracking no\n"
		   "capture retention 2 days\n");
	/* The file applies to every command; -D overrides it. */
	assert(run(&o, &status, "status", "-f", conf_path, NULL, NULL,
		   NULL) == 0);
	assert(strcmp(o.db_path, "/tmp/from-file.db") == 0 &&
	    o.retention_minutes == 2 * 24 * 60);
	assert(run(&o, &status, "status", "-D", "/tmp/flag.db", "-f",
		   conf_path, NULL) == 0);
	assert(strcmp(o.db_path, "/tmp/flag.db") == 0);
	assert(run(&o, &status, "capture", "-f", conf_path, "-K", "36h",
		   NULL) == 0);
	assert(o.no_tracking == 1 && o.retention_minutes == 36 * 60);
	assert(o.command == COMMAND_CAPTURE);
	assert(strcmp(o.iface_name, "em0") == 0);
	/* -i overrides capture on. */
	assert(run(&o, &status, "live", "-f", conf_path, "-i", "em1",
		   NULL) == 0);
	assert(o.command == COMMAND_LIVE && strcmp(o.iface_name, "em1") == 0);

	/* -n checks the file and stops, with or without a command. */
	assert(run(&o, &status, "-n", "-f", conf_path, NULL, NULL, NULL) ==
	    -1);
	assert(status == 0);
	assert(run(&o, &status, "capture", "-n", "-f", conf_path, NULL,
		   NULL) == -1);
	assert(status == 0);
	write_conf("bogus\n");
	assert(run(&o, &status, "-n", "-f", conf_path, NULL, NULL, NULL) ==
	    -1);
	assert(status == 1);
	assert(run(&o, &status, "-f", "/nonexistent/x.conf", "-n", NULL,
		   NULL, NULL) == -1);
	assert(status == 1);

	/* The letters' old meanings are explained. */
	assert(run(&o, &status, "stats", "1h", "-f", "4", NULL, NULL) == -1);
	assert(status == 1);
	assert(run(&o, &status, "top", "-n", "5", NULL, NULL, NULL) == -1);
	assert(status == 1);
	/* Their new letters. */
	assert(run(&o, &status, "stats", "1h", "-6", "-f",
		   "/nonexistent/no-default.conf", NULL) == -1);
	assert(run(&o, &status, "stats", "1h", "-6", NULL, NULL, NULL) == 0);
	assert(o.filter_family == AF_INET6);
	assert(run(&o, &status, "top", "-l", "5", NULL, NULL, NULL) == 0 &&
	    o.limit == 5);
	/* population and -R went in 3.94.0. */
	assert(run(&o, &status, "population", NULL, NULL, NULL, NULL,
		   NULL) == -1 &&
	    status == 1);
	assert(run(&o, &status, "stats", "1h", "-R",
		   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", NULL, NULL) == -1 &&
	    status == 1);
	assert(run(&o, &status, "top", "-c", "US", NULL, NULL, NULL) == -1 &&
	    status == 1);
	/* -K and -S are for capture and live. */
	assert(run(&o, &status, "top", "-K", "2d", NULL, NULL, NULL) == -1);
	assert(run(&o, &status, "status", "-S", "/tmp/x.sock", NULL, NULL,
		   NULL) == -1);
	assert(run(&o, &status, "live", "-K", "12h", NULL, NULL, NULL) ==
	    -1);
}

/*
 * No built-in interface (3.84.0): capture and live stop without one; -i,
 * -F, the reports and -n do not need the file to name one.
 */
static void
test_no_interface(void)
{
	struct options o;
	int status;

	write_conf("capture retention 2 days\n");
	assert(run(&o, &status, "capture", "-f", conf_path, NULL, NULL,
		   NULL) == -1);
	assert(status == 1);
	assert(run(&o, &status, "live", "-f", conf_path, NULL, NULL, NULL) ==
	    -1);
	assert(status == 1);
	assert(run(&o, &status, "capture", "-f", conf_path, "-i", "em0",
		   NULL) == 0);
	assert(run(&o, &status, "live", "-f", conf_path, "-F",
		   "/tmp/trace.pcap", NULL) == 0);
	assert(o.iface_name[0] == '\0');
	assert(run(&o, &status, "status", "-f", conf_path, NULL, NULL,
		   NULL) == 0);
	assert(run(&o, &status, "-n", "-f", conf_path, NULL, NULL, NULL) ==
	    -1);
	assert(status == 0);
}

int
main(void)
{
	int fd;

	assert((fd = mkstemp(conf_path)) != -1);
	close(fd);
	assert((fd = mkstemp(log_path)) != -1);
	close(fd);
	test_settings();
	test_errors();
	test_missing();
	test_writable();
	test_command_line();
	test_no_interface();
	unlink(conf_path);
	unlink(log_path);
	printf("configuration tests passed: keywords, errors with line "
	       "numbers, missing file, command line precedence, -n, no "
	       "built-in interface\n");
	return 0;
}
