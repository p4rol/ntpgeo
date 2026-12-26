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
#include <sys/wait.h>

#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
#include <util.h>

#include "../src/shutdown_report.h"

static char *
contents(FILE *stream)
{
	long length;
	assert(fflush(stream) == 0 && fseek(stream, 0, SEEK_END) == 0);
	length = ftell(stream);
	assert(length >= 0 && fseek(stream, 0, SEEK_SET) == 0);
	char *text = calloc((size_t)length + 1, 1);
	assert(text != NULL &&
	    fread(text, 1, (size_t)length, stream) == (size_t)length);
	return text;
}

static void
test_alignment(void)
{
	char *text;
	size_t i;
	struct shutdown_report_row rows[] = {shutdown_count("Zero", 0,
						 "meaning-zero"),
	    shutdown_count("Largest count", UINT64_MAX, "meaning-maximum"),
	    shutdown_text("Successful flushes", "2/3", "meaning-ratio"),
	    shutdown_milliseconds("Flush high-water", 13.0, "meaning-duration"),
	    shutdown_text("A field label longer than twenty characters",
		"A status value longer than twenty characters",
		"meaning-long")};
	const char *values[] = {"0", "18446744073709551615", "2/3", "13.000 ms",
	    "A status value longer than twenty characters"};
	FILE *stream = tmpfile();
	assert(stream != NULL);
	assert(shutdown_report_table(stream, rows, 5,
		   shutdown_report_detect_style(stream, 0)) == 0);
	text = contents(stream);
	assert(strchr(text, '\033') == NULL);
	size_t field_width = strlen(rows[4].field),
	       value_width = strlen(values[4]);
	size_t value_column = 4 + field_width + 1,
	       meaning_column = value_column + value_width + 2;
	assert(strncmp(text + 4, "Field", 5) == 0);
	assert(strncmp(text + value_column, "Value", 5) == 0);
	assert(strncmp(text + meaning_column, "Meaning", 7) == 0);
	char *line = strchr(text, '\n');
	assert(line != NULL);
	for (i = 0; i < 5; i++) {
		line++;
		assert(strncmp(line + 4, rows[i].field,
			   strlen(rows[i].field)) == 0);
		assert(strncmp(line + value_column, values[i],
			   strlen(values[i])) == 0);
		assert(strncmp(line + meaning_column, rows[i].meaning,
			   strlen(rows[i].meaning)) == 0);
		line = strchr(line, '\n');
		assert(line != NULL);
	}
	assert(line[1] == '\0');
	free(text);
	assert(fclose(stream) == 0);
}

static void
test_database_report(void)
{
	char *text;
	struct shutdown_result result = {.final_flush_submitted = 1,
	    .database_worker_stopped = 1,
	    .database_drain_complete = 1,
	    .flush_successes = 2,
	    .flush_attempts = 3,
	    .flush_highwater_ms = UINT64_MAX,
	    .payload_highwater = SIZE_MAX};
	struct shutdown_result before = result;
	FILE *stream = tmpfile();
	assert(stream != NULL &&
	    shutdown_report_database(stream, &result, SHUTDOWN_STYLE_PLAIN) ==
		0);
	text = contents(stream);
	assert(memcmp(&result, &before, sizeof(result)) == 0 &&
	    strchr(text, '\033') == NULL);
	assert(strstr(text,
		   "database drain complete=yes; persistence complete=yes") !=
	    NULL);
	const char *header = strstr(text, "    Field"),
		   *row = strstr(text, "    Flush high-water");
	assert(header != NULL && row != NULL);
	const char *meaning = strstr(header, "Meaning");
	assert(meaning != NULL);
	size_t meaning_column = (size_t)(meaning - header);
	assert(strncmp(row + meaning_column, "Longest observed flush duration",
		   31) == 0);
	assert(strstr(row, "18446744073709551615 ms") != NULL);
	free(text);
	assert(fclose(stream) == 0);
}

static void
test_terminal_style(const char *term, int no_color, int plain, int bold,
    int sandbox)
{
	if (term == NULL)
		assert(unsetenv("TERM") == 0);
	else
		assert(setenv("TERM", term, 1) == 0);
	if (no_color)
		assert(setenv("NO_COLOR", "", 1) == 0);
	else
		assert(unsetenv("NO_COLOR") == 0);
	int master, slave;
	assert(openpty(&master, &slave, NULL, NULL, NULL) == 0);
	struct termios settings;
	assert(tcgetattr(slave, &settings) == 0);
	cfmakeraw(&settings);
	assert(tcsetattr(slave, TCSANOW, &settings) == 0);
	FILE *stream = fdopen(slave, "w");
	assert(stream != NULL && setvbuf(stream, NULL, _IONBF, 0) == 0);
	struct shutdown_report_row row =
	    shutdown_count("Packets", 42, "meaning");
	enum shutdown_report_style style =
	    shutdown_report_detect_style(stream, plain);
	if (sandbox)
		assert(pledge("stdio", NULL) == 0);
	assert(shutdown_report_table(stream, &row, 1, style) == 0);
	char output[1024];
	size_t length = 0;
	int lines = 0;
	while (lines < 2) {
		ssize_t n;
		ssize_t i;
		struct pollfd descriptor = {.fd = master, .events = POLLIN};
		assert(poll(&descriptor, 1, 1000) == 1);
		n = read(master, output + length, sizeof(output) - length - 1);
		assert(n > 0);
		for (i = 0; i < n; i++)
			if (output[length + (size_t)i] == '\n')
				lines++;
		length += (size_t)n;
		assert(length < sizeof(output) - 1);
	}
	output[length] = '\0';
	assert((strstr(output, "\033[1m") != NULL) == bold);
	assert((strstr(output, "\033[0m") != NULL) == bold);
	const char *data_row = strchr(output, '\n');
	assert(data_row != NULL && strchr(data_row, '\033') == NULL);
	assert(fclose(stream) == 0 && close(master) == 0);
}

static void
test_write_failure(void)
{
	int channel[2];
	assert(pipe(channel) == 0 && close(channel[0]) == 0);
	struct sigaction ignore = {0}, original;
	ignore.sa_handler = SIG_IGN;
	sigemptyset(&ignore.sa_mask);
	assert(sigaction(SIGPIPE, &ignore, &original) == 0);
	FILE *stream = fdopen(channel[1], "w");
	assert(stream != NULL && setvbuf(stream, NULL, _IONBF, 0) == 0);
	struct shutdown_report_row row =
	    shutdown_count("Packets", 42, "meaning");
	assert(shutdown_report_table(stream, &row, 1, SHUTDOWN_STYLE_PLAIN) ==
		-1 &&
	    ferror(stream));
	(void)fclose(stream);
	assert(sigaction(SIGPIPE, &original, NULL) == 0);
}

/* The line a detached capture leaves in syslog. */
static void
test_stop_line(void)
{
	struct shutdown_result result = {.database_drain_complete = 1};
	char line[256];

	shutdown_report_line(line, sizeof(line), "SIGTERM", "12,345",
	    "01:02:03", "0", &result);
	assert(strcmp(line, "stopping (SIGTERM): 12,345 packets in 01:02:03, 0 "
			    "dropped by the kernel, 0 packets lost, database "
			    "drained") == 0);
	assert(strcmp(shutdown_report_reason(1, SIGTERM, 1),
		   "capture failed") == 0);
	assert(strcmp(shutdown_report_reason(0, SIGTERM, 0), "SIGTERM") == 0);
	assert(strcmp(shutdown_report_reason(0, SIGINT, 0), "SIGINT") == 0);
	assert(strcmp(shutdown_report_reason(0, 0, 1),
		   "end of capture file") == 0);
	assert(strcmp(shutdown_report_reason(0, 0, 0), "quit") == 0);
	result.database_drain_complete = 0;
	result.lost_packets = 7;
	shutdown_report_line(line, sizeof(line), "capture failed", "1",
	    "00:00:01", "2", &result);
	assert(strstr(line, "(capture failed)") != NULL &&
	    strstr(line, "2 dropped") != NULL &&
	    strstr(line, "7 packets lost, database NOT drained") != NULL);
}

int
main(void)
{
	pid_t child;
	assert(setenv("TERM", "xterm", 1) == 0 && unsetenv("NO_COLOR") == 0);
	test_alignment();
	test_database_report();
	test_terminal_style("xterm", 0, 0, 1, 0);
	test_terminal_style("xterm", 0, 1, 0, 0);
	test_terminal_style("xterm", 1, 0, 0, 0);
	test_terminal_style("dumb", 0, 0, 0, 0);
	test_terminal_style("", 0, 0, 0, 0);
	test_terminal_style(NULL, 0, 0, 0, 0);
	child = fork();
	assert(child >= 0);
	if (child == 0) {
		alarm(10);
		test_terminal_style("xterm", 0, 0, 1, 1);
		_exit(0);
	}
	int status;
	assert(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
	    WEXITSTATUS(status) == 0);
	test_write_failure();
	test_stop_line();
	puts("shutdown report tests passed: linked renderer, column positions, "
	     "long fields/values, UINT64 units, plain/TTY/NO_COLOR, stream "
	     "failure, immutable result");
	return 0;
}
