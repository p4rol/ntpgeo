#include <sys/wait.h>

#include <assert.h>

#include "../coordinator.h"
#include "coordinator_fixture.h"

enum shutdown_case {
	NORMAL,
	WRITE_FAILURE,
	HANDOFF_REJECTED,
	CANCELLED,
	CAPTURE_FAILURE,
	RECOVERED_REJECTION,
	EARLIER_LOSS,
	INTERRUPTED,
	TERMINATED
};

static sqlite3_int64
stored_packets(void)
{
	sqlite3_stmt *statement = NULL;
	assert(sqlite3_prepare_v2(history_session.database_state.handle,
		   "SELECT COALESCE(SUM(packets),0) FROM traffic", -1,
		   &statement, NULL) == SQLITE_OK);
	assert(sqlite3_step(statement) == SQLITE_ROW);
	sqlite3_int64 value = sqlite3_column_int64(statement, 0);
	assert(sqlite3_finalize(statement) == SQLITE_OK);
	return value;
}

static int
child_shutdown(enum shutdown_case scenario)
{
	uint64_t started;
	alarm(15);
	strlcpy(options.db_path, ":memory:", sizeof(options.db_path));
	assert(db_open() == 0);
	accounting.mem_minute = now_minute();
	capture_start_ns = monotonic_ns();
	session_flush_begin(&history_session, realtime_us(), capture_start_ns);
	strlcpy(accounting.mem[0].code, "US", CODELEN);
	accounting.mem[0].total = accounting.mem[0].v4 =
	    accounting.packets_accounted = 9;
	if (scenario == WRITE_FAILURE)
		assert(db_exec("CREATE TRIGGER fail_job BEFORE INSERT ON "
			       "capture_minute "
			       "BEGIN SELECT RAISE(ABORT,'shutdown fixture'); "
			       "END;") == 0);
	if (scenario == CANCELLED)
		assert(db_exec("CREATE TRIGGER long_sql BEFORE INSERT ON "
			       "capture_session BEGIN "
			       "SELECT sum(x) FROM (WITH RECURSIVE n(x) "
			       "AS(VALUES(1) UNION ALL "
			       "SELECT x+1 FROM n WHERE x<1000000000) SELECT x "
			       "FROM n); END;") == 0);
	if (scenario == RECOVERED_REJECTION) {
		history_session.db_writer_context.queue.queued_bytes =
		    DB_PAYLOAD_BYTE_LIMIT;
		assert(session_flush_counters(&history_session, 0) == -1 &&
		    accounting.mem[0].total == 9);
		history_session.db_writer_context.queue.queued_bytes = 0;
	}
	if (scenario == EARLIER_LOSS) {
		history_session.db_jobs_dropped = 1;
		history_session.db_packets_lost = 2;
	}
	if (scenario == CANCELLED)
		assert(session_flush_enqueue(&history_session, 0) == 0);
	db_writer_context_set_processor(&history_session.db_writer_context,
	    session_flush_process, &history_session);
	assert(db_writer_start(&history_session.db_writer_context.queue,
		   db_writer_worker, &history_session.db_writer_context) == 0);
	if (scenario == EARLIER_LOSS) {
		history_session.db_writer_context.queue.result.discarded = 1;
		history_session.db_writer_context.queue.result.lost_packets = 2;
	}
	if (scenario == HANDOFF_REJECTED)
		history_session.db_writer_context.queue.stop_requested = 1;
	if (scenario == CANCELLED) {
		uint64_t deadline = monotonic_ns() + 1000000000ULL;
		int active;
		do {
			ts_mutex_lock(
			    &history_session.db_writer_context.queue.lock);
			active =
			    history_session.db_writer_context.queue.worker_busy;
			ts_mutex_unlock(
			    &history_session.db_writer_context.queue.lock);
			if (!active)
				sqlite3_sleep(1);
		} while (!active && monotonic_ns() < deadline);
		assert(active);
	}
	if (scenario == NORMAL) {
		/*
		 * The production analysis service, started exactly as main()
		 * does.
		 */
		assert(analysis_bridge_prepare(&analysis_state) == 0);
		assert(analysis_worker_init_loop(&analysis_state
						     .analysis_worker_state,
			   analysis_runtime_iteration,
			   &analysis_state.analysis_runtime_state,
			   ANALYSIS_INTERVAL) == 0);
		assert(analysis_worker_start(
			   &analysis_state.analysis_worker_state) == 0);
	}
	if (scenario == INTERRUPTED || scenario == TERMINATED) {
		int sig = scenario == INTERRUPTED ? SIGINT : SIGTERM;
		struct sigaction action = {0};
		action.sa_handler = on_signal;
		sigemptyset(&action.sa_mask);
		assert(sigaction(sig, &action, NULL) == 0 && raise(sig) == 0);
		assert(stop_requested);
	}
	started = monotonic_ns();
	struct shutdown_result result =
	    finish_capture_state(scenario == CAPTURE_FAILURE,
		scenario == CANCELLED ? 20 : 1000);
	assert(result.database_worker_stopped &&
	    !history_session.db_writer_context.queue.worker_started &&
	    !analysis_state.analysis_worker_state.service.initialized);
	assert(history_session.db_writer_context.queue.count == 0 &&
	    !history_session.db_writer_context.queue.worker_busy);
	assert(result.final_flush_submitted == (scenario != HANDOFF_REJECTED));
	int expected_failure = scenario == WRITE_FAILURE ||
	    scenario == HANDOFF_REJECTED || scenario == CANCELLED ||
	    scenario == CAPTURE_FAILURE || scenario == EARLIER_LOSS;
	if (shutdown_exit_status(&result) != expected_failure)
		fprintf(stderr,
		    "shutdown status mismatch scenario=%d status=%d "
		    "expected=%d final=%d worker=%d drain=%d cancel=%d "
		    "failed=%llu lost=%llu\n",
		    scenario, shutdown_exit_status(&result), expected_failure,
		    result.final_flush_submitted,
		    result.database_worker_stopped,
		    result.database_drain_complete, result.database_cancelled,
		    (unsigned long long)result.write_failures,
		    (unsigned long long)result.lost_jobs);
	assert(shutdown_exit_status(&result) == expected_failure);
	assert(result.database_cancelled == (scenario == CANCELLED));
	assert(result.database_drain_complete == (scenario != CANCELLED));
	assert(result.capture_failed == (scenario == CAPTURE_FAILURE));
	diagnostic_flush(&diagnostic_events, stderr);
	if (scenario == WRITE_FAILURE || scenario == CANCELLED) {
		assert(result.write_failures == 1 &&
		    result.lost_jobs == (scenario == CANCELLED ? 2U : 1U) &&
		    result.lost_packets == 9);
		assert(result.flush_successes == 0 && stored_packets() == 0);
	} else if (scenario == HANDOFF_REJECTED) {
		assert(result.write_failures == 0 && result.lost_jobs == 0 &&
		    result.lost_packets == 0);
		assert(result.flush_successes == 0 && stored_packets() == 0);
	} else {
		assert(result.write_failures == 0 &&
		    result.flush_successes == 1 && stored_packets() == 9);
		if (scenario == RECOVERED_REJECTION)
			assert(result.flush_failures == 1 &&
			    result.queue_rejections == 1 &&
			    result.lost_jobs == 0);
	}
	if (scenario == CANCELLED)
		assert(monotonic_ns() - started < 2000000000ULL);
	/*
	 * Rendering must use only the frozen result, even if later globals
	 * differ.
	 */
	history_session.db_write_failures = 777;
	history_session.db_payload_highwater = 777;
	history_session.db_flush_highwater_ms = 777;
	assert(shutdown_report_database(stderr, &result,
		   SHUTDOWN_STYLE_PLAIN) == 0);
	int status = shutdown_exit_status(&result);
	capture_close();
	db_close();
	alarm(0);
	return status;
}

static void
check_broken_live_pipe(void)
{
	int status;
	pid_t child = fork();
	assert(child >= 0);
	if (child == 0) {
		int channel[2];
		struct live_frame frame = {.data = "live frame\n",
		    .length = 11};
		alarm(5);
		capture_signals_setup();
		assert(pipe(channel) == 0);
		assert(close(channel[0]) == 0);
		assert(dup2(channel[1], STDOUT_FILENO) == STDOUT_FILENO);
		assert(close(channel[1]) == 0);
		ui_output_init(&terminal.output);
		diagnostic_init(&diagnostic_events);
		assert(live_terminal_write_frame(&terminal, &frame) == -1 &&
		    terminal.output_disabled);
		assert(terminal.output.write_failures == 1 &&
		    !ui_output_pending(&terminal.output));
		assert(diagnostic_events.count == 1 && !stop_requested);
		/*
		 * Capture scheduling continues after disabling the disconnected
		 * display.
		 */
		capture_schedule_init(&capture_schedule, 1, 0);
		assert(capture_schedule_due(&capture_schedule, 2, 1));
		capture_schedule_begin(&capture_schedule, 2);
		assert(capture_schedule.service_deadline ==
		    2 + CAPTURE_SERVICE_NS);
		diagnostic_destroy(&diagnostic_events);
		ui_output_destroy(&terminal.output);
		_exit(0);
	}
	assert(waitpid(child, &status, 0) == child);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void
check_shutdown(enum shutdown_case scenario)
{
	pid_t child;
	int channel[2];
	assert(pipe(channel) == 0);
	child = fork();
	assert(child >= 0);
	if (child == 0) {
		assert(close(channel[0]) == 0);
		assert(dup2(channel[1], STDERR_FILENO) == STDERR_FILENO);
		assert(close(channel[1]) == 0);
		_exit(child_shutdown(scenario));
	}
	assert(close(channel[1]) == 0);
	char output[16384];
	size_t length = 0;
	for (;;) {
		ssize_t n = read(channel[0], output + length,
		    sizeof(output) - 1 - length);
		if (n < 0 && errno == EINTR)
			continue;
		assert(n >= 0);
		if (n == 0)
			break;
		length += (size_t)n;
		assert(length < sizeof(output) - 1);
	}
	output[length] = '\0';
	assert(close(channel[0]) == 0);
	int status;
	assert(waitpid(child, &status, 0) == child);
	if (!WIFEXITED(status))
		fprintf(stderr, "%s", output);
	assert(WIFEXITED(status));
	int persistence_failed = scenario == WRITE_FAILURE ||
	    scenario == HANDOFF_REJECTED || scenario == CANCELLED ||
	    scenario == EARLIER_LOSS;
	assert(WEXITSTATUS(status) ==
	    (persistence_failed || scenario == CAPTURE_FAILURE));
	const char *report =
	    strstr(output, "ntpgeo: database shutdown report\n");
	assert(report != NULL &&
	    strstr(report + 1, "ntpgeo: database shutdown report\n") == NULL);
	assert(strstr(output,
		   persistence_failed ? "persistence complete=no" :
					"persistence complete=yes") != NULL);
	assert(
	    strstr(output,
		scenario == CANCELLED ? "database drain complete=no" :
					"database drain complete=yes") != NULL);
	assert(strstr(output, "777") == NULL);
	assert(strstr(output, "cannot rollback - no transaction is active") ==
	    NULL);
	const char *failure = strstr(output, "asynchronous flush failed");
	if (scenario == WRITE_FAILURE || scenario == CANCELLED)
		assert(failure != NULL && failure < report);
}

int
main(void)
{
	int scenario;
	for (scenario = NORMAL; scenario <= TERMINATED; scenario++)
		check_shutdown((enum shutdown_case)scenario);
	check_broken_live_pipe();
	puts(
	    "ntpgeo shutdown tests passed: persistence failures, cancellation, "
	    "SIGINT/SIGTERM, frozen report, real broken-pipe survival");
	return 0;
}
