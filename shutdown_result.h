#ifndef NTPGEO_SHUTDOWN_RESULT_H
#define NTPGEO_SHUTDOWN_RESULT_H

#include <stddef.h>
#include <stdint.h>

struct shutdown_result {
	int capture_failed;
	int final_flush_submitted;
	int database_worker_stopped;
	int database_drain_complete;
	int database_cancelled;
	uint64_t flush_successes, flush_attempts, flush_failures,
	    write_failures;
	uint64_t lost_jobs, lost_packets, queue_rejections, payload_rejections;
	size_t queue_highwater, payload_highwater;
	uint64_t flush_highwater_ms, output_drops;
	size_t source_record_limit;
	uint64_t source_limit_rejections;
	int source_tracking_incomplete;
	uint64_t rollover_events;
	uint64_t accounting_rejection_events;
};

static inline int
shutdown_persistence_complete(const struct shutdown_result *result)
{
	return result->final_flush_submitted &&
	    result->database_worker_stopped &&
	    result->database_drain_complete && !result->database_cancelled &&
	    result->write_failures == 0 && result->lost_jobs == 0 &&
	    result->lost_packets == 0;
}

static inline int
shutdown_exit_status(const struct shutdown_result *result)
{
	return result->capture_failed ||
		!shutdown_persistence_complete(result) ?
	    1 :
	    0;
}

#endif
