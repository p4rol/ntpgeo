# Loaded after stress_validate.awk; shares its strict numeric/field parser.
/^backend([ \t]|$)/ {
	section = "backend"
	rows[section]++
	read_fields(2)
	queue_age = metric("queue_age_ms", 0)
	analysis_peak = metric("analysis_peak_ms", 0)
	lock_wait = metric("input_lock_wait_ms", 0)
	lock_hold = metric("input_lock_hold_ms", 0)
	if (queue_age <= 0 || queue_age > queue_max + 0)
		fail("backend: queue age exceeds its positive bounded threshold")
	if (analysis_peak <= 0 || analysis_peak > analysis_max + 0)
		fail("backend: analysis duration exceeds its positive bounded threshold")
	if (lock_wait > wait_max + 0 || lock_hold > hold_max + 0)
		fail("backend: input-lock timing exceeds threshold")
	if (metric("lock_samples", 1) != 216 || metric("reads", 1) < 16 || metric("commits", 1) != 16)
		fail("backend: incomplete concurrent workload")
	blocked = metric("output_blocked", 1)
	replaced = metric("output_replaced", 1)
	if (blocked < 1 || blocked > 100 || replaced < 1 || replaced > 99)
		fail("backend: missing or unbounded output-pressure workload")
	payload = metric("payload_peak", 1)
	if (payload <= 0 || payload > 268435456)
		fail("backend: invalid writer payload bound")
	backend_rss = metric("rss_kib", 1)
	if (backend_rss <= 0 || backend_rss > maximum + 0)
		fail("backend: RSS exceeds threshold")
}

/^backend_scope=/ {
	section = "backend_scope"
	rows[section]++
	read_fields(1)
	if (fields["backend_scope"] != "real-writer+readonly-snapshots+analysis-runtime+synthetic-output-pressure" ||
	    fields["lock_scope"] != "benchmark-input-copy" || metric("no-live-capture", 1) != 1)
		fail("backend: missing or incorrect measurement scope")
}

END {
	if (!number(queue_max, 0) || queue_max + 0 <= 0)
		fail("NTPGEO_SOAK_MAX_QUEUE_AGE_MS must be positive decimal")
	if (!number(analysis_max, 0) || analysis_max + 0 <= 0)
		fail("NTPGEO_SOAK_MAX_ANALYSIS_MS must be positive decimal")
	if (!number(wait_max, 0) || wait_max + 0 <= 0)
		fail("NTPGEO_SOAK_MAX_INPUT_LOCK_WAIT_MS must be positive decimal")
	if (!number(hold_max, 0) || hold_max + 0 <= 0)
		fail("NTPGEO_SOAK_MAX_INPUT_LOCK_HOLD_MS must be positive decimal")
	if (!unsigned_integer(rounds) || rounds + 0 < 3 || rounds + 0 > 20)
		fail("NTPGEO_SOAK_ROUNDS must be an integer from 3 to 20")
	if (!config_only) {
		if (rows["backend"] != 1 || rows["backend_scope"] != 1)
			fail("expected exactly one backend and backend_scope row")
	}
	if (errors) exit 1
	if (!config_only)
		printf "soak validation passed: queue=%.3fms analysis=%.3fms input-lock wait/hold=%.3f/%.3fms\n", queue_age, analysis_peak, lock_wait, lock_hold
}
