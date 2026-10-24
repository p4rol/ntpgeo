#!/bin/sh
set -eu

if grep -nE 'ui_legacy_|active_live_frame|page_context|cached_sources|top_cache_time|refresh_live_top_cache|_Thread_local|__thread|#include "ui_page[1-5]\.h"|ui_page_callbacks' ntpgeo.c ui*.c ui*.h; then
	printf 'UI extraction dependency guard failed\n' >&2
	exit 1
fi
if grep -nE 'sqlite3|pcap_|maxmind|MMDB|source_store|db_writer|capture_io|pthread_mutex|monotonic_ns\(|time\(NULL\)|getenv\(' ui_page_*.c ui_render.c ui_context.c; then
	printf 'Renderer depends on acquisition/runtime state\n' >&2
	exit 1
fi
for source in tests/test_ui_pages.c tests/test_ui_layout.c tests/test_health_layout.c tests/bench_ui.c; do
	if grep -nE 'include.*ntpgeo\.c|ui_legacy_|active_live_frame' "$source"; then
		printf 'Page fixture includes application implementation: %s\n' "$source" >&2
		exit 1
	fi
done
objects=$(make -V UI_OBJECTS)
for object in $objects; do
	if nm -u "$object" | grep -E 'sqlite|pcap|MMDB|capture_|db_writer|analysis_runtime|pthread_|clock_gettime|[[:space:]]time$'; then
		printf 'UI-only link imports runtime dependency: %s\n' "$object" >&2
		exit 1
	fi
done
printf 'UI source/dependency and standalone-link guards passed\n'
