# Copyright (c) 2026 p4rol
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

function fail(message) {
	print "stress validation: " message > "/dev/stderr"
	errors++
}

function unsigned_integer(value,    digits) {
	if (value !~ /^[0-9]+$/)
		return 0
	digits = value
	sub(/^0+/, "", digits)
	if (length(digits) != 20)
		return length(digits) < 20
	# Prefixes force lexical comparison instead of rounded floating-point math.
	return ("x" digits) <= "x18446744073709551615"
}

function number(value, integer,    whole, fraction) {
	if (integer)
		return unsigned_integer(value)
	if (value !~ /^[0-9]+([.][0-9]+)?$/)
		return 0
	whole = value
	sub(/[.].*$/, "", whole)
	if (!unsigned_integer(whole))
		return 0
	sub(/^0+/, "", whole)
	if (("x" whole) == "x18446744073709551615" && value ~ /[.]/) {
		fraction = value
		sub(/^[^.]*[.]/, "", fraction)
		return fraction !~ /[1-9]/
	}
	return 1
}

function read_fields(first,    i, key, parts, count) {
	for (key in fields)
		delete fields[key]
	for (i = first; i <= NF; i++) {
		count = split($i, parts, "=")
		if (count != 2 || parts[1] == "") {
			fail(section ": malformed field " $i)
			continue
		}
		key = parts[1]
		if (key in fields)
			fail(section ": duplicate field " key)
		fields[key] = parts[2]
	}
}

function metric(key, integer,    value) {
	if (!(key in fields)) {
		fail(section ": missing " key)
		return -1
	}
	value = fields[key]
	if (!number(value, integer)) {
		fail(section ": invalid " key "=" value)
		return -1
	}
	return value + 0
}

function zero(key) {
	if (metric(key, 1) != 0)
		fail(section ": " key " must be zero")
}

BEGIN {
	if (!number(minimum, 0) || minimum + 0 <= 0)
		fail("NTPGEO_STRESS_MIN_CALLBACKS_S must be a positive decimal number")
	if (!number(maximum, 1) || maximum + 0 <= 0)
		fail("NTPGEO_STRESS_MAX_RSS_KIB must be a positive integer")
	if (errors || config_only)
		exit errors ? 1 : 0
}

/^replay=/ {
	section = "replay"
	rows[section]++
	read_fields(1)
	throughput = metric("throughput_callbacks_s", 0)
	if (throughput <= 0 || throughput < minimum + 0)
		fail("replay: throughput " throughput " is below minimum " minimum)
}

/^db_loss([ \t]|$)/ {
	section = "db_loss"
	rows[section]++
	read_fields(2)
	zero("jobs")
	zero("packets")
	zero("queue_rejections")
	zero("write_failures")
}

/^source_store_final([ \t]|$)/ {
	section = "source_store_final"
	rows[section]++
	read_fields(2)
	zero("growth_backlog")
	metric("index_bytes", 1)
	zero("retired_bytes")
	zero("migration_incomplete")
}

/^complete([ \t]|$)/ {
	section = "complete"
	rows[section]++
	read_fields(2)
	rss = metric("peak_rss_kib", 1)
	if (rss <= 0 || rss > maximum + 0)
		fail("complete: peak RSS " rss " is outside (0, " maximum "] KiB")
}

END {
	if (!config_only) {
		split("replay db_loss source_store_final complete", required, " ")
		for (i = 1; i <= 4; i++)
			if (rows[required[i]] != 1)
				fail("expected exactly one " required[i] " row")
	}
	if (errors)
		exit 1
	if (!config_only)
		printf "stress validation passed: throughput=%.1f callbacks/s (minimum %s), peak RSS=%.0f KiB (maximum %s)\n", throughput, minimum, rss, maximum
}
