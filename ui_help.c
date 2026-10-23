#include "ui_help.h"

void
ui_help_render(struct live_frame *frame, int page)
{
	ui_frame_printf(frame, "Use 1-5 to open a page.  Tab or Right Arrow moves forward; Shift-Tab or Left Arrow moves back.\n");
	ui_frame_printf(frame, "Press ? to show or hide help.  Press Esc to close help, C to change colour mode, or q/Ctrl-C to quit.\n\n");
	if (page == 1) {
		ui_frame_printf(frame, "Traffic shows the NTP requests seen by the capture interface and how they are accounted.\n");
		ui_frame_printf(frame, "A request is counted after it is recognized as UDP port 123 traffic.  A source is a retained source record.\n");
		ui_frame_printf(frame, "The country table groups accounted packets by country.  The source table lists the busiest source addresses.\n");
		ui_frame_printf(frame, "Data rates are packets per second.  Mode 3 per source is the average number of retained mode 3 packets per source.\n");
		ui_frame_printf(frame, "Press r for rate windows, v for alternate country views, and d for diagnostic and detail views.\n");
		ui_frame_printf(frame, "Use Up/Down for one-row scrolling, Page Up/Page Down for page scrolling, and [/] to select a row.\n");
		ui_frame_printf(frame, "Use {/} to scroll long detail text.\n");
	} else if (page == 2) {
		ui_frame_printf(frame, "Networks groups traffic by autonomous system number (ASN).  Each row describes one network operator or range.\n");
		ui_frame_printf(frame, "Sources counts retained source records.  Five-minute packets counts packets seen during the latest five minutes.\n");
		ui_frame_printf(frame, "Data is accounted packet data.  Packets per source is a ratio; Share is the fraction of all accounted data.\n");
		ui_frame_printf(frame, "The country column is ASN registry metadata.  It is not a claim about a device's physical location.\n");
		ui_frame_printf(frame, "Press s for sources, P for packets, S for share, a for five-minute packets, or r for packets per source.\n");
		ui_frame_printf(frame, "Use v for alternate views, n for display names, d for the original network detail, and {/} for detail scrolling.\n");
		ui_frame_printf(frame, "Use Up/Down for one-row scrolling, Page Up/Page Down for page scrolling, and [/] to select a row.\n");
	} else if (page == 3) {
		ui_frame_printf(frame, "Protocol describes the NTP versions, modes, and strata found in captured packets.\n");
		ui_frame_printf(frame, "The version table shows headers, data packets, tracked packets, source count, packets per source, and data share.\n");
		ui_frame_printf(frame, "The mode table counts headers by NTP mode.  The stratum table counts data packets by advertised stratum.\n");
		ui_frame_printf(frame, "Mode 3 is client traffic and mode 4 is server traffic.  Modes 6 and 7 are control and private traffic.\n");
		ui_frame_printf(frame, "Stratum 0 means an unspecified client or possible server KoD; stratum 16 means unsynchronized.\n");
		ui_frame_printf(frame, "Press v for another table view, d for diagnostics, [/] to scroll columns, and {/} to scroll matrix rows.\n");
		ui_frame_printf(frame, "Zero-valued categories remain available.  Overlapping source masks do not identify hardware or devices.\n");
	} else if (page == 4) {
		ui_frame_printf(frame, "Health reports whether capture, accounting, storage, and analysis are operating normally.\n");
		ui_frame_printf(frame, "Health outcomes are exclusive, but individual reason counters can overlap.\n");
		ui_frame_printf(frame, "The performance table shows current and peak dispatch, processing, database, and analysis times.\n");
		ui_frame_printf(frame, "BPF drops are kernel capture drops; they are not an NTP loss percentage.  Allocated blocks are not resident memory.\n");
		ui_frame_printf(frame, "Reconciliation gaps compare internal totals; zero gaps do not prove database durability or absence of packet loss.\n");
		ui_frame_printf(frame, "Press d for technical detail and [/] to scroll the health rows.\n");
	} else {
		ui_frame_printf(frame, "Population describes retained source addresses and their observed activity over time.\n");
		ui_frame_printf(frame, "Active, new, returning, and departed are source-record counts.  Churn is (new + departed) / (active + departed).\n");
		ui_frame_printf(frame, "A young window is shown as N/A until enough capture time has elapsed.  An address is not necessarily a device.\n");
		ui_frame_printf(frame, "Data concentration is the share contributed by the largest source groups, using all accounted data.\n");
		ui_frame_printf(frame, "NAT, changing addresses, and spoofing affect interpretation.  Observed intervals are packet-weighted.\n");
		ui_frame_printf(frame, "Inferred cohorts are source-weighted model scenarios, not confidence intervals or device counts.\n");
		ui_frame_printf(frame, "Press b for buckets, p for polling views, m for model scenarios, d for methods/detail, and [/] to scroll.\n");
	}
	ui_frame_printf(frame, "\nDisplay aliases are ASCII; unsafe/non-ASCII bytes become '?'\n");
}
