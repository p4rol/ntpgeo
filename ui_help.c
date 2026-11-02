#include <string.h>

#include "ui_context.h"
#include "ui_help.h"

/*
 * Help is written for a reader new to NTP and network measurement. Entries:
 * "# Title" is a heading, "- text" a list item, "" a blank line, anything
 * else a paragraph. Text is wrapped to the terminal width when drawn.
 */
static const char *const country_help[] = {"# What this page shows",
    "This page answers a simple question: which countries are asking this "
    "machine for the time, and how much?",
    "", "# A little background",
    "Computers keep their clocks correct using NTP, the Network Time Protocol. "
    "A computer that wants the time sends a small request to a time server on "
    "network port 123, and the server sends the time back. ntpgeo quietly "
    "watches the network and counts these packets. It never answers, changes "
    "or blocks anything.",
    "", "# The line at the top of every page",
    "- Requests: how many time requests clients have sent since ntpgeo "
    "started. In NTP terms these are \"mode 3\" packets, the kind a client "
    "sends when it asks for the time.",
    "- The rate after it is the number of requests in the most recent full "
    "second.",
    "- If ntpgeo is losing packets, the line also says so and points to page "
    "6.",
    "", "# The numbers above the table",
    "- Packets: every well-formed NTP packet that was counted, not only "
    "requests. It also includes replies and other kinds of NTP message.",
    "- Countries: how many countries have sent at least one packet.",
    "- Unknown country: packets whose sender could not be placed in a country.",
    "", "# The country table",
    "Each row is a country. ntpgeo works out the country by looking up each "
    "sender's address in a location (GeoIP) database.",
    "- Rank: position in the current order: most packets first, until you sort "
    "on another column with s.",
    "- CC: the two-letter country code, for example CN for China or US for the "
    "United States.",
    "- Packets: how many counted packets came from that country.",
    "- NTPv1 to NTPv4: how many of those packets used each NTP version, oldest "
    "first. Modern clients use version 4; large version 1 to 3 counts point to "
    "old devices or software.",
    "- Addresses: how many different addresses in that country sent them "
    "in the last 24 hours.",
    "- Reqs/addr: the average number of time requests per address. A high "
    "number means each address asks very often.",
    "- Share: that country's percentage of all counted packets.", "",
    "# Finding something: the / key",
    "Press / and type a word to show only the countries that match. Type a "
    "two-letter code such as US, or a name such as china. Upper and lower case "
    "do not matter.",
    "Press Enter to keep the filter while you look around, / again to change "
    "it, and Esc to remove it. Percentages still describe all traffic, not "
    "just the rows that match.",
    "The search works the same way in the NTP versions and validation tables: "
    "they show only the countries that match.",
    "", "# Good to know",
    "- Country details come from a database and are a best guess. They are "
    "often wrong for mobile, VPN and cloud addresses.",
    "- N/A means there is not enough information yet. This is common for the "
    "first seconds or minutes after starting.",
    "- Request rates over 1, 5 and 15 minutes are on page 6: press 6, then r.",
    "", "# Keys on this page",
    "- v: switch to the NTP versions table, then the validation table, then "
    "back. The versions table lists, for each country, how many addresses used "
    "NTPv1 to NTPv4 (- means none), and Old ver%: the share of its packets "
    "sent with versions 1 to 3. On a wide terminal it also shows packets per "
    "address for each version.",
    "- The validation table lists every packet each country sent to port 123 "
    "(UDP 123), split into data, control, private, invalid and truncated "
    "packets, with Invalid%: the share that was invalid. It starts with the "
    "countries sending the most invalid packets. Sorting on Invalid% puts "
    "countries with at least 100 packets first, so one bad packet from a tiny "
    "sender does not top the list.",
    "- s, S and r: sort the table on the next column to the right (s) or to "
    "the left (S), or reverse the order (r). The sorted column is marked * in "
    "its natural order (largest numbers, A to Z, newest first) and ^ when "
    "reversed. Each table remembers its own sort.",
    "- d: show one country at a time in full. [ and ] choose the previous or "
    "next country.",
    NULL};

static const char *const sources_help[] = {"# What this page shows",
    "The individual addresses sending the most traffic, busiest first. Use it "
    "to spot one machine, or one small group, causing a large share of the "
    "load.",
    "", "# The numbers above the table",
    "- Addresses kept: how many different sending addresses ntpgeo is keeping "
    "a record of.",
    "- Busiest shown: how many of them the table can list. Only the busiest "
    "are kept for display, so on a busy server this is smaller than the number "
    "kept.",
    "", "# The address table", "Each row is one sending address.",
    "- Org: the organisation that runs the network the address belongs to, "
    "such as an internet provider or a cloud company.",
    "- ASN: that network's identifying number. Page 2 explains these.",
    "- CC: the two-letter country code of the address.",
    "- Packets and Share: packets from this address, and its percentage of "
    "everything counted.",
    "- Requests: how many time requests (mode 3) the address sent.",
    "- Last seen: how long ago its most recent packet arrived.",
    "Narrow terminals hide Last seen and Requests first; press d to see every "
    "field for one address.",
    "", "# Finding something: the / key",
    "Press / and type a word to show only the addresses that match. Part of an "
    "address such as 192.0.2, a company name, an ASN or a country all work. "
    "Upper and lower case do not matter.",
    "Press Enter to keep the filter, / again to change it, and Esc to remove "
    "it.",
    "", "# Good to know",
    "- An address is not the same as a device. A whole household or office can "
    "share one address, and one phone can use many addresses in a day.",
    "- Organisation details come from a database and can be out of date.", "",
    "# Keys on this page",
    "- d: show one address at a time in full, including its original "
    "organisation text. [ and ] choose the previous or next address.",
    "- s, S and r: sort the table on the next column to the right (s) or to "
    "the left (S), or reverse the order (r). The sorted column is marked * in "
    "its natural order (largest numbers, A to Z, newest first) and ^ when "
    "reversed. Each table remembers its own sort.",
    NULL};

static const char *const networks_help[] = {"# What this page shows",
    "The same time requests, grouped by the network they came from. Page 1 "
    "groups them by country and page 3 lists single addresses.",
    "", "# A little background",
    "The internet is made of tens of thousands of separately run networks: "
    "internet providers, mobile carriers, universities, businesses and cloud "
    "companies. Each one has a number called an Autonomous System Number, or "
    "ASN. ntpgeo looks up which network each address belongs to and adds up "
    "the traffic for each one.",
    "", "# The summary lines",
    "- Networks: how many different networks have sent traffic.",
    "- Top 3, Top 5 and Top 10 share: how much of all traffic comes from the "
    "busiest few networks. A high number means a handful of providers send "
    "most of the traffic.",
    "", "# The columns",
    "- Rank: position in the current sort order. The column marked with * (or "
    "^ when reversed) is the one being sorted on.",
    "- ASN: the network's number, for example 4134.",
    "- CC or Country: where the network is registered. This is not necessarily "
    "where its users or devices are.",
    "- Network: the name of the organisation that runs the network.",
    "- Addresses: how many different addresses from this network sent "
    "packets in the last 24 hours.",
    "- Packets 5m: packets in the last five minutes, which shows who is active "
    "right now.",
    "- Packets: all counted packets from this network since ntpgeo started.",
    "- NTPv1 to NTPv4: how many of those packets used each NTP version, oldest "
    "first.",
    "- Pkts/addr: the average number of packets per address. It is high when a "
    "few addresses send a lot.",
    "- Share: this network's percentage of all counted packets.", "",
    "# Finding something: the / key",
    "Press / and type a word to show only matching networks. For example, "
    "china matches networks with China in their name and networks registered "
    "in China (CN). A number such as 4134 matches that ASN. Press Enter to "
    "keep the filter, / to change it and Esc to remove it. The NTP versions "
    "and validation tables follow the same search.",
    "", "# Good to know",
    "- A network is an organisation, not a person or a device. One cloud "
    "provider's network can carry traffic from thousands of unrelated "
    "customers.",
    "- Names come from a few built-in aliases, then PeeringDB (names chosen by "
    "the network operators, when its file is installed), then the IPtoASN "
    "registry. They are shown as plain text: unusual or unsafe characters are "
    "replaced by ?, and n shows the IPtoASN name instead.",
    "- Detail (d) shows what PeeringDB says about the network: its name, "
    "also-known-as, type, scope and page, or that it is not listed.",
    "- Registry name: on a wide terminal, the IPtoASN name gets its own column "
    "next to the name shown, where the two differ. It appears only when every "
    "column and both names fit in full.",
    "", "# Keys on this page",
    "- s, S and r: sort the table on the next column to the right (s) or to "
    "the left (S), or reverse the order (r). The sorted column is marked * in "
    "its natural order (largest numbers, A to Z, newest first) and ^ when "
    "reversed. Each table remembers its own sort.",
    "- v: switch to the NTP versions table (addresses using each version and "
    "Old ver% for each network), then the validation table (each network's UDP "
    "123 packets by outcome, with Invalid%), then back.",
    "- n: switch tidied names (aliases and PeeringDB) on or off.",
    "- g: group the networks by organization, as PeeringDB records it: one "
    "row per organization with its figures summed (each address is in one "
    "network, so the sums are exact), named by the organization with how "
    "many networks it has; ASN is its busiest network. Networks not in "
    "PeeringDB stay alone. g again shows the networks.",
    "- d: show every detail for the selected network, including its full "
    "original name; for an organization, its networks with their packets. "
    "[ and ] choose the previous or next row.",
    NULL};

static const char *const protocol_help[] = {"# What this page shows",
    "What kind of NTP packets are arriving. It covers which version of the "
    "protocol they use, what role the sender is playing, and how close to an "
    "accurate clock the sender says it is.",
    "", "# Versions",
    "NTP has been revised several times over the years. Versions 3 and 4 are "
    "normal today, while versions 1 and 2 are very old. Every packet carries "
    "its version number.",
    "- Seen: every packet carrying that version number, including management "
    "messages.",
    "- Packets: of those, the packets that were valid enough to be counted.",
    "- Addresses: addresses that used that version in the last 24 hours. "
    "One address can use several versions, so these can add up to more "
    "than the total.",
    "- Pkts/addr and Share: packets per address, and the version's share of "
    "all counted packets.",
    "", "# Modes: what the sender is doing",
    "- Mode 3, client: asking for the time. On a public time server most "
    "packets are this kind.",
    "- Mode 4, server: a reply that carries the time.",
    "- Modes 1 and 2, symmetric: two time servers keeping each other in step.",
    "- Mode 5, broadcast: a server announcing the time to a whole network.",
    "- Mode 6, control: management queries, such as those sent by the ntpq "
    "tool.",
    "- Mode 7, private: an old management interface that has been misused in "
    "network attacks. Seeing a lot of it can be a warning sign.",
    "", "# Stratum: distance from a reference clock",
    "- Stratum 1: a primary server directly connected to an accurate source "
    "such as GPS or an atomic clock.",
    "- Stratum 2 to 15: secondary servers. The number is how many steps away "
    "from a primary server they are.",
    "- Stratum 0: unspecified. This is normal for clients, because they make "
    "no claim about accuracy. From a server it can be a \"kiss-o'-death\" "
    "message asking a client to slow down.",
    "- Stratum 16: the sender's clock is not synchronised.", "",
    "# Good to know",
    "ntpgeo only checks that packets are well formed. It does not check that "
    "the values inside them are true, so a sender can claim any version, mode "
    "or stratum. Rows with a zero are kept on purpose, so you can see that "
    "nothing of that kind arrived.",
    "", "# Keys on this page",
    "- v: cycle through combination tables: version by mode, stratum by mode, "
    "and stratum by version.",
    "- d: show diagnostic detail.",
    "- [ and ]: scroll the columns of the combination tables.", NULL};

static const char *const health_help[] = {"# What this page shows",
    "Whether ntpgeo itself is working properly: whether it sees every packet, "
    "keeps up, saves its results and has room to keep saving them. Use it when "
    "the other pages look surprising.",
    "", "# The summary",
    "- Status: OK, WAITING/UNKNOWN (not enough information yet), LOSS/FAILURE "
    "(something below is not zero) or DISK LOW. LOSS/FAILURE and DISK LOW also "
    "appear at the top of every other page.",
    "- Capture: BPF drops are packets the operating system threw away before "
    "ntpgeo could see them, because ntpgeo fell behind. Drops mean the counts "
    "on other pages are lower than reality. They do not mean NTP itself "
    "failed. \"inbound, locked\" means the packet filter sees only packets "
    "arriving at this host and cannot be changed or used to send packets.",
    "- Database: the size of the database file and of its write-ahead log "
    "(WAL, recent writes not yet copied into the file), and the free space on "
    "the disk that holds them. DISK LOW means less than 1 GB or less than 10% "
    "is free: make room, or ntpgeo will soon be unable to save.",
    "- Writes: minutes saved and not saved, the backlog of minutes waiting to "
    "be written, and minutes given up because the queue was full.",
    "- Memory: how many addresses ntpgeo is keeping a record of, and the "
    "memory that takes. This is the address storage only, not all the memory "
    "ntpgeo uses.",
    "- Lookups: the data ntpgeo looks addresses up in, as loaded at start: the "
    "MaxMind country database and when it was built, the IPtoASN network "
    "ranges and their file date, and the PeeringDB names and their file date. "
    "Stale means older than expected: 45 days for the country database "
    "(MaxMind updates weekly, DB-IP monthly), 3 days for the two that refresh "
    "daily. Run geoipupdate for the country database; restart ntpgeo to load "
    "newer files.",
    "- Checks: ntpgeo checks that its own totals agree with each other. All "
    "clear means every check is zero. Anything listed is an internal mismatch "
    "worth reporting. The checks cannot see packets the system dropped before "
    "ntpgeo saw them.",
    "", "# Performance",
    "Dispatch time and processing lag show how quickly packets are handled. DB "
    "commit is how long saving a minute takes. Analysis duration is how long "
    "one pass over the counts takes, and completion age is how old the numbers "
    "on screen are; if the age keeps growing, the other pages are out of date. "
    "Peak is the worst value seen so far. Times measured in whole milliseconds "
    "show 0ms when shorter.",
    "", "# The technical view: the d key",
    "Every counter, in nine sections: packets, checks, performance, database, "
    "capture, memory, validation reasons, parser stages and lookups. A wide "
    "terminal shows sections side by side, in rows; at 237 by 62 all nine fit. "
    "[ and ] jump to the previous or next row of sections; the arrows scroll.",
    "- Packets: every packet seen is put in exactly one group. The first table "
    "shares are of packets seen (callbacks from the packet filter, not raw BPF "
    "receive); the second table shares are of UDP 123 packets.",
    "- Validation reasons and parser stages can overlap, because one packet "
    "can have several problems. Each packet is still counted in only one group "
    "above.",
    "- Accounted means counted in memory for the other pages; it does not mean "
    "saved to the database.",
    "- Unknown country counts lookups, not addresses.", "",
    "# Traffic rates: the r key",
    "Press r for request rates over the last second, 1, 5 and 15 minutes and "
    "the whole session, with the busiest minute so far. Below them, a table "
    "shows how many addresses were active, new and returning in each window. "
    "Press r again to come back.",
    "", "# Keys on this page", "- r: show or hide the traffic rates.",
    "- d: show or hide the technical view; [ and ] move between its sections. "
    "On a terminal at least 126 columns wide Health opens in the technical "
    "view; once you press d, your choice stays.",
    NULL};

static const char *const population_help[] = {"# What this page shows",
    "How the set of addresses sending requests changes over time. It shows how "
    "many are active, which are new, which come back, and how regularly they "
    "ask for the time.",
    "", "# Activity windows",
    "- Active: addresses seen during the window, for example the last 5 "
    "minutes.",
    "- New: addresses seen for the first time during the window.",
    "- Returning: active addresses that had been seen before.",
    "- Departed: addresses seen before the window but not during it.",
    "- Churn: how much the population is turning over, from 0% (the same "
    "addresses all along) towards 100% (constantly changing).",
    "A window shows N/A until ntpgeo has been running at least that long.", "",
    "# Concentration",
    "The share of all traffic sent by the busiest few countries or addresses. "
    "A high share means a small number of senders produce most of the load.",
    "", "# Polling: how often clients ask",
    "A typical NTP client asks for the time again every 64 to 1024 seconds. "
    "The gap between two requests from the same address is called the poll "
    "interval. The observed view lists the intervals actually measured. The "
    "inferred view groups addresses by their typical interval. Very short "
    "intervals usually mean misconfigured or aggressive clients.",
    "", "# Model scenarios",
    "The model view estimates what the traffic would look like under a few "
    "simple assumptions about client behaviour. These are what-if scenarios, "
    "not measurements, and not counts of devices.",
    "", "# Good to know",
    "- One address can hide many devices behind a router (NAT), and devices "
    "can change address. Fake (spoofed) addresses are also possible. Treat "
    "address counts as a rough guide to the number of clients.",
    "- Interval figures are packet-weighted, which means busy addresses "
    "influence them more.",
    "", "# Keys on this page",
    "- b: show request and lifetime buckets, which group addresses by how much "
    "they sent and how long they stayed.",
    "- p: cycle through the polling views (observed intervals, then inferred "
    "groups).",
    "- m: show model scenarios.",
    "- d: explain the methods and limits behind the numbers.", NULL};

static const char *const kinds_help[] = {"# What this page shows",
    "Traffic from addresses of known kinds, as the kinds file declares "
    "them; the Categories line names the categories in use. cloud: the "
    "ranges cloud providers publish for their machines; a client there is a "
    "server, not someone's computer or phone. cdn: content delivery "
    "networks. relay: privacy relays; the region is roughly where the user "
    "is. tor: Tor exits and relays. satellite: satellite internet, by the "
    "city its users are near. crawler: search and AI crawlers, from their "
    "own lists. abuse: the Spamhaus DROP list. scanner: internet-wide "
    "scanners. hosting: hosting companies that publish no list, by their "
    "AS numbers. ntpgeo(8) lists every kind and its source.",
    "- Unallocated: packets from addresses no regional registry has "
    "delegated (with the registration ranges loaded). Nobody can answer "
    "there, so they are almost certainly spoofed.",
    "- Hosting networks: the share of packets from networks that call "
    "themselves Content in PeeringDB: hosting, CDNs and clouds that publish "
    "no ranges. Their own word, so approximate.",
    "", "# The table",
    "- One row per provider: its packets, requests, addresses in the last 24 "
    "hours, requests per address and share of all packets.",
    "- The ranges come from the providers themselves, fetched daily by "
    "ntpgeo-kinds; a provider's own region names are used as they are. Tor's "
    "lists change hourly, so its figures are approximate.",
    "", "# Keys on this page",
    "- d: one provider in detail: its busiest regions, and the countries its "
    "addresses are located in. [ and ] step through providers.",
    "- s, S and r sort the table as on the other pages.", NULL};

static const char *const words_help[] = {"# Words used on these pages",
    "- Packets: NTP packets ntpgeo counted. Seen also includes packets it "
    "recognised but did not count, such as management messages.",
    "- Addresses: different source IP addresses. An address is not a device.",
    "- Requests: time requests from clients (NTP mode 3).",
    "- Pkts/addr and Reqs/addr: packets or requests per address.",
    "- Share: percentage of all counted packets. Addr share is a percentage of "
    "addresses.",
    "- Packets 5m: packets in the last five minutes.",
    "- Old ver%: share of packets sent with NTP versions 1 to 3.",
    "- UDP 123: every packet sent to the NTP port, valid or not. Invalid% is "
    "the share of those that were invalid.",
    "- Network: an independently run part of the internet, identified by its "
    "number, the ASN.",
    "- N/A: not enough information yet. It never means zero.", NULL};

static const char *const moving_help[] = {"# Moving around",
    "- 1 to 7: jump straight to a page: 1 Country, 2 Networks, 3 Sources, 4 "
    "Protocol, 5 Population, 6 Health, 7 Kinds. Tab or the Right arrow goes to "
    "the next "
    "page, and Shift-Tab or the Left arrow goes back. With help open, these "
    "show the help for that page.",
    "- Up/Down: move one row or line. Page Up/Page Down: move one screen. "
    "These scroll every table, detail view and text view, on every page. The "
    "line under a long view says which rows are shown.",
    "- ?: show or hide this help. Esc also closes it.",
    "- C: switch colour on or off.",
    "- q: quit ntpgeo (y confirms); here q closes help.",
    "- Ctrl-C: quit ntpgeo at once.",
    "- Attached with ntpgeoctl live, q and Ctrl-C detach at once; capture "
    "keeps running.",
    "- i: turn address tracking off (asks first) or on again.",
    "- M: set the memory for addresses; lowering it asks first.", NULL};

struct help_writer {
	struct live_frame *frame;
	size_t line, first, rows;
	int width;
};

static void
help_line(struct help_writer *w, const char *text, size_t length)
{
	if (w->line >= w->first && w->line < w->first + w->rows)
		ui_frame_printf(w->frame, "%.*s\n", (int)length, text);
	w->line++;
}

/* Greedy word wrap with a hanging indent for list items. */
static void
help_wrap(struct help_writer *w, const char *text, const char *first_prefix,
    const char *next_prefix)
{
	char line[512];
	size_t limit = w->width > 1 ? (size_t)w->width - 1 : 1, used, base;
	const char *p = text;
	if (limit < 12)
		limit = 12; /* tiny terminals clip instead of looping */
	if (limit >= sizeof(line))
		limit = sizeof(line) - 1;
	used = base = strlcpy(line, first_prefix, sizeof(line));
	while (*p != '\0') {
		size_t n;
		while (*p == ' ')
			p++;
		if (*p == '\0')
			break;
		n = strcspn(p, " ");
		if (used > base && used + 1 + n > limit) {
			help_line(w, line, used);
			used = base = strlcpy(line, next_prefix, sizeof(line));
		}
		if (used > base)
			line[used++] = ' ';
		while (n > 0) { /* split only words longer than a whole line */
			size_t take;
			if (used >= limit) {
				help_line(w, line, used);
				used = base =
				    strlcpy(line, next_prefix, sizeof(line));
			}
			take = n < limit - used ? n : limit - used;
			memcpy(line + used, p, take);
			used += take;
			p += take;
			n -= take;
		}
	}
	if (used > base)
		help_line(w, line, used);
}

static void
help_section(struct help_writer *w, const char *const *entries)
{
	size_t i;
	for (i = 0; entries[i] != NULL; i++) {
		const char *entry = entries[i];
		if (entry[0] == '\0')
			help_line(w, "", 0);
		else if (entry[0] == '#' && entry[1] == ' ') {
			size_t c;
			char heading[128];
			size_t n = strlcpy(heading, entry + 2, sizeof(heading));
			for (c = 0; c < n && c < sizeof(heading); c++)
				if (heading[c] >= 'a' && heading[c] <= 'z')
					heading[c] =
					    (char)(heading[c] - 'a' + 'A');
			help_wrap(w, heading, "", "");
		} else if (entry[0] == '-' && entry[1] == ' ')
			help_wrap(w, entry + 2, "  - ", "    ");
		else
			help_wrap(w, entry, "", "");
	}
}

static void
help_content(struct help_writer *w, int page)
{
	const char *const *pages[UI_PAGE_COUNT + 1] = {[UI_PAGE_COUNTRY] =
							   country_help,
	    [UI_PAGE_NETWORKS] = networks_help,
	    [UI_PAGE_SOURCES] = sources_help,
	    [UI_PAGE_PROTOCOL] = protocol_help,
	    [UI_PAGE_POPULATION] = population_help,
	    [UI_PAGE_HEALTH] = health_help,
	    [UI_PAGE_KINDS] = kinds_help};
	help_section(w,
	    pages[page >= 1 && page <= UI_PAGE_COUNT ? page : UI_PAGE_COUNTRY]);
	help_line(w, "", 0);
	help_section(w, words_help);
	help_line(w, "", 0);
	help_section(w, moving_help);
}

void
ui_help_render(struct live_frame *frame, int page, int width, int rows,
    size_t *scroll)
{
	struct help_writer count = {NULL, 0, 0, 0, width > 0 ? width : 80};
	size_t body = rows > 1 ? (size_t)rows - 1 : 1, total, first;
	help_content(&count, page); /* measuring pass: nothing is written */
	total = count.line;
	first = scroll != NULL ? *scroll : 0;
	if (total <= body)
		first = 0;
	else if (first > total - body)
		first = total - body;
	if (scroll != NULL)
		*scroll = first;
	struct help_writer out = {frame, 0, first, body, count.width};
	help_content(&out, page);
	if (total > body)
		ui_frame_printf(frame,
		    "-- lines %zu-%zu of %zu: Up/Down or Page Up/Down to "
		    "scroll, Esc to close --\n",
		    first + 1, first + body < total ? first + body : total,
		    total);
	else
		ui_frame_printf(frame,
		    "-- end of help: press ? or Esc to close --\n");
}
