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
#include <stdint.h>
#include <string.h>
#include <strings.h>

#include "ui_context.h"
#include "ui_help.h"
#include "ui_presentation.h"

/*
 * Help is written for a reader new to NTP and network measurement. Entries:
 * "# Title" is a heading, "- text" a list item, "" a blank line, anything
 * else a paragraph. Text is wrapped to the terminal width when drawn.
 *
 * Each page has these sections, in this order: What this page shows, A little
 * background, What's on screen (every column and count, by the name on
 * screen), Other views, Good to know, Keys on this page (each "- key: what it
 * does"). What every page shares is written once, after them.
 * tests/test_help.sh holds the pages to this.
 */
static const char *const country_help[] = {
    "# What this page shows",
    "This page answers a simple question: which countries are asking this "
    "machine for the time, and how much? Start here to see where your traffic "
    "comes from.",
    "",
    "# A little background",
    "Computers keep their clocks correct using NTP, the Network Time Protocol. "
    "A computer that wants the time sends a small request to a time server on "
    "network port 123, and the server sends the time back. ntpgeo quietly "
    "watches the network and counts these packets. It never answers, changes "
    "or blocks anything.",
    "It works out each sender's country by looking up the address in a "
    "location (GeoIP) database.",
    "",
    "# What's on screen",
    "One row per country, busiest first. Packets that could not be placed in a "
    "country are on the Unknown row, shown as ??.",
    "- Rank: position in the current order. A search hides rows but keeps "
    "their ranks.",
    "- CC: the two-letter country code, for example CN for China or US for the "
    "United States.",
    "- Country: the country's name.",
    "- Packets: how many counted packets came from that country, including "
    "replies and other kinds of NTP message as well as requests.",
    "- NTPv1 to NTPv4: how many of those packets used each NTP version, oldest "
    "first. Modern clients use version 4; large version 1 to 3 counts point to "
    "old devices or software.",
    "- Addresses: how many different addresses in that country sent them in "
    "the last 24 hours.",
    "- Reqs/addr: the average number of time requests per address in the "
    "last 24 hours, the same day the addresses are counted over. A high "
    "number means each address asks very often.",
    "- Share: that country's percentage of all counted packets.",
    "- Countries not shown: how many more countries there are below the rows "
    "on screen.",
    "",
    "# Other views",
    "- NTP versions table (v): for each country, how many addresses used NTPv1 "
    "to NTPv4 (- means none). One address can use several versions, so these "
    "overlap. Old ver% is the share of its packets sent with versions 1 to 3. "
    "On a wide terminal it also shows packets per address for each version. "
    "It starts in the main table's order, and Rank* marks that order.",
    "- Validation table (v again): every packet each country sent to port 123, "
    "split into data, control, private, invalid and truncated packets. "
    "Invalid% is the share that was invalid. It starts with the countries "
    "sending the most invalid packets. Sorting on Invalid% puts countries with "
    "at least 100 packets first, so one bad packet from a tiny sender does not "
    "top the list. Packets with no country are on page 5: press 5, then d. "
    "The Invalid and Truncated totals are on page 6.",
    "- Detail (d): one country at a time in full.",
    "",
    "# Good to know",
    "- Country details come from a database and are a best guess. They are "
    "often wrong for mobile, VPN and cloud addresses.",
    "- N/A means there is not enough information yet. This is common for the "
    "first seconds or minutes after starting.",
    "- The total of all counted packets is on page 5, and how many lookups "
    "found no country is on page 6.",
    "- Request rates over 1, 5 and 15 minutes are on page 6: press 6, then r.",
    "",
    "# Keys on this page",
    "- s, S and r: sort the table; see Sorting a table below.",
    "- v: switch to the NTP versions table, then the validation table, then "
    "back.",
    "- d: show one country in full; d again goes back.",
    "- [ and ]: the previous or next country in detail.",
    "- /: search for a two-letter code such as US, or a name such as china. "
    "The NTP versions and validation tables follow the same search.",
    NULL};

static const char *const networks_help[] = {
    "# What this page shows",
    "The same time requests, grouped by the network they came from. Page 1 "
    "groups them by country and page 3 lists single addresses. Use it to see "
    "which providers send your traffic.",
    "",
    "# A little background",
    "The internet is made of tens of thousands of separately run networks: "
    "internet providers, mobile carriers, universities, businesses and cloud "
    "companies. Each one has a number called an Autonomous System Number, or "
    "ASN. ntpgeo looks up which network each address belongs to and adds up "
    "the traffic for each one.",
    "",
    "# What's on screen",
    "One row per network, busiest first.",
    "- Rank: position in the current order. A search hides rows but keeps "
    "their ranks.",
    "- CC: where the network is registered. This is not necessarily where its "
    "users or devices are.",
    "- Country: the name of that country, where there is room for it.",
    "- ASN: the network's number, for example 4134.",
    "- Network: the name of the organisation that runs the network.",
    "- Addresses: how many different addresses from this network sent packets "
    "in the last 24 hours.",
    "- Active 5m: how many of its addresses sent a packet in the last five "
    "minutes, which shows who is active right now.",
    "- Packets: all counted packets from this network since ntpgeo started.",
    "- NTPv1 to NTPv4: how many of those packets used each NTP version, oldest "
    "first.",
    "- Pkts/addr: the average number of packets per address in the last 24 "
    "hours. It is high when a few addresses send a lot.",
    "- Share: this network's percentage of all counted packets.",
    "- Registry name: on a wide terminal, the IPtoASN name gets its own column "
    "next to the name shown, where the two differ. It appears only when every "
    "column, Country included, and both names fit in full.",
    "- Networks not shown: how many more networks there are below the rows on "
    "screen.",
    "",
    "# Other views",
    "- NTP versions table (v): for each network, the addresses using each "
    "version. One address can use several versions, so these overlap. Old "
    "ver% is the share of its packets sent with versions 1 to 3. It starts in "
    "the main table's order, and Rank* marks that order.",
    "- Validation table (v again): each network's packets to port 123 by "
    "outcome, with Invalid%. Packets with no network are on page 5: press 5, "
    "then d. The Invalid and Truncated totals are on page 6.",
    "- Organisations (g): one row per organisation, as PeeringDB records it, "
    "with its figures summed. The sums are exact, because each address is in "
    "one network. A row is named by the organisation, with how many networks "
    "it has, and ASN is its busiest network. Networks not in PeeringDB stay "
    "alone.",
    "- Detail (d): every detail for the selected network, including its full "
    "original name. It also shows what PeeringDB says about the network: its "
    "name, also-known-as, type, scope and page, or that it is not listed. For "
    "an organisation, its networks with their packets.",
    "",
    "# Good to know",
    "- A network is an organisation, not a person or a device. One cloud "
    "provider's network can carry traffic from thousands of unrelated "
    "customers.",
    "- Names come from a few built-in aliases, then PeeringDB (names chosen by "
    "the network operators, when its file is installed), then the IPtoASN "
    "registry. They are shown as plain text: unusual or unsafe characters are "
    "replaced by ?.",
    "- ntpgeoctl status gives each network type's share of the packets, as the "
    "networks declare their types in PeeringDB.",
    "",
    "# Keys on this page",
    "- s, S and r: sort the table; see Sorting a table below.",
    "- v: switch to the NTP versions table, then the validation table, then "
    "back.",
    "- d: show the selected network in full; d again goes back.",
    "- [ and ]: the previous or next network in detail.",
    "- /: search for part of a name, a country such as china or CN, or an ASN "
    "such as 4134. The NTP versions and validation tables follow the same "
    "search.",
    "- n: switch the Network column to Registry name, the name as the "
    "registry gives it, and back.",
    "- g: group the networks by organisation; g again shows the networks.",
    NULL};

static const char *const sources_help[] = {
    "# What this page shows",
    "The individual addresses sending the most traffic, busiest first. Use it "
    "to spot one machine, or one small group, causing a large share of the "
    "load.",
    "",
    "# A little background",
    "Every packet carries the address of its sender. An address is usually a "
    "router or a shared gateway rather than one computer. A single line here "
    "can stand for a whole household or office. Addresses can also be "
    "forged, so a line here shows what the packets claim.",
    "",
    "# What's on screen",
    "One row per address. Narrow terminals hide Last seen, Requests and Rank "
    "first; press d to see every field for one address.",
    "- Rank: position in the current order. A search hides rows but keeps "
    "their ranks.",
    "- CC: the two-letter country code of the address.",
    "- Country: the name of that country, where there is room for it.",
    "- ASN: the number of the network the address belongs to. Page 2 "
    "explains these.",
    "- Network: that network's name, such as an internet provider or a cloud "
    "company.",
    "- Address: the sender's IPv4 or IPv6 address.",
    "- Packets: packets from this address.",
    "- Share: its percentage of everything counted.",
    "- Requests: how many time requests (mode 3) the address sent.",
    "- Last seen: how long ago its most recent packet arrived.",
    "- Addresses not shown: how many more addresses there are below the rows "
    "on screen.",
    "",
    "# Other views",
    "- Detail (d): one address at a time in full, including its original "
    "organisation text and, when one holds the address, the cloud provider and "
    "region.",
    "",
    "# Good to know",
    "- An address is not the same as a device. A whole household or office can "
    "share one address, and one phone can use many addresses in a day.",
    "- Organisation details come from a database and can be out of date.",
    "- Only the busiest addresses are kept for display, so on a busy server "
    "the table lists fewer than ntpgeo holds. Page 6 gives the number held.",
    "",
    "# Keys on this page",
    "- s, S and r: sort the table; see Sorting a table below.",
    "- d: show the selected address in full; d again goes back.",
    "- [ and ]: the previous or next address in detail.",
    "- n: switch the Network column to Registry name, the name as the "
    "registry gives it, and back.",
    "- /: search for part of an address such as 192.0.2, a company name, an "
    "ASN or a country.",
    NULL};

static const char *const protocol_help[] = {
    "# What this page shows",
    "What kind of NTP packets are arriving: which version of the protocol they "
    "use, and what role the sender is playing. It also shows how close to an "
    "accurate clock the sender says it is. Use it to see whether your traffic "
    "is what a time server should expect.",
    "",
    "# A little background",
    "Every NTP packet starts with a short header holding three small numbers. "
    "The version says which revision of the protocol it follows. The mode says "
    "what the sender is doing. The stratum says how many steps the sender is "
    "from a reference clock.",
    "",
    "# What's on screen",
    "The counts at the top follow each packet through ntpgeo:",
    "- CAPTURE callbacks: every packet the packet filter handed over.",
    "- UDP 123 recognised: of those, the ones sent to the NTP port.",
    "- STRUCTURAL valid: of those, the ones with a well-formed NTP header.",
    "- Requests: time requests from clients (mode 3).",
    "- INVALID: packets to port 123 with a header that is not valid NTP.",
    "- TRUNCATED: packets too short to hold a whole header.",
    "- DROP control+private and DROP data: with the address kinds loaded, the "
    "packets from networks on the Spamhaus DROP list, management packets "
    "first. DROP is a list of hijacked and criminal networks.",
    "- PACKETS counted: packets added to the totals on the other pages.",
    "- PACKETS admitted: data packets that passed validation.",
    "Three tables follow. VERSION lists each NTP revision. Versions 3 and 4 "
    "are normal today, while versions 1 and 2 are very old.",
    "- Seen: every packet carrying that version number, including management "
    "messages.",
    "- Packets: of those, the packets that were valid enough to be counted.",
    "- Tracked: of those, the packets from addresses ntpgeo is keeping a "
    "record of.",
    "- Addresses: addresses that used that version in the last 24 hours. One "
    "address can use several versions, so these can add up to more than the "
    "total.",
    "- Pkts/addr: packets per address in the last 24 hours.",
    "- Share: the version's share of all counted packets.",
    "MODE lists what the sender is doing. Seen counts every packet in that "
    "mode, and Seen% is its share of the valid modes 1 to 7.",
    "- Mode 3, client: asking for the time. On a public time server most "
    "packets are this kind.",
    "- Mode 4, server: a reply that carries the time.",
    "- Modes 1 and 2, symmetric: two time servers keeping each other in step.",
    "- Mode 5, broadcast: a server announcing the time to a whole network.",
    "- Mode 6, control: management queries, such as those sent by the ntpq "
    "tool.",
    "- Mode 7, private: an old management interface that has been misused in "
    "network attacks. Seeing a lot of it can be a warning sign.",
    "STRATUM lists how far the sender says it is from a reference clock, with "
    "its Packets and Share.",
    "- Stratum 1: a primary server directly connected to an accurate source "
    "such as GPS or an atomic clock.",
    "- Stratum 2 to 15: secondary servers. The number is how many steps away "
    "from a primary server they are.",
    "- Stratum 0: unspecified. This is normal for clients, because they make "
    "no claim about accuracy. From a server it can be a \"kiss-o'-death\" "
    "message asking a client to slow down.",
    "- Stratum 16: the sender's clock is not synchronised.",
    "",
    "# Other views",
    "- Combination tables: version by mode, stratum by mode and stratum by "
    "version. On a big terminal they are on the page itself, without the rows "
    "and columns that are always zero. On any terminal, v shows them one at a "
    "time. A cell counts the data packets with both values, so a table's "
    "rows add up.",
    "- Detail (d): what happened to each packet, and the addresses using only "
    "one version. It also shows how many packets could be placed in a country "
    "and a network.",
    "",
    "# Good to know",
    "- ntpgeo only checks that packets are well formed. It does not check that "
    "the values inside them are true, so a sender can claim any version, mode "
    "or stratum.",
    "- Rows with a zero are kept on purpose, so you can see that nothing of "
    "that kind arrived.",
    "- Control and private packets carry no stratum, so they are not in the "
    "STRATUM table or the combination tables.",
    "",
    "# Keys on this page",
    "- v: cycle through the combination tables, one at a time.",
    "- d: show diagnostic detail; d again goes back.",
    "- [ and ]: scroll the columns of a combination table.",
    NULL};

static const char *const health_help[] = {
    "# What this page shows",
    "Whether ntpgeo itself is working properly: whether it sees every packet, "
    "keeps up, saves its results and has room to keep saving them. Use it "
    "when the other pages look surprising.",
    "",
    "# A little background",
    "Each packet passes through three stages. The operating system's packet "
    "filter hands it to ntpgeo, ntpgeo counts it in memory, and once a minute "
    "the counts are saved to a database. Each stage can fall behind or fail, "
    "and this page reports on each.",
    "",
    "Most tables end in a Meaning column: a few words on each row, dropped "
    "when the terminal is too narrow. Every row is explained in full below; / "
    "and a row's name finds it.",
    "",
    "# What's on screen",
    "The summary view, one line for each part of ntpgeo:",
    "- Status: OK, or one of the states below. WAITING/UNKNOWN: the first "
    "capture statistics and analysis are not in yet. DISK LOW: less than 1 GB "
    "or less than 10% of the disk is free. LOSS/FAILURE: a count above zero "
    "in BPF drops, Writes failed, Jobs dropped, Accounting failures, "
    "Network allocation, Rejected (addresses over the limit) or address "
    "tracking failures. LOSS/FAILURE also shows when one of the first eight "
    "checks is not zero. LOSS/FAILURE and DISK LOW also appear at the "
    "top of every other page.",
    "- Capture: BPF drops of the packets received, whether the IPv6 decoder "
    "is on, and the link type (DLT). It shows \"inbound, locked\" when the "
    "packet filter sees only packets arriving at this host and cannot be "
    "changed or used to send. CAPTURE below explains each.",
    "- Database: the size of the database file and of its WAL, and the free "
    "space on its disk. It also shows when the disk will be full at the "
    "current rate. \"directory readable by others\" means the database "
    "directory's permissions are too open.",
    "- The line under Database: minutes saved (OK) and not saved (failed), "
    "and the backlog of minutes waiting to be written, with its peak. It also "
    "shows jobs dropped: minutes given up because the queue was full.",
    "- Memory: how many addresses ntpgeo keeps with full detail and the "
    "memory they take, with the limit when one is set. This is the address "
    "storage only, not all the memory ntpgeo uses. When address tracking is "
    "incomplete a line says so; the packet totals are still complete.",
    "- Lookups: each reference file, how many entries it holds and its date. "
    "The files are the country database, the IPtoASN ranges, the PeeringDB "
    "names, the address kinds and the registration ranges. LOOKUPS below "
    "explains stale and when each is refreshed.",
    "- Checks: \"all clear\" when the eight checks, accounting failures and "
    "address tracking failures are all zero; otherwise each one that is not, "
    "with its gap. Anything listed is an internal mismatch worth reporting. "
    "CHECKS below explains each.",
    "- Registration: the share of located packets whose address is registered "
    "in another country. This is not an error; see Registered elsewhere under "
    "CHECKS.",
    "- Performance: the same table as in the technical view; PERFORMANCE "
    "below explains it.",
    "Times measured in whole milliseconds show 0ms when shorter.",
    "",
    "# Other views",
    "The technical view (d) shows every counter, in nine tables. A wide "
    "terminal shows them side by side, in rows; at 237 by 62 all nine fit, "
    "and [ and ] move between the rows. The tables follow in screen order, "
    "then the traffic rates (r).",
    "## Packets",
    "Two tables, and every packet seen is in exactly one row of each. Stage "
    "names the row, Packets is its count and Share its part of the table's "
    "total. That total is Seen in the first table and UDP 123 in the second.",
    "- Seen: every packet the packet filter handed to ntpgeo (each one it "
    "delivered, not the raw BPF received count).",
    "- Rejected before NTP: could not be decoded as an IPv4 or IPv6 UDP "
    "packet; PARSER STAGES says why.",
    "- Capture truncated: cut off by the capture's snap length before the NTP "
    "part. Should be 0.",
    "- Ignored: decoded, but not UDP to port 123. Not an error.",
    "- UDP 123: the rest, packets to the NTP port. The second table splits "
    "these.",
    "- Valid: Data, Control and Private together.",
    "- Data: time packets, what clients and servers exchange.",
    "- Control: mode 6, management queries such as ntpq's.",
    "- Private: mode 7, ntpdc's old management queries, often used in "
    "amplification attacks.",
    "- Invalid: a broken NTP header; VALIDATION REASONS says why.",
    "- Truncated: the UDP payload is cut short.",
    "- Requests: client time requests (mode 3), part of Data: what the other "
    "pages count as requests.",
    "- Accounted: data packets counted in memory for the other pages. It does "
    "not mean saved to the database.",
    "- Accounting failures: data packets that could not be counted. Not zero "
    "means LOSS/FAILURE.",
    "## Checks",
    "Each Check compares two counts of the same packets that must agree. Gap "
    "is the difference, and Meaning says what the row is compared with. 0 "
    "means they agree; anything else is a mismatch inside ntpgeo worth "
    "reporting, not a network problem. The first eight count towards "
    "LOSS/FAILURE; the five Snapshot checks compare the copy the pages are "
    "drawn from, and do not. No check can see packets dropped before ntpgeo "
    "saw them: BPF drops counts those.",
    "- Seen: Seen against its outcomes: Rejected before NTP, Capture "
    "truncated, Ignored and UDP 123.",
    "- UDP 123: UDP 123 against its outcomes: Data, Control, Private, Invalid "
    "and Truncated.",
    "- Data: Data against Accounted plus Accounting failures.",
    "- Country: Accounted against the country totals on page 1.",
    "- Family: Accounted against IPv4 plus IPv6 packets.",
    "- Kept address: Accounted against the packets of the kept addresses plus "
    "those not kept. Not counted while address tracking is incomplete.",
    "- Mode/version table: Data, Control and Private (the valid packets) "
    "against the mode table, and against the version table, on Protocol.",
    "- Data-strata table: Data against the stratum table.",
    "- Snapshot tables: Data against each of the three cross tables: version "
    "by mode, stratum by mode and stratum by version.",
    "- Snapshot population: addresses by version against the 24-hour record.",
    "- Snapshot tracked: packets by version from kept addresses against all "
    "the packets of kept addresses.",
    "- Snapshot country: each outcome (Data, Control, Private, Invalid, "
    "Truncated) against the same outcome split by country.",
    "- Snapshot network: the same, split by network.",
    "- Registered elsewhere: not a check, so a share rather than a gap. Of "
    "the located packets whose registration is known, the part registered in "
    "a different country from the one the country database gives. "
    "Multinationals, mobile networks and VPNs make this normal; it shows how "
    "far to trust the countries on page 1. Shown only with the registration "
    "ranges loaded.",
    "- Unallocated: packets from addresses no regional registry has handed "
    "out. Nobody can answer there, so they are almost certainly spoofed. Not "
    "a fault in ntpgeo.",
    "## Performance",
    "Metric names the row; Current is the latest value, Peak the worst this "
    "session.",
    "- Dispatch time: counting one batch of packets from the packet filter. "
    "\"0ms (coarse)\" means under a millisecond, the finest this clock counts.",
    "- Processing lag: from a packet's arrival to its being counted. A lag "
    "that keeps growing means ntpgeo is falling behind, and BPF drops follow.",
    "- DB commit: saving one minute to the database. It must stay well under "
    "a minute, or the backlog grows.",
    "- Analysis duration: one pass over the counts, which makes the numbers "
    "the pages show.",
    "- Completion age (wall): how old those numbers are. About a second is "
    "normal; if it keeps growing, the pages are out of date.",
    "- Analysis peak: where the slowest pass spent its time: polling (the "
    "housekeeping before each pass), copy (copying the counts) and the rest.",
    "## Database",
    "Measure names the row and Value is its reading, here and in CAPTURE and "
    "MEMORY.",
    "- File: the database file's size.",
    "- WAL: the write-ahead log, recent writes not yet copied into the file. "
    "It grows and shrinks by itself.",
    "- Disk free, Disk size: the file system holding the database. DISK LOW "
    "means less than 1 GB or less than 10% is free: make room, or ntpgeo will "
    "soon be unable to save.",
    "- Disk: \"measuring growth\" for the first hour. Then it shows when the "
    "disk will be full at the current rate and how fast free space falls, or "
    "\"not growing\".",
    "- Oldest data: the age of the oldest minute kept, beside how much "
    "history is kept.",
    "- Old data deletion: minutes older than that are deleted, for about a "
    "second each minute. \"behind\" means some are still waiting, after a "
    "long gap or a shorter history; it catches up by itself.",
    "- Writes OK, Writes failed: minutes saved, and minutes that could not be "
    "saved. Failed writes mean LOSS/FAILURE: check the disk and syslog.",
    "- Backlog: minutes waiting to be saved, and the most so far. Staying "
    "above 1 means saving is too slow.",
    "- Jobs dropped: minutes given up because the queue was full. Not zero "
    "means LOSS/FAILURE.",
    "- Packets lost: the packets in those minutes: counted on the live pages, "
    "never saved, so missing from the reports.",
    "- Enqueue rejections: times the queue was full.",
    "- Complete minutes: minutes written whole this run, of those written. A "
    "loss marks only the minute it happened in, and reports give rates only "
    "for windows of complete minutes.",
    "## Capture",
    "- BPF drops: packets the operating system threw away during this run "
    "because ntpgeo did not take them in time. The counts on the other pages "
    "are then lower than reality; NTP itself is not affected. Not zero means "
    "LOSS/FAILURE; raise the capture buffer with -b.",
    "- BPF received: packets that passed the kernel filter.",
    "- Filter: the kernel filter, normally udp dst 123.",
    "- Direction: inbound means only packets arriving at this host; all means "
    "not limited.",
    "- Descriptor: locked means the filter cannot be changed and nothing can "
    "be sent through it.",
    "- IPv6 decoder: whether IPv6 packets are decoded on this link.",
    "- Link type (DLT): the interface's framing, such as 1 for Ethernet or 51 "
    "for PPPoE.",
    "- Wait: how capture waits. poll+timer wakes for packets or after the "
    "time shown; timer only after the time.",
    "- BPF buffer: the size asked for and the size the kernel gave. A smaller "
    "second size means the kernel capped it.",
    "- Dispatches: batches handed over by the packet filter.",
    "- Full batches: batches at the size limit. Many mean bursts near what "
    "capture can take.",
    "- Dispatch gap peak: the longest pause between batches. Long pauses risk "
    "drops.",
    "## Memory",
    "- Addresses kept: addresses held with full detail now, the ones Sources "
    "lists.",
    "- Address limit, Rejected: shown only with NTPGEO_SOURCE_LIMIT set: the "
    "limit, and the addresses turned away over it. Rejections make address "
    "tracking incomplete.",
    "- Address memory: the address storage, not all the memory ntpgeo uses.",
    "- Budget: the memory allowed for addresses (M sets it); beyond it the "
    "oldest are dropped. \"too small\" means every address kept was active "
    "this minute, so none could be dropped.",
    "- Covers: the age of the oldest address kept: how far back Sources "
    "reaches.",
    "- Dropped: addresses dropped to stay within the budget. Normal.",
    "- Not kept: new addresses refused because the budget was full of this "
    "minute's.",
    "- Last 24 h: the addresses seen in the last 24 hours, and the memory "
    "that record takes. With address tracking off, \"~\" and an estimate.",
    "- Blocks: storage blocks, of 32 addresses each.",
    "- Index: the table that finds an address.",
    "- Retired: an old index still being freed after the index grew.",
    "- Growth backlog: entries left to move into a larger index.",
    "- Growth step, Release step: the latest and the longest step growing or "
    "freeing the index, done a little at a time so capture never stalls.",
    "- Failures: index allocations and releases that failed. Not zero is "
    "worth reporting.",
    "## Validation reasons",
    "Why UDP 123 packets were invalid, by Reason. Shares are of UDP 123, "
    "except Capture short, of Seen. One packet can have several reasons, so "
    "the rows need not add up to Invalid.",
    "- Version invalid: a version outside 1 to 4.",
    "- Mode invalid: the reserved mode 0.",
    "- Stratum invalid: a time packet claiming a stratum above 16.",
    "- Short wire header: shorter than its header: 48 bytes for time packets, "
    "12 for control, 8 for private.",
    "- Format invalid: a control or private item running past the end of the "
    "packet.",
    "- Capture short: the capture kept less than the whole packet; often a "
    "harmless tail.",
    "## Parser stages",
    "The Stage that rejected each packet before NTP was reached. Shares are "
    "of Seen, including ignored traffic.",
    "- DLT/link: unsupported or bad link framing.",
    "- IPv4 header: a bad IPv4 header or version.",
    "- IPv4 length: a length beyond the captured frame.",
    "- IPv4 non-UDP: not UDP. Ignored, not malformed.",
    "- IPv4 UDP: a bad UDP header or length.",
    "- IPv6 header: a bad IPv6 header or payload length.",
    "- IPv6 extension: an extension header out of bounds.",
    "- IPv6 fragment: a bad fragment; whole fragments are ignored.",
    "- IPv6 UDP: a bad UDP header or length.",
    "## Lookups",
    "Two tables: what the lookups found, then the reference data they use. In "
    "the first, Lookup names the row and Count is how many times:",
    "- IPv4 data, IPv6 data: counted packets by family; together they make "
    "Accounted.",
    "- Unknown country: lookups that found no country, shown as ?? Unknown on "
    "page 1. It counts lookups, not addresses.",
    "- No network: lookups that matched no network range.",
    "- Network allocation: times the network totals could not grow, for lack "
    "of memory. Not zero means LOSS/FAILURE.",
    "- Malformed rows: rows of the IPtoASN file skipped when it was read.",
    "- Unrouted rows: valid ranges the IPtoASN file marks as ASN 0, not "
    "routed.",
    "- Observed IPv6: IPv6 packets seen, before validation.",
    "In the second, Reference data, State is each file's size or date and "
    "Detail where it comes from. Stale means older than 45 days for the "
    "country database, or older than 3 days for the files refreshed daily. "
    "Changed is how much a file differs from the one before. Files are read "
    "when ntpgeo starts: restart it to load newer ones.",
    "- Country database, Country data built: the database's type and when it "
    "was built; ntpgeo-dbip refreshes it monthly.",
    "- IPtoASN ranges: the network ranges, with the file's date.",
    "- PeeringDB names, PeeringDB file: the networks PeeringDB names, and the "
    "file's date; refreshed daily at 04:17.",
    "- Address kinds, Kinds file: the ranges of known kinds and their "
    "providers, and the file's date; refreshed daily at 05:41.",
    "- Registration, Registry file: the registration ranges of the five "
    "regional registries, and the file's date; refreshed daily at 06:13.",
    "The credits the data's sources ask for come last.",
    "## Traffic rates",
    "r shows request rates and address activity in place of the tables.",
    "- Current (completed 1s): requests in the last complete second.",
    "- 1m, 5m and 15m average: requests a second over each window; N/A until "
    "the session is that old.",
    "- Session average: requests a second since capture started.",
    "- Peak 1m: the busiest minute so far, and when it came, counted from the "
    "start.",
    "- Addresses kept now: addresses held with full detail, as on "
    "Sources.",
    "- The Window table: for each window, Active addresses sent packets in "
    "it, New were first seen in it, and Returning were seen before it.",
    "- New addresses per minute (last 1m): the addresses first seen in the "
    "last minute.",
    "",
    "# Good to know",
    "- On a terminal at least 126 columns wide Health opens in the technical "
    "view; once you press d, your choice stays.",
    "",
    "# Keys on this page",
    "- d: show or hide the technical view.",
    "- [ and ]: the previous or next row of tables in the technical view.",
    "- r: show or hide the traffic rates.",
    NULL};

static const char *const kinds_help[] = {
    "# What this page shows",
    "Traffic from addresses of known kinds, such as machines in a cloud rather "
    "than someone's computer or phone. Use it to see how much of your traffic "
    "is not from ordinary clients.",
    "",
    "# A little background",
    "A kinds file lists address ranges and what each one is. ntpgeo-kinds "
    "fetches it daily from what the providers themselves publish. Each kind "
    "belongs to a category:",
    "- cloud: the ranges cloud providers publish for their machines; a client "
    "there is a server, not someone's computer or phone.",
    "- cdn: content delivery networks.",
    "- relay: privacy relays; the region is roughly where the user is.",
    "- tor: Tor exits and relays.",
    "- satellite: satellite internet, by the city its users are near.",
    "- crawler: search and AI crawlers, from their own lists.",
    "- abuse: the Spamhaus DROP list.",
    "- scanner: internet-wide scanners.",
    "- hosting: hosting companies that publish no list, by their AS numbers.",
    "ntpgeo(8) lists every kind and its source.",
    "",
    "# What's on screen",
    "One row per provider with traffic, busiest first. On a wide terminal the "
    "top row's detail sits beside the table.",
    "- Rank: position in the current order.",
    "- Kind: the category the provider belongs to.",
    "- Provider: the company or list the addresses come from.",
    "- Packets: counted packets from the provider's addresses.",
    "- Requests: how many of those were time requests (mode 3).",
    "- Addresses: how many of its addresses sent packets in the last 24 hours. "
    "With address tracking off, \"~\" and an estimate, and N/A for regions "
    "and countries.",
    "- Reqs/addr: the average number of time requests per address in the "
    "last 24 hours.",
    "- Share: the provider's percentage of all counted packets.",
    "- Kinds not shown: how many more providers there are below the rows on "
    "screen.",
    "",
    "# Other views",
    "- Detail (d): one provider at a time: its busiest regions, and the "
    "countries its addresses are located in.",
    "",
    "# Good to know",
    "- Regions and countries come from different places. A region is the "
    "provider's own label, taken as it is from its list. It may be a city, a "
    "data centre or a code. A country is where the country database puts "
    "each address, so the two can disagree. Each table keeps its busiest 20.",
    "- Tor's lists change hourly, so its figures are approximate.",
    "- Packets from addresses no regional registry has delegated are counted "
    "on page 6, in the technical view's checks.",
    "- ntpgeoctl status gives each network type's share of the packets.",
    "",
    "# Keys on this page",
    "- s, S and r: sort the table; see Sorting a table below.",
    "- d: show the selected provider in full; d again goes back.",
    "- [ and ]: the previous or next provider in detail.",
    NULL};

static const char *const top_help[] = {
    "# The top of every page",
    "- First line: ntpgeo's version, how long it has been running and the "
    "page's title.",
    "- Second line: the pages. The one in brackets is shown.",
    "- Requests: how many time requests clients have sent since ntpgeo "
    "started. In NTP terms these are \"mode 3\" packets, the kind a client "
    "sends when it asks for the time.",
    "- The rate after it is the number of requests in the most recent full "
    "second.",
    "- If ntpgeo is losing packets or the disk is nearly full, the line also "
    "says so and points to page 6.",
    "- addresses off: tracking is off, so address counts are estimates.",
    NULL};

static const char *const sorting_help[] = {
    "# Sorting a table",
    "On pages 1, 2, 3 and 4, s sorts the table on the next column to the "
    "right. S sorts on the one to the left, and r reverses the order. "
    "The sorted column is marked * in its natural order (largest numbers, A to "
    "Z, newest first) and ^ when reversed. On an NTP versions table, Rank* "
    "means the main table's order, by packets. Each table remembers its own "
    "sort.",
    NULL};

static const char *const searching_help[] = {
    "# Searching a table",
    "On pages 1, 2 and 3, press / and type a word to show only the rows that "
    "match. Upper and lower case do not matter. Press Enter to keep the filter "
    "while you look around, / again to change it, and Esc to remove it. "
    "Percentages still describe all traffic, not just the rows that match.",
    "",
    "# Searching the help",
    "With help open, press / and type a word to find it in the help of all six "
    "pages, starting on this one. Matches are highlighted as you type, and "
    "help goes to the first. n goes to the next and N to the previous, moving "
    "on to other pages. Enter keeps the search while you read, / changes it, "
    "and Esc clears it; a second Esc closes help.",
    NULL};

static const char *const words_help[] = {
    "# Words used on these pages",
    "- Packets: NTP packets ntpgeo counted. Seen also includes packets it "
    "recognised but did not count, such as management messages.",
    "- Addresses: different source IP addresses. An address is not a device.",
    "- Requests: time requests from clients (NTP mode 3).",
    "- Pkts/addr and Reqs/addr: packets or requests per address, both counted "
    "over the last 24 hours.",
    "- Share: percentage of all counted packets. Addr share is a percentage of "
    "addresses.",
    "- Active 5m: addresses that sent a packet in the last five minutes.",
    "- Old ver%: share of packets sent with NTP versions 1 to 3.",
    "- UDP 123: every packet sent to the NTP port, valid or not. Invalid% is "
    "the share of those that were invalid.",
    "- Network: an independently run part of the internet, identified by its "
    "number, the ASN.",
    "- N/A: not enough information yet. It never means zero.",
    NULL};

static const char *const moving_help[] = {
    "# Moving around",
    "- 1 to 6: jump straight to a page: 1 Country, 2 Networks, 3 Sources, 4 "
    "Kinds, 5 Protocol, 6 Health. Tab or the Right arrow goes to the next "
    "page, and Shift-Tab or the Left arrow goes back. With help open, these "
    "show the help for that page.",
    "- Up/Down: move one row or line. Page Up/Page Down: move one screen. "
    "These scroll every table, detail view and text view, on every page. The "
    "line under a long view says which rows are shown.",
    "- { and }: in a detail view, the same as Up and Down.",
    "- ?: show or hide this help. Esc also closes it.",
    "- C: switch colour on or off.",
    "- q: quit ntpgeo (y confirms); here q closes help.",
    "- Ctrl-C: quit ntpgeo at once.",
    "- Attached with ntpgeoctl live, q and Ctrl-C detach at once; capture "
    "keeps running.",
    "- i: turn address tracking off (asks first) or on again.",
    "- M: set the memory for addresses; lowering it asks first.",
    NULL};

enum {
	HELP_LINE = 512,
	HELP_RANGES = 32 /* matches kept for one entry */
};

struct help_writer {
	struct live_frame *frame;
	size_t line, first, rows, row;
	int width, heading;
	/* The search: an entry's matches, and those of the entries before. */
	const char *word;
	size_t word_length, match, current, found_line;
	struct {
		size_t start, end;
	} ranges[HELP_RANGES];
	size_t nranges;
};

/* Where each match of the entry TEXT is. */
static void
help_find(struct help_writer *w, const char *text)
{
	size_t length = strlen(text), at = 0;

	w->nranges = 0;
	while (w->word_length != 0 && at + w->word_length <= length)
		if (strncasecmp(text + at, w->word, w->word_length) == 0) {
			if (w->nranges < HELP_RANGES) {
				w->ranges[w->nranges].start = at;
				w->ranges[w->nranges++].end =
				    at + w->word_length;
			}
			at += w->word_length;
		} else
			at++;
}

/*
 * Each match on this row, from the entry offsets in ORIGIN, its gaps in the
 * row's own style: a row may hold part of a match, or several.
 */
static void
help_spans(struct help_writer *w, const size_t *origin, size_t length)
{
	int base = w->heading ? UI_STYLE_HEADING : UI_STYLE_NONE;
	size_t at = 0, r;

	for (r = 0; origin != NULL && r < w->nranges; r++) {
		size_t col = 0, end;
		int current = w->match + r == w->current;

		while (col < length && (origin[col] == SIZE_MAX ||
		    origin[col] < w->ranges[r].start ||
		    origin[col] >= w->ranges[r].end))
			col++;
		if (col == length)
			continue;
		for (end = col; end < length && origin[end] != SIZE_MAX &&
		    origin[end] >= w->ranges[r].start &&
		    origin[end] < w->ranges[r].end;
		    end++)
			;
		if (current && w->found_line == SIZE_MAX)
			w->found_line = w->line;
		if (w->frame == NULL)
			continue;
		if (base != UI_STYLE_NONE && col > at)
			ui_frame_span(w->frame, w->row, at, col - at, base);
		ui_frame_span(w->frame, w->row, col, end - col,
		    current ? UI_STYLE_FOCUS : UI_STYLE_SELECTED);
		at = end;
	}
	if (w->frame != NULL && base != UI_STYLE_NONE && length > at)
		ui_frame_span(w->frame, w->row, at, length - at, base);
}

static void
help_line(struct help_writer *w, const char *text, size_t length,
    const size_t *origin)
{
	if (w->line >= w->first && w->line < w->first + w->rows) {
		help_spans(w, origin, length);
		ui_frame_printf(w->frame, "%.*s\n", (int)length, text);
		w->row++;
	} else if (w->frame == NULL)
		help_spans(w, origin, length);
	w->line++;
}

/* A new row's prefix, which comes from no offset in the entry. */
static size_t
help_next_row(char *line, size_t size, size_t *origin, const char *prefix)
{
	size_t length = strlcpy(line, prefix, size), i;

	for (i = 0; i < length; i++)
		origin[i] = SIZE_MAX;
	return length;
}

/* Greedy word wrap with a hanging indent for list items. */
static void
help_wrap(struct help_writer *w, const char *text, const char *first_prefix,
    const char *next_prefix)
{
	char line[HELP_LINE];
	size_t origin[HELP_LINE], i;
	size_t limit = w->width > 1 ? (size_t)w->width - 1 : 1, used, base;
	const char *p = text;
	help_find(w, text);
	for (i = 0; i < sizeof(origin) / sizeof(origin[0]); i++)
		origin[i] = SIZE_MAX;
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
			help_line(w, line, used, origin);
			used = base = help_next_row(line, sizeof(line), origin,
			    next_prefix);
		}
		if (used > base) {
			origin[used] = (size_t)(p - text) - 1;
			line[used++] = ' ';
		}
		while (n > 0) { /* split only words longer than a whole line */
			size_t take;
			if (used >= limit) {
				help_line(w, line, used, origin);
				used = base = help_next_row(line, sizeof(line),
				    origin, next_prefix);
			}
			take = n < limit - used ? n : limit - used;
			memcpy(line + used, p, take);
			for (i = 0; i < take; i++)
				origin[used + i] = (size_t)(p - text) + i;
			used += take;
			p += take;
			n -= take;
		}
	}
	if (used > base)
		help_line(w, line, used, origin);
	w->match += w->nranges;
	w->nranges = 0;
}

/* A heading in capitals, as the page's own section titles are. */
static void
help_heading(struct help_writer *w, const char *text, const char *prefix)
{
	size_t c;
	char heading[128];
	size_t n = strlcpy(heading, text, sizeof(heading));

	for (c = 0; c < n && c < sizeof(heading); c++)
		if (heading[c] >= 'a' && heading[c] <= 'z')
			heading[c] = (char)(heading[c] - 'a' + 'A');
	w->heading = 1;
	help_wrap(w, heading, prefix, prefix);
	w->heading = 0;
}

/*
 * "# " a section heading, "## " a table's under it (indented, after a blank
 * row), "- " a list item, "" a blank row; anything else a paragraph.
 */
static void
help_section(struct help_writer *w, const char *const *entries)
{
	size_t i;
	for (i = 0; entries[i] != NULL; i++) {
		const char *entry = entries[i];
		if (entry[0] == '\0')
			help_line(w, "", 0, NULL);
		else if (entry[0] == '#' && entry[1] == ' ')
			help_heading(w, entry + 2, "");
		else if (strncmp(entry, "## ", 3) == 0) {
			if (i > 0 && entries[i - 1][0] != '\0')
				help_line(w, "", 0, NULL);
			help_heading(w, entry + 3, "  ");
		} else if (entry[0] == '-' && entry[1] == ' ')
			help_wrap(w, entry + 2, "  - ", "    ");
		else
			help_wrap(w, entry, "", "");
	}
}

static const char *const *const help_pages[UI_PAGE_COUNT + 1] = {
    [UI_PAGE_COUNTRY] = country_help,
    [UI_PAGE_NETWORKS] = networks_help,
    [UI_PAGE_SOURCES] = sources_help,
    [UI_PAGE_PROTOCOL] = protocol_help,
    [UI_PAGE_HEALTH] = health_help,
    [UI_PAGE_KINDS] = kinds_help};

static void
help_shared(struct help_writer *w)
{
	const char *const *const shared[] = {top_help, sorting_help,
	    searching_help, words_help, moving_help};
	size_t i;

	for (i = 0; i < sizeof(shared) / sizeof(shared[0]); i++) {
		help_line(w, "", 0, NULL);
		help_section(w, shared[i]);
	}
}

static void
help_content(struct help_writer *w, int page)
{
	help_section(w, help_pages[page >= 1 && page <= UI_PAGE_COUNT ?
		page :
		UI_PAGE_COUNTRY]);
	help_shared(w);
}

size_t
ui_help_matches(int page, const char *word)
{
	struct help_writer w = {.width = 80,
	    .word = word,
	    .word_length = strlen(word),
	    .current = SIZE_MAX,
	    .found_line = SIZE_MAX};

	if (page >= 1 && page <= UI_PAGE_COUNT)
		help_section(&w, help_pages[page]);
	else
		help_shared(&w);
	return w.match;
}

/* The line under help: where a search stands, or where the view is. */
static void
help_status(struct live_frame *frame, const struct ui_help_search *search,
    size_t first, size_t body, size_t total)
{
	if (search->editing)
		ui_frame_printf(frame,
		    "Search help: %s_   (Enter keeps, Esc clears)\n",
		    search->word);
	else if (search->word[0] != '\0' && search->total != 0)
		ui_frame_printf(frame,
		    "\"%s\": %zu of %zu, %s   (n next, N previous, / change, "
		    "Esc clear)\n",
		    search->word, search->number, search->total,
		    search->place);
	else if (search->word[0] != '\0')
		ui_frame_printf(frame,
		    "No match for \"%s\"   (/ change, Esc clear)\n",
		    search->word);
	else if (total > body)
		ui_frame_printf(frame,
		    "-- lines %zu-%zu of %zu: Up/Down or Page Up/Down to "
		    "scroll, Esc to close --\n",
		    first + 1, first + body < total ? first + body : total,
		    total);
	else
		ui_frame_printf(frame,
		    "-- end of help: press ? or Esc to close --\n");
}

void
ui_help_render(struct live_frame *frame, int page, int width, int rows,
    size_t *scroll, const struct ui_help_search *search)
{
	struct help_writer count = {.width = width > 0 ? width : 80,
	    .word = search->word,
	    .word_length = strlen(search->word),
	    .current = search->current,
	    .found_line = SIZE_MAX};
	size_t body = rows > 1 ? (size_t)rows - 1 : 1, total, first, i;
	help_content(&count, page); /* measuring pass: nothing is written */
	total = count.line;
	first = scroll != NULL ? *scroll : 0;
	/* Two lines above the match, to show what leads into it. */
	if (search->jump && count.found_line != SIZE_MAX)
		first = count.found_line > 2 ? count.found_line - 2 : 0;
	if (total <= body)
		first = 0;
	else if (first > total - body)
		first = total - body;
	if (scroll != NULL)
		*scroll = first;
	struct help_writer out = {.frame = frame,
	    .first = first,
	    .rows = body,
	    .width = count.width,
	    .word = count.word,
	    .word_length = count.word_length,
	    .current = search->current,
	    .found_line = SIZE_MAX};
	for (i = 0; i < frame->length; i++)
		out.row += frame->data[i] == '\n';
	/* Help is styled by what it is, never by the page behind it. */
	frame->spans_only = 1;
	help_content(&out, page);
	help_status(frame, search, first, body, total);
}
