# Measurement

What each number ntpgeo shows means, over what period, and what it cannot
prove. For how to read the display, use `?` on any page or the manual; this is
for whoever has to trust the figures. It describes the current release; what
changed, and when, is at the end.

## Admission

The kernel filter passes UDP to destination port 123: client requests, and
anything else sent to that port. Capture takes 512 bytes of each packet and
keeps the captured length apart from the length on the wire. Declared IP, UDP
and PPPoE lengths must fit what was on the wire; bytes missing from the capture
are capture truncation, not evidence of a malformed packet. A UDP payload that
is incomplete is not admitted, even when the 48-byte NTP header is visible.

`packet_parse.c` gives each packet exactly one outcome:

| Outcome | Meaning |
|---|---|
| Rejected | Unusable before NTP: bad link, IP or UDP framing, an unknown link type. |
| Capture truncated | Cut short by the capture before the UDP header. |
| Ignored | Valid, but not UDP to port 123, or an IP fragment. |
| Data | NTP version 1-4, mode 1-5, stratum 0-16, header complete. |
| Control | Mode 6, with its 12-byte header and a count that fits the payload. |
| Private | Mode 7, ntpd's format: 12-bit item count and size, reserved bits zero, items that fit. |
| Invalid | Port 123, but a field the NTP header cannot hold. |
| Truncated | Port 123 and valid so far, but cut short by the capture. |

The last five are "UDP 123". A visible invalid field outranks truncation.
Admission is structural only: checksums, authentication, extension fields and
the meaning of opcodes are not checked. Stratum 0 means unspecified (or a
kiss-o'-death reply), 1 primary, 2-15 secondary, 16 unsynchronised: a header
ntpgeo can read, not a usable time source. Control and private packets enter
only the version and mode tables, never the stratum, address or polling ones.

The PPPoE decoder expects the layout seen on `pppoe0` (OpenBSD 7.9, unchanged
on 8.0): version and type, code, session, payload length, PPP protocol, then
the IP packet.

The capture process sends records to the main process in batches, in
messages of at most 256 records; a full message is a full batch on Health.
After a full batch it asks libpcap again at once: one read from the kernel
can hold more packets than a batch, and the kernel does not signal them
again.

## Counting a packet

Each data packet is accounted once: its country is looked up once (`geoip.c`),
its network from the kept address or the ranges (`asn_table.c`), and then its
kind and registration. It counts in its country, network, kind, NTP version
and mode, and in the address's own record (`source_store.h`). A packet whose
country slot cannot be made is an accounting failure, counted, and in no
total.

Three periods, and every figure belongs to one:

| Period | Figures |
|---|---|
| Since capture started | Packets, Requests, the NTP version and mode columns, Share, validation outcomes, Seen and Tracked on Protocol |
| The last 24 hours | Addresses (distinct), and both sides of Reqs/addr and Pkts/addr |
| The last 5 minutes | Active 5m on Networks |

- **Addresses** are distinct source addresses with a packet in the last 24
  hours, from the 24-hour record (`seen_store.c`): counted once when first
  seen, under the country, network and kind they had then, and subtracted 24
  hours after their last packet, by packet time. They are exact even when the
  memory budget drops full records. An address is not a device: NAT merges
  devices, and one device can use several addresses.
- **Reqs/addr and Pkts/addr** divide the last 24 hours' requests or packets,
  kept by the hour in `day_ring.h`, by the last 24 hours' addresses. The ring
  covers the current hour and the 23 before it, so the two sides agree to
  within an hour.
- **Share** is a part of all accounted data packets, unknown country and
  unknown network included.
- **Tracking off** (`-N`, `i`): no address is kept. Country, kind and total
  address counts are estimated with HyperLogLog (`hll.h`, about 3% error) and
  shown with `~`; other address figures are N/A. Every packet still counts in
  every other total, networks included.
- **Incomplete tracking**: when the record limit or memory refuses an address,
  its packets still count, and pages say address figures are a retained
  subset. An address whose 24-hour record cannot be made is in no address
  count until one can be made; the failure counts as a tracking failure.

## The pages

### 1 Country

One row per country with accounted data, busiest first. `??` is packets with
no country in the database; it is a row and part of every share, but not
counted among countries.

- The **versions** view (`v`): for each country, the addresses that used each
  NTP version (one address can use several, so they overlap), Old ver% (the
  country's packets sent as NTPv1 to NTPv3), and on a wide terminal packets
  per address for each version.
- The **validation** view: each country's UDP 123 packets by outcome, with
  Invalid% of all its UDP 123 packets. Data packets take the country found
  when accounted; control, private, invalid and truncated ones take a kept
  address's country, or a fresh lookup. Packets that get none are counted
  as not attributed, not blamed on `??`; Protocol's detail view shows them.
- **Detail** (`d`) adds the requests of the last 24 hours, the share from
  address kinds, and how much is registered in another country.

### 2 Networks

One row per network (AS number) seen, from the IPtoASN ranges. CC is where the
range is registered, or MIXED when its addresses' ranges name several; it is
not where the users are.

- **Packets** count every accounted packet from the network's ranges, whether
  or not its addresses are kept.
- **Active 5m**: the network's addresses that sent a packet in the last five
  minutes, each once however many packets it sent.
- `g` groups networks by their PeeringDB organisation; the sums are exact,
  since an address is in one network.
- The versions and validation views and detail work as on Country.

### 3 Sources

The busiest addresses by packets, from a heap of the top 1,024, exact for
every address it holds. Requests are mode-3 packets; Last seen is the time
since the address's last packet. The list stops at 1,024 rows; "Listed
(partial)" means it is shorter than the addresses kept for another reason,
such as memory.

### 4 Kinds

Traffic from addresses in the ranges clouds, CDNs, relays, crawlers, Tor and
Spamhaus DROP publish ([reference-data.md](reference-data.md)): per kind,
packets, requests, addresses, Reqs/addr and Share. Detail shows the kind's
busiest regions, in its own names, and the countries its addresses are
located in.

### 5 Protocol

Three tables, VERSION, MODE and STRATUM:

- **Seen**: every header with that version or mode, control and private
  included.
- **Packets**: admitted data, before accounting.
- **Tracked**: of those, from kept addresses.
- **Addresses** and **Pkts/addr**: as above, by version.

`v` shows the cross-tables (version by mode, stratum by mode, stratum by
version) of admitted data; `[` and `]` page their columns. Detail adds the
version population (addresses that used only one version, or several) and
attribution of UDP 123 outcomes to a country and a network.

### 6 Health

Whether ntpgeo itself is keeping up. The status is LOSS/FAILURE on any kernel
drop, accounting failure, lost minute or failed write, tracking failure, or a
reconciliation gap; DISK LOW when the disk is nearly full or will be within a
day. The technical view (`d`) checks that counts add up:

- `seen = rejected + capture truncated + ignored + UDP 123`
- `UDP 123 = data + control + private + invalid + truncated`
- `data = accounted + accounting failed`

and that countries, families, versions, modes and strata each sum to their
totals. A zero gap does not prove that nothing was dropped by the kernel or
lost on the way to the database: those have their own rows.

The **rates** view (`r`):

- Request rates over completed seconds: the last second, 1, 5 and 15 minute
  averages (N/A until the capture is that old), the run's average, and the
  busiest minute.
- Activity: addresses active, new and returning in the last 1, 5, 15, 30 and
  60 minutes. New means first seen in the window; returning means active but
  seen before it. These are addresses, not devices, and not survival.

Delivery lag is the time from a packet's timestamp to its processing, clamped
to 0-60 seconds; clock changes distort it, and it never steers scheduling.

## Poll intervals and concentration in `stats`

- **Poll intervals** come only from mode-3 requests from kept addresses: the
  time between one request and the next, in eleven bins from under 8 seconds
  to an hour and over (intervals over 24 hours are dropped). An interval is
  excluded, and counted, when timestamps go backwards, when a packet arrived
  over five seconds late, or when kernel drops happened between the two.
  `stats` sums the accepted ones of its window from the minute totals
  (`capture_interval`), with their median bin. They are not stored by
  country, network or family, so a filtered `stats` shows them as N/A.
- **Address concentration** in `stats` is the share of the window's data
  packets in address rows that the busiest 10, 100 and 1,000 addresses sent,
  exact, from the stored rows. Like the address count, it needs complete
  address rows in every minute of the window.

## Computed, but not on screen

Each analysis pass also computes, from the live addresses, client polling
cohorts, source concentration and an experimental model that relates request
rate to polling interval. No page or report shows them; 3.96.0 is to remove
them. Until 3.94.0, `ntpgeo population` computed the same from stored
history:

- **Cohorts** are addresses with at least 5 requests and 4 intervals, and
  then by how long their requests spanned: 5, 15, 30 minutes or an hour, the
  last two with at least 10 requests. Each casts one vote: the bin holding
  its median interval.
- **The model** needs 30 qualifying addresses and 15 minutes of capture, and
  is N/A on any loss, low-confidence evidence or unfinished analysis. Its
  ranges are scenarios, not confidence intervals or device counts.
- **Concentration** (the share of the busiest 10, 100, 1,000 addresses) is
  exact where the top 1,024 cover the rank, and N/A where they do not.

## Stored history

What the database keeps, and how reports select windows and coverage, is in
[storage.md](storage.md). Rows written before version 2 are untyped: they may
include packets that today are invalid, control or private, and are never
read as mode-3 requests or polling evidence.

## Limits

- Countries come from a database and are a best guess for the address, not
  the device or person.
- Packets can be forged: a source address, and so its country and network,
  is what the packet says. Unallocated addresses (Health) are a sign of it.
- The figures describe what reached this host's interface. Kernel drops are
  counted and shown, never estimated back.

## What changed, and when

- 3.29.0: distinct counts from the 24-hour record.
- 3.85.0: the Networks column of active addresses is named for what it
  counts; a search keeps ranks.
- 3.86.0: Reqs/addr and Pkts/addr over the last 24 hours on both sides;
  network packets counted whether or not addresses are kept.
- 3.87.0: a full batch is a full message of 256 records.
- 3.90.0: the rest of a kernel read follows a full batch at once; an address
  without a 24-hour record is in no address count.
- 3.94.0: `population` removed; `stats` shows the poll intervals and the
  address concentration.
