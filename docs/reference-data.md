# Reference data

What ntpgeo knows about an address comes from files that helpers fetch. This
document says where each file comes from, how it is checked, and what its terms
allow. Read it before changing a source or adding one.

ntpgeo itself makes no network requests. Five helpers in
`/usr/local/libexec/ntpgeo/` fetch the data, run from `_ntpgeo`'s crontab; ntpgeo
reads the results once at start with its own parsers, and a new file takes effect
at the next start. Nothing about the traffic is sent: each list is a whole
download, never one request per address or network.

| Data | Helper | Runs | File | Parser | Terms |
|---|---|---|---|---|---|
| Country | `ntpgeo-dbip` | 05:23 on the 3rd | `/var/db/ntpgeo-dbip/dbip-country-lite.mmdb` | `geoip.c`, libmaxminddb | CC BY 4.0: credit "IP geolocation by DB-IP" (https://db-ip.com) wherever it is shown |
| Network ranges | `ntpgeo-networks` | 03:47 daily | `/var/db/ntpgeo-networks/ip2asn-combined.tsv` | `asn_table.c` | IPtoASN's public data |
| Address kinds | `ntpgeo-kinds` | 05:41 daily | `/var/db/ntpgeo-kinds/kinds.tsv` | `cloud_table.c` | Each list's own; a credit a list's terms ask for is in the file |
| Registration | `ntpgeo-registry` | 06:13 daily | `/var/db/ntpgeo-registry/registry.tsv` | `registry_table.c` | The registries' public statistics |
| Network names | `ntpgeo-peeringdb` | 04:17 and 05:47 daily | `/var/db/ntpgeo-peeringdb/networks.tsv` | `peeringdb.c` | PeeringDB's acceptable use policy, below |

Each `setup-*.sh` in `/usr/local/share/ntpgeo/` (`pkg/` in the source tree) makes
the first fetch and installs the crontab line; `pkg/deploy.sh` runs them after
installing, and a file still fresh is not fetched again. Cron failures are
mailed to root. A MaxMind GeoLite2 file kept by `geoipupdate` also works for
countries.

## What every helper does

- HTTPS only, and a redirect to anything else is refused.
- Certificates and host names are checked, with TLS 1.2 or later:
  `tests/test_helper_redirects.sh` holds every helper to the same opener.
- Reads are bounded, including what a compressed download expands to.
- The result is checked before it replaces anything, and written to a temporary
  file and renamed, so a failed run leaves the previous file and exits non-zero
  with one line on stderr.
- The change from the previous file is measured, and a change too large to be
  ordinary is refused. `--accept-change` installs it anyway, for when the
  change is real.
- Standard library only, and for DB-IP mmdblookup(1). They run as `_ntpgeo`,
  which cannot reach the database: see [security.md](security.md).

What each file must still get past is below. The C parsers trust none of this:
they check every field again, because the file may not have come from the helper.
`tests/test_differential.sh` proves the two agree: every line a helper writes is
one ntpgeo accepts.

## Country: ntpgeo-dbip

Fetches `https://download.db-ip.com/free/dbip-country-lite-YYYY-MM.mmdb.gz`,
this month's, or last month's while this month's is not out.

| Check | Limit |
|---|---|
| Download | 100 MB, and the same once decompressed |
| Size | At least 1 MB; not under 70% of the file in place |
| Type | `DBIP-Country` in its metadata |
| Age | Newer than the file in place, or nothing is done |
| Answers | 35 addresses from large networks, looked up in old and new with mmdblookup(1): over 25% moved to another country is refused |

`--accept-change` skips the size and the comparison. On the host, three monthly
files agreed on all 35 addresses (2026-11-06) and DB-IP's monthly change was 2.0%
overall.

`geoip_country()` in `geoip.c` accepts only two ASCII letters from any file, and
turns anything else into `??`. `tests/fuzz_mmdb.c` runs mutated files through the
real library.

## Network ranges: ntpgeo-networks

Fetches `https://iptoasn.com/data/ip2asn-combined.tsv.gz`: range start, range
end, AS number, country and organisation.

| Check | Limit |
|---|---|
| Download | 64 MB compressed, 512 MB decompressed |
| Ranges | At least 100,000; not below 80% of the file in place |
| Moved | Not over 10% of ranges kept to another AS number |
| Lines | Anything `asn_table.c` would refuse is dropped: `valid()` in the helper is the same rule |
| Names | Control and format characters and line separators are removed |

`asn_table.c` skips and counts a malformed row: a name with a control byte, a
country that is not two letters (or `None` with AS 0). Rows with AS 0, country
`None` and organisation "Not routed" are valid unrouted ranges: their stored
country is `??`, and they are counted separately. Daily change on the host is
0.0% (2026-11-06).

`-a path` names another file, and `-a off` turns lookups off.

## Address kinds: ntpgeo-kinds

Fetches the address lists their owners publish:

| Kind | Source |
|---|---|
| AWS | `https://ip-ranges.amazonaws.com` |
| Google Cloud | `https://www.gstatic.com` |
| Azure | `https://www.microsoft.com`, then the file on `download.microsoft.com` it links |
| Oracle Cloud | `https://docs.oracle.com` |
| DigitalOcean | `https://digitalocean.com` |
| Linode | `https://geoip.linode.com` |
| Vultr | `https://geofeed.constant.com` |
| Cloudflare | `https://www.cloudflare.com` |
| Fastly | `https://api.fastly.com` |
| iCloud Private Relay | `https://mask-api.icloud.com` |
| Tor exits | `https://check.torproject.org` |
| Tor relays | `https://onionoo.torproject.org` |
| Starlink | `https://geoip.starlinkisp.net` |
| Spamhaus DROP | `https://www.spamhaus.org` |
| Googlebot | `https://developers.google.com` |
| Bingbot | `https://www.bing.com` |
| GPTBot | `https://openai.com` |
| Applebot | `https://search.developer.apple.com` |
| PerplexityBot | `https://www.perplexity.ai` |
| DuckDuckBot | `https://duckduckgo.com` |

Networks that publish no list (Censys's scanners, and the hosting companies
Hetzner, OVHcloud, Contabo, Alibaba Cloud, Tencent Cloud, Huawei Cloud, Leaseweb,
Scaleway, Hostinger and Datacamp) are taken by AS number from the IPtoASN file,
which must be at most three days old.

A provider whose list cannot be fetched or read keeps its ranges from the previous
file. Nothing is replaced unless the result has every provider, though those
added later (`OPTIONAL`) may be missing until their first good fetch. Where two
lists hold one prefix, the first in `PROVIDERS` keeps it: the more specific
kind.

| Check | Limit |
|---|---|
| Download | 64 MB each |
| Entries | Each a network address; none broader than /8 or /16 for IPv6 |
| Not routed | Private, loopback, documentation and multicast addresses are left out |
| List size | 600,000 prefixes each, 1,000,000 in all, which is the most `cloud_table.c` takes |
| DROP | Refused when older than 14 days |
| Tor relays | Between 3,000 and 30,000 |
| Fall | A kind of 20 prefixes or more not below half, and all kinds not below 70%, of the previous file |

The limits on prefix length exist so that a broken or tampered source cannot label
the whole Internet.

Growth is measured in IPv4 addresses against the previous file: a kind more than
doubling once it covers a /16, all kinds growing over a quarter, or a new kind
over 2% of IPv4. For now this only warns: "would be refused" goes to stderr, and
each run leaves one line in `kinds.tsv.growth`, so that the limits can be judged
on real figures before they refuse anything. The kinds together cover 5.52% of
IPv4, the largest (AWS) 2.38% and the newest at most 0.35% (2026-11-06); the
daily change is 0.1%.

### The file

Tab-separated: prefix, kind and region. The file declares its kinds in display
order, as `# kind key<TAB>name<TAB>category[<TAB>credit]`. `cloud_table.c` numbers
them 1 to n (at most 255, as an entry's kind is one byte) and keeps a sorted index
of the keys. Every per-kind array, in accounting and in the analysis snapshot, is
allocated for n + 1 slots when the kinds are set up; slot 0 is "none". The view
to `ntpgeoctl live` carries the declarations and the arrays after the networks,
each length checked, so the display names kinds by the capture's own table;
`ntpgeoctl status` carries the 24 busiest kinds by name. Version 1 files get the
23 kinds built in, in their old numbering (`enum cloud_provider`). The one kind
code singles out, DROP on the Protocol page, is found by key.

### Credits

A kind gets a credit only when its list's terms ask for one. It is declared in
the file, and shown in Health's Lookups section and the kinds report. No list
needs one today.

DROP's terms (https://www.spamhaus.org/drop/terms/), read in full on 2026-11-07,
ask for none; the man page carries "DROP list (c) The Spamhaus Project SLU" as a
courtesy. What they do ask:

- 2.3: they can change on the website, and checking is the user's job.
- 3.1: no licence is granted, so a copy of the list is never committed or shipped.
- 3.2: no use of the name, or of any reference to the data, in marketing,
  promotional or other commercial material. The README's plain mention would have
  to go if ntpgeo stopped being a free project.

## Registration: ntpgeo-registry

Fetches the five regional registries' extended delegation statistics, and each
one's `.md5` beside it:

- `https://ftp.afrinic.net`
- `https://ftp.apnic.net`
- `https://ftp.arin.net`
- `https://ftp.lacnic.net`
- `https://ftp.ripe.net`

| Check | Limit |
|---|---|
| Download | 100 MB each |
| Checksum | The file must match its `.md5` |
| Blocks | At least 1,000 from each registry |
| Country | Two capitals |
| Ranges | Not below 80% of the file in place |
| Moved | Not over 10% of ranges kept to another country |

Daily change on the host is 0.0% (2026-11-06). The registration country is
compared with where an address is located; that comparison is in
[measurement.md](measurement.md).

## Network names: ntpgeo-peeringdb

### Why

On 2026-10-27, PeeringDB listed the networks behind 96% of the requests in a
day of real traffic, including 9 of the 10 busiest. Its names are chosen by
the network operators, where IPtoASN has only registry handles. PeeringDB's
network type and scope fitted this traffic poorly: large Chinese carriers are
listed as "NSP" although they carry home and mobile users. ntpgeo therefore shows
type and scope only in network detail.

### Flow

```
cron, 04:17 daily, as _ntpgeo
  /usr/local/libexec/ntpgeo/ntpgeo-peeringdb -o /var/db/ntpgeo-peeringdb/networks.tsv
    one HTTPS request: https://www.peeringdb.com/api/net?fields=id,asn,name,aka,info_type,info_scope,org_id,status
    organisation names from organizations.tsv beside it

cron, 05:47 daily, as _ntpgeo
  /usr/local/libexec/ntpgeo/ntpgeo-peeringdb --organizations -o /var/db/ntpgeo-peeringdb/networks.tsv
    one HTTPS request: https://www.peeringdb.com/api/org?fields=id,name,status
    saves organizations.tsv and fills the names into networks.tsv

ntpgeo capture / live, at startup, before the sandbox
  -p FILE (default /var/db/ntpgeo-peeringdb/networks.tsv): strict parse into a read-only table
```

- The helper downloads the whole network list and, in a separate run, the
  whole organisation list, never one request per network, so PeeringDB does
  not learn which networks your clients use. PeeringDB gives an anonymous
  client about one large answer an hour (a second one gets HTTP 429 with
  Retry-After near an hour), hence the two runs 90 minutes apart. With an
  API key (`--api-key-file`) the limits are higher.
- It runs as `_ntpgeo`. The database belongs to `_ntpgeodb` with mode 0700,
  so the only code that parses the JSON from the internet cannot reach it.
- ntpgeo makes no network requests for this. The main process reads the file
  once, before `pledge`/`unveil`, and never changes the table afterwards. That
  is why the UI reads it without locks.
- A new file takes effect at the next start.

### The file

```
# ntpgeo-peeringdb 2
# fetched 2026-10-30T04:17:00Z networks 35754 source https://www.peeringdb.com/api/net
64498<TAB>Zeta EX<TAB><aka><TAB>Cable/DSL/ISP<TAB>Middle East<TAB>9001<TAB>7<TAB>Zeta Group
```

- Lines are sorted by AS number. The fields are AS number, name, aka, type,
  scope, the PeeringDB id (for `peeringdb.com/net/ID`), and the
  organisation's id and name. Before the first organisations run the name
  is empty; once names are saved, an organisation not among them (not
  `ok`) leaves both empty. Version 1 files, without the last two fields,
  are still read; they have no organisations.
- The helper keeps only records with status `ok`. It writes text as printable
  ASCII:
  - tabs and line breaks become spaces;
  - a name with other characters is replaced by an ASCII aka, or left empty;
  - names are cut at 100 characters.
- The helper refuses responses over 50 MB, fewer than 1,000 networks or
  organisations, and a list that fell by more than 10%.
  It writes atomically, so a failed run keeps the previous file.
- `peeringdb.c` rejects the whole file on any error and reports the line
  number. Errors include:
  - the header;
  - the field count;
  - AS numbers not increasing;
  - lengths;
  - non-printable bytes;
  - ids.

  Unknown types or scopes become "other". The parser has unit tests
  (`tests/test_peeringdb.c`) and a fuzzer (`tests/fuzz_peeringdb.c`).
- The default file being absent is silent, and a broken default file is a
  warning: names never stop capture. A file named with `-p` must load.
  `-p off` turns names off.

### Which name is shown

With tidied names on (`n`, the default), ntpgeo uses the first of these:

1. the cosmetic aliases in `ui_catalog.h`. They ship as examples on
   documentation AS numbers (RFC 5398), so they match no real network: edit
   them to add your own;
2. the PeeringDB name, unless it is a bare registry handle that the IPtoASN
   text already contains. A handle is one word with `-` or `_`, such as
   "CMNET-V4shandong-AS-AP";
3. the IPtoASN text.

With tidied names off, it always shows the IPtoASN text. Search on Networks
and Sources also matches the PeeringDB name, aka and organisation. Network
and address detail show the PeeringDB name, aka, type, scope, organisation
and page, or "not listed", or "off".

### Organisations

`g` on Networks groups the networks by organisation: one row per
organisation, named by it with the number of its networks, its figures
summed (each address is in one network, so the sums are exact) and its
busiest network's ASN. Networks not in PeeringDB, or whose organisation is
not listed, stay alone. The grouping is done in the display from the
snapshot after the search, so a search narrows the networks before they
are summed; no counters change. Detail lists the organisation's networks,
busiest first.

### PeeringDB's acceptable use policy

As read on 2026-10-27, the policy:
- allows copying the data for "Internet operational issues": troubleshooting,
  abuse reporting and research;
- forbids marketing or advertising use;
- forbids passing the data on in bulk without PeeringDB's approval.

Looking at one's own server's traffic is operational use. The data stays on
the host:
- it is not in git;
- it is not in the package;
- it is not in any report.

Keep it that way. If in doubt, ask support@peeringdb.com.

## Adding a source

1. Fetch it in a helper, with that helper's opener: `tests/test_helper_redirects.sh`
   fails on anything else.
2. Bound the read, including decompression, and refuse what is not plausible:
   too small, too much changed, a value out of range.
3. Write only what the C parser would accept. If it is a new format, give the
   parser a fuzzer in `tests/`, and add the helper to `tests/test_differential.sh`.
4. Read its terms, and record them here with any credit they ask for.
5. Add the source here: `tests/test_docs.sh` fails on a helper or a host that
   this document does not name.
