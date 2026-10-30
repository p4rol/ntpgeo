# PeeringDB network names

ntpgeo can show PeeringDB's network names in the live display. This note
covers where the data comes from, how it is checked, and what it may be used
for.

## Why

On 2026-10-27, PeeringDB listed the networks behind 96% of the requests in a
day of real traffic, including 9 of the 10 busiest. Its names are chosen by
the network operators, where IPtoASN has only registry handles. PeeringDB's
network type and scope fitted this traffic poorly: large Chinese carriers are
listed as "NSP" although they carry home and mobile users. ntpgeo therefore shows
type and scope only in network detail.

## Flow

```
cron, 04:17 daily, as _ntpgeo
  /usr/local/libexec/ntpgeo/ntpgeo-peeringdb -o /var/db/ntpgeo-peeringdb/networks.tsv
    one HTTPS request: https://www.peeringdb.com/api/net?fields=id,asn,name,aka,info_type,info_scope,org_id,status
    organization names from organizations.tsv beside it

cron, 05:47 daily, as _ntpgeo
  /usr/local/libexec/ntpgeo/ntpgeo-peeringdb --organizations -o /var/db/ntpgeo-peeringdb/networks.tsv
    one HTTPS request: https://www.peeringdb.com/api/org?fields=id,name,status
    saves organizations.tsv and fills the names into networks.tsv

ntpgeo capture / live, at startup, before the sandbox
  -p FILE (default /var/db/ntpgeo-peeringdb/networks.tsv): strict parse into a read-only table
```

- The helper downloads the whole network list and, in a separate run, the
  whole organization list, never one request per network, so PeeringDB does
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

## The file

```
# ntpgeo-peeringdb 2
# fetched 2026-10-30T04:17:00Z networks 35754 source https://www.peeringdb.com/api/net
64498<TAB>Zeta EX<TAB><aka><TAB>Cable/DSL/ISP<TAB>Middle East<TAB>9001<TAB>7<TAB>Zeta Group
```

- Lines are sorted by AS number. The fields are AS number, name, aka, type,
  scope, the PeeringDB id (for `peeringdb.com/net/ID`), and the
  organization's id and name. Before the first organizations run the name
  is empty; once names are saved, an organization not among them (not
  `ok`) leaves both empty. Version 1 files, without the last two fields,
  are still read; they have no organizations.
- The helper keeps only records with status `ok`. It writes text as printable
  ASCII:
  - tabs and line breaks become spaces;
  - a name with other characters is replaced by an ASCII aka, or left empty;
  - names are cut at 100 characters.
- The helper refuses responses over 50 MB or with fewer than 1,000 networks.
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

## Which name is shown

With tidied names on (`n`, the default), ntpgeo uses the first of these:

1. the cosmetic aliases in `ui_catalog.h` (for example "Zeta Online");
2. the PeeringDB name, unless it is a bare registry handle that the IPtoASN
   text already contains. A handle is one word with `-` or `_`, such as
   "CMNET-V4shandong-AS-AP";
3. the IPtoASN text.

With tidied names off, it always shows the IPtoASN text. Search on Networks
and Sources also matches the PeeringDB name, aka and organization. Network
and address detail show the PeeringDB name, aka, type, scope, organization
and page, or "not listed", or "off".

## Organizations

`g` on Networks groups the networks by organization: one row per
organization, named by it with the number of its networks, its figures
summed (each address is in one network, so the sums are exact) and its
busiest network's ASN. Networks not in PeeringDB, or whose organization is
not listed, stay alone. The grouping is done in the display from the
snapshot after the search, so a search narrows the networks before they
are summed; no counters change. Detail lists the organization's networks,
busiest first.

## Setup

`doas sh /usr/local/share/ntpgeo/setup-peeringdb.sh`, once after installing the package (or `pkg/deploy.sh`, which runs it):

1. fetches the list now, as `_ntpgeo`;
2. installs `17 4 * * * ...` in `_ntpgeo`'s crontab;
3. prints both.

Cron failures are mailed to root.

## PeeringDB's acceptable use policy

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
