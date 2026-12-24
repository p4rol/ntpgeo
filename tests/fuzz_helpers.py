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

"""Mutated downloads through the download helpers.

Each helper is run on valid saved inputs (the helper tests' fixtures), then
on copies with one file mutated: truncated, bytes flipped or inserted, lines
dropped or repeated, numbers made huge or negative, invalid UTF-8, JSON
values of the wrong type or nested deep. Whatever the input:

- the helper never shows a Python traceback;
- when it succeeds, it writes a whole file that ntpgeo's own parser accepts
  (tests/differential_parse);
- when it fails, it says why, exits non-zero and leaves the file it would
  have replaced exactly as it was, with no temporary file left beside it;
  except where a helper keeps part of its earlier data and says so (kinds):
  then the file it writes must be one ntpgeo accepts.

Usage: fuzz_helpers.py DRIVER [RUNS [SEED]]
"""

import gzip
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time

DRIVER = sys.argv[1]
RUNS = int(sys.argv[2]) if len(sys.argv) > 2 else 25
SEED = int(sys.argv[3]) if len(sys.argv) > 3 else 20261108
rng = random.Random(SEED)


def kinds_seeds(now):
    drop_meta = ('{"type":"metadata","timestamp":%d,"size":1,"records":%%d,'
                 '"copyright":"(c) 2026 The Spamhaus Project SLU",'
                 '"terms":"https://www.spamhaus.org/drop/terms/"}\n' % now)
    relays = [{"or_addresses": ["45.%d.%d.1:9001" % (i // 256, i % 256)]}
              for i in range(3000)]
    relays[0] = {"or_addresses": ["204.8.96.141:444", "[2620:7:6003::141]:81"],
                 "exit_addresses": ["185.220.101.1"]}
    return {
        "aws.json": '{"prefixes": [{"ip_prefix": "3.5.140.0/22", "region": '
                    '"ap-northeast-2", "service": "AMAZON"}], "ipv6_prefixes":'
                    ' [{"ipv6_prefix": "2600:1f00::/24", "region": '
                    '"us-east-1", "service": "AMAZON"}]}\n',
        "google.json": '{"prefixes": [{"ipv4Prefix": "34.1.208.0/20", '
                       '"scope": "africa-south1"}, {"ipv6Prefix": '
                       '"2600:1900:8000::/44", "scope": "us-central1"}]}\n',
        "azure.html": '<a href="https://download.microsoft.com/download/7/1/'
                      'd/x/ServiceTags_Public_20261026.json">x</a>\n',
        "azure.json": '{"values": [{"name": "AzureCloud.westeurope", '
                      '"properties": {"region": "westeurope", '
                      '"addressPrefixes": ["13.69.0.0/17", '
                      '"2603:1020:200::/46"]}}]}\n',
        "oracle.json": '{"regions": [{"region": "eu-frankfurt-1", "cidrs": '
                       '[{"cidr": "130.61.0.0/16"}]}]}\n',
        "cloudflare-v4.txt": "173.245.48.0/20\n",
        "cloudflare-v6.txt": "2400:cb00::/32\n",
        "digitalocean.csv": "5.101.96.0/21,NL,NL-NH,Amsterdam,1098 XH\n",
        "linode.csv": "# Linode geofeed\n"
                      "2600:3c00::/32,US,US-TX,Richardson,\n",
        "relay.csv": "172.224.226.0/27,GB,GB-EN,London,\n"
                     "2a02:26f7:b3c0:4000::/64,DE,DE-BE,Berlin,\n",
        "tor.txt": "185.220.101.1\n3.5.140.0\n",
        "vultr.csv": "# Vultr GeoFeed\n"
                     "45.32.0.0/21,US,US-NJ,Piscataway,08854\n",
        "fastly.json": '{"addresses":["23.235.32.0/20"],'
                       '"ipv6_addresses":["2a04:4e40::/32"]}\n',
        "starlink.csv": "9.161.65.0/24,CA,CA-NU,Hope Bay,\n",
        "googlebot.json": '{"creationTime":"x","prefixes":[{"ipv6Prefix":'
                          '"2001:4860:4801:10::/64"},{"ipv4Prefix":'
                          '"66.249.64.0/27"}]}\n',
        "bingbot.json": '{"prefixes":[{"ipv4Prefix":"157.55.39.0/24"}]}\n',
        "gptbot.json": '{"prefixes":[{"ipv4Prefix":"132.196.86.0/24"}]}\n',
        "applebot.json": '{"creationTime":"x","prefixes":[{"ipv4Prefix":'
                         '"17.241.208.160/27"}]}\n',
        "perplexitybot.json": '{"creationTime":"x","prefixes":[{"ipv4Prefix":'
                              '"107.20.236.150/32"}]}\n',
        "duckduckbot.json": '{"creationTime":"x","prefixes":[{"ipv4Prefix":'
                            '"20.191.45.212/32"}]}\n',
        "onionoo.json": json.dumps({"version": "8.0", "relays": relays,
                                    "bridges": []}) + "\n",
        "drop_v4.json": '{"cidr":"1.10.16.0/20","sblid":"SBL256894",'
                        '"rir":"apnic"}\n' + drop_meta % 1,
        "drop_v6.json": '{"cidr":"2a06:e480::/29","sblid":"SBL510000",'
                        '"rir":"ripencc"}\n' + drop_meta % 1,
    }


# Every AS a kind by AS number reads must have ranges, or the helper keeps
# the earlier list: the kinds helper test's network file.
KINDS_NETWORKS = "".join("%s\t%s\t%s\t%s\t%s\n" % row for row in (
    ("1.0.0.0", "1.0.0.255", 13335, "US", "CLOUDFLARENET"),
    ("5.9.0.0", "5.9.255.255", 24940, "DE", "HETZNER-AS"),
    ("88.198.0.0", "88.198.2.255", 24940, "DE", "HETZNER-AS"),
    ("2a01:4f8::", "2a01:4f8:ffff:ffff:ffff:ffff:ffff:ffff", 24940, "DE",
     "HETZNER-AS"),
    ("5.161.0.0", "5.161.255.255", 213230, "US", "HETZNER-CLOUD2-AS"),
    ("66.132.148.0", "66.132.148.255", 398705, "US", "CENSYS-ARIN-02"),
    ("162.142.125.0", "162.142.125.255", 398324, "US", "CENSYS-ARIN-01"),
    ("51.38.0.0", "51.38.255.255", 16276, "FR", "OVH"),
    ("5.189.128.0", "5.189.191.255", 51167, "DE", "CONTABO"),
    ("144.126.128.0", "144.126.159.255", 40021, "US", "CONTABO-40021"),
    ("47.74.0.0", "47.74.255.255", 45102, "CN", "ALIBABA-CN-NET"),
    ("115.28.0.0", "115.29.255.255", 37963, "CN", "ALIBABA-CN-NET"),
    ("43.128.0.0", "43.128.255.255", 132203, "CN", "TENCENT-NET-AP-CN"),
    ("119.28.0.0", "119.28.255.255", 45090, "CN", "TENCENT-NET-AP"),
    ("1.178.32.0", "1.178.63.255", 136907, "HK", "HWCLOUDS-AS-AP"),
    ("5.79.64.0", "5.79.127.255", 60781, "NL", "LEASEWEB-NL-AMS-01"),
    ("5.199.160.0", "5.199.191.255", 28753, "DE", "LEASEWEB-DE-FRA-10"),
    ("51.15.0.0", "51.15.255.255", 12876, "FR", "Online SAS"),
    ("2.57.62.0", "2.57.63.255", 47583, "CY", "AS-HOSTINGER"),
    ("89.187.160.0", "89.187.191.255", 60068, "GB", "CDN77")))

REGISTRY_SEEDS = {
    "ripencc.txt": "2|ripencc|20261030|5|19830705|20261030|+0100\n"
                   "ripencc|*|ipv4|*|3|summary\n"
                   "ripencc|NL|ipv4|5.0.0.0|512|20100101|allocated|x\n"
                   "ripencc|DE|ipv4|5.0.3.0|768|20100101|allocated|x\n"
                   "ripencc|NL|ipv6|2a00::|12|20100101|allocated|x\n"
                   "ripencc||ipv4|7.0.0.0|256|20100101|available|\n",
    "arin.txt": "2|arin|20261030|3|19830705|20261030|-0400\n"
                "arin|US|ipv4|8.0.0.0|1000|19921201|allocated|y\n"
                "arin|US|ipv4|9.0.0.0|256|19921201|reserved|y\n",
    "apnic.txt": "apnic|AU|ipv4|1.0.0.0|256|20110811|assigned|z\n",
    "lacnic.txt": "lacnic|BR|ipv6|2801::|32|20110811|allocated|w\n",
    "afrinic.txt": "afrinic|ZA|ipv4|41.0.0.0|65536|20110811|allocated|v\n",
}

PEERINGDB_SEED = (
    '{"data": [\n'
    ' {"id": 2001, "asn": 64498, "name": "Zeta\\tEX", "aka": "", '
    '"info_type": "Cable/DSL/ISP", "info_scope": "Middle East", "org_id": 7, '
    '"status": "ok"},\n'
    ' {"id": 11, "asn": 64496, "name": "Bluenet Communications Co", "aka": '
    '"B.Simple", "info_type": "Cable/DSL/ISP", "info_scope": "Global", '
    '"org_id": 8, "status": "ok"},\n'
    ' {"id": 13, "asn": 100, "name": "Caf\\u00e9 Networks", "aka": "", '
    '"info_type": "Content", "info_scope": "Europe", "status": "ok"},\n'
    ' {"id": 15, "asn": 300, "name": "Gone", "aka": "", "info_type": "NSP", '
    '"info_scope": "Global", "status": "deleted"}\n]}\n')

NETWORKS_SEED = (
    "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n"
    "1.0.4.0\t1.0.7.255\t38803\tAU\tWPL-AS-AP Wirefreebroadband Pty Ltd\n"
    "2001:200::\t2001:200:ffff:ffff:ffff:ffff:ffff:ffff\t2500\tJP\tWIDE-BB\n"
    "0.0.0.0\t0.255.255.255\t0\tNone\tNot routed\n")


def mutate_bytes(data):
    """One random change, and what it was."""
    op = rng.randrange(9)
    if not data:
        return b"\x00", "an empty file made one NUL"
    i = rng.randrange(len(data) + 1)
    if op == 0:
        return data[:i], "truncated at %d" % i
    if op == 1:
        out = bytearray(data)
        for _ in range(rng.randint(1, 8)):
            out[rng.randrange(len(out))] = rng.randrange(256)
        return bytes(out), "bytes flipped"
    if op == 2:
        junk = bytes(rng.randrange(256) for _ in range(rng.randint(1, 64)))
        return data[:i] + junk + data[i:], "%d bytes inserted" % len(junk)
    lines = data.split(b"\n")
    j = rng.randrange(len(lines))
    if op == 3:
        return b"\n".join(lines[:j] + lines[j + 1:]), "line %d dropped" % j
    if op == 4:
        return b"\n".join(lines[:j] + [lines[j]] * rng.randint(2, 50) +
                          lines[j + 1:]), "line %d repeated" % j
    if op == 5:
        big = rng.choice([b"99999999999999999999", b"-1", b"0", b"4294967296",
                          b"1e309", b"NaN", b"0x10"])
        digits = [k for k, c in enumerate(data) if 48 <= c <= 57]
        if not digits:
            return data + big, "a number appended"
        k = rng.choice(digits)
        return data[:k] + big + data[k + 1:], "a digit made %s" % big.decode()
    if op == 6:
        return data[:i] + b"\xff\xfe\xc3\x28" + data[i:], "invalid UTF-8"
    if op == 7:
        return b"", "emptied"
    return data * rng.randint(2, 20), "repeated whole"


def mutate_json(data):
    """A value of the wrong type, or nested deep, where the text is JSON."""
    try:
        doc = json.loads(data)
    except ValueError:
        return mutate_bytes(data)
    if rng.random() < 0.2:
        return (json.dumps([doc] * 1 if rng.random() < 0.5 else
                           json.loads("[" * 200 + "1" + "]" * 200)).encode(),
                "nested deep")
    paths = []

    def walk(node, path):
        paths.append(path)
        if isinstance(node, dict):
            for key, value in node.items():
                walk(value, path + [key])
        elif isinstance(node, list):
            for k, value in enumerate(node):
                walk(value, path + [k])
    walk(doc, [])
    path = rng.choice(paths)
    value = rng.choice([None, 0, -1, 1e308, "", "x" * 5000, [], {}, True,
                        "999.999.999.999/99", "::/0", "0.0.0.0/0"])
    if not path:
        return json.dumps(value).encode(), "the whole document replaced"
    node = doc
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    return (json.dumps(doc).encode(),
            "%s set to %r" % ("/".join(map(str, path)), value)[:120])


class Helper:
    # A failure that still writes the file, by design: none, or what the
    # helper says when it does (the kinds helper keeps a failed provider's
    # earlier list, writes the rest and exits 1 so the daily job reports it).
    partial = None

    def __init__(self, name, fmt, extra_names=()):
        self.name, self.fmt, self.extra = name, fmt, set(extra_names)
        self.path = os.path.join("pkg", "ntpgeo-" + name)

    def seed(self, work):
        """Write valid inputs into WORK; return (inputs, arguments)."""
        raise NotImplementedError

    def fix(self, inputs, mutating=False):
        """Make the input consistent, where it must be; MUTATING, mostly."""


class Networks(Helper):
    def seed(self, work):
        path = os.path.join(work, "networks.tsv.gz")
        with gzip.open(path, "wb") as f:
            f.write(NETWORKS_SEED.encode())
        return [path], ["--input", path, "--minimum", "1"]


class Registry(Helper):
    def seed(self, work):
        directory = os.path.join(work, "registry")
        os.mkdir(directory)
        for name, text in REGISTRY_SEEDS.items():
            with open(os.path.join(directory, name), "w") as f:
                f.write(text)
        self.fix([os.path.join(directory, n) for n in REGISTRY_SEEDS])
        return ([os.path.join(directory, n) for n in REGISTRY_SEEDS],
                ["--input", directory, "--minimum", "1"])

    def fix(self, inputs, mutating=False):
        # The checksum beside each file: right, or when mutating mostly
        # right, so the parse is reached.
        for path in inputs:
            with open(path, "rb") as f:
                digest = hashlib.md5(f.read()).hexdigest()
            if mutating and rng.random() < 0.05:
                digest = digest[::-1]
            with open(path[:-4] + ".md5", "w") as f:
                f.write(digest + "\n")


class PeeringDB(Helper):
    def seed(self, work):
        path = os.path.join(work, "response.json")
        with open(path, "w") as f:
            f.write(PEERINGDB_SEED)
        return [path], ["--input", path, "--minimum", "1"]


class Kinds(Helper):
    partial = "kept the earlier list for"

    def seed(self, work):
        directory = os.path.join(work, "kinds")
        os.mkdir(directory)
        inputs = []
        for name, text in kinds_seeds(int(time.time())).items():
            path = os.path.join(directory, name)
            with open(path, "w") as f:
                f.write(text)
            inputs.append(path)
        networks = os.path.join(work, "networks.tsv")
        with open(networks, "w") as f:
            f.write(KINDS_NETWORKS)
        os.chmod(networks, 0o644)
        return (inputs + [networks],
                ["--input", directory, "--networks", networks])


def judge(helper, output):
    """None, or why ntpgeo would refuse OUTPUT."""
    with open(output, "rb") as f:
        data = f.read()
    if not data.endswith(b"\n") or not data.startswith(b"# ntpgeo-"):
        return "not a whole file with its header"
    result = subprocess.run([DRIVER, helper.fmt], input=data,
                            capture_output=True, timeout=60).stdout.decode()
    if helper.fmt == "networks-file":
        count, malformed = result.split()[:2]
        rows = sum(1 for line in data.split(b"\n")
                   if line and not line.startswith(b"#"))
        if malformed != "0" or int(count) != rows:
            return "ntpgeo reads %s of %d ranges, %s malformed" % (
                count, rows, malformed)
        return None
    return None if result.startswith("1") else "ntpgeo refuses it: " + result


def run(helper, args, output, accept):
    command = [sys.executable, helper.path, "-o", output] + args
    if accept:
        command.append("--accept-change")
    try:
        return subprocess.run(command, capture_output=True, timeout=120)
    except subprocess.TimeoutExpired:
        return None


def round_once(helper, work, inputs, args, output, previous, findings):
    victim = rng.choice(inputs)
    with open(victim, "rb") as f:
        original = f.read()
    if victim.endswith(".gz"):
        raw = gzip.decompress(original)
        mutated, how = mutate_bytes(raw)
        data = gzip.compress(mutated) if rng.random() < 0.9 else mutated
    elif victim.endswith(".json") and rng.random() < 0.5:
        data, how = mutate_json(original)
    else:
        data, how = mutate_bytes(original)
    with open(victim, "wb") as f:
        f.write(data)
    helper.fix(inputs, mutating=True)
    with open(output, "wb") as f:
        f.write(previous)
    accept = rng.random() < 0.7
    result = run(helper, args, output, accept)
    problem = None
    if result is None:
        problem = "took more than two minutes"
    else:
        stderr = result.stderr.decode("utf-8", "replace")
        with open(output, "rb") as f:
            now = f.read()
        left = set(os.listdir(os.path.dirname(output))) - helper.extra - {
            os.path.basename(output)}
        if "Traceback" in stderr:
            problem = "a traceback:\n" + stderr[-2000:]
        elif left:
            problem = "left beside the file: %s" % sorted(left)
        elif result.returncode == 0:
            problem = judge(helper, output)
        elif now != previous and helper.partial is not None and \
                helper.partial in stderr:
            problem = judge(helper, output)
        elif now != previous:
            problem = "failed (%d) but changed the file" % result.returncode
        elif not stderr.strip():
            problem = "failed (%d) without saying why" % result.returncode
    if problem is not None:
        keep = os.path.join(findings, helper.name)
        shutil.copytree(os.path.dirname(victim), keep, dirs_exist_ok=True)
        print("helper fuzzing failed: %s on %s (%s%s): %s\n  inputs kept in %s"
              % (helper.name, os.path.basename(victim), how,
                 ", --accept-change" if accept else "", problem, keep),
              file=sys.stderr)
        return False
    with open(victim, "wb") as f:
        f.write(original)
    helper.fix(inputs)
    return True


def main():
    helpers = [Networks("networks", "networks-file"),
               Registry("registry", "registry-file"),
               PeeringDB("peeringdb", "peeringdb-file",
                         ["organizations.tsv"]),
               Kinds("kinds", "kinds-file", ["kinds.tsv.growth"])]
    findings = tempfile.mkdtemp(prefix="ntpgeo-helper-findings.")
    failed = False
    counts = []
    for helper in helpers:
        work = tempfile.mkdtemp(prefix="ntpgeo-helper-fuzz.")
        try:
            inputs, args = helper.seed(work)
            out_dir = os.path.join(work, "out")
            os.mkdir(out_dir)
            output = os.path.join(out_dir, helper.name + ".tsv")
            result = run(helper, args, output, True)
            if result is None or result.returncode != 0:
                print("helper fuzzing: %s refused its seeds: %s" % (
                    helper.name, result and result.stderr.decode()[-500:]),
                    file=sys.stderr)
                failed = True
                continue
            with open(output, "rb") as f:
                previous = f.read()
            if judge(helper, output) is not None:
                print("helper fuzzing: %s seed output refused by ntpgeo" %
                      helper.name, file=sys.stderr)
                failed = True
                continue
            done = 0
            for _ in range(RUNS):
                if not round_once(helper, work, inputs, args, output,
                                  previous, findings):
                    failed = True
                    break
                done += 1
            counts.append("%s %d" % (helper.name, done))
        finally:
            shutil.rmtree(work, ignore_errors=True)
    if failed:
        sys.exit(1)
    shutil.rmtree(findings, ignore_errors=True)
    print("helper fuzzing passed: %s mutated inputs, seed %d; no traceback, "
          "every file written accepted by ntpgeo, every failure left the "
          "file as it was" % (", ".join(counts), SEED))


if __name__ == "__main__":
    main()
