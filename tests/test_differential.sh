#!/bin/sh
#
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
#
# The helpers agree with ntpgeo's parsers: random inputs of each format go
# through the helper's own conversion, and every line the helper would
# write must be one ntpgeo's C parser accepts; a line it would reject
# makes ntpgeo refuse the whole file. For IPtoASN, lines the C parser takes
# but the helper drops are counted too (the helper may be stricter).
# Needs python3; skips without it.
set -eu
driver=${1:?usage: test_differential.sh DRIVER}
python=$(command -v python3 || true)
if [ -z "$python" ]; then
	echo "differential test skipped: needs python3"
	exit 0
fi
exec "$python" - "$driver" <<'EOF'
import importlib.machinery
import importlib.util
import ipaddress
import json
import random
import subprocess
import sys

driver = sys.argv[1]
rng = random.Random(20261031)
COUNT = 20000


def load(name):
    loader = importlib.machinery.SourceFileLoader(name, "pkg/ntpgeo-" + name)
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def judge(fmt, lines):
    out = subprocess.run([driver, fmt], input="\n".join(lines) + "\n",
                         capture_output=True, text=True, check=True).stdout
    return [line == "1" for line in out.split()]


def v4():
    parts = [str(rng.randrange(256)) for _ in range(4)]
    if rng.random() < 0.05:
        parts[rng.randrange(4)] = "0" + parts[0]        # a leading zero
    return ".".join(parts)


def v6():
    groups = ["%x" % rng.randrange(65536) for _ in range(8)]
    text = ":".join(groups)
    r = rng.random()
    if r < 0.1:
        text = "2001:db8::%x" % rng.randrange(65536)
    elif r < 0.15:
        text = "::ffff:" + v4()                         # IPv4-mapped
    elif r < 0.2:
        text = text.upper()
    elif r < 0.23:
        text = "fe80::1%eth0"                           # a zone
    return text


def address():
    return v4() if rng.random() < 0.6 else v6()


def text_field():
    pieces = ["Amsterdam, NL", "us-east-1", "", "-", "a\tb", "café",
              "‮evil", "x" * rng.randrange(40, 70), " spaced ",
              "\x1b[31m", "Hope Bay"]
    return rng.choice(pieces)


failures = []


def compare(fmt, produced, sources, preamble=()):
    verdicts = judge(fmt, list(preamble) + produced)
    bad = [(src, line) for src, line, ok in zip(sources, produced, verdicts)
           if not ok]
    for src, line in bad[:5]:
        failures.append("%s: helper wrote %r (from %r); ntpgeo rejects it" %
                        (fmt, line, src))
    return len(produced), len(bad)


# Kinds: the helper's own prefix check (checked()) and region cleaning.
kinds = load("kinds")
produced, sources = [], []
for _ in range(COUNT):
    prefix = "%s/%d" % ((v4(), rng.randrange(0, 34)) if rng.random() < 0.6
                        else (v6(), rng.randrange(0, 130)))
    region = text_field()
    try:
        network = kinds.checked(prefix)
    except (ValueError, kinds.Failure):
        continue
    if network is None:
        continue
    provider = rng.choice(kinds.PROVIDERS)
    produced.append("%s\t%s\t%s" % (network, provider,
                                    kinds.region_text(region)))
    sources.append(prefix)
# The helper's own declarations first: the parser takes them too.
declared = list(kinds.declarations())
assert judge("kinds", declared) == []
results = {"kinds": compare("kinds", produced, sources, declared)}

# Registration: delegation lines through blocks() and the writer's text.
registry = load("registry")
lines = []
for _ in range(COUNT):
    kind = rng.choice(["ipv4", "ipv6"])
    start = v4() if kind == "ipv4" else v6()
    value = str(rng.choice([1, 255, 256, 1000, 65536, rng.randrange(1, 9999)])
                if kind == "ipv4" else rng.randrange(0, 129))
    lines.append("ripencc|%s|%s|%s|%s|20100101|%s|x" % (
        rng.choice(["NL", "DE", "EU", "zz", "USA", ""]), kind, start, value,
        rng.choice(["allocated", "assigned", "available"])))
blocks = registry.blocks("fuzz", "\n".join(lines), 0)
produced = ["%s\t%s\t%s" % (registry.text_address(v, a),
                            registry.text_address(v, b), c)
            for v, a, b, c in blocks]
results["registry"] = compare("registry", produced, produced)

# IPtoASN: the helper's line check against the C parser, both ways.
networks = load("networks")
candidates = []
for _ in range(COUNT):
    family = rng.random() < 0.6
    a, b = (v4(), v4()) if family else (v6(), v6())
    if rng.random() < 0.7:
        try:
            x, y = sorted([ipaddress.ip_address(a), ipaddress.ip_address(b)])
            a, b = str(x), str(y)
        except (ValueError, TypeError):
            pass
    asn = rng.choice(["0", "13335", "4294967295", "4294967296", "-1",
                      "0013", "AS1", str(rng.randrange(1, 70000))])
    country = rng.choice(["US", "us", "None", "Unknown", "", "U1", "ÉS"])
    candidates.append("%s\t%s\t%s\t%s\t%s" % (a, b, asn, country,
                                             text_field()))
helper_ok = [networks.valid(line) for line in candidates]
# What ntpgeo reads of a kept line is the line as the helper writes it.
written = [networks.clean(line) if h else line
           for line, h in zip(candidates, helper_ok)]
c_ok = judge("networks", written)
bad = [line for line, h, c in zip(written, helper_ok, c_ok) if h and not c]
for line in bad[:5]:
    failures.append("networks: helper keeps %r; ntpgeo rejects it" % line)
stricter = sum(1 for h, c in zip(helper_ok, c_ok) if c and not h)
results["networks"] = (sum(helper_ok), len(bad))

# PeeringDB: API records through convert() and the writer's line format.
peeringdb = load("peeringdb")
records = []
for i in range(COUNT):
    records.append({"id": rng.randrange(1, 10**6), "asn": i + 1,
                    "name": text_field(), "aka": text_field(),
                    "info_type": rng.choice(["NSP", "Content", "", "x" * 50,
                                             "Café"]),
                    "info_scope": rng.choice(["Global", "", "Europe"]),
                    "org_id": rng.choice([7, 0, None, 99]),
                    "status": "ok"})
rows = peeringdb.convert(json.dumps({"data": records}).encode(), 0,
                         {7: "Zeta Group", 99: text_field()})
produced = ["%d\t%s\t%s\t%s\t%s\t%d\t%s\t%s" % ((asn,) + rows[asn])
            for asn in sorted(rows)]
results["peeringdb"] = compare("peeringdb", produced, produced)

for line in failures:
    print("differential check failed: " + line, file=sys.stderr)
if failures:
    sys.exit(1)
print("differential tests passed: " + ", ".join(
    "%s %d lines" % (fmt, n) for fmt, (n, _) in results.items()) +
    "; the IPtoASN helper is stricter on %d lines" % stricter)
EOF
