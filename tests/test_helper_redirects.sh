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
# Every helper's downloads stay on HTTPS: its redirect handler refuses a
# plain http:// target and follows an https:// one. The handler is called
# directly; no network is used. Needs python3; skips without it. No helper
# reads a download or unpacks one without a limit: they stand alone, so
# copied code can drift apart. Each opener states that it checks
# certificates and host names, over TLS 1.2 or later.
set -eu
helpers="pkg/ntpgeo-dbip pkg/ntpgeo-kinds pkg/ntpgeo-networks pkg/ntpgeo-peeringdb pkg/ntpgeo-registry"
for helper in $helpers; do
	if grep -nE 'gzip\.decompress|zlib\.decompress|(response|source)\.read\(\)' "$helper" ||
	    grep -A2 'GzipFile' "$helper" | grep -n '\.read()'; then
		echo "$helper reads or unpacks without a limit" >&2
		exit 1
	fi
done
python=$(command -v python3 || true)
if [ -z "$python" ]; then
	echo "helper redirect test skipped: needs python3"
	exit 0
fi
"$python" - $helpers <<'EOF'
import importlib.machinery
import importlib.util
import ssl
import sys
import urllib.request

failed = 0
for path in sys.argv[1:]:
    loader = importlib.machinery.SourceFileLoader("helper", path)
    spec = importlib.util.spec_from_loader("helper", loader)
    helper = importlib.util.module_from_spec(spec)
    loader.exec_module(helper)
    handler = helper.HttpsOnly()
    request = urllib.request.Request("https://example.org/list")
    try:
        handler.redirect_request(request, None, 302, "Found", {},
                                 "http://example.org/list")
        print("%s followed a redirect to http://" % path, file=sys.stderr)
        failed = 1
    except helper.Failure:
        pass
    followed = handler.redirect_request(request, None, 302, "Found", {},
                                        "https://mirror.example.org/list")
    if followed is None or followed.full_url != "https://mirror.example.org/list":
        print("%s did not follow an https:// redirect" % path, file=sys.stderr)
        failed = 1
    if not any(isinstance(h, helper.HttpsOnly) for h in helper.OPENER.handlers):
        print("%s does not download through its opener" % path, file=sys.stderr)
        failed = 1
    https = [h for h in helper.OPENER.handlers
             if isinstance(h, urllib.request.HTTPSHandler)]
    context = https[0]._context if len(https) == 1 else None
    if context is not helper.CONTEXT or context.verify_mode != ssl.CERT_REQUIRED or \
            not context.check_hostname or \
            context.minimum_version < ssl.TLSVersion.TLSv1_2:
        print("%s does not insist on checked TLS" % path, file=sys.stderr)
        failed = 1
sys.exit(failed)
EOF
for helper in $helpers; do
	if grep -q 'urllib.request.urlopen' "$helper"; then
		echo "$helper calls urlopen directly" >&2
		exit 1
	fi
done
echo "helper redirect tests passed: http:// refused, https:// followed, every helper through its opener, every read limited, TLS checks stated"
