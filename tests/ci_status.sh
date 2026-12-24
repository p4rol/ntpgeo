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
# Latest GitHub Actions runs for this repository. The repository is private,
# so this needs the GitHub CLI, authenticated: `gh auth login`.
set -eu
if ! command -v gh >/dev/null 2>&1; then
	echo "ci-status: install the GitHub CLI (gh) and run 'gh auth login' to read CI results" >&2
	exit 2
fi
if ! gh auth status >/dev/null 2>&1; then
	echo "ci-status: gh is not authenticated; run 'gh auth login'" >&2
	exit 2
fi
revision=$(git rev-parse HEAD 2>/dev/null || echo unknown)
gh run list --limit "${CI_RUNS:-10}" --json workflowName,headSha,status,conclusion,displayTitle,url \
    --template '{{range .}}{{.workflowName}}	{{.status}}	{{.conclusion}}	{{slice .headSha 0 7}}	{{.displayTitle}}{{"\n"}}{{end}}'
printf 'local HEAD: %s\n' "$(printf '%s' "$revision" | cut -c1-7)"
