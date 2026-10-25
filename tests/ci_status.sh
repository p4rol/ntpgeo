#!/bin/sh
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
