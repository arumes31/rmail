#!/bin/sh
# Prints the build version, 0.1.<commits on HEAD>+<short sha>, for the
# RMAIL_VERSION Docker build arg. Needs the full history (not a shallow clone).
# Prints nothing and exits non-zero when git cannot tell (no repo, no git).
set -eu
cd "$(dirname "$0")/.."
count=$(git rev-list --count HEAD 2>/dev/null) || exit 1
sha=$(git rev-parse --short=7 HEAD 2>/dev/null) || exit 1
case $count in '' | *[!0-9]*) exit 1 ;; esac
[ -n "$sha" ] || exit 1
echo "0.1.$count+$sha"
