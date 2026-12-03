#!/bin/sh
# Prints the build version, 0.1.<commits on HEAD>+<short sha>, for the
# RMAIL_VERSION Docker build arg. Needs the full history (not a shallow clone).
set -eu
cd "$(dirname "$0")/.."
echo "0.1.$(git rev-list --count HEAD)+$(git rev-parse --short=7 HEAD)"
