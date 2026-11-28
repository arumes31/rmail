#!/bin/sh
# Browser smoke tests (Playwright, Chromium) against a fresh device lab with
# synthetic data. Needs Docker; builds rmail and deletes the lab afterwards.
#
#   scripts/test-ui.sh
set -eu
cd "$(dirname "$0")/.."
if [ -f .device.env ]; then
  echo ".device.env exists: stop the device lab first (scripts/device-lab.sh down)" >&2
  exit 2
fi
export RMAIL_DEVICE_HOST=mail.lab.test RMAIL_DEVICE_SANS=DNS:mail.lab.test
export RMAIL_DEVICE_OVERLAY=lab/compose.ui.yaml
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-rmail-ui}"
trap 'sh scripts/device-lab.sh down >/dev/null 2>&1' EXIT
sh scripts/device-lab.sh up | grep -q "mailbox HTTP 20" || { echo "device lab: test mailbox not created" >&2; exit 1; }
docker compose --project-directory . -f lab/compose.device.yaml -f lab/compose.ui.yaml --env-file .device.env run --rm ui
