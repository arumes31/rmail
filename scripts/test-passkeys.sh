#!/bin/sh
# Passkey sign-up and sign-in in Chromium and Firefox (WebDriver virtual
# authenticators) against a fresh device lab with synthetic data. Needs Docker;
# builds rmail and deletes the lab afterwards. Not part of CI.
#
#   scripts/test-passkeys.sh
set -eu
cd "$(dirname "$0")/.."
if [ -f .device.env ]; then
  echo ".device.env exists: stop the device lab first (scripts/device-lab.sh down)" >&2
  exit 2
fi
export RMAIL_DEVICE_HOST=mail.lab.test RMAIL_DEVICE_SANS=DNS:mail.lab.test
trap 'sh scripts/device-lab.sh down >/dev/null 2>&1' EXIT
sh scripts/device-lab.sh up | grep -q "mailbox HTTP 20" || { echo "device lab: test mailbox not created" >&2; exit 1; }
COMPOSE="docker compose -f compose.device.yaml -f compose.passkeys.yaml --env-file .device.env"
$COMPOSE up -d rmail firefox chromium   # recreates rmail with the mail.lab.test alias
$COMPOSE run --rm passkeys
