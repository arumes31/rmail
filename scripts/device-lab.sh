#!/bin/sh
# Device test lab (lab/compose.device.yaml): rmail for phones and mail clients on
# the LAN, with synthetic data only and outbound delivery off.
#
#   RMAIL_DEVICE_HOST=mail-lab.local \
#   RMAIL_DEVICE_SANS="DNS:mail-lab.local,IP:192.0.2.10" \
#   scripts/device-lab.sh up      # prints the test account
#   scripts/device-lab.sh down    # stops the lab and deletes its volumes
set -eu
cd "$(dirname "$0")/.."
COMPOSE="docker compose --project-directory . -f lab/compose.device.yaml ${RMAIL_DEVICE_OVERLAY:+-f $RMAIL_DEVICE_OVERLAY} --env-file .device.env"

case "${1:-}" in
up)
  if [ ! -f .device.env ]; then
    hex() { od -An -N16 -tx1 /dev/urandom | tr -d ' \n'; }
    {
      echo "RMAIL_LAB_DB_PASSWORD=$(hex)"
      echo "RMAIL_LAB_MIGRATOR_PASSWORD=$(hex)"
      echo "RMAIL_LAB_APP_PASSWORD=$(hex)"
      echo "RMAIL_LAB_DOVECOT_PASSWORD=$(hex)"
      echo "RMAIL_DEVICE_HOST=${RMAIL_DEVICE_HOST:?set RMAIL_DEVICE_HOST}"
      echo "RMAIL_DEVICE_SANS=${RMAIL_DEVICE_SANS:?set RMAIL_DEVICE_SANS}"
      echo "RMAIL_DEVICE_ADMIN_PASSWORD=$(hex)"
      echo "RMAIL_DEVICE_USER_PASSWORD=lab-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
    } > .device.env
    chmod 600 .device.env
  fi
  . ./.device.env
  $COMPOSE up -d --build
  # Admin account (CLI), then domain and mailbox through the admin API.
  echo "$RMAIL_DEVICE_ADMIN_PASSWORD" | $COMPOSE run --rm -T \
    -e MIGRATION_DATABASE_URL="postgresql://rmail_migrator:${RMAIL_LAB_MIGRATOR_PASSWORD}@postgres:5432/rmail" \
    migrate admin add labadmin >/dev/null 2>&1 || true
  NET="${COMPOSE_PROJECT_NAME:-rmail-device}_device"
  curl_api() {
    docker run --rm --network "$NET" curlimages/curl:8.14.1 -sk "$@"
  }
  for _ in $(seq 1 60); do
    curl_api -o /dev/null -w '%{http_code}' https://rmail:8443/api/v1/branding | grep -q 200 && break
    sleep 2
  done
  TOKEN=$(curl_api -X POST -H 'Content-Type: application/json' \
    -d "{\"username\":\"labadmin\",\"password\":\"$RMAIL_DEVICE_ADMIN_PASSWORD\"}" \
    https://rmail:8443/api/v1/admin/session | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
  [ -n "$TOKEN" ] || { echo "admin sign-in failed"; exit 1; }
  curl_api -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d '{"name":"lab.test"}' https://rmail:8443/api/v1/admin/domains >/dev/null
  curl_api -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d "{\"address\":\"phone@lab.test\",\"name\":\"Phone Test\",\"password\":\"$RMAIL_DEVICE_USER_PASSWORD\"}" \
    -w ' mailbox HTTP %{http_code}\n' https://rmail:8443/api/v1/admin/mailboxes
  echo "Test account: phone@lab.test / $RMAIL_DEVICE_USER_PASSWORD"
  echo "Admin: labadmin / $RMAIL_DEVICE_ADMIN_PASSWORD"
  echo "Server: ${RMAIL_DEVICE_HOST} (HTTPS 8443, IMAPS 9993, SMTPS 9465, submission 9587)"
  ;;
down)
  $COMPOSE down -v --remove-orphans   # also the passkey test browsers
  rm -f .device.env
  ;;
*)
  echo "usage: $0 up|down" >&2
  exit 2
  ;;
esac
