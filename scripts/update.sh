#!/bin/sh
# Staged update of a compose.example.yaml deployment:
#   1. build the new image (the running one is kept as rmail:previous)
#   2. dump the database
#   3. stop rmail, run migrations, start rmail, wait until it is healthy
# Senders retry while rmail is stopped (SMTP 4xx/connection refused), so no mail
# is lost; the stop lasts as long as the migrations.
#
#   scripts/update.sh [compose-file] [env-file]
set -eu
cd "$(dirname "$0")/.."
FILE=${1:-compose.example.yaml}
ENV=${2:-rmail.compose.env}
DC="docker compose -f $FILE --env-file $ENV"
STAMP=$(date -u +%Y%m%d-%H%M%S)
DUMP="${RMAIL_BACKUPS:-./backups}/db/pre-update-$STAMP.dump"

echo "== 1/4 build the new image (current one kept as rmail:previous)"
if docker image inspect rmail:latest >/dev/null 2>&1; then
  docker tag rmail:latest rmail:previous
fi
$DC build rmail migrate

echo "== 2/4 dump the database to $DUMP"
mkdir -p "$(dirname "$DUMP")"
umask 077
$DC exec -T postgres pg_dump -Fc -U rmail_bootstrap -d rmail > "$DUMP.tmp"
mv "$DUMP.tmp" "$DUMP"

rollback() {
  cat <<EOF
== update FAILED. To go back:
  docker tag rmail:previous rmail:latest
  $DC stop rmail
  $DC exec -T postgres pg_restore --clean --if-exists -U rmail_bootstrap -d rmail < $DUMP
  $DC up -d --no-build rmail
EOF
  exit 1
}

echo "== 3/4 stop rmail and migrate"
$DC stop rmail
$DC run --rm migrate || rollback

echo "== 4/4 start rmail and wait until healthy"
$DC up -d --no-build rmail
i=0
until [ "$(docker inspect -f '{{.State.Health.Status}}' "$($DC ps -q rmail)" 2>/dev/null)" = healthy ]; do
  i=$((i + 1))
  [ "$i" -lt 60 ] || rollback
  sleep 5
done
echo "== updated; database dump kept at $DUMP"
