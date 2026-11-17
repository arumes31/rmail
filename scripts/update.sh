#!/bin/sh
# Staged update of a compose.example.yaml deployment:
#   1. tag the image of the running rmail as rmail:previous, build the new one
#   2. stop rmail and dump the rmail schema (nothing writes to it any more)
#   3. run migrations, start rmail, wait until it is healthy
# Any failure (or Ctrl-C / disconnect) after the stop rolls back automatically:
# previous image, schema dropped and restored from the dump, rmail restarted.
# Senders retry while rmail is stopped (SMTP 4xx/connection refused), so no mail
# is lost. Run it under tmux or screen.
#
#   scripts/update.sh [compose-file] [env-file]   (paths relative to the repo root)
set -eu
cd "$(dirname "$0")/.."
FILE=${1:-compose.example.yaml}
ENV=${2:-rmail.compose.env}
[ -f "$FILE" ] && [ -f "$ENV" ] || { echo "missing $FILE or $ENV" >&2; exit 1; }
dc() { docker compose -f "$FILE" --env-file "$ENV" "$@"; }
# Shell environment wins over the env file, as in docker compose.
envval() { sed -n "s/^$1=//p" "$ENV" | tail -n 1 | sed "s/^[\"']//; s/[\"']\$//"; }
BACKUPS=${RMAIL_BACKUPS:-$(envval RMAIL_BACKUPS)}
BACKUPS=${BACKUPS:-./backups}
case $BACKUPS in /*) ;; *) BACKUPS="$(dirname "$FILE")/$BACKUPS" ;; esac
AGE_TO=${BACKUP_AGE_RECIPIENT:-$(envval BACKUP_AGE_RECIPIENT)}
if [ -n "$AGE_TO" ] && ! command -v age >/dev/null; then
  echo "BACKUP_AGE_RECIPIENT is set but age is not installed on this host" >&2
  exit 1
fi
DUMP="$BACKUPS/db/pre-update-$(date -u +%Y%m%d-%H%M%S).dump"

CID=$(dc ps -q rmail)
[ -n "$CID" ] || { echo "rmail is not running" >&2; exit 1; }
# The image name from the compose file (rmail:latest in compose.example.yaml).
IMAGE=$(docker inspect -f '{{.Config.Image}}' "$CID")
PREVIOUS="${IMAGE%:*}:previous"
echo "== 1/4 keep the running image as $PREVIOUS, build the new one"
RUNNING=$(docker inspect -f '{{.Image}}' "$CID")
# Gone when it was removed or re-tagged and pruned since rmail started.
docker image inspect "$RUNNING" >/dev/null 2>&1 || {
  echo "the image rmail runs no longer exists; restart rmail on a known-good $IMAGE first" >&2
  exit 1
}
docker tag "$RUNNING" "$PREVIOUS"
dc build rmail migrate

rollback() {
  trap - EXIT INT TERM HUP
  set +e
  echo "== update FAILED, rolling back"
  docker tag "$PREVIOUS" "$IMAGE"
  rm -f "$DUMP.tmp"
  dc stop rmail
  if [ -s "$DUMP" ]; then
    # Not pg_restore --clean: it would keep objects the new migrations created.
    if ! { dc exec -T postgres psql -v ON_ERROR_STOP=1 -U rmail_bootstrap -d rmail \
             -c 'SET client_min_messages = warning' -c 'DROP SCHEMA IF EXISTS rmail CASCADE' &&
           dc exec -T postgres pg_restore --exit-on-error -U rmail_bootstrap -d rmail < "$DUMP"; }; then
      echo "== RESTORE FAILED; rmail stays stopped. Dump: $DUMP"
      exit 1
    fi
  fi
  dc up -d --no-build rmail
  echo "== rolled back to the previous image; plaintext dump kept at $DUMP (delete it when done)"
  exit 1
}

echo "== 2/4 stop rmail and dump the database to $DUMP"
mkdir -p "$(dirname "$DUMP")"
umask 077
trap rollback EXIT
trap 'exit 1' INT TERM HUP
dc stop rmail
dc exec -T postgres pg_dump -Fc -n rmail -U rmail_bootstrap -d rmail > "$DUMP.tmp"
mv "$DUMP.tmp" "$DUMP"

echo "== 3/4 migrate"
dc run --rm migrate

echo "== 4/4 start rmail and wait until healthy"
dc up -d --no-build rmail
i=0
while :; do
  st=$(docker inspect -f '{{.State.Health.Status}}' "$(dc ps -q rmail)" 2>/dev/null || true)
  [ "$st" != healthy ] || break
  # unhealthy = the image's health check retries are used up: roll back now.
  [ "$st" != unhealthy ] || exit 1
  i=$((i + 1))
  [ "$i" -lt 60 ] || exit 1
  sleep 5
done
trap - EXIT INT TERM HUP
if [ -n "$AGE_TO" ]; then
  age -r "$AGE_TO" -o "$DUMP.age" "$DUMP" && rm -f "$DUMP" && DUMP="$DUMP.age"
fi
echo "== updated; pre-update dump kept at $DUMP (not pruned automatically)"
