#!/bin/sh
# Staged update of a compose.yaml deployment:
#   1. tag the image of the running rmail as rmail:previous, build the new one
#      (or pull it, when rmail runs a registry image such as compose.ghcr.yaml)
#   2. stop rmail and dump the rmail schema (nothing writes to it any more)
#   3. run migrations, start rmail, wait until it is healthy
# Any failure (or Ctrl-C / disconnect) after the stop rolls back automatically:
# previous image, schema dropped and restored from the dump, rmail restarted.
# Senders retry while rmail is stopped (SMTP 4xx/connection refused), so no mail
# is lost. Run it under tmux or screen.
# The rollback first dumps what the new version wrote (failed-update-*.dump).
# With BACKUP_AGE_RECIPIENT the dumps are encrypted; an update whose dump could
# not be encrypted ends with an error. Pre-update and failed-update dumps older
# than UPDATE_DUMP_KEEP_DAYS (default 30) are deleted after a good update.
# UPDATE_HEALTH_GRACE (seconds, default 120): an "unhealthy" rmail counts as
# failed only this long after the start (slow first start after a migration);
# not healthy within 5 minutes always fails.
#
#   scripts/update.sh [compose-files] [env-file]   (paths relative to the repo root)
#   compose-files: one file, or several joined with ":" as in COMPOSE_FILE,
#   e.g. compose.yaml:compose.ghcr.yaml
set -eu
cd "$(dirname "$0")/.."
FILE=${1:-compose.yaml}
ENV=${2:-rmail.compose.env}
for f in $(echo "$FILE" | tr ":" " ") "$ENV"; do
  [ -f "$f" ] || { echo "missing $f" >&2; exit 1; }
done
dc() { COMPOSE_FILE=$FILE docker compose --env-file "$ENV" "$@"; }
# Shell environment wins over the env file, as in docker compose.
envval() { sed -n "s/^$1=//p" "$ENV" | tail -n 1 | sed "s/^[\"']//; s/[\"']\$//"; }
BACKUPS=${RMAIL_BACKUPS:-$(envval RMAIL_BACKUPS)}
BACKUPS=${BACKUPS:-./backups}
case $BACKUPS in /*) ;; *) BACKUPS="$(dirname "${FILE%%:*}")/$BACKUPS" ;; esac
AGE_TO=${BACKUP_AGE_RECIPIENT:-$(envval BACKUP_AGE_RECIPIENT)}
if [ -n "$AGE_TO" ] && ! command -v age >/dev/null; then
  echo "BACKUP_AGE_RECIPIENT is set but age is not installed on this host" >&2
  exit 1
fi
GRACE=${UPDATE_HEALTH_GRACE:-120}
case $GRACE in '' | *[!0-9]*) echo "UPDATE_HEALTH_GRACE must be seconds" >&2; exit 1 ;; esac
KEEP_DAYS=${UPDATE_DUMP_KEEP_DAYS:-30}
case $KEEP_DAYS in '' | *[!0-9]*) echo "UPDATE_DUMP_KEEP_DAYS must be days" >&2; exit 1 ;; esac
STAMP=$(date -u +%Y%m%d-%H%M%S)
DUMP="$BACKUPS/db/pre-update-$STAMP.dump"
FAILED="$BACKUPS/db/failed-update-$STAMP.dump"
# Encrypt a dump in place; prints where it ended up.
seal() {
  if [ -z "$AGE_TO" ] || [ ! -s "$1" ]; then
    echo "$1"
  elif age -r "$AGE_TO" -o "$1.age" "$1" && rm -f "$1"; then
    echo "$1.age"
  else
    rm -f "$1.age"
    echo "$1"
    return 1
  fi
}

CID=$(dc ps -q rmail | head -n 1)
[ -n "$CID" ] || { echo "rmail is not running" >&2; exit 1; }
# The image name from the compose file (rmail:latest in compose.yaml).
IMAGE=$(docker inspect -f '{{.Config.Image}}' "$CID")
# Strip a :tag, but not the port of an untagged registry:5000/rmail.
case ${IMAGE##*:} in */*) PREVIOUS="$IMAGE:previous" ;; *) PREVIOUS="${IMAGE%:*}:previous" ;; esac
echo "== 1/4 keep the running image as $PREVIOUS, get the new one"
RUNNING=$(docker inspect -f '{{.Image}}' "$CID")
# Gone when it was removed or re-tagged and pruned since rmail started.
docker image inspect "$RUNNING" >/dev/null 2>&1 || {
  echo "the image rmail runs no longer exists; restart rmail on a known-good $IMAGE first" >&2
  exit 1
}
docker tag "$RUNNING" "$PREVIOUS"
# A registry image (ghcr.io/...) is pulled, a local one (rmail:latest) is built
# with its version (compose passes RMAIL_BUILD_VERSION as the RMAIL_VERSION arg).
RMAIL_BUILD_VERSION=${RMAIL_BUILD_VERSION:-$(sh scripts/version.sh 2>/dev/null || true)}
export RMAIL_BUILD_VERSION
case $IMAGE in */*) dc pull --policy always rmail migrate ;; *) dc build rmail migrate ;; esac
# The tag the compose files select now (differs from IMAGE when RMAIL_VERSION changed).
CONFIGURED=$(dc config 2>/dev/null | awk '/^  rmail:$/ { s = 1; next } s && /^  [^ ]/ { exit } s && /^    image: / { print $2; exit }')

rollback() {
  trap - EXIT INT TERM HUP
  set +e
  echo "== update FAILED, rolling back"
  docker tag "$PREVIOUS" "$IMAGE"
  # Otherwise "up" below would start the new version again under its own tag.
  [ -z "$CONFIGURED" ] || [ "$CONFIGURED" = "$IMAGE" ] || docker tag "$PREVIOUS" "$CONFIGURED"
  rm -f "$DUMP.tmp"
  dc stop rmail
  if [ -s "$DUMP" ]; then
    # The new version may have served for minutes: its writes go with the schema.
    if dc exec -T postgres pg_dump -Fc -n rmail -U rmail_bootstrap -d rmail > "$FAILED"; then
      echo "== what the new version wrote is kept at $FAILED"
    else
      rm -f "$FAILED"
      echo "== WARNING: could not dump the current database; changes since the update started are lost"
    fi
    # Not pg_restore --clean: it would keep objects the new migrations created.
    if ! { dc exec -T postgres psql -v ON_ERROR_STOP=1 -U rmail_bootstrap -d rmail \
             -c 'SET client_min_messages = warning' -c 'DROP SCHEMA IF EXISTS rmail CASCADE' &&
           dc exec -T postgres pg_restore --exit-on-error --single-transaction -U rmail_bootstrap -d rmail < "$DUMP"; }; then
      echo "== RESTORE FAILED; rmail stays stopped. Dump: $DUMP"
      [ ! -s "$FAILED" ] || echo "== if the disk is full, move $FAILED away and restore again"
      exit 1
    fi
  fi
  dc up -d --no-build rmail
  echo "== rolled back to the previous image"
  for f in "$DUMP" "$FAILED"; do
    [ -s "$f" ] || continue
    if kept=$(seal "$f") && [ -n "$AGE_TO" ]; then
      echo "== dump kept at $kept"
    else
      echo "== PLAINTEXT dump kept at $kept (delete it when done)"
    fi
  done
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
started=$(date +%s)
while :; do
  st=$(docker inspect -f '{{.State.Health.Status}}' "$(dc ps -q rmail)" 2>/dev/null || true)
  [ "$st" != healthy ] || break
  elapsed=$(($(date +%s) - started))
  # unhealthy = the image's health check retries are used up (about 40 s), which
  # a slow first start after a migration can reach: roll back after the grace.
  [ "$st" != unhealthy ] || [ "$elapsed" -lt "$GRACE" ] || exit 1
  [ "$elapsed" -lt 300 ] || exit 1
  sleep 5
done
trap - EXIT INT TERM HUP
find "$BACKUPS/db" -maxdepth 1 -type f \( -name 'pre-update-*' -o -name 'failed-update-*' \) \
  -mtime +"$KEEP_DAYS" -exec rm -f {} + 2>/dev/null || true
if ! kept=$(seal "$DUMP"); then
  echo "== updated, but encrypting the pre-update dump FAILED; PLAINTEXT dump kept at $kept" >&2
  exit 1
fi
echo "== updated; pre-update dump kept at $kept (deleted after $KEEP_DAYS days by the next update)"
