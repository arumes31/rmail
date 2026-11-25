#!/bin/sh
# Runs scripts/update.sh against a real PostgreSQL in a throwaway compose
# project (own name, internal network, no published ports):
#   case 1  a successful update keeps the data and leaves a dump
#   case 2  a new image whose migration changes the schema and deletes data and
#           whose rmail never gets healthy is rolled back: previous image
#           re-tagged, schema restored from the dump, rmail running again
# Needs Docker with compose. Builds the rmail image (slow without a cache).
# Removes its containers, volumes, images and files on exit.
set -eu
cd "$(dirname "$0")/.."
unset RMAIL_BACKUPS BACKUP_AGE_RECIPIENT

PG_IMAGE=postgres:18-bookworm@sha256:bbf83594798e144bff365a9c191c5d779f181fb3135902064ab8ff11918020fc
hex() { od -An -N16 -tx1 /dev/urandom | tr -d ' \n'; }
ID=$(hex | cut -c1-8)
P=rmail-updtest-$ID
IMG=$P:latest
DIR=.test-update-$ID
F=$DIR/compose.yaml
E=$DIR/test.env
dc() { docker compose -f "$F" --env-file "$E" "$@"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

cleanup() {
  rc=$?
  set +e
  [ "$rc" = 0 ] || dc logs --no-color --tail 30 >&2
  dc down -v --remove-orphans >/dev/null 2>&1
  # Only untags when another tag (e.g. a cached build) shares the image.
  docker rmi "$IMG" "$P:previous" >/dev/null 2>&1
  docker image prune -f --filter "label=rmail-updtest=$ID" >/dev/null 2>&1
  rm -rf "$DIR"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

mkdir -p "$DIR/fail"
MIG=$(hex)
cat > "$E" <<EOF
RMAIL_DB_PASSWORD=$(hex)
RMAIL_MIGRATOR_PASSWORD=$MIG
RMAIL_APP_PASSWORD=$(hex)
RMAIL_DOVECOT_PASSWORD=$(hex)
EOF

# $1 = build context and $2 = Dockerfile of the image both migrate and rmail use.
write_compose() {
  cat > "$F" <<EOF
name: $P
services:
  postgres:
    image: $PG_IMAGE
    environment:
      POSTGRES_DB: rmail
      POSTGRES_USER: rmail_bootstrap
      POSTGRES_PASSWORD: "\${RMAIL_DB_PASSWORD:?}"
      RMAIL_LAB_MIGRATOR_PASSWORD: "\${RMAIL_MIGRATOR_PASSWORD:?}"
      RMAIL_LAB_APP_PASSWORD: "\${RMAIL_APP_PASSWORD:?}"
      RMAIL_LAB_DOVECOT_PASSWORD: "\${RMAIL_DOVECOT_PASSWORD:?}"
      POSTGRES_INITDB_ARGS: "--auth-host=scram-sha-256"
    healthcheck:
      # TCP: the init-time server listens on the socket only.
      test: ["CMD-SHELL", "pg_isready -h 127.0.0.1 -U rmail_bootstrap -d rmail"]
      interval: 2s
      timeout: 3s
      retries: 60
    volumes:
      - pg:/var/lib/postgresql
      - ../lab/postgres-init.sh:/docker-entrypoint-initdb.d/10-rmail-roles.sh:ro
    networks: [back]
  migrate:
    image: $IMG
    pull_policy: build
    build:
      context: $1
      dockerfile: $2
      target: runtime
    command: ["migrate"]
    environment:
      MIGRATION_DATABASE_URL: "postgresql://rmail_migrator:\${RMAIL_MIGRATOR_PASSWORD:?}@postgres:5432/rmail"
    depends_on:
      postgres:
        condition: service_healthy
    healthcheck:
      disable: true
    networks: [back]
    read_only: true
    restart: "no"
  rmail:
    image: $IMG
    pull_policy: never
    command: ["serve"]
    environment:
      DATABASE_URL: "postgresql://rmail_app:\${RMAIL_APP_PASSWORD:?}@postgres:5432/rmail"
      DOVECOT_DATABASE_URL: "postgresql://rmail_dovecot:\${RMAIL_DOVECOT_PASSWORD:?}@postgres:5432/rmail"
      MAIL_HOSTNAME: mail.example.test
      HTTP_BIND: "0.0.0.0:8443"
      RMAIL_ALLOW_PLAINTEXT_SECRETS: "true"
    depends_on:
      migrate:
        condition: service_completed_successfully
    volumes:
      - data:/data
    read_only: true
    tmpfs:
      - /tmp
    networks: [back]
    cap_drop: [ALL]
    restart: "no"
networks:
  back:
    internal: true
volumes:
  pg: {}
  data: {}
EOF
}

q() {
  dc exec -T postgres psql -X -qtA -v ON_ERROR_STOP=1 -U rmail_bootstrap -d rmail -c "$1" | tr -d '\r'
}
admins() { q "SELECT count(*) FROM rmail.admin_users WHERE username = 'updtest'"; }
schema() {
  q "SELECT string_agg(c.relname || ':' || c.relkind::text, ',' ORDER BY c.relname)
       FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'rmail'"
}
image_of() { docker image inspect -f '{{.Id}}' "$1"; }
wait_healthy() {
  i=0
  until [ "$(docker inspect -f '{{.State.Health.Status}}' "$(dc ps -q rmail)" 2>/dev/null)" = healthy ]; do
    i=$((i + 1))
    [ "$i" -lt 60 ] || { dc logs --tail 40 rmail >&2; fail "$1: rmail not healthy"; }
    sleep 2
  done
}

echo "== setup: $P"
write_compose .. Dockerfile
dc up -d --build rmail
wait_healthy setup
# As in the README: through the rmail service as the schema owner.
printf 'updtest-password-%s\n' "$ID" | dc run --rm --no-deps -T \
  -e MIGRATION_DATABASE_URL="postgresql://rmail_migrator:$MIG@postgres:5432/rmail" rmail admin add updtest
[ "$(admins)" = 1 ] || fail "setup: seeded admin missing"
ORIG=$(image_of "$IMG")
BEFORE=$(schema)

echo "== case 1: successful update"
sh scripts/update.sh "$F" "$E" || fail "case 1: update.sh failed"
wait_healthy "case 1"
[ "$(image_of "$P:previous")" = "$ORIG" ] || fail "case 1: $P:previous is not the old image"
[ "$(admins)" = 1 ] || fail "case 1: seeded admin lost"
[ "$(schema)" = "$BEFORE" ] || fail "case 1: schema changed"
DUMPS=$(find "$DIR/backups/db" -name 'pre-update-*.dump' -size +0)
[ -n "$DUMPS" ] || fail "case 1: no pre-update dump"
echo "case 1 ok: healthy, data kept, dump $DUMPS"

echo "== case 2: new image changes the schema, deletes data and never gets healthy"
cat > "$DIR/fail/Dockerfile" <<EOF
FROM $PG_IMAGE AS runtime
LABEL rmail-updtest=$ID
COPY entry.sh /entry.sh
HEALTHCHECK --interval=1s --timeout=1s --start-period=1s --retries=1 CMD ["false"]
ENTRYPOINT ["sh", "/entry.sh"]
EOF
cat > "$DIR/fail/entry.sh" <<'EOF'
set -eu
if [ "${1:-}" = migrate ]; then
  # Idempotent: compose runs migrate again when update.sh starts rmail.
  exec psql -X -v ON_ERROR_STOP=1 "$MIGRATION_DATABASE_URL" \
    -c 'CREATE TABLE IF NOT EXISTS rmail.updtest_failed (x int)' \
    -c 'TRUNCATE rmail.admin_users CASCADE'
fi
exec sleep infinity
EOF
write_compose ./fail Dockerfile
if UPDATE_HEALTH_GRACE=5 sh scripts/update.sh "$F" "$E"; then fail "case 2: update.sh succeeded"; fi
[ "$(image_of "$IMG")" = "$ORIG" ] || fail "case 2: $IMG not re-tagged to the old image"
[ "$(q "SELECT to_regclass('rmail.updtest_failed') IS NULL")" = t ] || fail "case 2: migration table survived"
[ "$(admins)" = 1 ] || fail "case 2: seeded admin not restored"
[ "$(schema)" = "$BEFORE" ] || fail "case 2: schema differs from before the update"
wait_healthy "case 2"
[ "$(docker inspect -f '{{.Image}}' "$(dc ps -q rmail)")" = "$ORIG" ] || fail "case 2: rmail runs another image"
echo "case 2 ok: rolled back, schema and data restored, rmail healthy on the old image"
echo "update.sh tests passed"
