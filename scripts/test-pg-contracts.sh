#!/bin/sh
# PostgreSQL contract tests: every #[ignore]d contract test gets a fresh,
# throwaway PostgreSQL 18 (lab/postgres-init.sh roles) on 127.0.0.1:$PG_PORT.
# Needs Docker and cargo. Usage: scripts/test-pg-contracts.sh [test-file ...]
set -eu
cd "$(dirname "$0")/.."

PG_IMAGE=postgres:18-bookworm@sha256:bbf83594798e144bff365a9c191c5d779f181fb3135902064ab8ff11918020fc
PG_PORT=${PG_PORT:-55432}
PG=rmail-contract-pg
TESTS=${*:-"mailbox_admin_pg mx_pg admin_users_pg login_passdb_pg smtp_auth authority_entry_pg
  message_headers_pg queue_payload_pg queue_payload_budget_pg queue_payload_recovery_pg
  queue_payload_reap_cli submission_limits_store_pg submission_relay_limits_pg"}

hex() { od -An -N16 -tx1 /dev/urandom | tr -d ' \n'; }
BOOT=$(hex) MIG=$(hex) APP=$(hex) DOV=$(hex)
URL="postgres://rmail_%s:%s@127.0.0.1:$PG_PORT/rmail"
export RMAIL_TEST_BOOTSTRAP_URL="$(printf "$URL" bootstrap "$BOOT")"
export RMAIL_TEST_MIGRATOR_URL="$(printf "$URL" migrator "$MIG")"
export RMAIL_TEST_APP_URL="$(printf "$URL" app "$APP")"
export RMAIL_TEST_DOVECOT_URL="$(printf "$URL" dovecot "$DOV")"

cleanup() { docker rm -f "$PG" >/dev/null 2>&1 || true; }
trap cleanup EXIT

fresh_pg() {
  cleanup
  docker run -d --name "$PG" -p "127.0.0.1:$PG_PORT:5432" --tmpfs /var/lib/postgresql \
    -e POSTGRES_USER=rmail_bootstrap -e POSTGRES_DB=rmail -e POSTGRES_PASSWORD="$BOOT" \
    -e RMAIL_LAB_MIGRATOR_PASSWORD="$MIG" -e RMAIL_LAB_APP_PASSWORD="$APP" \
    -e RMAIL_LAB_DOVECOT_PASSWORD="$DOV" \
    -v "$PWD/lab/postgres-init.sh:/docker-entrypoint-initdb.d/10-rmail.sh:ro" \
    "$PG_IMAGE" >/dev/null
  i=0
  until docker logs "$PG" 2>&1 | grep -q "PostgreSQL init process complete" \
      && docker exec "$PG" pg_isready -q -h 127.0.0.1 -U rmail_bootstrap -d rmail; do
    i=$((i + 1))
    [ "$i" -lt 120 ] || { docker logs "$PG" 2>&1 | tail -30; return 1; }
    sleep 1
  done
}

failed=""
for t in $TESTS; do
  cargo test --locked -p rmail --test "$t" --no-run -q
  for name in $(cargo test --locked -p rmail --test "$t" -- --ignored --list 2>/dev/null | sed -n 's/: test$//p'); do
    echo "== $t::$name"
    fresh_pg
    cargo test --locked -p rmail --test "$t" -- --ignored --exact "$name" --test-threads=1 \
      || failed="$failed $t::$name"
  done
done
[ -z "$failed" ] || { echo "FAILED:$failed"; exit 1; }
echo "all PostgreSQL contract tests passed"
