#!/usr/bin/env bash
# Official postgres entrypoint executes or sources this only for a fresh PGDATA.
# A subshell prevents shell option changes from leaking when this file is sourced.
(
    set +x
    set -eu -o pipefail

    if [[ ${POSTGRES_USER:-} != rmail_bootstrap || ${POSTGRES_DB:-} != rmail ]]; then
        printf '%s\n' 'Rmail lab initialization requires its dedicated bootstrap role and database.' >&2
        exit 1
    fi

    password_names=(POSTGRES_PASSWORD RMAIL_LAB_MIGRATOR_PASSWORD RMAIL_LAB_APP_PASSWORD RMAIL_LAB_DOVECOT_PASSWORD)
    # Optional read-only dump role (production pg-backup).
    if [[ -n ${RMAIL_LAB_BACKUP_PASSWORD:-} ]]; then
        password_names+=(RMAIL_LAB_BACKUP_PASSWORD)
    fi
    for ((i = 0; i < ${#password_names[@]}; i++)); do
        name=${password_names[i]}
        if [[ -z ${!name:-} ]]; then
            printf 'Missing required lab credential: %s\n' "$name" >&2
            exit 1
        fi
        for ((j = 0; j < i; j++)); do
            other_name=${password_names[j]}
            if [[ ${!name} == "${!other_name}" ]]; then
                printf '%s\n' 'Each Rmail lab role must have a different generated password.' >&2
                exit 1
            fi
        done
    done

    # psql receives values from its environment, never SQL shell interpolation or
    # process arguments. Suppress statement/error echo in both client and server:
    # even a failed CREATE ROLE must not disclose its password in init logs.
    if ! PGOPTIONS='-c log_statement=none -c log_min_error_statement=panic -c log_min_messages=panic' \
        psql -X --quiet --set=ON_ERROR_STOP=1 --set=ECHO=none --set=VERBOSITY=terse \
        --username rmail_bootstrap --dbname rmail > /dev/null 2>&1 <<'SQL'
\getenv migrator_password RMAIL_LAB_MIGRATOR_PASSWORD
\getenv app_password RMAIL_LAB_APP_PASSWORD
\getenv dovecot_password RMAIL_LAB_DOVECOT_PASSWORD
\getenv backup_password RMAIL_LAB_BACKUP_PASSWORD
BEGIN;
SET LOCAL password_encryption = 'scram-sha-256';
CREATE ROLE rmail_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD :'migrator_password';
CREATE ROLE rmail_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD :'app_password';
CREATE ROLE rmail_dovecot LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD :'dovecot_password';
REVOKE ALL PRIVILEGES ON DATABASE rmail FROM PUBLIC;
GRANT CONNECT ON DATABASE rmail TO rmail_migrator, rmail_app, rmail_dovecot;
REVOKE ALL PRIVILEGES ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA rmail AUTHORIZATION rmail_migrator;
REVOKE ALL PRIVILEGES ON SCHEMA rmail FROM PUBLIC;
GRANT USAGE ON SCHEMA rmail TO rmail_app, rmail_dovecot;
ALTER ROLE rmail_migrator IN DATABASE rmail SET search_path = rmail, pg_catalog;
ALTER ROLE rmail_app IN DATABASE rmail SET search_path = rmail, pg_catalog;
ALTER ROLE rmail_dovecot IN DATABASE rmail SET search_path = rmail, pg_catalog;
-- Future routine access must be granted explicitly by each migration too.
ALTER DEFAULT PRIVILEGES FOR ROLE rmail_migrator REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
-- pg_dump role: reads everything, writes nothing. INHERIT so the
-- pg_read_all_data membership applies without SET ROLE.
\if :{?backup_password}
CREATE ROLE rmail_backup LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOREPLICATION NOBYPASSRLS PASSWORD :'backup_password';
GRANT pg_read_all_data TO rmail_backup;
GRANT CONNECT ON DATABASE rmail TO rmail_backup;
\endif
COMMIT;
SQL
    then
        printf '%s\n' 'Rmail lab role initialization failed; SQL details are suppressed to protect credentials.' >&2
        exit 1
    fi
    printf '%s\n' 'Rmail lab database roles initialized.'
)
