#!/usr/bin/env bash
# Official postgres entrypoint executes or sources this only for a fresh PGDATA.
# A subshell prevents shell option changes from leaking when this file is sourced.
(
    set +x
    set -eu -o pipefail

    if [[ ${POSTGRES_USER:-} != mailtron_bootstrap || ${POSTGRES_DB:-} != mailtron ]]; then
        printf '%s\n' 'Mailtron lab initialization requires its dedicated bootstrap role and database.' >&2
        exit 1
    fi

    password_names=(POSTGRES_PASSWORD MAILTRON_LAB_MIGRATOR_PASSWORD MAILTRON_LAB_APP_PASSWORD MAILTRON_LAB_DOVECOT_PASSWORD)
    for ((i = 0; i < ${#password_names[@]}; i++)); do
        name=${password_names[i]}
        if [[ -z ${!name:-} ]]; then
            printf 'Missing required lab credential: %s\n' "$name" >&2
            exit 1
        fi
        for ((j = 0; j < i; j++)); do
            other_name=${password_names[j]}
            if [[ ${!name} == "${!other_name}" ]]; then
                printf '%s\n' 'Each Mailtron lab role must have a different generated password.' >&2
                exit 1
            fi
        done
    done

    # psql receives values from its environment, never SQL shell interpolation or
    # process arguments. Suppress statement/error echo in both client and server:
    # even a failed CREATE ROLE must not disclose its password in init logs.
    if ! PGOPTIONS='-c log_statement=none -c log_min_error_statement=panic -c log_min_messages=panic' \
        psql -X --quiet --set=ON_ERROR_STOP=1 --set=ECHO=none --set=VERBOSITY=terse \
        --username mailtron_bootstrap --dbname mailtron > /dev/null 2>&1 <<'SQL'
\getenv migrator_password MAILTRON_LAB_MIGRATOR_PASSWORD
\getenv app_password MAILTRON_LAB_APP_PASSWORD
\getenv dovecot_password MAILTRON_LAB_DOVECOT_PASSWORD
BEGIN;
SET LOCAL password_encryption = 'scram-sha-256';
CREATE ROLE mailtron_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD :'migrator_password';
CREATE ROLE mailtron_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD :'app_password';
CREATE ROLE mailtron_dovecot LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD :'dovecot_password';
REVOKE ALL PRIVILEGES ON DATABASE mailtron FROM PUBLIC;
GRANT CONNECT ON DATABASE mailtron TO mailtron_migrator, mailtron_app, mailtron_dovecot;
REVOKE ALL PRIVILEGES ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA mailtron AUTHORIZATION mailtron_migrator;
REVOKE ALL PRIVILEGES ON SCHEMA mailtron FROM PUBLIC;
GRANT USAGE ON SCHEMA mailtron TO mailtron_app, mailtron_dovecot;
ALTER ROLE mailtron_migrator IN DATABASE mailtron SET search_path = mailtron, pg_catalog;
ALTER ROLE mailtron_app IN DATABASE mailtron SET search_path = mailtron, pg_catalog;
ALTER ROLE mailtron_dovecot IN DATABASE mailtron SET search_path = mailtron, pg_catalog;
-- Future routine access must be granted explicitly by each migration too.
ALTER DEFAULT PRIVILEGES FOR ROLE mailtron_migrator REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
COMMIT;
SQL
    then
        printf '%s\n' 'Mailtron lab role initialization failed; SQL details are suppressed to protect credentials.' >&2
        exit 1
    fi
    printf '%s\n' 'Mailtron lab database roles initialized.'
)
