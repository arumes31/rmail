#!/bin/sh
# Only mounted by the disposable local harness; no production paths or secrets.
set -eu
umask 077
case "${MAILTRON_DOVECOT_DATABASE_HOST:-}" in
    ''|*[!a-z0-9-]*) echo 'Invalid synthetic database host.' >&2; exit 90 ;;
esac
case "${MAILTRON_LAB_DOVECOT_PASSWORD:-}" in
    ''|*[!A-F0-9]*) echo 'Invalid synthetic database credential.' >&2; exit 90 ;;
esac
if [ "${#MAILTRON_LAB_DOVECOT_PASSWORD}" -ne 48 ]; then
    echo 'Invalid synthetic database credential length.' >&2
    exit 90
fi
mkdir -p /run/dovecot/state /data/domains
chmod 0755 /run/dovecot /data
chown 8:8 /data/domains
chmod 0700 /data/domains
# Read secrets from the environment, never substitute them into shell/awk argv.
awk '{
    gsub(/__DATABASE_HOST__/, ENVIRON["MAILTRON_DOVECOT_DATABASE_HOST"])
    gsub(/__DATABASE_PASSWORD__/, ENVIRON["MAILTRON_LAB_DOVECOT_PASSWORD"])
    print
}' /lab/dovecot-identity.conf > /run/dovecot/lab.conf
unset MAILTRON_LAB_DOVECOT_PASSWORD
doveconf -c /run/dovecot/lab.conf -n > /dev/null
if [ "${1:-}" = '--check' ]; then
    exit 0
fi
exec dovecot -F -c /run/dovecot/lab.conf
