#requires -Version 7.0
param([string]$DockerContext = 'desktop-linux')
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

# Always use an explicitly selected local daemon, never DOCKER_HOST or prodhost.
function Invoke-LabDocker([string[]]$DockerArguments) {
    $result = & docker --context $DockerContext @DockerArguments
    if ($LASTEXITCODE -ne 0) { throw "Local Docker operation failed (exit $LASTEXITCODE)." }
    return $result
}
$endpoint = Invoke-LabDocker @('context', 'inspect', $DockerContext, '--format', '{{.Endpoints.docker.Host}}')
if ($endpoint -notmatch '^npipe:////\./pipe/[^/]+$' -and $endpoint -notmatch '^unix:///[^\r\n]+$') { throw 'Test requires a local named-pipe or Unix-socket Docker context.' }
$root = Split-Path $PSScriptRoot -Parent
$project = 'mailtron-test-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$composeArgs = @('compose', '-f', (Join-Path $root 'compose.lab.yaml'), '-p', $project)
$credentialNames = @('MAILTRON_LAB_DB_PASSWORD', 'MAILTRON_LAB_MIGRATOR_PASSWORD', 'MAILTRON_LAB_APP_PASSWORD', 'MAILTRON_LAB_DOVECOT_PASSWORD')
$oldCredentials = @{}
foreach ($name in $credentialNames) {
    $oldCredentials[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    [Environment]::SetEnvironmentVariable($name, [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24)), 'Process')
}
$oldPort = $env:MAILTRON_LAB_HTTP_PORT
$portReservation = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$portReservation.Start()
$env:MAILTRON_LAB_HTTP_PORT = [string]$portReservation.LocalEndpoint.Port
$portReservation.Stop()
$baseUrl = 'http://127.0.0.1:' + $env:MAILTRON_LAB_HTTP_PORT
$started = $false

function Assert-Http([string]$Path, [int]$Expected) {
    $response = Invoke-WebRequest ($baseUrl + $Path) -SkipHttpErrorCheck -TimeoutSec 5
    if ([int]$response.StatusCode -ne $Expected) { throw "Unexpected HTTP status for $Path." }
    return $response.Content | ConvertFrom-Json
}

function Invoke-LabSql([string]$Role, [string]$Sql, [switch]$ShouldFail) {
    # Password values stay in the database container environment, never argv.
    $shell = 'case "$1" in mailtron_bootstrap) export PGPASSWORD="$POSTGRES_PASSWORD";; mailtron_app) export PGPASSWORD="$MAILTRON_LAB_APP_PASSWORD";; mailtron_migrator) export PGPASSWORD="$MAILTRON_LAB_MIGRATOR_PASSWORD";; mailtron_dovecot) export PGPASSWORD="$MAILTRON_LAB_DOVECOT_PASSWORD";; *) exit 90;; esac; exec psql -X -h 127.0.0.1 -U "$1" -d mailtron -v ON_ERROR_STOP=1 -v VERBOSITY=verbose -Atc "$2"'
    $result = & docker --context $DockerContext @composeArgs exec -T postgres bash -c $shell -- $Role $Sql 2>&1
    $code = $LASTEXITCODE
    if ($ShouldFail) {
        if (($code -ne 1 -and $code -ne 3) -or ($result -join "`n") -notmatch '42501') { throw "Expected SQL permission refusal for $Role; got exit $code." }
    } elseif ($code -ne 0) {
        throw "Lab SQL failed for $Role (exit $code)."
    } else { return ($result -join "`n").Trim() }
}

function Invoke-LabMigration([switch]$ShouldFail) {
    $result = & docker --context $DockerContext @composeArgs run --rm --no-deps -T migrate 2>&1
    $code = $LASTEXITCODE
    if ($ShouldFail) {
        if ($code -eq 0 -or ($result -join "`n") -notmatch 'database migration failed') { throw 'Expected a migration rejection.' }
    } elseif ($code -ne 0) { throw 'Lab migration failed.' }
}

try {
    $definition = (Invoke-LabDocker ($composeArgs + @('config', '--format', 'json'))) -join "`n" | ConvertFrom-Json
    if (-not $definition.networks.lab.internal) { throw 'Lab network must be internal.' }
    foreach ($name in @('mailtron', 'postgres', 'migrate')) {
        $service = $definition.services.$name
        if ($service.PSObject.Properties['ports']) { throw "$name must not publish host ports." }
        $networks = @($service.networks.PSObject.Properties.Name)
        if ($networks.Count -ne 1 -or $networks[0] -ne 'lab') { throw "$name must only join the internal lab network." }
    }
    $proxy = $definition.services.'browser-proxy'
    if ($proxy.ports.Count -ne 1 -or $proxy.ports[0].host_ip -ne '127.0.0.1') { throw 'Proxy HTTP must bind only to loopback.' }
    if ($proxy.sysctls.'net.ipv4.ip_forward' -ne '0') { throw 'Proxy must not route lab traffic.' }
    $expectedConfig = [IO.Path]::GetFullPath((Join-Path $root 'lab/nginx.conf'))
    $expectedInit = [IO.Path]::GetFullPath((Join-Path $root 'lab/postgres-init.sh'))
    foreach ($entry in $definition.services.PSObject.Properties) {
        foreach ($mount in $entry.Value.volumes) {
            if ($mount.type -eq 'volume') { continue }
            $isProxyConfig = $entry.Name -eq 'browser-proxy' -and $mount.type -eq 'bind' -and
                [IO.Path]::GetFullPath($mount.source) -eq $expectedConfig -and
                $mount.target -eq '/etc/nginx/nginx.conf' -and $mount.read_only -eq $true
            $isDatabaseInit = $entry.Name -eq 'postgres' -and $mount.type -eq 'bind' -and
                [IO.Path]::GetFullPath($mount.source) -eq $expectedInit -and
                $mount.target -eq '/docker-entrypoint-initdb.d/10-mailtron-roles.sh' -and $mount.read_only -eq $true
            if (-not ($isProxyConfig -or $isDatabaseInit)) { throw 'Only the exact read-only lab proxy/configuration scripts may be host-mounted.' }
        }
    }
    # Fixed subnets deliberately permit only one instance of this lab at a time.
    # Reject occupied ranges before creating any test resources. Docker remains
    # the final authority for wider CIDR overlaps or concurrent creation races.
    $networkIds = @(Invoke-LabDocker @('network', 'ls', '-q'))
    $occupied = @(Invoke-LabDocker (@('network', 'inspect') + $networkIds + @('--format', '{{json .IPAM.Config}}')) |
        ForEach-Object { ($_ | ConvertFrom-Json).Subnet })
    foreach ($network in $definition.networks.PSObject.Properties.Value) {
        foreach ($range in $network.ipam.config) {
            if ($range.subnet -in $occupied) { throw "Lab subnet $($range.subnet) is already in use; stop the other lab or choose a documented non-overlapping configuration." }
        }
    }
    $started = $true
    Invoke-LabDocker ($composeArgs + @('up', '--no-build', '--detach', '--wait', '--wait-timeout', '90', 'postgres')) | Out-Null
    # Fail the migration after its first DDL, and prove PostgreSQL rolled it back.
    Invoke-LabSql 'mailtron_bootstrap' 'CREATE TABLE mailtron.runtime_schema (version bigint)' | Out-Null
    Invoke-LabMigration -ShouldFail
    $partial = Invoke-LabSql 'mailtron_bootstrap' "SELECT to_regclass('mailtron.server_settings') IS NULL"
    if ($partial -ne 't') { throw 'Failed migration left a partially created application table.' }
    $applied = Invoke-LabSql 'mailtron_bootstrap' 'SELECT count(*) FROM mailtron._sqlx_migrations'
    if ($applied -ne '0') { throw 'Failed migration was recorded as applied.' }
    Invoke-LabSql 'mailtron_bootstrap' 'DROP TABLE mailtron.runtime_schema' | Out-Null
    # A later-object collision in migration 2 must preserve migration 1 while
    # rolling back every object and ledger entry of the failed capture migration.
    Invoke-LabSql 'mailtron_bootstrap' 'CREATE TABLE mailtron.identity_import_rows (collision integer)' | Out-Null
    Invoke-LabMigration -ShouldFail
    $state = Invoke-LabSql 'mailtron_bootstrap' "SELECT to_regclass('mailtron.server_settings') IS NOT NULL AND to_regclass('mailtron.identity_imports') IS NULL AND to_regclass('mailtron.identity_capture_schema') IS NULL"
    if ($state -ne 't') { throw 'Capture migration failure left partial objects or lost runtime storage.' }
    $applied = Invoke-LabSql 'mailtron_bootstrap' 'SELECT count(*) FROM mailtron._sqlx_migrations WHERE success AND version=1'
    if ($applied -ne '1') { throw 'Failed capture migration did not preserve the first migration.' }
    $applied = Invoke-LabSql 'mailtron_bootstrap' 'SELECT count(*) FROM mailtron._sqlx_migrations WHERE version<>1'
    if ($applied -ne '0') { throw 'Failed capture migration was recorded as applied.' }
    Invoke-LabSql 'mailtron_bootstrap' 'DROP TABLE mailtron.identity_import_rows' | Out-Null
    # A late-object collision in migration 3 must preserve both earlier
    # migrations and roll back every preceding projection object atomically.
    Invoke-LabSql 'mailtron_bootstrap' 'CREATE TABLE mailtron.identity_activation (collision integer)' | Out-Null
    Invoke-LabMigration -ShouldFail
    $state = Invoke-LabSql 'mailtron_bootstrap' "SELECT to_regclass('mailtron.server_settings') IS NOT NULL AND to_regclass('mailtron.identity_imports') IS NOT NULL AND to_regclass('mailtron.identity_import_rows') IS NOT NULL AND to_regclass('mailtron.identity_capture_schema') IS NOT NULL AND to_regclass('mailtron.identity_generations') IS NULL AND to_regclass('mailtron.identity_domains') IS NULL AND to_regclass('mailtron.identity_users') IS NULL AND to_regclass('mailtron.identity_projection_schema') IS NULL AND to_regclass('mailtron.identity_generations_id_seq') IS NULL"
    if ($state -ne 't') { throw 'Projection migration failure left partial objects or lost earlier storage.' }
    $applied = Invoke-LabSql 'mailtron_bootstrap' 'SELECT count(*) FROM mailtron._sqlx_migrations WHERE success AND version IN (1,2)'
    if ($applied -ne '2') { throw 'Failed projection migration did not preserve earlier migrations.' }
    $applied = Invoke-LabSql 'mailtron_bootstrap' 'SELECT count(*) FROM mailtron._sqlx_migrations WHERE version NOT IN (1,2)'
    if ($applied -ne '0') { throw 'Failed projection migration was recorded as applied.' }
    Invoke-LabSql 'mailtron_bootstrap' 'DROP TABLE mailtron.identity_activation' | Out-Null
    # Migration 4 must not leave a credential marker when a later table fails.
    Invoke-LabSql 'mailtron_bootstrap' 'CREATE TABLE mailtron.identity_webauthn (collision integer)' | Out-Null
    Invoke-LabMigration -ShouldFail
    $state = Invoke-LabSql 'mailtron_bootstrap' "SELECT to_regclass('mailtron.identity_users') IS NOT NULL AND to_regclass('mailtron.identity_passdb_main') IS NOT NULL AND to_regclass('mailtron.identity_webauthn_projections') IS NULL AND to_regclass('mailtron.identity_passdb_session') IS NULL"
    if ($state -ne 't') { throw 'WebAuthn migration failure left partial objects or lost identity storage.' }
    $applied = Invoke-LabSql 'mailtron_bootstrap' 'SELECT count(*) FROM mailtron._sqlx_migrations WHERE success AND version IN (1,2,3)'
    if ($applied -ne '3') { throw 'Failed WebAuthn migration did not preserve earlier migrations.' }
    $applied = Invoke-LabSql 'mailtron_bootstrap' 'SELECT count(*) FROM mailtron._sqlx_migrations WHERE version NOT IN (1,2,3)'
    if ($applied -ne '0') { throw 'Failed WebAuthn migration was recorded as applied.' }
    Invoke-LabSql 'mailtron_bootstrap' 'DROP TABLE mailtron.identity_webauthn' | Out-Null
    # Migration 5 must preserve all earlier storage and the credential view when
    # its SMTP-view name collides; a failed attempt must never enter the ledger.
    Invoke-LabSql 'mailtron_bootstrap' 'CREATE TABLE mailtron.identity_smtp_candidates (collision integer)' | Out-Null
    Invoke-LabMigration -ShouldFail
    $state = Invoke-LabSql 'mailtron_bootstrap' "SELECT to_regclass('mailtron.identity_users') IS NOT NULL AND to_regclass('mailtron.identity_webauthn_projections') IS NOT NULL AND to_regclass('mailtron.identity_webauthn') IS NOT NULL AND to_regclass('mailtron.identity_passdb_session') IS NOT NULL AND NOT has_table_privilege('mailtron_app','mailtron.identity_smtp_candidates','SELECT') AND NOT has_table_privilege('mailtron_dovecot','mailtron.identity_smtp_candidates','SELECT')"
    if ($state -ne 't') { throw 'SMTP migration failure lost earlier storage or granted service access.' }
    $applied = Invoke-LabSql 'mailtron_bootstrap' 'SELECT count(*) FROM mailtron._sqlx_migrations WHERE success AND version IN (1,2,3,4)'
    if ($applied -ne '4') { throw 'Failed SMTP migration did not preserve earlier migrations.' }
    $applied = Invoke-LabSql 'mailtron_bootstrap' 'SELECT count(*) FROM mailtron._sqlx_migrations WHERE version NOT IN (1,2,3,4)'
    if ($applied -ne '0') { throw 'Failed SMTP migration was recorded as applied.' }
    Invoke-LabSql 'mailtron_bootstrap' 'DROP TABLE mailtron.identity_smtp_candidates' | Out-Null
    # Migration 6 must not disturb the existing password-candidate contract if
    # the credential-provenance view name is already occupied.
    Invoke-LabSql 'mailtron_bootstrap' 'CREATE TABLE mailtron.identity_smtp_credentials (collision integer)' | Out-Null
    Invoke-LabMigration -ShouldFail
    $state = Invoke-LabSql 'mailtron_bootstrap' "SELECT to_regclass('mailtron.identity_smtp_candidates') IS NOT NULL AND has_table_privilege('mailtron_app','mailtron.identity_smtp_candidates','SELECT') AND NOT has_table_privilege('mailtron_app','mailtron.identity_smtp_credentials','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AND NOT has_table_privilege('mailtron_dovecot','mailtron.identity_smtp_credentials','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')"
    if ($state -ne 't') { throw 'Credential migration failure altered earlier access or granted collision-table access.' }
    $applied = Invoke-LabSql 'mailtron_bootstrap' 'SELECT count(*) FROM mailtron._sqlx_migrations WHERE success AND version IN (1,2,3,4,5)'
    if ($applied -ne '5') { throw 'Failed credential migration did not preserve earlier migrations.' }
    $applied = Invoke-LabSql 'mailtron_bootstrap' 'SELECT count(*) FROM mailtron._sqlx_migrations WHERE version NOT IN (1,2,3,4,5)'
    if ($applied -ne '0') { throw 'Failed credential migration was recorded as applied.' }
    Invoke-LabSql 'mailtron_bootstrap' 'DROP TABLE mailtron.identity_smtp_credentials' | Out-Null
    # A name collision must leave migration 6 intact and no partial auth-token
    # columns, functions or triggers from migration 7.
    Invoke-LabSql 'mailtron_bootstrap' 'CREATE TABLE mailtron.identity_auth_version_seq (collision integer)' | Out-Null
    Invoke-LabMigration -ShouldFail
    $state = Invoke-LabSql 'mailtron_bootstrap' "SELECT has_table_privilege('mailtron_app','mailtron.identity_smtp_credentials','SELECT') AND NOT has_table_privilege('mailtron_dovecot','mailtron.identity_smtp_credentials','SELECT') AND NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid IN ('mailtron.identity_users'::regclass,'mailtron.identity_webauthn'::regclass,'mailtron.identity_generations'::regclass,'mailtron.identity_activation'::regclass,'mailtron.identity_smtp_credentials'::regclass) AND attnum>0 AND NOT attisdropped AND attname IN ('account_auth_version','password_auth_version','auth_version','credential_auth_version','generation_auth_version','activation_auth_version')) AND NOT EXISTS (SELECT 1 FROM pg_proc WHERE pronamespace='mailtron'::regnamespace AND prorettype='trigger'::regtype) AND NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid IN ('mailtron.identity_users'::regclass,'mailtron.identity_webauthn'::regclass,'mailtron.identity_generations'::regclass,'mailtron.identity_activation'::regclass) AND NOT tgisinternal)"
    if ($state -ne 't') { throw 'Auth-version migration failure left partial objects or altered credential access.' }
    $applied = Invoke-LabSql 'mailtron_bootstrap' 'SELECT count(*) FROM mailtron._sqlx_migrations WHERE success AND version IN (1,2,3,4,5,6)'
    if ($applied -ne '6') { throw 'Failed auth-version migration did not preserve earlier migrations.' }
    $applied = Invoke-LabSql 'mailtron_bootstrap' 'SELECT count(*) FROM mailtron._sqlx_migrations WHERE version NOT IN (1,2,3,4,5,6)'
    if ($applied -ne '0') { throw 'Failed auth-version migration was recorded as applied.' }
    Invoke-LabSql 'mailtron_bootstrap' 'DROP TABLE mailtron.identity_auth_version_seq' | Out-Null
    # Fail after column creation/backfill and three function definitions, proving
    # transactional rollback beyond an initial name collision.
    Invoke-LabSql 'mailtron_migrator' 'CREATE FUNCTION mailtron.identity_activation_auth_version() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$' | Out-Null
    Invoke-LabMigration -ShouldFail
    $lateState = Invoke-LabSql 'mailtron_bootstrap' "SELECT to_regclass('mailtron.identity_auth_version_seq') IS NULL AND NOT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='mailtron.identity_users'::regclass AND attname IN ('account_auth_version','password_auth_version') AND NOT attisdropped) AND (SELECT count(*)=1 FROM pg_proc WHERE pronamespace='mailtron'::regnamespace AND prorettype='trigger'::regtype) AND (SELECT count(*)=6 FROM mailtron._sqlx_migrations WHERE success)"
    if ($lateState -ne 't') { throw 'Late auth-version migration failure left partial DDL/backfill/history.' }
    Invoke-LabSql 'mailtron_migrator' 'DROP FUNCTION mailtron.identity_activation_auth_version()' | Out-Null
    Invoke-LabSql 'mailtron_bootstrap' 'CREATE TABLE mailtron.identity_sender_accounts (collision integer)' | Out-Null
    Invoke-LabMigration -ShouldFail
    $senderRollback = Invoke-LabSql 'mailtron_bootstrap' "SELECT (SELECT count(*)=7 FROM mailtron._sqlx_migrations WHERE success) AND NOT EXISTS(SELECT 1 FROM mailtron._sqlx_migrations WHERE version NOT IN (1,2,3,4,5,6,7)) AND has_table_privilege('mailtron_app','mailtron.identity_smtp_credentials','SELECT') AND NOT has_table_privilege('mailtron_app','mailtron.identity_sender_accounts','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')"
    if ($senderRollback -ne 't') { throw 'Sender-context migration failure altered prior ledger or rights.' }
    Invoke-LabSql 'mailtron_bootstrap' 'DROP TABLE mailtron.identity_sender_accounts' | Out-Null
    Invoke-LabSql 'mailtron_bootstrap' 'CREATE TABLE mailtron.smtp_sender_policy_version_seq (collision integer)' | Out-Null
    Invoke-LabMigration -ShouldFail
    $policyRollback = Invoke-LabSql 'mailtron_bootstrap' "SELECT (SELECT count(*)=8 FROM mailtron._sqlx_migrations WHERE success) AND NOT EXISTS(SELECT 1 FROM mailtron._sqlx_migrations WHERE version NOT IN (1,2,3,4,5,6,7,8)) AND to_regclass('mailtron.smtp_sender_policy') IS NULL AND has_table_privilege('mailtron_app','mailtron.identity_sender_accounts','SELECT')"
    if ($policyRollback -ne 't') { throw 'Early sender-policy migration failure altered prior objects/history.' }
    Invoke-LabSql 'mailtron_bootstrap' 'DROP TABLE mailtron.smtp_sender_policy_version_seq' | Out-Null
    Invoke-LabSql 'mailtron_bootstrap' 'CREATE TABLE mailtron.identity_sender_aliases (collision integer)' | Out-Null
    Invoke-LabMigration -ShouldFail
    $latePolicyRollback = Invoke-LabSql 'mailtron_bootstrap' "SELECT to_regclass('mailtron.smtp_sender_policy') IS NULL AND to_regclass('mailtron.smtp_sender_policy_version_seq') IS NULL AND to_regclass('mailtron.smtp_sender_policy_settings') IS NULL AND to_regprocedure('mailtron.smtp_sender_policy_version()') IS NULL AND (SELECT count(*)=8 FROM mailtron._sqlx_migrations WHERE success) AND NOT has_table_privilege('mailtron_app','mailtron.identity_sender_aliases','SELECT')"
    if ($latePolicyRollback -ne 't') { throw 'Late sender-policy migration failure left partial objects.' }
    Invoke-LabSql 'mailtron_bootstrap' 'DROP TABLE mailtron.identity_sender_aliases' | Out-Null
    Invoke-LabSql 'mailtron_bootstrap' 'CREATE TABLE mailtron.smtp_recipient_policy_version_seq (collision integer)' | Out-Null
    Invoke-LabMigration -ShouldFail
    $recipientRollback = Invoke-LabSql 'mailtron_bootstrap' "SELECT (SELECT count(*)=9 AND bool_and(success) AND array_agg(version ORDER BY version)=ARRAY[1,2,3,4,5,6,7,8,9]::bigint[] FROM mailtron._sqlx_migrations) AND to_regclass('mailtron.smtp_recipient_policy') IS NULL AND to_regclass('mailtron.smtp_recipient_routing') IS NULL AND has_table_privilege('mailtron_app','mailtron.identity_sender_aliases','SELECT') AND NOT has_table_privilege('mailtron_app','mailtron.smtp_recipient_policy_version_seq','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')"
    if ($recipientRollback -ne 't') { throw 'Early recipient migration failure altered prior objects/history.' }
    Invoke-LabSql 'mailtron_bootstrap' 'DROP TABLE mailtron.smtp_recipient_policy_version_seq' | Out-Null
    Invoke-LabSql 'mailtron_bootstrap' 'CREATE TABLE mailtron.identity_recipient_users (collision integer)' | Out-Null
    Invoke-LabMigration -ShouldFail
    $lateRecipientRollback = Invoke-LabSql 'mailtron_bootstrap' "SELECT (SELECT count(*)=9 AND bool_and(success) AND array_agg(version ORDER BY version)=ARRAY[1,2,3,4,5,6,7,8,9]::bigint[] FROM mailtron._sqlx_migrations) AND NOT EXISTS(SELECT 1 FROM pg_trigger WHERE NOT tgisinternal AND tgname IN ('identity_recipient_domains_changed','identity_recipient_users_changed','identity_recipient_domains_truncated','identity_recipient_users_truncated','smtp_recipient_policy_version','smtp_recipient_routing_version')) AND NOT EXISTS(SELECT 1 FROM pg_proc WHERE pronamespace='mailtron'::regnamespace AND proname IN ('smtp_recipient_policy_version','smtp_recipient_routing_version','identity_recipient_domains_changed','identity_recipient_users_changed','smtp_recipient_routing_truncated')) AND to_regclass('mailtron.smtp_recipient_policy') IS NULL AND to_regclass('mailtron.smtp_recipient_routing') IS NULL AND to_regclass('mailtron.smtp_recipient_policy_version_seq') IS NULL AND to_regclass('mailtron.smtp_recipient_routing_version_seq') IS NULL AND to_regclass('mailtron.smtp_recipient_policy_settings') IS NULL AND to_regclass('mailtron.smtp_recipient_routing_state') IS NULL AND to_regclass('mailtron.identity_recipient_domains') IS NULL AND NOT has_table_privilege('mailtron_app','mailtron.identity_recipient_users','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')"
    if ($lateRecipientRollback -ne 't') { throw 'Late recipient migration failure left partial objects or rights.' }
    Invoke-LabSql 'mailtron_bootstrap' 'DROP TABLE mailtron.identity_recipient_users' | Out-Null
    # Migration11 must roll back both an early table collision and a late
    # routine collision without exposing partial storage/service capabilities.
    Invoke-LabSql 'mailtron_bootstrap' 'CREATE TABLE mailtron.queue_payload_chunks (collision integer)' | Out-Null
    Invoke-LabMigration -ShouldFail
    $payloadRollback = Invoke-LabSql 'mailtron_bootstrap' "SELECT (SELECT count(*)=10 AND bool_and(success) FROM mailtron._sqlx_migrations) AND to_regclass('mailtron.queue_payload_preparations') IS NULL AND to_regclass('mailtron.queue_payload_preparations_id_seq') IS NULL AND to_regprocedure('mailtron.queue_payload_begin(bytea,bigint,integer)') IS NULL AND NOT has_table_privilege('mailtron_app','mailtron.queue_payload_chunks','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')"
    if ($payloadRollback -ne 't') { throw 'Early payload migration failure left partial storage or rights.' }
    Invoke-LabSql 'mailtron_bootstrap' 'DROP TABLE mailtron.queue_payload_chunks' | Out-Null
    Invoke-LabSql 'mailtron_bootstrap' 'CREATE FUNCTION mailtron.queue_payload_abort(bigint,bytea) RETURNS integer LANGUAGE sql AS ''SELECT 1''; REVOKE ALL ON FUNCTION mailtron.queue_payload_abort(bigint,bytea) FROM PUBLIC,mailtron_app,mailtron_dovecot' | Out-Null
    Invoke-LabMigration -ShouldFail
    $latePayloadRollback = Invoke-LabSql 'mailtron_bootstrap' "SELECT (SELECT count(*)=10 AND bool_and(success) FROM mailtron._sqlx_migrations) AND to_regclass('mailtron.queue_payload_preparations') IS NULL AND to_regclass('mailtron.queue_payload_chunks') IS NULL AND to_regclass('mailtron.queue_payload_preparations_id_seq') IS NULL AND NOT EXISTS(SELECT 1 FROM pg_proc WHERE pronamespace='mailtron'::regnamespace AND proname IN ('queue_payload_lock','queue_payload_begin','queue_payload_append','queue_payload_seal','queue_payload_read')) AND NOT has_function_privilege('mailtron_app','mailtron.queue_payload_abort(bigint,bytea)','EXECUTE') AND NOT has_function_privilege('mailtron_dovecot','mailtron.queue_payload_abort(bigint,bytea)','EXECUTE')"
    if ($latePayloadRollback -ne 't') { throw 'Late payload migration failure left partial functions, storage or rights.' }
    Invoke-LabSql 'mailtron_bootstrap' 'DROP FUNCTION mailtron.queue_payload_abort(bigint,bytea)' | Out-Null
    # The offline budget upgrade must atomically install counters, helper order,
    # state and reaper capabilities; no app service has started at this point.
    Invoke-LabSql 'mailtron_bootstrap' 'CREATE TABLE mailtron.queue_payload_budget (collision integer)' | Out-Null
    Invoke-LabMigration -ShouldFail
    $budgetRollback = Invoke-LabSql 'mailtron_bootstrap' "SELECT (SELECT count(*)=11 AND bool_and(success) FROM mailtron._sqlx_migrations) AND to_regprocedure('mailtron.queue_payload_budget_lock()') IS NULL AND to_regprocedure('mailtron.queue_payload_reap(integer,integer,bigint)') IS NULL AND NOT has_table_privilege('mailtron_app','mailtron.queue_payload_budget','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')"
    if ($budgetRollback -ne 't') { throw 'Early budget migration failure left partial capabilities or history.' }
    Invoke-LabSql 'mailtron_bootstrap' 'DROP TABLE mailtron.queue_payload_budget' | Out-Null
    Invoke-LabSql 'mailtron_bootstrap' 'CREATE FUNCTION mailtron.queue_payload_reap(integer,integer,bigint) RETURNS integer LANGUAGE sql AS ''SELECT 1''; REVOKE ALL ON FUNCTION mailtron.queue_payload_reap(integer,integer,bigint) FROM PUBLIC,mailtron_app,mailtron_dovecot' | Out-Null
    Invoke-LabMigration -ShouldFail
    $lateBudgetRollback = Invoke-LabSql 'mailtron_bootstrap' "SELECT (SELECT count(*)=11 AND bool_and(success) FROM mailtron._sqlx_migrations) AND to_regclass('mailtron.queue_payload_budget') IS NULL AND to_regprocedure('mailtron.queue_payload_budget_lock()') IS NULL AND position('queue_payload_budget_lock' IN pg_get_functiondef('mailtron.queue_payload_lock(bigint,bytea)'::regprocedure))=0 AND NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='mailtron.queue_payload_preparations'::regclass AND conname='queue_payload_preparations_state_check' AND position('reaping' IN pg_get_constraintdef(oid))>0) AND NOT has_function_privilege('mailtron_app','mailtron.queue_payload_reap(integer,integer,bigint)','EXECUTE')"
    if ($lateBudgetRollback -ne 't') { throw 'Late budget migration failure left partial accounting or function changes.' }
    Invoke-LabSql 'mailtron_bootstrap' 'DROP FUNCTION mailtron.queue_payload_reap(integer,integer,bigint)' | Out-Null
    Invoke-LabDocker ($composeArgs + @('up', '--no-build', '--detach', '--wait', '--wait-timeout', '90')) | Out-Null
    $mailId = Invoke-LabDocker ($composeArgs + @('ps', '-q', 'mailtron'))
    $dbId = Invoke-LabDocker ($composeArgs + @('ps', '-q', 'postgres'))
    $proxyId = Invoke-LabDocker ($composeArgs + @('ps', '-q', 'browser-proxy'))
    $networkName = $project + '_lab'
    $internal = Invoke-LabDocker @('network', 'inspect', $networkName, '--format', '{{.Internal}}')
    if ($internal -ne 'true') { throw 'Running network is not internal.' }
    foreach ($containerId in @($mailId, $dbId)) {
        $attached = (Invoke-LabDocker @('inspect', $containerId, '--format', '{{json .NetworkSettings.Networks}}')) | ConvertFrom-Json
        $names = @($attached.PSObject.Properties.Name)
        if ($names.Count -ne 1 -or $names[0] -ne $networkName) { throw 'Product or database container has an unexpected network attachment.' }
    }
    $forwarding = Invoke-LabDocker @('exec', $proxyId, 'cat', '/proc/sys/net/ipv4/ip_forward')
    if ($forwarding -ne '0') { throw 'Proxy packet forwarding is enabled.' }
    $userId = Invoke-LabDocker @('exec', $mailId, 'id', '-u')
    if ($userId -ne '10001') { throw 'Mailtron is not running as its unprivileged user.' }
    Write-Output "Lab HTTP endpoint: $baseUrl"
    Invoke-LabDocker @('port', $proxyId, '8080/tcp') | Write-Output
    $live = Assert-Http '/livez' 200
    $ready = Assert-Http '/readyz' 200
    if ($ready.database -ne 'ready' -or $ready.production_ready -ne $false) { throw 'Incorrect development readiness report.' }
    Invoke-LabDocker @('exec', $mailId, '/usr/local/bin/mailtron', 'healthcheck') | Out-Null
    Write-Output 'PASS: intended network attachments, nonroot runtime, PostgreSQL readiness and container healthcheck'

    $safeRoles = Invoke-LabSql 'mailtron_bootstrap' "SELECT count(*) FROM pg_roles WHERE rolname IN ('mailtron_app','mailtron_migrator','mailtron_dovecot') AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)"
    if ($safeRoles -ne '3') { throw 'Unexpected privileged role attributes.' }
    foreach ($role in @('mailtron_app', 'mailtron_migrator', 'mailtron_dovecot')) {
        if ((Invoke-LabSql $role 'SELECT current_user') -ne $role) { throw 'Role login failed.' }
    }
    $wrongPassword = & docker --context $DockerContext @composeArgs exec -T postgres bash -c 'PGPASSWORD="$MAILTRON_LAB_MIGRATOR_PASSWORD" psql -X -h 127.0.0.1 -U mailtron_app -d mailtron -Atc "SELECT 1"' 2>&1
    if ($LASTEXITCODE -eq 0 -or ($wrongPassword -join "`n") -notmatch 'password authentication failed') { throw 'Application accepted another role password or authentication test failed.' }
    Invoke-LabSql 'mailtron_app' 'INSERT INTO mailtron.server_settings (key, value) VALUES (''lab'', ''{"id":7}'')' | Out-Null
    Invoke-LabSql 'mailtron_app' 'CREATE TABLE mailtron.forbidden (id integer)' -ShouldFail
    Invoke-LabSql 'mailtron_app' 'CREATE TABLE public.forbidden (id integer)' -ShouldFail
    Invoke-LabSql 'mailtron_app' 'UPDATE mailtron._sqlx_migrations SET success = false' -ShouldFail
    Invoke-LabSql 'mailtron_app' 'SET ROLE mailtron_migrator' -ShouldFail
    Invoke-LabSql 'mailtron_dovecot' 'SELECT * FROM mailtron.server_settings' -ShouldFail
    Invoke-LabSql 'mailtron_dovecot' 'INSERT INTO mailtron.server_settings (key,value) VALUES (''blocked'',''{}'')' -ShouldFail
    foreach ($role in @('mailtron_app','mailtron_dovecot')) {
        foreach ($table in @('identity_imports','identity_import_rows','identity_capture_schema')) {
            Invoke-LabSql $role ('SELECT * FROM mailtron.' + $table) -ShouldFail
        }
        foreach ($table in @('identity_generations','identity_domains','identity_users','identity_activation','identity_projection_schema','identity_webauthn','identity_webauthn_projections')) {
            Invoke-LabSql $role ('SELECT * FROM mailtron.' + $table) -ShouldFail
        }
        foreach ($table in @('identity_generations','identity_domains','identity_users','identity_activation','identity_webauthn','identity_webauthn_projections')) {
            Invoke-LabSql $role ('DELETE FROM mailtron.' + $table) -ShouldFail
        }
        Invoke-LabSql $role "SELECT nextval('mailtron.identity_imports_id_seq')" -ShouldFail
        Invoke-LabSql $role "SELECT nextval('mailtron.identity_generations_id_seq')" -ShouldFail
        Invoke-LabSql $role 'DELETE FROM mailtron.identity_import_rows' -ShouldFail
        Invoke-LabSql $role 'DELETE FROM mailtron.identity_imports' -ShouldFail
    }
    $captureContract = Invoke-LabSql 'mailtron_migrator' 'SELECT version FROM mailtron.identity_capture_schema'
    if ($captureContract -ne '2') { throw 'Unexpected capture storage contract.' }
    $projectionContract = Invoke-LabSql 'mailtron_migrator' 'SELECT version FROM mailtron.identity_projection_schema'
    if ($projectionContract -ne '1') { throw 'Unexpected identity projection contract.' }
    $activation = Invoke-LabSql 'mailtron_migrator' 'SELECT count(*) FROM mailtron.identity_activation WHERE singleton AND generation_id IS NULL AND revision=1 AND activation_intent IS NULL'
    if ($activation -ne '1') { throw 'Initial activation singleton is not empty at revision 1.' }
    foreach ($view in @('identity_passdb_main','identity_userdb','identity_iteration','identity_passdb_session')) {
        if ((Invoke-LabSql 'mailtron_dovecot' ('SELECT count(*) FROM mailtron.' + $view)) -ne '0') {
            throw 'Unactivated identity view exposed rows.'
        }
        Invoke-LabSql 'mailtron_app' ('SELECT * FROM mailtron.' + $view) -ShouldFail
        $viewRights = Invoke-LabSql 'mailtron_bootstrap' ("SELECT has_table_privilege('mailtron_dovecot','mailtron." + $view + "','SELECT') AND NOT has_table_privilege('mailtron_dovecot','mailtron." + $view + "','INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')")
        if ($viewRights -ne 't') { throw 'Dovecot identity view grants are not read-only.' }
    }
    if ((Invoke-LabSql 'mailtron_app' 'SELECT count(*) FROM mailtron.identity_smtp_candidates') -ne '0') {
        throw 'Unactivated SMTP view exposed rows.'
    }
    Invoke-LabSql 'mailtron_dovecot' 'SELECT * FROM mailtron.identity_smtp_candidates' -ShouldFail
    $smtpRights = Invoke-LabSql 'mailtron_bootstrap' "SELECT has_table_privilege('mailtron_app','mailtron.identity_smtp_candidates','SELECT') AND NOT has_table_privilege('mailtron_app','mailtron.identity_smtp_candidates','INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AND NOT has_table_privilege('mailtron_dovecot','mailtron.identity_smtp_candidates','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')"
    if ($smtpRights -ne 't') { throw 'SMTP view grants are not isolated and read-only.' }
    if ((Invoke-LabSql 'mailtron_app' 'SELECT count(*) FROM mailtron.identity_smtp_credentials') -ne '0') {
        throw 'Unactivated credential view exposed rows.'
    }
    Invoke-LabSql 'mailtron_dovecot' 'SELECT * FROM mailtron.identity_smtp_credentials' -ShouldFail
    $credentialRights = Invoke-LabSql 'mailtron_bootstrap' "SELECT has_table_privilege('mailtron_app','mailtron.identity_smtp_credentials','SELECT') AND NOT has_table_privilege('mailtron_app','mailtron.identity_smtp_credentials','INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AND NOT has_table_privilege('mailtron_dovecot','mailtron.identity_smtp_credentials','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')"
    if ($credentialRights -ne 't') { throw 'Credential view grants are not isolated and read-only.' }
    $authVersions = Invoke-LabSql 'mailtron_bootstrap' "SELECT (SELECT count(*)=1 AND bool_and(auth_version>0) FROM mailtron.identity_activation) AND (SELECT count(*)=1 AND bool_and(seqtypid='bigint'::regtype AND NOT seqcycle AND seqincrement=1 AND seqmin=1) FROM pg_sequence WHERE seqrelid='mailtron.identity_auth_version_seq'::regclass) AND (SELECT count(*)=4 AND bool_and(atttypid='bigint'::regtype) FROM pg_attribute WHERE attrelid='mailtron.identity_smtp_credentials'::regclass AND attnum>0 AND NOT attisdropped AND attname IN ('account_auth_version','credential_auth_version','generation_auth_version','activation_auth_version'))"
    if ($authVersions -ne 't') { throw 'Auth-version backfill, sequence or credential columns are incorrect.' }
    foreach ($role in @('mailtron_app','mailtron_dovecot')) {
        Invoke-LabSql $role "SELECT nextval('mailtron.identity_auth_version_seq')" -ShouldFail
        $authRights = Invoke-LabSql 'mailtron_bootstrap' ("SELECT NOT has_sequence_privilege('" + $role + "','mailtron.identity_auth_version_seq','USAGE,SELECT,UPDATE') AND (SELECT count(*)=4 AND bool_and(NOT has_function_privilege('" + $role + "',p.oid,'EXECUTE')) FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid WHERE t.tgrelid IN ('mailtron.identity_users'::regclass,'mailtron.identity_webauthn'::regclass,'mailtron.identity_generations'::regclass,'mailtron.identity_activation'::regclass) AND t.tgname IN ('identity_users_auth_versions','identity_webauthn_auth_version','identity_generations_auth_version','identity_activation_auth_version') AND NOT t.tgisinternal)")
        if ($authRights -ne 't') { throw 'Service role can access auth-version sequence or trigger functions.' }
    }
    Invoke-LabMigration
    $applied = Invoke-LabSql 'mailtron_bootstrap' 'SELECT count(*) FROM mailtron._sqlx_migrations WHERE success'
    if ($applied -ne '13') { throw 'Migration is not idempotent.' }
    $exactHistory = Invoke-LabSql 'mailtron_bootstrap' 'SELECT count(*)=13 AND bool_and(success) AND array_agg(version ORDER BY version)=ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13]::bigint[] FROM mailtron._sqlx_migrations'
    if ($exactHistory -ne 't') { throw 'Migration history must be exactly versions 1 through 13.' }
    foreach ($view in @('smtp_submission_limits_settings','smtp_submission_box_limits_settings','smtp_submission_domain_limits_settings','smtp_submission_guards_state','smtp_submission_counters_state','smtp_submission_notices_state')) {
        if ((Invoke-LabSql 'mailtron_app' ('SELECT count(*) FROM mailtron.'+$view)) -ne '0') { throw 'Migration invented effective Submission limits or runtime state.' }
        Invoke-LabSql 'mailtron_dovecot' ('SELECT * FROM mailtron.'+$view) -ShouldFail
        $rights = Invoke-LabSql 'mailtron_bootstrap' ("SELECT has_table_privilege('mailtron_app','mailtron."+$view+"','SELECT') AND NOT has_table_privilege('mailtron_app','mailtron."+$view+"','INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')")
        if ($rights -ne 't') { throw 'Submission limits view must be app-read-only.' }
    }
    foreach ($table in @('smtp_submission_limits_profile','smtp_submission_box_limits','smtp_submission_domain_limits','smtp_submission_guards','smtp_submission_counters','smtp_submission_notices','smtp_submission_limit_events')) {
        foreach ($role in @('mailtron_app','mailtron_dovecot')) {
            Invoke-LabSql $role ('SELECT * FROM mailtron.'+$table) -ShouldFail
        }
    }
    Invoke-LabSql 'mailtron_app' "SELECT mailtron.smtp_submission_guard_hit('guard|not-an-authenticated-origin',1)" -ShouldFail
    $emptyBudget = Invoke-LabSql 'mailtron_bootstrap' 'SELECT count(*)=1 AND bool_and(max_preparations=4096 AND max_bytes=1073741824 AND max_chunks=262144 AND used_preparations=0 AND used_bytes=0 AND used_chunks=0) FROM mailtron.queue_payload_budget'
    if ($emptyBudget -ne 't') { throw 'Fresh private budget has unexpected limits or usage.' }
    $reapOutput = Invoke-LabDocker ($composeArgs + @('run','--rm','--no-deps','migrate','reap-payloads','1','1','65536'))
    if (($reapOutput -join "`n") -notmatch 'parents_deleted=0 chunks_deleted=0 bytes_deleted=0 parents_started=0 more_expired=false') { throw 'Actual runtime reaper did not report one committed empty batch.' }
    if ((Invoke-LabSql 'mailtron_app' 'SELECT count(*) FROM mailtron.smtp_sender_policy_settings') -ne '0') { throw 'Migration invented effective sender policy.' }
    if ((Invoke-LabSql 'mailtron_app' 'SELECT count(*) FROM mailtron.identity_sender_aliases') -ne '0') { throw 'Inactive alias rows exposed.' }
    foreach ($view in @('smtp_sender_policy_settings','identity_sender_aliases')) {
        Invoke-LabSql 'mailtron_dovecot' ('SELECT * FROM mailtron.'+$view) -ShouldFail
        $rights = Invoke-LabSql 'mailtron_bootstrap' ("SELECT has_table_privilege('mailtron_app','mailtron."+$view+"','SELECT') AND NOT has_table_privilege('mailtron_app','mailtron."+$view+"','INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')")
        if ($rights -ne 't') { throw 'Sender policy view must be app-read-only.' }
    }
    foreach ($role in @('mailtron_app','mailtron_dovecot')) {
        Invoke-LabSql $role 'SELECT * FROM mailtron.smtp_sender_policy' -ShouldFail
        Invoke-LabSql $role "SELECT nextval('mailtron.smtp_sender_policy_version_seq')" -ShouldFail
        $policyRights = Invoke-LabSql 'mailtron_bootstrap' ("SELECT NOT has_function_privilege('"+$role+"','mailtron.smtp_sender_policy_version()','EXECUTE')")
        if ($policyRights -ne 't') { throw 'Policy trigger function is not private.' }
    }
    if ((Invoke-LabSql 'mailtron_app' 'SELECT count(*) FROM mailtron.identity_sender_accounts') -ne '0') { throw 'Inactive sender accounts exposed.' }
    Invoke-LabSql 'mailtron_dovecot' 'SELECT * FROM mailtron.identity_sender_accounts' -ShouldFail
    $senderRights = Invoke-LabSql 'mailtron_bootstrap' "SELECT has_table_privilege('mailtron_app','mailtron.identity_sender_accounts','SELECT') AND NOT has_table_privilege('mailtron_app','mailtron.identity_sender_accounts','INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AND NOT has_table_privilege('mailtron_dovecot','mailtron.identity_sender_accounts','SELECT')"
    if ($senderRights -ne 't') { throw 'Sender context rights are not isolated.' }
    foreach ($view in @('smtp_recipient_policy_settings','identity_recipient_domains','identity_recipient_users')) {
        if ((Invoke-LabSql 'mailtron_app' ('SELECT count(*) FROM mailtron.'+$view)) -ne '0') { throw 'Migration invented recipient policy or exposed inactive identities.' }
    }
    $routingEpoch = Invoke-LabSql 'mailtron_app' 'SELECT count(*)=1 AND bool_and(routing_version>0) FROM mailtron.smtp_recipient_routing_state'
    if ($routingEpoch -ne 't') { throw 'Initial private recipient epoch is missing.' }
    foreach ($view in @('smtp_recipient_policy_settings','smtp_recipient_routing_state','identity_recipient_domains','identity_recipient_users')) {
        Invoke-LabSql 'mailtron_dovecot' ('SELECT * FROM mailtron.'+$view) -ShouldFail
        $rights = Invoke-LabSql 'mailtron_bootstrap' ("SELECT has_table_privilege('mailtron_app','mailtron."+$view+"','SELECT') AND NOT has_table_privilege('mailtron_app','mailtron."+$view+"','INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AND coalesce(reloptions @> ARRAY['security_barrier=true'],false) FROM pg_class WHERE oid='mailtron."+$view+"'::regclass")
        if ($rights -ne 't') { throw 'Recipient view must be an app-read-only security barrier.' }
    }
    foreach ($role in @('mailtron_app','mailtron_dovecot')) {
        foreach ($table in @('smtp_recipient_policy','smtp_recipient_routing')) {
            Invoke-LabSql $role ('SELECT * FROM mailtron.'+$table) -ShouldFail
            Invoke-LabSql $role ('DELETE FROM mailtron.'+$table) -ShouldFail
        }
        foreach ($sequence in @('smtp_recipient_policy_version_seq','smtp_recipient_routing_version_seq')) {
            Invoke-LabSql $role ("SELECT nextval('mailtron."+$sequence+"')") -ShouldFail
        }
        $recipientFunctions = Invoke-LabSql 'mailtron_bootstrap' ("SELECT count(*)=5 AND bool_and(NOT has_function_privilege('"+$role+"',oid,'EXECUTE')) FROM pg_proc WHERE pronamespace='mailtron'::regnamespace AND proname IN ('smtp_recipient_policy_version','smtp_recipient_routing_version','identity_recipient_domains_changed','identity_recipient_users_changed','smtp_recipient_routing_truncated')")
        if ($recipientFunctions -ne 't') { throw 'Recipient trigger functions are not private.' }
    }
    Write-Output 'PASS: transactional migration rollback/retry, idempotence and role separation'

    # Both missing and future schemas must make readiness fail without killing liveness.
    Invoke-LabSql 'mailtron_bootstrap' 'ALTER VIEW mailtron.runtime_schema RENAME TO runtime_schema_saved' | Out-Null
    $null = Assert-Http '/readyz' 503
    $null = Assert-Http '/livez' 200
    Invoke-LabSql 'mailtron_bootstrap' 'ALTER VIEW mailtron.runtime_schema_saved RENAME TO runtime_schema' | Out-Null
    Invoke-LabSql 'mailtron_bootstrap' 'CREATE OR REPLACE VIEW mailtron.runtime_schema AS SELECT 2::bigint AS version' | Out-Null
    $null = Assert-Http '/readyz' 503
    Invoke-LabSql 'mailtron_bootstrap' 'CREATE OR REPLACE VIEW mailtron.runtime_schema AS SELECT 1::bigint AS version' | Out-Null
    # Corrupt a synthetic ledger copy, not migration source; restore after refusal.
    Invoke-LabSql 'mailtron_bootstrap' 'CREATE TABLE mailtron.ledger_backup AS TABLE mailtron._sqlx_migrations' | Out-Null
    Invoke-LabSql 'mailtron_bootstrap' "UPDATE mailtron._sqlx_migrations SET checksum = decode('00','hex')" | Out-Null
    Invoke-LabMigration -ShouldFail
    Invoke-LabSql 'mailtron_bootstrap' 'UPDATE mailtron._sqlx_migrations m SET checksum=b.checksum FROM mailtron.ledger_backup b WHERE m.version=b.version; DROP TABLE mailtron.ledger_backup' | Out-Null
    Invoke-LabMigration
    Invoke-LabSql 'mailtron_bootstrap' 'INSERT INTO mailtron._sqlx_migrations (version, description, success, checksum, execution_time) SELECT 99, description, success, checksum, execution_time FROM mailtron._sqlx_migrations WHERE version=1' | Out-Null
    Invoke-LabMigration -ShouldFail
    Invoke-LabSql 'mailtron_bootstrap' 'DELETE FROM mailtron._sqlx_migrations WHERE version=99' | Out-Null
    $null = Assert-Http '/readyz' 200
    Write-Output 'PASS: missing/future schema rejected and changed/unknown migration history refused'

    Invoke-LabDocker ($composeArgs + @('stop', '-t', '10', 'postgres')) | Out-Null
    $live = Assert-Http '/livez' 200
    $down = Assert-Http '/readyz' 503
    if ($down.database -ne 'unavailable') { throw 'DB outage not reflected in readiness.' }
    & docker --context $DockerContext exec $mailId /usr/local/bin/mailtron healthcheck 2>$null
    if ($LASTEXITCODE -eq 0) { throw 'Healthcheck incorrectly succeeds with database stopped.' }
    Invoke-LabDocker ($composeArgs + @('start', '--wait', '--wait-timeout', '60', 'postgres')) | Out-Null
    $until = [DateTime]::UtcNow.AddSeconds(20)
    do {
        $response = Invoke-WebRequest ($baseUrl + '/readyz') -SkipHttpErrorCheck -TimeoutSec 5
        if ($response.StatusCode -eq 200) { break }
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $until)
    if ($response.StatusCode -ne 200) { throw 'Database recovery did not restore readiness.' }
    $value = Invoke-LabSql 'mailtron_app' "SELECT value->>'id' FROM mailtron.server_settings WHERE key='lab'"
    if ($value -ne '7') { throw 'Synthetic row was lost during restart.' }
    Write-Output 'PASS: database outage, live process, automatic recovery and persistent synthetic row'

    # A successful internal connection proves the probe itself works.
    # Public probe opens TCP only, sends no application data, and must fail.
    foreach ($containerId in @($mailId, $dbId)) {
        Invoke-LabDocker @('exec', $containerId, 'bash', '-c', 'timeout 3 bash -c "exec 3<>/dev/tcp/postgres/5432"') | Out-Null
        & docker --context $DockerContext exec $containerId bash -c 'timeout 3 bash -c "exec 3<>/dev/tcp/1.1.1.1/443"' 2>$null
        $probeExit = $LASTEXITCODE
        if ($probeExit -notin @(1, 124)) { throw "Unexpected public egress probe result: $probeExit" }
        & docker --context $DockerContext exec $containerId bash -c 'timeout 3 bash -c "exec 3<>/dev/tcp/browser-proxy/8080"' 2>$null
        $probeExit = $LASTEXITCODE
        if ($probeExit -notin @(1, 124)) { throw "Proxy unexpectedly accepts lab-origin connections: $probeExit" }
    }
    Write-Output 'PASS: app and DB cannot connect to public TCP endpoint or proxy internal listener'

    Invoke-LabDocker ($composeArgs + @('stop', '-t', '10', 'mailtron')) | Out-Null
    $exitCode = Invoke-LabDocker @('inspect', $mailId, '--format', '{{.State.ExitCode}}')
    if ($exitCode -ne '0') { throw 'Mailtron did not terminate cleanly on SIGTERM.' }
    Write-Output 'PASS: Linux SIGTERM exits cleanly'
} catch {
    if ($mailId) {
        Invoke-LabDocker @('inspect', $mailId, '--format', '{{json .NetworkSettings.Ports}}') | Write-Output
        Invoke-LabDocker ($composeArgs + @('logs', '--no-color', '--tail', '10', 'mailtron')) | Write-Output
    }
    throw
} finally {
    try {
        # Only this freshly generated project and its synthetic volumes are removed.
        if ($started -and $project -match '^mailtron-test-[a-f0-9]{12}$') {
            Invoke-LabDocker ($composeArgs + @('down', '--volumes', '--remove-orphans', '--timeout', '10')) | Out-Null
        }
    } finally {
        foreach ($name in $credentialNames) { [Environment]::SetEnvironmentVariable($name, $oldCredentials[$name], 'Process') }
        $env:MAILTRON_LAB_HTTP_PORT = $oldPort
    }
}
