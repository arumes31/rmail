#requires -Version 7.0
param(
    [string]$TestImage = 'mailtron:tls-test',
    [ValidateSet('capture', 'projection', 'projection-cli', 'webauthn', 'complete-activation', 'smtp-auth', 'smtp-grant-race', 'smtp-recipient-race')][string]$Contract = 'capture'
)

# Runs the compiled Linux contract test against a fresh, isolated PostgreSQL.
# No image builds, downloads, published ports, production data or reusable DB.
$ErrorActionPreference = 'Stop'
$dockerContext = 'desktop-linux'
$projectRoot = Split-Path $PSScriptRoot -Parent
$runName = 'mailtron-import-test-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$networkName = "$runName-net"
$databaseName = "$runName-pg"
$testName = "$runName-tests"
$artifactName = "$runName-artifact"
$ownerLabel = 'io.mailtron.import-test'
$postgresImage = 'postgres:18-bookworm@sha256:bbf83594798e144bff365a9c191c5d779f181fb3135902064ab8ff11918020fc'
$dockerExecutable = @(Get-Command docker -CommandType Application)[0].Source
$credentialNames = @('POSTGRES_PASSWORD', 'MAILTRON_LAB_MIGRATOR_PASSWORD', 'MAILTRON_LAB_APP_PASSWORD', 'MAILTRON_LAB_DOVECOT_PASSWORD')
$urlNames = @('MAILTRON_TEST_BOOTSTRAP_URL', 'MAILTRON_TEST_MIGRATOR_URL', 'MAILTRON_TEST_APP_URL', 'MAILTRON_TEST_DOVECOT_URL')
$oldEnvironment = @{}
$cleanupFailed = $false
$localContextVerified = $false
$testTarget = switch ($Contract) { 'projection' { 'identity_projection' }; 'projection-cli' { 'projection_cli' }; 'webauthn' { 'webauthn_projection' }; 'complete-activation' { 'complete_identity_activation' }; 'smtp-auth' { 'smtp_auth' }; 'smtp-grant-race' { 'mailtron' }; 'smtp-recipient-race' { 'mailtron' }; default { 'identity_import' } }
$requiredTest = switch ($Contract) { 'projection' { 'identity_projection_postgres_contract' }; 'projection-cli' { 'identity_projection_cli_postgres_contract' }; 'webauthn' { 'webauthn_projection_postgres_contract' }; 'complete-activation' { 'complete_identity_activation_postgres_contract' }; 'smtp-auth' { 'smtp_auth_postgres_contract' }; 'smtp-grant-race' { 'smtp_auth::tests::grant_post_hash_postgres_contract' }; 'smtp-recipient-race' { 'smtp_auth::recipient_race_tests::recipient_snapshot_postgres_contract' }; default { 'identity_capture_postgres_contract' } }

$testTargetKind = if ($Contract -in @('smtp-grant-race', 'smtp-recipient-race')) { 'lib' } else { 'test' }

function Invoke-BoundedDocker([string[]]$DockerArguments, [int]$TimeoutSeconds = 30, [switch]$AllowFailure) {
    $operation = if ($DockerArguments.Count -gt 0 -and $DockerArguments[0] -in @('context', 'info', 'image', 'network', 'container', 'run', 'exec')) { $DockerArguments[0] } else { 'operation' }
    $stage = 'start'
    $exitCode = $null
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $dockerExecutable
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in (@('--context', $dockerContext) + $DockerArguments)) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $start
    try {
        if (-not $process.Start()) { throw 'Local Docker process could not start.' }
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        $stage = 'wait'
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            $process.Kill($true)
            $null = $process.WaitForExit(5000)
            $stage = 'timeout'
            throw 'Local import-test Docker operation timed out; output withheld.'
        }
        $stage = 'read-output'
        $output = $stdout.GetAwaiter().GetResult()
        $errorOutput = $stderr.GetAwaiter().GetResult()
        $exitCode = $process.ExitCode
        $stage = 'exit'
        if ($exitCode -ne 0 -and -not $AllowFailure) {
            throw "Local import-test Docker operation failed (exit $exitCode); output withheld."
        }
        return [pscustomobject]@{ ExitCode = $exitCode; Output = $output; ErrorOutput = $errorOutput }
    } catch {
        # Native diagnostics or launch errors can contain supplied arguments.
        # Only a fixed operation/stage, CLR type and integer status are emitted.
        $exceptionType = $_.Exception.GetType().Name
        if ($exceptionType -notmatch '^[A-Za-z0-9_]+$') { $exceptionType = 'Exception' }
        $status = if ($null -eq $exitCode) { 'unavailable' } else { [string][int]$exitCode }
        throw "Local import-test Docker $operation failed at $stage ($exceptionType, exit $status); arguments and native diagnostics withheld."
    } finally {
        $process.Dispose()
    }
}

function Remove-OwnedContainer([string]$Name) {
    if ($Name -notmatch '^mailtron-import-test-[a-f0-9]{12}-(pg|tests|artifact)$') { throw 'Invalid cleanup container identity.' }
    $inspection = Invoke-BoundedDocker @('container', 'inspect', $Name) -AllowFailure
    if ($inspection.ExitCode -ne 0) { return }
    $item = @($inspection.Output | ConvertFrom-Json)[0]
    if ($item.Name -ne "/$Name" -or $item.Config.Labels.$ownerLabel -ne $runName) { throw 'Cleanup container ownership mismatch.' }
    $null = Invoke-BoundedDocker @('container', 'rm', '--force', '--volumes', $Name)
}

try {
    $endpoint = (Invoke-BoundedDocker @('context', 'inspect', $dockerContext, '--format', '{{.Endpoints.docker.Host}}')).Output.Trim()
    if ($endpoint -notmatch '^npipe:////\./pipe/[^/]+$' -and $endpoint -notmatch '^unix:///[^\r\n]+$') {
        throw 'Import tests require desktop-linux with a local named pipe or Unix socket.'
    }
    if ((Invoke-BoundedDocker @('info', '--format', '{{.OSType}}')).Output.Trim() -ne 'linux') {
        throw 'Import tests require the local Linux Docker engine.'
    }
    $localContextVerified = $true
    $compose = Get-Content -LiteralPath (Join-Path $projectRoot 'compose.lab.yaml') -Raw
    $references = [regex]::Matches($compose, '(?m)^\s+image:\s+(postgres:[^\s]+)\s*$')
    if ($references.Count -ne 1 -or $references[0].Groups[1].Value -ne $postgresImage) {
        throw 'Pinned PostgreSQL image differs from the reviewed lab reference.'
    }
    $initPath = [IO.Path]::GetFullPath((Join-Path $projectRoot 'lab/postgres-init.sh'))
    $initFile = Get-Item -LiteralPath $initPath
    if ($initFile.PSIsContainer -or ($initFile.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $initPath.Contains(',')) {
        throw 'Expected the exact regular lab PostgreSQL initialization script.'
    }
    $pgImage = @((Invoke-BoundedDocker @('image', 'inspect', $postgresImage)).Output | ConvertFrom-Json)[0]
    if ($pgImage.Os -ne 'linux' -or @($pgImage.Config.Volumes.PSObject.Properties.Name | Where-Object { $_ -ne '/var/lib/postgresql' }).Count -ne 0) {
        throw 'Pinned PostgreSQL image declares an unexpected platform or data volume.'
    }
    $image = @((Invoke-BoundedDocker @('image', 'inspect', $TestImage)).Output | ConvertFrom-Json)[0]
    if ($image.Id -notmatch '^sha256:[a-f0-9]{64}$' -or $image.Os -ne 'linux' -or
        $image.Config.User -ne '10001:10001' -or $image.Config.Labels.'io.mailtron.local-test' -ne 'workspace' -or
        ($image.Config.Volumes -and @($image.Config.Volumes.PSObject.Properties).Count -ne 0)) {
        throw 'Expected the immutable, non-root Mailtron workspace test image without volumes.'
    }
    $restrictedRun = @('run', '--rm', '--pull', 'never', '--read-only', '--user', '10001:10001',
        '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges=true', '--no-healthcheck',
        '--pids-limit', '128', '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=256m,mode=1777',
        '--env', 'HOME=/tmp', '--env', 'TMPDIR=/tmp', '--label', "$ownerLabel=$runName")
    $artifactOutput = Invoke-BoundedDocker ($restrictedRun + @('--name', $artifactName, '--network', 'none', '--entrypoint', '/bin/cat', $image.Id, '/build/test-artifacts.json'))
    $artifacts = @($artifactOutput.Output -split "`n" | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
    if (-not ($artifacts | Where-Object { $_.reason -eq 'build-finished' -and $_.success -eq $true })) {
        throw 'Test image lacks a successful Cargo build record.'
    }
    $tests = @($artifacts | Where-Object {
        $_.reason -eq 'compiler-artifact' -and $_.profile.test -eq $true -and
        $_.target.name -eq $testTarget -and $testTargetKind -in $_.target.kind -and
        $_.manifest_path -eq '/build/crates/mailtron/Cargo.toml' -and $_.executable
    })
    $executablePattern = '^/build/target/debug/deps/' + [regex]::Escape($testTarget) + '-[A-Za-z0-9_-]+$'
    if ($tests.Count -ne 1 -or $tests[0].executable -notmatch $executablePattern) {
        throw 'Exactly one compiled mailtron executable of the selected target kind and contract is required.'
    }

    foreach ($name in ($credentialNames + $urlNames)) { $oldEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
    $generated = [Collections.Generic.HashSet[string]]::new()
    foreach ($name in $credentialNames) {
        do { $password = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24)) } while (-not $generated.Add($password))
        [Environment]::SetEnvironmentVariable($name, $password, 'Process')
    }
    $null = Invoke-BoundedDocker @('network', 'create', '--internal', '--driver', 'bridge', '--label', "$ownerLabel=$runName", $networkName)
    $network = @((Invoke-BoundedDocker @('network', 'inspect', $networkName)).Output | ConvertFrom-Json)[0]
    if (-not $network.Internal -or $network.Name -ne $networkName -or $network.Labels.$ownerLabel -ne $runName) {
        throw 'Disposable PostgreSQL network failed its isolation check.'
    }
    $pgArguments = @('run', '--detach', '--pull', 'never', '--name', $databaseName, '--label', "$ownerLabel=$runName",
        '--network', $networkName, '--read-only', '--no-healthcheck', '--security-opt', 'no-new-privileges=true',
        '--pids-limit', '128', '--shm-size', '128m',
        '--tmpfs', '/var/lib/postgresql:rw,nosuid,nodev,size=512m',
        '--tmpfs', '/var/run/postgresql:rw,nosuid,nodev,size=16m,mode=1777',
        '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=32m,mode=1777',
        '--mount', "type=bind,source=$initPath,target=/docker-entrypoint-initdb.d/10-mailtron-roles.sh,readonly",
        '--env', 'POSTGRES_USER=mailtron_bootstrap', '--env', 'POSTGRES_DB=mailtron',
        '--env', 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256')
    foreach ($name in $credentialNames) { $pgArguments += @('--env', $name) }
    # A deployment may inherit a non-default isolation level. The importer must
    # establish its own concurrency contract before taking any data snapshot.
    $defaultIsolation = if ($Contract -eq 'smtp-recipient-race') { 'read committed' } else { 'repeatable read' }
    $null = Invoke-BoundedDocker ($pgArguments + @($postgresImage, '-c', "default_transaction_isolation=$defaultIsolation"))
    $ready = $false
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while ($watch.Elapsed.TotalSeconds -lt 59) {
        $remaining = [Math]::Max(1, [Math]::Min(3, [Math]::Floor(60 - $watch.Elapsed.TotalSeconds)))
        $probe = Invoke-BoundedDocker @('exec', $databaseName, 'pg_isready', '-h', '127.0.0.1', '-U', 'mailtron_bootstrap', '-d', 'mailtron', '-t', '1') -TimeoutSeconds $remaining -AllowFailure
        if ($probe.ExitCode -eq 0) { $ready = $true; break }
        Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'Disposable PostgreSQL did not become ready within 60 seconds; logs withheld.' }
    $roles = @('mailtron_bootstrap', 'mailtron_migrator', 'mailtron_app', 'mailtron_dovecot')
    for ($index = 0; $index -lt $roles.Count; $index++) {
        $password = [Environment]::GetEnvironmentVariable($credentialNames[$index], 'Process')
        [Environment]::SetEnvironmentVariable($urlNames[$index], "postgresql://$($roles[$index]):$password@${databaseName}:5432/mailtron", 'Process')
    }
    $testArguments = $restrictedRun + @('--name', $testName, '--network', $networkName, '--workdir', '/build/crates/mailtron')
    foreach ($name in $urlNames) { $testArguments += @('--env', $name) }
    Write-Host "Running isolated Linux PostgreSQL identity $Contract contract on an internal network, without host ports."
    $result = Invoke-BoundedDocker ($testArguments + @('--entrypoint', '/usr/bin/timeout', $image.Id,
        '--signal=TERM', '--kill-after=5s', '180s', $tests[0].executable,
        '--ignored', '--exact', $requiredTest, '--test-threads=1')) -TimeoutSeconds 190 -AllowFailure
    if ($result.ExitCode -ne 0) {
        # Only the selected synthetic test may emit diagnostics. Never print
        # Docker inspection, server logs or complete process environments.
        $diagnostics = $result.Output + "`n" + $result.ErrorOutput
        foreach ($name in $urlNames) {
            $secret = [Environment]::GetEnvironmentVariable($name, 'Process')
            if ($secret) { $diagnostics = $diagnostics.Replace($secret, '[REDACTED-TEST-URL]') }
        }
        foreach ($secret in $generated) { $diagnostics = $diagnostics.Replace($secret, '[REDACTED-TEST-PASSWORD]') }
        if ($diagnostics.Length -gt 16000) { $diagnostics = $diagnostics.Substring(0, 16000) + "`n[diagnostics truncated]" }
        Write-Output $diagnostics
        throw "Isolated PostgreSQL identity contract failed (exit $($result.ExitCode)); test credentials redacted."
    }
    $successPattern = '(?m)^test ' + [regex]::Escape($requiredTest) + ' \.\.\. ok\r?$'
    if ($result.Output -notmatch $successPattern -or
        $result.Output -notmatch '(?m)^test result: ok\. [1-9][0-9]* passed; 0 failed;') {
        throw 'The required PostgreSQL contract test did not report a successful execution; output withheld.'
    }
    Write-Host "Isolated PostgreSQL identity $Contract contract passed."
} finally {
    if ($localContextVerified) {
        foreach ($name in @($testName, $artifactName, $databaseName)) {
            try { Remove-OwnedContainer $name } catch { $cleanupFailed = $true }
        }
        try {
            if ($networkName -notmatch '^mailtron-import-test-[a-f0-9]{12}-net$') { throw 'Invalid cleanup network identity.' }
            $inspection = Invoke-BoundedDocker @('network', 'inspect', $networkName) -AllowFailure
            if ($inspection.ExitCode -eq 0) {
                $network = @($inspection.Output | ConvertFrom-Json)[0]
                if ($network.Name -ne $networkName -or $network.Labels.$ownerLabel -ne $runName) { throw 'Cleanup network ownership mismatch.' }
                $null = Invoke-BoundedDocker @('network', 'rm', $networkName)
            }
        } catch { $cleanupFailed = $true }
    }
    foreach ($name in $oldEnvironment.Keys) { [Environment]::SetEnvironmentVariable($name, $oldEnvironment[$name], 'Process') }
    $password = $null
    if ($cleanupFailed) { throw 'Import-test cleanup could not verify/remove all owned temporary Docker resources; environment restored.' }
}
