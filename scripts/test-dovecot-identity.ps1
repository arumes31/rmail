#requires -Version 7.0
param([string]$TestImage = 'mailtron:tls-test')

# Runs real IMAP login/mailbox tests against fresh isolated PostgreSQL/Dovecot.
# No image builds, downloads, published ports, production data or reusable DB.
$ErrorActionPreference = 'Stop'
$dockerContext = 'desktop-linux'
$projectRoot = Split-Path $PSScriptRoot -Parent
$runName = 'mailtron-dovecot-test-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$networkName = "$runName-net"
$databaseName = "$runName-pg"
$volumeName = "$runName-pgdata"
$testName = "$runName-tests"
$artifactName = "$runName-artifact"
$dovecotName = "$runName-dovecot"
$checkName = "$runName-check"
$ownerLabel = 'io.mailtron.dovecot-test'
$postgresImage = 'postgres:18-bookworm@sha256:bbf83594798e144bff365a9c191c5d779f181fb3135902064ab8ff11918020fc'
$dovecotImage = 'dovecot/dovecot:2.4.1-root@sha256:120d9bfc09ae639f3d0e02a269739c9e57a674eff413a6a77edc174ecbb8f2dd'
$dockerExecutable = @(Get-Command docker -CommandType Application)[0].Source
$credentialNames = @('POSTGRES_PASSWORD', 'MAILTRON_LAB_MIGRATOR_PASSWORD', 'MAILTRON_LAB_APP_PASSWORD', 'MAILTRON_LAB_DOVECOT_PASSWORD')
$urlNames = @('MAILTRON_TEST_BOOTSTRAP_URL', 'MAILTRON_TEST_MIGRATOR_URL', 'MAILTRON_TEST_APP_URL', 'MAILTRON_TEST_DOVECOT_URL')
$extraEnvironmentNames = @('MAILTRON_TEST_IMAP_ENDPOINT', 'MAILTRON_DOVECOT_DATABASE_HOST')
$oldEnvironment = @{}
$cleanupFailed = $false
$localContextVerified = $false
$testTarget = 'dovecot_identity'
$requiredTest = 'dovecot_identity_postgres_contract'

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
    if ($Name -notmatch '^mailtron-dovecot-test-[a-f0-9]{12}-(pg|tests|artifact|dovecot|check)$') { throw 'Invalid cleanup container identity.' }
    $inspection = Invoke-BoundedDocker @('container', 'inspect', $Name) -AllowFailure
    if ($inspection.ExitCode -ne 0) { return }
    $item = @($inspection.Output | ConvertFrom-Json)[0]
    if ($item.Name -ne "/$Name" -or $item.Config.Labels.$ownerLabel -ne $runName) { throw 'Cleanup container ownership mismatch.' }
    $null = Invoke-BoundedDocker @('container', 'rm', '--force', '--volumes', $Name)
}

function Assert-OwnedDatabase {
    $item = @((Invoke-BoundedDocker @('container', 'inspect', $databaseName)).Output | ConvertFrom-Json)[0]
    if ($item.Name -ne "/$databaseName" -or $item.Config.Labels.$ownerLabel -ne $runName) {
        throw 'Database lifecycle ownership mismatch.'
    }
    return $item
}

function Wait-Database {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($clock.Elapsed.TotalSeconds -lt 59) {
        $probe = Invoke-BoundedDocker @('exec', $databaseName, 'pg_isready', '-h', '127.0.0.1', '-U', 'mailtron_bootstrap', '-d', 'mailtron', '-t', '1') -TimeoutSeconds 3 -AllowFailure
        if ($probe.ExitCode -eq 0) { return }
        Start-Sleep -Milliseconds 250
    }
    throw 'Disposable PostgreSQL did not become ready within 60 seconds; logs withheld.'
}

function Assert-Iteration([switch]$AllowRecovery) {
    # The SQL iteration worker has a separate connection from passdb. Its first
    # query after PostgreSQL restart can report EX_TEMPFAIL for the old socket.
    # Allow at most that one empty EX_TEMPFAIL, then require two exact successes.
    # A timeout, partial output, wrong set or second failure is never retried.
    $attempts = if ($AllowRecovery) { 3 } else { 1 }
    $successesRequired = if ($AllowRecovery) { 2 } else { 1 }
    $successes = 0
    $temporaryFailures = 0
    $clock = [Diagnostics.Stopwatch]::StartNew()
    for ($attempt = 1; $attempt -le $attempts; $attempt++) {
        $result = Invoke-BoundedDocker @('exec', $dovecotName, 'doveadm', '-c', '/run/dovecot/lab.conf', 'user', '*') -TimeoutSeconds 5 -AllowFailure
        if ($result.ExitCode -eq 0) {
            $actual = @($result.Output -split '\r?\n' | Where-Object { $_ -ne '' } | Sort-Object -CaseSensitive)
            $expected = @('Active@ExAmPle.invalid', 'NoDomain', 'Orphan@Missing.invalid') | Sort-Object -CaseSensitive
            if ($actual.Count -ne $expected.Count -or (Compare-Object $expected $actual -CaseSensitive)) {
                throw 'Dovecot iteration differs from the exact synthetic active user set; output withheld.'
            }
            $successes++
            if ($successes -eq $successesRequired) {
                $elapsed = [int]$clock.Elapsed.TotalMilliseconds
                Write-Host "Exact iteration passed: $attempt calls, $temporaryFailures temporary failures, $successes consecutive successes, ${elapsed}ms."
                return
            }
        } elseif ($AllowRecovery -and $attempt -eq 1 -and $result.ExitCode -eq 75 -and $result.Output.Length -eq 0) {
            $temporaryFailures++
            Write-Host 'Iteration recovery: one temporary failure without user output; requiring two consecutive exact successes.'
        } else { break }
        Start-Sleep -Milliseconds 250
    }
    if ($result.ExitCode -ne 0) {
        $diagnostics = $result.Output + "`n" + $result.ErrorOutput
        $serviceLog = Invoke-BoundedDocker @('container', 'logs', '--tail', '10', $dovecotName) -AllowFailure
        $diagnostics += "`n" + $serviceLog.Output + $serviceLog.ErrorOutput
        foreach ($secret in $generated) { $diagnostics = $diagnostics.Replace($secret, '[REDACTED-TEST-PASSWORD]') }
        if ($diagnostics.Length -gt 4000) { $diagnostics = $diagnostics.Substring($diagnostics.Length - 4000) }
        Write-Output $diagnostics
        throw 'Synthetic Dovecot iteration failed; generated credentials redacted.'
    }
    throw 'Dovecot iteration did not meet its bounded recovery contract.'
}

function Invoke-Contract([string]$SelectedTest) {
    if ($SelectedTest -notin @('dovecot_identity_postgres_contract', 'dovecot_identity_database_unavailable', 'dovecot_identity_database_recovered')) {
        throw 'Unknown Dovecot contract test.'
    }
    $result = Invoke-BoundedDocker ($testArguments + @('--entrypoint', '/usr/bin/timeout', $image.Id,
        '--signal=TERM', '--kill-after=5s', '180s', $tests[0].executable,
        '--ignored', '--exact', $SelectedTest, '--test-threads=1', '--show-output')) -TimeoutSeconds 190 -AllowFailure
    if ($result.ExitCode -ne 0) {
        $diagnostics = $result.Output + "`n" + $result.ErrorOutput
        $serviceLog = Invoke-BoundedDocker @('container', 'logs', '--tail', '12', $dovecotName) -AllowFailure
        $diagnostics += "`n" + $serviceLog.Output + $serviceLog.ErrorOutput
        foreach ($name in $urlNames) {
            $secret = [Environment]::GetEnvironmentVariable($name, 'Process')
            if ($secret) { $diagnostics = $diagnostics.Replace($secret, '[REDACTED-TEST-URL]') }
        }
        foreach ($secret in $generated) { $diagnostics = $diagnostics.Replace($secret, '[REDACTED-TEST-PASSWORD]') }
        if ($diagnostics.Length -gt 16000) { $diagnostics = $diagnostics.Substring(0, 16000) + "`n[diagnostics truncated]" }
        Write-Output $diagnostics
        throw "Isolated Dovecot contract $SelectedTest failed (exit $($result.ExitCode)); test credentials redacted."
    }
    $pattern = '(?m)^test ' + [regex]::Escape($SelectedTest) + ' \.\.\. ok\r?$'
    if ($result.Output -notmatch $pattern -or $result.Output -notmatch '(?m)^test result: ok\. 1 passed; 0 failed;') {
        throw 'The selected Dovecot contract did not report exactly one successful test; output withheld.'
    }
    $timing = [regex]::Match($result.Output, '(?m)^Synthetic two-passdb outage response: [0-9]+ms\r?$')
    if ($timing.Success) { Write-Host $timing.Value.Trim() }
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
    $configPath = [IO.Path]::GetFullPath((Join-Path $projectRoot 'lab/dovecot-identity.conf'))
    $starterPath = [IO.Path]::GetFullPath((Join-Path $projectRoot 'lab/dovecot-identity-start.sh'))
    foreach ($path in @($configPath, $starterPath)) {
        $file = Get-Item -LiteralPath $path
        if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $path.Contains(',')) {
            throw 'Expected exact regular Dovecot lab source files.'
        }
    }
    $pgImage = @((Invoke-BoundedDocker @('image', 'inspect', $postgresImage)).Output | ConvertFrom-Json)[0]
    if ($pgImage.Os -ne 'linux' -or @($pgImage.Config.Volumes.PSObject.Properties.Name | Where-Object { $_ -ne '/var/lib/postgresql' }).Count -ne 0) {
        throw 'Pinned PostgreSQL image declares an unexpected platform or data volume.'
    }
    $doveImage = @((Invoke-BoundedDocker @('image', 'inspect', $dovecotImage)).Output | ConvertFrom-Json)[0]
    if ($doveImage.Id -notmatch '^sha256:[a-f0-9]{64}$' -or $doveImage.Os -ne 'linux' -or
        $doveImage.Config.User -ne 'root' -or
        @($doveImage.Config.Volumes.PSObject.Properties.Name | Where-Object { $_ -ne '/srv/mail' }).Count -ne 0) {
        throw 'Pinned Dovecot helper differs from the reviewed root/platform/volume contract.'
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
        $_.target.name -eq $testTarget -and 'test' -in $_.target.kind -and
        $_.manifest_path -eq '/build/crates/mailtron/Cargo.toml' -and $_.executable
    })
    $executablePattern = '^/build/target/debug/deps/' + [regex]::Escape($testTarget) + '-[A-Za-z0-9_-]+$'
    if ($tests.Count -ne 1 -or $tests[0].executable -notmatch $executablePattern) {
        throw 'Exactly one compiled mailtron integration executable for the selected contract is required.'
    }

    foreach ($name in ($credentialNames + $urlNames + $extraEnvironmentNames)) { $oldEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
    $generated = [Collections.Generic.HashSet[string]]::new()
    foreach ($name in $credentialNames) {
        do { $password = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24)) } while (-not $generated.Add($password))
        [Environment]::SetEnvironmentVariable($name, $password, 'Process')
    }
    [Environment]::SetEnvironmentVariable('MAILTRON_DOVECOT_DATABASE_HOST', $databaseName, 'Process')
    [Environment]::SetEnvironmentVariable('MAILTRON_TEST_IMAP_ENDPOINT', "${dovecotName}:14300", 'Process')
    # Only this disposable helper uses root, for Dovecot privilege separation.
    # All writes are bounded tmpfs; both the actual image VOLUME and the public
    # documentation's alternate mail path are explicitly covered. No host data.
    $dovecotArguments = @('--pull', 'never', '--read-only', '--user', 'root',
        '--no-healthcheck', '--security-opt', 'no-new-privileges=true', '--pids-limit', '128',
        '--label', "$ownerLabel=$runName", '--tmpfs', '/run/dovecot:rw,nosuid,nodev,noexec,size=64m,mode=0755',
        '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=32m,mode=1777',
        '--tmpfs', '/data:rw,nosuid,nodev,noexec,size=128m,mode=0755',
        '--tmpfs', '/srv/mail:rw,nosuid,nodev,noexec,size=16m',
        '--tmpfs', '/srv/vmail:rw,nosuid,nodev,noexec,size=16m',
        '--mount', "type=bind,source=$configPath,target=/lab/dovecot-identity.conf,readonly",
        '--mount', "type=bind,source=$starterPath,target=/lab/dovecot-identity-start.sh,readonly",
        '--env', 'MAILTRON_DOVECOT_DATABASE_HOST', '--env', 'MAILTRON_LAB_DOVECOT_PASSWORD',
        '--entrypoint', '/bin/sh')
    # Parsing cannot connect to any database or external endpoint.
    $null = Invoke-BoundedDocker (@('run', '--rm', '--name', $checkName, '--network', 'none') +
        $dovecotArguments + @($doveImage.Id, '/lab/dovecot-identity-start.sh', '--check'))
    $null = Invoke-BoundedDocker @('network', 'create', '--internal', '--driver', 'bridge', '--label', "$ownerLabel=$runName", $networkName)
    $network = @((Invoke-BoundedDocker @('network', 'inspect', $networkName)).Output | ConvertFrom-Json)[0]
    if (-not $network.Internal -or $network.Name -ne $networkName -or $network.Labels.$ownerLabel -ne $runName) {
        throw 'Disposable PostgreSQL network failed its isolation check.'
    }
    # Only PostgreSQL needs a named temporary volume: Docker stop/start would
    # discard tmpfs data and falsely test an empty reinitialized database.
    $null = Invoke-BoundedDocker @('volume', 'create', '--label', "$ownerLabel=$runName", $volumeName)
    $volume = @((Invoke-BoundedDocker @('volume', 'inspect', $volumeName)).Output | ConvertFrom-Json)[0]
    if ($volume.Name -ne $volumeName -or $volume.Labels.$ownerLabel -ne $runName) { throw 'Temporary database volume ownership mismatch.' }
    $pgArguments = @('run', '--detach', '--pull', 'never', '--name', $databaseName, '--label', "$ownerLabel=$runName",
        '--network', $networkName, '--read-only', '--no-healthcheck', '--security-opt', 'no-new-privileges=true',
        '--pids-limit', '128', '--shm-size', '128m',
        '--mount', "type=volume,source=$volumeName,target=/var/lib/postgresql",
        '--tmpfs', '/var/run/postgresql:rw,nosuid,nodev,size=16m,mode=1777',
        '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=32m,mode=1777',
        '--mount', "type=bind,source=$initPath,target=/docker-entrypoint-initdb.d/10-mailtron-roles.sh,readonly",
        '--env', 'POSTGRES_USER=mailtron_bootstrap', '--env', 'POSTGRES_DB=mailtron',
        '--env', 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256')
    foreach ($name in $credentialNames) { $pgArguments += @('--env', $name) }
    # A deployment may inherit a non-default isolation level. The importer must
    # establish its own concurrency contract before taking any data snapshot.
    $null = Invoke-BoundedDocker ($pgArguments + @($postgresImage, '-c', 'default_transaction_isolation=repeatable read'))
    $ready = $false
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while ($watch.Elapsed.TotalSeconds -lt 59) {
        $remaining = [Math]::Max(1, [Math]::Min(3, [Math]::Floor(60 - $watch.Elapsed.TotalSeconds)))
        $probe = Invoke-BoundedDocker @('exec', $databaseName, 'pg_isready', '-h', '127.0.0.1', '-U', 'mailtron_bootstrap', '-d', 'mailtron', '-t', '1') -TimeoutSeconds $remaining -AllowFailure
        if ($probe.ExitCode -eq 0) { $ready = $true; break }
        Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'Disposable PostgreSQL did not become ready within 60 seconds; logs withheld.' }
    $null = Invoke-BoundedDocker (@('run', '--detach', '--name', $dovecotName, '--network', $networkName) +
        $dovecotArguments + @($doveImage.Id, '/lab/dovecot-identity-start.sh'))
    $doveReady = $false
    $watch.Restart()
    while ($watch.Elapsed.TotalSeconds -lt 29) {
        $probe = Invoke-BoundedDocker @('exec', $dovecotName, '/bin/bash', '-c',
            'timeout 2 bash -c ''exec 3<>/dev/tcp/127.0.0.1/14300''') -TimeoutSeconds 3 -AllowFailure
        if ($probe.ExitCode -eq 0) { $doveReady = $true; break }
        Start-Sleep -Milliseconds 250
    }
    if (-not $doveReady) { throw 'Disposable Dovecot did not open its isolated IMAP listener within 30 seconds; logs withheld.' }
    foreach ($name in @($databaseName, $dovecotName)) {
        $running = @((Invoke-BoundedDocker @('container', 'inspect', $name)).Output | ConvertFrom-Json)[0]
        $attached = @($running.NetworkSettings.Networks.PSObject.Properties.Name)
        $volumes = @($running.Mounts | Where-Object { $_.Type -eq 'volume' })
        $validVolumes = if ($name -eq $databaseName) {
            $volumes.Count -eq 1 -and $volumes[0].Name -eq $volumeName -and $volumes[0].Destination -eq '/var/lib/postgresql'
        } else { $volumes.Count -eq 0 }
        if ($attached.Count -ne 1 -or $attached[0] -ne $networkName -or
            @($running.HostConfig.PortBindings.PSObject.Properties).Count -ne 0 -or -not $validVolumes) {
            throw 'Disposable helper violated network, host-port or owned-volume requirements.'
        }
    }
    $roles = @('mailtron_bootstrap', 'mailtron_migrator', 'mailtron_app', 'mailtron_dovecot')
    for ($index = 0; $index -lt $roles.Count; $index++) {
        $password = [Environment]::GetEnvironmentVariable($credentialNames[$index], 'Process')
        [Environment]::SetEnvironmentVariable($urlNames[$index], "postgresql://$($roles[$index]):$password@${databaseName}:5432/mailtron", 'Process')
    }
    $testArguments = $restrictedRun + @('--name', $testName, '--network', $networkName, '--workdir', '/build/crates/mailtron')
    foreach ($name in $urlNames) { $testArguments += @('--env', $name) }
    $testArguments += @('--env', 'MAILTRON_TEST_IMAP_ENDPOINT')
    Write-Host 'Running real Dovecot IMAP identity contract on an internal network, without host ports.'
    Invoke-Contract $requiredTest
    Assert-Iteration
    Write-Host 'Normal identity and exact iteration contracts passed; stopping the owned PostgreSQL container.'
    $doveBefore = @((Invoke-BoundedDocker @('container', 'inspect', $dovecotName)).Output | ConvertFrom-Json)[0]
    $dbBefore = Assert-OwnedDatabase
    if (-not $dbBefore.State.Running) { throw 'Database was not running before outage.' }
    $null = Invoke-BoundedDocker @('container', 'stop', '--time', '10', $databaseName) -TimeoutSeconds 20
    $stopped = Assert-OwnedDatabase
    if ($stopped.State.Running -or $stopped.State.Status -ne 'exited' -or $stopped.State.ExitCode -ne 0) {
        throw 'The isolated database did not stop cleanly.'
    }
    Invoke-Contract 'dovecot_identity_database_unavailable'
    Write-Host 'New IMAP login returned UNAVAILABLE while PostgreSQL was confirmed stopped; restarting the same database.'
    $null = Invoke-BoundedDocker @('container', 'start', $databaseName)
    Wait-Database
    $dbAfter = Assert-OwnedDatabase
    if ($dbAfter.Id -ne $dbBefore.Id -or $dbAfter.State.StartedAt -eq $dbBefore.State.StartedAt) {
        throw 'Expected a new PostgreSQL process in the same owned container.'
    }
    Invoke-Contract 'dovecot_identity_database_recovered'
    Assert-Iteration -AllowRecovery
    $doveAfter = @((Invoke-BoundedDocker @('container', 'inspect', $dovecotName)).Output | ConvertFrom-Json)[0]
    if (-not $doveAfter.State.Running -or $doveAfter.Id -ne $doveBefore.Id -or $doveAfter.State.StartedAt -ne $doveBefore.State.StartedAt) {
        throw 'Dovecot container restarted instead of recovering database service.'
    }
    Write-Host 'Isolated Dovecot identity, iteration, PostgreSQL stop and recovery contracts passed.'
} finally {
    if ($localContextVerified) {
        foreach ($name in @($testName, $artifactName, $checkName, $dovecotName, $databaseName)) {
            try { Remove-OwnedContainer $name } catch { $cleanupFailed = $true }
        }
        try {
            if ($volumeName -notmatch '^mailtron-dovecot-test-[a-f0-9]{12}-pgdata$') { throw 'Invalid cleanup volume identity.' }
            $inspection = Invoke-BoundedDocker @('volume', 'inspect', $volumeName) -AllowFailure
            if ($inspection.ExitCode -eq 0) {
                $volume = @($inspection.Output | ConvertFrom-Json)[0]
                if ($volume.Name -ne $volumeName -or $volume.Labels.$ownerLabel -ne $runName) { throw 'Cleanup volume ownership mismatch.' }
                $null = Invoke-BoundedDocker @('volume', 'rm', $volumeName)
            }
        } catch { $cleanupFailed = $true }
        try {
            if ($networkName -notmatch '^mailtron-dovecot-test-[a-f0-9]{12}-net$') { throw 'Invalid cleanup network identity.' }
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
