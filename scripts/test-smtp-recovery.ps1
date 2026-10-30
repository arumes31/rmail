#requires -Version 7.0
param(
    [string]$TestImage = 'mailtron:smtp-recovery-test'
)

# Runs the compiled Linux contract test against a fresh, isolated PostgreSQL.
# No image builds, downloads, published ports, production data or reusable DB.
$ErrorActionPreference = 'Stop'
$dockerContext = 'desktop-linux'
$projectRoot = Split-Path $PSScriptRoot -Parent
$runName = 'mailtron-smtp-test-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$networkName = "$runName-net"
$databaseName = "$runName-pg"
$volumeName = "$runName-pgdata"
$testStarted = $false
$testName = "$runName-tests"
$artifactName = "$runName-artifact"
$ownerLabel = 'io.mailtron.smtp-test'
$postgresImage = 'postgres:18-bookworm@sha256:bbf83594798e144bff365a9c191c5d779f181fb3135902064ab8ff11918020fc'
$dockerExecutable = @(Get-Command docker -CommandType Application)[0].Source
$credentialNames = @('POSTGRES_PASSWORD', 'MAILTRON_LAB_MIGRATOR_PASSWORD', 'MAILTRON_LAB_APP_PASSWORD', 'MAILTRON_LAB_DOVECOT_PASSWORD')
$urlNames = @('MAILTRON_TEST_BOOTSTRAP_URL', 'MAILTRON_TEST_MIGRATOR_URL', 'MAILTRON_TEST_APP_URL', 'MAILTRON_TEST_DOVECOT_URL')
$oldEnvironment = @{}
$cleanupFailed = $false
$localContextVerified = $false
$testTarget = 'smtp_auth'
$requiredTest = 'smtp_auth_postgres_contract'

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
    if ($Name -notmatch '^mailtron-smtp-test-[a-f0-9]{12}-(pg|tests|artifact)$') { throw 'Invalid cleanup container identity.' }
    $inspection = Invoke-BoundedDocker @('container', 'inspect', $Name) -AllowFailure
    if ($inspection.ExitCode -ne 0) { return }
    $item = @($inspection.Output | ConvertFrom-Json)[0]
    if ($item.Name -ne "/$Name" -or $item.Config.Labels.$ownerLabel -ne $runName) { throw 'Cleanup container ownership mismatch.' }
    $null = Invoke-BoundedDocker @('container', 'rm', '--force', '--volumes', $Name)
}

function Assert-Owned([string]$Name) {
    if ($Name -notin @($databaseName, $testName)) { throw 'Unknown lifecycle container.' }
    $item = @((Invoke-BoundedDocker @('container', 'inspect', $Name) -TimeoutSeconds 3).Output | ConvertFrom-Json)[0]
    if ($item.Name -ne "/$Name" -or $item.Config.Labels.$ownerLabel -ne $runName) { throw 'Lifecycle ownership mismatch.' }
    return $item
}
function Wait-Marker([string]$Marker, [int]$Seconds) {
    if ($Marker -notin @('ready', 'outage-ok', 'complete')) { throw 'Unknown read marker.' }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($clock.Elapsed.TotalSeconds -lt $Seconds) {
        $item = Assert-Owned $testName
        if (-not $item.State.Running) { throw 'SMTP test exited before coordination marker.' }
        $probe = Invoke-BoundedDocker @('exec', $testName, '/bin/cat', "/tmp/mailtron-smtp-recovery/$Marker") -TimeoutSeconds 3 -AllowFailure
        if ($probe.ExitCode -eq 0) {
            if ($probe.Output -cne "$Marker`n") { throw 'Invalid coordination marker.' }
            return
        }
        Start-Sleep -Milliseconds 100
    }
    throw 'SMTP coordination deadline expired.'
}
function Write-Marker([string]$Marker) {
    $command = switch ($Marker) {
        'stopped' { "printf 'stopped\n' > /tmp/mailtron-smtp-recovery/stopped.tmp && mv /tmp/mailtron-smtp-recovery/stopped.tmp /tmp/mailtron-smtp-recovery/stopped" }
        'recovered' { "printf 'recovered\n' > /tmp/mailtron-smtp-recovery/recovered.tmp && mv /tmp/mailtron-smtp-recovery/recovered.tmp /tmp/mailtron-smtp-recovery/recovered" }
        'acknowledged' { "printf 'acknowledged\n' > /tmp/mailtron-smtp-recovery/acknowledged.tmp && mv /tmp/mailtron-smtp-recovery/acknowledged.tmp /tmp/mailtron-smtp-recovery/acknowledged" }
        default { throw 'Unknown write marker.' }
    }
    $item = Assert-Owned $testName
    if (-not $item.State.Running) { throw 'Test stopped before marker delivery.' }
    $null = Invoke-BoundedDocker @('exec', $testName, '/bin/sh', '-ec', $command) -TimeoutSeconds 3
}
function Wait-Database {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($clock.Elapsed.TotalSeconds -lt 59) {
        $probe = Invoke-BoundedDocker @('exec', $databaseName, 'pg_isready', '-h', '127.0.0.1', '-U', 'mailtron_bootstrap', '-d', 'mailtron', '-t', '1') -TimeoutSeconds 3 -AllowFailure
        if ($probe.ExitCode -eq 0) { return }
        Start-Sleep -Milliseconds 100
    }
    throw 'Database recovery readiness deadline expired.'
}
function Read-TestLogs {
    $null = Assert-Owned $testName
    $result = Invoke-BoundedDocker @('container', 'logs', '--tail', '120', $testName) -TimeoutSeconds 5 -AllowFailure
    $diagnostics = $result.Output + "`n" + $result.ErrorOutput
    foreach ($name in $urlNames) {
        $secret = [Environment]::GetEnvironmentVariable($name, 'Process')
        if ($secret) { $diagnostics = $diagnostics.Replace($secret, '[REDACTED-TEST-URL]') }
    }
    foreach ($secret in $generated) { $diagnostics = $diagnostics.Replace($secret, '[REDACTED-TEST-PASSWORD]') }
    if ($diagnostics.Length -gt 16000) { $diagnostics = $diagnostics.Substring(0,16000) }
    return $diagnostics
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
    $restrictedRun = @('run', '--pull', 'never', '--read-only', '--user', '10001:10001',
        '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges=true', '--no-healthcheck',
        '--pids-limit', '128', '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=256m,mode=1777',
        '--env', 'HOME=/tmp', '--env', 'TMPDIR=/tmp', '--label', "$ownerLabel=$runName")
    $artifactOutput = Invoke-BoundedDocker ($restrictedRun + @('--rm', '--name', $artifactName, '--network', 'none', '--entrypoint', '/bin/cat', $image.Id, '/build/test-artifacts.json'))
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
    $null = Invoke-BoundedDocker @('volume', 'create', '--label', "$ownerLabel=$runName", $volumeName)
    $volume = @((Invoke-BoundedDocker @('volume', 'inspect', $volumeName)).Output | ConvertFrom-Json)[0]
    if ($volume.Name -ne $volumeName -or $volume.Labels.$ownerLabel -ne $runName) { throw 'Volume ownership mismatch.' }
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
    $roles = @('mailtron_bootstrap', 'mailtron_migrator', 'mailtron_app', 'mailtron_dovecot')
    for ($index = 0; $index -lt $roles.Count; $index++) {
        $password = [Environment]::GetEnvironmentVariable($credentialNames[$index], 'Process')
        [Environment]::SetEnvironmentVariable($urlNames[$index], "postgresql://$($roles[$index]):$password@${databaseName}:5432/mailtron", 'Process')
    }
    $testArguments = $restrictedRun + @('--name', $testName, '--network', $networkName, '--workdir', '/build/crates/mailtron')
    foreach ($name in $urlNames) { $testArguments += @('--env', $name) }
    $testArguments += @('--detach', '--env', 'MAILTRON_TEST_SMTP_RECOVERY=1')
    $null = Invoke-BoundedDocker ($testArguments + @('--entrypoint', '/usr/bin/timeout', $image.Id,
        '--signal=TERM', '--kill-after=5s', '300s', $tests[0].executable,
        '--ignored', '--exact', $requiredTest, '--test-threads=1'))
    $testStarted = $true
    $testBefore = Assert-Owned $testName
    foreach ($name in @($testName, $databaseName)) {
        $item = Assert-Owned $name
        $attached = @($item.NetworkSettings.Networks.PSObject.Properties.Name)
        $volumes = @($item.Mounts | Where-Object { $_.Type -eq 'volume' })
        $validVolumes = if ($name -eq $databaseName) {
            $volumes.Count -eq 1 -and $volumes[0].Name -eq $volumeName -and $volumes[0].Destination -eq '/var/lib/postgresql'
        } else { $volumes.Count -eq 0 }
        if ($attached.Count -ne 1 -or $attached[0] -ne $networkName -or
            @($item.HostConfig.PortBindings.PSObject.Properties).Count -ne 0 -or -not $validVolumes) {
            throw 'Unexpected test network, port or volume.'
        }
    }
    Wait-Marker 'ready' 90
    $dbBefore = Assert-Owned $databaseName
    if (-not $dbBefore.State.Running) { throw 'Database not running before outage.' }
    $null = Invoke-BoundedDocker @('container', 'stop', '--time', '10', $databaseName) -TimeoutSeconds 20
    $stopped = Assert-Owned $databaseName
    if ($stopped.Id -ne $dbBefore.Id -or $stopped.State.Running -or $stopped.State.Status -ne 'exited' -or $stopped.State.ExitCode -ne 0) {
        throw 'Database stop not confirmed.'
    }
    Write-Marker 'stopped'
    Wait-Marker 'outage-ok' 60
    Write-Host 'SMTP outage responses verified while the owned PostgreSQL container was stopped.'
    $null = Invoke-BoundedDocker @('container', 'start', $databaseName)
    Wait-Database
    $dbAfter = Assert-Owned $databaseName
    if ($dbAfter.Id -ne $dbBefore.Id -or $dbAfter.State.StartedAt -eq $dbBefore.State.StartedAt) { throw 'Database restart identity mismatch.' }
    Write-Marker 'recovered'
    Wait-Marker 'complete' 90
    Write-Marker 'acknowledged'
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        $testAfter = Assert-Owned $testName
        if (-not $testAfter.State.Running) { break }
        if ($clock.Elapsed.TotalSeconds -ge 120) { throw 'SMTP test did not finish.' }
        Start-Sleep -Milliseconds 200
    } while ($true)
    if ($testAfter.Id -ne $testBefore.Id -or $testAfter.State.StartedAt -ne $testBefore.State.StartedAt -or
        $testAfter.State.Status -ne 'exited' -or $testAfter.State.ExitCode -ne 0) { throw 'SMTP test failed or restarted.' }
    $logs = Read-TestLogs
    $successPattern = '(?m)^test ' + [regex]::Escape($requiredTest) + ' \.\.\. ok\r?$'
    if ($logs -notmatch $successPattern -or $logs -notmatch '(?m)^test result: ok\. 1 passed; 0 failed;') {
        throw 'Required SMTP contract did not report success.'
    }
    Write-Host 'Actual SMTP PostgreSQL stop/recovery contract passed; no mail was accepted.'
} catch {
    if ($testStarted) { try { Write-Output (Read-TestLogs) } catch { Write-Output 'Test diagnostics unavailable.' } }
    throw

} finally {
    if ($localContextVerified) {
        foreach ($name in @($testName, $artifactName, $databaseName)) {
            try { Remove-OwnedContainer $name } catch { $cleanupFailed = $true }
        }
        try {
            if ($volumeName -notmatch '^mailtron-smtp-test-[a-f0-9]{12}-pgdata$') { throw 'Invalid cleanup volume identity.' }
            $inspection = Invoke-BoundedDocker @('volume', 'inspect', $volumeName) -AllowFailure
            if ($inspection.ExitCode -eq 0) {
                $volume = @($inspection.Output | ConvertFrom-Json)[0]
                if ($volume.Name -ne $volumeName -or $volume.Labels.$ownerLabel -ne $runName) { throw 'Cleanup volume ownership mismatch.' }
                $null = Invoke-BoundedDocker @('volume', 'rm', $volumeName)
            }
        } catch { $cleanupFailed = $true }
        try {
            if ($networkName -notmatch '^mailtron-smtp-test-[a-f0-9]{12}-net$') { throw 'Invalid cleanup network identity.' }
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
