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
if ($endpoint -notmatch '^(npipe|unix)://') { throw 'Test requires a local named-pipe or Unix-socket Docker context.' }
$root = Split-Path $PSScriptRoot -Parent
$project = 'mailtron-test-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$composeArgs = @('compose', '-f', (Join-Path $root 'compose.lab.yaml'), '-p', $project)
$oldPassword = $env:MAILTRON_LAB_DB_PASSWORD
$oldPort = $env:MAILTRON_LAB_HTTP_PORT
$portReservation = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$portReservation.Start()
$env:MAILTRON_LAB_HTTP_PORT = [string]$portReservation.LocalEndpoint.Port
$portReservation.Stop()
$env:MAILTRON_LAB_DB_PASSWORD = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
$baseUrl = 'http://127.0.0.1:' + $env:MAILTRON_LAB_HTTP_PORT
$started = $false

function Assert-Http([string]$Path, [int]$Expected) {
    $response = Invoke-WebRequest ($baseUrl + $Path) -SkipHttpErrorCheck -TimeoutSec 5
    if ([int]$response.StatusCode -ne $Expected) { throw "Unexpected HTTP status for $Path." }
    return $response.Content | ConvertFrom-Json
}

try {
    $definition = (Invoke-LabDocker ($composeArgs + @('config', '--format', 'json'))) -join "`n" | ConvertFrom-Json
    if (-not $definition.networks.lab.internal) { throw 'Lab network must be internal.' }
    foreach ($name in @('mailtron', 'postgres')) {
        $service = $definition.services.$name
        if ($service.PSObject.Properties['ports']) { throw "$name must not publish host ports." }
        $networks = @($service.networks.PSObject.Properties.Name)
        if ($networks.Count -ne 1 -or $networks[0] -ne 'lab') { throw "$name must only join the internal lab network." }
    }
    $proxy = $definition.services.'browser-proxy'
    if ($proxy.ports.Count -ne 1 -or $proxy.ports[0].host_ip -ne '127.0.0.1') { throw 'Proxy HTTP must bind only to loopback.' }
    if ($proxy.sysctls.'net.ipv4.ip_forward' -ne '0') { throw 'Proxy must not route lab traffic.' }
    $expectedConfig = [IO.Path]::GetFullPath((Join-Path $root 'lab/nginx.conf'))
    foreach ($entry in $definition.services.PSObject.Properties) {
        foreach ($mount in $entry.Value.volumes) {
            if ($mount.type -eq 'volume') { continue }
            $isProxyConfig = $entry.Name -eq 'browser-proxy' -and $mount.type -eq 'bind' -and
                [IO.Path]::GetFullPath($mount.source) -eq $expectedConfig -and
                $mount.target -eq '/etc/nginx/nginx.conf' -and $mount.read_only -eq $true
            if (-not $isProxyConfig) { throw 'Only the exact read-only lab proxy configuration may be host-mounted.' }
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

    $sql = "CREATE TABLE lab_persistence (id integer PRIMARY KEY); INSERT INTO lab_persistence VALUES (7);"
    Invoke-LabDocker ($composeArgs + @('exec', '-T', 'postgres', 'psql', '-U', 'mailtron', '-d', 'mailtron', '-v', 'ON_ERROR_STOP=1', '-c', $sql)) | Out-Null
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
    $value = Invoke-LabDocker ($composeArgs + @('exec', '-T', 'postgres', 'psql', '-U', 'mailtron', '-d', 'mailtron', '-Atc', 'SELECT id FROM lab_persistence'))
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
        $env:MAILTRON_LAB_DB_PASSWORD = $oldPassword
        $env:MAILTRON_LAB_HTTP_PORT = $oldPort
    }
}
