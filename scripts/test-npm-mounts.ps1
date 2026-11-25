#requires -Version 7.0
param(
    [string]$RuntimeImage = 'rmail:lab',
    [string]$TestImage = 'rmail:tls-test'
)

# Uses existing images only. Build the approved current workspace images first.
# This is a synthetic Linux mount/reload test, never a production or DB test.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$dockerContext = 'desktop-linux'
$runId = 'rmail-npm-' + [guid]::NewGuid().ToString('N')
$resourceLabel = 'io.rmail.npm-mount-test'
$sourceVolume = $runId + '-source'
$targetVolume = $runId + '-target'
$appName = $runId + '-app'
$containers = [Collections.Generic.List[string]]::new()
$volumes = [Collections.Generic.List[string]]::new()
$script:helperNumber = 0

function Invoke-TestDocker([string[]]$DockerArguments) {
    $output = & docker --context $dockerContext @DockerArguments
    if ($LASTEXITCODE -ne 0) { throw "Local NPM mount test operation failed (exit $LASTEXITCODE)." }
    return $output
}

function Read-Container([string]$Name) {
    return ((Invoke-TestDocker @('container', 'inspect', $Name)) -join "`n" | ConvertFrom-Json)[0]
}

function Assert-AppIsolation {
    $app = Read-Container $appName
    if ($app.Config.Labels.$resourceLabel -ne $runId -or $app.Image -ne $runtime.Id -or
        $app.Config.User -ne '10001:10001' -or $app.HostConfig.NetworkMode -ne 'none' -or
        -not $app.HostConfig.ReadonlyRootfs -or $app.HostConfig.Privileged -or
        'ALL' -notin $app.HostConfig.CapDrop -or ($app.HostConfig.CapAdd -and @($app.HostConfig.CapAdd).Count -ne 0) -or
        'no-new-privileges=true' -notin $app.HostConfig.SecurityOpt -or
        ($app.HostConfig.PortBindings -and @($app.HostConfig.PortBindings.PSObject.Properties).Count -ne 0) -or
        $app.Config.Healthcheck.Test[0] -ne 'NONE') {
        throw 'Application isolation differs from the required test contract.'
    }
    $mounts = @($app.Mounts | Where-Object Type -ne 'tmpfs')
    if ($mounts.Count -ne 2) { throw 'Unexpected application mount.' }
    foreach ($mount in $mounts) {
        $isSource = $mount.Type -eq 'volume' -and $mount.Name -eq $sourceVolume -and
            $mount.Destination -eq '/npm-source' -and -not $mount.RW
        $isTarget = $mount.Type -eq 'volume' -and $mount.Name -eq $targetVolume -and
            $mount.Destination -eq '/tls' -and $mount.RW
        if (-not ($isSource -or $isTarget)) { throw 'Unexpected writable source, host mount, or target.' }
    }
    return $app
}

$restricted = @(
    'run', '--rm', '--pull', 'never', '--read-only', '--user', '10001:10001',
    '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges=true', '--no-healthcheck',
    '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777'
)

function Invoke-Helper([string]$Script, [string[]]$Mounts = @(), [string]$Mode = '', [switch]$Probe) {
    $script:helperNumber++
    $helperName = $runId + '-helper-' + $script:helperNumber
    $containers.Add($helperName)
    $network = 'none'
    if ($Probe) {
        $app = Assert-AppIsolation
        if (-not $app.State.Running) { throw 'Application stopped before the loopback probe.' }
        # Shares only the app's isolated network-none namespace, never host networking.
        $network = 'container:' + $app.Id
    }
    return Invoke-TestDocker ($restricted + @(
        '--name', $helperName, '--label', "$resourceLabel=$runId", '--network', $network
    ) + $Mounts + @('--entrypoint', '/bin/sh', $test.Id, '-ec', $Script, '--', $Mode))
}

function Wait-Condition([scriptblock]$Check, [string]$Description, [int]$Seconds = 30) {
    $deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
    do {
        if (& $Check) { return }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Timed out: $Description."
}

# Fixed shell snippets only; no image metadata or host paths become shell code.
$provision = @'
set -eu
umask 077
cd /source
case "$1" in
  initial|rotate)
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=synthetic-NPM-root -set_serial 1 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -keyout root.key -out root.pem >/dev/null 2>&1
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=localhost -keyout privkey.next -out leaf.csr >/dev/null 2>&1
    printf '%s\n' 'subjectAltName=DNS:localhost' 'basicConstraints=critical,CA:FALSE' 'extendedKeyUsage=serverAuth' 'keyUsage=critical,digitalSignature' > leaf.ext
    openssl x509 -req -in leaf.csr -CA root.pem -CAkey root.key -set_serial 1 -days 2 -extfile leaf.ext -out cert.next >/dev/null 2>&1
    cat cert.next root.pem > fullchain.next
    mv privkey.next privkey.pem
    mv fullchain.next fullchain.pem
    mv cert.next cert.pem
    ;;
  key)
    openssl ec -in privkey.pem -out privkey.next >/dev/null 2>&1
    mv privkey.next privkey.pem
    ;;
  chain)
    openssl req -x509 -new -key root.key -days 2 -subj /CN=synthetic-NPM-root -set_serial 2 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out root.next >/dev/null 2>&1
    cat cert.pem root.next > fullchain.next
    mv root.next root.pem
    mv fullchain.next fullchain.pem
    ;;
  invalid)
    printf '%s\n' 'synthetic invalid private key' > privkey.next
    mv privkey.next privkey.pem
    ;;
  *) exit 90;;
esac
openssl x509 -in cert.pem -noout -sha256 -fingerprint
openssl x509 -in root.pem -noout -sha256 -fingerprint
'@

$probe = @'
set -eu
timeout --signal=TERM --kill-after=1s 5s openssl s_client -connect 127.0.0.1:8443 -servername localhost -showcerts </dev/null > /tmp/peer.txt 2>/dev/null
awk '/-----BEGIN CERTIFICATE-----/{n++} n==1{print} /-----END CERTIFICATE-----/ && n==1{exit}' /tmp/peer.txt > /tmp/leaf.pem
awk '/-----BEGIN CERTIFICATE-----/{n++} n==2{print} /-----END CERTIFICATE-----/ && n==2{exit}' /tmp/peer.txt > /tmp/issuer.pem
openssl x509 -in /tmp/leaf.pem -noout -sha256 -fingerprint
openssl x509 -in /tmp/issuer.pem -noout -sha256 -fingerprint
'@

$httpProbe = @'
set -eu
printf 'GET /livez HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' | timeout --signal=TERM --kill-after=1s 5s openssl s_client -connect 127.0.0.1:8443 -servername localhost -quiet > /tmp/response.txt 2>/dev/null
head -n 1 /tmp/response.txt | tr -d '\r'
'@

function Read-Fingerprints([string[]]$Lines) {
    $values = @($Lines | Where-Object { $_ -match '^(?i)sha256 Fingerprint=([A-F0-9]{2}:){31}[A-F0-9]{2}$' })
    if ($values.Count -ne 2) { throw 'Expected only two synthetic certificate fingerprints.' }
    return $values
}

function Test-Peer([string[]]$Expected) {
    try {
        $actual = @(Read-Fingerprints @(Invoke-Helper -Script $probe -Probe))
        return $actual[0] -eq $Expected[0] -and $actual[1] -eq $Expected[1]
    } catch { return $false }
}

try {
    $endpoint = ((Invoke-TestDocker @('context', 'inspect', $dockerContext, '--format', '{{.Endpoints.docker.Host}}')) -join "`n").Trim()
    if ($endpoint -notmatch '^npipe:////\./pipe/[^/]+$' -and $endpoint -notmatch '^unix:///[^\r\n]+$') {
        throw 'NPM tests require desktop-linux using a local named pipe or Unix socket.'
    }
    if (((Invoke-TestDocker @('info', '--format', '{{.OSType}}')) -join '').Trim() -ne 'linux') {
        throw 'NPM mount tests require the local Linux Docker engine.'
    }
    $runtime = ((Invoke-TestDocker @('image', 'inspect', $RuntimeImage)) -join "`n" | ConvertFrom-Json)[0]
    $test = ((Invoke-TestDocker @('image', 'inspect', $TestImage)) -join "`n" | ConvertFrom-Json)[0]
    foreach ($image in @($runtime, $test)) {
        if ($image.Id -notmatch '^sha256:[a-f0-9]{64}$' -or $image.Os -ne 'linux' -or
            $image.Config.User -ne '10001:10001' -or
            ($image.Config.Volumes -and @($image.Config.Volumes.PSObject.Properties).Count -ne 0)) {
            throw 'Expected a pinned non-root Linux image without declared volumes.'
        }
    }
    if ($runtime.Config.Labels.'org.opencontainers.image.title' -ne 'Rmail' -or
        $test.Config.Labels.'io.rmail.local-test' -ne 'workspace') {
        throw 'Image labels do not match the local Rmail runtime/test images.'
    }
    # No builds/pulls occur; subsequent operations use these immutable IDs exclusively.
    Write-Host "NPM mount test runtime=$($runtime.Id) helper=$($test.Id)."
    Invoke-Helper -Script 'exec openssl version' | Out-Null

    foreach ($volume in @($sourceVolume, $targetVolume)) {
        Invoke-TestDocker @('volume', 'create', '--label', "$resourceLabel=$runId", $volume) | Out-Null
        $volumes.Add($volume)
    }
    # Only this empty-volume setup uses root, with exactly CAP_CHOWN. No application runs as root.
    $setupName = $runId + '-ownership'
    $containers.Add($setupName)
    Invoke-TestDocker @(
        'run', '--rm', '--name', $setupName, '--label', "$resourceLabel=$runId", '--pull', 'never',
        '--network', 'none', '--read-only', '--user', '0:0', '--cap-drop', 'ALL', '--cap-add', 'CHOWN',
        '--security-opt', 'no-new-privileges=true', '--no-healthcheck',
        '--mount', "type=volume,src=$sourceVolume,dst=/source", '--mount', "type=volume,src=$targetVolume,dst=/target",
        '--entrypoint', '/bin/sh', $test.Id, '-ec',
        'chmod 0700 /source /target; chown 10001:10001 /source /target'
    ) | Out-Null
    $sourceMount = @('--mount', "type=volume,src=$sourceVolume,dst=/source")
    $expected = @(Read-Fingerprints @(Invoke-Helper -Script $provision -Mounts $sourceMount -Mode 'initial'))
    $containers.Add($appName)
    Invoke-TestDocker @(
        'run', '--detach', '--name', $appName, '--label', "$resourceLabel=$runId", '--pull', 'never',
        '--network', 'none', '--read-only', '--user', '10001:10001', '--cap-drop', 'ALL',
        '--security-opt', 'no-new-privileges=true', '--no-healthcheck',
        '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777',
        '--mount', "type=volume,src=$sourceVolume,dst=/npm-source,readonly", '--mount', "type=volume,src=$targetVolume,dst=/tls",
        '--env', 'DATABASE_URL=postgresql://synthetic:synthetic@127.0.0.1:1/synthetic',
        '--env', 'HTTP_BIND=127.0.0.1:8443', '--env', 'HEALTH_BIND=127.0.0.1:8081',
        '--env', 'TLS_CERT_FILE=/tls/cert.pem', '--env', 'TLS_KEY_FILE=/tls/key.pem', '--env', 'TLS_CHAIN_FILE=/tls/chain.pem',
        '--env', 'RMAIL_ALLOW_PLAINTEXT_SECRETS=true', '--env', 'NPM_CERT_SYNC_ENABLED=true', '--env', 'NPM_CERT_SOURCE_DIR=/npm-source', '--env', 'NPM_CERT_SYNC_INTERVAL=1',
        '--entrypoint', '/usr/local/bin/rmail', $runtime.Id, 'serve'
    ) | Out-Null
    $initialApp = Assert-AppIsolation
    $initialPid = $initialApp.State.Pid
    $initialStart = $initialApp.State.StartedAt
    Wait-Condition { Test-Peer $expected } 'first TLS publication'
    $status = ((Invoke-Helper -Script $httpProbe -Probe) -join '').Trim()
    if ($status -ne 'HTTP/1.1 200 OK') { throw 'Actual HTTPS /livez request did not return 200.' }

    # Key-only conversion changes PKCS8 to SEC1; compare bytes silently inside the app.
    $unchanged = @(Read-Fingerprints @(Invoke-Helper -Script $provision -Mounts $sourceMount -Mode 'key'))
    if ($unchanged[0] -ne $expected[0]) { throw 'Key-only fixture unexpectedly changed the leaf.' }
    Wait-Condition {
        & docker --context $dockerContext exec $appName /bin/sh -ec 'test "$(sha256sum /npm-source/privkey.pem | cut -d" " -f1)" = "$(sha256sum /tls/key.pem | cut -d" " -f1)"' 2>$null
        return $LASTEXITCODE -eq 0
    } 'key-only source bytes to reach the target'

    $renewed = @(Read-Fingerprints @(Invoke-Helper -Script $provision -Mounts $sourceMount -Mode 'chain'))
    if ($renewed[0] -ne $expected[0] -or $renewed[1] -eq $expected[1]) { throw 'Invalid chain-only fixture.' }
    $expected = $renewed
    Wait-Condition { Test-Peer $expected } 'chain-only rotation to reach the TLS peer'

    $rotated = @(Read-Fingerprints @(Invoke-Helper -Script $provision -Mounts $sourceMount -Mode 'rotate'))
    if ($rotated[0] -eq $expected[0]) { throw 'Full rotation did not create a new leaf.' }
    $expected = $rotated
    Wait-Condition { Test-Peer $expected } 'complete certificate rotation'
    $currentApp = Assert-AppIsolation
    if ($currentApp.State.Pid -ne $initialPid -or $currentApp.State.StartedAt -ne $initialStart) {
        throw 'Certificate rotation restarted the application.'
    }
    Invoke-TestDocker @('exec', $appName, '/bin/sh', '-ec',
        'test -L /tls/cert.pem && test -L /tls/key.pem && test -L /tls/chain.pem && test "$(stat -Lc %a /tls/key.pem)" = 600 && test "$(stat -c %a /tls/.rmail-npm)" = 700') | Out-Null

    Invoke-Helper -Script $provision -Mounts $sourceMount -Mode 'invalid' | Out-Null
    # Allow several copier intervals, then prove the last valid TLS generation remains usable.
    Start-Sleep -Seconds 3
    if (-not (Test-Peer $expected)) { throw 'Invalid source displaced the last valid certificate.' }
    # Only this labelled synthetic test container is restarted. The same volumes remain attached.
    Invoke-TestDocker @('container', 'restart', '--time', '15', $appName) | Out-Null
    Wait-Condition { Test-Peer $expected } 'restart fallback with invalid source and valid persisted generation'
    Assert-AppIsolation | Out-Null
    Write-Host 'Passed: source RO, target RW, UID10001, isolated TLS /livez, key/chain/full rotation without restart, invalid-source retention and persisted restart fallback.'
    Write-Host 'Limits: no PostgreSQL readiness, SMTP/IMAP, real NPM, power-loss durability, hostile mount swapping, or production test.'
}
finally {
    # Delete only this invocation’s known names after checking their unique ownership label.
    foreach ($name in $containers) {
        $raw = & docker --context $dockerContext container inspect $name 2>$null
        if ($LASTEXITCODE -ne 0) { continue }
        $item = (($raw -join "`n") | ConvertFrom-Json)[0]
        if ($item.Config.Labels.$resourceLabel -ne $runId) {
            Write-Warning "Refusing cleanup of container with mismatched ownership: $name"
            continue
        }
        & docker --context $dockerContext container rm --force $name | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Warning "Could not remove test container $name" }
    }
    foreach ($name in $volumes) {
        $raw = & docker --context $dockerContext volume inspect $name 2>$null
        if ($LASTEXITCODE -ne 0) { continue }
        $item = (($raw -join "`n") | ConvertFrom-Json)[0]
        if ($item.Labels.$resourceLabel -ne $runId) {
            Write-Warning "Refusing cleanup of volume with mismatched ownership: $name"
            continue
        }
        & docker --context $dockerContext volume rm $name | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Warning "Could not remove test volume $name" }
    }
}
