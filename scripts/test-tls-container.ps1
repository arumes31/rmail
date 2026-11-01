#requires -Version 7.0
param([switch]$SkipBuild, [string]$CodecRuntimeContext)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$dockerContext = 'desktop-linux'
$testImage = 'mailtron:tls-test'
$projectRoot = Split-Path $PSScriptRoot -Parent

function Invoke-TestDocker([string[]]$DockerArguments) {
    $result = & docker --context $dockerContext @DockerArguments
    if ($LASTEXITCODE -ne 0) { throw "Local TLS test operation failed (exit $LASTEXITCODE)." }
    return $result
}

# Reject remote TCP/SSH endpoints, including remote named-pipe servers. The
# explicit context prevents DOCKER_HOST from redirecting these operations.
$endpoint = ((Invoke-TestDocker @('context', 'inspect', $dockerContext, '--format', '{{.Endpoints.docker.Host}}')) -join "`n").Trim()
if ($endpoint -notmatch '^npipe:////\./pipe/[^/]+$' -and $endpoint -notmatch '^unix:///[^\r\n]+$') {
    throw 'TLS tests require the desktop-linux context with a local named pipe or Unix socket.'
}
$osType = ((Invoke-TestDocker @('info', '--format', '{{.OSType}}')) -join "`n").Trim()
if ($osType -ne 'linux') { throw 'TLS tests require the local Linux Docker engine.' }

if (-not $SkipBuild) {
    if (-not $CodecRuntimeContext) {
        throw 'Pass -CodecRuntimeContext with the explicitly reviewed local codec bundle; this runner never downloads a codec bundle automatically.'
    }
    $codecContextPath = (Resolve-Path -LiteralPath $CodecRuntimeContext -ErrorAction Stop).Path
    if (-not (Test-Path -LiteralPath (Join-Path $codecContextPath 'components.json') -PathType Leaf)) {
        throw 'Codec input context is missing its component manifest.'
    }
    # Pin this context's daemon-bound builder, overriding BUILDX_BUILDER as well.
    Invoke-TestDocker @('build', '--builder', $dockerContext, '--pull=false', '--build-context', "codec-runtime=$codecContextPath", '--target', 'test', '--tag', $testImage, '--file', (Join-Path $projectRoot 'Dockerfile'), $projectRoot)
}

# Resolve the tag once; inspection and both runs use this same immutable image.
$image = ((Invoke-TestDocker @('image', 'inspect', $testImage)) -join "`n" | ConvertFrom-Json)[0]
if ($image.Config.Labels.'io.mailtron.local-test' -ne 'workspace' -or $image.Config.User -ne '10001:10001') {
    throw 'Expected the local, non-root Mailtron workspace test image.'
}
if ($image.Config.Volumes -and @($image.Config.Volumes.PSObject.Properties).Count -ne 0) {
    throw 'Test image must not declare volumes.'
}
if ($image.Os -ne 'linux' -or $image.Architecture -ne 'amd64') {
    throw 'Workspace codec tests require a Linux AMD64 image with the verified native bundle.'
}
$runArguments = @(
    'run', '--rm', '--pull', 'never', '--network', 'none', '--read-only',
    '--user', '10001:10001', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges=true', '--no-healthcheck',
    '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=256m,mode=1777',
    '--env', 'HOME=/tmp', '--env', 'TMPDIR=/tmp'
)

# Cargo --no-run does not compile doctests. This runner covers the emitted
# workspace unit/integration executables, including CLI subprocess tests.
$artifactLines = Invoke-TestDocker ($runArguments + @('--entrypoint', '/bin/cat', $image.Id, '/build/test-artifacts.json'))
$artifacts = @($artifactLines | ForEach-Object { $_ | ConvertFrom-Json })
if (-not ($artifacts | Where-Object { $_.reason -eq 'build-finished' -and $_.success -eq $true })) {
    throw 'Test image is missing a successful Cargo build record.'
}
$testArtifacts = @($artifacts | Where-Object {
    $_.reason -eq 'compiler-artifact' -and $_.profile.test -eq $true -and $_.executable
})
if ($testArtifacts.Count -eq 0) { throw 'No compiled workspace test executables were found.' }
$commands = [Collections.Generic.List[string]]::new()
$commands.Add('set -eu')
foreach ($artifact in $testArtifacts) {
    # Only these fixed build paths may become shell words. No arbitrary metadata
    # is evaluated; package-local working directories match cargo test semantics.
    if ($artifact.executable -notmatch '^/build/target/debug/deps/[A-Za-z0-9_-]+$' -or
        $artifact.manifest_path -notmatch '^/build/crates/[A-Za-z0-9_-]+/Cargo\.toml$') {
        throw 'Unexpected test artifact path; review the runner before widening its allowlist.'
    }
    $packageDirectory = $artifact.manifest_path.Substring(0, $artifact.manifest_path.LastIndexOf('/'))
    $commands.Add("cd '$packageDirectory'")
    $commands.Add("printf '%s\n' 'Running $($artifact.executable)'")
    $commands.Add("timeout --signal=TERM --kill-after=5s 180s '$($artifact.executable)' --test-threads=1")
}

Write-Host "Running $($testArtifacts.Count) compiled Linux test executables as UID 10001, network none, image $($image.Id)."
& docker --context $dockerContext @runArguments --entrypoint /bin/sh $image.Id -ec ($commands -join "`n")
if ($LASTEXITCODE -ne 0) { throw "Compiled Linux workspace tests failed (exit $LASTEXITCODE)." }
Write-Host 'Compiled workspace unit/integration tests passed. Doctests and production interoperability are outside this run.'
