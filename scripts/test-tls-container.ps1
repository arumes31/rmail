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
$seenExecutables = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($artifact in $testArtifacts) {
    # Only these fixed build paths may become shell words. No arbitrary metadata
    # is evaluated; package-local working directories match cargo test semantics.
    if ($artifact.executable -notmatch '\A/build/target/debug/deps/[A-Za-z0-9_-]+\z' -or
        $artifact.manifest_path -notmatch '\A/build/crates/[A-Za-z0-9_-]+/Cargo\.toml\z') {
        throw 'Unexpected test artifact path; review the runner before widening its allowlist.'
    }
    if (-not $seenExecutables.Add([string]$artifact.executable)) {
        throw 'Duplicate compiled test executable; refusing to count the same artifact twice.'
    }
    $packageDirectory = $artifact.manifest_path.Substring(0, $artifact.manifest_path.LastIndexOf('/'))
    $commands.Add("cd '$packageDirectory'")
    $commands.Add("printf '%s\n' 'Running $($artifact.executable)'")
    if ($artifact.target.name -eq 'mailtron' -and $artifact.target.kind -contains 'lib') {
        # Every library test still runs once. Isolate the native Body groups
        # so their independent operation deadlines do not share one180s cap.
        $libraryGroups = [Collections.Generic.List[object]]::new()
        $libraryGroups.Add([pscustomobject]@{ Name = 'baseline'; Filter = $null; Skip = @('header_decode::body_codec::', 'mime_body::tests::', 'message_stream::body_buffer_tests::'); Exact = $false; Seconds = 180 })
        $libraryGroups.Add([pscustomobject]@{ Name = 'body-codec-small'; Filter = 'header_decode::body_codec::'; Skip = @('full_sixty_four_mib'); Exact = $false; Seconds = 180 })
        $libraryGroups.Add([pscustomobject]@{ Name = 'mime-body'; Filter = 'mime_body::tests::'; Skip = @(); Exact = $false; Seconds = 180 })
        $libraryGroups.Add([pscustomobject]@{ Name = 'body-buffer'; Filter = 'message_stream::body_buffer_tests::'; Skip = @(); Exact = $false; Seconds = 180 })
        foreach ($operation in @('decode', 'encode', 'base64')) {
            # Preserve each actual180s codec deadline and allow factory startup.
            $case = "header_decode::body_codec::native_tests::full_sixty_four_mib_$($operation)_uses_actual_whole_codec_without_header_caps"
            $libraryGroups.Add([pscustomobject]@{ Name = "body-codec-64m-$operation"; Filter = $case; Skip = @(); Exact = $true; Seconds = 190 })
        }

        # Cargo --no-run metadata proves that the harness was built, not that a
        # filter still matches. Ask this same immutable executable exactly once.
        $inventory = @(Invoke-TestDocker ($runArguments + @('--entrypoint', $artifact.executable, $image.Id, '--list', '--format', 'pretty')))
        $libraryTests = [Collections.Generic.List[string]]::new()
        $uniqueNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $summaryCount = 0
        $registeredCount = 0L
        foreach ($rawLine in $inventory) {
            $line = [string]$rawLine
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            if ($line -cmatch '\A([A-Za-z0-9_:]+): test\z') {
                $name = $Matches[1]
                if (-not $uniqueNames.Add($name)) { throw 'Duplicate library test name in the compiled inventory.' }
                $libraryTests.Add($name)
            } elseif ($line -cmatch '\A([0-9]+) tests?, ([0-9]+) benchmarks?\z') {
                $summaryCount++
                $registeredCount = [long]$Matches[1]
                if ([long]$Matches[2] -ne 0) { throw 'Benchmarks are outside this unit-test grouping contract.' }
            } else {
                throw 'Unexpected compiled library inventory output; review its format and name allowlist.'
            }
        }
        if ($summaryCount -ne 1 -or $registeredCount -le 0 -or $registeredCount -ne $libraryTests.Count) {
            throw 'Compiled library inventory must contain one positive, consistent test summary.'
        }
        $coverage = [Collections.Generic.Dictionary[string, int]]::new([StringComparer]::Ordinal)
        foreach ($name in $libraryTests) { $coverage.Add($name, 0) }
        foreach ($group in $libraryGroups) {
            foreach ($selector in @($group.Filter) + @($group.Skip)) {
                if ($null -ne $selector -and $selector -cnotmatch '\A[A-Za-z0-9_:]+\z') {
                    throw 'Unexpected library selector; shell words must remain fixed ASCII identifiers.'
                }
            }
            $matched = 0
            foreach ($name in $libraryTests) {
                $selected = $null -eq $group.Filter
                if (-not $selected) {
                    $selected = if ($group.Exact) { $name -ceq $group.Filter } else { $name.Contains($group.Filter, [StringComparison]::Ordinal) }
                }
                foreach ($skip in $group.Skip) {
                    if ($name.Contains($skip, [StringComparison]::Ordinal)) { $selected = $false }
                }
                if ($selected) { $coverage[$name]++; $matched++ }
            }
            if ($matched -le 0) { throw "Library group '$($group.Name)' matches zero registered tests." }
            if ($group.Exact -and $matched -ne 1) { throw 'An exact library test group must match precisely one registered test.' }
            Write-Host "Library group $($group.Name): $matched registered tests (ignored tests retain their normal libtest status)."
            $words = [Collections.Generic.List[string]]::new()
            $words.Add("timeout --signal=TERM --kill-after=5s $($group.Seconds)s '$($artifact.executable)'")
            if ($null -ne $group.Filter) { $words.Add("'$($group.Filter)'") }
            foreach ($skip in $group.Skip) { $words.Add("--skip '$skip'") }
            if ($group.Exact) { $words.Add('--exact') }
            $words.Add('--test-threads=1')
            $commands.Add(($words -join ' '))
        }
        foreach ($entry in $coverage.GetEnumerator()) {
            if ($entry.Value -ne 1) { throw "Registered library test '$($entry.Key)' belongs to $($entry.Value) groups; expected exactly one." }
        }
    } else {
        $commands.Add("timeout --signal=TERM --kill-after=5s 180s '$($artifact.executable)' --test-threads=1")
    }
}

Write-Host "Running $($testArtifacts.Count) compiled Linux test executables as UID 10001, network none, image $($image.Id)."
& docker --context $dockerContext @runArguments --entrypoint /bin/sh $image.Id -ec ($commands -join "`n")
if ($LASTEXITCODE -ne 0) { throw "Compiled Linux workspace tests failed (exit $LASTEXITCODE)." }
Write-Host 'Compiled workspace unit/integration tests passed. Doctests and production interoperability are outside this run.'
