#!/usr/bin/env pwsh
# 1Key check script:
# verify the minimum stable Go toolchain, then build, vet and test the module
# offline with CGO disabled and -trimpath, then cross-build all packages,
# build the cmd/1key binary, run go vet, and compile test binaries (go test -c)
# for the required GOOS/GOARCH compile-only matrix. Cross-platform checks only
# compile code; they do NOT run tests on other operating systems.
# Never downloads a toolchain.
$ErrorActionPreference = 'Stop'

$minGoVersion = [version]'1.27.5'
# Required compile-only GOOS/GOARCH matrix (must match scripts/check.sh and
# internal/archtest/cross_platform_check_test.go).
$crossTargets = @('windows/amd64', 'linux/amd64', 'linux/arm64', 'darwin/amd64', 'darwin/arm64')

function ConvertTo-QuotedProcessArgument {
    param([string]$Argument)
    if ($null -eq $Argument -or $Argument -eq '') { return '""' }
    if ($Argument -notmatch '[\s"]') { return $Argument }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $backslashes = 0
    foreach ($ch in $Argument.ToCharArray()) {
        if ($ch -eq '\') {
            $backslashes++
            continue
        }
        if ($ch -eq '"') {
            if ($backslashes -gt 0) { [void]$sb.Append('\', 2 * $backslashes); $backslashes = 0 }
            [void]$sb.Append('\"')
            continue
        }
        if ($backslashes -gt 0) { [void]$sb.Append('\', $backslashes); $backslashes = 0 }
        [void]$sb.Append($ch)
    }
    if ($backslashes -gt 0) { [void]$sb.Append('\', 2 * $backslashes) }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Invoke-CheckGo {
    param(
        [string]$GoExe,
        [string[]]$GoArguments,
        [hashtable]$EnvironmentOverrides,
        [int]$TimeoutSeconds
    )
    $result = [pscustomobject]@{
        ExitCode       = 1
        StandardOutput = ''
        StandardError  = ''
        TimedOut       = $false
    }
    $process = $null
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $GoExe
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        if ($psi.PSObject.Properties['ArgumentList']) {
            foreach ($arg in $GoArguments) { [void]$psi.ArgumentList.Add($arg) }
        }
        else {
            $quoted = @()
            foreach ($arg in $GoArguments) { $quoted += (ConvertTo-QuotedProcessArgument -Argument $arg) }
            $psi.Arguments = ($quoted -join ' ')
        }
        foreach ($key in $EnvironmentOverrides.Keys) {
            $psi.EnvironmentVariables[$key] = [string]$EnvironmentOverrides[$key]
        }

        $process = New-Object System.Diagnostics.Process
        $process.StartInfo = $psi
        if (-not $process.Start()) {
            $result.StandardError = "failed to start process: $GoExe"
            return $result
        }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $timeoutMs = $TimeoutSeconds * 1000
        if (-not $process.WaitForExit($timeoutMs)) {
            $result.TimedOut = $true
            try { $process.Kill() } catch { }
            try { [void]$process.WaitForExit(5000) } catch { }
            if ($stdoutTask.Wait(2000)) { $result.StandardOutput = $stdoutTask.Result }
            if ($stderrTask.Wait(2000)) { $result.StandardError = $stderrTask.Result }
            $result.ExitCode = 124
            return $result
        }
        $process.WaitForExit()
        $result.StandardOutput = $stdoutTask.Result
        $result.StandardError = $stderrTask.Result
        $result.ExitCode = $process.ExitCode
        return $result
    }
    catch {
        $result.StandardError = "failed to run ${GoExe}: $($_.Exception.Message)"
        $result.ExitCode = 1
        return $result
    }
    finally {
        if ($null -ne $process) { $process.Dispose() }
    }
}

function Write-CheckGoOutput {
    param($Result)
    if ($Result.StandardOutput) { [Console]::Out.Write($Result.StandardOutput) }
    if ($Result.StandardError) { [Console]::Error.Write($Result.StandardError) }
}

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    $env:CGO_ENABLED = '0'
    $env:GOTOOLCHAIN = 'local'
    $env:GOPROXY = 'off'

    Write-Host "== go version =="
    $goVersionOutput = & go version 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Host ($goVersionOutput | Out-String).Trim()
        Write-Host "FAILED: Go $minGoVersion+ stable release is required, but 'go version' could not be run"
        exit 1
    }
    $goVersionText = ($goVersionOutput | Out-String).Trim()
    Write-Host $goVersionText
    if ($goVersionText -notmatch '\bgo(\d+)\.(\d+)\.(\d+)(\S*)') {
        Write-Host "FAILED: Go $minGoVersion+ stable release is required (could not parse 'go version' output: $goVersionText)"
        exit 1
    }
    $foundVersionText = "go$($Matches[1]).$($Matches[2]).$($Matches[3])$($Matches[4])"
    $foundVersionSuffix = $Matches[4]
    if ($foundVersionSuffix -ne '') {
        Write-Host "FAILED: Go $minGoVersion+ stable release is required (found $foundVersionText); pre-release toolchains are not accepted; install Go $minGoVersion or newer and keep GOTOOLCHAIN=local"
        exit 1
    }
    $foundGoVersion = [version]::new([int]$Matches[1], [int]$Matches[2], [int]$Matches[3])
    if ($foundGoVersion -lt $minGoVersion) {
        Write-Host "FAILED: Go $minGoVersion+ stable release is required (found $foundVersionText); pre-release toolchains are not accepted; install Go $minGoVersion or newer and keep GOTOOLCHAIN=local"
        exit 1
    }

    $crossTimeoutSeconds = 300
    if ($env:CROSS_CHECK_TIMEOUT_SECONDS) {
        $parsedTimeout = 0
        if (-not [int]::TryParse($env:CROSS_CHECK_TIMEOUT_SECONDS, [ref]$parsedTimeout) -or $parsedTimeout -le 0) {
            Write-Host "FAILED: CROSS_CHECK_TIMEOUT_SECONDS must be a positive integer (got '$($env:CROSS_CHECK_TIMEOUT_SECONDS)')"
            exit 1
        }
        $crossTimeoutSeconds = $parsedTimeout
    }

    $steps = @(
        @{ Name = 'build'; Args = @('build', '-trimpath', './...') },
        @{ Name = 'vet'; Args = @('vet', './...') },
        @{ Name = 'test'; Args = @('test', '-trimpath', './...') }
    )

    foreach ($step in $steps) {
        Write-Host ("== go " + ($step.Args -join ' ') + " ==")
        & go @($step.Args)
        if ($LASTEXITCODE -ne 0) {
            Write-Host ("FAILED: go " + $step.Name + " (exit " + $LASTEXITCODE + ")")
            exit $LASTEXITCODE
        }
    }

    $goExecutable = (Get-Command go -ErrorAction Stop).Source
    Write-Host ("== cross-platform compile matrix: " + ($crossTargets -join ' ') + " ==")
    $crossTempRoot = [System.IO.Path]::GetTempPath()
    $crossWorkDir = Join-Path $crossTempRoot ("1api-crosscheck-" + [System.Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $crossWorkDir -ErrorAction Stop | Out-Null

    $crossTargetCount = 0
    $crossBinaryCount = 0
    $crossTestBinaryCount = 0
    try {
        foreach ($target in $crossTargets) {
            $targetParts = $target.Split('/')
            $goos = $targetParts[0]
            $goarch = $targetParts[1]
            $envOverrides = @{
                GOOS        = $goos
                GOARCH      = $goarch
                CGO_ENABLED = '0'
                GOTOOLCHAIN = 'local'
                GOPROXY     = 'off'
                GOFLAGS     = ''
                GOWORK      = 'off'
            }
            $targetDir = Join-Path $crossWorkDir ($goos + '-' + $goarch)
            New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
            $crossTargetCount++

            Write-Host "== cross $target : go build -trimpath ./... =="
            $res = Invoke-CheckGo -GoExe $goExecutable -GoArguments @('build', '-trimpath', './...') -EnvironmentOverrides $envOverrides -TimeoutSeconds $crossTimeoutSeconds
            Write-CheckGoOutput $res
            if ($res.ExitCode -ne 0) {
                if ($res.TimedOut) { Write-Host "FAILED: cross build for $target timed out after ${crossTimeoutSeconds}s (exit $($res.ExitCode))" }
                else { Write-Host "FAILED: cross build for $target (exit $($res.ExitCode))" }
                exit $res.ExitCode
            }

            $binName = '1key'
            if ($goos -eq 'windows') { $binName = '1key.exe' }
            $binOut = Join-Path $targetDir $binName
            Write-Host "== cross $target : go build -trimpath -o <tmp> ./cmd/1key =="
            $res = Invoke-CheckGo -GoExe $goExecutable -GoArguments @('build', '-trimpath', '-o', $binOut, './cmd/1key') -EnvironmentOverrides $envOverrides -TimeoutSeconds $crossTimeoutSeconds
            Write-CheckGoOutput $res
            if ($res.ExitCode -ne 0) {
                if ($res.TimedOut) { Write-Host "FAILED: cross binary build for $target timed out after ${crossTimeoutSeconds}s (exit $($res.ExitCode))" }
                else { Write-Host "FAILED: cross binary build for $target (exit $($res.ExitCode))" }
                exit $res.ExitCode
            }
            $binItem = Get-Item -LiteralPath $binOut -ErrorAction SilentlyContinue
            if ($null -eq $binItem -or $binItem.Length -le 0) {
                Write-Host "FAILED: cross binary build for $target produced no non-empty artifact"
                exit 1
            }
            $crossBinaryCount++

            Write-Host "== cross $target : go vet ./... =="
            $res = Invoke-CheckGo -GoExe $goExecutable -GoArguments @('vet', './...') -EnvironmentOverrides $envOverrides -TimeoutSeconds $crossTimeoutSeconds
            Write-CheckGoOutput $res
            if ($res.ExitCode -ne 0) {
                if ($res.TimedOut) { Write-Host "FAILED: cross vet for $target timed out after ${crossTimeoutSeconds}s (exit $($res.ExitCode))" }
                else { Write-Host "FAILED: cross vet for $target (exit $($res.ExitCode))" }
                exit $res.ExitCode
            }

            Write-Host "== cross $target : go list packages with tests =="
            $res = Invoke-CheckGo -GoExe $goExecutable -GoArguments @('list', '-f', '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}', './...') -EnvironmentOverrides $envOverrides -TimeoutSeconds $crossTimeoutSeconds
            Write-CheckGoOutput $res
            if ($res.ExitCode -ne 0) {
                if ($res.TimedOut) { Write-Host "FAILED: cross test-package discovery for $target timed out after ${crossTimeoutSeconds}s (exit $($res.ExitCode))" }
                else { Write-Host "FAILED: cross test-package discovery for $target (exit $($res.ExitCode))" }
                exit $res.ExitCode
            }
            $packages = @()
            foreach ($line in ($res.StandardOutput -split "`r?`n")) {
                $trimmed = $line.Trim()
                if ($trimmed -ne '') { $packages += $trimmed }
            }
            if ($packages.Count -eq 0) {
                Write-Host "FAILED: cross test compile for $target found no packages with test files (vacuous check)"
                exit 1
            }
            $targetTestCount = 0
            foreach ($pkg in $packages) {
                $safePkg = ($pkg -replace '[^A-Za-z0-9_]', '_')
                $testOut = Join-Path $targetDir ($safePkg + '.test')
                Write-Host "== cross $target : go test -c -o <tmp> $pkg =="
                $res = Invoke-CheckGo -GoExe $goExecutable -GoArguments @('test', '-c', '-o', $testOut, $pkg) -EnvironmentOverrides $envOverrides -TimeoutSeconds $crossTimeoutSeconds
                Write-CheckGoOutput $res
                if ($res.ExitCode -ne 0) {
                    if ($res.TimedOut) { Write-Host "FAILED: cross test compile for $target package $pkg timed out after ${crossTimeoutSeconds}s (exit $($res.ExitCode))" }
                    else { Write-Host "FAILED: cross test compile for $target package $pkg (exit $($res.ExitCode))" }
                    exit $res.ExitCode
                }
                $testItem = Get-Item -LiteralPath $testOut -ErrorAction SilentlyContinue
                if ($null -eq $testItem -or $testItem.Length -le 0) {
                    Write-Host "FAILED: cross test compile for $target package $pkg produced no non-empty test binary"
                    exit 1
                }
                $targetTestCount++
                $crossTestBinaryCount++
            }
            if ($targetTestCount -eq 0) {
                Write-Host "FAILED: cross test compile for $target found no packages with test files (vacuous check)"
                exit 1
            }
        }
        Write-Host "== cross-platform compile checks passed: $crossTargetCount targets, $crossBinaryCount binaries, $crossTestBinaryCount test binaries (CGO_ENABLED=0, -trimpath) =="
    }
    finally {
        if ($crossWorkDir -and (Test-Path -LiteralPath $crossWorkDir)) {
            Remove-Item -LiteralPath $crossWorkDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    Write-Host "== all checks passed: build, vet, test, cross-build/test-compile (CGO_ENABLED=0, -trimpath) =="
}
finally {
    Pop-Location
}
