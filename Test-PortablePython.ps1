[CmdletBinding()]
param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Native)

$ErrorActionPreference = 'Stop'
$work = Join-Path $Source 'isolated-compatibility'
if (Test-Path -LiteralPath $work) { throw 'Compatibility scratch already exists.' }
$root = Join-Path $work 'package'
$library = Join-Path $root 'Lib'
$null = New-Item -ItemType Directory -Path $library

$buildFiles = @('python.exe','python312.dll','python3.dll','sqlite3.dll','libffi-8.dll','vcruntime140.dll','vcruntime140_1.dll')
$buildFiles += (Get-ChildItem -LiteralPath $Native -Filter '*.pyd' -File).Name
$expectedNative = [ordered]@{}
foreach ($name in $buildFiles) {
    $file = Join-Path $Native $name
    $expectedNative[$name] = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    Copy-Item -LiteralPath $file -Destination (Join-Path $root $name)
}
$stdlib = Join-Path $Source 'Lib'
foreach ($file in Get-ChildItem -LiteralPath $stdlib -Recurse -Filter '*.py' -File) {
    $relative = [IO.Path]::GetRelativePath($stdlib, $file.FullName)
    if ($relative -match '(?:^|[\\/])(?:test|tests|ensurepip|idlelib|tkinter|site-packages)(?:[\\/]|$)') { continue }
    $target = Join-Path $library $relative
    [void][IO.Directory]::CreateDirectory((Split-Path $target -Parent))
    [IO.File]::Copy($file.FullName, $target)
}
[IO.File]::WriteAllText((Join-Path $root 'python312._pth'), ".`r`nLib`r`n", [Text.Encoding]::ASCII)
Copy-Item -LiteralPath (Join-Path $Native 'LICENSE.txt') -Destination (Join-Path $root 'LICENSE.txt')

$pins = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($file in Get-ChildItem -LiteralPath $root -Recurse -File) {
    $relative = [IO.Path]::GetRelativePath($root, $file.FullName)
    $pins.Add($relative, (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant())
}
$zip = Join-Path $work 'python312-compatibility.zip'
[IO.Compression.ZipFile]::CreateFromDirectory($root, $zip, [IO.Compression.CompressionLevel]::Optimal, $false)
$package = Get-Item -LiteralPath $zip
$digest = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($package.Length -gt 25000000) { throw 'Compatibility package exceeds the bounded test size.' }
[ordered]@{compatibilityPackageBytes=$package.Length; sha256=$digest; files=$pins.Count} | ConvertTo-Json -Compress

$expanded = Join-Path $work 'expanded'
[IO.Compression.ZipFile]::ExtractToDirectory($zip, $expanded, $false)
$seen = @(Get-ChildItem -LiteralPath $expanded -Recurse -File)
if ($seen.Count -ne $pins.Count) { throw 'Expanded package inventory differs.' }
foreach ($file in $seen) {
    $relative = [IO.Path]::GetRelativePath($expanded, $file.FullName)
    if (!$pins.ContainsKey($relative) -or (Get-FileHash -LiteralPath $file.FullName).Hash -ne $pins[$relative]) {
        throw 'Expanded package did not match the build inventory.'
    }
}
Write-Output 'PORTABLE_PACKAGE_REOPENED_AND_VERIFIED'

$fixtures = Join-Path $work 'fixtures'
$protected = Join-Path $fixtures 'protected'
$null = New-Item -ItemType Directory -Path $protected
[IO.File]::WriteAllText((Join-Path $fixtures 'sentinel.txt'), 'keep one byte locked', [Text.Encoding]::ASCII)
[IO.File]::WriteAllText((Join-Path $protected 'guard.txt'), 'untouched', [Text.Encoding]::ASCII)
$null = New-Item -ItemType Junction -Path (Join-Path $fixtures 'alias') -Target $protected

$start = [Diagnostics.ProcessStartInfo]::new()
$start.FileName = Join-Path $expanded 'python.exe'
$start.WorkingDirectory = $fixtures
$start.UseShellExecute = $false
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true
foreach ($argument in @('-I', '-S', '-B', (Join-Path $PSScriptRoot 'Test-PortablePython.py'), 'smoke', $fixtures)) { $start.ArgumentList.Add($argument) }
$process = [Diagnostics.Process]::Start($start)
try {
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    if (!$process.WaitForExit(30000)) {
        $process.Kill($true)
        $process.WaitForExit()
        throw 'Compatibility runtime exceeded 30 seconds.'
    }
    if ($process.ExitCode -ne 0) { throw ('Runtime compatibility failed: ' + $stderr.GetAwaiter().GetResult()) }
    $result = $stdout.GetAwaiter().GetResult() | ConvertFrom-Json
} finally { $process.Dispose() }

if ($result.result -cne 'PASS' -or $result.lock_contention -cne 'PASS' -or !$result.reparse_rejected) { throw 'Expected compatibility controls did not pass.' }
foreach ($name in @('python.exe','python312.dll','sqlite3.dll','libffi-8.dll','_ctypes.pyd','_sqlite3.pyd')) {
    if ($result.native.$name -ne $expectedNative[$name]) { throw "Loaded runtime differed from compiled input: $name" }
}
if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $digest) { throw 'Compatibility package changed during testing.' }
$result | ConvertTo-Json -Depth 5 -Compress
Write-Output 'ISOLATED_WINDOWS_COMPATIBILITY_PASS'
