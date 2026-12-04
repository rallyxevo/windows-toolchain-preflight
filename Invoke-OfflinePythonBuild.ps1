[CmdletBinding()]
param(
    [ValidateSet('Stage', 'Probe', 'Build')][string]$Operation = 'Stage',
    [string]$Root,
    [string]$ExpectedSid,
    [string]$MSBuild,
    [string]$Bootstrap,
    [string]$ProbeAddress,
    [switch]$Compatibility
)

$ErrorActionPreference = 'Stop'

function Assert-BuildIdentity {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($identity.User.Value -cne $ExpectedSid -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'The compiler must run under the designated non-administrator build account.'
    }
}

function Invoke-TcpProbe {
    $remote = [Net.IPAddress]::Parse($ProbeAddress)
    $socket = [Net.Sockets.TcpClient]::new($remote.AddressFamily)
    $deadline = [Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(4))
    try {
        $null = $socket.ConnectAsync($remote, 443, $deadline.Token).AsTask().GetAwaiter().GetResult()
        'Reachable'
    } catch [Net.Sockets.SocketException], [OperationCanceledException] {
        'Blocked'
    } finally {
        $deadline.Dispose()
        $socket.Dispose()
    }
}

if ($Operation -ne 'Stage') {
    Assert-BuildIdentity
    if ($Operation -eq 'Probe') {
        Invoke-TcpProbe
        exit 0
    }

    if ((Invoke-TcpProbe) -cne 'Blocked') { throw 'Build account still has network access.' }
    $source = Join-Path $Root 'Python-3.12.14'
    $build = Join-Path $source 'PCbuild'
    $env:MSBUILDDISABLENODEREUSE = '1'
    $pythonForBuild = "$Bootstrap -E -s -S -B"
    $parameters = @(
        '-noAutoResponse', '-nologo', '-nr:false',
        '-p:Platform=x64', '-p:Configuration=Release', '-p:PlatformToolset=v143',
        '-p:VCToolsVersion=14.44.35207',
        '-p:WindowsTargetPlatformVersion=10.0.22621.0',
        '-p:IncludeExtensions=true', '-p:IncludeExternals=true', '-p:IncludeCTypes=true',
        '-p:IncludeSSL=false', '-p:IncludeTkinter=false', '-p:IncludeTest=false',
        '-p:IncludeTests=false', '-p:IncludeUwp=false', '-p:KillPython=false',
        '-p:ForceRegen=false', '-p:SignBinaries=false', '-p:_SignCommand=',
        "-p:PythonForBuild=$pythonForBuild",
        ('-p:UserRootDir=' + (Join-Path $Root 'empty-props'))
    )
    $core = Join-Path $build 'pythoncore.vcxproj'
    $project = Join-Path $build 'pcbuild.proj'
    $evaluation = & $MSBuild $core @parameters '-getProperty:KillPython,ForceRegen,Platform,PlatformToolset,VCToolsVersion,WindowsTargetPlatformVersion,IncludeExternals,PythonForBuild'
    if ($LASTEXITCODE -ne 0) { throw 'MSBuild core evaluation failed before compilation.' }
    $props = ($evaluation | ConvertFrom-Json).Properties
    if ($props.KillPython -ne 'false' -or $props.ForceRegen -ne 'false' -or $props.Platform -ne 'x64' -or $props.PlatformToolset -ne 'v143' -or $props.VCToolsVersion -ne '14.44.35207' -or $props.WindowsTargetPlatformVersion -ne '10.0.22621.0' -or $props.IncludeExternals -ne 'true' -or $props.PythonForBuild -cne $pythonForBuild) {
        throw 'Effective MSBuild properties differ from the reviewed build.'
    }
    $evaluation = & $MSBuild $project @parameters '-getItem:Projects,Projects2,FreezeProjects'
    if ($LASTEXITCODE -ne 0) { throw 'MSBuild project evaluation failed before compilation.' }
    $items = ($evaluation | ConvertFrom-Json).Items
    $targets = @($items.Projects.Identity) + @($items.Projects2.Identity) + @($items.FreezeProjects.Identity)
    foreach ($need in @('pythoncore.vcxproj', 'python.vcxproj', '_sqlite3.vcxproj', '_ctypes.vcxproj', '_bz2.vcxproj', '_lzma.vcxproj', '_freeze_module.vcxproj')) {
        if ($targets -notcontains $need) { throw "Missing planned project $need." }
    }
    if ($targets -match '(^|\\)(_ssl|_hashlib|_tkinter|_test[^\\]*)\.vcxproj$') { throw 'Unexpected project in the evaluated build.' }
    Write-Output 'OFFLINE_INPUT_GATE_PASSED'
    Write-Output 'COMPILATION_STARTED'
    & $MSBuild $project @parameters '-t:Build' '-m:2' '-v:minimal'
    if ($LASTEXITCODE -ne 0) { throw "CPython compilation failed with MSBuild exit $LASTEXITCODE." }
    if ((Invoke-TcpProbe) -cne 'Blocked') { throw 'Build account could reach the probe after compilation.' }
    $out = Join-Path $build 'amd64'
    $files = @(Get-ChildItem -LiteralPath $out -File | Where-Object Extension -in '.exe', '.dll', '.pyd')
    foreach ($need in @('python.exe', 'python312.dll', '_sqlite3.pyd', 'sqlite3.dll', '_ctypes.pyd', 'libffi-8.dll')) {
        if ($files.Name -notcontains $need) { throw "Missing compiled output $need." }
    }
    foreach ($file in $files) {
        [ordered]@{
            name = $file.Name
            bytes = $file.Length
            sha256 = (Get-FileHash -LiteralPath $file.FullName).Hash.ToLowerInvariant()
        } | ConvertTo-Json -Compress
    }
    $copiedDll = Join-Path $out 'libffi-8.dll'
    if ((Get-FileHash -LiteralPath $copiedDll).Hash -ne 'eff52743773eb550fcc6ce3efc37c85724502233b6b002a35496d828bd7b280a') { throw 'Build copied different libffi DLL bytes.' }
    Write-Output 'COMPILATION_PASS_OUTPUT_INVENTORIED'
    if ($Compatibility) {
        & (Join-Path $Root 'Test-PortablePython.ps1') -Source $source -Native $out
        if ((Invoke-TcpProbe) -cne 'Blocked') { throw 'Build account could reach the probe after the compatibility test.' }
        Write-Output 'COMPATIBILITY_NETWORK_DENY_RECHECKED'
    }
    exit 0
}

if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ARCH -ne 'X64') {
    throw 'Use a standard GitHub-hosted Windows x64 runner.'
}
if ($env:ImageVersion -cne '20261129.381.1') { throw "Runner image changed from the approved baseline to $env:ImageVersion." }

function Assert-Hash([string]$File, [string]$Sha256) {
    if ((Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash -ne $Sha256) { throw "SHA-256 mismatch for $([IO.Path]::GetFileName($File))." }
}

function Get-PinnedFile([string]$Url, [string]$File, [long]$Bytes, [string]$Sha256) {
    $leaf = [IO.Path]::GetFileName($File)
    Write-Output "STAGING: $leaf"
    & "$env:SystemRoot/System32/curl.exe" --fail --silent --show-error --proto '=https' --max-time 45 --max-filesize $Bytes --output $File $Url
    if ($LASTEXITCODE -ne 0 -or (Get-Item -LiteralPath $File).Length -ne $Bytes) { throw "Unable to stage $leaf." }
    Assert-Hash $File $Sha256
    Write-Output "STAGED: $leaf"
}

function Invoke-StagingProcess([Diagnostics.ProcessStartInfo]$Start, [int]$TimeoutMs, [string]$Label) {
    $Start.UseShellExecute = $false
    $process = [Diagnostics.Process]::Start($Start)
    try {
        if (!$process.WaitForExit($TimeoutMs)) {
            $process.Kill($true)
            $process.WaitForExit()
            throw "Timed out: $Label."
        }
        if ($process.ExitCode -ne 0) { throw "Failed ${Label}: $($process.ExitCode)." }
    } finally { $process.Dispose() }
}

function Expand-PinnedArchive([string]$File, [string]$Destination) {
    # All archives must match the reviewed digests before reaching this helper.
    $leaf = [IO.Path]::GetFileName($File)
    if ($leaf -ceq 'Python-3.12.14.tar.xz') {
        $sevenZip = Get-Item -LiteralPath (Join-Path $env:ProgramFiles '7-Zip/7z.exe')
        $hash = (Get-FileHash -LiteralPath $sevenZip.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        Write-Output "XZ_TOOL: 7-Zip $($sevenZip.VersionInfo.FileVersion) sha256=$hash"
        Write-Output "DECOMPRESSING_XZ: $leaf"
        $unpack = [Diagnostics.ProcessStartInfo]::new()
        $unpack.FileName = $sevenZip.FullName
        foreach ($argument in @('x', '-y', '-bd', '-bso0', '-bsp0', "-o$Destination", $File)) { $unpack.ArgumentList.Add($argument) }
        Invoke-StagingProcess $unpack 60000 "7-Zip decompression of $leaf"
        $File = Join-Path $Destination 'Python-3.12.14.tar'
        if ((Get-Item -LiteralPath $File).Length -ne 105410560) { throw 'Unexpected decompressed tar size.' }
        Assert-Hash $File '7bb4cd4ce5d42da636e894099a22011ad138f82abeebf127dce3b68849f96798'
        Write-Output 'VERIFIED_UNCOMPRESSED_TAR'
    }

    Write-Output "EXTRACTING_WITH_DOTNET: $leaf"
    $extract = [Diagnostics.ProcessStartInfo]::new()
    $extract.FileName = Join-Path $PSHOME 'pwsh.exe'
    $extract.Environment['NEXUS_ARCHIVE_FILE'] = $File
    $extract.Environment['NEXUS_ARCHIVE_DESTINATION'] = $Destination
    $program = @'
$ErrorActionPreference = 'Stop'
$file = $env:NEXUS_ARCHIVE_FILE
$destination = $env:NEXUS_ARCHIVE_DESTINATION
switch ([IO.Path]::GetExtension($file)) {
    '.tar' { [System.Formats.Tar.TarFile]::ExtractToDirectory($file, $destination, $false) }
    '.zip' { [IO.Compression.ZipFile]::ExtractToDirectory($file, $destination, $false) }
    default { throw 'Unreviewed archive format.' }
}
'@
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($program))
    foreach ($argument in @('-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded)) { $extract.ArgumentList.Add($argument) }
    Invoke-StagingProcess $extract 120000 ".NET archive extraction of $leaf"

    if ($leaf -ceq 'Python-3.12.14.tar.xz') {
        $source = Join-Path $Destination 'Python-3.12.14'
        if (@(Get-ChildItem -LiteralPath $source -Recurse -File -Force).Count -ne 4577) { throw 'Unexpected extracted CPython file count.' }
        Assert-Hash (Join-Path $source 'PCbuild/pcbuild.proj') '9d5ac69a9e22c7d83134858c8227c33443292292e1491212a21ae1286687f850'
    }
    Write-Output "EXTRACTED: $leaf"
}

$programFilesX86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
$vswhere = Join-Path $programFilesX86 'Microsoft Visual Studio/Installer/vswhere.exe'
Assert-Hash $vswhere 'c54f3b7c9164ea9a0db8641e81ecdda80c2664ef5a47c4191406f848cc07c662'
$components = @('Microsoft.VisualStudio.Component.VC.Tools.x86.x64', 'Microsoft.VisualStudio.Component.Windows11SDK.22621')
$instances = & $vswhere -latest -products '*' -version '[17.0,18.0)' -requires @components -format json
if ($LASTEXITCODE -ne 0) { throw 'Toolchain discovery failed.' }
$instance = ($instances | ConvertFrom-Json) | Select-Object -First 1
if ($instance.installationVersion -cne '17.14.37906.3') { throw 'Visual Studio version drift.' }
$vs = $instance.installationPath
$vc = Join-Path $vs 'VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64'
$sdk = Join-Path $programFilesX86 'Windows Kits/10'
$MSBuild = Join-Path $vs 'MSBuild/Current/Bin/amd64/MSBuild.exe'
Assert-Hash $MSBuild '7da5f86d7dfa627c4071edc9563fda7ace7ec0aaadd8b2aaccb92d2a823535c0'
Assert-Hash (Join-Path $vc 'cl.exe') 'e87e78b3ef6580b75aebda843f8a22e874612d9f766344046551399f898eb226'
Assert-Hash (Join-Path $vc 'link.exe') '49a5df25c3182a22684375b1d62a025016deffccea247894fe5ca2c85610c6a6'
Assert-Hash (Join-Path $sdk 'Include/10.0.22621.0/um/Windows.h') 'b337d661d03a4abefb7b86a2742ce1ad5d19b57cd8b858bd13e7bbcc1dbeeaaa'
Assert-Hash (Join-Path $sdk 'Lib/10.0.22621.0/um/x64/kernel32.lib') '25346e02cffca92abff07000d54e1830fe0d8861c31a114eda472547fe9f2f00'

# The pinned runner image already includes this bootstrap. The build must never
# fall back to PCbuild's ambient interpreter search or its NuGet download.
$bootstrapHome = Join-Path $env:RUNNER_TOOL_CACHE 'Python/3.12.10/x64'
$Bootstrap = (Get-Item -LiteralPath (Join-Path $bootstrapHome 'python.exe')).FullName
if ($Bootstrap -notmatch '^[A-Za-z]:\\[A-Za-z0-9_.\\-]+\\python\.exe$') { throw 'Unexpected bootstrap path.' }
$bootstrapPins = [ordered]@{
    'python.exe' = '4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a'
    'python312.dll' = '9a0e3435aaa680d868150f87ab3e388ad2eebc22f87e036155c7b4eda8cd2120'
}
foreach ($pin in $bootstrapPins.GetEnumerator()) {
    $file = Get-Item -LiteralPath (Join-Path $bootstrapHome $pin.Key)
    Assert-Hash $file.FullName $pin.Value
    $signature = Get-AuthenticodeSignature -LiteralPath $file.FullName
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -cne 'DE01DAAE82D04F466A576E178F6B07A839238953' -or $file.VersionInfo.ProductVersion -cne '3.12.10') {
        throw "Runner bootstrap publisher or version mismatch for $($pin.Key)."
    }
    [ordered]@{bootstrap = $pin.Key; version = $file.VersionInfo.ProductVersion; sha256 = $pin.Value} | ConvertTo-Json -Compress
}

Write-Output 'CREATING_SCRATCH_WORKSPACE'
$Root = Join-Path $env:SystemDrive "\python-build-$env:GITHUB_RUN_ID"
$null = New-Item -ItemType Directory -Path $Root
$null = New-Item -ItemType Directory -Path (Join-Path $Root 'empty-props'), (Join-Path $Root 'temp')
$localScript = Join-Path $Root 'Invoke-OfflinePythonBuild.ps1'
Copy-Item -LiteralPath $PSCommandPath -Destination $localScript
if ($Compatibility) {
    foreach ($fixture in @('Test-PortablePython.ps1','Test-PortablePython.py')) {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $fixture) -Destination (Join-Path $Root $fixture)
    }
}
$archive = Join-Path $Root 'Python-3.12.14.tar.xz'
Get-PinnedFile 'https://www.python.org/ftp/python/3.12.14/Python-3.12.14.tar.xz' $archive 20820300 '5c8462af5790baf43a321a1559dbe0db06d1be4300fb85fb53c40060668e548a'
Expand-PinnedArchive $archive $Root
$sourcePath = Join-Path $Root 'Python-3.12.14'
$externals = Join-Path $sourcePath 'externals'
$null = New-Item -ItemType Directory -Path $externals

$archives = @(
    @('sqlite-3.49.1.0','cb7a3997059739fe9c63b2819aeda7c6907510ef',2828499,'586fe469463f5b27b749f9eef1938baa8e8a12030341e96160a371356c2d6759'),
    @('bzip2-1.0.8','05301997b2f9590f49c672cf3dfd3d3dfa7ad521',834849,'44b15bede52b32f8673a2976621a847258b041243c003e30f4d9a05214785fe5'),
    @('xz-5.2.5','c6bc0c612605622aaef101a33a751f9de2ecc193',2087588,'d99882a8f9fd48be0e605e27e3c077e5eaab370f6f52ebcc8ff754480ffdf0bc'),
    @('zlib-1.3.1','4dc98e1909830e2bdc2a9cc2236e3c5d5037335b',1733727,'39d867c083ebc37c77cf03a442f87c0f83db006eb64343bd4a19f1c84c26f50c')
)
foreach ($item in $archives) {
    $zip = Join-Path $Root "$($item[0]).zip"
    Get-PinnedFile "https://codeload.github.com/python/cpython-source-deps/zip/$($item[1])" $zip $item[2] $item[3]
    Expand-PinnedArchive $zip $externals
    Rename-Item -LiteralPath (Join-Path $externals "cpython-source-deps-$($item[1])") -NewName $item[0]
}
$ffi = Join-Path $externals 'libffi-3.4.4'
$null = New-Item -ItemType Directory -Path (Join-Path $ffi 'amd64/include') -Force
$binaryFiles = @(
    @('LICENSE',1132,'2c9c2acb9743e6b007b91350475308aee44691d96aa20eacef8e199988c8c388'),
    @('amd64/include/ffi.h',14293,'4447b1ef9668bd9384d3cbd0364e4d9f2d7e2d1830b6ecccd7a0609e9c2608b0'),
    @('amd64/include/fficonfig.h',6670,'a30de35acfec579b4c3958caf67be3c540fb46b97380bfa5c2528897080ea2e7'),
    @('amd64/include/ffitarget.h',4928,'45e4fd2585aaed711e4fa3d1377b70c8e54dcdc56bdf402fa23a8816d19cc58a'),
    @('amd64/libffi-8.dll',39696,'eff52743773eb550fcc6ce3efc37c85724502233b6b002a35496d828bd7b280a'),
    @('amd64/libffi-8.lib',8276,'db29d29a849dae60429993cc2d30adbd3d0d4db051a12e1949e7716eee46226e')
)
$base = 'https://raw.githubusercontent.com/python/cpython-bin-deps/94cb9a1c7feb608adf2b9f8fe2dbd6925ffbf90d'
foreach ($item in $binaryFiles) { Get-PinnedFile "$base/$($item[0])" (Join-Path $ffi $item[0]) $item[1] $item[2] }
Write-Output 'VERIFYING_PINNED_LIBFFI_SIGNER'
$dllSignature = Get-AuthenticodeSignature -LiteralPath (Join-Path $ffi 'amd64/libffi-8.dll')
if ($dllSignature.Status -ne 'Valid' -or $dllSignature.SignerCertificate.Thumbprint -cne '36168EE17C1A240517388540C903BB6717DD2563') { throw 'Pinned Python Software Foundation libffi signature failed.' }
Write-Output 'PINNED_INPUTS_STAGED'

$ip = [Net.Dns]::GetHostAddresses('www.python.org') | Where-Object AddressFamily -eq InterNetwork | Select-Object -First 1
if (!$ip) { throw 'No IPv4 address available for the isolation control.' }
$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
if ($profiles.Count -ne 3 -or ($profiles | Where-Object Enabled -ne 'True')) { throw 'Windows Firewall is not enabled on all profiles.' }
$name = 'PyBuild' + $env:GITHUB_RUN_ID
$rule = 'Python offline build ' + $env:GITHUB_RUN_ID
$secret = ConvertTo-SecureString ('Az9!' + [Guid]::NewGuid().ToString('N') + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
$account = $null
$ruleCreated = $false

function Invoke-AsBuilder([string]$Mode, [int]$TimeoutMs) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = (Get-Process -Id $PID).Path
    $start.UseShellExecute = $false
    $start.UserName = $name
    $start.Domain = $env:COMPUTERNAME
    $start.Password = $secret
    $start.WorkingDirectory = $sourcePath
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.Environment.Clear()
    foreach ($variable in @('SystemRoot','SystemDrive','ComSpec','ProgramFiles','ProgramFiles(x86)','ProgramW6432','ProgramData','ALLUSERSPROFILE','CommonProgramFiles','CommonProgramFiles(x86)','CommonProgramW6432','PROCESSOR_ARCHITECTURE','NUMBER_OF_PROCESSORS','OS','PATHEXT','WINDIR')) {
        $value = [Environment]::GetEnvironmentVariable($variable)
        if ($value) { $start.Environment[$variable] = $value }
    }
    $start.Environment['Path'] = "$env:SystemRoot\System32;$env:SystemRoot"
    $start.Environment['TMP'] = Join-Path $Root 'temp'
    $start.Environment['TEMP'] = $start.Environment['TMP']
    foreach ($argument in @('-NoLogo','-NoProfile','-NonInteractive','-File',$localScript,'-Operation',$Mode,'-Root',$Root,'-ExpectedSid',$account.SID.Value,'-MSBuild',$MSBuild,'-Bootstrap',$Bootstrap,'-ProbeAddress',$ip.IPAddressToString)) { $start.ArgumentList.Add($argument) }
    if ($Compatibility -and $Mode -eq 'Build') { $start.ArgumentList.Add('-Compatibility') }
    $child = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $child.StandardOutput.ReadToEndAsync()
        $stderr = $child.StandardError.ReadToEndAsync()
        if (!$child.WaitForExit($TimeoutMs)) {
            $child.Kill($true)
            $child.WaitForExit()
            Write-Output $stdout.GetAwaiter().GetResult()
            throw "$Mode exceeded its time limit."
        }
        $output = $stdout.GetAwaiter().GetResult()
        $errorOutput = $stderr.GetAwaiter().GetResult()
        if ($child.ExitCode -ne 0) {
            Write-Output $output
            throw "$Mode failed with exit $($child.ExitCode): $errorOutput"
        }
        $output.Trim()
    } finally { $child.Dispose() }
}

try {
    $account = New-LocalUser -Name $name -Password $secret -Description 'Disposable offline compilation account'
    $users = Get-LocalGroup -SID 'S-1-5-32-545'
    if (!(Get-LocalGroupMember -Group $users | Where-Object SID -eq $account.SID)) { Add-LocalGroupMember -Group $users -Member $account }
    foreach ($grant in @(@($Root,'RX'), @($sourcePath,'M'), @((Join-Path $Root 'temp'),'M'))) {
        & "$env:SystemRoot/System32/icacls.exe" $grant[0] /grant "*$($account.SID.Value):(OI)(CI)$($grant[1])" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Build workspace permissions could not be assigned.' }
    }
    if ((Invoke-AsBuilder Probe 15000) -cne 'Reachable') { throw 'The positive connectivity control failed.' }
    $selector = "D:(A;;CC;;;$($account.SID.Value))"
    $null = New-NetFirewallRule -Name $rule -DisplayName $rule -Direction Outbound -Action Block -Profile Any -Protocol Any -RemoteAddress Any -LocalUser $selector -Enabled True
    $ruleCreated = $true
    $active = Get-NetFirewallRule -Name $rule -PolicyStore ActiveStore
    $scope = $active | Get-NetFirewallSecurityFilter
    if ($active.Action -ne 'Block' -or $active.Direction -ne 'Outbound' -or $active.Enabled -ne 'True' -or $scope.LocalUser -notlike "*$($account.SID.Value)*") { throw 'The outbound firewall guard is not active for the build account.' }
    if ((Invoke-AsBuilder Probe 15000) -cne 'Blocked') { throw 'The negative connectivity control failed.' }
    Write-Output 'BUILD_ACCOUNT_NETWORK_DENY_VERIFIED'
    Invoke-AsBuilder Build 660000
} finally {
    if ($ruleCreated) { Remove-NetFirewallRule -Name $rule }
    if ($account) { Remove-LocalUser -SID $account.SID }
    $secret.Dispose()
}
