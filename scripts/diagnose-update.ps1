# Standalone preflight. This script never stops or installs a service.
[CmdletBinding()]
param([string]$StagingParent = [IO.Path]::GetTempPath())
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$project = 'onepyad/RustGuard'
$target = ''
$step = 'directory'
$archiveFile = ''
$actual = ''
$winCode = ''
$baseDir = (Get-Item -LiteralPath $StagingParent -Force).FullName
$work = Join-Path $baseDir ('rustguard-check-' + [guid]::NewGuid().ToString('N'))
$created = $false
function Get-ReleaseFile([string]$Url, [string]$Name, [long]$Limit) {
    $request = [Net.HttpWebRequest]::Create($Url)
    $request.UserAgent = 'RustGuard-Service'
    $request.Timeout = 30000
    $request.ReadWriteTimeout = 30000
    $response = $request.GetResponse()
    try {
        if ($response.ResponseUri.Scheme -ne 'https' -or $response.ContentLength -gt $Limit) { throw 'download' }
        $file = [IO.File]::Open((Join-Path $work $Name), 'CreateNew', 'Write', 'None')
        try {
            $inputStream = $response.GetResponseStream()
            $buffer = New-Object byte[] 65536
            $timer = [Diagnostics.Stopwatch]::StartNew()
            while (($n = $inputStream.Read($buffer,0,$buffer.Length)) -gt 0) {
                if ($file.Length + $n -gt $Limit -or $timer.Elapsed.TotalSeconds -gt 180) { throw 'download' }
                $file.Write($buffer,0,$n)
            }
        } finally { $file.Dispose() }
    } finally { $response.Dispose() }
}

function Read-Json([string]$Text) {
    if (Get-Command ConvertFrom-Json -ErrorAction SilentlyContinue) { return ($Text | ConvertFrom-Json) }
    Add-Type -AssemblyName System.Web.Extensions
    return (New-Object System.Web.Script.Serialization.JavaScriptSerializer).DeserializeObject($Text)
}

function Get-StableVersion($Release) {
    if ($Release.draft -ne $false -or $Release.prerelease -ne $false -or
        $Release.tag_name -cnotmatch '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z') { throw 'release' }
    return [version]$Release.tag_name.Substring(1)
}

function Assert-Checksum([string]$Name) {
    $lines = [IO.File]::ReadAllLines((Join-Path $work 'SHA256SUMS.txt'))
    $pattern = '^([a-fA-F0-9]{64})\s+\*?' + [regex]::Escape($Name) + '$'
    $hashes = @(foreach ($line in $lines) { if ($line -cmatch $pattern) { $Matches[1] } })
    if ($hashes.Count -ne 1) { throw 'checksum' }
    $sha = [Security.Cryptography.SHA256]::Create()
    $file = [IO.File]::OpenRead((Join-Path $work $Name))
    try {
        $digest = [BitConverter]::ToString($sha.ComputeHash($file)).Replace('-','')
        if ($digest -ne $hashes[0]) { throw 'checksum' }
    } finally { $file.Dispose(); $sha.Dispose() }
}

function Get-GuardBuild([string]$Path) {
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $Path
    $psi.Arguments = '--version'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.CreateNoWindow = $true
    $psi.WorkingDirectory = $work
    $process = [Diagnostics.Process]::Start($psi)
    try {
        if (!$process.WaitForExit(20000)) {
            try { $process.Kill() } catch {}
            $script:winCode = '1460'
            throw 'launch timeout'
        }
        if ($process.ExitCode -ne 0) {
            $script:winCode = '0x{0:X8}' -f $process.ExitCode
            throw 'launch exit'
        }
        return $process.StandardOutput.ReadToEnd().Trim()
    } finally { $process.Dispose() }
}

function Expand-Release([string]$Name, [string[]]$Files) {
    $script:archiveFile = $Name
    $script:winCode = ''
    $script:actual = ''
    $script:step = 'zip_library'
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $script:step = 'zip_open'
    $zip = [IO.Compression.ZipFile]::OpenRead((Join-Path $work $Name))
    try {
        foreach ($file in $Files) {
            $script:archiveFile = $file
            $script:step = 'zip_entry'
            $entry = $zip.GetEntry($file)
            if (!$entry -or $entry.Length -le 0 -or $entry.Length -gt 100MB) { throw 'entry' }
            $script:step = 'zip_extract'
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $work $file))
        }
    } finally { $zip.Dispose() }
    $script:archiveFile = 'guard-core.exe'
    $script:step = 'zip_launch'
    $version = Get-GuardBuild (Join-Path $work 'guard-core.exe')
    $script:step = 'zip_version'
    if ($version -cmatch '^guard-core ([0-9]{1,10}\.[0-9]{1,10}\.[0-9]{1,10})$') {
        $script:actual = $Matches[1]
    }
    if ($version -cne "guard-core $target") { throw 'version' }
    $script:archiveFile = ''
}

function Get-WindowsFailure($Failure) {
    $e = $Failure.Exception.GetBaseException()
    if ($e -is [ComponentModel.Win32Exception]) { return $e.NativeErrorCode.ToString() }
    if ($e -is [IO.IOException] -or $e -is [UnauthorizedAccessException] -or $e -is [System.Security.SecurityException]) {
        return ('0x{0:X8}' -f $e.HResult)
    }
    return ''
}


try {
    [void](New-Item -ItemType Directory -Path $work -ErrorAction Stop)
    $created = $true
    $step = 'github'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]3072
    Get-ReleaseFile "https://api.github.com/repos/$project/releases/latest" 'release.json' 1MB
    $step = 'release'
    $release = Read-Json ([IO.File]::ReadAllText((Join-Path $work 'release.json')))
    $latest = Get-StableVersion $release
    $target = $latest.ToString()
    $zipName = 'RustGuard-win-x64.zip'
    if ([Environment]::OSVersion.Version.Major -eq 6) { $zipName = 'RustGuard-win7-x64.zip' }
    $base = "https://github.com/$project/releases/download/v$target"
    foreach ($name in @($zipName,'SHA256SUMS.txt')) {
        if (@($release.assets | Where-Object { $_.name -ceq $name -and $_.browser_download_url -ceq "$base/$name" }).Count -ne 1) { throw 'asset' }
    }
    $step = 'download'
    Get-ReleaseFile "$base/SHA256SUMS.txt" 'SHA256SUMS.txt' 64KB
    Get-ReleaseFile "$base/$zipName" $zipName 64MB
    $step = 'checksum'
    Assert-Checksum $zipName
    $step = 'archive'
    $files = @('guard-core.exe','RustGuard.exe','install-online.ps1','uninstall.ps1')
    Expand-Release $zipName $files
    Write-Output "OK | SHA-256 | extract | guard-core $actual"
} catch {
    if (!$winCode) { $winCode = Get-WindowsFailure $_ }
    Write-Output "FAILED | stage=$step | file=$archiveFile | code=$winCode | expected=$target | actual=$actual"
    exit 1
} finally {
    if ($created) {
        foreach ($file in @('release.json','SHA256SUMS.txt','RustGuard-win-x64.zip','RustGuard-win7-x64.zip','guard-core.exe','RustGuard.exe','install-online.ps1','uninstall.ps1')) {
            $item = Join-Path $work $file
            if ([IO.File]::Exists($item)) { [IO.File]::Delete($item) }
        }
        [IO.Directory]::Delete($work,$false)
    }
}
