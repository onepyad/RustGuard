# Embedded in guard-core.exe. Runs in a private staging directory alongside the service.
param(
    [Parameter(Mandatory=$true)][version]$Current,
    [Parameter(Mandatory=$true)][int]$ServicePid,
    [switch]$CheckOnly
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$work = Split-Path -LiteralPath $MyInvocation.MyCommand.Path
$install = Split-Path -LiteralPath $work
$target = ''
$archiveFile = ''
$actual = ''
$winCode = ''
$step = 'start'
$lock = $null
$serviceName = 'GuardObserver'
$project = 'onepyad/RustGuard'

function Write-ProgressFile([string]$Phase, [string]$Reason = '') {
    $fields = "$Phase|$target|$Reason"
    if ($Phase -eq 'failed') { $fields += "|$archiveFile|$winCode|$actual" }
    [IO.File]::AppendAllText((Join-Path $work 'progress'), $fields + [Environment]::NewLine, [Text.Encoding]::ASCII)
}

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

function Stop-Guard {
    $service = Get-Service -Name $serviceName
    if ($service.Status -ne 'Stopped' -and $service.Status -ne 'StopPending') {
        $service.Stop()
    }
    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
}

function Start-Guard {
    $service = Get-Service -Name $serviceName
    if ($service.Status -eq 'Stopped') { $service.Start() }
    $service.WaitForStatus('Running', [TimeSpan]::FromSeconds(90))
}

function Move-FileWithRetry([string]$Src, [string]$Dst, [int]$Retries = 30, [int]$DelayMs = 250) {
    for ($attempt = 1; $attempt -le $Retries; $attempt++) {
        try {
            [IO.File]::Move($Src, $Dst)
            return
        } catch [IO.IOException], [UnauthorizedAccessException] {
            if ($attempt -ge $Retries) { throw }
            Start-Sleep -Milliseconds $DelayMs
        }
    }
}

function Wait-GuardExit([int]$PidHint = 0) {
    if ($PidHint -gt 0) {
        Wait-Process -Id $PidHint -Timeout 20 -ErrorAction SilentlyContinue
    }
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    while ($deadline.Elapsed.TotalSeconds -lt 20) {
        $alive = @(Get-Process -Name 'guard-core' -ErrorAction SilentlyContinue | Where-Object {
            try { $_.Path -ieq (Join-Path $install 'guard-core.exe') } catch { $false }
        })
        if ($alive.Count -eq 0) { break }
        Start-Sleep -Milliseconds 250
    }
}

function Test-GuardVersion {
    $core = Join-Path $install 'guard-core.exe'
    for ($i=0; $i -lt 45; $i++) {
        Start-Sleep -Seconds 1
        if ((Get-Service -Name $serviceName).Status -ne 'Running') { break }
        try {
            $raw = & $core status --json 2>$null
            if ($LASTEXITCODE -eq 0 -and (Read-Json ($raw -join '')).version -eq $target) { return $true }
        } catch {}
    }
    return $false
}

function Install-Release([string[]]$Files) {
    $service = Get-WmiObject -Class Win32_Service -Filter "Name='GuardObserver'"
    if ($service.ProcessId -ne $ServicePid -or $service.State -ne 'Running') { throw 'changed' }
    $moved = @()
    $placed = @()
    try {
        Stop-Guard
        # The SCM may report Stopped while the old process is still unwinding.
        Wait-GuardExit $ServicePid
        foreach ($file in $Files) {
            $dst = Join-Path $install $file
            if ([IO.File]::Exists($dst)) {
                Move-FileWithRetry $dst (Join-Path $work ($file + '.old'))
                $moved += $file
            }
            Move-FileWithRetry (Join-Path $work $file) $dst
            $placed += $file
        }
        Start-Guard
        if (!(Test-GuardVersion)) { throw 'health' }
    } catch {
        $script:step = 'rollback'
        try {
            if ($moved.Count -or $placed.Count) {
                try { Stop-Guard } catch {}
                Wait-GuardExit 0
                foreach ($file in $placed) {
                    $dst = Join-Path $install $file
                    if ([IO.File]::Exists($dst)) {
                        try { Move-FileWithRetry $dst (Join-Path $work $file) } catch {}
                    }
                }
                foreach ($file in $moved) {
                    $bak = Join-Path $work ($file + '.old')
                    if ([IO.File]::Exists($bak)) {
                        try { Move-FileWithRetry $bak (Join-Path $install $file) } catch {}
                    }
                }
            }
        } finally {
            for ($attempt = 1; $attempt -le 3; $attempt++) {
                try {
                    $previous = Get-Service -Name $serviceName
                    if ($previous.Status -eq 'StopPending') {
                        $previous.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
                    }
                    if ($previous.Status -ne 'Running') {
                        Start-Guard
                    }
                    $script:step = 'restored'
                    break
                } catch {
                    if ($attempt -lt 3) { Start-Sleep -Seconds 2 }
                }
            }
        }
        throw
    }
    $key = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\RustGuard'
    if (Test-Path -LiteralPath $key -ErrorAction SilentlyContinue) {
        Set-ItemProperty -LiteralPath $key -Name DisplayVersion -Value $target -ErrorAction SilentlyContinue
    }
}

try {
    $step = 'busy'
    $lock = [IO.File]::Open((Join-Path $install '.guard-update.lock'),'OpenOrCreate','ReadWrite','None')
    $step = 'github'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]3072
    Get-ReleaseFile "https://api.github.com/repos/$project/releases/latest" 'release.json' 1MB
    $step = 'release'
    $release = Read-Json ([IO.File]::ReadAllText((Join-Path $work 'release.json')))
    $latest = Get-StableVersion $release
    $target = $latest.ToString()
    if ($latest -le $Current) { Write-ProgressFile 'current'; return }
    if ($CheckOnly) { Write-ProgressFile 'available'; return }
    $zipName = 'RustGuard-win-x64.zip'
    if ([Environment]::OSVersion.Version.Major -eq 6) { $zipName = 'RustGuard-win7-x64.zip' }
    $base = "https://github.com/$project/releases/download/v$target"
    foreach ($name in @($zipName,'SHA256SUMS.txt')) {
        if (@($release.assets | Where-Object { $_.name -ceq $name -and $_.browser_download_url -ceq "$base/$name" }).Count -ne 1) { throw 'asset' }
    }
    Write-ProgressFile 'downloading'
    $step = 'download'
    Get-ReleaseFile "$base/SHA256SUMS.txt" 'SHA256SUMS.txt' 64KB
    Get-ReleaseFile "$base/$zipName" $zipName 64MB
    $step = 'checksum'
    Assert-Checksum $zipName
    $step = 'archive'
    $files = @('guard-core.exe','RustGuard.exe','install-online.ps1','uninstall.ps1')
    Expand-Release $zipName $files
    $step = 'install'
    Write-ProgressFile 'installing'
    Install-Release $files
    Write-ProgressFile 'updated'
} catch {
    if (!$winCode) { $winCode = Get-WindowsFailure $_ }
    Write-ProgressFile 'failed' $step
    exit 1
} finally {
    if ($null -ne $lock) { $lock.Dispose() }
}
