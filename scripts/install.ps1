<#
.SYNOPSIS
    Installs RustGuard on Windows and registers + starts the GuardObserver service by default.
.DESCRIPTION
    Copies RustGuard.exe and guard-core.exe to $InstallDir (default: C:\Program Files\RustGuard),
    creates a default configuration in $ConfigPath (default: C:\ProgramData\RustGuard\guard.toml)
    if it does not exist yet, installs or reinstalls the GuardObserver Windows service with
    Automatic startup and starts it by default, and creates a Start Menu shortcut.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "$env:ProgramFiles\RustGuard",
    [string]$ConfigPath = "$env:ProgramData\RustGuard\guard.toml",
    [string]$SourceDir = "",
    [string]$ServerUrl = "",
    [Alias("Token")]
    [string]$ServerToken = "",
    [string]$AgentName = "",
    [switch]$ManualStart,
    [switch]$NoStart,
    [switch]$SkipService
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ((-not [string]::IsNullOrWhiteSpace($ServerUrl)) -xor (-not [string]::IsNullOrWhiteSpace($ServerToken))) {
    throw "Укажите одновременно -ServerUrl и -ServerToken для подключения к центральному серверу."
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Запустите install.ps1 от имени администратора."
}

$scriptDir = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
    $PSScriptRoot
} else {
    Split-Path -Path $MyInvocation.MyCommand.Path -Parent
}
if ([string]::IsNullOrWhiteSpace($SourceDir)) {
    if ((Test-Path -LiteralPath (Join-Path $scriptDir "guard-core.exe") -PathType Leaf) -and
        (Test-Path -LiteralPath (Join-Path $scriptDir "RustGuard.exe") -PathType Leaf)) {
        $SourceDir = $scriptDir
    } else {
        $repoRoot = Split-Path -Path $scriptDir -Parent
        $SourceDir = Join-Path $repoRoot "target\release"
    }
}

$coreSrc = Join-Path $SourceDir "guard-core.exe"
$guiSrc  = Join-Path $SourceDir "RustGuard.exe"
foreach ($file in @($coreSrc, $guiSrc)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "Не найден собранный файл: $file. Сначала выполните cargo build --locked --release."
    }
}

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
$updateLock = [IO.File]::Open((Join-Path $InstallDir '.guard-update.lock'),'OpenOrCreate','ReadWrite','None')
try {
# Stop existing service if running before replacing binaries.
$existingSvc = Get-Service -Name "GuardObserver" -ErrorAction SilentlyContinue
if ($existingSvc -and $existingSvc.Status -ne "Stopped") {
    Write-Host "Остановка службы GuardObserver перед обновлением файлов..."
    Stop-Service -Name "GuardObserver" -Force
    $existingSvc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(10))
}

# Stop running RustGuard GUI from target install dir if upgrading.
Get-Process -Name "RustGuard" -ErrorAction SilentlyContinue | Where-Object {
    try { $_.Path -and $_.Path.StartsWith($InstallDir, [System.StringComparison]::OrdinalIgnoreCase) } catch { $false }
} | Stop-Process -Force -ErrorAction SilentlyContinue

Copy-Item -LiteralPath $coreSrc -Destination (Join-Path $InstallDir "guard-core.exe") -Force
Copy-Item -LiteralPath $guiSrc  -Destination (Join-Path $InstallDir "RustGuard.exe")  -Force

$installedCore = Join-Path $InstallDir "guard-core.exe"
$installedGui  = Join-Path $InstallDir "RustGuard.exe"

$updateSrc = Join-Path $scriptDir "install-online.ps1"
if (Test-Path -LiteralPath $updateSrc -PathType Leaf) {
    $online = [System.IO.File]::ReadAllText($updateSrc)
    [System.IO.File]::WriteAllText((Join-Path $InstallDir "install-online.ps1"), $online, (New-Object System.Text.UTF8Encoding($true)))
}
$uninstallSrc = Join-Path $scriptDir "uninstall.ps1"
$installedUninstall = Join-Path $InstallDir "uninstall.ps1"
if (Test-Path -LiteralPath $uninstallSrc -PathType Leaf) {
    Copy-Item -LiteralPath $uninstallSrc -Destination $installedUninstall -Force
}

$dataDir = Split-Path -Path $ConfigPath -Parent
if (-not [string]::IsNullOrWhiteSpace($dataDir)) {
    New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
    $resolvedDataDir = (Resolve-Path -LiteralPath $dataDir).Path.TrimEnd('\')
    $parentOfDataDir = Split-Path -Path $resolvedDataDir -Parent
    $unsafeDirs = @(
        $env:SystemRoot,
        $env:ProgramData,
        $env:ProgramFiles,
        ${env:ProgramFiles(x86)},
        "$env:SystemDrive\Users"
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.TrimEnd('\').ToLowerInvariant() }

    if (-not [string]::IsNullOrWhiteSpace($parentOfDataDir) -and ($unsafeDirs -notcontains $resolvedDataDir.ToLowerInvariant())) {
        Write-Host "Настройка строгих прав NTFS для каталога данных: $dataDir"
        # Well-known SIDs: *S-1-5-18 = SYSTEM, *S-1-5-32-544 = Administrators (works across all Windows locales)
        & icacls.exe $dataDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Не удалось настроить права NTFS для каталога данных $dataDir (код выхода: $LASTEXITCODE)."
        }
    }
}

if (-not $SkipService) {
    $svcArgs = @("svc", "reinstall", $ConfigPath)
    if ($ManualStart) { $svcArgs += "--manual" }
    if ($NoStart)     { $svcArgs += "--no-start" }
    if (-not [string]::IsNullOrWhiteSpace($ServerUrl) -and -not [string]::IsNullOrWhiteSpace($ServerToken)) {
        $svcArgs += @("--server-url", $ServerUrl.Trim(), "--server-token", $ServerToken.Trim())
        if (-not [string]::IsNullOrWhiteSpace($AgentName)) {
            $svcArgs += @("--agent-name", $AgentName.Trim())
        }
    }
    Write-Host "Установка / переустановка службы GuardObserver (по умолчанию)..."
    & $installedCore @svcArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Не удалось установить службу GuardObserver (код выхода: $LASTEXITCODE)."
    }
} else {
    Write-Host "Установка службы пропущена (-SkipService)."
}

# Create Start Menu shortcut for RustGuard GUI.
$startMenuDir = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\RustGuard"
New-Item -ItemType Directory -Path $startMenuDir -Force | Out-Null
$shortcutPath = Join-Path $startMenuDir "RustGuard.lnk"
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = $installedGui
$shortcut.WorkingDirectory = $InstallDir
$shortcut.IconLocation = "$installedGui,0"
$shortcut.Description = "RustGuard — Управление защитой"
$shortcut.Save()

# Register in Windows Add/Remove Programs (Programs and Features).
$displayVersion = "0.1.0"
try {
    $verOut = & $installedCore --version 2>$null
    if ($LASTEXITCODE -eq 0 -and $verOut -match '(\d+\.\d+\.\d+)') {
        $displayVersion = $Matches[1]
    }
} catch {}

$uninstallScriptPath = if (Test-Path -LiteralPath $installedUninstall -PathType Leaf) {
    $installedUninstall
} else {
    $uninstallSrc
}
$uninstallCmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$uninstallScriptPath`" -InstallDir `"$InstallDir`""
if (-not [string]::IsNullOrWhiteSpace($dataDir)) {
    $uninstallCmd += " -DataDir `"$dataDir`""
}

$uninstallRegPath = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\RustGuard"
New-Item -Path $uninstallRegPath -Force | Out-Null
Set-ItemProperty -Path $uninstallRegPath -Name "DisplayName" -Value "RustGuard" -Type String
Set-ItemProperty -Path $uninstallRegPath -Name "DisplayVersion" -Value $displayVersion -Type String
Set-ItemProperty -Path $uninstallRegPath -Name "Publisher" -Value "RustGuard" -Type String
Set-ItemProperty -Path $uninstallRegPath -Name "InstallLocation" -Value $InstallDir -Type String
Set-ItemProperty -Path $uninstallRegPath -Name "DisplayIcon" -Value "$installedGui,0" -Type String
Set-ItemProperty -Path $uninstallRegPath -Name "UninstallString" -Value $uninstallCmd -Type String
Set-ItemProperty -Path $uninstallRegPath -Name "NoModify" -Value 1 -Type DWord
Set-ItemProperty -Path $uninstallRegPath -Name "NoRepair" -Value 1 -Type DWord

# Notify Windows Explorer / Start Menu / Taskbar to refresh icon cache immediately.
try {
    Add-Type -Namespace RustGuardShell -Name Native -MemberDefinition '[System.Runtime.InteropServices.DllImport("shell32.dll")] public static extern void SHChangeNotify(int wEventId, uint uFlags, System.IntPtr dwItem1, System.IntPtr dwItem2);' -ErrorAction SilentlyContinue
    [RustGuardShell.Native]::SHChangeNotify(0x08000000, 0, [System.IntPtr]::Zero, [System.IntPtr]::Zero)
} catch {}

Write-Host ""
Write-Host "Установка RustGuard завершена." -ForegroundColor Green
Write-Host "  Файлы:        $InstallDir"
Write-Host "  Конфигурация: $ConfigPath"
Write-Host "  Ярлык:        $shortcutPath"
} finally {
    $updateLock.Dispose()
}
