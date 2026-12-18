<#
.SYNOPSIS
    Онлайн-установщик RustGuard из GitHub Releases (Windows 7 / Server 2008 R2 — Windows 11 / Server 2025).
.DESCRIPTION
    Загружает последний релиз RustGuard-win-x64.zip и SHA256SUMS.txt с GitHub Releases,
    проверяет контрольную сумму SHA-256, устанавливает или обновляет файлы в C:\Program Files\RustGuard
    без потери guard.toml и базы данных SQLite, настраивает строгие права NTFS, регистрирует
    приложение в «Программах и компонентах», создаёт ярлык в меню «Пуск» и устанавливает + запускает
    службу GuardObserver по умолчанию.
.EXAMPLE
    irm https://raw.githubusercontent.com/onepyad/RustGuard/main/scripts/install-online.ps1 | iex
.EXAMPLE
    $env:RUSTGUARD_SERVER_URL = "https://guard.example.com"
    $env:RUSTGUARD_SERVER_TOKEN = "<agent-token>"
    irm https://raw.githubusercontent.com/onepyad/RustGuard/main/scripts/install-online.ps1 | iex
#>
[CmdletBinding()]
param(
    [string]$Repo = "",
    [string]$Version = "",
    [string]$InstallDir = "",
    [string]$ConfigPath = "",
    [string]$ServerUrl = "",
    [Alias("Token")]
    [string]$ServerToken = "",
    [string]$AgentName = "",
    [switch]$SkipService,
    [switch]$VerifyOnly,
    [switch]$Relaunch,
    [switch]$Tray
)

# Принудительно включаем TLS 1.2 для совместимости с Windows 7 / Server 2008 R2 / 2012.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]3072
}

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

trap {
    if ($Relaunch -and -not $VerifyOnly) {
        $message = "RustGuard. Ошибка обновления. " + $_.Exception.Message
        $message | Out-File -LiteralPath (Join-Path $env:TEMP "RustGuard-update-error.log") -Encoding utf8
        Add-Type -AssemblyName System.Windows.Forms
        [void][System.Windows.Forms.MessageBox]::Show($message, "RustGuard")
    }
    break
}

# Проверка прав администратора.
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $VerifyOnly -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Ошибка: запустите установку RustGuard в окне PowerShell от имени администратора."
}

# Применяем значения из переменных окружения, если параметры не были переданы явно.
if ([string]::IsNullOrWhiteSpace($Repo)) {
    $Repo = if (-not [string]::IsNullOrWhiteSpace($env:RUSTGUARD_REPO)) { $env:RUSTGUARD_REPO.Trim() } else { "onepyad/RustGuard" }
}
if ([string]::IsNullOrWhiteSpace($Version)) {
    $Version = if (-not [string]::IsNullOrWhiteSpace($env:RUSTGUARD_VERSION)) { $env:RUSTGUARD_VERSION.Trim() } else { "latest" }
}
if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir = if (-not [string]::IsNullOrWhiteSpace($env:RUSTGUARD_INSTALL_DIR)) { $env:RUSTGUARD_INSTALL_DIR.Trim() } else { Join-Path $env:ProgramFiles "RustGuard" }
}
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = if (-not [string]::IsNullOrWhiteSpace($env:RUSTGUARD_CONFIG_PATH)) { $env:RUSTGUARD_CONFIG_PATH.Trim() } else { Join-Path $env:ProgramData "RustGuard\guard.toml" }
}
if ([string]::IsNullOrWhiteSpace($ServerUrl) -and -not [string]::IsNullOrWhiteSpace($env:RUSTGUARD_SERVER_URL)) {
    $ServerUrl = $env:RUSTGUARD_SERVER_URL.Trim()
}
if ([string]::IsNullOrWhiteSpace($ServerToken) -and -not [string]::IsNullOrWhiteSpace($env:RUSTGUARD_SERVER_TOKEN)) {
    $ServerToken = $env:RUSTGUARD_SERVER_TOKEN.Trim()
}
if ([string]::IsNullOrWhiteSpace($AgentName) -and -not [string]::IsNullOrWhiteSpace($env:RUSTGUARD_AGENT_NAME)) {
    $AgentName = $env:RUSTGUARD_AGENT_NAME.Trim()
}
$doSkipService = $SkipService.IsPresent -or ($env:RUSTGUARD_SKIP_SERVICE -eq "1")

if ((-not [string]::IsNullOrWhiteSpace($ServerUrl)) -xor (-not [string]::IsNullOrWhiteSpace($ServerToken))) {
    throw "Необходимо указать одновременно адрес центрального сервера (RUSTGUARD_SERVER_URL / -ServerUrl) и токен (RUSTGUARD_SERVER_TOKEN / -ServerToken)."
}

# Проверка версии ОС и поддержка WinHTTP TLS 1.2 на Windows 7 / Server 2008 R2.
$osVer = [System.Environment]::OSVersion.Version
if ($osVer.Major -lt 6 -or ($osVer.Major -eq 6 -and $osVer.Minor -lt 1)) {
    throw "Неподдерживаемая версия Windows ($($osVer.ToString())). Требуется Windows 7 / Server 2008 R2 или новее."
}
if (-not $VerifyOnly -and $osVer.Major -eq 6 -and $osVer.Minor -eq 1) {
    Write-Host "Обнаружена Windows 7 / Server 2008 R2: проверка настроек WinHTTP TLS 1.2..." -ForegroundColor Yellow
    $winHttpKeys = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp",
        "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp"
    )
    foreach ($key in $winHttpKeys) {
        if (-not (Test-Path -LiteralPath $key)) {
            New-Item -Path $key -Force | Out-Null
        }
        $cur = $null
        try {
            $cur = (Get-ItemProperty -Path $key -Name "DefaultSecureProtocols" -ErrorAction SilentlyContinue).DefaultSecureProtocols
        } catch {}
        if ($null -eq $cur -or (($cur -band 0x00000800) -eq 0)) {
            $nextVal = if ($null -eq $cur) { 0x00000A00 } else { ([int]$cur) -bor 0x00000800 }
            Write-Host "  Включение TLS 1.2 в реестре WinHTTP ($key -> 0x$($nextVal.ToString('X')))" -ForegroundColor Yellow
            Set-ItemProperty -Path $key -Name "DefaultSecureProtocols" -Value $nextVal -Type DWord
        }
    }
    Write-Host "  Примечание: для работы TLS 1.2 в WinHTTP на Windows 7/2008 R2 должно быть установлено обновление KB3140245." -ForegroundColor Yellow
}

function Get-FileSha256Hex {
    param([Parameter(Mandatory = $true)][string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $bytes = $sha.ComputeHash($stream)
        return ([System.BitConverter]::ToString($bytes) -replace "-", "").ToLowerInvariant()
    } finally {
        $stream.Dispose()
        $sha.Dispose()
    }
}

function Get-GitHubReleaseJson {
    param([Parameter(Mandatory = $true)][string]$Uri)
    $headers = @{
        "User-Agent" = "RustGuard-Installer"
        "Accept"     = "application/vnd.github+json"
    }
    if (Get-Command -Name "Invoke-RestMethod" -ErrorAction SilentlyContinue) {
        return Invoke-RestMethod -Uri $Uri -Headers $headers -UseBasicParsing
    }
    $wc = New-Object System.Net.WebClient
    try {
        $wc.Headers.Add("User-Agent", "RustGuard-Installer")
        $wc.Headers.Add("Accept", "application/vnd.github+json")
        $raw = $wc.DownloadString($Uri)
        Add-Type -AssemblyName System.Web.Extensions
        $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        return $ser.DeserializeObject($raw)
    } finally {
        $wc.Dispose()
    }
}

function Invoke-DownloadFile {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$Destination
    )
    $wc = New-Object System.Net.WebClient
    try {
        $wc.Headers.Add("User-Agent", "RustGuard-Installer")
        $wc.DownloadFile($Uri, $Destination)
    } finally {
        $wc.Dispose()
    }
}

function Expand-ZipArchiveCompat {
    param(
        [Parameter(Mandatory = $true)][string]$ZipPath,
        [Parameter(Mandatory = $true)][string]$DestinationDir
    )
    New-Item -ItemType Directory -Path $DestinationDir -Force | Out-Null
    if (Get-Command -Name "Expand-Archive" -ErrorAction SilentlyContinue) {
        Expand-Archive -LiteralPath $ZipPath -DestinationPath $DestinationDir -Force
        return
    }
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
        [System.IO.Compression.ZipFile]::ExtractToDirectory($ZipPath, $DestinationDir)
        return
    } catch {
        # Fallback для Windows 7 / PowerShell 2.0 без .NET 4.5.
        $shellApp = New-Object -ComObject Shell.Application
        $zipNs = $shellApp.NameSpace($ZipPath)
        $dstNs = $shellApp.NameSpace($DestinationDir)
        if ($null -eq $zipNs -or $null -eq $dstNs) {
            throw "Не удалось распаковать архив $ZipPath."
        }
        $dstNs.CopyHere($zipNs.Items(), 0x14)
    }
}

$releaseApiUrl = if ($Version -eq "latest") {
    "https://api.github.com/repos/$Repo/releases/latest"
} else {
    "https://api.github.com/repos/$Repo/releases/tags/$Version"
}

Write-Host "Получение сведений о релизе RustGuard ($Repo / $Version)..."
$release = Get-GitHubReleaseJson -Uri $releaseApiUrl
if ($null -eq $release -or $null -eq $release.assets) {
    throw "Не удалось получить список файлов релиза по адресу $releaseApiUrl."
}

$zipAsset = $null
$legacyZipAsset = $null
$sumsAsset = $null
foreach ($asset in $release.assets) {
    if ($asset.name -eq "RustGuard-win-x64.zip") {
        $zipAsset = $asset
    } elseif ($asset.name -eq "RustGuard-win7-x64.zip") {
        $legacyZipAsset = $asset
    } elseif ($asset.name -eq "SHA256SUMS.txt") {
        $sumsAsset = $asset
    }
}
# Windows 6.x includes Windows 7/8/8.1 and Windows Server 2008 R2 through 2012 R2.
# Older releases only shipped a single archive.
if ($osVer.Major -eq 6 -and $null -ne $legacyZipAsset) {
    $zipAsset = $legacyZipAsset
}
if ($null -eq $zipAsset) {
    throw "В релизе не найден архив RustGuard-win-x64.zip."
}
if ($null -eq $sumsAsset) {
    throw "В релизе не найден файл контрольных сумм SHA256SUMS.txt."
}

$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("rustguard-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
$updateLock = $null

try {
    $zipName = $zipAsset.name
    $zipPath = Join-Path $tempDir $zipName
    $sumsPath = Join-Path $tempDir "SHA256SUMS.txt"
    $extractDir = Join-Path $tempDir "extracted"

    Write-Host "Загрузка $zipName..."
    Invoke-DownloadFile -Uri $zipAsset.browser_download_url -Destination $zipPath

    Write-Host "Загрузка SHA256SUMS.txt и проверка целостности..."
    Invoke-DownloadFile -Uri $sumsAsset.browser_download_url -Destination $sumsPath

    $expectedHash = $null
    foreach ($line in (Get-Content -LiteralPath $sumsPath)) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            $candidateHash = $Matches[1].ToLowerInvariant()
            $candidateFile = [System.IO.Path]::GetFileName($Matches[2].Trim())
            if ($candidateFile -eq $zipName) {
                $expectedHash = $candidateHash
                break
            }
        }
    }
    if ([string]::IsNullOrWhiteSpace($expectedHash)) {
        throw "В SHA256SUMS.txt отсутствует контрольная сумма для $zipName."
    }

    $actualHash = Get-FileSha256Hex -Path $zipPath
    if ($actualHash -ne $expectedHash) {
        throw "Несовпадение SHA-256 для $zipName! Ожидалось: $expectedHash, получено: $actualHash."
    }
    Write-Host "Контрольная сумма SHA-256 подтверждена: $actualHash" -ForegroundColor Green

    Write-Host "Распаковка архива..."
    Expand-ZipArchiveCompat -ZipPath $zipPath -DestinationDir $extractDir

    $coreSrc = Get-ChildItem -LiteralPath $extractDir -Filter "guard-core.exe" -Recurse | Select-Object -First 1
    $guiSrc = Get-ChildItem -LiteralPath $extractDir -Filter "RustGuard.exe" -Recurse | Select-Object -First 1
    $updateSrc = Get-ChildItem -LiteralPath $extractDir -Filter "install-online.ps1" -Recurse | Select-Object -First 1
    $uninstallSrc = Get-ChildItem -LiteralPath $extractDir -Filter "uninstall.ps1" -Recurse | Select-Object -First 1
    if ($null -eq $coreSrc -or $null -eq $guiSrc) {
        throw "В распакованном архиве не найдены guard-core.exe и/или RustGuard.exe."
    }

    if ($VerifyOnly) {
        Write-Host "Проверен релиз $($release.tag_name), архив $zipName. Установка не запускалась."
        return
    }

    # Serialize the file swap with the unattended service updater.
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $updateLock = [IO.File]::Open((Join-Path $InstallDir '.guard-update.lock'),'OpenOrCreate','ReadWrite','None')
    # Останавливаем службу и GUI перед заменой файлов (обновление без потери guard.toml и SQLite).
    $existingSvc = Get-Service -Name "GuardObserver" -ErrorAction SilentlyContinue
    if ($existingSvc -and $existingSvc.Status -ne "Stopped") {
        Write-Host "Остановка службы GuardObserver перед обновлением файлов..."
        Stop-Service -Name "GuardObserver" -Force
        $existingSvc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(10))
    }
    Get-Process -Name "RustGuard" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

    $installedCore = Join-Path $InstallDir "guard-core.exe"
    $installedGui = Join-Path $InstallDir "RustGuard.exe"
    $installedUninstall = Join-Path $InstallDir "uninstall.ps1"

    Copy-Item -LiteralPath $coreSrc.FullName -Destination $installedCore -Force
    Copy-Item -LiteralPath $guiSrc.FullName -Destination $installedGui -Force
    if ($null -ne $updateSrc) {
        Copy-Item -LiteralPath $updateSrc.FullName -Destination (Join-Path $InstallDir "install-online.ps1") -Force
    }
    if ($null -ne $uninstallSrc) {
        Copy-Item -LiteralPath $uninstallSrc.FullName -Destination $installedUninstall -Force
    }

    # Подготовка каталога данных и строгих прав NTFS (SYSTEM + Administrators).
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
            & icacls.exe $dataDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "Не удалось настроить права NTFS для каталога данных $dataDir (код выхода: $LASTEXITCODE)."
            }
        }
    }

    if (-not $doSkipService) {
        $svcArgs = @("svc", "reinstall", $ConfigPath)
        if (-not [string]::IsNullOrWhiteSpace($ServerUrl) -and -not [string]::IsNullOrWhiteSpace($ServerToken)) {
            $svcArgs += @("--server-url", $ServerUrl, "--server-token", $ServerToken)
            if (-not [string]::IsNullOrWhiteSpace($AgentName)) {
                $svcArgs += @("--agent-name", $AgentName)
            }
        }
        Write-Host "Установка и запуск службы GuardObserver..."
        & $installedCore @svcArgs
        if ($LASTEXITCODE -ne 0) {
            throw "Не удалось установить или запустить службу GuardObserver (код выхода: $LASTEXITCODE)."
        }
    } else {
        Write-Host "Установка службы пропущена (RUSTGUARD_SKIP_SERVICE=1 / -SkipService)."
    }

    # Ярлык в меню «Пуск».
    $startMenuDir = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\RustGuard"
    New-Item -ItemType Directory -Path $startMenuDir -Force | Out-Null
    $shortcutPath = Join-Path $startMenuDir "RustGuard.lnk"
    $wsh = New-Object -ComObject WScript.Shell
    $shortcut = $wsh.CreateShortcut($shortcutPath)
    $shortcut.TargetPath = $installedGui
    $shortcut.WorkingDirectory = $InstallDir
    $shortcut.Description = "RustGuard — Управление защитой"
    $shortcut.Save()

    # Регистрация в «Программах и компонентах» (Add/Remove Programs).
    $displayVersion = "0.1.0"
    try {
        $verOut = & $installedCore --version 2>$null
        if ($LASTEXITCODE -eq 0 -and $verOut -match '(\d+\.\d+\.\d+)') {
            $displayVersion = $Matches[1]
        }
    } catch {}

    $uninstallCmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$installedUninstall`" -InstallDir `"$InstallDir`""
    if (-not [string]::IsNullOrWhiteSpace($dataDir)) {
        $uninstallCmd += " -DataDir `"$dataDir`""
    }

    $uninstallRegPath = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\RustGuard"
    New-Item -Path $uninstallRegPath -Force | Out-Null
    Set-ItemProperty -Path $uninstallRegPath -Name "DisplayName" -Value "RustGuard" -Type String
    Set-ItemProperty -Path $uninstallRegPath -Name "DisplayVersion" -Value $displayVersion -Type String
    Set-ItemProperty -Path $uninstallRegPath -Name "Publisher" -Value "RustGuard" -Type String
    Set-ItemProperty -Path $uninstallRegPath -Name "InstallLocation" -Value $InstallDir -Type String
    Set-ItemProperty -Path $uninstallRegPath -Name "DisplayIcon" -Value $installedGui -Type String
    Set-ItemProperty -Path $uninstallRegPath -Name "UninstallString" -Value $uninstallCmd -Type String
    Set-ItemProperty -Path $uninstallRegPath -Name "NoModify" -Value 1 -Type DWord
    Set-ItemProperty -Path $uninstallRegPath -Name "NoRepair" -Value 1 -Type DWord

    Write-Host ""
    Write-Host "Установка RustGuard завершена успешно." -ForegroundColor Green
    Write-Host "  Версия:       $displayVersion"
    Write-Host "  Файлы:        $InstallDir"
    Write-Host "  Конфигурация: $ConfigPath"
    Write-Host "  Ярлык:        $shortcutPath"
    if (-not [string]::IsNullOrWhiteSpace($ServerUrl)) {
        Write-Host "  Центр. сервер: $ServerUrl"
    }
    if ($Relaunch) {
        if ($Tray) {
            Start-Process -FilePath $installedGui -ArgumentList "--tray"
        } else {
            Start-Process -FilePath $installedGui
        }
    }
} finally {
    if ($null -ne $updateLock) { $updateLock.Dispose() }
    if (Test-Path -LiteralPath $tempDir) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
