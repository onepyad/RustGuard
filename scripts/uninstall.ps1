<#
.SYNOPSIS
    Uninstalls the GuardObserver Windows service and removes RustGuard binaries.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "$env:ProgramFiles\RustGuard",
    [string]$DataDir = "$env:ProgramData\RustGuard",
    [switch]$PurgeData
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Запустите uninstall.ps1 от имени администратора."
}

$installedCore = Join-Path $InstallDir "guard-core.exe"
$existingSvc = Get-Service -Name "GuardObserver" -ErrorAction SilentlyContinue
if ($existingSvc) {
    if (Test-Path -LiteralPath $installedCore -PathType Leaf) {
        Write-Host "Удаление службы GuardObserver..."
        & $installedCore svc uninstall
        if ($LASTEXITCODE -ne 0) {
            throw "Не удалось удалить службу GuardObserver (код выхода: $LASTEXITCODE)."
        }
    } else {
        Stop-Service -Name "GuardObserver" -Force -ErrorAction SilentlyContinue
        sc.exe delete GuardObserver | Out-Null
    }
}

Get-Process -Name "RustGuard" -ErrorAction SilentlyContinue | Stop-Process -Force

schtasks.exe /Delete /TN "RustGuardTray" /F 2>$null | Out-Null
Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "RustGuard" -ErrorAction SilentlyContinue

$startMenuDir = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\RustGuard"
if (Test-Path -LiteralPath $startMenuDir) {
    Remove-Item -LiteralPath $startMenuDir -Recurse -Force
}

$uninstallRegPath = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\RustGuard"
if (Test-Path -LiteralPath $uninstallRegPath) {
    Remove-Item -LiteralPath $uninstallRegPath -Recurse -Force
}

if (Test-Path -LiteralPath $InstallDir) {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
}

if ($PurgeData -and (Test-Path -LiteralPath $DataDir)) {
    Remove-Item -LiteralPath $DataDir -Recurse -Force
    Write-Host "Удалены данные и конфигурация: $DataDir"
}

Write-Host "RustGuard удалён." -ForegroundColor Green
