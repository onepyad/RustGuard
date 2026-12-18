<#
.SYNOPSIS
    Собирает release-сборку RustGuard (guard-core.exe + RustGuard.exe), проверяет таблицу импортов PE
    и упаковывает dist\RustGuard-win-x64.zip + SHA256SUMS.txt.
    Для Windows 7 / Server 2008 R2 используйте -Win7 (nightly с компонентом rust-src).
#>
[CmdletBinding()]
param(
    [string]$OutputDir = "",
    [switch]$SkipBuild,
    [switch]$Win7
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Path $PSScriptRoot -Parent
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot "dist"
}

function Read-AsciiZ {
    param(
        [byte[]]$Bytes,
        [int]$Offset
    )
    if ($Offset -lt 0 -or $Offset -ge $Bytes.Length) {
        return ""
    }
    $end = $Offset
    while ($end -lt $Bytes.Length -and $Bytes[$end] -ne 0) {
        $end++
    }
    return [System.Text.Encoding]::ASCII.GetString($Bytes, $Offset, $end - $Offset)
}

function Resolve-PeRva {
    param(
        [uint32]$Rva,
        [object[]]$Sections
    )
    foreach ($sec in $Sections) {
        $span = [Math]::Max([uint32]$sec.VirtualSize, [uint32]$sec.SizeOfRawData)
        if ($Rva -ge $sec.VirtualAddress -and $Rva -lt ($sec.VirtualAddress + $span)) {
            return [int]($sec.PointerToRawData + ($Rva - $sec.VirtualAddress))
        }
    }
    return -1
}

function Get-PeImports {
    param([Parameter(Mandatory = $true)][string]$FilePath)

    $bytes = [System.IO.File]::ReadAllBytes($FilePath)
    if ($bytes.Length -lt 64 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        throw "Файл не является корректным PE-образом: $FilePath"
    }
    $peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
    if ($peOffset -lt 0 -or ($peOffset + 24) -gt $bytes.Length) {
        throw "Некорректное смещение заголовка PE: $FilePath"
    }
    if ($bytes[$peOffset] -ne 0x50 -or $bytes[$peOffset + 1] -ne 0x45 -or $bytes[$peOffset + 2] -ne 0 -or $bytes[$peOffset + 3] -ne 0) {
        throw "Отсутствует сигнатура PE: $FilePath"
    }

    $coffOffset = $peOffset + 4
    $numSections = [BitConverter]::ToUInt16($bytes, $coffOffset + 2)
    $optSize = [BitConverter]::ToUInt16($bytes, $coffOffset + 16)
    $optOffset = $coffOffset + 20
    $magic = [BitConverter]::ToUInt16($bytes, $optOffset)

    $isPe32Plus = ($magic -eq 0x020B)
    if (-not $isPe32Plus -and $magic -ne 0x010B) {
        throw "Неподдерживаемый формат Optional Header (0x$($magic.ToString('X'))): $FilePath"
    }

    $ddOffset = if ($isPe32Plus) { $optOffset + 112 } else { $optOffset + 96 }
    $numRvaAndSizes = if ($isPe32Plus) { [BitConverter]::ToUInt32($bytes, $optOffset + 108) } else { [BitConverter]::ToUInt32($bytes, $optOffset + 92) }

    $secTableOffset = $optOffset + $optSize
    $sections = New-Object System.Collections.ArrayList
    for ($i = 0; $i -lt $numSections; $i++) {
        $sOff = $secTableOffset + ($i * 40)
        [void]$sections.Add([PSCustomObject]@{
            VirtualSize      = [BitConverter]::ToUInt32($bytes, $sOff + 8)
            VirtualAddress   = [BitConverter]::ToUInt32($bytes, $sOff + 12)
            SizeOfRawData    = [BitConverter]::ToUInt32($bytes, $sOff + 16)
            PointerToRawData = [BitConverter]::ToUInt32($bytes, $sOff + 20)
        })
    }

    $dlls = New-Object System.Collections.Generic.List[string]
    $functions = New-Object System.Collections.Generic.List[string]

    if ($numRvaAndSizes -gt 1) {
        $importRva = [BitConverter]::ToUInt32($bytes, $ddOffset + 8)
        if ($importRva -ne 0) {
            $descOffset = Resolve-PeRva -Rva $importRva -Sections $sections.ToArray()
            while ($descOffset -ge 0 -and ($descOffset + 20) -le $bytes.Length) {
                $origFirstThunk = [BitConverter]::ToUInt32($bytes, $descOffset)
                $nameRva = [BitConverter]::ToUInt32($bytes, $descOffset + 12)
                $firstThunk = [BitConverter]::ToUInt32($bytes, $descOffset + 16)
                if ($origFirstThunk -eq 0 -and $nameRva -eq 0 -and $firstThunk -eq 0) {
                    break
                }

                $nameOffset = Resolve-PeRva -Rva $nameRva -Sections $sections.ToArray()
                if ($nameOffset -ge 0) {
                    $dllName = Read-AsciiZ -Bytes $bytes -Offset $nameOffset
                    if (-not [string]::IsNullOrWhiteSpace($dllName)) {
                        $dlls.Add($dllName)
                    }
                }

                $thunkRva = if ($origFirstThunk -ne 0) { $origFirstThunk } else { $firstThunk }
                $thunkOffset = Resolve-PeRva -Rva $thunkRva -Sections $sections.ToArray()
                $step = if ($isPe32Plus) { 8 } else { 4 }
                while ($thunkOffset -ge 0 -and ($thunkOffset + $step) -le $bytes.Length) {
                    if ($isPe32Plus) {
                        $val = [BitConverter]::ToInt64($bytes, $thunkOffset)
                        if ($val -eq 0) { break }
                        if ($val -gt 0) {
                            $hintNameOffset = Resolve-PeRva -Rva ([uint32]($val -band 0x7FFFFFFF)) -Sections $sections.ToArray()
                            if ($hintNameOffset -ge 0) {
                                $fnName = Read-AsciiZ -Bytes $bytes -Offset ($hintNameOffset + 2)
                                if (-not [string]::IsNullOrWhiteSpace($fnName)) {
                                    $functions.Add($fnName)
                                }
                            }
                        }
                    } else {
                        $val = [BitConverter]::ToInt32($bytes, $thunkOffset)
                        if ($val -eq 0) { break }
                        if ($val -gt 0) {
                            $hintNameOffset = Resolve-PeRva -Rva ([uint32]($val -band 0x7FFFFFFF)) -Sections $sections.ToArray()
                            if ($hintNameOffset -ge 0) {
                                $fnName = Read-AsciiZ -Bytes $bytes -Offset ($hintNameOffset + 2)
                                if (-not [string]::IsNullOrWhiteSpace($fnName)) {
                                    $functions.Add($fnName)
                                }
                            }
                        }
                    }
                    $thunkOffset += $step
                }
                $descOffset += 20
            }
        }
    }

    return [PSCustomObject]@{
        Dlls      = $dlls
        Functions = $functions
    }
}

function Test-RustGuardImports {
    param([Parameter(Mandatory = $true)][string]$FilePath)

    $imports = Get-PeImports -FilePath $FilePath
    $violations = New-Object System.Collections.Generic.List[string]

    foreach ($dll in $imports.Dlls) {
        if ($Win7 -and $dll -match '^(api-ms-win-core-synch-l1-2-0|bcryptprimitives)\.dll$') {
            $violations.Add("Недопустимый импорт для Windows 7: $dll")
        }
        if ($dll -match '(?i)^combase\.dll$|winrt') {
            $violations.Add("Запрещённая DLL: $dll")
        }
    }
    foreach ($fn in $imports.Functions) {
        if ($Win7 -and $fn -match '^(WaitOnAddress|WakeByAddressAll|WakeByAddressSingle|ProcessPrng)$') {
            $violations.Add("Недопустимый импорт для Windows 7: $fn")
        }
        if ($fn -match '(?i)^GetDpiFor|^SetProcessDpiAwarenessContext$') {
            $violations.Add("Запрещённый Win8.1+/Win10+ API: $fn")
        }
    }

    if ($violations.Count -gt 0) {
        $details = ($violations | Sort-Object -Unique) -join "; "
        throw "Аудит PE-импортов НЕ ПРОЙДЕН для ${FilePath}: $details"
    }

    Write-Host ("  [OK] PE-аудит {0}: {1} DLL, {2} импортов" -f (Split-Path $FilePath -Leaf), $imports.Dlls.Count, $imports.Functions.Count) -ForegroundColor Green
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

Push-Location $repoRoot
try {
    $target = "x86_64-win7-windows-msvc"
    $releaseDir = Join-Path $repoRoot "target\release"
    if ($Win7) {
        $releaseDir = Join-Path $repoRoot "target\$target\release"
    } else {
        Write-Warning "Сборка для текущей платформы. Для Windows 7 / Server 2008 R2 требуется -Win7."
    }
    if (-not $SkipBuild) {
        Write-Host "Сборка release-бинарников guard-core.exe и RustGuard.exe..."
        if ($Win7) {
            $savedFlags = $env:RUSTFLAGS
            try {
                $env:RUSTFLAGS = "$savedFlags -C target-feature=+crt-static".Trim()
                & cargo +nightly build -Z build-std=std,panic_abort --target $target --locked --release --bin guard-core --bin RustGuard
            } finally {
                $env:RUSTFLAGS = $savedFlags
            }
        } else {
            & cargo build --locked --release --bin guard-core --bin RustGuard
        }
        if ($LASTEXITCODE -ne 0) {
            throw "Сборка cargo build завершилась с ошибкой (код выхода: $LASTEXITCODE)."
        }
    }

    $coreBin = Join-Path $releaseDir "guard-core.exe"
    $guiBin = Join-Path $releaseDir "RustGuard.exe"
    foreach ($bin in @($coreBin, $guiBin)) {
        if (-not (Test-Path -LiteralPath $bin -PathType Leaf)) {
            throw "Не найден собранный бинарный файл: $bin"
        }
    }

    Write-Host "Выполнение аудита таблицы импортов PE..."
    Test-RustGuardImports -FilePath $coreBin
    Test-RustGuardImports -FilePath $guiBin

    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
    $stageDir = Join-Path $OutputDir "stage-win-x64"
    if (Test-Path -LiteralPath $stageDir) {
        Remove-Item -LiteralPath $stageDir -Recurse -Force
    }
    New-Item -ItemType Directory -Path $stageDir -Force | Out-Null

    try {
        Copy-Item -LiteralPath $coreBin -Destination (Join-Path $stageDir "guard-core.exe") -Force
        Copy-Item -LiteralPath $guiBin -Destination (Join-Path $stageDir "RustGuard.exe") -Force
        Copy-Item -LiteralPath (Join-Path $repoRoot "scripts\install.ps1") -Destination (Join-Path $stageDir "install.ps1") -Force
        # Windows PowerShell 5.1 needs a BOM to read the Russian messages in a local script.
        $online = [System.IO.File]::ReadAllText((Join-Path $repoRoot "scripts\install-online.ps1"))
        [System.IO.File]::WriteAllText((Join-Path $stageDir "install-online.ps1"), $online, (New-Object System.Text.UTF8Encoding($true)))
        Copy-Item -LiteralPath (Join-Path $repoRoot "scripts\uninstall.ps1") -Destination (Join-Path $stageDir "uninstall.ps1") -Force
        Copy-Item -LiteralPath (Join-Path $repoRoot "guard.example.toml") -Destination (Join-Path $stageDir "guard.example.toml") -Force

        $zipPath = Join-Path $OutputDir "RustGuard-win-x64.zip"
        if (Test-Path -LiteralPath $zipPath) {
            Remove-Item -LiteralPath $zipPath -Force
        }
        Write-Host "Упаковка архива: $zipPath"
        Compress-Archive -Path (Join-Path $stageDir "*") -DestinationPath $zipPath -CompressionLevel Optimal

        $hash = Get-FileSha256Hex -Path $zipPath
        $sumsPath = Join-Path $OutputDir "SHA256SUMS.txt"
        [System.IO.File]::WriteAllText(
            $sumsPath,
            "$hash  RustGuard-win-x64.zip`n",
            (New-Object System.Text.UTF8Encoding($false))
        )

        Write-Host ""
        Write-Host "Готово:" -ForegroundColor Green
        Write-Host "  Архив:  $zipPath"
        Write-Host "  SHA256: $hash"
        Write-Host "  Файл:   $sumsPath"
    } finally {
        if (Test-Path -LiteralPath $stageDir) {
            Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
} finally {
    Pop-Location
}
